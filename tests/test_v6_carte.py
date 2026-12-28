"""V6 : /api/carte et liaisons de la Livebox. Fausse API Home Assistant, aucun appel réel."""
import threading
import time
from datetime import timedelta

import pytest

from tests.conftest import maintenant

MAC1, MAC2 = "AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02"
REGISTRE = [
    {"platform": "livebox", "entity_id": "device_tracker.un", "unique_id": MAC1.lower()},
    {"platform": "livebox", "entity_id": "device_tracker.deux", "unique_id": MAC2, "disabled_by": "integration"},
    {"platform": "autre", "entity_id": "device_tracker.trois", "unique_id": MAC2},
    {"platform": "livebox", "entity_id": "sensor.a", "unique_id": "S1_ETH0_rate_rx"},
    {"platform": "livebox", "entity_id": "sensor.b", "unique_id": "S1_ETH0_rate_tx"},
    {"platform": "livebox", "entity_id": "sensor.c", "unique_id": "S1_veip0_rate_rx"},
    {"platform": "livebox", "entity_id": "sensor.wifi", "unique_id": "S1_vap5g0priv0_rate_rx"},
    {"platform": "livebox", "entity_id": "binary_sensor.w", "unique_id": "S1_connectivity"},
]
MBIT = {"unit_of_measurement": "Mbit/s"}


def etats(tracker="home", **attributs):
    a = {"interface_name": "vap5g0priv0", "frequency_band": "5GHz", "signal_quality": "good", **attributs}
    return [{"entity_id": "device_tracker.un", "state": tracker, "attributes": a},
            {"entity_id": "sensor.a", "state": "12.5", "attributes": MBIT},
            {"entity_id": "sensor.b", "state": "unavailable", "attributes": MBIT},
            {"entity_id": "sensor.c", "state": "500", "attributes": {"unit_of_measurement": "kbit/s"}},
            {"entity_id": "binary_sensor.w", "state": "on"}]


@pytest.fixture
def box(app, monkeypatch):
    from app import ha, liaisons
    app.config.update(HA_URL="http://ha.test:8123", HA_TOKEN="jeton-ha-test")
    source = {"etats": etats(), "registres": 0, "attendre": None}

    def registre():
        source["registres"] += 1
        return REGISTRE

    def requete(methode, chemin, corps=None):
        assert (methode, chemin) == ("GET", "/api/states")
        if source["attendre"]:
            source["attendre"].wait(3)
        if source["etats"] is None:
            raise ha.HAIndisponible("coupé")
        return source["etats"]

    monkeypatch.setattr(ha, "_lire_registre_ws", registre)
    monkeypatch.setattr(ha, "_requete", requete)
    liaisons.vider_cache()
    yield source
    liaisons.vider_cache()


def _attendre(app, etat):
    from app import liaisons
    for _ in range(100):
        with app.app_context():
            v = liaisons.instantane()
        if v["etat"] == etat:
            return v
        time.sleep(0.02)
    raise AssertionError(f"{v['etat']} au lieu de {etat}")


def test_liaisons_et_debits(app, box):
    v = _attendre(app, "direct")
    assert v["liaisons"] == {MAC1: {"interface": "vap5g0priv0", "bande": "5GHz", "signal": "good"}}
    assert v["ports"] == {"ETH0": {"rx": 12.5, "tx": None}}  # indisponible : inconnu, pas zéro
    assert v["internet"] == {"rx": 0.5, "tx": None, "lien": True}
    assert v["trackers_desactives"] == 1


@pytest.mark.parametrize("e", [etats("not_home"), etats("unavailable"), etats(restored=True),
                               etats(interface_name=None), []])
def test_liaison_inconnue_quand_la_box_ne_dit_rien(app, box, e):
    box["etats"] = e
    assert _attendre(app, "direct")["liaisons"] == {}


def test_la_page_n_attend_jamais_home_assistant(app, client, ajouter, box):
    ajouter(MAC1, "10.9.8.7", nom="Un")
    box["attendre"] = threading.Event()
    debut = time.monotonic()
    r = client.get("/api/carte")
    assert r.status_code == 200 and time.monotonic() - debut < 1
    assert r.get_json()["livebox"]["etat"] == "chargement"
    box["attendre"].set()
    _attendre(app, "direct")
    assert MAC1 in client.get("/api/carte").get_json()["livebox"]["liaisons"]


def test_ha_muet_puis_revenu(app, box):
    from app import liaisons
    box["etats"] = None
    v = _attendre(app, "muette")
    assert v["liaisons"] == {} and v["internet"]["rx"] is None
    box["etats"] = etats()
    liaisons._cache["essai"] = float("-inf")
    _attendre(app, "direct")
    assert box["registres"] == 1  # la correspondance lue avant la panne resservie


def test_valeur_trop_vieille_n_est_plus_dite_en_direct(app, box):
    from app import liaisons
    _attendre(app, "direct")
    box["etats"] = None
    liaisons._cache["quand"] -= liaisons.DUREE_MAX_PERIME
    liaisons._cache["essai"] = float("-inf")
    assert _attendre(app, "muette")["ports"] == {}


def test_sans_home_assistant(client, ajouter):
    ajouter(MAC1, "10.9.8.7")
    c = client.get("/api/carte").get_json()
    assert c["livebox"]["etat"] == "non_configure" and len(c["appareils"]) == 1


def test_liaison_d_un_appareil_non_affiche_tue(app, client, box):
    _attendre(app, "direct")
    assert client.get("/api/carte").get_json()["livebox"]["liaisons"] == {}


def test_presence_distingue_absent_et_pas_de_scan(app, client, ajouter):
    from app import db
    from app.models import ScanEvent, ScanRecord
    i = ajouter(MAC1, "10.9.8.7")
    t = maintenant()
    with app.app_context():
        for minutes, statut in ((5, "success"), (35, "success"), (65, "failed")):
            db.session.add(ScanEvent(scan_type="quick", status=statut, started_at=t - timedelta(minutes=minutes)))
        db.session.add(ScanRecord(device_id=i, scan_type="quick", scan_time=t - timedelta(minutes=5)))
        db.session.commit()
    p = client.get("/api/carte").get_json()["presence"]
    ligne = p["appareils"][str(i)]
    assert len(ligne) == p["cases"] == 96
    assert ligne[-5:] == "--0-1"  # échec du scan à 65 min : inconnu, pas absent
    p = client.get("/api/carte?periode=7j").get_json()["presence"]
    assert len(p["appareils"][str(i)]) == 168 and p["appareils"][str(i)][-1] == "1"
    assert client.get("/api/carte?periode=1an").status_code == 400


def test_scan_en_cours_signale_puis_efface_meme_en_echec(app, client, monkeypatch):
    from app import scanner
    vus = []

    def faux(reseau):
        vus.append(client.get("/api/carte").get_json()["scan"]["en_cours"])
        raise RuntimeError("coupé")

    monkeypatch.setattr(scanner, "_quick_scan_impl", faux)
    with app.app_context(), pytest.raises(RuntimeError):
        scanner.quick_scan("10.9.8.0/24")
    assert vus[0]["type"] == "quick"
    assert client.get("/api/carte").get_json()["scan"]["en_cours"] is None


def test_carte_donne_la_passerelle_et_le_seuil(client, ajouter):
    ajouter(MAC1, "10.9.8.1", nom="Box")
    c = client.get("/api/carte").get_json()
    assert c["passerelle"] == "10.9.8.1" and c["seuil_absences"] == 3
    assert c["appareils"][0]["blocage_refuse"]


def test_page_porte_tout_ce_que_les_scripts_cherchent(client):
    """Un id retiré de la page casserait un script entier dès le chargement."""
    import re
    from pathlib import Path
    statique = Path(__file__).resolve().parent.parent / "app" / "static"
    ids = set(re.findall(r'id="([\w-]+)"', client.get("/").get_data(as_text=True)))
    for f in ("app.js", "carte.js"):
        cherches = set(re.findall(r"""(?:\$|\bS)\(["']#([\w-]+)["']\)""", (statique / f).read_text()))
        assert cherches and cherches <= ids, (f, cherches - ids)


def test_place_retenue_quand_home_assistant_se_tait(app, client, ajouter, box):
    """La carte ne change pas de côté : la place survit à la panne et au redémarrage, pas la liaison."""
    from app import liaisons
    ajouter(MAC1, "10.9.8.7")
    _attendre(app, "direct")
    liaisons.vider_cache()   # redémarrage de Laneyes…
    box["etats"] = None      # …pendant que Home Assistant est muet
    _attendre(app, "muette")
    v = client.get("/api/carte").get_json()["livebox"]
    assert v["liaisons"] == {} and v["places"] == {MAC1: "vap5g0priv0"}


def test_mouvements_ignore_les_courtes_absences():
    from app.journal import mouvements
    s = list(range(12))
    assert mouvements(s, {0, 1, 4, 5, 6, 7, 8, 9, 10, 11}, 3) == []                     # 2 scans manqués
    assert mouvements(s, {0, 1, 5, 6, 7, 8, 9, 10, 11}, 3) == [("depart", 1, None), ("retour", 5, 4)]
    assert mouvements(s, set(range(9)), 3) == [("depart", 8, None)]
    assert mouvements(s, set(range(3, 12)), 3) == [("retour", 3, None)]
    assert mouvements(s, set(range(3, 12)), 3, ouverture_connue=False) == []            # il vient d'arriver
    assert mouvements(s, set(), 3) == []


def test_journal_raconte_arrivee_depart_geste_et_alerte(app, client, ajouter):
    from app import db
    from app.models import Geste, Notification, ScanRecord
    a = ajouter(MAC1, "10.9.8.7", nom="Box")
    b = ajouter(MAC2, "10.9.8.8", nom="Tablette", apparu_il_y_a=1)
    t = maintenant()
    with app.app_context():
        for k in range(8):
            q = t - timedelta(minutes=15 * k)
            db.session.add(ScanRecord(device_id=a, scan_type="quick", scan_time=q))
            if k >= 4:
                db.session.add(ScanRecord(device_id=b, scan_type="quick", scan_time=q))
        db.session.add(Geste(device_id=b, statut="bloque", origine="fiche", resultat="ok", quand=t - timedelta(minutes=5)))
        for genre in ("ports", "absent"):
            db.session.add(Notification(genre=genre, titre=genre, etat="envoyee", device_id=a, envoyee_le=t - timedelta(minutes=2)))
        db.session.commit()
    e = client.get("/api/journal").get_json()["evenements"]
    assert [(x["genre"], x["nom"]) for x in e] == [("alerte", "Box"), ("geste", "Tablette"), ("depart", "Tablette"),
                                                  ("arrivee", "Tablette")]
    assert e[0]["alerte"] == "ports"  # « absent » n'est pas répété à côté du départ


def test_les_releves_sont_lus_par_index(app):
    from sqlalchemy import text
    from app import db
    with app.app_context():
        plan = db.session.execute(text("EXPLAIN QUERY PLAN SELECT device_id, scan_time FROM scan_records "
                                       "WHERE scan_time >= '2026-01-01' AND scan_time <= '2026-01-02'")).fetchall()
    assert "ix_scan_records_temps" in str(plan)


def test_premiere_ouverture_apres_une_pause_n_annonce_pas_de_panne(app, box):
    """Sans visite depuis plus de 5 min, le relevé se recharge : Home Assistant n'est pas en panne."""
    from app import liaisons
    _attendre(app, "direct")
    for erreur in (None, "TimeoutError"):   # même si la toute dernière lecture d'alors avait échoué
        liaisons._cache.update(quand=liaisons._cache["quand"] - 3600, essai=liaisons._cache["essai"] - 3600, erreur=erreur)
        with app.app_context():
            assert liaisons.instantane()["etat"] == "chargement"
        assert _attendre(app, "direct")["liaisons"]


def test_vraie_panne_a_la_premiere_ouverture_finit_par_etre_dite(app, box):
    from app import liaisons
    _attendre(app, "direct")
    liaisons._cache.update(quand=liaisons._cache["quand"] - 3600, essai=liaisons._cache["essai"] - 3600)
    box["etats"] = None
    with app.app_context():
        assert liaisons.instantane()["etat"] == "chargement"
    _attendre(app, "muette")

"""V4 (29/11/2026) : accepter / bloquer par Home Assistant, boutons ntfy signés, écritures
authentifiées. Uniquement une FAUSSE API Home Assistant : aucun appel à la vraie box."""
import sqlite3
import time

import pytest

BASE = "https://laneyes.test"
ORIGINE = {"Origin": BASE}
NOEUDS = {"disponible": True, "pods": [], "noeuds": [
    {"nom": "rpi4-master", "ips": ["192.168.42.51"], "control_plane": True},
    {"nom": "rpi4-worker", "ips": ["192.168.42.50"], "control_plane": False}]}


class FausseHA:
    """Registre des entités + états des interrupteurs, comme l'intégration livebox 3.0.0."""

    def __init__(self):
        self.registre = []
        self.etats = {}
        self.appels = []
        self.panne = False

    def ajouter(self, mac, entity_id, etat="on", plateforme="livebox"):
        self.registre.append({"entity_id": entity_id, "platform": plateforme,
                              "unique_id": f"SERIE123_{mac.upper()}_wan_access", "disabled_by": None})
        self.etats[entity_id] = etat

    def requete(self, methode, chemin, corps=None):
        from app import ha
        if self.panne:
            raise ha.HAIndisponible("URLError: connexion refusée")
        self.appels.append((methode, chemin, corps))
        if methode == "GET" and chemin.startswith("/api/states/"):
            e = chemin[len("/api/states/"):]
            if e not in self.etats:
                raise ha.HAIndisponible("HTTPError: HTTP Error 404: Not Found")
            return {"entity_id": e, "state": self.etats[e]}
        if methode == "POST" and chemin.startswith("/api/services/switch/"):
            self.etats[corps["entity_id"]] = "on" if chemin.endswith("turn_on") else "off"
            return []
        raise AssertionError(chemin)


@pytest.fixture
def fausse_ha(app, monkeypatch):
    from app import ha
    ha.vider_cache()
    f = FausseHA()
    app.config.update(HA_URL="http://ha.test:8123", HA_TOKEN="jeton-ha-test")
    monkeypatch.setattr(ha, "_lire_registre_ws", lambda: list(f.registre))
    monkeypatch.setattr(ha, "_requete", f.requete)
    yield f
    ha.vider_cache()


@pytest.fixture
def cle_actions(app):
    app.config.update(LANEYES_ACTIONS_KEY="k" * 40, PUBLIC_URL=BASE)


def _appareil(app, ajouter, mac="AA:BB:CC:00:00:01", ip="10.9.8.77", **plus):
    return ajouter(mac, ip, **plus)


# --- Correspondance MAC -> entité -------------------------------------------------------------

def test_table_mac_vers_entite_lue_dans_le_registre():
    from app.ha import table_depuis_registre
    table = table_depuis_registre([
        {"entity_id": "switch.iphone_de_lea_acces_internet", "platform": "livebox",
         "unique_id": "AN2205712345678_aa:bb:cc:00:00:01_wan_access"},
        {"entity_id": "switch.livebox_wifi", "platform": "livebox", "unique_id": "AN2205712345678_wifi"},
        {"entity_id": "switch.autre", "platform": "tplink", "unique_id": "x_AA:BB:CC:00:00:02_wan_access"},
        {"entity_id": "switch.desactive", "platform": "livebox", "disabled_by": "user",
         "unique_id": "S_AA:BB:CC:00:00:03_wan_access"},
    ])
    assert table == {"AA:BB:CC:00:00:01": "switch.iphone_de_lea_acces_internet"}


def test_registre_lu_meme_juste_apres_un_redemarrage_du_noeud(app, fausse_ha, monkeypatch):
    """time.monotonic() repart de zéro avec la machine : une table jamais lue n'est pas fraîche."""
    from app import ha
    fausse_ha.ajouter("AA:BB:CC:00:00:01", "switch.x_acces_internet")
    monkeypatch.setattr(ha.time, "monotonic", lambda: 40.0)
    with app.app_context():
        assert ha.entite_de("AA:BB:CC:00:00:01") == "switch.x_acces_internet"


# --- Bloquer / accepter -----------------------------------------------------------------------

def test_bloquer_puis_accepter_par_home_assistant(app, ajouter, fausse_ha, client):
    fausse_ha.ajouter("AA:BB:CC:00:00:01", "switch.tablette_acces_internet")
    i = _appareil(app, ajouter)
    r = client.post(f"/api/devices/{i}/statut", json={"statut": "bloque"})
    assert r.status_code == 200 and r.get_json()["geste"]["resultat"] == "ok"
    assert fausse_ha.etats["switch.tablette_acces_internet"] == "off"
    appel = ("POST", "/api/services/switch/turn_off", {"entity_id": "switch.tablette_acces_internet"})
    assert appel in fausse_ha.appels
    a = client.get(f"/api/devices/{i}/acces").get_json()
    assert a["statut"] == "bloque" and a["reel"]["etat"] == "off" and a["reel"]["ecart"] is False
    r = client.post(f"/api/devices/{i}/statut", json={"statut": "accepte"})
    assert r.get_json()["geste"]["resultat"] == "ok" and fausse_ha.etats["switch.tablette_acces_internet"] == "on"
    gestes = client.get(f"/api/devices/{i}/acces").get_json()["gestes"]
    assert [(g["statut"], g["origine"], g["client"]) for g in gestes] == [
        ("accepte", "fiche", "127.0.0.1"), ("bloque", "fiche", "127.0.0.1")]


def test_accepter_un_appareil_deja_ouvert_ne_touche_a_rien(app, ajouter, fausse_ha, client):
    fausse_ha.ajouter("AA:BB:CC:00:00:01", "switch.x_acces_internet", "on")
    i = _appareil(app, ajouter)
    assert client.post(f"/api/devices/{i}/statut", json={"statut": "accepte"}).get_json()["geste"]["resultat"] \
        == "rien_a_faire"
    assert not [a for a in fausse_ha.appels if a[0] == "POST"]


def test_ecart_si_rouvert_a_la_main_dans_ha_sans_recouper(app, ajouter, fausse_ha, client):
    from app import statuts
    fausse_ha.ajouter("AA:BB:CC:00:00:01", "switch.x_acces_internet")
    i = _appareil(app, ajouter)
    client.post(f"/api/devices/{i}/statut", json={"statut": "bloque"})
    fausse_ha.etats["switch.x_acces_internet"] = "on"                 # Nicolas le rouvre dans HA
    assert client.get(f"/api/devices/{i}/acces").get_json()["reel"]["ecart"] is True
    with app.app_context():
        assert statuts.reappliquer() == 0                              # Laneyes ne se bat pas avec HA
    assert fausse_ha.etats["switch.x_acces_internet"] == "on"


def test_bloquer_sans_entite_puis_application_quand_elle_apparait(app, ajouter, fausse_ha, client):
    from app import ha, statuts
    i = _appareil(app, ajouter)
    r = client.post(f"/api/devices/{i}/statut", json={"statut": "bloque"}).get_json()
    assert r["geste"]["resultat"] == "entite_absente" and r["appareil"]["statut"] == "bloque"
    assert "lan_tracking" in r["geste"]["detail"]
    fausse_ha.ajouter("AA:BB:CC:00:00:01", "switch.x_acces_internet")  # HA le découvre
    ha.vider_cache()
    with app.app_context():
        assert statuts.reappliquer() == 1
        assert statuts.reappliquer() == 0                              # une seule fois
    assert fausse_ha.etats["switch.x_acces_internet"] == "off"
    assert client.get(f"/api/devices/{i}/acces").get_json()["gestes"][0]["origine"] == "auto"


def test_sans_home_assistant_le_statut_est_garde(app, ajouter, client):
    i = _appareil(app, ajouter)
    r = client.post(f"/api/devices/{i}/statut", json={"statut": "bloque"}).get_json()
    assert r["geste"]["resultat"] == "sans_ha" and r["appareil"]["statut"] == "bloque"


def test_panne_de_home_assistant(app, ajouter, fausse_ha, client):
    fausse_ha.ajouter("AA:BB:CC:00:00:01", "switch.x_acces_internet")
    i = _appareil(app, ajouter)
    fausse_ha.panne = True
    r = client.post(f"/api/devices/{i}/statut", json={"statut": "bloque"}).get_json()
    assert r["geste"]["resultat"] == "echec" and "connexion refusée" in r["geste"]["detail"]


def test_on_ne_bloque_pas_un_pod_mais_une_ipv6_seule_oui(app, ajouter, fausse_ha, client):
    pod = ajouter("AA:BB:CC:00:00:42", "10.42.1.9")
    assert client.post(f"/api/devices/{pod}/statut", json={"statut": "bloque"}).status_code == 400
    v6 = ajouter("AA:BB:CC:00:00:09", "fe80::9")
    assert client.post(f"/api/devices/{v6}/statut", json={"statut": "bloque"}).status_code == 200


def test_statut_inconnu(app, ajouter, client):
    i = _appareil(app, ajouter)
    assert client.post(f"/api/devices/{i}/statut", json={"statut": "detruit"}).status_code == 400


# --- Boutons ntfy -----------------------------------------------------------------------------

def test_jeton_usage_unique_expiration_falsification(app, ajouter, cle_actions):
    from app import jetons
    with app.app_context():
        j = jetons.creer("bloque", 7, "aa:bb:cc:00:00:01")
        assert jetons.verifier_et_consommer(j)["m"] == "AA:BB:CC:00:00:01"
        assert jetons.verifier_et_consommer(j) is None                         # une seule fois
        vieux = jetons.creer("accepte", 7, "AA:BB:CC:00:00:01", maintenant=time.time() - 25 * 3600)
        assert jetons.verifier_et_consommer(vieux) is None                     # expiré
        charge, signature = jetons.creer("accepte", 7, "AA:BB:CC:00:00:01").split(".")
        faux = jetons._b64(jetons._deb64(charge).replace(b'"accepte"', b'"bloque"')) + "." + signature
        assert jetons.verifier_et_consommer(faux) is None                      # charge modifiée
        assert jetons.verifier_et_consommer("n'importe.quoi") is None
        app.config["LANEYES_ACTIONS_KEY"] = "z" * 40
        assert jetons.verifier_et_consommer(jetons.creer("bloque", 7, "AA:BB:CC:00:00:01")) is not None
        app.config["LANEYES_ACTIONS_KEY"] = "k" * 40


def test_notification_nouvel_appareil_porte_les_boutons(app, ajouter, fausse_ha, cle_actions, monkeypatch):
    from app import alertes
    app.config.update(NTFY_URL="http://ntfy.test", NTFY_TOKEN="tk")
    envoyes = []
    monkeypatch.setattr(alertes, "_poster", lambda *a: envoyes.append(a))
    i = _appareil(app, ajouter)
    with app.app_context():
        alertes.apres_scan_rapide([i], set())
    actions = envoyes[0][5]
    assert [a["label"] for a in actions] == ["Accepter", "Bloquer"]
    assert all(a["action"] == "http" and a["method"] == "POST" and a["url"] == f"{BASE}/api/actions"
               and a["headers"]["Authorization"].startswith("Bearer ") for a in actions)
    assert "Bearer" not in actions[0]["url"]                                    # pas de jeton dans l'URL


def test_bouton_ntfy_bloque_une_fois(app, ajouter, fausse_ha, cle_actions, client):
    from app import jetons
    fausse_ha.ajouter("AA:BB:CC:00:00:01", "switch.x_acces_internet")
    i = _appareil(app, ajouter)
    with app.app_context():
        jeton = jetons.creer("bloque", i, "AA:BB:CC:00:00:01")
    # Le téléphone passe par l'ingress : adresse TCP d'un nœud, X-Forwarded-For du téléphone.
    entetes = {"Authorization": f"Bearer {jeton}", "X-Forwarded-For": "100.64.0.7"}
    r = client.post("/api/actions", headers=entetes, environ_base={"REMOTE_ADDR": "192.168.42.51"})
    assert r.status_code == 200 and r.get_json()["resultat"] == "ok"
    assert fausse_ha.etats["switch.x_acces_internet"] == "off"
    g = client.get(f"/api/devices/{i}/acces").get_json()["gestes"][0]
    assert (g["origine"], g["client"]) == ("ntfy", "100.64.0.7")
    assert client.post("/api/actions", headers=entetes).status_code == 403    # rejoué : refusé
    assert client.post("/api/actions").status_code == 403
    assert "Access-Control-Allow-Origin" not in r.headers                     # pas de CORS


def test_jeton_pour_un_autre_appareil_refuse(app, ajouter, cle_actions, client):
    from app import jetons
    i = _appareil(app, ajouter)
    with app.app_context():
        jeton = jetons.creer("bloque", i, "11:22:33:44:55:66")                # MAC qui ne correspond pas
    assert client.post("/api/actions", headers={"Authorization": f"Bearer {jeton}"}).status_code == 403


# --- Écritures authentifiées --------------------------------------------------------------------

@pytest.fixture
def mot_de_passe(app, monkeypatch):
    from app import kube
    app.config.update(LANEYES_MOT_DE_PASSE="phrase de passe de test", SECRET_KEY="s" * 40,
                      SESSION_COOKIE_SECURE=True)
    monkeypatch.setattr(kube, "instantane", lambda *a, **k: NOEUDS)
    from app import auth
    auth._essais.clear()
    return "phrase de passe de test"


def _ecrire(client, i, **k):
    return client.put(f"/api/devices/{i}", json={"custom_name": "X"}, base_url=BASE, **k)


def test_ecriture_exige_une_session(app, ajouter, client, mot_de_passe):
    i = _appareil(app, ajouter)
    noeud = {"REMOTE_ADDR": "192.168.42.51"}
    r = _ecrire(client, i, headers=ORIGINE, environ_base=noeud)
    assert r.status_code == 401 and r.get_json()["connexion"] is True
    assert client.get("/api/devices", base_url=BASE, environ_base=noeud).status_code == 200   # lecture libre
    r = client.post("/connexion", data={"mot_de_passe": mot_de_passe}, base_url=BASE, headers=ORIGINE,
                    environ_base=noeud)
    assert r.status_code == 302
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=Strict" in cookie
    assert _ecrire(client, i, headers=ORIGINE, environ_base=noeud).status_code == 200
    client.post("/deconnexion", base_url=BASE, headers=ORIGINE, environ_base=noeud)
    assert _ecrire(client, i, headers=ORIGINE, environ_base=noeud).status_code == 401


def test_anti_csrf_et_chemin_reseau(app, ajouter, client, mot_de_passe):
    i = _appareil(app, ajouter)
    noeud = {"REMOTE_ADDR": "192.168.42.51"}
    client.post("/connexion", data={"mot_de_passe": mot_de_passe}, base_url=BASE, headers=ORIGINE, environ_base=noeud)
    # Une page d'un autre site ouverte dans le navigateur : refusé, même avec la session.
    assert _ecrire(client, i, headers={"Origin": "https://pirate.example"}, environ_base=noeud).status_code == 403
    assert _ecrire(client, i, headers={"Sec-Fetch-Site": "cross-site"}, environ_base=noeud).status_code == 403
    # Un poste du LAN qui appelle :5000 en direct : refusé avant même la session.
    assert _ecrire(client, i, headers=ORIGINE, environ_base={"REMOTE_ADDR": "192.168.42.30"}).status_code == 403
    # Un pod (réseau du cluster) n'est pas sur la liste blanche.
    assert _ecrire(client, i, headers=ORIGINE, environ_base={"REMOTE_ADDR": "10.42.1.206"}).status_code == 403


def test_trop_d_essais_de_connexion(app, client, mot_de_passe):
    for _ in range(5):
        assert client.post("/connexion", data={"mot_de_passe": "faux"}, base_url=BASE,
                           headers=ORIGINE).status_code == 401
    r = client.post("/connexion", data={"mot_de_passe": mot_de_passe}, base_url=BASE, headers=ORIGINE)
    assert r.status_code == 429                                               # même le bon : bloqué


def test_connexion_ne_redirige_jamais_ailleurs(app, client, mot_de_passe):
    r = client.post("/connexion", data={"mot_de_passe": mot_de_passe, "suite": "https://pirate.example"},
                    base_url=BASE, headers=ORIGINE)
    assert r.headers["Location"] == "/"
    r = client.post("/connexion", data={"mot_de_passe": mot_de_passe, "suite": "#/maison"},
                    base_url=BASE, headers=ORIGINE)
    assert r.headers["Location"] == "/#/maison"


def test_sans_mot_de_passe_ecritures_refusees_hors_boucle_locale(app, ajouter, client, monkeypatch):
    from app import kube
    monkeypatch.setattr(kube, "instantane", lambda *a, **k: NOEUDS)
    i = _appareil(app, ajouter)
    r = _ecrire(client, i, environ_base={"REMOTE_ADDR": "192.168.42.51"})
    assert r.status_code == 403 and "Secret laneyes-auth" in r.get_json()["error"]
    assert _ecrire(client, i).status_code == 200                              # 127.0.0.1 : tests, poste de dev


def test_en_tete_d_ingress_obligatoire_quand_il_est_pose(app, ajouter, client, mot_de_passe):
    app.config["LANEYES_INGRESS_SECRET"] = "secret-ingress-de-test"
    i = _appareil(app, ajouter)
    client.post("/connexion", data={"mot_de_passe": mot_de_passe}, base_url=BASE, headers=ORIGINE)
    assert _ecrire(client, i, headers=ORIGINE).status_code == 403
    assert _ecrire(client, i, headers={**ORIGINE, "X-Laneyes-Ingress": "secret-ingress-de-test"}).status_code == 200


@pytest.mark.parametrize("cle", ["", "laneyes-dev-key", "change-me-in-production", "court"])
def test_sans_cle_solide_toute_ecriture_est_refusee(app, ajouter, client, monkeypatch, cle, caplog):
    """Demande d'ops : jamais de repli sur une clé connue ; refus, dit dans les logs."""
    from app import kube
    monkeypatch.setattr(kube, "instantane", lambda *a, **k: NOEUDS)
    app.config.update(LANEYES_MOT_DE_PASSE="phrase de passe", SECRET_KEY=cle)
    i = _appareil(app, ajouter)
    noeud = {"REMOTE_ADDR": "192.168.42.51"}
    r = client.post("/connexion", data={"mot_de_passe": "phrase de passe"}, base_url=BASE, headers=ORIGINE,
                    environ_base=noeud)
    assert r.status_code == 403 and "SECRET_KEY" in r.get_data(as_text=True)    # pas de session ouverte
    r = _ecrire(client, i, headers=ORIGINE, environ_base=noeud)
    assert r.status_code == 403 and "SECRET_KEY" in r.get_json()["error"]


def test_au_demarrage_le_refus_est_dit_une_fois(tmp_path, monkeypatch, caplog):
    from config import Config
    monkeypatch.setattr(Config, "SQLALCHEMY_DATABASE_URI", f"sqlite:///{tmp_path / 'x.db'}")
    monkeypatch.setattr(Config, "SECRET_KEY", "change-me-in-production")
    from app import create_app
    with caplog.at_level("WARNING"):
        app = create_app()
    assert app.config["SECRET_KEY"] is None                                    # aucune clé connue en service
    assert sum("Écritures désactivées" in m for m in caplog.messages) == 1


def test_sans_ecriture_locale_explicite_la_boucle_locale_est_refusee(app, ajouter, client):
    app.config["LANEYES_ECRITURE_LOCALE"] = False
    i = _appareil(app, ajouter)
    assert _ecrire(client, i).status_code == 403


# --- Migration des statuts ----------------------------------------------------------------------

def test_migration_statuts_initiaux(tmp_path, monkeypatch):
    chemin = tmp_path / "prod.db"
    from config import Config
    monkeypatch.setattr(Config, "SQLALCHEMY_DATABASE_URI", f"sqlite:///{chemin}")
    from app import create_app
    create_app()
    con = sqlite3.connect(chemin)
    con.execute("DELETE FROM migrations WHERE nom = 'statuts-v4-2026-11'")
    con.execute("UPDATE devices SET statut = 'attente'")
    con.executemany("INSERT INTO devices (mac_address, ip_address, custom_name, mdns_nom, is_online)"
                    " VALUES (?,?,?,?,1)", [("A1:00:00:00:00:01", "10.9.8.1", "Box", None),
                                            ("A1:00:00:00:00:02", "10.9.8.2", None, "iPhone de Léa"),
                                            ("A1:00:00:00:00:03", "10.9.8.3", None, None)])
    con.commit()
    con.close()
    create_app()
    statuts = dict(sqlite3.connect(chemin).execute("SELECT ip_address, statut FROM devices"))
    assert statuts == {"10.9.8.1": "accepte", "10.9.8.2": "accepte", "10.9.8.3": "attente"}


# --- V4.1 : mode strict -----------------------------------------------------------------------

@pytest.fixture
def strict(app, client, fausse_ha, cle_actions, monkeypatch):
    from app import alertes, kube
    app.config.update(NTFY_URL="http://ntfy.test", NTFY_TOKEN="tk")
    monkeypatch.setattr(kube, "instantane", lambda *a, **k: {"disponible": True, "pods": [], "noeuds": [
        {"nom": "rpi4-worker", "ips": ["10.9.8.50"], "control_plane": False}]})
    envois = []
    monkeypatch.setattr(alertes, "_poster", lambda *a: envois.append(a))
    assert client.post("/api/alertes/mode-strict", json={"actif": True}).get_json()["mode_strict"] is True
    return envois


def _scan(app, *ids):
    from app import alertes
    with app.app_context():
        alertes.apres_scan_rapide(list(ids), set())


def test_mode_strict_desactive_par_defaut(app, ajouter, fausse_ha, client):
    fausse_ha.ajouter("AA:BB:CC:00:00:01", "switch.x_acces_internet")
    assert client.get("/api/alertes").get_json()["mode_strict"] is False
    i = _appareil(app, ajouter)
    _scan(app, i)
    assert client.get(f"/api/devices/{i}").get_json()["statut"] == "attente"
    assert fausse_ha.etats["switch.x_acces_internet"] == "on"


def test_mode_strict_bloque_d_office_et_propose_accepter(app, ajouter, fausse_ha, strict, client):
    fausse_ha.ajouter("AA:BB:CC:00:00:01", "switch.x_acces_internet")
    i = _appareil(app, ajouter)
    _scan(app, i)
    d = client.get(f"/api/devices/{i}").get_json()
    assert (d["statut"], d["statut_auto"]) == ("bloque", True)
    assert fausse_ha.etats["switch.x_acces_internet"] == "off"
    assert client.get(f"/api/devices/{i}/acces").get_json()["gestes"][0]["origine"] == "strict"
    titre, message, _, _, _, actions = strict[0]
    assert titre.startswith("Nouvel appareil bloqué automatiquement") and "Accepter le rétablit" in message
    assert [a["label"] for a in actions] == ["Accepter"]
    # Nicolas l'accepte depuis la fiche : le drapeau « auto » tombe, l'accès revient.
    client.post(f"/api/devices/{i}/statut", json={"statut": "accepte"})
    d = client.get(f"/api/devices/{i}").get_json()
    assert (d["statut"], d["statut_auto"]) == ("accepte", False)
    assert fausse_ha.etats["switch.x_acces_internet"] == "on"


@pytest.mark.parametrize("mac,ip", [
    ("AA:BB:CC:00:00:50", "10.9.8.50"),     # MAC inconnue sur l'IP d'un nœud
    ("AA:BB:CC:00:00:FE", "10.9.8.1"),      # MAC inconnue sur la passerelle
    ("AA:BB:CC:00:00:02", "10.9.8.2"),      # MAC inconnue sur une IP fixe
    ("AA:BB:CC:00:00:66", "fe80::66"),      # IPv6 seule
])
def test_mode_strict_ne_regarde_que_la_mac(app, ajouter, strict, client, mac, ip):
    """Précision de Nicolas : aucune exemption par IP."""
    i = ajouter(mac, ip)
    _scan(app, i)
    assert client.get(f"/api/devices/{i}").get_json()["statut"] == "bloque"


@pytest.mark.parametrize("mac,ip", [
    ("AA:BB:CC:00:00:42", "10.42.1.9"),     # cluster : hors champ
    ("DE:AD:BE:EF:00:01", "10.9.8.60"),     # bail fixe de Pi-hole
])
def test_mode_strict_exemptions(app, ajouter, strict, client, mac, ip):
    app.config["LANEYES_BAUX_FIXES"] = "de-ad-be-ef-00-01=10.9.8.18, 11:22:33:44:55:66"
    i = ajouter(mac, ip)
    _scan(app, i)
    assert client.get(f"/api/devices/{i}").get_json()["statut"] == "attente"


def test_alerte_usurpation_mode_strict_ou_non(app, ajouter, fausse_ha, client, monkeypatch):
    from app import alertes
    app.config.update(NTFY_URL="http://ntfy.test", NTFY_TOKEN="tk",
                      LANEYES_BAUX_FIXES="24:5E:BE:61:9C:03=10.9.8.18")
    envois = []
    monkeypatch.setattr(alertes, "_poster", lambda *a: envois.append(a))
    ajouter("24:5E:BE:61:9C:03", "10.9.8.99", nom="NAS")                 # le titulaire du bail
    intrus = ajouter("66:66:66:66:66:66", "10.9.8.18")
    vus = [("10.9.8.18", "66:66:66:66:66:66"), ("10.9.8.99", "24:5E:BE:61:9C:03")]
    with app.app_context():
        alertes.apres_scan_rapide([], set(), vus)
        alertes.apres_scan_rapide([], set(), vus)                          # une fois par 24 h
        alertes.apres_scan_rapide([], set(), [("10.9.8.18", "24:5E:BE:61:9C:03")])   # le vrai : rien
    assert len(envois) == 1
    titre, message, _, priorite, clic, _ = envois[0]
    assert titre == "Usurpation possible de NAS" and priorite == 5
    assert "IP 10.9.8.18 (bail fixe de 24:5E:BE:61:9C:03) vue avec la MAC 66:66:66:66:66:66" in message
    assert clic is None or clic.endswith(f"/appareil/{intrus}")


def test_garde_fou_au_dela_de_cinq_nouveaux(app, ajouter, fausse_ha, strict, client):
    ids = [ajouter(f"AA:BB:CC:00:01:{k:02X}", f"10.9.8.{100 + k}") for k in range(6)]
    _scan(app, *ids)
    assert {client.get(f"/api/devices/{i}").get_json()["statut"] for i in ids} == {"attente"}
    assert strict[0][0] == "Mode strict suspendu pour ce scan" and "6 nouveaux" in strict[0][1]
    assert not [a for a in fausse_ha.appels if a[0] == "POST"]


def test_mode_strict_sans_interrupteur_puis_apparition(app, ajouter, fausse_ha, strict, client):
    from app import ha, statuts
    i = _appareil(app, ajouter)
    _scan(app, i)
    d = client.get(f"/api/devices/{i}").get_json()
    assert (d["statut"], d["statut_auto"]) == ("bloque", True)
    assert client.get(f"/api/devices/{i}/acces").get_json()["gestes"][0]["resultat"] == "entite_absente"
    fausse_ha.ajouter("AA:BB:CC:00:00:01", "switch.x_acces_internet")
    ha.vider_cache()
    with app.app_context():
        assert statuts.reappliquer() == 1
    assert fausse_ha.etats["switch.x_acces_internet"] == "off"
    assert client.get(f"/api/devices/{i}").get_json()["statut_auto"] is True      # reste « auto »


def test_interrupteur_du_mode_strict_est_une_ecriture(app, client, mot_de_passe):
    r = client.post("/api/alertes/mode-strict", json={"actif": True}, base_url=BASE, headers=ORIGINE,
                    environ_base={"REMOTE_ADDR": "192.168.42.51"})
    assert r.status_code == 401


def test_interrupteur_indisponible_n_est_jamais_dit_deja_en_place(app, ajouter, fausse_ha, client):
    """« unavailable » n'est ni ouvert ni coupé : le blocage reste en suspens, puis s'applique au retour."""
    from app import statuts
    fausse_ha.ajouter("AA:BB:CC:00:00:01", "switch.x_acces_internet", "unavailable")
    i = _appareil(app, ajouter)
    r = client.post(f"/api/devices/{i}/statut", json={"statut": "bloque"})
    assert r.get_json()["geste"]["resultat"] == "indisponible"
    assert not [a for a in fausse_ha.appels if a[0] == "POST"]
    assert client.get(f"/api/devices/{i}/acces").get_json()["reel"]["ecart"] is False
    with app.app_context():
        assert statuts.reappliquer() == 0                              # toujours indisponible : rien de consigné
    fausse_ha.etats["switch.x_acces_internet"] = "on"                  # l'appareil revient
    with app.app_context():
        assert statuts.reappliquer() == 1
        assert statuts.reappliquer() == 0
    assert fausse_ha.etats["switch.x_acces_internet"] == "off"
    gestes = client.get(f"/api/devices/{i}/acces").get_json()["gestes"]
    assert [(g["origine"], g["resultat"]) for g in gestes] == [("auto", "ok"), ("fiche", "indisponible")]


def test_accepter_un_interrupteur_indisponible_reste_non_confirme(app, ajouter, fausse_ha, client):
    fausse_ha.ajouter("AA:BB:CC:00:00:01", "switch.x_acces_internet", "unavailable")
    i = _appareil(app, ajouter)
    assert client.post(f"/api/devices/{i}/statut", json={"statut": "accepte"}).get_json()["geste"]["resultat"] \
        == "indisponible"


def test_relancer_un_blocage_jamais_applique(app, ajouter, fausse_ha, client):
    """Cas d'iphonen : vieux geste « déjà en place » alors que rien n'était coupé. Le relancer le met en suspens."""
    from app import db, statuts
    from app.models import Device, Geste
    fausse_ha.ajouter("AA:BB:CC:00:00:01", "switch.x_acces_internet", "unavailable")
    i = _appareil(app, ajouter)
    with app.app_context():
        db.session.get(Device, i).statut = "bloque"
        db.session.add(Geste(device_id=i, statut="bloque", origine="fiche", resultat="rien_a_faire", etat_ha="unavailable"))
        db.session.commit()
    r = client.post(f"/api/devices/{i}/statut", json={"statut": "bloque"})
    assert r.get_json()["geste"]["resultat"] == "indisponible"
    fausse_ha.etats["switch.x_acces_internet"] = "on"
    with app.app_context():
        assert statuts.reappliquer() == 1
    assert fausse_ha.etats["switch.x_acces_internet"] == "off"

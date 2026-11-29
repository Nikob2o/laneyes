"""V3 (28/11/2026) : alertes ntfy, surveillance, noms mDNS, ports, /metrics, présence (sans Pi-hole)."""
import json
import struct
from datetime import timedelta

import pytest

from conftest import maintenant


@pytest.fixture
def ntfy(app, monkeypatch):
    """ntfy configuré ; les envois sont capturés au lieu de partir sur le réseau."""
    from app import alertes
    app.config.update(NTFY_URL="http://ntfy.test", NTFY_TOPIC="laneyes", NTFY_TOKEN="tk_test",
                      PUBLIC_URL="https://laneyes.test")
    envois = []
    monkeypatch.setattr(alertes, "_poster", lambda titre, message, tags, priorite, clic, actions=None:
                        envois.append({"titre": titre, "message": message, "clic": clic, "actions": actions}))
    return envois


def _apres(app, nouveaux=(), vus=()):
    from app import alertes
    with app.app_context():
        return alertes.apres_scan_rapide(list(nouveaux), set(vus))


def test_nouvel_appareil_une_alerte_par_mac_et_par_24h(app, ajouter, ntfy):
    i = ajouter("AA:00:00:00:00:02", "10.9.8.2", hostname="esp32-cuisine", vendor="Espressif")
    _apres(app, [i], ["AA:00:00:00:00:02"])
    assert [e["titre"] for e in ntfy] == ["Nouvel appareil : esp32-cuisine"]
    assert "IP 10.9.8.2 · MAC AA:00:00:00:00:02 · Espressif" == ntfy[0]["message"]
    assert ntfy[0]["clic"] == f"https://laneyes.test/#/appareil/{i}"
    _apres(app, [i], ["AA:00:00:00:00:02"])           # même MAC, moins de 24 h : rien
    assert len(ntfy) == 1
    from app import db
    from app.models import Device
    with app.app_context():
        db.session.get(Device, i).alerte_nouveau_le = maintenant() - timedelta(hours=25)
        db.session.commit()
    _apres(app, [i], ["AA:00:00:00:00:02"])
    assert len(ntfy) == 2


def test_resume_au_dela_de_cinq(app, ajouter, ntfy):
    ids = [ajouter(f"AA:00:00:00:01:{k:02X}", f"10.9.8.{20 + k}") for k in range(7)]
    _apres(app, ids, [])
    assert len(ntfy) == 1 and ntfy[0]["titre"] == "7 nouveaux appareils sur le réseau"
    assert ntfy[0]["message"].count("\n") == 6


def test_jamais_d_alerte_pour_le_cluster(app, ajouter, ntfy):
    pod = ajouter("AA:00:00:00:00:42", "10.42.1.206")
    autre = ajouter("AA:00:00:00:00:43", "fe80::1")
    _apres(app, [pod, autre], [])
    assert ntfy == []


def test_surveille_absent_apres_n_scans_puis_retour(app, ajouter, ntfy, client):
    i = ajouter("AA:00:00:00:00:18", "10.9.8.18", nom="NAS")
    client.put(f"/api/devices/{i}", json={"surveille": True})
    autre = "AA:00:00:00:00:01"
    _apres(app, [], [autre])
    _apres(app, [], [autre])
    assert ntfy == []                                    # 2 absences : pas encore
    _apres(app, [], [autre])
    assert [e["titre"] for e in ntfy] == ["NAS ne répond plus"]
    _apres(app, [], [autre])
    assert len(ntfy) == 1                                # une seule alerte d'absence
    _apres(app, [], [autre, "AA:00:00:00:00:18"])
    assert ntfy[-1]["titre"] == "NAS est de retour" and "4 scans" in ntfy[-1]["message"]


def test_un_scan_aveugle_ne_compte_pas_comme_une_absence(app, ajouter, ntfy, client):
    i = ajouter("AA:00:00:00:00:18", "10.9.8.18", nom="NAS")
    client.put(f"/api/devices/{i}", json={"surveille": True})
    for _ in range(5):
        _apres(app, [], [])                              # le scan n'a vu personne : panne, pas absence
    assert ntfy == [] and client.get(f"/api/devices/{i}").get_json()["absences"] == 0


def test_silence_consigne_sans_envoyer(app, ajouter, ntfy, client):
    client.post("/api/alertes/silence", json={"actif": True})
    i = ajouter("AA:00:00:00:00:02", "10.9.8.2")
    _apres(app, [i], [])
    assert ntfy == []
    a = client.get("/api/alertes").get_json()
    assert a["silence"] and a["notifications"][0]["etat"] == "silence"
    assert client.post("/api/alertes/test").status_code == 200 and len(ntfy) == 1   # le test passe outre


def test_sans_ntfy_rien_ne_part_et_rien_ne_casse(app, ajouter, client):
    i = ajouter("AA:00:00:00:00:02", "10.9.8.2")
    _apres(app, [i], [])
    assert client.get("/api/alertes").get_json()["notifications"][0]["etat"] == "non_configure"
    assert client.post("/api/alertes/test").status_code == 503


def test_priorite_des_noms(app, ajouter, client, monkeypatch):
    from app import alertes, kube
    monkeypatch.setattr(kube, "instantane", lambda: {"disponible": False})
    d = ajouter("AA:00:00:00:00:30", "10.9.8.30", hostname="dns.lan", vendor="Apple, Inc.",
                mdns_nom="iPhone de Léa")
    v = client.get(f"/api/devices/{d}").get_json()
    assert (v["nom_affiche"], v["nom_source"]) == ("iPhone de Léa", "mdns")
    from app.models import Device
    with app.app_context():
        from app import db
        dev = db.session.get(Device, d)
        suggestions = {"10.9.8.30": {"nom": "rpi4-worker", "detail": "nœud k3s"}}
        assert alertes.nom_et_source(dev, suggestions) == ("rpi4-worker", "k3s")
        dev.mdns_nom = None
        assert alertes.nom_et_source(dev) == ("dns.lan", "dns")
        dev.hostname = None
        assert alertes.nom_et_source(dev) == ("Apple, Inc. · inconnu", "fabricant")
        dev.custom_name = "Téléphone de Léa"
        assert alertes.nom_et_source(dev, suggestions) == ("Téléphone de Léa", "main")
    # Un nom mDNS suffit : l'appareil n'est plus « à identifier ».
    assert client.get("/api/devices?a_identifier=1").get_json() == []


def test_modele_mdns_alimente_le_systeme(client, ajouter):
    i = ajouter("3A:00:00:00:00:40", "10.9.8.40", mdns_nom="Salon", mdns_modele="MacBookPro18,1")
    v = client.get(f"/api/devices/{i}").get_json()
    assert (v["systeme"], v["systeme_source"]) == ("macOS", "deduit")


def test_ports_initial_sans_alerte_puis_nouveau_port(app, ajouter, ntfy, client):
    from app import alertes, db
    from app.models import Device
    i = ajouter("AA:00:00:00:00:18", "10.9.8.18", nom="NAS")
    p22 = json.dumps([{"port": 22, "protocol": "tcp", "state": "open", "service": "ssh"}])
    p22_80 = json.dumps([{"port": 22, "protocol": "tcp", "state": "open", "service": "ssh"},
                         {"port": 80, "protocol": "tcp", "state": "open", "service": "http"}])
    with app.app_context():
        d = db.session.get(Device, i)
        assert alertes.comparer_ports(d, None, p22, maintenant()) == []          # relevé initial
        ouverts = alertes.comparer_ports(d, p22, p22_80, maintenant() + timedelta(seconds=1))
        assert ouverts == [(80, "tcp", "http")]
        alertes.alerter_ports(d, ouverts)
        alertes.comparer_ports(d, p22_80, p22, maintenant() + timedelta(seconds=2))
        db.session.commit()
    assert ntfy[-1]["titre"] == "Nouveau port ouvert sur NAS" and "80/tcp (http)" in ntfy[-1]["message"]
    h = client.get(f"/api/devices/{i}/ports").get_json()
    assert [(e["port"], e["changement"]) for e in h] == [(80, "ferme"), (80, "ouvert"), (22, "initial")]


def test_pas_d_alerte_de_ports_hors_maison(app, ajouter, ntfy):
    from app import alertes, db
    from app.models import Device
    i = ajouter("AA:00:00:00:00:44", "192.0.2.4")
    with app.app_context():
        assert alertes.alerter_ports(db.session.get(Device, i), [(80, "tcp", "http")]) is None
    assert ntfy == []


def test_metrics(client, app, ajouter):
    ajouter("AA:00:00:00:00:01", "10.9.8.1", nom="Box")
    s = ajouter("AA:00:00:00:00:18", "10.9.8.18", nom='NAS "principal"', en_ligne=False, vu_il_y_a=1)
    ajouter("AA:00:00:00:00:02", "10.9.8.2", apparu_il_y_a=0.5)
    ajouter("AA:00:00:00:00:42", "10.42.1.9")                       # cluster : jamais compté
    client.put(f"/api/devices/{s}", json={"surveille": True})
    r = client.get("/metrics")
    assert r.status_code == 200 and r.mimetype == "text/plain"
    t = r.get_data(as_text=True)
    assert 'laneyes_appareils_total{reseau="maison"} 3' in t
    assert 'laneyes_appareils_en_ligne{reseau="maison"} 2' in t
    assert "laneyes_nouveaux_24h 1" in t and "laneyes_a_identifier 1" in t
    assert 'laneyes_surveille_en_ligne{nom="NAS \\"principal\\""} 0' in t
    assert "10.9.8.1" not in t                                     # pas de label par appareil non surveillé


def test_presence_pour_home_assistant(client, ajouter):
    ajouter("AA:00:00:00:00:01", "10.9.8.1", nom="Téléphone de Léa")
    ajouter("AA:00:00:00:00:02", "10.9.8.2")                       # ni nommé ni surveillé
    s = ajouter("AA:00:00:00:00:03", "10.9.8.3", en_ligne=False, vu_il_y_a=1)
    client.put(f"/api/devices/{s}", json={"surveille": True})
    p = client.get("/api/presence").get_json()
    assert {x["mac"] for x in p} == {"AA:00:00:00:00:01", "AA:00:00:00:00:03"}
    un = client.get("/api/presence/aa-00-00-00-00-01").get_json()
    assert un["nom"] == "Téléphone de Léa" and un["en_ligne"] is True and un["vu_le"].endswith("Z")
    assert client.get("/api/presence/00:00:00:00:00:00").status_code == 404


def _nom(n):
    return b"".join(bytes([len(p.encode())]) + p.encode() for p in n.split(".")) + b"\x00"


def test_analyse_mdns_avec_compression():
    """Une réponse comme celle d'un iPhone : PTR, puis TXT _device-info, noms compressés."""
    from app.noms import T_PTR, T_TXT, analyser, resumer
    entete = struct.pack("!HHHHHH", 0x1234, 0x8400, 0, 2, 0, 0)
    q_nom = _nom("_companion-link._tcp.local")
    pos_service = len(entete)
    etiquette = "iPhone de Léa".encode()
    instance = bytes([len(etiquette)]) + etiquette + struct.pack("!H", 0xC000 | pos_service)
    ptr = q_nom + struct.pack("!HHIH", T_PTR, 1, 120, len(instance)) + instance
    txt_nom = _nom("iPhone de Léa._device-info._tcp.local")
    txt = b"".join(bytes([len(x)]) + x for x in (b"model=iPhone14,2", b"osxvers=0"))
    txt_rr = txt_nom + struct.pack("!HHIH", T_TXT, 1, 120, len(txt)) + txt
    enr = analyser(entete + ptr + txt_rr)
    assert enr[0] == {"nom": "_companion-link._tcp.local", "type": T_PTR,
                      "donnees": "iPhone de Léa._companion-link._tcp.local"}
    assert enr[1]["donnees"]["model"] == "iPhone14,2"
    r = resumer([("10.9.8.165", enr)])["10.9.8.165"]
    assert (r["nom"], r["modele"]) == ("iPhone de Léa", "iPhone14,2")
    with pytest.raises((ValueError, struct.error)):
        analyser(entete + q_nom[:5])                                   # tronqué : rejeté, pas de plantage


def test_rafraichir_les_noms_mdns(app, ajouter, monkeypatch):
    from app import db, noms
    from app.models import Device
    i = ajouter("3A:00:00:00:01:65", "10.9.8.165")
    j = ajouter("B4:00:00:00:00:13", "10.9.8.13", mdns_nom="Ancien nom")
    monkeypatch.setattr(noms, "sonder_mdns", lambda s: {"10.9.8.165": {"nom": "iPhone de Léa", "modele": "iPhone14,2"}})
    app.config.update(MDNS_SECONDES=1)
    with app.app_context():
        assert noms.rafraichir() == {"mdns": 1}
        a, b = db.session.get(Device, i), db.session.get(Device, j)
        assert (a.mdns_nom, a.mdns_modele) == ("iPhone de Léa", "iPhone14,2")
        assert b.mdns_nom == "Ancien nom"                                  # muet en mDNS : nom gardé


def test_aucune_integration_pihole():
    """Décision du 28/11 : noms par mDNS et DNS seulement."""
    import os
    racine = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for f in ("config.py", "app/noms.py", "app/alertes.py", "app/routes.py", "app/models.py"):
        texte = open(os.path.join(racine, f), encoding="utf-8").read()
        assert "PIHOLE" not in texte and "pihole_nom" not in texte, f


def test_ntfy_sans_jeton_desactive_avec_la_raison(app, ajouter, client, monkeypatch):
    from app import alertes
    envois = []
    monkeypatch.setattr(alertes, "_poster", lambda *a: envois.append(a))
    app.config.update(NTFY_URL="http://ntfy.test", NTFY_TOKEN="")
    i = ajouter("AA:00:00:00:00:02", "10.9.8.2")
    _apres(app, [i], [])
    a = client.get("/api/alertes").get_json()
    assert envois == [] and a["ntfy_configure"] is False
    assert "NTFY_TOKEN" in a["ntfy_raison"] and a["notifications"][0]["etat"] == "non_configure"
    assert client.post("/api/alertes/test").status_code == 503


# --- V3.1 (29/11) : retours de la prod -------------------------------------------------------

def test_une_ipv6_meme_globale_ne_remplace_pas_l_ipv4(app, ajouter, monkeypatch):
    """Le XPS passait sous son IPv6 globale quand son IPv4 n'était pas vue à ce scan."""
    from app import db, scanner
    from app.models import Device
    i = ajouter("9C:B6:D0:92:D9:71", "10.9.8.30", vu_il_y_a=1)
    for ipv6 in ("2a01:cb19:818d:4900:652a:e502:4d97:15bc", "fe80::1"):
        monkeypatch.setattr(scanner, "_discover_hosts", lambda cidr, ip=ipv6: [{"ip": ip, "mac": "9C:B6:D0:92:D9:71"}])
        monkeypatch.setattr(scanner, "_resolve_hostname", lambda ip: "")
        monkeypatch.setattr(scanner, "_get_mac_vendor", lambda mac: "")
        with app.app_context():
            scanner._quick_scan_impl("10.9.8.0/24")
            d = db.session.get(Device, i)
            assert d.ip_address == "10.9.8.30" and d.is_online
            assert d.last_seen > maintenant() - timedelta(minutes=1)      # vu quand même


def test_noms_mdns_nettoyes_et_faux_modele_afp_ignore():
    from app.noms import T_PTR, T_TXT, nettoyer, resumer
    assert nettoyer("rpi3-worker2 [b8:27:eb:59:94:d6]") == "rpi3-worker2"
    assert nettoyer("Fonas(AFP)") == "Fonas" and nettoyer("iPhone de Léa") == "iPhone de Léa"
    enr = [{"nom": "_workstation._tcp.local", "type": T_PTR,
            "donnees": "Fonas [24:5e:be:61:9c:03]._workstation._tcp.local"},
           {"nom": "Fonas(AFP)._device-info._tcp.local", "type": T_TXT, "donnees": {"model": "Xserve"}}]
    r = resumer([("10.9.8.18", enr)])["10.9.8.18"]
    assert r["nom"] == "Fonas" and r["modele"] is None
    # Un vrai modèle Apple reste pris.
    vrai = [{"nom": "Salon._device-info._tcp.local", "type": T_TXT, "donnees": {"model": "MacBookPro18,1"}},
            {"nom": "_companion-link._tcp.local", "type": T_PTR, "donnees": "Salon._companion-link._tcp.local"}]
    assert resumer([("10.9.8.40", vrai)])["10.9.8.40"]["modele"] == "MacBookPro18,1"


def _paquet(flags, *rr):
    return struct.pack("!HHHHHH", 0, flags, 0, len(rr), 0, 0) + b"".join(rr)


def _a(nom, ip):
    import socket
    return _nom(nom) + struct.pack("!HHIH", 1, 1, 120, 4) + socket.inet_aton(ip)


def test_attribution_des_reponses_mdns():
    from app.noms import attribuer
    rr = _a("tv-salon.local", "10.9.8.19")
    assert attribuer("10.9.8.5", _paquet(0x0000, rr)) is None          # une question : ignorée
    ip, enr = attribuer("10.9.8.5", _paquet(0x8400, rr))               # proxy de veille : l'A compte
    assert ip == "10.9.8.19" and enr[0]["donnees"] == "10.9.8.19"
    ip, _ = attribuer("10.9.8.5", _paquet(0x8400, rr, _a("autre.local", "10.9.8.20")))
    assert ip == "10.9.8.5"                                            # ambigu : l'adresse source
    assert attribuer("10.9.8.5", b"\x00\x00\x84") is None              # tronqué


def test_migration_nettoie_les_noms_et_modeles_mdns_deja_en_base(tmp_path, monkeypatch):
    """Le nœud local ne se réinterroge pas : son nom d'avant V3.1 est nettoyé une fois en base."""
    import sqlite3
    chemin = tmp_path / "prod.db"
    from config import Config
    monkeypatch.setattr(Config, "SQLALCHEMY_DATABASE_URI", f"sqlite:///{chemin}")
    from app import create_app
    create_app()                                        # base neuve, migrations passées
    con = sqlite3.connect(chemin)
    con.execute("DELETE FROM migrations WHERE nom = 'noms-mdns-nettoyes-2026-11'")
    lignes_avant = [("E4:5F:01:22:62:3C", "10.9.8.50", "rpi4-worker [e4:5f:01:22:62:3c]", None),
                    ("24:5E:BE:61:9C:03", "10.9.8.18", "Fonas", "Xserve"),
                    ("3A:00:00:00:00:40", "10.9.8.40", "Salon", "MacBookPro18,1")]
    con.executemany("INSERT INTO devices (mac_address, ip_address, mdns_nom, mdns_modele, is_online)"
                    " VALUES (?,?,?,?,1)", lignes_avant)
    con.commit()
    con.close()
    create_app()
    lignes = dict((r[0], r[1:]) for r in sqlite3.connect(chemin).execute(
        "SELECT ip_address, mdns_nom, mdns_modele FROM devices"))
    assert lignes == {"10.9.8.50": ("rpi4-worker", None), "10.9.8.18": ("Fonas", None),
                      "10.9.8.40": ("Salon", "MacBookPro18,1")}

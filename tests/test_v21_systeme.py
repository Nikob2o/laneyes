"""V2.1 (28/11/2026) : système fiable (nmap ou déduction), source affichée, IPv6 des nœuds."""
import importlib
import json
import os
import sqlite3
import sys

APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app")

# Les deux cas relevés en production le 28/11 (données de forme réelle, MAC tronquées).
IPHONE_PORTS = json.dumps([{"port": 49152, "protocol": "tcp", "state": "open", "service": "tcpwrapped", "version": ""}])
WINDOWS = "Microsoft Windows 10 - 11 (100%)"


def test_condition_de_fiabilite_nmap():
    from app.systeme import nmap_fiable
    assert nmap_fiable([{"state": "open", "portid": "22"}, {"state": "closed", "portid": "1"}])
    assert not nmap_fiable([{"state": "open", "portid": "49152"}])        # l'iPhone
    assert not nmap_fiable([])                                            # la Watch
    assert not nmap_fiable(None)


def test_deduction_par_nom_et_fabricant():
    from app.systeme import deduire
    assert deduire("Apple, Inc.", "14:35:B7:00:00:01", None, "iPhone.lan") == "iOS"
    assert deduire(None, "12:9A:5E:00:00:01", None, "Watch.lan") == "watchOS"        # MAC privée
    assert deduire("Apple, Inc.", "14:35:B7:00:00:02", "iPad de Léa", None) == "iPadOS"
    assert deduire("Apple, Inc.", "14:35:B7:00:00:03", None, "MacBook-Air.lan") == "macOS"
    assert deduire("Apple, Inc.", "14:35:B7:00:00:04", None, "Mac.lan") == "macOS"
    # Une MAC privée seule ne dit pas Apple : Android en tire aussi.
    assert deduire(None, "3A:00:00:00:00:01", None, "android-7f3a") is None
    assert deduire(None, "3A:00:00:00:00:01", None, None) is None
    # Le nom ne suffit pas sans fabricant compatible.
    assert deduire("Samsung Electronics", "B4:00:00:00:00:01", None, "Galaxy-Watch") is None
    assert deduire("Intel", "B4:00:00:00:00:02", None, "machine-a-cafe") is None


class _Hote(dict):
    def all_protocols(self):
        return [p for p in ("tcp", "udp") if p in self]


def _worker_avec(monkeypatch, hote):
    sys.path.insert(0, APP)
    try:
        worker = importlib.import_module("deep_worker")
    finally:
        sys.path.remove(APP)

    class Faux:
        def scan(self, hosts, arguments):
            pass

        def all_hosts(self):
            return ["192.168.42.165"]

        def __getitem__(self, h):
            return hote
    monkeypatch.setattr(worker.nmap, "PortScanner", Faux)
    return worker


def test_le_worker_ecarte_une_detection_peu_fiable(monkeypatch):
    hote = _Hote(addresses={"ipv4": "192.168.42.165", "mac": "14:35:B7:00:00:01"},
                 osmatch=[{"name": "Microsoft Windows 10 - 11", "accuracy": "100"}],
                 portused=[{"state": "open", "proto": "tcp", "portid": "49152"}],
                 tcp={49152: {"state": "open", "name": "tcpwrapped", "version": ""}})
    h = _worker_avec(monkeypatch, hote).scan("192.168.42.165")[0]
    assert h["os_info"] == "" and h["os_ecarte"] is True and h["ports"][0]["port"] == 49152

    hote["portused"].append({"state": "closed", "proto": "tcp", "portid": "1"})
    h = _worker_avec(monkeypatch, hote).scan("192.168.42.165")[0]
    assert h["os_info"] == "Microsoft Windows 10 - 11 (100%)" and h["os_ecarte"] is False


def test_source_affichee(client, ajouter):
    i = ajouter("14:35:b7:00:00:01", "10.9.8.165", hostname="iPhone.lan", vendor="Apple, Inc.")
    w = ajouter("12:9a:5e:00:00:01", "10.9.8.226", hostname="Watch.lan")
    n = ajouter("b4:00:00:00:00:13", "10.9.8.13", hostname="nas", vendor="Synology",
                os_info="Linux 4.15 - 5.19 (98%)",
                open_ports=json.dumps([{"port": 22, "protocol": "tcp", "state": "open", "service": "ssh"}]))
    vus = {d["id"]: d for d in client.get("/api/devices").get_json()}
    assert (vus[i]["systeme"], vus[i]["systeme_source"], vus[i]["systeme_confiance"]) == ("iOS", "deduit", None)
    assert (vus[w]["systeme"], vus[w]["systeme_source"]) == ("watchOS", "deduit")
    nas = (vus[n]["systeme"], vus[n]["systeme_source"], vus[n]["systeme_confiance"])
    assert nas == ("Linux 4.15 - 5.19", "nmap", 98)
    js = open(os.path.join(APP, "static", "app.js"), encoding="utf-8").read()
    assert "déduit du nom et du fabricant" in js and "· nmap" in js


def test_migration_efface_les_systemes_peu_fiables_une_seule_fois(tmp_path, monkeypatch):
    chemin = tmp_path / "prod.db"
    con = sqlite3.connect(chemin)
    con.executescript("""
        CREATE TABLE devices (id INTEGER PRIMARY KEY, mac_address VARCHAR(17) UNIQUE NOT NULL,
            ip_address VARCHAR(45), hostname VARCHAR(255), custom_name VARCHAR(255), vendor VARCHAR(255),
            os_info VARCHAR(255), open_ports TEXT, first_seen DATETIME, last_seen DATETIME,
            is_online BOOLEAN, notes TEXT, archived BOOLEAN NOT NULL DEFAULT 0, archived_at DATETIME);
    """)
    con.executemany("INSERT INTO devices (id, mac_address, ip_address, hostname, vendor, os_info, open_ports,"
                    " is_online)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, 1)", [
                        (1, "14:35:B7:00:00:01", "10.9.8.165", "iPhone.lan", "Apple, Inc.", WINDOWS, IPHONE_PORTS),
                        (2, "12:9A:5E:00:00:01", "10.9.8.226", "Watch.lan", None, WINDOWS, None),
                        (3, "B4:00:00:00:00:13", "10.9.8.13", "nas", "Synology", "Linux 4.15 - 5.19 (98%)",
                         json.dumps([{"port": 22, "protocol": "tcp", "state": "open", "service": "ssh"}]))])
    con.commit()
    con.close()
    from config import Config
    monkeypatch.setattr(Config, "SQLALCHEMY_DATABASE_URI", f"sqlite:///{chemin}")
    from app import create_app
    client = create_app().test_client()
    os_info = dict(sqlite3.connect(chemin).execute("SELECT id, os_info FROM devices"))
    assert os_info == {1: None, 2: None, 3: "Linux 4.15 - 5.19 (98%)"}
    vus = {d["id"]: d["systeme"] for d in client.get("/api/devices").get_json()}
    assert vus == {1: "iOS", 2: "watchOS", 3: "Linux 4.15 - 5.19"}
    # Une seule fois : un système fiable posé plus tard par nmap n'est pas effacé au redémarrage.
    con = sqlite3.connect(chemin)
    con.execute("UPDATE devices SET os_info = 'Apple iOS 17 (95%)' WHERE id = 1")
    con.commit()
    create_app()
    apres = sqlite3.connect(chemin).execute("SELECT os_info FROM devices WHERE id = 1").fetchone()[0]
    assert apres == "Apple iOS 17 (95%)"


def test_l_ipv4_d_un_noeud_passe_devant_son_fe80(app, monkeypatch):
    from app import scanner

    class NmapVide:
        def scan(self, hosts, arguments):
            pass

        def all_hosts(self):
            return []
    monkeypatch.setattr(scanner.nmap, "PortScanner", NmapVide)
    voisins = ("fe80::3340:3e97:23ed:7f8f dev eth0 lladdr e4:5f:01:22:62:3c REACHABLE\n"
               "fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:ff STALE\n"
               "10.9.8.1 dev eth0 lladdr 7c:16:89:00:00:01 REACHABLE\n")
    monkeypatch.setattr(scanner.subprocess, "check_output", lambda *a, **k: voisins)
    monkeypatch.setattr(scanner, "_get_local_info", lambda: {"ip": "10.9.8.50", "mac": "E4:5F:01:22:62:3C"})
    monkeypatch.setattr(scanner, "_sonder", lambda voisins: {v["ip"] for v in voisins})  # ils répondent
    with app.app_context():
        hotes = {h["mac"]: h["ip"] for h in scanner._discover_hosts("10.9.8.0/24")}
    assert hotes["E4:5F:01:22:62:3C"] == "10.9.8.50"           # rattachée au nœud
    assert hotes["AA:BB:CC:DD:EE:FF"] == "fe80::1"             # sans IPv4 : gardée en IPv6
    assert hotes["7C:16:89:00:00:01"] == "10.9.8.1"


def test_une_ipv6_seule_ne_compte_pas_a_identifier(client, ajouter):
    ajouter("aa:bb:cc:dd:ee:ff", "fe80::1")
    ajouter("aa:00:00:00:00:02", "10.9.8.2")
    d = {x["ip_address"]: x for x in client.get("/api/devices").get_json()}
    assert d["fe80::1"]["reseau"] == "autre"
    assert [x["ip_address"] for x in client.get("/api/devices?a_identifier=1").get_json()] == ["10.9.8.2"]
    assert client.get("/api/devices/counts").get_json()["a_identifier"] == 1

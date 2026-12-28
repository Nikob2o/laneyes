"""Un voisin gardé en mémoire par Linux n'est pas une présence : il est confirmé, ou il répond."""
import pytest

LIGNE = "10.9.8.{n} dev eth0 lladdr aa:bb:cc:00:00:{n:02d} used {c}/{c}/{c}probes 1 {etat}"


@pytest.fixture
def reseau(app, monkeypatch):
    """Voisins faux : {n: (secondes depuis la confirmation, état)}. `repond` : ceux qui répondent."""
    from app import scanner

    class Reseau:
        voisins, nmap, repond, sondes, panne = {}, [], set(), [], False

    r = Reseau()
    r.voisins, r.repond, r.sondes, r.nmap = {}, set(), [], []

    class Nmap:
        def scan(self, **k): pass
        def all_hosts(self): return [f"10.9.8.{n}" for n in r.nmap]
        def __getitem__(self, h): return {"addresses": {"ipv4": h, "mac": f"AA:BB:CC:00:00:{int(h.split('.')[-1]):02d}"}}

    def sonder(voisins):
        if r.panne:
            raise FileNotFoundError("ping")
        r.sondes += [v["ip"] for v in voisins]
        return {v["ip"] for v in voisins if int(v["ip"].split(".")[-1]) in r.repond}

    monkeypatch.setattr(scanner.nmap, "PortScanner", Nmap)
    monkeypatch.setattr(scanner, "_get_local_info", lambda: None)
    monkeypatch.setattr(scanner, "_resolve_hostname", lambda ip: "")
    monkeypatch.setattr(scanner, "_sonder", sonder)
    monkeypatch.setattr(scanner.subprocess, "check_output", lambda *a, **k: "\n".join(
        LIGNE.format(n=n, c=c, etat=e) for n, (c, e) in r.voisins.items()))

    def presents():
        with app.app_context():
            return sorted(int(h["ip"].split(".")[-1]) for h in scanner._discover_hosts("10.9.8.0/24"))
    r.presents = presents
    return r


def test_vieille_entree_sans_reponse_n_est_pas_une_presence(reseau):
    reseau.voisins = {4: (2001986, "STALE"), 5: (90000, "DELAY"), 6: (90000, "PROBE")}
    assert reseau.presents() == [] and len(reseau.sondes) == 3


def test_vieille_entree_qui_repond_est_presente(reseau):
    reseau.voisins, reseau.repond = {4: (90000, "STALE")}, {4}
    assert reseau.presents() == [4]


def test_telephone_endormi_mais_confirme_depuis_le_dernier_scan(reseau):
    reseau.voisins = {4: (300, "STALE"), 5: (5, "REACHABLE")}
    assert reseau.presents() == [4, 5] and reseau.sondes == []


def test_vu_par_nmap_pas_sonde(reseau):
    reseau.voisins, reseau.nmap = {4: (90000, "STALE")}, [4]
    assert reseau.presents() == [4] and reseau.sondes == []


def test_sonde_impossible_garde_les_voisins(reseau):
    reseau.voisins, reseau.panne = {4: (90000, "STALE")}, True
    assert reseau.presents() == [4]


def test_appareil_surveille_tombe_declenche_son_alerte(app, reseau, ajouter, monkeypatch):
    """Le vrai risque : une vieille entrée empêchait l'alerte d'absence de partir."""
    from app import alertes, db, scanner
    from app.models import Device
    i = ajouter("AA:BB:CC:00:00:04", "10.9.8.4", nom="NAS")
    with app.app_context():
        db.session.get(Device, i).surveille = True
        db.session.commit()
    parties = []
    monkeypatch.setattr(alertes, "envoyer", lambda genre, titre, *a, **k: parties.append((genre, titre)))
    reseau.nmap, reseau.voisins = [9], {4: (90000, "STALE")}
    with app.app_context():
        for _ in range(3):
            scanner.quick_scan("10.9.8.0/24")
    assert ("absent", "NAS ne répond plus") in parties


def test_lecture_de_la_table(app, monkeypatch):
    from app import scanner
    monkeypatch.setattr(scanner.subprocess, "check_output", lambda *a, **k: (
        "10.9.8.33 dev eth0 lladdr 88:a2:9e:00:00:01 ref 1 used 2396826/0/2396826probes 4 REACHABLE \n"
        "fe80::1 dev eth0 lladdr 18:86:37:00:00:02 router  ref 1 used 38/39/40probes 1 STALE \n"
        "10.9.8.6 dev eth0  used 43778/43841/43771probes 3 FAILED \n"))
    v = scanner._lire_voisins()
    assert [(x["ip"], x["dev"], x["etat"], x["confirme"]) for x in v] == [
        ("10.9.8.33", "eth0", "REACHABLE", 0), ("fe80::1", "eth0", "STALE", 39)]


def test_date_de_fiabilite_donnee_seulement_s_il_y_a_un_passe(app, client, ajouter):
    from datetime import datetime
    from app import db
    from app.models import ScanRecord
    assert client.get("/api/journal").get_json()["fiable_depuis"] is None
    i = ajouter("AA:BB:CC:00:00:04", "10.9.8.4")
    with app.app_context():
        db.session.add(ScanRecord(device_id=i, scan_type="quick", scan_time=datetime(2026, 1, 1)))
        db.session.commit()
    assert client.get("/api/journal").get_json()["fiable_depuis"].startswith("20")
    assert client.get("/api/carte").get_json()["fiable_depuis"]

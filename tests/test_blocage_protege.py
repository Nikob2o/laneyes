"""La box et les nœuds ne se bloquent pas à la demande ; un intrus à leur adresse, si."""
import ipaddress

import pytest

from app import db, kube, statuts
from app.models import Device


@pytest.fixture
def reseau(app, monkeypatch):
    app.config["LANEYES_BAUX_FIXES"] = "AA:AA:AA:00:00:51=192.168.42.51"
    monkeypatch.setattr(statuts, "maison", lambda: [ipaddress.ip_network("192.168.42.0/24")])
    monkeypatch.setattr(kube, "instantane", lambda *a: {"disponible": True, "noeuds": [{"ips": ["192.168.42.51"]}], "pods": []})
    with app.app_context():
        yield app


def _appareil(mac, ip):
    d = Device(mac_address=mac, ip_address=ip)
    db.session.add(d)
    db.session.commit()
    return d


@pytest.mark.parametrize("ip,mac", [("192.168.42.1", "AA:AA:AA:00:00:01"), ("192.168.42.51", "AA:AA:AA:00:00:51")])
def test_refus_a_la_demande_mais_pas_pour_un_intrus(reseau, ip, mac):
    vrai, intrus = _appareil(mac, ip), _appareil("BB:BB:BB:00:00:02", ip)
    for origine in ("fiche", "ntfy"):
        with pytest.raises(ValueError, match="ne se bloque pas"):
            statuts.appliquer(vrai, "bloque", origine)
    assert vrai.statut != "bloque"
    statuts.appliquer(vrai, "accepte", "fiche")
    statuts.appliquer(intrus, "bloque", "fiche")
    assert intrus.statut == "bloque"


def test_appareil_ordinaire_bloquable(reseau):
    d = _appareil("CC:CC:CC:00:00:03", "192.168.42.120")
    statuts.appliquer(d, "bloque", "fiche")
    assert d.statut == "bloque"

"""Le zoom de la carte : la page n'attend jamais une source, et dit quand l'une se tait."""
import threading
import time
from datetime import datetime, timezone

import pytest

from app import ha, kube, mesures

POD = {"metadata": {"name": "ghost-65f458b566-7q72w", "namespace": "blog", "labels": {"pod-template-hash": "65f458b566"}},
       "spec": {"nodeName": "n1", "containers": [{"name": "ghost", "resources": {"limits": {"memory": "512Mi"}}},
                                                  {"name": "aide", "resources": {"limits": {"memory": "1Gi"}}}]},
       "status": {"podIP": "10.42.0.9", "startTime": "2026-12-01T00:00:00Z",
                  "containerStatuses": [{"name": "ghost", "ready": True, "restartCount": 2}, {"name": "aide", "ready": True, "restartCount": 1}]}}
NOEUD = {"metadata": {"name": "n1"}, "spec": {"podCIDR": "10.42.0.0/24"}, "status": {"addresses": []}}


@pytest.fixture(autouse=True)
def cluster(monkeypatch):
    monkeypatch.setattr(kube, "_connexion", lambda: ("http://faux", None, None))
    monkeypatch.setattr(kube, "_get", lambda b, j, c, chemin, t: {"items": [NOEUD if "nodes" in chemin else POD]})
    kube.vider_cache()
    mesures.vider_cache()
    yield
    kube.vider_cache()
    mesures.vider_cache()


def _serie(m, v, **labels):
    return {"metric": {"m": m, **labels}, "value": [0, str(v)]}


def _attendre(client, url, etat):
    for _ in range(60):
        r = client.get(url).get_json()
        if r["etat"] == etat:
            return r
        time.sleep(0.02)
    raise AssertionError(r)


def test_noeud_repond_sans_attendre_puis_avec_les_mesures(client, monkeypatch):
    barriere = threading.Event()

    def lent(q):
        barriere.wait(3)
        return [_serie("memoire", 200.4, namespace="blog", pod=POD["metadata"]["name"]), _serie("n_cpu", 12.34, instance="n1"),
                _serie("n_memoire", "NaN", instance="n1")]
    monkeypatch.setattr(mesures, "_interroger", lent)
    debut = time.monotonic()
    r = client.get("/api/zoom/noeud/n1").get_json()
    assert time.monotonic() - debut < 1 and r["etat"] == "lecture"
    p = r["pods"][0]   # la santé vient de Kubernetes : elle est là tout de suite
    assert (p["pret"], p["redemarrages"], p["limite"], p["conteneurs"], p["memoire"]) == (True, 3, 1536, ["ghost", "aide"], None)
    assert p["site"] == "blog.home-fonta.fr"
    barriere.set()
    r = _attendre(client, "/api/zoom/noeud/n1", "direct")
    assert r["pods"][0]["memoire"] == 200 and r["noeud"] == {"cpu": 12.3}


def test_une_seule_requete_pour_tout_le_monde(client, monkeypatch):
    appels = []
    monkeypatch.setattr(mesures, "_interroger", lambda q: appels.append(q) or [])
    _attendre(client, "/api/zoom/noeud/n1", "direct")
    for _ in range(10):
        client.get("/api/zoom/noeud/n1")
    assert len(appels) == 1


def test_prometheus_muet_se_dit_et_les_pods_restent(client, monkeypatch):
    def panne(q):
        raise OSError("coupé")
    monkeypatch.setattr(mesures, "_interroger", panne)
    r = _attendre(client, "/api/zoom/noeud/n1", "muette")
    assert r["pods"][0]["redemarrages"] == 3 and r["noeud"] == {}


def test_noeud_et_port_inconnus(client):
    assert client.get("/api/zoom/noeud/rien").status_code == 404
    assert client.get("/api/zoom/port/veip0").status_code == 404


def test_la_carte_ne_lit_pas_prometheus_et_ne_grossit_pas(client, monkeypatch):
    monkeypatch.setattr(mesures, "_interroger", lambda q: pytest.fail("lu sans zoom"))
    pod = client.get("/api/carte").get_json()["cluster"]["pods"][0]
    assert "limite" not in pod and "conteneurs" not in pod


def test_limite_absente_si_un_conteneur_n_en_a_pas():
    pod = {"spec": {"containers": [{"name": "a", "resources": {"limits": {"memory": "1Gi"}}}, {"name": "b"}]}, "status": {}}
    s = kube._sante(pod)
    assert s["limite"] is None and s["pret"] is False


def test_debit_d_un_port_sur_24_h(app, client, monkeypatch):
    app.config.update(HA_URL="http://ha", HA_TOKEN="x")
    monkeypatch.setattr(ha, "_lire_registre_ws", lambda: [
        {"platform": "livebox", "entity_id": f"sensor.{s}", "unique_id": f"S_ETH0_rate_{s}"} for s in ("rx", "tx")])
    t = (datetime.now(timezone.utc).timestamp() - 600) * 1000
    monkeypatch.setattr(ha, "_commande_ws", lambda c: {"sensor.rx": [{"start": t, "mean": 10}], "sensor.tx": [{"start": t, "mean": 2.5}]})
    cases = _attendre(client, "/api/zoom/port/ETH0", "direct")["cases"]
    assert len(cases) == 96 and cases[-1] == 12.5 and cases[0] is None

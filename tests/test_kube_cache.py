"""Le cache de l'API Kubernetes ne fait jamais attendre une requête quand il a déjà une valeur."""
import threading
import time

from app import kube

BON = {"disponible": True, "noeuds": [], "pods": []}


def _perimer(secondes):
    kube._cache["quand"] -= secondes


def test_valeur_perimee_servie_sans_attendre(monkeypatch):
    kube.vider_cache()
    fini = threading.Event()
    monkeypatch.setattr(kube, "_lire", lambda t: dict(BON, pods=[1]))
    kube.instantane()

    def lent(timeout):
        time.sleep(0.5)
        fini.set()
        return dict(BON, pods=[2])

    monkeypatch.setattr(kube, "_lire", lent)
    _perimer(kube.DUREE_CACHE + 1)
    debut = time.monotonic()
    assert kube.instantane()["pods"] == [1]
    assert time.monotonic() - debut < 0.2
    assert fini.wait(2)
    time.sleep(0.05)
    assert kube.instantane()["pods"] == [2]
    kube.vider_cache()


def test_echec_en_arriere_plan_puis_trop_vieux(monkeypatch):
    kube.vider_cache()
    monkeypatch.setattr(kube, "_lire", lambda t: BON)
    kube.instantane()

    def panne(timeout):
        raise OSError("coupé")

    monkeypatch.setattr(kube, "_lire", panne)
    _perimer(kube.DUREE_CACHE + 1)
    assert kube.instantane()["disponible"]
    time.sleep(0.1)
    assert kube.instantane()["disponible"]  # l'échec n'a pas écrasé la valeur
    _perimer(kube.DUREE_MAX_PERIME)
    assert not kube.instantane()["disponible"]
    kube.vider_cache()

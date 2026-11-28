"""V2 (28/11/2026) : sous-réseaux Maison / Cluster, noms suggérés par Kubernetes, purge des pods."""
import os
import sqlite3
import stat

import pytest

from conftest import maintenant

# Une photo minimale de l'API Kubernetes, au format de /api/v1/nodes et /api/v1/pods.
NOEUDS = {"items": [
    {"metadata": {"name": "noeud-a", "labels": {"node-role.kubernetes.io/control-plane": "true"}},
     "spec": {"podCIDR": "10.42.0.0/24"},
     "status": {"addresses": [{"type": "InternalIP", "address": "10.9.8.51"},
                              {"type": "InternalIP", "address": "2a01:db8::51"},
                              {"type": "Hostname", "address": "noeud-a"}]}},
    {"metadata": {"name": "noeud-b", "labels": {}}, "spec": {"podCIDR": "10.42.1.0/24"},
     "status": {"addresses": [{"type": "InternalIP", "address": "10.9.8.50"}]}},
]}
PODS = {"items": [
    {"metadata": {"name": "ghost-65f458b566-7q72w", "namespace": "blog",
                  "labels": {"pod-template-hash": "65f458b566"}},
     "spec": {"nodeName": "noeud-b"}, "status": {"podIP": "10.42.1.206"}},
    {"metadata": {"name": "loki-canary-ndlrf", "namespace": "loki", "labels": {}},
     "spec": {"nodeName": "noeud-a"}, "status": {"podIP": "10.42.0.12"}},
    {"metadata": {"name": "pihole-77bf8cf65-kt8dc", "namespace": "pihole",
                  "labels": {"pod-template-hash": "77bf8cf65"}},
     "spec": {"nodeName": "noeud-b", "hostNetwork": True}, "status": {"podIP": "10.9.8.50"}},
]}


@pytest.fixture
def api_k8s(monkeypatch):
    """L'application parle à une « API Kubernetes » simulée (aucun réseau)."""
    from app import kube
    kube.vider_cache()
    monkeypatch.setenv("KUBE_API_URL", "http://k8s.invalide")
    reponses = {"/api/v1/nodes": NOEUDS, "/api/v1/pods?fieldSelector=status.phase%3DRunning": PODS}
    monkeypatch.setattr(kube, "_get", lambda base, jeton, ctx, chemin, timeout: reponses[chemin])
    yield
    kube.vider_cache()


@pytest.fixture
def sans_k8s(monkeypatch):
    from app import kube
    kube.vider_cache()
    for v in ("KUBE_API_URL", "KUBERNETES_SERVICE_HOST"):
        monkeypatch.delenv(v, raising=False)
    yield
    kube.vider_cache()


def test_classer():
    from app.reseaux import classer
    assert classer("10.9.8.18") == "maison"          # NETWORK_CIDR des tests : 10.9.8.0/24
    assert classer("10.42.1.206") == "cluster" and classer("10.42.3.0") == "cluster"
    assert classer("10.43.0.10") == "cluster"
    assert classer("fe80::1%eth0") == "autre" and classer("192.0.2.1") == "autre"
    assert classer(None) == "autre" and classer("n'importe quoi") == "autre"


def test_le_scanner_n_enregistre_plus_le_cluster(app, monkeypatch):
    from app import scanner
    from app.models import Device
    vus = [{"ip": "10.9.8.1", "mac": "AA:00:00:00:00:01"},
           {"ip": "10.42.1.206", "mac": "AA:00:00:00:00:02"},     # pod
           {"ip": "10.42.3.0", "mac": "AA:00:00:00:00:03"}]       # tunnel Flannel
    monkeypatch.setattr(scanner, "_discover_hosts", lambda cidr: vus)
    monkeypatch.setattr(scanner, "_resolve_hostname", lambda ip: "")
    monkeypatch.setattr(scanner, "_get_mac_vendor", lambda mac: "")
    with app.app_context():
        r = scanner.quick_scan("10.9.8.0/24")
        assert r["hosts_found"] == 1 and r["cluster_ignored"] == 2
        assert [d.ip_address for d in Device.query.all()] == ["10.9.8.1"]
        from app.models import ScanEvent
        assert "2 cluster address(es) skipped" in ScanEvent.query.one().message


def test_les_pods_d_avant_la_v2_ne_s_affichent_plus(client, ajouter, sans_k8s):
    ajouter("aa:00:00:00:00:01", "10.9.8.1", nom="Box")
    ajouter("aa:00:00:00:00:02", "10.42.1.206")                              # pod en ligne
    ajouter("aa:00:00:00:00:03", "10.42.2.9", en_ligne=False, vu_il_y_a=20)  # pod « fantôme »
    ajouter("aa:00:00:00:00:04", None)                                        # IP inconnue : gardé
    c = client.get("/api/devices/counts").get_json()
    assert (c["total"], c["a_identifier"], c["fantomes"]) == (2, 1, 0)
    macs = {d["mac_address"] for d in client.get("/api/devices").get_json()}
    assert macs == {"aa:00:00:00:00:01", "aa:00:00:00:00:04"}
    s = client.get("/api/dashboard").get_json()["stats"]
    assert (s["online"], s["total_devices"], s["ghosts"]) == (2, 2, 0)


def test_nom_suggere_par_kubernetes_sans_toucher_au_nom_donne(client, app, ajouter, api_k8s):
    noeud = ajouter("aa:00:00:00:00:51", "10.9.8.51")
    worker = ajouter("aa:00:00:00:00:50", "10.9.8.50", nom="Mon worker")
    inconnu = ajouter("aa:00:00:00:00:77", "10.9.8.77")
    d = client.get(f"/api/devices/{noeud}").get_json()
    assert d["nom_suggere"] == "noeud-a" and d["custom_name"] is None and d["reseau"] == "maison"
    assert d["nom_suggere_detail"] == "nœud k3s · control-plane"
    w = client.get(f"/api/devices/{worker}").get_json()
    assert w["custom_name"] == "Mon worker" and w["nom_suggere"] == "noeud-b"
    assert w["nom_suggere_detail"] == "nœud k3s · pihole (réseau hôte)"
    # Un nœud nommé par Kubernetes n'est pas « à identifier » ; l'inconnu, si.
    ids = [x["id"] for x in client.get("/api/devices?a_identifier=1").get_json()]
    assert ids == [inconnu]
    assert client.get("/api/devices/counts").get_json()["a_identifier"] == 1
    # La recherche retrouve un nœud par son nom suggéré.
    assert [x["id"] for x in client.get("/api/devices?q=noeud-a").get_json()] == [noeud]
    # Rien n'a été écrit en base.
    from app import db
    from app.models import Device
    with app.app_context():
        assert db.session.get(Device, noeud).custom_name is None


def test_vue_cluster_en_direct(client, api_k8s, monkeypatch):
    monkeypatch.setenv("NODE_NAME", "noeud-b")
    c = client.get("/api/cluster").get_json()
    assert c["disponible"] and c["noeud_local"] == "noeud-b" and c["cidrs"][0] == "10.42.0.0/16"
    # Le pod en réseau hôte n'est pas dans le réseau du cluster.
    assert [(p["app"], p["suffixe"], p["noeud"]) for p in c["pods"]] == [
        ("loki-canary", "ndlrf", "noeud-a"), ("ghost", "65f458b566-7q72w", "noeud-b")]
    noeuds = {n["nom"]: n for n in c["noeuds"]}
    assert noeuds["noeud-a"]["tunnel"] == "10.42.0.0" and noeuds["noeud-a"]["pods"] == 1
    assert noeuds["noeud-b"]["ici"] and not noeuds["noeud-a"]["ici"]
    assert client.get("/api/devices/counts").get_json()["cluster_pods"] == 2


def test_cluster_indisponible_le_reste_fonctionne(client, ajouter, sans_k8s):
    ajouter("aa:00:00:00:00:01", "10.9.8.1")
    c = client.get("/api/cluster").get_json()
    assert c["disponible"] is False and "compte de service" in c["raison"]
    assert client.get("/api/devices/counts").get_json()["cluster_pods"] is None
    assert len(client.get("/api/devices").get_json()) == 1
    assert client.get("/api/dashboard").status_code == 200


def test_api_kubernetes_en_erreur(client, monkeypatch):
    from app import kube
    kube.vider_cache()
    monkeypatch.setenv("KUBE_API_URL", "http://k8s.invalide")

    def refus(*a, **k):
        raise PermissionError("403 Forbidden")
    monkeypatch.setattr(kube, "_get", refus)
    c = client.get("/api/cluster").get_json()
    assert c["disponible"] is False and "PermissionError" in c["raison"]
    assert client.get("/api/devices").status_code == 200
    kube.vider_cache()


def test_client_kubernetes_leger():
    """Pas de paquet kubernetes : deux appels REST et le jeton du compte de service."""
    racine = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assert "kubernetes" not in open(os.path.join(racine, "requirements.txt")).read()


def test_purge_du_cluster(app, ajouter, tmp_path, capsys):
    from app import purge_cluster
    from config import Config
    ajouter("aa:00:00:00:00:01", "10.9.8.1", jours_vus=(0, 1))
    for i in range(3):
        ajouter(f"aa:00:00:00:01:0{i}", f"10.42.1.{i + 10}", en_ligne=False, vu_il_y_a=20, jours_vus=(20,),
                archived=True, archived_at=maintenant())
    base = Config.SQLALCHEMY_DATABASE_URI[len("sqlite:///"):]

    assert purge_cluster.main([]) == 0                         # à blanc : rien ne bouge
    sortie = capsys.readouterr().out
    assert "Avant : 4 appareils, dont 3 dans le réseau du cluster (3 archivés)" in sortie
    assert "Rien n'est supprimé" in sortie
    assert sqlite3.connect(base).execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 4

    assert purge_cluster.main(["--confirmer"]) == 0
    sortie = capsys.readouterr().out
    assert "Après : 1 appareils, dont 0 dans le réseau du cluster ; 3 supprimés." in sortie
    con = sqlite3.connect(base)
    assert con.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 1
    assert con.execute("SELECT COUNT(*) FROM scan_records").fetchone()[0] == 2   # ceux de 10.9.8.1
    sauvegardes = [f for f in os.listdir(tmp_path) if f.startswith("laneyes-avant-purge-")]
    assert len(sauvegardes) == 1
    chemin = tmp_path / sauvegardes[0]
    assert stat.S_IMODE(os.stat(chemin).st_mode) == 0o600
    assert sqlite3.connect(chemin).execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 4


def test_un_daemonset_present_partout_ne_nomme_aucun_noeud():
    from app.kube import noms_suggeres
    donnees = {"disponible": True,
               "noeuds": [{"nom": "a", "ips": ["10.9.8.1"], "control_plane": False},
                          {"nom": "b", "ips": ["10.9.8.2"], "control_plane": False}],
               "pods": [{"app": "node-exporter", "noeud": "a", "reseau_hote": True},
                        {"app": "node-exporter", "noeud": "b", "reseau_hote": True},
                        {"app": "pihole", "noeud": "b", "reseau_hote": True}]}
    s = noms_suggeres(donnees)
    assert s["10.9.8.1"]["detail"] == "nœud k3s"
    assert s["10.9.8.2"]["detail"] == "nœud k3s · pihole (réseau hôte)"

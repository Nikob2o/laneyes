"""Lecture seule de l'API Kubernetes : pods et nœuds, par deux appels REST.

Pas de paquet `kubernetes` (plusieurs dizaines de Mo en mémoire sur un nœud à 1,8 Go) : le
jeton du compte de service, le certificat du cluster et urllib suffisent. Le compte de service
n'a que get/list/watch sur pods et nodes (chart helm-charts/laneyes).

Hors cluster, ou sans compte de service : `instantane()` répond {"disponible": False, ...} et
le reste de l'application fonctionne.
"""
import ipaddress
import json
import logging
import os
import re
import ssl
import threading
import time
import urllib.request

logger = logging.getLogger(__name__)

DOSSIER_SA = "/var/run/secrets/kubernetes.io/serviceaccount"
DUREE_CACHE = 60       # secondes : la page Cluster et les noms suggérés ne relancent pas l'API à chaque clic
DUREE_CACHE_ECHEC = 30

_verrou = threading.Lock()
_cache = {"quand": 0.0, "valeur": None}


def _connexion():
    """(url de base, jeton, contexte TLS) ou None si l'API n'est pas joignable d'ici."""
    url = os.environ.get("KUBE_API_URL")
    if not url:
        hote, port = os.environ.get("KUBERNETES_SERVICE_HOST"), os.environ.get("KUBERNETES_SERVICE_PORT")
        if not hote:
            return None
        url = f"https://{hote}:{port or 443}"
    jeton = os.environ.get("KUBE_TOKEN")
    chemin_jeton = os.path.join(DOSSIER_SA, "token")
    if jeton is None and os.path.exists(chemin_jeton):
        with open(chemin_jeton) as f:
            jeton = f.read().strip()
    contexte = None
    if url.startswith("https://"):
        ca = os.path.join(DOSSIER_SA, "ca.crt")
        contexte = ssl.create_default_context(cafile=ca if os.path.exists(ca) else None)
    return url.rstrip("/"), jeton, contexte


def _get(base, jeton, contexte, chemin, timeout):
    req = urllib.request.Request(base + chemin, headers={"Accept": "application/json"})
    if jeton:
        req.add_header("Authorization", f"Bearer {jeton}")
    with urllib.request.urlopen(req, timeout=timeout, context=contexte) as r:
        return json.load(r)


def _nom_app(pod: dict) -> tuple[str, str]:
    """(nom lisible, suffixe généré) : « ghost » + « 65f458b566-7q72w »."""
    nom = pod["metadata"]["name"]
    labels = pod["metadata"].get("labels") or {}
    hash_modele = labels.get("pod-template-hash")
    if hash_modele and f"-{hash_modele}-" in nom:
        base, _, reste = nom.partition(f"-{hash_modele}-")
        return base, f"{hash_modele}-{reste}"
    m = re.match(r"^(.*)-([a-z0-9]{5})$", nom)  # DaemonSet, Job : un suffixe de 5 caractères
    if m and not labels.get("statefulset.kubernetes.io/pod-name"):
        return m.group(1), m.group(2)
    return nom, ""


def _lire(timeout: float) -> dict:
    connexion = _connexion()
    if connexion is None:
        return {"disponible": False, "raison": "Pas d'accès à l'API Kubernetes depuis ce processus "
                                               "(aucun compte de service monté)."}
    base, jeton, contexte = connexion
    noeuds_bruts = _get(base, jeton, contexte, "/api/v1/nodes", timeout)
    pods_bruts = _get(base, jeton, contexte, "/api/v1/pods?fieldSelector=status.phase%3DRunning", timeout)

    noeuds = []
    for n in noeuds_bruts.get("items", []):
        adresses = [a["address"] for a in n["status"].get("addresses", []) if a.get("type") == "InternalIP"]
        cidr = n["spec"].get("podCIDR")
        tunnel = None
        if cidr:
            try:
                tunnel = str(ipaddress.ip_network(cidr, strict=False).network_address)
            except ValueError:
                pass
        noeuds.append({"nom": n["metadata"]["name"], "ips": adresses, "pod_cidr": cidr, "tunnel": tunnel,
                       "control_plane": "node-role.kubernetes.io/control-plane" in (n["metadata"].get("labels") or {})})

    pods = []
    for p in pods_bruts.get("items", []):
        app, suffixe = _nom_app(p)
        pods.append({
            "nom": p["metadata"]["name"], "app": app, "suffixe": suffixe,
            "namespace": p["metadata"]["namespace"],
            "ip": p["status"].get("podIP"), "noeud": p["spec"].get("nodeName"),
            "reseau_hote": bool(p["spec"].get("hostNetwork")),
        })
    pods.sort(key=lambda x: (x["noeud"] or "", x["namespace"], x["app"]))
    noeuds.sort(key=lambda x: x["nom"])
    return {"disponible": True, "noeuds": noeuds, "pods": pods}


def instantane(timeout: float = 5.0) -> dict:
    """Nœuds et pods en cours, mis en cache une minute (30 s après un échec)."""
    with _verrou:
        valeur, quand = _cache["valeur"], _cache["quand"]
        duree = DUREE_CACHE if valeur and valeur.get("disponible") else DUREE_CACHE_ECHEC
        if valeur is not None and time.monotonic() - quand < duree:
            return valeur
        try:
            valeur = _lire(timeout)
        except Exception as e:  # réseau, droits (403), JSON : la vue Cluster dit « indisponible »
            logger.warning("API Kubernetes injoignable : %s", e)
            valeur = {"disponible": False, "raison": f"API Kubernetes injoignable ({type(e).__name__})."}
        _cache.update(valeur=valeur, quand=time.monotonic())
        return valeur


def vider_cache():
    with _verrou:
        _cache.update(valeur=None, quand=0.0)


def noms_suggeres(donnees: dict) -> dict:
    """IP d'un nœud -> {"nom": nœud, "detail": "nœud k3s · Pi-hole, laneyes (réseau hôte)"}."""
    if not donnees.get("disponible"):
        return {}
    hote_par_noeud = {}
    for p in donnees["pods"]:
        if p["reseau_hote"] and p["noeud"]:
            hote_par_noeud.setdefault(p["noeud"], []).append(p["app"])
    # Un DaemonSet présent sur tous les nœuds (node-exporter) ne distingue aucun nœud : on le tait.
    noeuds = {n["nom"] for n in donnees["noeuds"]}
    partout = set()
    if len(noeuds) > 1:
        toutes = {a for apps in hote_par_noeud.values() for a in apps}
        partout = {a for a in toutes if all(a in hote_par_noeud.get(n, []) for n in noeuds)}
    out = {}
    for n in donnees["noeuds"]:
        role = "nœud k3s · control-plane" if n["control_plane"] else "nœud k3s"
        apps = sorted(set(hote_par_noeud.get(n["nom"], [])) - partout)
        detail = f"{role} · {', '.join(apps)} (réseau hôte)" if apps else role
        for ip in n["ips"]:
            out[ip] = {"nom": n["nom"], "detail": detail}
    return out

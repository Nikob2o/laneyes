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
# Au-delà, une valeur périmée n'est plus servie : on attend l'API, et on dit « indisponible » si
# elle ne répond pas.
DUREE_MAX_PERIME = 600

_verrou = threading.Lock()
_cache = {"quand": 0.0, "valeur": None, "essai": 0.0, "en_cours": False, "generation": 0}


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


_UNITES = {"Ki": 2 ** 10, "Mi": 2 ** 20, "Gi": 2 ** 30, "k": 1e3, "M": 1e6, "G": 1e9, "": 1}


def _mio(quantite) -> float | None:
    m = re.match(r"^(\d+(?:\.\d+)?)(Ki|Mi|Gi|k|M|G|)$", str(quantite or ""))
    return float(m.group(1)) * _UNITES[m.group(2)] / 2 ** 20 if m else None


def _sante(pod: dict) -> dict:
    """Pour le zoom : prêt, redémarrages, ancienneté, conteneurs, limite de mémoire (Mio, tous conteneurs)."""
    etats = pod["status"].get("containerStatuses") or []
    limites = [_mio(((c.get("resources") or {}).get("limits") or {}).get("memory")) for c in pod["spec"].get("containers") or []]
    return {"pret": bool(etats) and all(c.get("ready") for c in etats),
            "redemarrages": sum(c.get("restartCount", 0) for c in etats),
            "depuis": pod["status"].get("startTime"),
            "conteneurs": [c["name"] for c in etats],
            "limite": round(sum(limites)) if limites and None not in limites else None}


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
            **_sante(p),
        })
    pods.sort(key=lambda x: (x["noeud"] or "", x["namespace"], x["app"]))
    noeuds.sort(key=lambda x: x["nom"])
    return {"disponible": True, "noeuds": noeuds, "pods": pods}


def _lire_sans_erreur(timeout: float) -> dict:
    try:
        return _lire(timeout)
    except Exception as e:  # réseau, droits (403), JSON : la vue Cluster dit « indisponible »
        logger.warning("API Kubernetes injoignable : %s", e)
        return {"disponible": False, "raison": f"API Kubernetes injoignable ({type(e).__name__})."}


def _rafraichir(timeout: float, generation: int):
    """Relit l'API hors requête. Un échec laisse la valeur précédente en place."""
    valeur = _lire_sans_erreur(timeout)
    with _verrou:
        if generation != _cache["generation"]:
            return  # cache vidé entre-temps
        _cache["en_cours"] = False
        if valeur.get("disponible"):
            _cache.update(valeur=valeur, quand=time.monotonic())


def instantane(timeout: float = 5.0) -> dict:
    """Nœuds et pods en cours, mis en cache une minute (30 s après un échec).

    Une valeur périmée est rendue tout de suite et relue en arrière-plan : quand le nœud de
    contrôle est chargé, l'API met plusieurs secondes, et aucune page ne doit les attendre
    (mesuré le 27/12/2026 : /api/devices à 3,4 s cache expiré, 0,3 s sinon)."""
    with _verrou:
        valeur, maintenant = _cache["valeur"], time.monotonic()
        if valeur is not None:
            age = maintenant - _cache["quand"]
            disponible = valeur.get("disponible")
            if age < (DUREE_CACHE if disponible else DUREE_CACHE_ECHEC):
                return valeur
            if disponible and age < DUREE_MAX_PERIME:
                if not _cache["en_cours"] and maintenant - _cache["essai"] >= DUREE_CACHE_ECHEC:
                    _cache.update(en_cours=True, essai=maintenant)
                    threading.Thread(target=_rafraichir, args=(timeout, _cache["generation"]),
                                     daemon=True).start()
                return valeur
        valeur = _lire_sans_erreur(timeout)
        _cache.update(valeur=valeur, quand=time.monotonic())
        return valeur


def vider_cache():
    with _verrou:
        _cache.update(valeur=None, quand=0.0, essai=0.0, en_cours=False, generation=_cache["generation"] + 1)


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

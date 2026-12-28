"""Ce que montre le zoom de la carte (V7) : CPU et mémoire (Prometheus), débit des ports (Home Assistant).

Lu seulement quand quelqu'un zoome. La page n'attend jamais : chaque lecture rend la dernière valeur
connue avec son « etat » (direct, lecture, muette) et la relit en arrière-plan. Une seule requête
Prometheus pour tout le cluster : 21 Ko, environ 20 ms depuis le pod (28/12/2026).
"""
import json
import logging
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from flask import current_app

from app import ha, liaisons

logger = logging.getLogger(__name__)

DUREE_CACHE = 60          # Prometheus relève toutes les 60 s : relire plus vite n'apprend rien
DUREE_MAX_PERIME = 300    # au-delà, une mesure « en direct » serait fausse
ATTENTE_ECHEC = 15
DUREE_CACHE_DEBITS = 300  # statistiques de Home Assistant : une valeur toutes les 5 min
CASES = 96                # 24 h par quart d'heure

# La température manque tant que Prometheus ne garde pas node_thermal_zone_temp : elle n'apparaît alors pas.
REQUETE = " or ".join(f'label_replace({expr},"m","{nom}","","")' for nom, expr in {
    "memoire": 'sum by(namespace,pod)(container_memory_working_set_bytes{container!="",image!=""})/1048576',
    "cpu": '1000*sum by(namespace,pod)(rate(container_cpu_usage_seconds_total{container!="",image!=""}[5m]))',
    "n_memoire": "100*(1-node_memory_MemAvailable_bytes/node_memory_MemTotal_bytes)",
    "n_cpu": '100*(1-avg by(instance)(rate(node_cpu_seconds_total{mode="idle"}[5m])))',
    "n_demarre_s": "time()-node_boot_time_seconds",
    "n_temperature": "max by(instance)(node_thermal_zone_temp)",
}.items())

# Le site d'une application, tenu à la main : (espace, application) -> hôte.
SITES = {
    ("argocd", "argocd-server"): "argo.home-fonta.fr",
    ("arnrc", "arnrc-gateway"): "arnrc.home-fonta.fr",
    ("blog", "ghost"): "blog.home-fonta.fr",
    ("home-fonta", "famille-fonta"): "famille.home-fonta.fr",
    ("home-fonta", "home-fonta-homefonta"): "home-fonta.fr",
    ("homeassistant", "homeassistant"): "ha.home-fonta.fr",
    ("laneyes", "laneyes"): "laneyes.home-fonta.fr",
    ("manga", "kavita"): "manga.home-fonta.fr",
    ("manga", "suwayomi"): "scan.home-fonta.fr",
    ("media", "overseerr"): "overseerr.home-fonta.fr",
    ("media", "radarr"): "radarr.home-fonta.fr",
    ("media", "sonarr"): "sonarr.home-fonta.fr",
    ("media", "sonarr-anime"): "sonarr-anime.home-fonta.fr",
    ("monitoring", "monitoring-grafana"): "grafana.home-fonta.fr",
    ("passbolt", "passbolt"): "passbolt.home-fonta.fr",
    ("pihole", "pihole"): "pihole.home-fonta.fr",
    ("veille", "ntfy"): "ntfy.home-fonta.fr",
    ("veille", "veille"): "premier-rang.home-fonta.fr",
}

_JAMAIS = float("-inf")
_verrou = threading.Lock()
_cache = {}


def vider_cache():
    with _verrou:
        _cache.clear()


def _instantane(cle, lire, duree):
    """(etat, valeur) sans jamais attendre ; une seule relecture à la fois par clé."""
    app = current_app._get_current_object()

    def relire(case):
        valeur, erreur = None, None
        with app.app_context():
            try:
                valeur = lire()
            except Exception as e:  # réseau, jeton, JSON : le zoom dit « muette », il ne casse pas
                erreur = type(e).__name__
                logger.warning("Mesures du zoom illisibles (%s) : %s", cle, e)
        with _verrou:
            case.update(en_cours=False, erreur=erreur)
            if erreur is None:
                case.update(valeur=valeur, quand=time.monotonic())

    with _verrou:
        case = _cache.setdefault(cle, {"valeur": None, "quand": _JAMAIS, "essai": _JAMAIS, "en_cours": False, "erreur": None})
        maintenant = time.monotonic()
        age = maintenant - case["quand"]
        if age >= duree and not case["en_cours"] and maintenant - case["essai"] >= ATTENTE_ECHEC:
            if maintenant - case["essai"] >= DUREE_MAX_PERIME:
                case["erreur"] = None   # une vieille panne ne dit plus rien
            case.update(en_cours=True, essai=maintenant)
            threading.Thread(target=relire, args=(case,), daemon=True).start()
        if case["valeur"] is not None and age < max(DUREE_MAX_PERIME, 2 * duree):
            return "direct", case["valeur"]
        return ("muette" if case["erreur"] else "lecture"), None


def _interroger(requete: str) -> list[dict]:
    req = urllib.request.Request(current_app.config["PROMETHEUS_URL"].rstrip("/") + "/api/v1/query",
                                 data=urllib.parse.urlencode({"query": requete}).encode())
    with urllib.request.urlopen(req, timeout=8) as r:
        return json.load(r)["data"]["result"]


def _lire_cluster() -> dict:
    pods, noeuds = {}, {}
    for serie in _interroger(REQUETE):
        m, valeur = serie["metric"], float(serie["value"][1])
        if valeur != valeur:  # NaN
            continue
        if m["m"].startswith("n_"):
            noeuds.setdefault(m.get("instance"), {})[m["m"][2:]] = round(valeur, 1)
        else:
            pods.setdefault((m.get("namespace"), m.get("pod")), {})[m["m"]] = round(valeur)
    return {"pods": pods, "noeuds": noeuds}


def cluster(nom: str, donnees: dict) -> dict | None:
    """Un nœud, ses pods et leurs mesures. L'état des pods vient de Kubernetes, déjà lu pour la carte."""
    if not donnees.get("disponible") or nom not in {n["nom"] for n in donnees["noeuds"]}:
        return None
    etat, v = _instantane("cluster", _lire_cluster, DUREE_CACHE)
    v = v or {"pods": {}, "noeuds": {}}
    pods = [{**{c: p.get(c) for c in ("nom", "namespace", "pret", "redemarrages", "depuis", "limite", "conteneurs")},
             "site": SITES.get((p["namespace"], p["app"])),
             **{"memoire": None, "cpu": None, **v["pods"].get((p["namespace"], p["nom"]), {})}}
            for p in donnees["pods"] if p["noeud"] == nom]
    return {"etat": etat, "noeud": v["noeuds"].get(nom, {}), "pods": pods}


def _lire_debits(port: str) -> dict:
    """{"cases": [Mb/s ou null] × 96, la plus récente en dernier}, montant et descendant additionnés."""
    entites = [e for e, (p, _) in liaisons.correspondance(ha._lire_registre_ws())["debits"].items() if p == port]
    if not entites:
        return {"cases": []}
    maintenant = datetime.now(timezone.utc)
    debut = maintenant - timedelta(hours=24)
    stats = ha._commande_ws({"type": "recorder/statistics_during_period", "start_time": debut.isoformat(),
                             "statistic_ids": entites, "period": "5minute", "types": ["mean"],
                             "units": {"data_rate": "Mbit/s"}}) or {}
    cases = [None] * CASES
    for e in entites:
        sommes = [[0.0, 0] for _ in cases]
        for point in stats.get(e, []):
            i = int((point["start"] / 1000 - debut.timestamp()) // 900)
            if 0 <= i < CASES and point.get("mean") is not None:
                sommes[i][0] += point["mean"]
                sommes[i][1] += 1
        for i, (somme, n) in enumerate(sommes):
            if n:
                cases[i] = round((cases[i] or 0) + somme / n, 2)
    return {"cases": cases}


def debits(port: str) -> dict:
    if not ha.configure():
        return {"etat": "non_configure", "cases": []}
    etat, v = _instantane(f"port {port}", lambda: _lire_debits(port), DUREE_CACHE_DEBITS)
    return {"etat": etat, **(v or {"cases": []})}

"""Liaisons et débits vus par la Livebox (V6), lus dans Home Assistant, en lecture seule.

- device_tracker de l'intégration livebox : unique_id = la MAC ; attributs interface_name (ETH0…,
  vap5g0priv0), frequency_band, signal_quality. Une entité désactivée, absente ou « not_home »
  ne dit rien : la liaison est inconnue, on ne dessine rien de plus.
- capteurs de débit : unique_id « <série>_ETH0_rate_rx », WAN = veip0. C'est le débit du PORT,
  moyenné par la box sur 30 s, pas celui d'un appareil. Les débits Wi-Fi sont ignorés : relevés
  à 0 alors qu'un appareil était connecté (27/12/2026).

La page n'attend jamais Home Assistant : `instantane()` rend la dernière valeur connue et la
relit en arrière-plan, y compris au tout premier appel (état « chargement »).
"""
import json
import logging
import re
import threading
import time

from flask import current_app

from app import db, ha
from app.models import Reglage

logger = logging.getLogger(__name__)

DUREE_CACHE = 30          # la box moyenne ses débits sur 30 s : relire plus vite n'apprend rien
DUREE_MAX_PERIME = 300    # au-delà, un débit « en direct » serait faux : on relit avant de montrer
DUREE_CORRESPONDANCE = 3600

_MAC = re.compile(r"^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$")
_DEBIT = re.compile(r"_(ETH\d|veip0)_rate_(rx|tx)$")
_ETAT_WAN = re.compile(r"_connectivity$")
_FACTEURS = {"bit/s": 1e-6, "kbit/s": 1e-3, "Mbit/s": 1.0, "Gbit/s": 1e3}

_JAMAIS = float("-inf")
_verrou = threading.Lock()
_cache = {}


def vider_cache():
    with _verrou:
        generation = _cache.get("generation", 0) + 1
        _cache.clear()
        _cache.update(valeur=None, quand=_JAMAIS, essai=_JAMAIS, en_cours=False, erreur=None,
                      cartes=None, cartes_le=_JAMAIS, generation=generation)


vider_cache()


def correspondance(registre: list[dict]) -> dict:
    """entity_id utiles : {"trackers": {entity_id: MAC}, "debits": {entity_id: (port, sens)}, "wan"}."""
    trackers, debits, wan, desactives = {}, {}, None, 0
    for e in registre:
        if e.get("platform") != "livebox":
            continue
        entite, unique = str(e.get("entity_id") or ""), str(e.get("unique_id") or "")
        if entite.startswith("device_tracker.") and _MAC.match(unique.upper()):
            if e.get("disabled_by"):
                desactives += 1
            else:
                trackers[entite] = unique.upper()
        elif e.get("disabled_by"):
            continue
        elif entite.startswith("sensor.") and (m := _DEBIT.search(unique)):
            debits[entite] = (m.group(1), m.group(2))
        elif entite.startswith("binary_sensor.") and _ETAT_WAN.search(unique):
            wan = entite
    return {"trackers": trackers, "debits": debits, "wan": wan, "desactives": desactives}


def _nombre(etat: dict) -> float | None:
    try:
        facteur = _FACTEURS[(etat.get("attributes") or {}).get("unit_of_measurement")]
        valeur = float(etat["state"]) * facteur
    except (KeyError, TypeError, ValueError):
        return None
    return round(valeur, 3) if 0 <= valeur < float("inf") else None


def construire(cartes: dict, etats: list[dict]) -> dict:
    """{"liaisons": {MAC: …}, "ports": {"ETH0": {"rx", "tx"}}, "internet": {…}}, débits en Mbit/s."""
    par_id = {e.get("entity_id"): e for e in etats}
    liaisons = {}
    for entite, mac in cartes["trackers"].items():
        e = par_id.get(entite) or {}
        a = e.get("attributes") or {}
        if e.get("state") != "home" or a.get("restored") or not a.get("interface_name"):
            continue
        liaisons[mac] = {"interface": a["interface_name"], "bande": a.get("frequency_band") or None,
                         "signal": a.get("signal_quality") or None}
    ports = {}
    for entite, (port, sens) in cartes["debits"].items():
        ports.setdefault(port, {"rx": None, "tx": None})[sens] = _nombre(par_id.get(entite) or {})
    internet = ports.pop("veip0", {"rx": None, "tx": None})
    lien = (par_id.get(cartes["wan"]) or {}).get("state")
    internet["lien"] = {"on": True, "off": False}.get(lien)
    return {"liaisons": liaisons, "ports": ports, "internet": internet, "trackers_desactives": cartes["desactives"]}


CLE_PLACES = "dernieres_interfaces"


def places() -> dict:
    """{MAC: dernière interface connue}, gardé en base. Sert seulement à PLACER l'appareil sur la
    carte : il ne change pas de côté quand Home Assistant se tait. Ce n'est pas une liaison."""
    r = db.session.get(Reglage, CLE_PLACES)
    try:
        return dict(json.loads(r.valeur)) if r and r.valeur else {}
    except ValueError:
        return {}


def _retenir_places(liaisons: dict):
    """N'écrit en base que si une interface a changé."""
    connues = places()
    neuves = {**connues, **{mac: v["interface"] for mac, v in liaisons.items()}}
    if neuves != connues:
        db.session.merge(Reglage(cle=CLE_PLACES, valeur=json.dumps(neuves)))
        db.session.commit()


def _relire(app, generation):
    with app.app_context():
        valeur, erreur, cartes, relues = None, None, None, False
        try:
            maintenant = time.monotonic()
            with _verrou:
                cartes, age = _cache["cartes"], maintenant - _cache["cartes_le"]
            if cartes is None or age > DUREE_CORRESPONDANCE:
                cartes, relues = correspondance(ha._lire_registre_ws()), True
            valeur = construire(cartes, ha._requete("GET", "/api/states") or [])
            _retenir_places(valeur["liaisons"])
        except Exception as e:  # réseau, jeton, JSON : la carte dit « muette », elle ne casse pas
            erreur = type(e).__name__
            logger.warning("Liaisons de la Livebox illisibles : %s", e)
    with _verrou:
        if generation != _cache["generation"]:
            return
        _cache.update(en_cours=False, erreur=erreur)
        if relues:
            _cache.update(cartes=cartes, cartes_le=time.monotonic())
        if valeur is not None:
            _cache.update(valeur=valeur, quand=time.monotonic())


VIDE = {"liaisons": {}, "ports": {}, "internet": {"rx": None, "tx": None, "lien": None}, "trackers_desactives": 0}


def instantane() -> dict:
    """Dernier relevé + « etat » : direct, chargement, muette ou non_configure. Ne bloque jamais."""
    if not ha.configure():
        return {**VIDE, "etat": "non_configure", "age": None}
    app = current_app._get_current_object()
    with _verrou:
        maintenant = time.monotonic()
        age = maintenant - _cache["quand"]
        if age >= DUREE_CACHE and not _cache["en_cours"] and maintenant - _cache["essai"] >= DUREE_CACHE:
            # Personne n'a ouvert la page depuis longtemps : une vieille erreur ne dit plus rien.
            if maintenant - _cache["essai"] >= DUREE_MAX_PERIME:
                _cache["erreur"] = None
            _cache.update(en_cours=True, essai=maintenant)
            threading.Thread(target=_relire, args=(app, _cache["generation"]), daemon=True).start()
        if _cache["valeur"] is not None and age < DUREE_MAX_PERIME:
            return {**_cache["valeur"], "etat": "direct", "age": int(age)}
        # « muette » seulement si une relecture récente a échoué ; un relevé trop vieux se recharge.
        return {**VIDE, "etat": "muette" if _cache["erreur"] else "chargement", "age": None}

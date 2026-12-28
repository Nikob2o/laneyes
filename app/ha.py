"""Home Assistant (V4) : interrupteurs « accès Internet » de l'intégration livebox 3.0.0.

Ce que dit le code de l'intégration (Cyr-ius/hass-livebox-component, tag 3.0.0) :
- unique_id de l'interrupteur = « <numéro de série de la box>_<Key>_wan_access », la Key étant
  la MAC de l'appareil ; l'entity_id, lui, dérive du NOM de l'appareil et change avec lui ;
- un interrupteur n'existe que pour un appareil que la box a vu actif, et pour un appareil filaire
  seulement si l'option « lan_tracking » est activée ;
- état « on » = accès Internet ouvert, « off » = coupé (contrôle parental ToD de la box).

Le lien MAC -> entity_id se lit dans le registre des entités (WebSocket
config/entity_registry/list : pas besoin d'être administrateur, contrairement à /api/template).
État et gestes passent par l'API REST (/api/states, /api/services/switch/turn_on|off).
"""
import json
import logging
import re
import threading
import time
import urllib.request

from flask import current_app

logger = logging.getLogger(__name__)

_UNIQUE_ID = re.compile(r"_([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})_wan_access$")
DUREE_REGISTRE = 3600       # relu toutes les heures
DELAI_SI_ABSENT = 300       # et au plus toutes les 5 min quand une MAC est introuvable

_verrou = threading.Lock()
# « Jamais » et non 0 : time.monotonic() part du démarrage de la machine. À 0, une table vide
# passait pour fraîche pendant la première heure d'un nœud redémarré (blocages non appliqués).
_JAMAIS = float("-inf")
_registre = {"quand": _JAMAIS, "table": {}, "dernier_essai": _JAMAIS}


class HAIndisponible(Exception):
    pass


def configure() -> bool:
    cfg = current_app.config
    return bool(cfg.get("HA_URL") and cfg.get("HA_TOKEN"))


def _base():
    return current_app.config["HA_URL"].rstrip("/")


def _requete(methode, chemin, corps=None):
    req = urllib.request.Request(_base() + chemin, method=methode,
                                 data=json.dumps(corps).encode() if corps is not None else None,
                                 headers={"Authorization": f"Bearer {current_app.config['HA_TOKEN']}",
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            texte = r.read()
    except Exception as e:
        raise HAIndisponible(f"{type(e).__name__}: {e}") from e
    return json.loads(texte) if texte else None


def _commande_ws(commande: dict):
    """Une connexion WebSocket courte : authentification, une commande de lecture, fermeture."""
    import websocket  # importé ici : pas chargé quand HA n'est pas configuré

    url = re.sub(r"^http", "ws", _base()) + "/api/websocket"
    ws = websocket.create_connection(url, timeout=10)
    try:
        if json.loads(ws.recv()).get("type") != "auth_required":
            raise HAIndisponible("réponse inattendue à l'ouverture")
        ws.send(json.dumps({"type": "auth", "access_token": current_app.config["HA_TOKEN"]}))
        if json.loads(ws.recv()).get("type") != "auth_ok":
            raise HAIndisponible("jeton refusé par Home Assistant")
        ws.send(json.dumps({"id": 1, **commande}))
        while True:
            msg = json.loads(ws.recv())
            if msg.get("id") == 1:
                if not msg.get("success"):
                    raise HAIndisponible(f"{commande['type']} refusé : {msg.get('error')}")
                return msg.get("result")
    finally:
        ws.close()


def _lire_registre_ws() -> list[dict]:
    return _commande_ws({"type": "config/entity_registry/list"}) or []


def table_depuis_registre(entites: list[dict]) -> dict:
    """{MAC en majuscules: entity_id} des interrupteurs « accès Internet » de livebox."""
    table = {}
    for e in entites:
        if e.get("platform") != "livebox" or not str(e.get("entity_id", "")).startswith("switch."):
            continue
        m = _UNIQUE_ID.search(e.get("unique_id") or "")
        if m and not e.get("disabled_by"):
            table[m.group(1).upper()] = e["entity_id"]
    return table


def entites(forcer=False) -> dict:
    """Table MAC -> entity_id, en cache une heure ; `forcer` la relit (au plus toutes les 5 min)."""
    with _verrou:
        maintenant = time.monotonic()
        perime = maintenant - _registre["quand"] > DUREE_REGISTRE
        if perime or (forcer and maintenant - _registre["dernier_essai"] > DELAI_SI_ABSENT):
            _registre["dernier_essai"] = maintenant
            try:
                _registre["table"] = table_depuis_registre(_lire_registre_ws())
                _registre["quand"] = maintenant
            except Exception as e:
                logger.warning("Registre de Home Assistant illisible : %s", e)
                if perime and not _registre["table"]:
                    raise HAIndisponible(str(e)) from e
        return dict(_registre["table"])


def vider_cache():
    with _verrou:
        _registre.update(quand=_JAMAIS, table={}, dernier_essai=_JAMAIS)


def entite_de(mac: str) -> str | None:
    mac = (mac or "").upper()
    table = entites()
    if mac not in table:
        table = entites(forcer=True)
    return table.get(mac)


def etat(entity_id: str) -> str | None:
    """« on » (accès ouvert), « off » (coupé), « unavailable »… ou None si l'entité n'existe pas."""
    try:
        return (_requete("GET", f"/api/states/{entity_id}") or {}).get("state")
    except HAIndisponible as e:
        if "404" in str(e):
            return None
        raise


def basculer(entity_id: str, acces: bool) -> str | None:
    """turn_on (accès ouvert) ou turn_off (coupé), puis relit l'état."""
    service = "turn_on" if acces else "turn_off"
    _requete("POST", f"/api/services/switch/{service}", {"entity_id": entity_id})
    return etat(entity_id)

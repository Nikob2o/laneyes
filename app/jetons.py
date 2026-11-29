"""Jetons des boutons Accepter / Bloquer des notifications ntfy (V4).

Le bouton part du téléphone (action ntfy de type http) vers https://laneyes.../api/actions,
derrière l'ingress restreint au LAN et à Tailscale. Le jeton voyage dans l'en-tête
Authorization (pas dans l'URL : la ligne de requête finit dans les journaux).

Jeton = base64url(charge) + "." + base64url(HMAC-SHA256(clé, charge)), où la charge porte le
geste, l'appareil (id et MAC), l'expiration (24 h) et un nonce. Il ne vaut que pour SON geste sur
SON appareil, et une seule fois (nonce consommé en base).
"""
import base64
import hashlib
import hmac
import json
import secrets
import time

from flask import current_app

from app import db
from app.models import JetonUtilise

DUREE = 24 * 3600
GESTES = ("accepte", "bloque")


def _b64(octets: bytes) -> str:
    return base64.urlsafe_b64encode(octets).rstrip(b"=").decode()


def _deb64(texte: str) -> bytes:
    return base64.urlsafe_b64decode(texte + "=" * (-len(texte) % 4))


def _cle() -> bytes:
    cle = current_app.config.get("LANEYES_ACTIONS_KEY") or ""
    if len(cle) < 32:
        raise RuntimeError("LANEYES_ACTIONS_KEY absente ou trop courte (32 caractères au moins)")
    return cle.encode()


def actif() -> bool:
    return len(current_app.config.get("LANEYES_ACTIONS_KEY") or "") >= 32


def creer(geste: str, device_id: int, mac: str, maintenant: float | None = None) -> str:
    assert geste in GESTES
    charge = json.dumps({"g": geste, "d": device_id, "m": mac.upper(),
                         "e": int((maintenant or time.time()) + DUREE), "n": secrets.token_hex(12)},
                        separators=(",", ":")).encode()
    signature = hmac.new(_cle(), charge, hashlib.sha256).digest()
    return f"{_b64(charge)}.{_b64(signature)}"


def verifier_et_consommer(jeton: str, maintenant: float | None = None) -> dict | None:
    """La charge si le jeton est authentique, non expiré et jamais servi ; sinon None.
    Aucune raison n'est donnée à l'appelant (le refus est consigné par la route)."""
    try:
        charge_b64, signature_b64 = jeton.split(".", 1)
        charge = _deb64(charge_b64)
        attendue = hmac.new(_cle(), charge, hashlib.sha256).digest()
        if not hmac.compare_digest(attendue, _deb64(signature_b64)):
            return None
        donnees = json.loads(charge)
    except (ValueError, RuntimeError, TypeError):
        return None
    if donnees.get("g") not in GESTES or donnees.get("e", 0) < (maintenant or time.time()):
        return None
    nonce = str(donnees.get("n", ""))
    if not nonce or db.session.get(JetonUtilise, nonce) is not None:
        return None
    db.session.add(JetonUtilise(nonce=nonce))
    db.session.commit()
    return donnees

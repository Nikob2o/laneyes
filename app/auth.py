"""Authentification des écritures (V4, recommandation d'ops du 29/11).

Le chemin réseau ne prouve rien : tout pod du cluster arrive masqué derrière l'IP de son nœud
(MASQUERADE de flannel), et l'ingress ne dit que « passé par l'ingress ». Les écritures exigent
donc une session ouverte par un mot de passe (LANEYES_MOT_DE_PASSE, scellé), plus :
- cookie de session HttpOnly, Secure, SameSite=Strict, 12 h ;
- anti-CSRF : une requête de navigateur doit venir du site lui-même (Origin, sinon Sec-Fetch-Site) ;
- au plus 5 essais de connexion par 15 min et par adresse ; comparaisons en temps constant.
La lecture, /api/presence et /metrics restent ouverts (derrière la liste blanche de l'ingress).

Sans LANEYES_MOT_DE_PASSE : écritures refusées, sauf en boucle locale (tests, poste de dev).
"""
import hashlib
import hmac
import threading
import time
from urllib.parse import urlparse

from flask import current_app, request, session

ESSAIS, FENETRE = 5, 15 * 60
_essais = {}
_verrou = threading.Lock()


# Valeurs connues (défaut de l'ancien code, valeur en service jusqu'au patch 19) : jamais acceptées.
CLES_CONNUES = {"laneyes-dev-key", "change-me-in-production", "changeme", "secret"}


def raison_ecritures_fermees(cfg) -> str | None:
    """Pourquoi les écritures sont fermées, ou None si mot de passe et clé de session sont là."""
    cle = cfg.get("SECRET_KEY") or ""
    if not cle or cle in CLES_CONNUES or len(cle) < 32:
        return "SECRET_KEY absente, connue ou trop courte (32 caractères au moins, Secret laneyes-auth)."
    if not cfg.get("LANEYES_MOT_DE_PASSE"):
        return "LANEYES_MOT_DE_PASSE absente (Secret laneyes-auth)."
    return None


def configure() -> bool:
    return raison_ecritures_fermees(current_app.config) is None


def connecte() -> bool:
    return configure() and session.get("auth") is True


def _empreinte(texte: str) -> bytes:
    return hashlib.sha256(texte.encode("utf-8")).digest()


def mot_de_passe_valide(propose: str) -> bool:
    attendu = current_app.config.get("LANEYES_MOT_DE_PASSE") or ""
    # Empreintes de même longueur : compare_digest ne trahit pas la longueur du mot de passe.
    return bool(attendu) and hmac.compare_digest(_empreinte(propose or ""), _empreinte(attendu))


def trop_d_essais(adresse: str) -> bool:
    maintenant = time.monotonic()
    with _verrou:
        recents = [t for t in _essais.get(adresse, []) if maintenant - t < FENETRE]
        _essais[adresse] = recents
        return len(recents) >= ESSAIS


def noter_echec(adresse: str):
    with _verrou:
        _essais.setdefault(adresse, []).append(time.monotonic())


def effacer_echecs(adresse: str):
    with _verrou:
        _essais.pop(adresse, None)


def meme_origine() -> bool:
    """Anti-CSRF. Un navigateur envoie Origin sur un POST, PUT ou DELETE : il doit désigner ce
    site. Sans Origin, Sec-Fetch-Site doit valoir same-origin (ou none : saisie directe).
    Sans aucun des deux, ce n'est pas un navigateur : pas de CSRF possible, la session suffit."""
    origine = request.headers.get("Origin")
    if origine:
        return urlparse(origine).netloc == request.host
    site = request.headers.get("Sec-Fetch-Site")
    return site in (None, "same-origin", "none")


def ecriture_locale_permise() -> bool:
    """Tests et poste de dev : LANEYES_ECRITURE_LOCALE=1 et requête en boucle locale."""
    return bool(current_app.config.get("LANEYES_ECRITURE_LOCALE")) and \
        (request.remote_addr or "") in ("127.0.0.1", "::1")

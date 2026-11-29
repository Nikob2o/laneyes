"""Statut des appareils (V4) : en attente, accepté, bloqué.

- « attente » ne bloque rien : l'appareil est seulement signalé ;
- « bloque » coupe l'accès Internet par l'interrupteur livebox de Home Assistant (turn_off) ;
- « accepte » (ou un retour en attente) le rétablit (turn_on) s'il était coupé.
Le statut voulu est enregistré même si Home Assistant ne peut pas appliquer le geste (pas
configuré, entité absente, panne) : il le sera quand l'entité apparaîtra (`reappliquer`).
Chaque geste est consigné (table gestes).
"""
import logging
from datetime import datetime, timezone

from app import db, ha
from app.models import Device, Geste
from app.reseaux import classer

logger = logging.getLogger(__name__)
STATUTS = ("attente", "accepte", "bloque")


def _maintenant():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def appliquer(device: Device, statut: str, origine: str, client: str | None = None) -> Geste:
    """Enregistre le statut voulu, puis tente de l'appliquer dans Home Assistant."""
    if statut not in STATUTS:
        raise ValueError(statut)
    if classer(device.ip_address) != "maison" and statut == "bloque":
        raise ValueError("seul un appareil du réseau Maison peut être bloqué")
    device.statut, device.statut_le = statut, _maintenant()
    if origine == "strict":
        device.statut_auto = True
    elif origine in ("fiche", "ntfy"):
        device.statut_auto = False  # un geste d'une personne remplace le blocage automatique
    resultat, etat_ha, detail = "rien_a_faire", None, None
    if not ha.configure():
        resultat, detail = "sans_ha", "Home Assistant n'est pas configuré (HA_URL, HA_TOKEN)"
    else:
        try:
            entite = ha.entite_de(device.mac_address)
            if entite is None:
                resultat = "entite_absente"
                detail = ("La Livebox ne présente pas encore d'interrupteur pour cette MAC "
                          "(appareil pas encore vu actif, filaire sans lan_tracking, ou MAC aléatoire)")
            else:
                etat_ha = ha.etat(entite)
                acces_voulu = statut != "bloque"
                if (etat_ha == "on") != acces_voulu:
                    etat_ha = ha.basculer(entite, acces_voulu)
                    resultat = "ok" if (etat_ha == "on") == acces_voulu else "echec"
                    if resultat == "echec":
                        detail = f"État relu dans Home Assistant : {etat_ha}"
                detail = detail or entite
        except ha.HAIndisponible as e:
            resultat, detail = "echec", str(e)[:255]
    geste = Geste(device_id=device.id, statut=statut, origine=origine, client=client,
                  resultat=resultat, etat_ha=etat_ha, detail=detail, quand=_maintenant())
    db.session.add(geste)
    db.session.commit()
    logger.info("Geste %s sur %s (%s) : %s", statut, device.mac_address, origine, resultat)
    return geste


def reappliquer() -> int:
    """Après un scan : un blocage resté en suspens (pas d'interrupteur, ou HA pas encore
    configuré) est appliqué quand l'interrupteur apparaît, une fois (origine « auto »).
    Un accès rouvert à la main dans Home Assistant n'est PAS recoupé : l'écart s'affiche."""
    if not ha.configure():
        return 0
    try:
        table = ha.entites()
    except ha.HAIndisponible:
        return 0
    n = 0
    for d in Device.query.filter(Device.statut == "bloque").all():
        if (d.mac_address or "").upper() not in table:
            continue
        dernier = Geste.query.filter_by(device_id=d.id).order_by(Geste.quand.desc(), Geste.id.desc()).first()
        if dernier is not None and dernier.statut == "bloque" and dernier.resultat in ("entite_absente", "sans_ha"):
            appliquer(d, "bloque", "auto")
            n += 1
    return n


def etat_reel(device: Device) -> dict:
    """Ce que dit Home Assistant maintenant : {"entite", "etat", "ecart", "raison"}."""
    if not ha.configure():
        return {"entite": None, "etat": None, "ecart": False, "raison": "Home Assistant non configuré"}
    try:
        entite = ha.entite_de(device.mac_address)
        if entite is None:
            # Pas un écart : HA ne dit rien. Le blocage est en suspens (appliqué à l'apparition).
            return {"entite": None, "etat": None, "ecart": False, "en_suspens": device.statut == "bloque",
                    "raison": "Pas d'interrupteur Livebox pour cette MAC"}
        etat_ha = ha.etat(entite)
    except ha.HAIndisponible as e:
        return {"entite": None, "etat": None, "ecart": False, "raison": f"Home Assistant injoignable ({e})"[:200]}
    ecart = (device.statut == "bloque") != (etat_ha == "off") if etat_ha in ("on", "off") else False
    return {"entite": entite, "etat": etat_ha, "ecart": ecart, "raison": None}


# --- V4.1 : mode strict ------------------------------------------------------------------------

def mode_strict() -> bool:
    from app.models import Reglage
    r = db.session.get(Reglage, "mode_strict")
    return bool(r and r.valeur == "1")


def regler_mode_strict(actif: bool):
    from app.models import Reglage
    r = db.session.get(Reglage, "mode_strict") or Reglage(cle="mode_strict")
    r.valeur = "1" if actif else "0"
    db.session.add(r)
    db.session.commit()


def macs_exclues() -> set:
    from flask import current_app
    brut = current_app.config.get("LANEYES_STRICT_EXCLURE") or ""
    return {m.strip().upper().replace("-", ":") for m in brut.split(",") if m.strip()}


def passerelles() -> set:
    """La .1 du réseau Maison, et la passerelle par défaut quand elle se lit (ip route)."""
    import ipaddress
    import subprocess

    from app.reseaux import maison
    out = {str(r.network_address + 1) for r in maison() if r.num_addresses > 2}
    try:
        route = subprocess.check_output(["ip", "route", "show", "default"], text=True, timeout=3).split()
        if "via" in route:
            out.add(str(ipaddress.ip_address(route[route.index("via") + 1])))
    except Exception:
        pass
    return out


def exclusion_strict(device: Device, suggestions: dict) -> str | None:
    """Pourquoi cet appareil n'est jamais auto-bloqué, ou None."""
    if classer(device.ip_address) != "maison":
        return "hors du réseau Maison (cluster, IPv6 seule)"
    if device.ip_address in suggestions:
        return "nœud k3s"
    if device.ip_address in passerelles():
        return "passerelle"
    if (device.mac_address or "").upper() in macs_exclues():
        return "bail fixe (liste d'exclusion)"
    return None

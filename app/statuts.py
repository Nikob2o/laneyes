"""Statut des appareils (V4) : en attente, accepté, bloqué.

- « attente » ne bloque rien : l'appareil est seulement signalé ;
- « bloque » coupe l'accès Internet par l'interrupteur livebox de Home Assistant (turn_off) ;
- « accepte » (ou un retour en attente) le rétablit (turn_on) s'il était coupé.
Le statut voulu est enregistré même si Home Assistant ne peut pas appliquer le geste (pas
configuré, entité absente, panne) : il le sera quand l'entité apparaîtra (`reappliquer`).
Chaque geste est consigné (table gestes).
"""
import ipaddress
import logging
import re
from datetime import datetime, timezone

from app import db, ha, kube
from app.models import Device, Geste
from app.reseaux import classer, maison

logger = logging.getLogger(__name__)
STATUTS = ("attente", "accepte", "bloque")


def _maintenant():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def protection(device: Device) -> str | None:
    """Pourquoi cette machine ne se bloque pas à la demande, ou None : la box et les nœuds du
    cluster, à qui couper Internet arrêterait images, certificats et accès à distance.

    Elle se reconnaît à sa MAC, jamais à sa seule IP : un intrus qui prend leur adresse reste
    bloquable. C'est la MAC du bail fixe quand il y en a un, sinon la première fiche connue à
    cette adresse."""
    ip = device.ip_address
    reseau = maison()
    if reseau and ip == str(reseau[0].network_address + 1):
        role = "la box du réseau"
    else:
        noeuds = kube.instantane().get("noeuds", [])
        if not any(ip in n["ips"] for n in noeuds):
            return None
        role = "un nœud du cluster"
    bail = next((mac for mac, adresse in baux_fixes().items() if adresse == ip), None)
    if bail is None:
        premiere = Device.query.filter_by(ip_address=ip).order_by(Device.first_seen, Device.id).first()
        bail = (premiere.mac_address if premiere else "").upper()
    return f"{role} ne se bloque pas" if (device.mac_address or "").upper() == bail else None


def appliquer(device: Device, statut: str, origine: str, client: str | None = None) -> Geste:
    """Enregistre le statut voulu, puis tente de l'appliquer dans Home Assistant."""
    if statut not in STATUTS:
        raise ValueError(statut)
    if classer(device.ip_address) == "cluster" and statut == "bloque":
        # Un appareil se reconnaît à sa MAC : une IPv6 seule se bloque aussi. Pas le cluster.
        raise ValueError("un pod du cluster ne se bloque pas")
    # Le mode strict n'est pas concerné : il ne vise que des MAC jamais vues (décision du 29/11).
    if statut == "bloque" and origine != "strict" and (raison := protection(device)):
        raise ValueError(raison)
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
                voulu = "off" if statut == "bloque" else "on"
                if etat_ha not in ("on", "off"):
                    # « unavailable » : la Livebox ne voit plus l'appareil. Ni ouvert ni coupé : on ne sait
                    # pas, donc jamais « déjà en place ». `reappliquer` reprendra au retour de l'interrupteur.
                    resultat, detail = "indisponible", f"Interrupteur indisponible dans Home Assistant ({etat_ha})"
                elif etat_ha != voulu:
                    etat_ha = ha.basculer(entite, voulu == "on")
                    resultat = "ok" if etat_ha == voulu else "echec"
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
        if dernier is None or dernier.statut != "bloque":
            continue
        if dernier.resultat == "indisponible":
            try:  # tant que l'interrupteur n'est pas revenu, ne rien consigner à chaque scan
                if ha.etat(table[d.mac_address.upper()]) not in ("on", "off"):
                    continue
            except ha.HAIndisponible:
                continue
        if dernier.resultat in ("entite_absente", "sans_ha", "indisponible"):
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


def baux_fixes() -> dict:
    """{MAC: IP ou None} depuis LANEYES_BAUX_FIXES (« MAC=IP » ou « MAC »)."""
    from flask import current_app
    out = {}
    for morceau in (current_app.config.get("LANEYES_BAUX_FIXES") or "").split(","):
        mac, _, ip = morceau.strip().partition("=")
        mac = mac.strip().upper().replace("-", ":")
        if re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", mac):
            out[mac] = ip.strip() or None
    return out


def exclusion_strict(device: Device) -> str | None:
    """Pourquoi ce NOUVEL appareil n'est pas bloqué d'office, ou None. Précision de Nicolas
    (29/11) : un appareil se reconnaît à sa MAC, jamais à son IP. Une MAC inconnue qui prend une
    IP fixe, celle d'un nœud ou de la passerelle est bloquée comme les autres."""
    if classer(device.ip_address) == "cluster":
        return "pod du cluster"
    if (device.mac_address or "").upper() in baux_fixes():
        return "bail fixe de Pi-hole"
    return None


def usurpations(vus: list[tuple[str, str]]) -> list[tuple[str, str, str]]:
    """(IP, MAC vue, MAC du bail) pour chaque IP de bail fixe qui répond avec une autre MAC."""
    par_ip = {ip: mac for mac, ip in baux_fixes().items() if ip}
    return [(ip, mac.upper(), par_ip[ip]) for ip, mac in vus
            if ip in par_ip and mac and mac.upper() != par_ip[ip]]

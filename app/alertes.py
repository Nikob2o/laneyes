"""Alertes ntfy (V3, 28/11/2026) : nouvel appareil, appareil surveillé absent ou revenu, nouveau
port ouvert. Tout passe par `envoyer`, qui consigne chaque alerte (table notifications) même
quand elle n'est pas partie : silence global, ntfy non configuré, ou échec réseau.

Un échec d'envoi ne fait jamais échouer un scan.
"""
import json
import logging
import urllib.request
from datetime import datetime, timedelta, timezone

from flask import current_app
from sqlalchemy import func

from app import db
from app.models import Device, Notification, PortEvent, Reglage
from app.reseaux import classer

logger = logging.getLogger(__name__)


def _maintenant():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# --- Réglages ---------------------------------------------------------------

def silence() -> bool:
    r = db.session.get(Reglage, "silence")
    return bool(r and r.valeur == "1")


def regler_silence(actif: bool):
    r = db.session.get(Reglage, "silence") or Reglage(cle="silence")
    r.valeur = "1" if actif else "0"
    db.session.add(r)
    db.session.commit()


# --- Envoi ------------------------------------------------------------------

def _lien(device_id):
    base = current_app.config.get("PUBLIC_URL") or ""
    return f"{base.rstrip('/')}/#/appareil/{device_id}" if base and device_id else None


def _actions(device_id):
    """Boutons Accepter / Bloquer (V4), si la clé des jetons et l'adresse publique sont posées.
    Bloquer n'est proposé que si Home Assistant est configuré."""
    from app import ha, jetons
    base = (current_app.config.get("PUBLIC_URL") or "").rstrip("/")
    if not device_id or not base or not jetons.actif():
        return []
    device = db.session.get(Device, device_id)
    if device is None or classer(device.ip_address) != "maison":
        return []
    from app import statuts
    # Déjà bloqué (mode strict), box ou nœud : Accepter seul.
    peut_bloquer = ha.configure() and device.statut != "bloque" and not statuts.protection(device)
    gestes = [("accepte", "Accepter")] + ([("bloque", "Bloquer")] if peut_bloquer else [])
    return [{"action": "http", "label": libelle, "url": f"{base}/api/actions", "method": "POST",
             "headers": {"Authorization": "Bearer " + jetons.creer(geste, device.id, device.mac_address)},
             "clear": True} for geste, libelle in gestes]


def _poster(titre, message, tags, priorite, clic, actions=None):
    """POST JSON vers ntfy : le JSON garde les accents intacts (les en-têtes HTTP, non)."""
    cfg = current_app.config
    corps = {"topic": cfg["NTFY_TOPIC"], "title": titre, "message": message, "tags": tags, "priority": priorite}
    if clic:
        corps["click"] = clic
    if actions:
        corps["actions"] = actions
    req = urllib.request.Request(cfg["NTFY_URL"].rstrip("/"), data=json.dumps(corps).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    if cfg.get("NTFY_TOKEN"):
        req.add_header("Authorization", f"Bearer {cfg['NTFY_TOKEN']}")
    with urllib.request.urlopen(req, timeout=5) as r:
        r.read()


def etat_ntfy() -> tuple[bool, str | None]:
    """(prêt, raison si non prêt). Le compte ntfy est à créer côté ops : sans jeton, rien ne part."""
    cfg = current_app.config
    if not cfg.get("NTFY_URL"):
        return False, "Alertes désactivées : NTFY_URL n'est pas définie."
    if not cfg.get("NTFY_TOKEN"):
        return False, "Alertes désactivées : pas de jeton ntfy (NTFY_TOKEN), le compte n'est pas encore créé."
    return True, None


def envoyer(genre, titre, message, device_id=None, tags=(), priorite=3, forcer=False) -> Notification:
    """Envoie (ou retient) une alerte et la consigne. `forcer` passe outre le silence (test)."""
    if not etat_ntfy()[0]:
        etat = "non_configure"
    elif silence() and not forcer:
        etat = "silence"
    else:
        try:
            # Étiquettes en clair : ntfy change les codes connus (warning, new…) en emojis, que
            # l'interface de Laneyes n'emploie plus.
            _poster(titre, message, ["laneyes", genre, *tags], priorite, _lien(device_id),
                    _actions(device_id) if genre == "nouveau" else None)
            etat = "envoyee"
        except Exception as e:
            logger.warning("ntfy injoignable : %s", e)
            etat = "echec"
    n = Notification(genre=genre, titre=titre, message=message, device_id=device_id, etat=etat,
                     envoyee_le=_maintenant())
    db.session.add(n)
    db.session.commit()
    return n


# --- Noms (priorité V3) -----------------------------------------------------

def nom_et_source(device, suggestions=None) -> tuple[str, str]:
    """Nom affiché et sa source, dans l'ordre : nom donné, nœud k3s, mDNS, hostname DNS,
    fabricant. Source : main, k3s, mdns, dns, fabricant, aucun."""
    s = (suggestions or {}).get(device.ip_address)
    if device.custom_name:
        return device.custom_name, "main"
    if s:
        return s["nom"], "k3s"
    if device.mdns_nom:
        return device.mdns_nom, "mdns"
    if device.hostname:
        return device.hostname, "dns"
    if device.vendor:
        return f"{device.vendor} · inconnu", "fabricant"
    return "Appareil inconnu", "aucun"


# --- Après un scan rapide ---------------------------------------------------

def apres_scan_rapide(nouveaux_ids: list[int], macs_vus: set[str], vus: list | None = None) -> list[Notification]:
    """Alertes du scan : nouveaux appareils de la maison (anti-rafale), surveillés absents ou
    revenus. Le cluster n'est jamais concerné (il n'est pas enregistré, et filtré par sécurité)."""
    cfg = current_app.config
    envoyees = []
    maintenant = _maintenant()

    # 0. Mode strict (V4.1) : un nouvel appareil de la maison est bloqué d'office, sauf exclusions,
    # et sauf scan aberrant (plus de STRICT_SUSPENDU_AU_DELA nouveaux d'un coup).
    bloques_auto = set()
    nouveaux = Device.query.filter(Device.id.in_(nouveaux_ids)).all() if nouveaux_ids else []
    from app import statuts
    if statuts.mode_strict() and nouveaux:
        concernes = [d for d in nouveaux if statuts.exclusion_strict(d) is None]
        if len(concernes) > cfg.get("STRICT_SUSPENDU_AU_DELA", 5):
            envoyees.append(envoyer("strict", "Mode strict suspendu pour ce scan",
                                    f"{len(concernes)} nouveaux appareils d'un coup (box changée, scan aberrant ?) : "
                                    "aucun n'a été bloqué, ils restent en attente."))
        else:
            for d in concernes:
                statuts.appliquer(d, "bloque", "strict")
                bloques_auto.add(d.id)

    # 0 bis. Usurpation possible (V4.1) : une IP de bail fixe qui répond avec une autre MAC,
    # mode strict actif ou non. Une alerte par couple (IP, MAC) et par 24 h.
    for ip, mac, mac_bail in statuts.usurpations(vus or []):
        depuis = _maintenant() - timedelta(hours=24)
        deja = Notification.query.filter(
            Notification.genre == "usurpation", Notification.envoyee_le >= depuis,
            Notification.message.contains(f"MAC {mac}"), Notification.message.contains(f"IP {ip} ")).first()
        if deja:
            continue
        titulaire = Device.query.filter(func.upper(Device.mac_address) == mac_bail).first()
        nom = nom_et_source(titulaire)[0] if titulaire else ip
        intrus = Device.query.filter(func.upper(Device.mac_address) == mac).first()
        envoyees.append(envoyer("usurpation", f"Usurpation possible de {nom}",
                                f"IP {ip} (bail fixe de {mac_bail}) vue avec la MAC {mac}.",
                                device_id=intrus.id if intrus else None, priorite=5))

    # 1. Nouveaux appareils, Maison seulement ; une alerte par MAC et par 24 h.
    candidats = []
    for d in nouveaux:
        if classer(d.ip_address) != "maison" and d.id not in bloques_auto:
            continue
        if d.alerte_nouveau_le and maintenant - d.alerte_nouveau_le < timedelta(hours=24):
            continue
        candidats.append(d)
    for d in candidats:
        d.alerte_nouveau_le = maintenant
    db.session.commit()
    if len(candidats) > cfg.get("ALERTE_RESUME_AU_DELA", 5):
        lignes = [f"{nom_et_source(d)[0]} · {d.ip_address}" for d in candidats[:10]]
        if len(candidats) > 10:
            lignes.append(f"… et {len(candidats) - 10} autres")
        envoyees.append(envoyer("resume", f"{len(candidats)} nouveaux appareils sur le réseau",
                                "\n".join(lignes), priorite=4))
    else:
        for d in candidats:
            nom, _ = nom_et_source(d)
            detail = f"IP {d.ip_address} · MAC {d.mac_address}" + (f" · {d.vendor}" if d.vendor else "")
            if d.id in bloques_auto:
                envoyees.append(envoyer("nouveau", f"Nouvel appareil bloqué automatiquement : {nom}",
                                        detail + "\nMode strict : accès Internet coupé. Accepter le rétablit.",
                                        device_id=d.id, priorite=4))
            else:
                envoyees.append(envoyer("nouveau", f"Nouvel appareil : {nom}", detail,
                                        device_id=d.id, priorite=4))

    # 2. Appareils surveillés : absents N scans d'affilée, puis de retour. Un scan qui ne voit
    # personne est une panne du scan (réseau, nmap), pas l'absence de tous : il ne compte pas.
    seuil = cfg.get("ALERTE_ABSENCES", 3)
    surveilles = Device.query.filter(Device.surveille.is_(True)).all() if macs_vus else []
    for d in surveilles:
        nom, _ = nom_et_source(d)
        if d.mac_address in macs_vus:
            if d.absence_signalee:
                envoyees.append(envoyer("retour", f"{nom} est de retour",
                                        f"De nouveau en ligne après {d.absences} scans d'absence · {d.ip_address}",
                                        device_id=d.id))
            d.absences, d.absence_signalee = 0, False
        else:
            d.absences = (d.absences or 0) + 1
            if d.absences >= seuil and not d.absence_signalee:
                d.absence_signalee = True
                envoyees.append(envoyer("absent", f"{nom} ne répond plus",
                                        f"Absent de {d.absences} scans rapides d'affilée · dernière IP {d.ip_address}",
                                        device_id=d.id, priorite=4))
    db.session.commit()
    return envoyees


# --- Après un scan approfondi -----------------------------------------------

def _ouverts(ports_json):
    try:
        ports = json.loads(ports_json) if ports_json else []
    except (ValueError, TypeError):
        return {}
    return {(int(p["port"]), p.get("protocol") or "tcp"): p.get("service") or ""
            for p in ports if (p.get("state") or "open") == "open"}


def comparer_ports(device, anciens_json, nouveaux_json, quand) -> list[tuple[int, str, str]]:
    """Consigne les changements de ports ; renvoie les ports nouvellement ouverts.
    Le premier relevé d'un appareil est un état initial : il n'alerte pas."""
    anciens, nouveaux = _ouverts(anciens_json), _ouverts(nouveaux_json)
    if anciens_json is None:
        for (port, proto), service in sorted(nouveaux.items()):
            db.session.add(PortEvent(device_id=device.id, port=port, protocol=proto, service=service,
                                     changement="initial", vu_le=quand))
        return []
    ouverts = sorted(set(nouveaux) - set(anciens))
    for port, proto in ouverts:
        db.session.add(PortEvent(device_id=device.id, port=port, protocol=proto,
                                 service=nouveaux[(port, proto)], changement="ouvert", vu_le=quand))
    for port, proto in sorted(set(anciens) - set(nouveaux)):
        db.session.add(PortEvent(device_id=device.id, port=port, protocol=proto,
                                 service=anciens[(port, proto)], changement="ferme", vu_le=quand))
    return [(p, proto, nouveaux[(p, proto)]) for p, proto in ouverts]


def alerter_ports(device, ouverts):
    """Une alerte par appareil et par scan, Maison seulement."""
    if not ouverts or classer(device.ip_address) != "maison":
        return None
    nom, _ = nom_et_source(device)
    liste = ", ".join(f"{p}/{proto}" + (f" ({s})" if s else "") for p, proto, s in ouverts)
    return envoyer("ports", f"Nouveau port ouvert sur {nom}", f"{liste} · {device.ip_address}",
                   device_id=device.id, priorite=4)

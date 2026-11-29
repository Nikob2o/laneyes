"""Noms découverts (V3) : mDNS / DNS-SD (pas d'intégration Pi-hole : décision du 28/11).

mDNS : une question ponctuelle, pas d'écoute permanente. La requête part d'un port éphémère
vers 224.0.0.251:5353 ; d'après la RFC 6762 (§6.7, « legacy unicast »), chaque appareil répond
alors en unicast à ce port. L'adresse source de la réponse est celle de l'appareil : c'est elle
qui rattache le nom à la bonne ligne. Bibliothèque standard seulement (pas de zeroconf, qui
garde des fils et des sockets ouverts en permanence).
"""
import logging
import random
import re
import socket
import struct
import time

from flask import current_app

from app import db
from app.models import Device

logger = logging.getLogger(__name__)

GROUPE, PORT = "224.0.0.251", 5353
T_A, T_PTR, T_TXT, T_SRV = 1, 12, 16, 33

# Types de service interrogés, du plus parlant au moins parlant pour nommer un appareil.
SERVICES = [
    "_googlecast._tcp.local", "_companion-link._tcp.local", "_airplay._tcp.local", "_raop._tcp.local",
    "_device-info._tcp.local", "_sonos._tcp.local", "_spotify-connect._tcp.local", "_hap._tcp.local",
    "_ipp._tcp.local", "_printer._tcp.local", "_smb._tcp.local", "_workstation._tcp.local",
]
PRIORITE = {s: i for i, s in enumerate(SERVICES)}


# --- Paquets DNS ---------------------------------------------------------------

def _nom_dns(nom: str) -> bytes:
    out = b""
    for label in nom.strip(".").split("."):
        brut = label.encode("utf-8")
        out += bytes([len(brut)]) + brut
    return out + b"\x00"


def requete(questions: list[tuple[str, int]]) -> bytes:
    """Requête DNS (id aléatoire : la RFC 6762 l'exige en unicast hérité)."""
    entete = struct.pack("!HHHHHH", random.randint(1, 0xFFFF), 0, len(questions), 0, 0, 0)
    return entete + b"".join(_nom_dns(n) + struct.pack("!HH", t, 1) for n, t in questions)


def _lire_nom(paquet: bytes, pos: int, profondeur=0) -> tuple[str, int]:
    labels = []
    while True:
        if pos >= len(paquet) or profondeur > 20:
            raise ValueError("nom DNS tronqué")
        n = paquet[pos]
        if n == 0:
            return ".".join(labels), pos + 1
        if n & 0xC0 == 0xC0:  # pointeur de compression
            cible = ((n & 0x3F) << 8) | paquet[pos + 1]
            suite, _ = _lire_nom(paquet, cible, profondeur + 1)
            if suite:
                labels.append(suite)
            return ".".join(labels), pos + 2
        labels.append(paquet[pos + 1:pos + 1 + n].decode("utf-8", "replace"))
        pos += 1 + n


def analyser(paquet: bytes) -> list[dict]:
    """Enregistrements d'une réponse : [{nom, type, donnees}] ; PTR et SRV -> nom cible,
    TXT -> dict, A -> IP. Les autres types sont ignorés."""
    _, _, qd, an, ns, ar = struct.unpack("!HHHHHH", paquet[:12])
    pos = 12
    for _ in range(qd):
        _, pos = _lire_nom(paquet, pos)
        pos += 4
    out = []
    for _ in range(an + ns + ar):
        nom, pos = _lire_nom(paquet, pos)
        type_, _, _, longueur = struct.unpack("!HHIH", paquet[pos:pos + 10])
        pos += 10
        rdata = paquet[pos:pos + longueur]
        if type_ == T_PTR:
            out.append({"nom": nom, "type": T_PTR, "donnees": _lire_nom(paquet, pos)[0]})
        elif type_ == T_SRV:
            out.append({"nom": nom, "type": T_SRV, "donnees": _lire_nom(paquet, pos + 6)[0]})
        elif type_ == T_TXT:
            txt, i = {}, 0
            while i < len(rdata):
                n = rdata[i]
                cle, _, valeur = rdata[i + 1:i + 1 + n].decode("utf-8", "replace").partition("=")
                if cle:
                    txt[cle.lower()] = valeur
                i += 1 + n
            out.append({"nom": nom, "type": T_TXT, "donnees": txt})
        elif type_ == T_A and longueur == 4:
            out.append({"nom": nom, "type": T_A, "donnees": socket.inet_ntoa(rdata)})
        pos += longueur
    return out


# --- Sonde mDNS ------------------------------------------------------------------

def _interroger(sock, questions, secondes) -> list[tuple[str, list[dict]]]:
    sock.sendto(requete(questions), (GROUPE, PORT))
    fin, recus = time.monotonic() + secondes, []
    while True:
        reste = fin - time.monotonic()
        if reste <= 0:
            return recus
        sock.settimeout(reste)
        try:
            paquet, (ip, _) = sock.recvfrom(9000)
        except (socket.timeout, OSError):
            return recus
        attribue = attribuer(ip, paquet)
        if attribue:
            recus.append(attribue)


def attribuer(ip_source: str, paquet: bytes):
    """(IP de l'appareil, enregistrements) d'une RÉPONSE mDNS, sinon None.

    - Une question (bit QR à 0) est ignorée : sur 5353, ses « réponses connues » décrivent
      d'autres appareils que celui qui demande.
    - Si la réponse porte une seule adresse IPv4 (enregistrement A), c'est elle qui compte : un
      proxy de veille Bonjour répond pour un appareil endormi, depuis sa propre adresse.
    """
    if len(paquet) < 12 or not struct.unpack("!H", paquet[2:4])[0] & 0x8000:
        return None
    try:
        enregistrements = analyser(paquet)
    except (ValueError, struct.error, IndexError):
        return None  # paquet malformé : on l'ignore
    adresses = {e["donnees"] for e in enregistrements if e["type"] == T_A}
    return (adresses.pop() if len(adresses) == 1 else ip_source), enregistrements


# Suffixes ajoutés par les serveurs, pas par l'appareil : avahi « rpi3-worker2 [b8:27:…] »
# (_workstation), Netatalk « Fonas(AFP) ».
_SUFFIXES = re.compile(r"\s*(\[[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\]|\((AFP|SMB|NFS)\))\s*$")

# Modèles annoncés par Netatalk (AFP) pour se faire passer pour un Mac : un QNAP devient un
# « Xserve ». Ils ne disent rien de l'appareil et ne doivent pas nourrir la déduction du système.
FAUX_MODELES = {"xserve", "rackmac", "macintosh", "timecapsule"}


def nettoyer(nom: str) -> str:
    precedent = None
    while nom != precedent:
        precedent, nom = nom, _SUFFIXES.sub("", nom).strip()
    return nom


def _instance(nom_complet: str, service: str) -> str:
    instance = nom_complet[: -len(service) - 1] if nom_complet.endswith("." + service) else nom_complet
    return nettoyer(instance.split("@", 1)[-1].strip())  # RAOP : « 3C22FB…@Salon » -> « Salon »


def resumer(reponses: list[tuple[str, list[dict]]]) -> dict:
    """{ip: {"nom", "modele", "service"}} : le nom du service le plus parlant, le modèle annoncé."""
    par_ip = {}
    for ip, enregistrements in reponses:
        info = par_ip.setdefault(ip, {"nom": None, "modele": None, "service": None, "instances": []})
        for e in enregistrements:
            service = next((s for s in SERVICES if e["nom"] == s or e["nom"].endswith("." + s)), None)
            if e["type"] == T_PTR and e["nom"] in PRIORITE:
                info["instances"].append(e["donnees"])
                rang = PRIORITE[e["nom"]]
                if info["service"] is None or rang < PRIORITE[info["service"]]:
                    info["nom"], info["service"] = _instance(e["donnees"], e["nom"]), e["nom"]
            elif e["type"] == T_TXT and service:
                txt = e["donnees"]
                if service == "_googlecast._tcp.local" and txt.get("fn"):
                    info["nom"], info["service"] = txt["fn"], service
                modele = txt.get("model") or txt.get("md") or txt.get("ty") or txt.get("am")
                afp = "(AFP)" in e["nom"]  # _device-info de Netatalk : modèle factice
                if modele and not afp and modele.strip().lower().split(",")[0] not in FAUX_MODELES \
                        and (not info["modele"] or service == "_device-info._tcp.local"):
                    info["modele"] = modele
    return {ip: {k: v for k, v in i.items() if k != "instances"} | {"instances": i["instances"]}
            for ip, i in par_ip.items() if i["nom"] or i["modele"]}


def _socket_5353():
    """Socket de vrai interrogateur mDNS : port 5353 partagé (avahi peut déjà l'avoir) et groupe
    multicast rejoint. iOS ne répond pas aux questions venues d'un port éphémère (constaté le
    29/11 : iPhone et Watch muets, Linux et NAS bavards) ; il répond à une question sur 5353,
    en multicast."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.bind(("", PORT))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                        struct.pack("4s4s", socket.inet_aton(GROUPE), socket.inet_aton("0.0.0.0")))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        return sock
    except OSError:
        sock.close()
        return None


def sonder_mdns(secondes: float) -> dict:
    """Deux tours : les PTR des services, puis le TXT _device-info des instances Apple trouvées
    (c'est là que l'appareil annonce son modèle, « iPhone14,2 »). Depuis le port 5353 si possible
    (iOS répond), sinon depuis un port éphémère en unicast hérité (RFC 6762 §6.7)."""
    if secondes <= 0:
        return {}
    sock = _socket_5353()
    if sock is None:
        logger.info("Port 5353 indisponible : sonde mDNS en unicast hérité (iOS peut ne pas répondre)")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.bind(("", 0))
    try:
        reponses = _interroger(sock, [(s, T_PTR) for s in SERVICES], secondes)
        apple = {_instance(e["donnees"], e["nom"])
                 for _, enr in reponses for e in enr
                 if e["type"] == T_PTR and e["nom"] in ("_companion-link._tcp.local", "_airplay._tcp.local")}
        if apple:
            questions = [(f"{n}._device-info._tcp.local", T_TXT) for n in sorted(apple)[:30]]
            reponses += _interroger(sock, questions, min(secondes, 1.5))
    finally:
        sock.close()
    return resumer(reponses)


def rafraichir() -> dict:
    """Met à jour mdns_nom et mdns_modele. Un appareil muet cette fois garde son nom précédent
    (un téléphone en veille ne répond pas en mDNS)."""
    compte = {"mdns": 0}
    try:
        mdns = sonder_mdns(current_app.config.get("MDNS_SECONDES", 2.5))
    except OSError as e:
        logger.info("Sonde mDNS impossible : %s", e)
        mdns = {}
    if mdns:
        for d in Device.query.filter(Device.ip_address.in_(list(mdns))).all():
            info = mdns[d.ip_address]
            if info["nom"] and info["nom"] != d.mdns_nom:
                d.mdns_nom = info["nom"][:255]
            if info["modele"] and info["modele"] != d.mdns_modele:
                d.mdns_modele = info["modele"][:255]
            compte["mdns"] += 1
    db.session.commit()
    return compte

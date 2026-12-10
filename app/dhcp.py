"""Empreinte DHCP passive (V5, 10/12/2026) : repérer une copie exacte de MAC.

Pour obtenir une adresse, un appareil diffuse un DISCOVER puis un REQUEST. Il y annonce de
lui-même la liste des paramètres qu'il veut (option 55, dans un ordre propre à son système), sa
classe de fabricant (option 60) et son nom (option 12). Copier une MAC est facile, copier aussi
cette empreinte l'est beaucoup moins. Laneyes écoute ces diffusions et garde, par MAC, l'empreinte
vue la première fois : un écart déclenche l'alerte « usurpation possible ».

Écoute brute AF_PACKET, filtrée dans le noyau (BPF « udp dst port 67 ») : aucun port 67 à
réserver, donc aucun conflit avec le serveur DHCP de Pi-hole, et Python ne voit passer que les
quelques paquets DHCP. Il faut NET_RAW et hostNetwork, que le chart donne déjà pour nmap.

Limites connues : une IP fixée à la main n'envoie aucun DHCP ; un renouvellement part en unicast
vers Pi-hole et n'est vu que si Laneyes tourne sur le même nœud ; une mise à jour du système peut
changer l'option 55 (une alerte, puis la nouvelle empreinte devient la référence).
"""
import ctypes
import logging
import socket
import struct
import threading
import time
from datetime import datetime, timedelta, timezone

from app import db
from app.models import Device, EmpreinteDhcp, Notification

logger = logging.getLogger(__name__)

COOKIE = 0x63825363
DISCOVER, REQUEST = 1, 3
SO_ATTACH_FILTER = 26
ETH_P_IP = 0x0800

# Ce que tcpdump -dd 'ip and udp dst port 67' produit (IPv4, fragments exclus). Les sauts sont
# relatifs : 8, 6 et 4 mènent tous au « ret 0 » final.
BPF_DHCP = [
    (0x28, 0, 0, 12),          # ldh [12]            type Ethernet
    (0x15, 0, 8, 0x0800),      # jeq IPv4            sinon rejet
    (0x30, 0, 0, 23),          # ldb [23]            protocole IP
    (0x15, 0, 6, 17),          # jeq UDP             sinon rejet
    (0x28, 0, 0, 20),          # ldh [20]            drapeaux + décalage de fragment
    (0x45, 4, 0, 0x1FFF),      # jset                fragment suivant : rejet
    (0xB1, 0, 0, 14),          # ldxb 4*([14]&0xf)   longueur de l'en-tête IP
    (0x48, 0, 0, 16),          # ldh [x+16]          port UDP de destination
    (0x15, 0, 1, 67),          # jeq 67              sinon rejet
    (0x06, 0, 0, 0x40000),     # ret                 accepté (paquet entier)
    (0x06, 0, 0, 0),           # ret 0               rejeté
]

# Champs comparés, avec leur libellé dans l'alerte.
CHAMPS = [("parametres", "paramètres demandés (option 55)"), ("classe", "classe (option 60)"),
          ("nom", "nom annoncé (option 12)")]
# Seuls ceux-ci déclenchent l'alerte : un appareil qu'on renomme change son option 12, et c'est
# courant (relecture de superv_k3s, 10/12). Le nom suit, et figure dans l'alerte s'il a changé aussi.
DECLENCHEURS = {"paramètres demandés (option 55)", "classe (option 60)"}

# État de l'écoute, lu par /metrics. Un seul fil par processus.
etat = {"active": False, "raison": "pas démarrée", "paquets": 0}
_verrou = threading.Lock()


def _maintenant():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# --- Décodage ----------------------------------------------------------------------------------

def _texte(brut: bytes) -> str | None:
    t = brut.replace(b"\x00", b"").decode("utf-8", errors="replace").strip()
    return t or None


def analyser(trame: bytes) -> dict | None:
    """Trame Ethernet → DISCOVER ou REQUEST d'un client, ou None pour tout le reste.
    Le filtre noyau trie déjà ; on revérifie tout ici (tests, et trames reçues avant le filtre)."""
    try:
        if len(trame) < 14 + 20 or struct.unpack_from("!H", trame, 12)[0] != ETH_P_IP:
            return None
        ihl = (trame[14] & 0x0F) * 4
        if trame[23] != 17:
            return None
        udp = 14 + ihl
        if struct.unpack_from("!H", trame, udp + 2)[0] != 67:
            return None
        bootp = udp + 8
        op, htype, hlen = trame[bootp], trame[bootp + 1], trame[bootp + 2]
        if op != 1 or htype != 1 or hlen != 6:  # requête d'un client Ethernet
            return None
        if struct.unpack_from("!I", trame, bootp + 236)[0] != COOKIE:
            return None
        mac = ":".join(f"{b:02X}" for b in trame[bootp + 28:bootp + 34])
        options, pos = {}, bootp + 240
        while pos < len(trame):
            code = trame[pos]
            if code == 0:      # bourrage
                pos += 1
                continue
            if code == 255:    # fin
                break
            n = trame[pos + 1]
            options[code] = trame[pos + 2:pos + 2 + n]
            pos += 2 + n
    except (IndexError, struct.error):
        return None  # paquet tronqué : on l'ignore, l'appareil en renverra un autre
    type_ = options[53][0] if options.get(53) else None
    if type_ not in (DISCOVER, REQUEST):
        return None
    return {
        "mac": mac,
        "type": type_,
        "parametres": ",".join(str(b) for b in options[55]) if options.get(55) else None,
        "classe": _texte(options[60]) if 60 in options else None,
        "nom": _texte(options[12]) if 12 in options else None,
    }


# --- Comparaison et alerte ---------------------------------------------------------------------

def ecarts(reference: EmpreinteDhcp, paquet: dict) -> list[tuple[str, str, str]]:
    """Champs connus des deux côtés et différents. Un champ absent du paquet ne dit rien :
    un DISCOVER sans nom n'est pas un écart avec un REQUEST qui en portait un."""
    return [(libelle, getattr(reference, champ), paquet[champ]) for champ, libelle in CHAMPS
            if getattr(reference, champ) and paquet.get(champ) and getattr(reference, champ) != paquet[champ]]


def traiter(paquet: dict) -> Notification | None:
    """Apprend l'empreinte d'une MAC nouvelle, compare celle d'une MAC connue. Après un écart,
    la nouvelle empreinte devient la référence : une mise à jour du système n'alerte qu'une fois,
    un vrai double qui alterne avec l'original réalerte (au plus une fois par 24 h)."""
    quand = _maintenant()
    ref = db.session.get(EmpreinteDhcp, paquet["mac"])
    if ref is None:
        db.session.add(EmpreinteDhcp(mac_address=paquet["mac"], parametres=paquet["parametres"],
                                     classe=paquet["classe"], nom=paquet["nom"],
                                     premiere_vue=quand, derniere_vue=quand, vues=1, ecarts=0))
        db.session.commit()
        return None
    diff = ecarts(ref, paquet)
    alerte = any(libelle in DECLENCHEURS for libelle, _, _ in diff)
    for champ, _ in CHAMPS:  # apprend ce qui manquait, adopte ce qui a changé (nom compris)
        if paquet.get(champ):
            setattr(ref, champ, paquet[champ])
    ref.derniere_vue, ref.vues = quand, (ref.vues or 0) + 1
    if alerte:
        ref.ecarts = (ref.ecarts or 0) + 1
    db.session.commit()
    return _alerter(paquet["mac"], diff) if alerte else None


def _alerter(mac: str, diff) -> Notification | None:
    from app.alertes import envoyer, nom_et_source

    depuis = _maintenant() - timedelta(hours=24)
    deja = Notification.query.filter(
        Notification.genre == "usurpation", Notification.envoyee_le >= depuis,
        Notification.titre.contains("empreinte DHCP"), Notification.message.contains(f"MAC {mac}")).first()
    if deja:
        return None
    device = Device.query.filter_by(mac_address=mac).first()
    nom = nom_et_source(device)[0] if device else mac
    lignes = [f"MAC {mac} : l'empreinte DHCP a changé."]
    lignes += [f"{libelle} : avant « {avant} », maintenant « {apres} »" for libelle, avant, apres in diff]
    lignes.append("Mise à jour du système, ou un autre appareil qui a copié cette MAC ?")
    return envoyer("usurpation", f"Usurpation possible de {nom} (empreinte DHCP)", "\n".join(lignes),
                   device_id=device.id if device else None, priorite=5)


# --- Écoute ------------------------------------------------------------------------------------

def attacher_filtre(sock):
    """Pose BPF_DHCP sur la socket (struct sock_fprog : longueur, puis pointeur)."""
    prog = b"".join(struct.pack("HBBI", *ins) for ins in BPF_DHCP)
    tampon = ctypes.create_string_buffer(prog)  # le noyau le copie pendant l'appel
    fprog = struct.pack("HL", len(BPF_DHCP), ctypes.addressof(tampon))
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)


def ouvrir_socket(interface: str = ""):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
    try:
        attacher_filtre(sock)
        if interface:
            sock.bind((interface, 0))
    except OSError:
        sock.close()
        raise
    return sock


def _boucle(app, sock):
    while True:
        try:
            trame = sock.recv(2048)
        except OSError as e:
            logger.warning("Écoute DHCP : %s", e)
            time.sleep(5)  # pas de boucle folle si l'interface disparaît un instant
            continue
        paquet = analyser(trame)
        if paquet is None:
            continue
        etat["paquets"] += 1
        with app.app_context():
            try:
                traiter(paquet)
            except Exception as e:  # une base occupée ne doit pas tuer l'écoute
                db.session.rollback()
                logger.warning("Empreinte DHCP de %s non traitée : %s", paquet["mac"], e)


def demarrer(app):
    """Lance le fil d'écoute, une fois par processus. Sans droits (poste de dev, test), l'appli
    tourne quand même : la raison est consignée et /metrics affiche laneyes_dhcp_ecoute 0."""
    with _verrou:
        if etat["active"]:
            return
        if not app.config.get("DHCP_ECOUTE"):
            etat["raison"] = "désactivée (DHCP_ECOUTE=0)"
            return
        try:
            sock = ouvrir_socket(app.config.get("DHCP_INTERFACE") or "")
        except (OSError, AttributeError) as e:  # AttributeError : pas d'AF_PACKET hors Linux
            etat["raison"] = f"écoute impossible : {e}"
            logger.warning("Empreinte DHCP désactivée : %s", e)
            return
        threading.Thread(target=_boucle, args=(app, sock), daemon=True, name="laneyes-dhcp").start()
        etat.update(active=True, raison=None)
        logger.info("Écoute DHCP passive démarrée%s",
                    f" sur {app.config['DHCP_INTERFACE']}" if app.config.get("DHCP_INTERFACE") else "")

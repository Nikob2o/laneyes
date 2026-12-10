"""V5 : empreinte DHCP passive. Trames construites à la main, aucune écoute réelle."""
import socket
import struct
import sys

import pytest

MAC = "AA:BB:CC:00:00:01"
IPHONE = [1, 121, 3, 6, 15, 108, 114, 119, 252]
ANDROID = [1, 3, 6, 15, 26, 28, 51, 58, 59, 43, 114]


def trame(mac=MAC, type_=1, parametres=IPHONE, classe=None, nom=None, op=1, port=67, ethertype=0x0800):
    """Ethernet + IPv4 (20 octets) + UDP + BOOTP + options, comme un client qui cherche une adresse."""
    options = bytes([53, 1, type_])
    if parametres:
        options += bytes([55, len(parametres), *parametres])
    for code, texte in ((60, classe), (12, nom)):
        if texte:
            options += bytes([code, len(texte.encode())]) + texte.encode()
    options += b"\xff"
    chaddr = bytes.fromhex(mac.replace(":", "")) + b"\x00" * 10
    bootp = (struct.pack("!BBBBIHH", op, 1, 6, 0, 0x1234, 0, 0x8000) + b"\x00" * 16 + chaddr
             + b"\x00" * 192 + struct.pack("!I", 0x63825363) + options)
    udp = struct.pack("!HHHH", 68, port, 8 + len(bootp), 0) + bootp
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     socket.inet_aton("0.0.0.0"), socket.inet_aton("255.255.255.255"))
    eth = b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) + struct.pack("!H", ethertype)
    return eth + ip + udp


@pytest.fixture
def envois(app, monkeypatch):
    from app import alertes
    app.config.update(NTFY_URL="http://ntfy.test", NTFY_TOKEN="tk")
    faits = []
    monkeypatch.setattr(alertes, "_poster", lambda *a: faits.append(a))
    return faits


def _traiter(app, t):
    """(genre, device_id) de l'alerte émise, ou None."""
    from app import dhcp
    with app.app_context():
        n = dhcp.traiter(dhcp.analyser(t))
        return (n.genre, n.device_id) if n else None


# --- Décodage --------------------------------------------------------------------------------

def test_analyse_un_discover():
    from app import dhcp
    p = dhcp.analyser(trame(classe="android-dhcp-14", nom="Pixel-8"))
    assert p == {"mac": MAC, "type": 1, "parametres": "1,121,3,6,15,108,114,119,252",
                 "classe": "android-dhcp-14", "nom": "Pixel-8"}


@pytest.mark.parametrize("t", [
    trame(op=2),                 # réponse du serveur
    trame(port=68),              # vers le client
    trame(type_=5),              # ACK
    trame(ethertype=0x86DD),     # pas IPv4
    trame()[:200],               # tronquée
    b"",
])
def test_ignore_tout_le_reste(t):
    from app import dhcp
    assert dhcp.analyser(t) is None


def test_request_sans_option_55():
    from app import dhcp
    p = dhcp.analyser(trame(type_=3, parametres=None, nom="NAS"))
    assert (p["type"], p["parametres"], p["nom"]) == (3, None, "NAS")


# --- Apprentissage et écarts -----------------------------------------------------------------

def test_premiere_vue_apprend_sans_alerter(app, envois, client, ajouter):
    i = ajouter(MAC, "10.9.8.20", nom="iPhone")
    assert _traiter(app, trame(nom="iPhone")) is None
    assert _traiter(app, trame(type_=3, nom="iPhone")) is None      # le REQUEST qui suit : identique
    assert envois == []
    d = client.get(f"/api/devices/{i}").get_json()["dhcp"]
    assert (d["parametres"], d["nom"], d["vues"], d["ecarts"]) == ("1,121,3,6,15,108,114,119,252", "iPhone", 2, 0)


def test_champ_absent_n_est_pas_un_ecart(app, envois):
    _traiter(app, trame(nom="iPhone"))
    assert _traiter(app, trame(nom=None)) is None
    assert _traiter(app, trame(nom=None, classe="dhcpcd-10")) is None  # appris, pas d'écart
    assert envois == []


def test_renommage_seul_n_alerte_pas(app, envois, client, ajouter):
    i = ajouter(MAC, "10.9.8.20")
    _traiter(app, trame(nom="iPhone"))
    assert _traiter(app, trame(nom="iPhone-de-Nicolas")) is None
    assert envois == []
    d = client.get(f"/api/devices/{i}").get_json()["dhcp"]
    assert (d["nom"], d["ecarts"]) == ("iPhone-de-Nicolas", 0)


def test_nom_dans_l_alerte_s_il_change_avec_l_option_55(app, envois):
    _traiter(app, trame(nom="iPhone"))
    _traiter(app, trame(parametres=ANDROID, nom="Pixel-8"))
    message = envois[0][1]
    assert "option 55" in message and "nom annoncé (option 12) : avant « iPhone », maintenant « Pixel-8 »" in message


def test_ecart_alerte_puis_devient_la_reference(app, envois, ajouter):
    i = ajouter(MAC, "10.9.8.20", nom="iPhone de N")
    _traiter(app, trame(nom="iPhone"))
    n = _traiter(app, trame(parametres=ANDROID, classe="android-dhcp-14", nom="iPhone"))
    assert n == ("usurpation", i)
    titre, message, _, priorite, clic, _ = envois[0]
    assert titre == "Usurpation possible de iPhone de N (empreinte DHCP)" and priorite == 5
    assert "MAC AA:BB:CC:00:00:01" in message and "paramètres demandés (option 55)" in message
    assert "classe" not in message                     # option 60 jamais vue avant : appris, pas un écart
    assert _traiter(app, trame(parametres=ANDROID)) is None           # la nouvelle est la référence
    assert len(envois) == 1


def test_une_alerte_par_mac_et_par_24h(app, envois):
    _traiter(app, trame())
    _traiter(app, trame(parametres=ANDROID))
    _traiter(app, trame())                              # l'original revient : écart, mais déjà signalé
    assert len(envois) == 1
    from app import db
    from app.models import EmpreinteDhcp
    with app.app_context():
        assert db.session.get(EmpreinteDhcp, MAC).ecarts == 2


def test_mac_inconnue_des_scans(app, envois):
    _traiter(app, trame(mac="DE:AD:BE:EF:00:09"))
    _traiter(app, trame(mac="DE:AD:BE:EF:00:09", parametres=ANDROID))
    assert envois[0][0] == "Usurpation possible de DE:AD:BE:EF:00:09 (empreinte DHCP)"


def test_n_interfere_pas_avec_l_usurpation_d_ip(app, envois, ajouter):
    """L'anti-rafale de la V4.1 cherche « MAC x » et « IP y » : l'alerte DHCP ne doit pas la bloquer."""
    from app import alertes
    app.config["LANEYES_BAUX_FIXES"] = f"{MAC}=10.9.8.18"
    ajouter(MAC, "10.9.8.99", nom="NAS")
    ajouter("66:66:66:66:66:66", "10.9.8.18")
    _traiter(app, trame())
    _traiter(app, trame(parametres=ANDROID))
    with app.app_context():
        alertes.apres_scan_rapide([], set(), [("10.9.8.18", "66:66:66:66:66:66")])
    assert [e[0] for e in envois] == ["Usurpation possible de NAS (empreinte DHCP)", "Usurpation possible de NAS"]


def test_fiche_affiche_l_empreinte(client):
    """V5.1 : le bloc existe dans la page et app.js le remplit depuis le champ « dhcp » de l'API."""
    from pathlib import Path
    assert 'id="fiche-dhcp"' in client.get("/").get_data(as_text=True)
    js = (Path(__file__).resolve().parent.parent / "app" / "static" / "app.js").read_text(encoding="utf-8")
    assert "afficherDhcp(d.dhcp)" in js and "Jamais vu en DHCP" in js
    for champ in ("e.parametres", "e.classe", "e.nom", "e.premiere_vue", "e.derniere_vue", "e.vues", "e.ecarts"):
        assert champ in js, champ


def test_api_sans_empreinte(client, ajouter):
    i = ajouter("AA:BB:CC:00:00:77", "10.9.8.77")
    assert client.get(f"/api/devices/{i}").get_json()["dhcp"] is None


# --- Écoute et métriques ---------------------------------------------------------------------

def test_metriques(app, client):
    _traiter(app, trame())
    texte = client.get("/metrics").get_data(as_text=True)
    assert "laneyes_dhcp_ecoute 0" in texte and "laneyes_dhcp_empreintes 1" in texte
    assert "laneyes_dhcp_paquets_total" in texte


def test_desactivee_par_configuration(app):
    from app import dhcp
    assert dhcp.etat["active"] is False and dhcp.etat["raison"] == "désactivée (DHCP_ECOUTE=0)"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="SO_ATTACH_FILTER : Linux seulement")
def test_le_noyau_accepte_le_filtre():
    """Le noyau valide le programme BPF à l'attache, même sur une socket UDP ordinaire (sans
    droits) : une erreur de saut ou d'emballage de sock_fprog lèverait EINVAL ici."""
    from app import dhcp
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        dhcp.attacher_filtre(s)
    finally:
        s.close()

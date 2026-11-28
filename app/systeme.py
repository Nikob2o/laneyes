"""Système d'exploitation d'un appareil : ce que nmap en dit, quand c'est fiable, sinon une
déduction par le fabricant et le nom (V2.1, 28/11/2026).

nmap -O compare la réponse de l'appareil à des empreintes. Sans au moins un port ouvert ET un
port fermé, il n'a pas de base fiable : il devine, et peut annoncer « Windows 10 - 11 (100%) »
pour un iPhone qui n'a qu'un port tcpwrapped. Ce résultat n'est donc plus enregistré.
"""
import json
import re


def nmap_fiable(portused: list[dict] | None) -> bool:
    """Condition de nmap pour une détection fiable : au moins un port ouvert et un fermé."""
    etats = {(p.get("state") or "").lower() for p in (portused or [])}
    return "open" in etats and "closed" in etats


def ports_suffisants(open_ports_json: str | None) -> bool:
    """Pour les données d'avant la V2.1 (portused n'était pas gardé) : un os_info n'est gardé
    que si l'appareil a au moins un vrai port ouvert. Un port « tcpwrapped » ne répond rien
    d'utile : il ne compte pas."""
    try:
        ports = json.loads(open_ports_json) if open_ports_json else []
    except (ValueError, TypeError):
        return False
    return any((p.get("state") or "open") == "open" and p.get("service") != "tcpwrapped" for p in ports)


def mac_privee(mac: str | None) -> bool:
    """Bit « administré localement » : une MAC tirée au hasard (iPhone, Android, Windows…)."""
    return bool(mac) and len(mac) > 1 and mac[1].lower() in "26ae"


# Déductions par indices, dans l'ordre : (motif du nom, condition sur le fabricant, système).
# Pour en ajouter, une ligne suffit. Une MAC privée seule ne dit pas « Apple » (Android s'en
# sert aussi) : c'est le nom qui tranche.
_APPLE_OU_PRIVEE = "apple_ou_privee"
REGLES = [
    (r"iphone", _APPLE_OU_PRIVEE, "iOS"),
    (r"ipad", _APPLE_OU_PRIVEE, "iPadOS"),
    (r"watch", _APPLE_OU_PRIVEE, "watchOS"),
    (r"apple-?tv", _APPLE_OU_PRIVEE, "tvOS"),
    (r"macbook|imac|mac-?mini|mac-?studio|mac-?pro|(?<![a-z])mac(?![a-z])", _APPLE_OU_PRIVEE, "macOS"),
]


def _fabricant_ok(condition: str, vendor: str | None, mac: str | None) -> bool:
    if condition == _APPLE_OU_PRIVEE:
        return "apple" in (vendor or "").lower() or (not vendor and mac_privee(mac))
    return True


def deduire(vendor: str | None, mac: str | None, *noms: str | None) -> str | None:
    texte = " ".join(n for n in noms if n).lower()
    if not texte:
        return None
    for motif, condition, systeme in REGLES:
        if re.search(motif, texte) and _fabricant_ok(condition, vendor, mac):
            return systeme
    return None


_CONFIANCE = re.compile(r"\s*\((\d{1,3})%\)\s*$")


def decrire(device) -> dict:
    """{"systeme": libellé ou None, "source": "nmap" | "deduit" | None, "confiance": int ou None}."""
    if device.os_info:
        m = _CONFIANCE.search(device.os_info)
        return {"systeme": _CONFIANCE.sub("", device.os_info).strip() or device.os_info,
                "source": "nmap", "confiance": int(m.group(1)) if m else None}
    # V3 : le nom et le modèle annoncés en mDNS (« iPhone14,2 ») sont des indices de plus.
    systeme = deduire(device.vendor, device.mac_address, device.custom_name, device.hostname,
                      getattr(device, "mdns_nom", None), getattr(device, "mdns_modele", None))
    if systeme:
        return {"systeme": systeme, "source": "deduit", "confiance": None}
    return {"systeme": None, "source": None, "confiance": None}

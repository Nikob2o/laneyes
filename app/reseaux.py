"""Sous-réseaux (V2, 28/11/2026) : la maison, le cluster k3s, le reste.

Le scanner lit la table ARP du nœud. En hostNetwork, il y voit aussi les pods (10.42.X.Y) et
les tunnels Flannel (10.42.X.0) : ces adresses changent à chaque redémarrage d'un pod. Elles
ne sont donc plus enregistrées ; la vue Cluster se construit en direct depuis l'API Kubernetes.
"""
import ipaddress

from sqlalchemy import false, or_, true

from config import Config


def _reseaux(texte: str) -> list:
    out = []
    for morceau in (texte or "").split(","):
        morceau = morceau.strip()
        if morceau:
            try:
                out.append(ipaddress.ip_network(morceau, strict=False))
            except ValueError:
                pass
    return out


def maison():
    return _reseaux(Config.NETWORK_CIDR)


def cluster():
    return _reseaux(Config.CLUSTER_CIDRS)


def classer(ip: str | None) -> str:
    """'maison', 'cluster' ou 'autre' (IPv6 de lien local comprise)."""
    try:
        adresse = ipaddress.ip_address((ip or "").split("%")[0])
    except ValueError:
        return "autre"
    if any(adresse in r for r in maison()):
        return "maison"
    if any(adresse in r for r in cluster()):
        return "cluster"
    return "autre"


def filtre_dans(colonne, reseaux):
    """Condition SQL « l'IP est dans l'un de ces réseaux ». Les réseaux alignés sur un octet
    (/8, /16, /24 : 192.168.42.0/24, 10.42.0.0/16) deviennent un LIKE. Un réseau non aligné
    n'est pas filtrable ainsi : il ne restreint rien (None)."""
    conditions = []
    for r in reseaux:
        if r.version == 4 and r.prefixlen in (8, 16, 24):
            octets = str(r.network_address).split(".")[: r.prefixlen // 8]
            conditions.append(colonne.like(".".join(octets) + ".%"))
        else:
            return None
    return or_(*conditions) if conditions else false()


def filtre_hors_cluster(colonne):
    """Écarte les IP du cluster (le scanner ne les enregistre plus ; il en reste d'avant la V2)."""
    dans = filtre_dans(colonne, cluster())
    # Une IP inconnue (NULL) n'est pas du cluster : NOT LIKE seul l'écarterait aussi.
    return true() if dans is None else or_(colonne.is_(None), ~dans)

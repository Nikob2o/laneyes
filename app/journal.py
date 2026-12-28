"""Journal du réseau (V6) : ce qui s'est passé, reconstitué de ce que la base contient déjà.

- arrivée : première apparition d'un appareil ;
- départ, retour : au moins `seuil` scans rapides d'affilée sans le voir (le même seuil que
  l'alerte d'absence). En dessous, c'est un téléphone en veille, pas un départ ;
- geste : accepté, bloqué, remis en attente (table gestes) ;
- alerte : ports, usurpation, mode strict. Les alertes « nouvel appareil », « absent » et « de
  retour » ne sont pas répétées : l'arrivée, le départ et le retour les disent déjà.
"""
from datetime import timedelta

from app.models import Geste, Notification, ScanRecord

JOURS = 7
MAX = 300
GENRES_ALERTE = ("ports", "usurpation", "strict")


def mouvements(scans: list, vus: set, seuil: int, ouverture_connue: bool = True) -> list[tuple]:
    """[(genre, moment, durée d'absence ou None)] d'un appareil. `scans` : tous les scans, triés ;
    `vus` : ceux où il a répondu. Un départ est daté du dernier scan où il a répondu."""
    rangs = [i for i, t in enumerate(scans) if t in vus]
    if not rangs:
        return []
    out = []
    if ouverture_connue and rangs[0] >= seuil:
        out.append(("retour", scans[rangs[0]], None))  # absent depuis avant la fenêtre
    for a, b in zip(rangs, rangs[1:]):
        if b - a - 1 >= seuil:
            out += [("depart", scans[a], None), ("retour", scans[b], scans[b] - scans[a])]
    if len(scans) - 1 - rangs[-1] >= seuil:
        out.append(("depart", scans[rangs[-1]], None))
    return out


def evenements(devices: list, noms: dict, seuil: int, maintenant) -> list[dict]:
    debut = maintenant - timedelta(days=JOURS)
    vus = {d.id: set() for d in devices}
    scans = set()
    for i, t in (ScanRecord.query.with_entities(ScanRecord.device_id, ScanRecord.scan_time)
                 .filter(ScanRecord.scan_type == "quick", ScanRecord.scan_time >= debut)):
        scans.add(t)
        if i in vus:
            vus[i].add(t)
    scans = sorted(scans)
    out = []

    def ajouter(genre, quand, device_id, **plus):
        out.append({"genre": genre, "quand": quand.isoformat(), "device_id": device_id if device_id in noms else None,
                    "nom": noms.get(device_id), **plus})

    for d in devices:
        nouveau = d.first_seen is not None and d.first_seen >= debut
        if nouveau:
            ajouter("arrivee", d.first_seen, d.id)
        for genre, quand, absence in mouvements(scans, vus[d.id], max(1, seuil), not nouveau):
            ajouter(genre, quand, d.id, **({"absence_s": int(absence.total_seconds())} if absence else {}))
    for g in Geste.query.filter(Geste.quand >= debut):
        ajouter("geste", g.quand, g.device_id, statut=g.statut, origine=g.origine, resultat=g.resultat, etat_ha=g.etat_ha)
    for n in Notification.query.filter(Notification.envoyee_le >= debut, Notification.genre.in_(GENRES_ALERTE)):
        ajouter("alerte", n.envoyee_le, n.device_id, alerte=n.genre, titre=n.titre, message=n.message)
    out.sort(key=lambda e: e["quand"], reverse=True)
    return out[:MAX]

"""Données de la carte du réseau (V6) : une seule requête pour tout l'écran d'accueil."""
from datetime import datetime, timedelta, timezone

from app.models import ScanEvent, ScanRecord

# période -> (nombre de cases, durée d'une case en minutes). 96 cases d'un quart d'heure : la
# cadence du scan rapide. Sept jours en heures : 168 cases.
PERIODES = {"24h": (96, 15), "7j": (168, 60)}


def _utc(t: datetime | None) -> datetime | None:
    return t.replace(tzinfo=None) if t else None


def presence(ids: set[int], periode: str, maintenant: datetime) -> dict:
    """Présence par appareil, une lettre par case : « 1 » vu, « 0 » pas vu, « - » aucun scan.

    Un appareil n'est déclaré absent que d'une case où un scan rapide réseau a abouti : sans
    scan, on ne sait pas. Les cases vont de la plus ancienne à la plus récente."""
    n, minutes = PERIODES[periode]
    pas = timedelta(minutes=minutes)
    debut = maintenant - n * pas

    def case(t):
        return min(n - 1, int((_utc(t) - debut) / pas))

    scannees = {case(t) for (t,) in ScanEvent.query.with_entities(ScanEvent.started_at)
                .filter(ScanEvent.scan_type == "quick", ScanEvent.status == "success",
                        ScanEvent.started_at >= debut, ScanEvent.started_at <= maintenant)}
    vus = {i: set() for i in ids}
    for i, t in (ScanRecord.query.with_entities(ScanRecord.device_id, ScanRecord.scan_time)
                 .filter(ScanRecord.scan_time >= debut, ScanRecord.scan_time <= maintenant)):
        if i in vus:
            vus[i].add(case(t))
    lignes = {str(i): "".join("1" if c in cases else "0" if c in scannees else "-" for c in range(n))
              for i, cases in vus.items()}
    return {"periode": periode, "cases": n, "minutes": minutes,
            "fin": maintenant.replace(tzinfo=timezone.utc).isoformat(), "appareils": lignes}

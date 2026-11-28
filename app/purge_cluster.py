"""Migration V2 : supprime de la base les appareils du réseau du cluster (pods, tunnels Flannel).

Le scanner ne les enregistre plus (V2), mais la base en garde des centaines, archivés pour la
plupart : un pod reçoit une nouvelle IP et une nouvelle MAC à chaque redémarrage.

Usage, dans le pod (kubectl exec) :
    python -m app.purge_cluster                 compte, sans rien toucher
    python -m app.purge_cluster --sauvegarde    écrit seulement une sauvegarde de la base
    python -m app.purge_cluster --confirmer     sauvegarde, puis supprime ; donne avant et après

La sauvegarde (API de sauvegarde de SQLite, cohérente même pendant un scan) est écrite à côté
de la base : laneyes-avant-purge-AAAAMMJJ-HHMMSS.db. Si elle échoue, rien n'est supprimé.
"""
import argparse
import os
import sqlite3
import sys
from datetime import datetime

# Une commande ponctuelle ne lance ni scan ni purge planifiés.
os.environ["AUTO_SCAN_MINUTES"] = "0"
os.environ["DEEP_SCAN_HOURS"] = "0"
os.environ["SCAN_RECORD_RETENTION_DAYS"] = "0"


def _chemin_base(uri: str) -> str:
    if not uri.startswith("sqlite:///"):
        raise SystemExit(f"Base non SQLite ({uri.split(':')[0]}) : migration à faire à la main.")
    return uri[len("sqlite:///"):]


def sauvegarder(chemin: str) -> str:
    cible = os.path.join(os.path.dirname(chemin),
                         f"laneyes-avant-purge-{datetime.now().strftime('%Y%m%d-%H%M%S')}.db")
    source = sqlite3.connect(chemin)
    copie = sqlite3.connect(cible)
    with copie:
        source.backup(copie)
    copie.close()
    source.close()
    os.chmod(cible, 0o600)
    # Contrôle : la copie s'ouvre et contient autant d'appareils que la base.
    n_source = sqlite3.connect(chemin).execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    n_copie = sqlite3.connect(cible).execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    if n_source != n_copie:
        raise RuntimeError(f"sauvegarde incomplète : {n_copie} appareils au lieu de {n_source}")
    return cible


def compter(app):
    from app import db
    from app.models import Device, ScanRecord
    from app.reseaux import cluster, filtre_dans
    with app.app_context():
        dans_cluster = filtre_dans(Device.ip_address, cluster())
        if dans_cluster is None:
            raise SystemExit("CLUSTER_CIDRS non aligné sur un octet : migration à faire à la main.")
        ids = [i for (i,) in db.session.query(Device.id).filter(dans_cluster)]
        return {
            "appareils": Device.query.count(),
            "appareils_cluster": len(ids),
            "dont_archives": Device.query.filter(dans_cluster, Device.archived.is_(True)).count(),
            "passages_cluster": ScanRecord.query.filter(ScanRecord.device_id.in_(ids)).count() if ids else 0,
        }, ids


def supprimer(app, ids):
    from app import db
    from app.models import Device, ScanRecord
    with app.app_context():
        for i in range(0, len(ids), 500):  # par lots : la clause IN de SQLite a une limite
            lot = ids[i:i + 500]
            ScanRecord.query.filter(ScanRecord.device_id.in_(lot)).delete(synchronize_session=False)
            Device.query.filter(Device.id.in_(lot)).delete(synchronize_session=False)
        db.session.commit()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    g = p.add_mutually_exclusive_group()
    g.add_argument("--sauvegarde", action="store_true", help="écrire seulement une sauvegarde")
    g.add_argument("--confirmer", action="store_true", help="sauvegarder puis supprimer")
    args = p.parse_args(argv)

    from app import create_app
    from config import Config
    app = create_app()
    chemin = _chemin_base(app.config.get("SQLALCHEMY_DATABASE_URI") or Config.SQLALCHEMY_DATABASE_URI)

    avant, ids = compter(app)
    print(f"Avant : {avant['appareils']} appareils, dont {avant['appareils_cluster']} dans le réseau "
          f"du cluster ({avant['dont_archives']} archivés) et {avant['passages_cluster']} passages liés.")

    if args.sauvegarde or args.confirmer:
        cible = sauvegarder(chemin)
        print(f"Sauvegarde : {cible} (chmod 600)")
    if not args.confirmer:
        if not args.sauvegarde:
            print("Rien n'est supprimé sans --confirmer.")
        return 0

    supprimer(app, ids)
    apres, _ = compter(app)
    print(f"Après : {apres['appareils']} appareils, dont {apres['appareils_cluster']} dans le réseau du "
          f"cluster ; {avant['appareils'] - apres['appareils']} supprimés.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

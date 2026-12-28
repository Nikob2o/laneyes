import logging
import os
from datetime import datetime, timedelta, timezone

from flask import Flask
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
logger = logging.getLogger(__name__)


def create_app():
    app = Flask(__name__)
    app.config.from_object("config.Config")
    from app.auth import raison_ecritures_fermees
    raison = raison_ecritures_fermees(app.config)
    if raison:
        # Dit une fois, au démarrage ; la page de connexion et chaque refus le redisent.
        logger.warning("Écritures désactivées : %s", raison)
        if not app.config.get("SECRET_KEY") or raison.startswith("SECRET_KEY"):
            app.config["SECRET_KEY"] = None  # jamais de repli sur une clé connue : sessions impossibles
    app.config.update(
        SESSION_COOKIE_NAME="laneyes_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=app.config.get("COOKIE_SECURE", True),
        PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    )

    db.init_app(app)

    from app.routes import main

    app.register_blueprint(main)

    with app.app_context():
        db.create_all()
        _migrer()

    _start_scheduler(app)
    if not (app.debug and os.environ.get("WERKZEUG_RUN_MAIN") != "true"):  # même garde que le planificateur
        from app import dhcp
        dhcp.demarrer(app)

    return app


# Avant cette date, un appareil parti pouvait rester « présent » (vieilles entrées de voisinage).
MIGRATION_PRESENCE = "presence-sondee-2026-12"


def presence_fiable_depuis() -> str | None:
    """Date ISO (UTC) à partir de laquelle la présence enregistrée est vérifiée. None : base neuve."""
    from sqlalchemy import text
    from app.models import ScanRecord

    r = db.session.execute(text("SELECT faite_le FROM migrations WHERE nom = :n"), {"n": MIGRATION_PRESENCE}).first()
    premier = db.session.query(db.func.min(ScanRecord.scan_time)).scalar()
    if not r or premier is None or premier.isoformat(" ") >= str(r[0]):
        return None
    return str(r[0]).replace(" ", "T")


def _migrer():
    """Ajoute les colonnes apparues après la création de la base (create_all ne modifie pas
    une table existante). Idempotent : ne fait rien si la colonne est déjà là."""
    from sqlalchemy import inspect, text

    colonnes = {c["name"] for c in inspect(db.engine).get_columns("devices")}
    ajouts = {
        "archived": "ALTER TABLE devices ADD COLUMN archived BOOLEAN NOT NULL DEFAULT 0",
        "archived_at": "ALTER TABLE devices ADD COLUMN archived_at DATETIME",
        "surveille": "ALTER TABLE devices ADD COLUMN surveille BOOLEAN NOT NULL DEFAULT 0",
        "absences": "ALTER TABLE devices ADD COLUMN absences INTEGER NOT NULL DEFAULT 0",
        "absence_signalee": "ALTER TABLE devices ADD COLUMN absence_signalee BOOLEAN NOT NULL DEFAULT 0",
        "alerte_nouveau_le": "ALTER TABLE devices ADD COLUMN alerte_nouveau_le DATETIME",
        "mdns_nom": "ALTER TABLE devices ADD COLUMN mdns_nom VARCHAR(255)",
        "mdns_modele": "ALTER TABLE devices ADD COLUMN mdns_modele VARCHAR(255)",
        "statut": "ALTER TABLE devices ADD COLUMN statut VARCHAR(10) NOT NULL DEFAULT 'attente'",
        "statut_le": "ALTER TABLE devices ADD COLUMN statut_le DATETIME",
        "statut_auto": "ALTER TABLE devices ADD COLUMN statut_auto BOOLEAN NOT NULL DEFAULT 0",
    }
    with db.engine.begin() as con:
        for nom, sql in ajouts.items():
            if nom not in colonnes:
                con.execute(text(sql))
                logger.info("Migration : colonne devices.%s ajoutée", nom)
        # Carte et journal lisent les relevés par période : sans index, toute la table est relue.
        con.execute(text("CREATE INDEX IF NOT EXISTS ix_scan_records_temps "
                         "ON scan_records (scan_time, device_id, scan_type)"))
        con.execute(text("CREATE TABLE IF NOT EXISTS migrations (nom VARCHAR(80) PRIMARY KEY, faite_le DATETIME)"))
    _migration_unique("os-nmap-peu-fiable-2026-11", _retirer_os_peu_fiable)
    _migration_unique("noms-mdns-nettoyes-2026-11", _nettoyer_noms_mdns)
    _migration_unique("statuts-v4-2026-11", _statuts_initiaux)
    _migration_unique(MIGRATION_PRESENCE, lambda con: 0)  # ne change rien : retient la date


def _migration_unique(nom, fonction):
    """Une migration de données, une seule fois (table migrations)."""
    from sqlalchemy import text

    with db.engine.begin() as con:
        if con.execute(text("SELECT 1 FROM migrations WHERE nom = :n"), {"n": nom}).first():
            return
        n = fonction(con)
        con.execute(text("INSERT INTO migrations (nom, faite_le) VALUES (:n, CURRENT_TIMESTAMP)"), {"n": nom})
        logger.info("Migration %s : %s ligne(s)", nom, n)


def _statuts_initiaux(con) -> int:
    """V4 : les appareils déjà connus passent en « accepté », sauf ceux encore « à identifier »
    (ni nom donné, ni nom mDNS, ni nom de nœud k3s), qui restent « en attente ». Rien n'est
    bloqué ici : la migration ne parle pas à Home Assistant."""
    from sqlalchemy import text

    from app import kube

    try:
        noeuds = set(kube.noms_suggeres(kube.instantane()))
    except Exception:
        noeuds = set()
    lignes = con.execute(text("SELECT id, ip_address, custom_name, mdns_nom FROM devices")).fetchall()
    n = 0
    for i, ip, nom, mdns in lignes:
        if (nom and nom.strip()) or mdns or ip in noeuds:
            con.execute(text("UPDATE devices SET statut = 'accepte', statut_le = CURRENT_TIMESTAMP WHERE id = :i"),
                        {"i": i})
            n += 1
    return n


def _nettoyer_noms_mdns(con) -> int:
    """V3.1 : noms et modèles mDNS enregistrés avant le nettoyage. Le nœud local (rpi4-worker) ne
    se réinterroge pas lui-même : son « rpi4-worker [e4:5f:…] » ne serait jamais réécrit. Le
    « Xserve » de Netatalk sur le NAS non plus, tant qu'aucun vrai modèle ne le remplace."""
    from sqlalchemy import text

    from app.noms import FAUX_MODELES, nettoyer

    n = 0
    lignes = con.execute(text("SELECT id, mdns_nom, mdns_modele FROM devices "
                              "WHERE mdns_nom IS NOT NULL OR mdns_modele IS NOT NULL")).fetchall()
    for i, nom, modele in lignes:
        propre = nettoyer(nom) if nom else nom
        faux = bool(modele) and modele.strip().lower().split(",")[0] in FAUX_MODELES
        if propre != nom or faux:
            con.execute(text("UPDATE devices SET mdns_nom = :nom, mdns_modele = :modele WHERE id = :i"),
                        {"nom": propre or None, "modele": None if faux else modele, "i": i})
            n += 1
    return n


def _retirer_os_peu_fiable(con) -> int:
    """V2.1 : les systèmes enregistrés avant la condition de fiabilité de nmap. Sans vrai port
    ouvert connu (un tcpwrapped ne compte pas), nmap n'avait pas de base : on efface, et la
    fiche affiche le système déduit du nom et du fabricant quand il y en a un."""
    from sqlalchemy import text

    from app.systeme import ports_suffisants

    lignes = con.execute(text("SELECT id, open_ports FROM devices WHERE os_info IS NOT NULL AND os_info != ''"))
    a_effacer = [i for i, ports in lignes if not ports_suffisants(ports)]
    for i in a_effacer:
        con.execute(text("UPDATE devices SET os_info = NULL WHERE id = :i"), {"i": i})
    return len(a_effacer)


def _start_scheduler(app):
    quick_minutes = app.config.get("AUTO_SCAN_MINUTES", 0)
    deep_hours = app.config.get("DEEP_SCAN_HOURS", 0)
    if quick_minutes <= 0 and deep_hours <= 0:
        return

    # Avoid running twice under Flask's reloader
    if app.debug and os.environ.get("WERKZEUG_RUN_MAIN") != "true":
        return

    from apscheduler.schedulers.background import BackgroundScheduler

    from app.scanner import deep_scan, purge_old_scan_records, quick_scan

    def quick_job():
        with app.app_context():
            try:
                quick_scan(app.config["NETWORK_CIDR"])
            except Exception as e:
                logger.error("Auto quick scan failed: %s", e)

    def deep_job():
        with app.app_context():
            try:
                deep_scan(app.config["NETWORK_CIDR"])
            except Exception as e:
                logger.error("Auto deep scan failed: %s", e)

    def purge_job():
        with app.app_context():
            try:
                deleted = purge_old_scan_records(app.config["SCAN_RECORD_RETENTION_DAYS"])
                logger.info("Purged %d old scan records", deleted)
            except Exception as e:
                db.session.rollback()
                logger.error("Scan record purge failed: %s", e)

    scheduler = BackgroundScheduler(daemon=True, timezone="UTC")

    if app.config.get("SCAN_RECORD_RETENTION_DAYS", 0) > 0:
        # First run shortly after startup, then daily
        scheduler.add_job(
            purge_job, "interval", hours=24,
            next_run_time=datetime.now(timezone.utc) + timedelta(minutes=2),
            id="purge-scan-records", max_instances=1, coalesce=True,
        )

    if quick_minutes > 0:
        scheduler.add_job(
            quick_job, "interval", minutes=quick_minutes,
            id="auto-quick-scan", max_instances=1, coalesce=True,
        )
        logger.info("Auto quick scan scheduled every %d minutes", quick_minutes)

    if deep_hours > 0:
        scheduler.add_job(
            deep_job, "interval", hours=deep_hours,
            id="auto-deep-scan", max_instances=1, coalesce=True,
        )
        logger.info("Auto deep scan scheduled every %d hours", deep_hours)

    scheduler.start()

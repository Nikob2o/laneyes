import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "laneyes-dev-key")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{os.path.join(DATA_DIR, 'laneyes.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    # Network settings
    NETWORK_CIDR = os.environ.get("NETWORK_CIDR", "192.168.1.0/24")
    # Réseau des pods et des services k3s : jamais enregistré, montré en direct (vue Cluster)
    CLUSTER_CIDRS = os.environ.get("CLUSTER_CIDRS", "10.42.0.0/16,10.43.0.0/16")
    # V3 : alertes ntfy (vide = pas d'envoi), noms Pi-hole, adresse publique pour les liens
    NTFY_URL = os.environ.get("NTFY_URL", "")
    NTFY_TOPIC = os.environ.get("NTFY_TOPIC", "laneyes")
    NTFY_TOKEN = os.environ.get("NTFY_TOKEN", "")
    PUBLIC_URL = os.environ.get("PUBLIC_URL", "")
    # Un appareil surveillé est signalé absent après N scans rapides manqués d'affilée
    ALERTE_ABSENCES = int(os.environ.get("ALERTE_ABSENCES", "3"))
    # Au-delà de ce nombre de nouveaux appareils dans un même scan, une seule alerte résumée
    ALERTE_RESUME_AU_DELA = int(os.environ.get("ALERTE_RESUME_AU_DELA", "5"))
    PIHOLE_URL = os.environ.get("PIHOLE_URL", "")
    PIHOLE_PASSWORD = os.environ.get("PIHOLE_PASSWORD", "")
    # Sonde mDNS à chaque scan rapide (0 = désactivée), durée d'écoute en secondes
    MDNS_SECONDES = float(os.environ.get("MDNS_SECONDES", "2.5"))
    SCAN_TIMEOUT = int(os.environ.get("SCAN_TIMEOUT", "30"))
    # Auto quick scan (set to 0 to disable)
    AUTO_SCAN_MINUTES = int(os.environ.get("AUTO_SCAN_MINUTES", "15"))
    # Auto deep scan (set to 0 to disable)
    DEEP_SCAN_HOURS = int(os.environ.get("DEEP_SCAN_HOURS", "24"))
    # Kill a deep scan running longer than this (seconds); a /24 takes ~3 min
    DEEP_SCAN_TIMEOUT = int(os.environ.get("DEEP_SCAN_TIMEOUT", "1800"))
    # Scan history kept, in days (set to 0 to keep everything)
    SCAN_RECORD_RETENTION_DAYS = int(os.environ.get("SCAN_RECORD_RETENTION_DAYS", "30"))

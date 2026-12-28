import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)


class Config:
    # Aucune valeur par défaut : sans clé solide (Secret laneyes-auth), les écritures sont refusées.
    SECRET_KEY = os.environ.get("SECRET_KEY", "")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{os.path.join(DATA_DIR, 'laneyes.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    # Network settings
    NETWORK_CIDR = os.environ.get("NETWORK_CIDR", "192.168.1.0/24")
    # Réseau des pods et des services k3s : jamais enregistré, montré en direct (vue Cluster)
    CLUSTER_CIDRS = os.environ.get("CLUSTER_CIDRS", "10.42.0.0/16,10.43.0.0/16")
    # V3 : alertes ntfy (URL et jeton requis, sinon alertes désactivées), adresse publique pour les liens
    NTFY_URL = os.environ.get("NTFY_URL", "")
    NTFY_TOPIC = os.environ.get("NTFY_TOPIC", "laneyes")
    NTFY_TOKEN = os.environ.get("NTFY_TOKEN", "")
    PUBLIC_URL = os.environ.get("PUBLIC_URL", "")
    # Un appareil surveillé est signalé absent après N scans rapides manqués d'affilée
    ALERTE_ABSENCES = int(os.environ.get("ALERTE_ABSENCES", "3"))
    # Au-delà de ce nombre de nouveaux appareils dans un même scan, une seule alerte résumée
    ALERTE_RESUME_AU_DELA = int(os.environ.get("ALERTE_RESUME_AU_DELA", "5"))
    # V4 : Home Assistant (intégration livebox, interrupteurs « accès Internet »)
    # CPU et mémoire du zoom, en lecture seule ; injoignable, le zoom le dit et marche sans.
    PROMETHEUS_URL = os.environ.get("PROMETHEUS_URL", "http://monitoring-kube-prometheus-prometheus.monitoring:9090")
    HA_URL = os.environ.get("HA_URL", "")
    HA_TOKEN = os.environ.get("HA_TOKEN", "")
    # Clé HMAC des boutons Accepter / Bloquer des notifications ntfy (scellée par ops)
    LANEYES_ACTIONS_KEY = os.environ.get("LANEYES_ACTIONS_KEY", "")
    # Mot de passe des écritures (scellé) ; sans lui, écritures refusées hors boucle locale
    LANEYES_MOT_DE_PASSE = os.environ.get("LANEYES_MOT_DE_PASSE", "")
    # Tests et poste de dev seulement : écritures permises en boucle locale sans mot de passe
    LANEYES_ECRITURE_LOCALE = os.environ.get("LANEYES_ECRITURE_LOCALE", "0") == "1"
    COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "1") == "1"
    # V4.1 baux fixes de Pi-hole (renseignés par ops, pas d'API Pi-hole) : « MAC=IP » ou « MAC »,
    # séparés par des virgules. Leurs MAC ne sont jamais auto-bloquées ; une IP de bail qui répond
    # avec une autre MAC déclenche l'alerte « usurpation possible ».
    LANEYES_BAUX_FIXES = os.environ.get("LANEYES_BAUX_FIXES", "")
    # Au-delà de N nouveaux appareils dans un scan, le mode strict se suspend pour ce scan
    STRICT_SUSPENDU_AU_DELA = int(os.environ.get("STRICT_SUSPENDU_AU_DELA", "5"))
    # Si posée, les écritures exigent l'en-tête X-Laneyes-Ingress ajouté par l'ingress
    LANEYES_INGRESS_SECRET = os.environ.get("LANEYES_INGRESS_SECRET", "")
    # V5 : écoute passive des demandes DHCP (empreinte par MAC). Interface vide = toutes.
    DHCP_ECOUTE = os.environ.get("DHCP_ECOUTE", "1") == "1"
    DHCP_INTERFACE = os.environ.get("DHCP_INTERFACE", "")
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

from datetime import datetime, timezone

from app import db


class Device(db.Model):
    """A device discovered on the network, identified by MAC address."""

    __tablename__ = "devices"

    id = db.Column(db.Integer, primary_key=True)
    mac_address = db.Column(db.String(17), unique=True, nullable=False, index=True)
    ip_address = db.Column(db.String(45))
    hostname = db.Column(db.String(255))
    custom_name = db.Column(db.String(255))
    vendor = db.Column(db.String(255))
    os_info = db.Column(db.String(255))
    open_ports = db.Column(db.Text)  # JSON string
    first_seen = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc)
    )
    last_seen = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc)
    )
    is_online = db.Column(db.Boolean, default=True)
    notes = db.Column(db.Text)
    # Archivé : masqué des listes, jamais supprimé. Un appareil archivé qui revient sur le
    # réseau (last_seen > archived_at) réapparaît de lui-même, sans toucher au scanner.
    archived = db.Column(db.Boolean, nullable=False, default=False, server_default="0")
    archived_at = db.Column(db.DateTime)
    # V3 : surveillance et noms découverts
    surveille = db.Column(db.Boolean, nullable=False, default=False, server_default="0")
    absences = db.Column(db.Integer, nullable=False, default=0, server_default="0")  # scans rapides manqués d'affilée
    absence_signalee = db.Column(db.Boolean, nullable=False, default=False, server_default="0")
    alerte_nouveau_le = db.Column(db.DateTime)  # anti-rafale : une alerte « nouvel appareil » par MAC et par 24 h
    mdns_nom = db.Column(db.String(255))      # nom annoncé en mDNS (« iPhone de N »)
    mdns_modele = db.Column(db.String(255))   # modèle annoncé (« MacBookPro18,1 »)
    # V4 : statut voulu. « attente » ne bloque rien : l'appareil est seulement signalé.
    statut = db.Column(db.String(10), nullable=False, default="attente", server_default="attente")
    statut_le = db.Column(db.DateTime)
    statut_auto = db.Column(db.Boolean, nullable=False, default=False, server_default="0")  # bloqué par le mode strict

    scans = db.relationship("ScanRecord", backref="device", lazy="dynamic")

    def display_name(self):
        return self.custom_name or self.hostname or self.ip_address

    def to_dict(self):
        return {
            "id": self.id,
            "mac_address": self.mac_address,
            "ip_address": self.ip_address,
            "hostname": self.hostname,
            "custom_name": self.custom_name,
            "display_name": self.display_name(),
            "vendor": self.vendor,
            "os_info": self.os_info,
            "open_ports": self.open_ports,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "is_online": self.is_online,
            "notes": self.notes,
            "archived": bool(self.archived),
            "archived_at": self.archived_at.isoformat() if self.archived_at else None,
            "surveille": bool(self.surveille),
            "absences": self.absences or 0,
            "mdns_nom": self.mdns_nom,
            "mdns_modele": self.mdns_modele,
            "statut": self.statut or "attente",
            "statut_le": self.statut_le.isoformat() if self.statut_le else None,
            "statut_auto": bool(self.statut_auto),
        }


class ScanRecord(db.Model):
    """Historical record of each time a device was seen during a scan."""

    __tablename__ = "scan_records"

    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("devices.id"), nullable=False)
    ip_address = db.Column(db.String(45))
    scan_time = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc)
    )
    scan_type = db.Column(db.String(50))  # "quick", "deep"

    def to_dict(self):
        return {
            "id": self.id,
            "device_id": self.device_id,
            "ip_address": self.ip_address,
            "scan_time": self.scan_time.isoformat() if self.scan_time else None,
            "scan_type": self.scan_type,
        }


class PortEvent(db.Model):
    """Historique des ports d'un appareil, relevé par les scans approfondis (V3)."""

    __tablename__ = "port_events"

    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("devices.id"), nullable=False, index=True)
    port = db.Column(db.Integer, nullable=False)
    protocol = db.Column(db.String(8), default="tcp")
    service = db.Column(db.String(100))
    changement = db.Column(db.String(10), nullable=False)  # "initial", "ouvert", "ferme"
    vu_le = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)

    def to_dict(self):
        return {
            "port": self.port, "protocol": self.protocol, "service": self.service,
            "changement": self.changement, "vu_le": self.vu_le.isoformat() if self.vu_le else None,
        }


class Notification(db.Model):
    """Journal des alertes envoyées (ou retenues par le silence), pour la page Alertes (V3)."""

    __tablename__ = "notifications"

    id = db.Column(db.Integer, primary_key=True)
    genre = db.Column(db.String(20), nullable=False, index=True)  # nouveau, resume, absent, retour, ports, test
    titre = db.Column(db.String(255), nullable=False)
    message = db.Column(db.Text)
    device_id = db.Column(db.Integer, db.ForeignKey("devices.id"))
    etat = db.Column(db.String(20), nullable=False)  # envoyee, silence, echec, non_configure
    envoyee_le = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)

    def to_dict(self):
        return {
            "id": self.id, "genre": self.genre, "titre": self.titre, "message": self.message,
            "device_id": self.device_id, "etat": self.etat,
            "envoyee_le": self.envoyee_le.isoformat() if self.envoyee_le else None,
        }


class Geste(db.Model):
    """Journal des acceptations et blocages (V4) : origine, adresse, résultat côté Home Assistant."""

    __tablename__ = "gestes"

    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("devices.id"), nullable=False, index=True)
    statut = db.Column(db.String(10), nullable=False)       # attente, accepte, bloque
    origine = db.Column(db.String(10), nullable=False)      # fiche, ntfy, auto, strict, migration
    client = db.Column(db.String(64))                       # adresse du client (X-Forwarded-For sinon TCP)
    resultat = db.Column(db.String(20), nullable=False)     # ok, sans_ha, entite_absente, indisponible, echec, rien_a_faire
    etat_ha = db.Column(db.String(20))                      # on, off, unavailable… relu après le geste
    detail = db.Column(db.String(255))
    quand = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)

    def to_dict(self):
        return {
            "id": self.id, "device_id": self.device_id, "statut": self.statut, "origine": self.origine,
            "client": self.client, "resultat": self.resultat, "etat_ha": self.etat_ha, "detail": self.detail,
            "quand": self.quand.isoformat() if self.quand else None,
        }


class EmpreinteDhcp(db.Model):
    """Empreinte DHCP d'une MAC (V5) : la référence à laquelle chaque nouvelle demande est
    comparée. Indépendante de devices : une MAC peut demander une adresse avant d'être scannée."""

    __tablename__ = "empreintes_dhcp"

    mac_address = db.Column(db.String(17), primary_key=True)
    parametres = db.Column(db.String(255))  # option 55, « 1,3,6,15,… » dans l'ordre reçu
    classe = db.Column(db.String(255))      # option 60 (« android-dhcp-14 », « MSFT 5.0 »…)
    nom = db.Column(db.String(255))         # option 12
    premiere_vue = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    derniere_vue = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    vues = db.Column(db.Integer, nullable=False, default=0)
    ecarts = db.Column(db.Integer, nullable=False, default=0)

    def to_dict(self):
        return {
            "parametres": self.parametres, "classe": self.classe, "nom": self.nom,
            "premiere_vue": self.premiere_vue.isoformat() if self.premiere_vue else None,
            "derniere_vue": self.derniere_vue.isoformat() if self.derniere_vue else None,
            "vues": self.vues or 0, "ecarts": self.ecarts or 0,
        }


class JetonUtilise(db.Model):
    """Nonces des jetons d'action ntfy déjà consommés : un bouton ne sert qu'une fois (V4)."""

    __tablename__ = "jetons_utilises"

    nonce = db.Column(db.String(32), primary_key=True)
    utilise_le = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class Reglage(db.Model):
    """Réglages modifiables depuis l'interface (clé, valeur texte)."""

    __tablename__ = "reglages"

    cle = db.Column(db.String(50), primary_key=True)
    valeur = db.Column(db.Text)


class ScanEvent(db.Model):
    """Event log for each scan attempt (start/end, status, errors)."""

    __tablename__ = "scan_events"

    id = db.Column(db.Integer, primary_key=True)
    scan_type = db.Column(db.String(50), index=True)  # "quick", "deep"
    target = db.Column(db.String(100))  # network CIDR or single IP
    status = db.Column(db.String(20), index=True)  # "success", "failed", "partial"
    message = db.Column(db.Text)  # summary or error message
    hosts_found = db.Column(db.Integer, default=0)
    new_devices = db.Column(db.Integer, default=0)
    started_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc), index=True
    )
    finished_at = db.Column(db.DateTime)
    duration_ms = db.Column(db.Integer)

    def to_dict(self):
        return {
            "id": self.id,
            "scan_type": self.scan_type,
            "target": self.target,
            "status": self.status,
            "message": self.message,
            "hosts_found": self.hosts_found,
            "new_devices": self.new_devices,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "duration_ms": self.duration_ms,
        }

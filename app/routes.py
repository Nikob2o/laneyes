import hmac
import os
import re
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import Blueprint, Response, current_app, jsonify, redirect, render_template, request, session
from sqlalchemy import and_, func, or_

from app import alertes, auth, carte, db, dhcp, ha, jetons, journal, kube, liaisons, mesures, reseaux, scanner, statuts, systeme
from app.models import Device, EmpreinteDhcp, Geste, Notification, PortEvent, ScanRecord, ScanEvent
from app.scanner import _get_local_info, quick_scan, deep_scan
from config import Config

main = Blueprint("main", __name__)


# --- V4 : garde des écritures -----------------------------------------------------------------
# Laneyes est en réseau hôte : tout le LAN atteint 192.168.42.50:5000 sans passer par l'ingress.
# Une écriture (bloquer, accepter, nommer, archiver, surveiller, lancer un scan) n'est acceptée
# que si elle vient de l'ingress : soit l'en-tête secret X-Laneyes-Ingress (obligatoire dès que
# LANEYES_INGRESS_SECRET est posée), soit, sans secret, une adresse TCP de nœud k3s (InternalIP,
# lue dans l'API) ou la boucle locale. Pas tout le réseau du cluster : un pod quelconque n'écrit pas.
# Limite écrite dans doc/securite.md : un processus en réseau hôte sur un nœud passe aussi.

def _adresses_noeuds() -> set:
    donnees = kube.instantane()
    return {a for n in donnees.get("noeuds", []) for a in n["ips"]} if donnees.get("disponible") else set()


def ecriture_autorisee() -> bool:
    secret = current_app.config.get("LANEYES_INGRESS_SECRET") or ""
    if secret:
        return hmac.compare_digest(request.headers.get("X-Laneyes-Ingress", ""), secret)
    adresse = request.remote_addr or ""
    return adresse in ("127.0.0.1", "::1") or adresse in _adresses_noeuds()


def _client() -> str:
    """Adresse du client pour le journal : X-Forwarded-For posé par l'ingress, sinon TCP."""
    xff = request.headers.get("X-Forwarded-For", "")
    return (xff.split(",")[0].strip() if xff else request.remote_addr or "")[:64]


def ecriture(vue):
    """Garde des écritures, dans l'ordre : même origine (anti-CSRF), chemin réseau (couche de
    plus, sans compter dessus), puis session ouverte par le mot de passe."""
    @wraps(vue)
    def garde(*args, **kwargs):
        refus = None
        if not auth.meme_origine():
            refus = ("Requête refusée : elle ne vient pas de Laneyes.", 403, False)
        elif not ecriture_autorisee():
            refus = ("Modification refusée : passez par laneyes.home-fonta.fr.", 403, False)
        elif auth.configure():
            if not auth.connecte():
                refus = ("Connexion requise pour modifier.", 401, True)
        elif not auth.ecriture_locale_permise():
            refus = ("Modifications désactivées : " + auth.raison_ecritures_fermees(current_app.config), 403, False)
        if refus:
            current_app.logger.warning("Écriture refusée depuis %s (%s) : %s %s", _client(), refus[1],
                                       request.method, request.path)
            return jsonify({"error": refus[0], "connexion": refus[2]}), refus[1]
        return vue(*args, **kwargs)
    return garde


@main.route("/connexion", methods=["GET", "POST"])
def connexion():
    suite = request.values.get("suite", "")
    suite = suite if suite.startswith("#/") or suite == "" else ""  # jamais une URL externe
    erreur = None
    if not auth.configure():
        erreur = "Les modifications sont désactivées : " + auth.raison_ecritures_fermees(current_app.config)
    elif request.method == "POST":
        adresse = _client()
        if not auth.meme_origine():
            erreur = "Requête refusée."
        elif auth.trop_d_essais(adresse):
            erreur = "Trop d'essais. Réessayez dans un quart d'heure."
        elif auth.mot_de_passe_valide(request.form.get("mot_de_passe", "")):
            auth.effacer_echecs(adresse)
            session.clear()
            session["auth"] = True
            session.permanent = True
            return redirect("/" + suite)
        else:
            auth.noter_echec(adresse)
            erreur = "Mot de passe incorrect."
    if not auth.configure():
        code = 403 if request.method == "POST" else 200
    else:
        code = 429 if erreur and erreur.startswith("Trop") else (401 if erreur and request.method == "POST" else 200)
    return render_template("connexion.html", erreur=erreur, suite=suite), code


@main.route("/deconnexion", methods=["POST"])
def deconnexion():
    if auth.meme_origine():
        session.clear()
    return redirect("/")


@main.route("/api/session")
def api_session():
    return jsonify({"connecte": auth.connecte(), "mot_de_passe_configure": auth.configure()})


# Un appareil hors ligne depuis plus longtemps que ça est un « fantôme ».
JOURS_FANTOME = 7


def _maintenant() -> datetime:
    """UTC sans fuseau : c'est ainsi que SQLite rend les dates stockées par le scanner."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _visible():
    """Les appareils affichés : non archivés (ou archivés puis revus sur le réseau), hors cluster.
    Les pods et tunnels d'avant la V2 restent en base jusqu'à la purge, mais ne s'affichent plus."""
    return and_(
        or_(
            Device.archived.is_(False),
            and_(Device.archived_at.isnot(None), Device.last_seen > Device.archived_at),
        ),
        reseaux.filtre_hors_cluster(Device.ip_address),
    )


def _suggestions() -> dict:
    """IP d'un nœud k3s -> nom suggéré (API Kubernetes, en cache une minute)."""
    return kube.noms_suggeres(kube.instantane())


def _sans_nom(suggestions=None):
    """À identifier : ni nom donné, ni nom suggéré (nœud k3s, mDNS). Une adresse IPv6
    seule (fe80::, réseau « autre ») n'y compte pas : c'est une interface, pas un appareil."""
    condition = and_(or_(Device.custom_name.is_(None), Device.custom_name == ""),
                     Device.mdns_nom.is_(None),
                     or_(Device.ip_address.is_(None), ~Device.ip_address.contains(":")))
    ips = list((suggestions if suggestions is not None else _suggestions()).keys())
    if ips:
        condition = and_(condition, or_(Device.ip_address.is_(None), Device.ip_address.notin_(ips)))
    return condition


def _dict(device, suggestions) -> dict:
    """to_dict + réseau et nom suggéré. Le nom suggéré ne s'écrit jamais dans custom_name."""
    d = device.to_dict()
    d["reseau"] = reseaux.classer(device.ip_address)
    s = suggestions.get(device.ip_address)
    d["nom_suggere"] = s["nom"] if s else None
    d["nom_suggere_detail"] = s["detail"] if s else None
    d["nom_affiche"], d["nom_source"] = alertes.nom_et_source(device, suggestions)
    sy = systeme.decrire(device)
    d["systeme"], d["systeme_source"], d["systeme_confiance"] = sy["systeme"], sy["source"], sy["confiance"]
    return d


def _fantomes(maintenant: datetime):
    limite = maintenant - timedelta(days=JOURS_FANTOME)
    return Device.query.filter(_visible(), Device.is_online.is_(False), Device.last_seen < limite)


@main.route("/")
def index():
    return render_template(
        "index.html",
        reseau=Config.NETWORK_CIDR,
        # Le réseau des pods (10.42.0.0/16) ; celui des services n'a pas d'hôte à montrer.
        cidrs_cluster=str(reseaux.cluster()[0]) if reseaux.cluster() else "",
        cadence_rapide=Config.AUTO_SCAN_MINUTES,
        cadence_approfondi=Config.DEEP_SCAN_HOURS,
    )


# --- API : scans ---


@main.route("/api/scan/quick", methods=["POST"])
@ecriture
def api_quick_scan():
    data = request.get_json(silent=True) or {}
    network = data.get("network", Config.NETWORK_CIDR)
    result = quick_scan(network)
    return jsonify(result)


@main.route("/api/scan/deep", methods=["POST"])
@ecriture
def api_deep_scan():
    data = request.get_json(silent=True) or {}
    target_ip = data.get("target_ip")
    network = data.get("network", Config.NETWORK_CIDR)
    result = deep_scan(network, target_ip)
    return jsonify(result)


# --- API : appareils ---


@main.route("/api/devices")
def api_devices():
    """Liste des appareils visibles.

    status : online | offline | (rien = tous) ; a_identifier=1 : sans nom donné ;
    q : nom, nom d'hôte, IP ou MAC ; archives=1 : les archivés seulement.
    """
    status = request.args.get("status")
    suggestions = _suggestions()
    query = Device.query
    if request.args.get("archives") == "1":
        query = query.filter(~_visible())
    else:
        query = query.filter(_visible())
    if status == "online":
        query = query.filter(Device.is_online.is_(True))
    elif status == "offline":
        query = query.filter(Device.is_online.is_(False))
    if request.args.get("a_identifier") == "1":
        query = query.filter(_sans_nom(suggestions))
    if request.args.get("reseau") == "maison":
        dans = reseaux.filtre_dans(Device.ip_address, reseaux.maison())
        if dans is not None:
            query = query.filter(dans)
    q = (request.args.get("q") or "").strip()
    if q:
        motif = f"%{q}%"
        query = query.filter(or_(
            Device.custom_name.ilike(motif), Device.hostname.ilike(motif),
            Device.ip_address.ilike(motif), Device.mac_address.ilike(motif),
            Device.vendor.ilike(motif),
        ))
    devices = query.order_by(Device.is_online.desc(), Device.last_seen.desc()).all()
    if q and not devices:
        # Un nom suggéré n'est pas en base : la recherche « rpi4-worker » le retrouve par son IP.
        ips = [ip for ip, s in suggestions.items() if q.lower() in s["nom"].lower()]
        if ips:
            devices = (Device.query.filter(_visible(), Device.ip_address.in_(ips))
                       .order_by(Device.ip_address).all())
    return jsonify([_dict(d, suggestions) for d in devices])


@main.route("/api/devices/counts")
def api_device_counts():
    """Compteurs de la barre latérale et des filtres."""
    visibles = Device.query.filter(_visible())
    donnees = kube.instantane()
    suggestions = kube.noms_suggeres(donnees)
    maison = reseaux.filtre_dans(Device.ip_address, reseaux.maison())
    en_maison = visibles.filter(maison) if maison is not None else visibles
    return jsonify({
        "total": visibles.count(),
        "online": visibles.filter(Device.is_online.is_(True)).count(),
        "offline": visibles.filter(Device.is_online.is_(False)).count(),
        "a_identifier": visibles.filter(_sans_nom(suggestions)).count(),
        "fantomes": _fantomes(_maintenant()).count(),
        "maison_online": en_maison.filter(Device.is_online.is_(True)).count(),
        "maison_a_identifier": en_maison.filter(_sans_nom(suggestions)).count(),
        "cluster_pods": _pods_du_cluster(donnees) if donnees.get("disponible") else None,
    })


def _pods_du_cluster(donnees) -> int:
    return sum(1 for p in donnees["pods"] if reseaux.classer(p["ip"]) == "cluster")


def _noeud_local(donnees) -> str | None:
    """Le nœud où tourne Laneyes (hostNetwork : son IP locale est celle du nœud)."""
    nom = os.environ.get("NODE_NAME")
    if nom:
        return nom
    local = _get_local_info()
    if local:
        for n in donnees["noeuds"]:
            if local["ip"] in n["ips"]:
                return n["nom"]
    return None


def _vue_cluster(donnees) -> dict:
    cidrs = [str(r) for r in reseaux.cluster()]
    if not donnees.get("disponible"):
        return {"disponible": False, "raison": donnees.get("raison"), "cidrs": cidrs}
    # Seulement ce que lisent la carte et la liste ; la santé des pods est servie au zoom.
    pods = [{c: p.get(c) for c in ("nom", "app", "suffixe", "namespace", "ip", "noeud", "reseau_hote")}
            for p in donnees["pods"] if reseaux.classer(p["ip"]) == "cluster"]
    ici = _noeud_local(donnees)
    par_noeud = {}
    for p in pods:
        par_noeud[p["noeud"]] = par_noeud.get(p["noeud"], 0) + 1
    noeuds = [{**n, "pods": par_noeud.get(n["nom"], 0), "ici": n["nom"] == ici} for n in donnees["noeuds"]]
    return {"disponible": True, "cidrs": cidrs, "noeud_local": ici, "noeuds": noeuds, "pods": pods,
            # Hors des comptes de la carte (ils ont l'adresse du nœud), mais montrés sur leur nœud au zoom.
            "pods_hote": [{c: p.get(c) for c in ("nom", "app", "namespace", "noeud")}
                          for p in donnees["pods"] if p.get("reseau_hote")]}


@main.route("/api/cluster")
def api_cluster():
    """Vue Cluster, en direct depuis l'API Kubernetes : rien n'est enregistré."""
    return jsonify(_vue_cluster(kube.instantane()))


@main.route("/api/carte")
def api_carte():
    """Tout l'écran d'accueil en une requête : appareils, cluster, liaisons, débits, présence.
    Home Assistant n'y est jamais attendu ; l'API Kubernetes ne l'est que sans relevé récent
    (premier appel après un démarrage)."""
    from app import presence_fiable_depuis
    periode = request.args.get("periode", "24h")
    if periode not in carte.PERIODES:
        return jsonify({"error": "période inconnue"}), 400
    maintenant = _maintenant()
    suggestions = _suggestions()
    devices = Device.query.filter(_visible()).order_by(Device.id).all()
    dernier = ScanEvent.query.filter_by(scan_type="quick").order_by(ScanEvent.started_at.desc()).first()
    maison = reseaux.maison()
    releve = liaisons.instantane()
    # La Livebox voit aussi des machines que Laneyes n'affiche pas (archivées) : on ne les envoie pas.
    macs = {(d.mac_address or "").upper() for d in devices}
    releve["liaisons"] = {m: v for m, v in releve["liaisons"].items() if m in macs}
    releve["places"] = {m: v for m, v in liaisons.places().items() if m in macs}
    return jsonify({
        "maintenant": maintenant.isoformat(),
        "passerelle": str(maison[0].network_address + 1) if maison else None,
        "seuil_absences": current_app.config.get("ALERTE_ABSENCES", 3),
        "appareils": [{**_dict(d, suggestions), "blocage_refuse": statuts.protection(d)} for d in devices],
        "cluster": _vue_cluster(kube.instantane()),
        "livebox": releve,
        "fiable_depuis": presence_fiable_depuis(),
        "presence": carte.presence({d.id for d in devices}, periode, maintenant),
        "scan": {"en_cours": scanner.scan_en_cours(), "dernier": dernier.to_dict() if dernier else None,
                 "cadence_minutes": current_app.config.get("AUTO_SCAN_MINUTES", 0)},
    })


@main.route("/api/zoom/noeud/<nom>")
def api_zoom_noeud(nom):
    vue = mesures.cluster(nom, kube.instantane())
    return jsonify(vue) if vue else (jsonify({"error": "nœud inconnu"}), 404)


@main.route("/api/zoom/port/<port>")
def api_zoom_port(port):
    if not re.fullmatch(r"ETH\d", port):
        return jsonify({"error": "port inconnu"}), 404
    return jsonify(mesures.debits(port))


@main.route("/api/devices/<int:device_id>")
def api_device_detail(device_id):
    device = db.get_or_404(Device, device_id)
    d = _dict(device, _suggestions())
    empreinte = db.session.get(EmpreinteDhcp, device.mac_address)  # V5 : None si jamais vue en DHCP
    d["dhcp"] = empreinte.to_dict() if empreinte else None
    d["blocage_refuse"] = statuts.protection(device)
    return jsonify(d)


@main.route("/api/devices/<int:device_id>", methods=["PUT"])
@ecriture
def api_update_device(device_id):
    device = db.get_or_404(Device, device_id)
    data = request.get_json()

    if "custom_name" in data:
        device.custom_name = (data["custom_name"] or "").strip() or None
    if "notes" in data:
        device.notes = data["notes"] or None
    if "surveille" in data:
        device.surveille = bool(data["surveille"])
        if not device.surveille:
            device.absences, device.absence_signalee = 0, False

    db.session.commit()
    return jsonify(device.to_dict())


@main.route("/api/devices/<int:device_id>", methods=["DELETE"])
@ecriture
def api_delete_device(device_id):
    device = db.get_or_404(Device, device_id)
    ScanRecord.query.filter_by(device_id=device.id).delete()
    db.session.delete(device)
    db.session.commit()
    return jsonify({"status": "deleted"})


@main.route("/api/devices/<int:device_id>/archive", methods=["POST"])
@ecriture
def api_archive_device(device_id):
    device = db.get_or_404(Device, device_id)
    device.archived = True
    device.archived_at = _maintenant()
    db.session.commit()
    return jsonify(device.to_dict())


@main.route("/api/devices/<int:device_id>/unarchive", methods=["POST"])
@ecriture
def api_unarchive_device(device_id):
    device = db.get_or_404(Device, device_id)
    device.archived = False
    device.archived_at = None
    db.session.commit()
    return jsonify(device.to_dict())


@main.route("/api/devices/archive-ghosts", methods=["POST"])
@ecriture
def api_archive_ghosts():
    """Archive en une fois les appareils hors ligne depuis plus de 7 jours.
    Sans {"confirm": true}, ne fait rien et dit combien seraient archivés."""
    maintenant = _maintenant()
    fantomes = _fantomes(maintenant).all()
    data = request.get_json(silent=True) or {}
    if data.get("confirm") is not True:
        return jsonify({"archived": 0, "would_archive": len(fantomes)}), 400
    for device in fantomes:
        device.archived = True
        device.archived_at = maintenant
    db.session.commit()
    return jsonify({"archived": len(fantomes)})


@main.route("/api/devices/<int:device_id>/presence")
def api_device_presence(device_id):
    """Présence jour par jour (UTC) sur les N derniers jours, d'après scan_records."""
    db.get_or_404(Device, device_id)
    jours = max(1, min(request.args.get("days", 14, type=int), 30))
    aujourd_hui = _maintenant().date()
    debut = aujourd_hui - timedelta(days=jours - 1)
    vus = {
        r.scan_time.date()
        for r in ScanRecord.query.with_entities(ScanRecord.scan_time)
        .filter(ScanRecord.device_id == device_id)
        .filter(ScanRecord.scan_time >= datetime.combine(debut, datetime.min.time()))
    }
    return jsonify([
        {"date": (debut + timedelta(days=i)).isoformat(), "present": (debut + timedelta(days=i)) in vus}
        for i in range(jours)
    ])


# --- API : historique ---


@main.route("/api/devices/<int:device_id>/history")
def api_device_history(device_id):
    db.get_or_404(Device, device_id)
    records = (
        ScanRecord.query.filter_by(device_id=device_id)
        .order_by(ScanRecord.scan_time.desc())
        .limit(100)
        .all()
    )
    return jsonify([r.to_dict() for r in records])


@main.route("/api/history")
def api_global_history():
    limit = request.args.get("limit", 200, type=int)
    records = (
        ScanRecord.query.order_by(ScanRecord.scan_time.desc())
        .limit(limit)
        .all()
    )
    return jsonify([r.to_dict() for r in records])


# --- API : vue d'ensemble ---


@main.route("/api/dashboard")
def api_dashboard():
    maintenant = _maintenant()
    semaine = maintenant - timedelta(days=7)
    visibles = Device.query.filter(_visible())

    total = visibles.count()
    online = visibles.filter(Device.is_online.is_(True)).count()

    dernier = ScanEvent.query.order_by(ScanEvent.started_at.desc()).first()
    last_scan = None
    if dernier:
        last_scan = {
            "started_at": dernier.started_at.isoformat(),
            "status": dernier.status,
            "scan_type": dernier.scan_type,
            "hosts_found": dernier.hosts_found,
            "duration_ms": dernier.duration_ms,
            "age_seconds": int((maintenant - dernier.started_at.replace(tzinfo=None)).total_seconds()),
        }

    # Courbe : maximum d'hôtes vus par un scan rapide réussi, jour par jour, 7 jours.
    debut = (maintenant - timedelta(days=6)).date()
    maxima = {}
    for ev in (ScanEvent.query
               .filter(ScanEvent.scan_type == "quick", ScanEvent.status != "failed")
               .filter(ScanEvent.started_at >= datetime.combine(debut, datetime.min.time()))):
        jour = ev.started_at.date().isoformat()
        maxima[jour] = max(maxima.get(jour, 0), ev.hosts_found or 0)
    timeline = []
    for i in range(7):
        jour = (debut + timedelta(days=i)).isoformat()
        timeline.append({"date": jour, "hosts": maxima.get(jour)})

    suggestions = _suggestions()
    nouveaux = (visibles.filter(Device.first_seen >= semaine)
                .order_by(Device.first_seen.desc()).limit(6).all())
    en_ligne = (visibles.filter(Device.is_online.is_(True))
                .order_by(Device.custom_name.is_(None), Device.custom_name, Device.ip_address).all())

    return jsonify({
        "stats": {
            "total_devices": total,
            "online": online,
            "offline": total - online,
            "new_this_week": visibles.filter(Device.first_seen >= semaine).count(),
            "unnamed": visibles.filter(_sans_nom(suggestions)).count(),
            "ghosts": _fantomes(maintenant).count(),
            "last_scan": last_scan,
        },
        "timeline": timeline,
        "new_devices": [_dict(d, suggestions) for d in nouveaux],
        "online_devices": [_dict(d, suggestions) for d in en_ligne],
    })


# --- API : stats ---


@main.route("/api/stats")
def api_stats():
    visibles = Device.query.filter(_visible())
    total = visibles.count()
    online = visibles.filter(Device.is_online.is_(True)).count()
    return jsonify({
        "total_devices": total,
        "online": online,
        "offline": total - online,
        "total_scans": ScanRecord.query.count(),
    })


# --- API : journal des scans ---


@main.route("/api/events")
def api_events():
    scan_type = request.args.get("type")  # quick, deep
    status = request.args.get("status")  # success, failed, partial
    limit = request.args.get("limit", 200, type=int)

    query = ScanEvent.query
    if scan_type in ("quick", "deep"):
        query = query.filter_by(scan_type=scan_type)
    if status in ("success", "failed", "partial"):
        query = query.filter_by(status=status)

    events = query.order_by(ScanEvent.started_at.desc()).limit(limit).all()
    return jsonify([e.to_dict() for e in events])


@main.route("/api/journal")
def api_journal():
    """Ce qui s'est passé sur le réseau en 7 jours : arrivées, départs, retours, gestes, alertes."""
    suggestions = _suggestions()
    devices = Device.query.filter(_visible()).all()
    noms = {d.id: alertes.nom_et_source(d, suggestions)[0] for d in devices}
    seuil = current_app.config.get("ALERTE_ABSENCES", 3)
    from app import presence_fiable_depuis
    return jsonify({"jours": journal.JOURS, "seuil_absences": seuil, "fiable_depuis": presence_fiable_depuis(),
                    "cadence_minutes": current_app.config.get("AUTO_SCAN_MINUTES", 0),
                    "evenements": journal.evenements(devices, noms, seuil, _maintenant())})


@main.route("/api/events/<int:event_id>")
def api_event_detail(event_id):
    event = db.get_or_404(ScanEvent, event_id)
    return jsonify(event.to_dict())


@main.route("/api/events", methods=["DELETE"])
@ecriture
def api_events_clear():
    ScanEvent.query.delete()
    db.session.commit()
    return jsonify({"status": "cleared"})


# --- V3 : ports, alertes, présence, métriques -----------------------------------


@main.route("/api/devices/<int:device_id>/ports")
def api_device_ports(device_id):
    """Historique des ports relevés par les scans approfondis (le plus récent d'abord)."""
    db.get_or_404(Device, device_id)
    evenements = (PortEvent.query.filter_by(device_id=device_id)
                  .order_by(PortEvent.vu_le.desc(), PortEvent.port).limit(50).all())
    return jsonify([e.to_dict() for e in evenements])


def _suggestions_de_surveillance(suggestions):
    """À proposer : les nœuds k3s, la box et le NAS, s'ils ne sont pas déjà surveillés."""
    out = []
    for d in Device.query.filter(_visible(), Device.surveille.is_(False)).all():
        fabricant = (d.vendor or "").lower()
        if d.ip_address in suggestions or any(m in fabricant for m in ("sagemcom", "qnap", "synology")):
            out.append({"id": d.id, "nom": alertes.nom_et_source(d, suggestions)[0], "ip": d.ip_address})
    return sorted(out, key=lambda x: x["nom"])


@main.route("/api/alertes")
def api_alertes():
    cfg = current_app.config
    suggestions = _suggestions()
    surveilles = Device.query.filter(_visible(), Device.surveille.is_(True)).all()
    return jsonify({
        "ntfy_configure": alertes.etat_ntfy()[0],
        "ntfy_raison": alertes.etat_ntfy()[1],
        "ntfy_cible": f"{cfg.get('NTFY_URL', '').rstrip('/')}/{cfg.get('NTFY_TOPIC')}" if cfg.get("NTFY_URL") else None,
        "silence": alertes.silence(),
        "seuil_absences": cfg.get("ALERTE_ABSENCES", 3),
        "mode_strict": statuts.mode_strict(),
        "strict_suspendu_au_dela": cfg.get("STRICT_SUSPENDU_AU_DELA", 5),
        "baux_fixes": len(statuts.baux_fixes()),
        "resume_au_dela": cfg.get("ALERTE_RESUME_AU_DELA", 5),
        "surveilles": [{**_dict(d, suggestions)} for d in surveilles],
        "suggestions": _suggestions_de_surveillance(suggestions),
        "notifications": [n.to_dict() for n in
                          Notification.query.order_by(Notification.envoyee_le.desc()).limit(30).all()],
    })


@main.route("/api/alertes/silence", methods=["POST"])
@ecriture
def api_alertes_silence():
    alertes.regler_silence(bool((request.get_json(silent=True) or {}).get("actif")))
    return jsonify({"silence": alertes.silence()})


@main.route("/api/alertes/test", methods=["POST"])
@ecriture
def api_alertes_test():
    n = alertes.envoyer("test", "Laneyes : notification de test",
                        "Si vous lisez ceci, les alertes arrivent bien.", forcer=True)
    return jsonify(n.to_dict()), (200 if n.etat == "envoyee" else 503)


def _presence(d, suggestions):
    return {"nom": alertes.nom_et_source(d, suggestions)[0], "mac": d.mac_address, "ip": d.ip_address,
            "en_ligne": bool(d.is_online), "vu_le": d.last_seen.isoformat() + "Z" if d.last_seen else None,
            "surveille": bool(d.surveille)}


@main.route("/api/presence")
def api_presence():
    """Pour Home Assistant : appareils surveillés ou nommés à la main."""
    suggestions = _suggestions()
    appareils = (Device.query.filter(_visible())
                 .filter(or_(Device.surveille.is_(True),
                             and_(Device.custom_name.isnot(None), Device.custom_name != "")))
                 .order_by(Device.custom_name).all())
    return jsonify([_presence(d, suggestions) for d in appareils])


@main.route("/api/presence/<mac>")
def api_presence_mac(mac):
    # Insensible à la casse : le scanner écrit en majuscules, Home Assistant peut écrire en minuscules.
    d = Device.query.filter(func.upper(Device.mac_address) == mac.upper().replace("-", ":")).first()
    if d is None:
        return jsonify({"erreur": "appareil inconnu"}), 404
    return jsonify(_presence(d, _suggestions()))


def _echapper_label(texte):
    return (texte or "").replace("\\", "\\\\").replace("\n", " ").replace('"', '\\"')


@main.route("/metrics")
def metrics():
    """Format texte Prometheus. Faible cardinalité : aucun label par appareil, sauf pour les
    appareils surveillés (label nom)."""
    maintenant = _maintenant()
    suggestions = _suggestions()
    visibles = Device.query.filter(_visible()).all()
    par_reseau = {}
    for d in visibles:
        r = reseaux.classer(d.ip_address)
        total, en_ligne = par_reseau.get(r, (0, 0))
        par_reseau[r] = (total + 1, en_ligne + (1 if d.is_online else 0))
    lignes = [
        "# HELP laneyes_appareils_total Appareils connus (visibles), par réseau.",
        "# TYPE laneyes_appareils_total gauge",
    ]
    for r in ("maison", "autre"):
        lignes.append(f'laneyes_appareils_total{{reseau="{r}"}} {par_reseau.get(r, (0, 0))[0]}')
    lignes += ["# HELP laneyes_appareils_en_ligne Appareils en ligne au dernier scan, par réseau.",
               "# TYPE laneyes_appareils_en_ligne gauge"]
    for r in ("maison", "autre"):
        lignes.append(f'laneyes_appareils_en_ligne{{reseau="{r}"}} {par_reseau.get(r, (0, 0))[1]}')
    nouveaux = Device.query.filter(_visible(), Device.first_seen >= maintenant - timedelta(hours=24)).count()
    lignes += ["# HELP laneyes_nouveaux_24h Appareils apparus dans les dernières 24 h.",
               "# TYPE laneyes_nouveaux_24h gauge", f"laneyes_nouveaux_24h {nouveaux}",
               "# HELP laneyes_a_identifier Appareils sans nom (ni donné, ni suggéré).",
               "# TYPE laneyes_a_identifier gauge",
               f"laneyes_a_identifier {Device.query.filter(_visible(), _sans_nom(suggestions)).count()}"]
    surveilles = [d for d in visibles if d.surveille]
    lignes += ["# HELP laneyes_surveilles_absents Appareils surveillés signalés absents.",
               "# TYPE laneyes_surveilles_absents gauge",
               f"laneyes_surveilles_absents {sum(1 for d in surveilles if d.absence_signalee)}",
               "# HELP laneyes_surveille_en_ligne Appareil surveillé en ligne (1) ou non (0).",
               "# TYPE laneyes_surveille_en_ligne gauge"]
    for d in sorted(surveilles, key=lambda x: x.id):
        nom = _echapper_label(alertes.nom_et_source(d, suggestions)[0])
        lignes.append(f'laneyes_surveille_en_ligne{{nom="{nom}"}} {1 if d.is_online else 0}')
    lignes += ["# HELP laneyes_dernier_scan_succes Dernier scan réussi (1) ou en échec (0), par type.",
               "# TYPE laneyes_dernier_scan_succes gauge",
               "# HELP laneyes_dernier_scan_duree_secondes Durée du dernier scan, par type.",
               "# TYPE laneyes_dernier_scan_duree_secondes gauge",
               "# HELP laneyes_dernier_scan_horodatage_secondes Début du dernier scan (epoch), par type.",
               "# TYPE laneyes_dernier_scan_horodatage_secondes gauge"]
    for type_ in ("quick", "deep"):
        ev = ScanEvent.query.filter_by(scan_type=type_).order_by(ScanEvent.started_at.desc()).first()
        if ev is None:
            continue
        debut = ev.started_at.replace(tzinfo=timezone.utc).timestamp()
        lignes += [f'laneyes_dernier_scan_succes{{type="{type_}"}} {0 if ev.status == "failed" else 1}',
                   f'laneyes_dernier_scan_duree_secondes{{type="{type_}"}} {(ev.duration_ms or 0) / 1000:.3f}',
                   f'laneyes_dernier_scan_horodatage_secondes{{type="{type_}"}} {debut:.0f}']
    lignes += ["# HELP laneyes_dhcp_ecoute Écoute DHCP passive active (1) ou non (0).",
               "# TYPE laneyes_dhcp_ecoute gauge", f"laneyes_dhcp_ecoute {1 if dhcp.etat['active'] else 0}",
               "# HELP laneyes_dhcp_paquets_total Demandes DHCP (DISCOVER, REQUEST) lues depuis le démarrage.",
               "# TYPE laneyes_dhcp_paquets_total counter", f"laneyes_dhcp_paquets_total {dhcp.etat['paquets']}",
               "# HELP laneyes_dhcp_empreintes Empreintes DHCP connues (une par MAC).",
               "# TYPE laneyes_dhcp_empreintes gauge", f"laneyes_dhcp_empreintes {EmpreinteDhcp.query.count()}"]
    return Response("\n".join(lignes) + "\n", mimetype="text/plain; version=0.0.4")


# --- V4 : accepter / bloquer -------------------------------------------------------------------


@main.route("/api/devices/<int:device_id>/statut", methods=["POST"])
@ecriture
def api_statut(device_id):
    device = db.get_or_404(Device, device_id)
    statut = (request.get_json(silent=True) or {}).get("statut")
    if statut not in statuts.STATUTS:
        return jsonify({"error": "statut inconnu"}), 400
    try:
        geste = statuts.appliquer(device, statut, "fiche", _client())
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"appareil": _dict(device, _suggestions()), "geste": geste.to_dict()})


@main.route("/api/devices/<int:device_id>/acces")
def api_acces(device_id):
    """État voulu, état réel dans Home Assistant, écart, et journal des gestes."""
    device = db.get_or_404(Device, device_id)
    gestes = Geste.query.filter_by(device_id=device_id).order_by(Geste.quand.desc()).limit(20).all()
    return jsonify({"statut": device.statut, "ha_configure": ha.configure(),
                    "reel": statuts.etat_reel(device), "gestes": [g.to_dict() for g in gestes]})


@main.route("/api/actions", methods=["POST"])
def api_actions():
    """Boutons Accepter / Bloquer des notifications ntfy. Authentifié par le seul jeton signé
    (en-tête Authorization : Bearer), à usage unique, valable 24 h pour un geste sur un appareil.
    Pas de CORS : un navigateur ne peut pas forger cet en-tête depuis un autre site."""
    entete = request.headers.get("Authorization", "")
    charge = None
    if entete.startswith("Bearer ") and jetons.actif():
        charge = jetons.verifier_et_consommer(entete[len("Bearer "):].strip())
    device = db.session.get(Device, charge["d"]) if charge else None
    if device is None or (device.mac_address or "").upper() != charge["m"]:
        current_app.logger.warning("Action ntfy refusée depuis %s", _client())
        return jsonify({"error": "refusé"}), 403
    try:
        geste = statuts.appliquer(device, charge["g"], "ntfy", _client())
    except ValueError:
        return jsonify({"error": "refusé"}), 403
    nom = alertes.nom_et_source(device)[0]
    texte = {"accepte": f"{nom} est accepté", "bloque": f"{nom} est bloqué"}[charge["g"]]
    if geste.resultat not in ("ok", "rien_a_faire"):
        texte += f" (voulu ; Home Assistant : {geste.resultat})"
    return jsonify({"message": texte, "resultat": geste.resultat})


@main.route("/api/alertes/mode-strict", methods=["POST"])
@ecriture
def api_mode_strict():
    """V4.1 : désactivé par défaut ; c'est Nicolas qui l'active."""
    statuts.regler_mode_strict(bool((request.get_json(silent=True) or {}).get("actif")))
    return jsonify({"mode_strict": statuts.mode_strict()})

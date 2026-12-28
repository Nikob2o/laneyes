import json
import logging
import os
import re
import socket
import subprocess
import sys
import threading
import time
import traceback
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import nmap
from flask import current_app

from app import db
from app.models import Device, ScanRecord, ScanEvent
from app.reseaux import classer


def _record_event(scan_type, target, started_at, status, message,
                  hosts_found=0, new_devices=0):
    """Persist a ScanEvent row and return the dict."""
    finished_at = datetime.now(timezone.utc)
    duration_ms = int((finished_at - started_at).total_seconds() * 1000)
    event = ScanEvent(
        scan_type=scan_type,
        target=target,
        status=status,
        message=message,
        hosts_found=hosts_found,
        new_devices=new_devices,
        started_at=started_at,
        finished_at=finished_at,
        duration_ms=duration_ms,
    )
    db.session.add(event)
    db.session.commit()
    return event


# OUI prefix -> vendor table, loaded once per process.
# MacLookup() re-reads and re-parses the whole vendor file (~35k entries)
# on every instance: with one instance per host per quick scan, that was
# ~300 full reloads an hour, churning memory that never went back to the OS.
_vendor_prefixes = None
_vendor_lock = threading.Lock()


def _load_vendor_prefixes() -> dict:
    global _vendor_prefixes
    with _vendor_lock:
        if _vendor_prefixes is None:
            try:
                from mac_vendor_lookup import MacLookup
                lookup = MacLookup()
                lookup.load_vendors()
                _vendor_prefixes = lookup.async_lookup.prefixes or {}
            except Exception:
                # Retry on the next call rather than caching a failure
                return {}
        return _vendor_prefixes


def _get_mac_vendor(mac: str) -> str:
    """Resolve MAC vendor from the OUI table (loaded once)."""
    try:
        from mac_vendor_lookup import BaseMacLookup
        prefix = BaseMacLookup.sanitise(mac)[:6].encode("utf8")
        vendor = _load_vendor_prefixes().get(prefix)
        return vendor.decode("utf8") if vendor else ""
    except Exception:
        return ""


def _resolve_hostname(ip: str) -> str:
    """Reverse DNS lookup for an IP address."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return ""


def _get_local_info() -> dict | None:
    """Get the local machine's IP and MAC address."""
    try:
        output = subprocess.check_output(["ip", "-o", "link", "show"], text=True, timeout=5)
        route = subprocess.check_output(["ip", "route", "get", "1.1.1.1"], text=True, timeout=5)
        # Find the interface used for default route
        iface = None
        local_ip = None
        for part in route.split():
            if iface is None and part == "dev":
                continue
            if "dev" in route and part != "dev":
                # parse "... dev wlan0 src 192.168.1.23 ..."
                pass
        parts = route.split()
        for i, p in enumerate(parts):
            if p == "dev" and i + 1 < len(parts):
                iface = parts[i + 1]
            if p == "src" and i + 1 < len(parts):
                local_ip = parts[i + 1]

        if not iface or not local_ip:
            return None

        # Get MAC of that interface
        for line in output.splitlines():
            if iface in line and "link/ether" in line:
                idx = line.index("link/ether") + len("link/ether")
                mac = line[idx:].strip().split()[0].upper()
                return {"ip": local_ip, "mac": mac}
    except Exception:
        pass
    return None


_CONFIRME = re.compile(r"\bused \d+/(\d+)/\d+")
SONDES_A_LA_FOIS = 16
ATTENTE_NOYAU = 9  # s : le noyau attend 5 s (DELAY), puis sonde 3 fois avant de dire FAILED


def _lire_voisins() -> list[dict]:
    """Table des voisins du noyau : [{ip, dev, mac, etat, confirme}]. `confirme` : secondes depuis la
    dernière preuve que ce voisin répond (None si inconnu)."""
    voisins = []
    for ligne in subprocess.check_output(["ip", "-s", "neigh"], text=True, timeout=5).splitlines():
        p = ligne.split()
        if "lladdr" not in p[:-1] or p[-1] in ("FAILED", "INCOMPLETE"):
            continue
        age = _CONFIRME.search(ligne)
        voisins.append({"ip": p[0], "dev": p[p.index("dev") + 1] if "dev" in p[:-1] else None,
                        "mac": p[p.index("lladdr") + 1].upper(), "etat": p[-1],
                        "confirme": int(age.group(1)) if age else None})
    return voisins


def _sonder(voisins: list[dict]) -> set[str]:
    """IP des voisins qui répondent, au ping ou, s'ils l'ignorent, à l'ARP que le ping provoque."""
    repondent = set()
    for k in range(0, len(voisins), SONDES_A_LA_FOIS):
        lot, debut = voisins[k:k + SONDES_A_LA_FOIS], time.monotonic()
        pings = []
        for v in lot:
            cible = f"{v['ip']}%{v['dev']}" if v["ip"].startswith("fe80") and v["dev"] else v["ip"]
            pings.append((v["ip"], subprocess.Popen(["ping", "-n", "-q", "-c", "3", "-W", "2", cible],
                                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)))
        for ip, ping in pings:
            try:
                if ping.wait(timeout=15) == 0:
                    repondent.add(ip)
            except subprocess.TimeoutExpired:
                ping.kill()
                ping.wait()
        muets = {v["ip"] for v in lot} - repondent
        if muets:
            time.sleep(max(0.0, ATTENTE_NOYAU - (time.monotonic() - debut)))
            ecoule = time.monotonic() - debut
            repondent |= {v["ip"] for v in _lire_voisins()
                          if v["ip"] in muets and v["confirme"] is not None and v["confirme"] <= ecoule}
    return repondent


def _voisins_presents(voisins: list[dict]) -> list[dict]:
    """Les voisins vraiment là. Confirmé depuis le dernier scan : présent, même endormi maintenant
    (iPhone en veille). Sinon il doit répondre. DELAY et PROBE ne prouvent rien : ce sont de vieilles
    entrées qu'on vient de réutiliser."""
    recent = 60 * (current_app.config.get("AUTO_SCAN_MINUTES") or 15)
    surs, douteux = [], []
    for v in voisins:
        # Pods et tunnels : écartés plus loin par leur réseau, inutile de les sonder.
        sur = classer(v["ip"]) == "cluster" or v["etat"] == "REACHABLE" \
            or (v["confirme"] is not None and v["confirme"] <= recent)
        (surs if sur else douteux).append(v)
    # Une MAC déjà sûre par une autre adresse (IPv4 ou IPv6) n'a pas besoin de sonde.
    deja = {v["mac"] for v in surs}
    douteux = [v for v in douteux if v["mac"] not in deja]
    if douteux:
        try:
            repondent = _sonder(douteux)
        except OSError as e:  # ping introuvable ou refusé : ne pas déclarer tout le monde absent
            logging.getLogger(__name__).warning("Sonde impossible, voisins gardés tels quels : %s", e)
            return surs + douteux
        surs += [v for v in douteux if v["ip"] in repondent]
    return surs


def _discover_hosts(network_cidr: str) -> list[dict]:
    """
    Multi-method host discovery to maximize detection:
    1. nmap combined ping scan (ARP + ICMP + TCP) — catches most LAN devices
    2. ARP table — catches anything we've communicated with recently
    3. Local machine — always included
    Returns deduplicated list of {ip, mac} dicts.
    """
    seen = {}  # mac -> {ip, mac}
    ipv6 = {}  # mac -> {ip, mac} : une adresse IPv6 ne sert que si la MAC n'a pas d'IPv4

    # Method 1: combined ARP + ICMP + TCP probes in a single nmap invocation
    # (was previously two separate scans, which doubled RAM/CPU on small nodes)
    try:
        nm = nmap.PortScanner()
        nm.scan(hosts=network_cidr, arguments="-sn -PR -PE -PP -PA80,443 --send-eth -T4")
        for host in nm.all_hosts():
            addr = nm[host].get("addresses", {})
            ip = addr.get("ipv4", host)
            mac = addr.get("mac", "").upper()
            if mac and mac not in seen:
                seen[mac] = {"ip": ip, "mac": mac}
    except Exception:
        pass

    # Method 2: neighbour table, for devices nmap missed. An entry alone proves nothing: Linux keeps
    # the ones of departed devices for weeks. Only confirmed or answering neighbours count.
    try:
        voisins = [v for v in _lire_voisins() if v["mac"] not in seen]
        for v in _voisins_presents(voisins):
            table = ipv6 if ":" in v["ip"] else seen
            table.setdefault(v["mac"], {"ip": v["ip"], "mac": v["mac"]})
    except Exception as e:
        logging.getLogger(__name__).warning("Table des voisins illisible : %s", e)

    # Method 3: Add the local machine itself
    local = _get_local_info()
    if local and local["mac"] not in seen:
        seen[local["mac"]] = local

    # V2.1 : pour une même MAC, l'IPv4 passe devant l'IPv6 de lien local (fe80::). Avant, la
    # première adresse lue gagnait : rpi4-worker était enregistré sous son fe80, pas son .50.
    for mac, hote in ipv6.items():
        if mac not in seen:
            seen[mac] = hote

    return list(seen.values())


def _quick_scan_impl(network_cidr: str) -> dict:
    """
    Quick scan: host discovery + hostname resolution + vendor lookup.
    Returns summary dict.
    """
    scan_time = datetime.now(timezone.utc)
    vus = _discover_hosts(network_cidr)
    # Pods et tunnels Flannel (lus dans la table ARP en hostNetwork) : ils changent d'IP et de
    # MAC à chaque redémarrage. Ils ne sont pas enregistrés ; la vue Cluster lit l'API Kubernetes.
    hosts = [h for h in vus if classer(h["ip"]) != "cluster"]
    ignores = len(vus) - len(hosts)

    new_devices = 0
    updated_devices = 0
    devices_found = []
    nouveaux = []

    for host in hosts:
        mac = host["mac"]
        ip = host["ip"]

        device = Device.query.filter_by(mac_address=mac).first()

        hostname = _resolve_hostname(ip)
        vendor = _get_mac_vendor(mac)

        if device is None:
            device = Device(
                mac_address=mac,
                ip_address=ip,
                hostname=hostname or None,
                vendor=vendor or None,
                first_seen=scan_time,
                last_seen=scan_time,
                is_online=True,
            )
            db.session.add(device)
            new_devices += 1
            nouveaux.append(device)
        else:
            # Une IPv6 (globale ou fe80) ne remplace jamais une IPv4 connue : l'appareil a été
            # vu (last_seen avance) mais garde son adresse. Le XPS passait sinon sous son IPv6
            # globale les fois où son IPv4 n'était pas vue (régression V2.1, 29/11).
            if not (":" in ip and device.ip_address and ":" not in device.ip_address):
                device.ip_address = ip
            device.last_seen = scan_time
            device.is_online = True
            if hostname and not device.hostname:
                device.hostname = hostname
            if vendor and not device.vendor:
                device.vendor = vendor
            updated_devices += 1

        db.session.flush()

        record = ScanRecord(
            device_id=device.id,
            ip_address=ip,
            scan_time=scan_time,
            scan_type="quick",
        )
        db.session.add(record)
        devices_found.append(device)

    # Mark devices not seen in this scan as offline
    seen_macs = {h["mac"] for h in hosts}
    all_devices = Device.query.filter_by(is_online=True).all()
    for dev in all_devices:
        if dev.mac_address not in seen_macs:
            dev.is_online = False

    db.session.commit()

    return {
        "scan_time": scan_time.isoformat(),
        "scan_type": "quick",
        "hosts_found": len(hosts),
        "new_devices": new_devices,
        "updated_devices": updated_devices,
        "cluster_ignored": ignores,
        "new_ids": [d.id for d in nouveaux],
        "seen_macs": sorted(seen_macs),
        "devices": [d.to_dict() for d in devices_found],
    }


_DEEP_WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "deep_worker.py")


def _run_deep_worker(target: str) -> list[dict]:
    """
    Run nmap -O -sV in a separate Python process and return its parsed hosts.
    A /24 deep scan is the memory peak of the app (nmap + its XML output +
    python-nmap's parse). In a child process that memory is returned to the
    OS on exit, and the child marks itself as the OOM killer's first choice,
    so an OOM during the scan kills the scan, not the web app.
    """
    timeout = current_app.config.get("DEEP_SCAN_TIMEOUT", 1800)
    proc = subprocess.run(
        # Run by path, not "-m app...": no Flask/SQLAlchemy import in the child
        [sys.executable, _DEEP_WORKER, target],
        capture_output=True, text=True, timeout=timeout,
    )
    if proc.returncode != 0:
        hint = " (killed: out of memory?)" if proc.returncode == -9 else ""
        raise RuntimeError(
            f"deep scan worker exited with {proc.returncode}{hint}: "
            f"{proc.stderr.strip()[-500:]}"
        )
    return json.loads(proc.stdout)


def purge_old_scan_records(retention_days: int) -> int:
    """
    Delete ScanRecord rows older than retention_days; return how many.
    Every quick scan adds one row per host seen, and nothing ever removed
    them (~700k rows after 7 months). The UI only reads the latest 100-200.
    """
    if retention_days <= 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    # Bulk SQL DELETE: rows are never loaded into Python
    deleted = (
        ScanRecord.query.filter(ScanRecord.scan_time < cutoff)
        .delete(synchronize_session=False)
    )
    db.session.commit()
    return deleted


def _deep_scan_impl(network_cidr: str, target_ip: str | None = None) -> dict:
    """
    Deep scan: OS detection + port scan on a single target or whole network.
    Requires root/sudo for OS detection.
    """
    scan_time = datetime.now(timezone.utc)
    target = target_ip or network_cidr

    devices_updated = []
    ports_ouverts = []  # (appareil, ports nouvellement ouverts) : alertes après l'écriture

    for host in _run_deep_worker(target):
        ip = host["ip"]
        mac = host["mac"]

        # Try to find device by MAC first, then by IP
        device = None
        if mac:
            device = Device.query.filter_by(mac_address=mac).first()
        if device is None:
            device = Device.query.filter_by(ip_address=ip).first()
        if device is None:
            continue

        if host["os_info"]:
            device.os_info = host["os_info"]
        if host["ports"]:
            from app.alertes import comparer_ports
            nouveaux_ports = json.dumps(host["ports"])
            ouverts = comparer_ports(device, device.open_ports, nouveaux_ports, scan_time)
            if ouverts:
                ports_ouverts.append((device, ouverts))
            device.open_ports = nouveaux_ports

        device.last_seen = scan_time
        device.is_online = True

        record = ScanRecord(
            device_id=device.id,
            ip_address=ip,
            scan_time=scan_time,
            scan_type="deep",
        )
        db.session.add(record)
        devices_updated.append(device)

    db.session.commit()

    from app.alertes import alerter_ports
    for device, ouverts in ports_ouverts:
        try:
            alerter_ports(device, ouverts)
        except Exception as e:
            db.session.rollback()
            logging.getLogger(__name__).warning("Alerte de ports : %s", e)

    return {
        "scan_time": scan_time.isoformat(),
        "scan_type": "deep",
        "devices_scanned": len(devices_updated),
        "devices": [d.to_dict() for d in devices_updated],
    }


# --- Public wrappers with event logging ---

# Scans en cours dans ce processus (planifiés ou demandés) : la carte montre le balayage.
_en_cours = []
_en_cours_verrou = threading.Lock()


def scan_en_cours() -> dict | None:
    """{"type", "depuis"} du plus ancien scan en cours, ou None."""
    with _en_cours_verrou:
        return dict(_en_cours[0]) if _en_cours else None


@contextmanager
def _signaler(scan_type):
    marque = {"type": scan_type, "depuis": datetime.now(timezone.utc).isoformat()}
    with _en_cours_verrou:
        _en_cours.append(marque)
    try:
        yield
    finally:
        with _en_cours_verrou:
            _en_cours[:] = [m for m in _en_cours if m is not marque]


def quick_scan(network_cidr: str) -> dict:
    """Run a quick scan and log the outcome as a ScanEvent."""
    started_at = datetime.now(timezone.utc)
    try:
        with _signaler("quick"):
            result = _quick_scan_impl(network_cidr)
        status = "success" if result["hosts_found"] > 0 else "partial"
        message = (
            f"Found {result['hosts_found']} hosts "
            f"({result['new_devices']} new, {result['updated_devices']} updated)"
        )
        if result.get("cluster_ignored"):
            message += f"; {result['cluster_ignored']} cluster address(es) skipped"
        event = _record_event(
            "quick", network_cidr, started_at, status, message,
            hosts_found=result["hosts_found"],
            new_devices=result["new_devices"],
        )
        result["event_id"] = event.id
    except Exception as e:
        db.session.rollback()
        err_msg = f"{type(e).__name__}: {e}\n{traceback.format_exc()}"
        _record_event("quick", network_cidr, started_at, "failed", err_msg)
        raise
    _apres_scan_rapide(result)
    return result


def _apres_scan_rapide(result):
    """V3 : noms mDNS, puis alertes. Rien ici ne fait échouer le scan."""
    from app import alertes, noms
    try:
        noms.rafraichir()
    except Exception as e:
        db.session.rollback()
        logging.getLogger(__name__).warning("Noms mDNS : %s", e)
    try:
        alertes.apres_scan_rapide(result.get("new_ids", []), set(result.get("seen_macs", [])),
                                  [(d["ip_address"], d["mac_address"]) for d in result.get("devices", [])])
    except Exception as e:
        db.session.rollback()
        logging.getLogger(__name__).warning("Alertes du scan rapide : %s", e)
    try:
        from app import statuts
        statuts.reappliquer()
    except Exception as e:
        db.session.rollback()
        logging.getLogger(__name__).warning("Blocages en suspens : %s", e)


def deep_scan(network_cidr: str, target_ip: str | None = None) -> dict:
    """Run a deep scan and log the outcome as a ScanEvent."""
    started_at = datetime.now(timezone.utc)
    target = target_ip or network_cidr
    try:
        with _signaler("deep"):
            result = _deep_scan_impl(network_cidr, target_ip)
        count = result["devices_scanned"]
        status = "success" if count > 0 else "partial"
        message = (
            f"Deep scan analyzed {count} device(s)"
            if count > 0
            else "Deep scan completed but no devices were analyzed "
                 "(check nmap permissions or target reachability)"
        )
        event = _record_event(
            "deep", target, started_at, status, message,
            hosts_found=count,
        )
        result["event_id"] = event.id
        return result
    except Exception as e:
        db.session.rollback()
        err_msg = f"{type(e).__name__}: {e}\n{traceback.format_exc()}"
        _record_event("deep", target, started_at, "failed", err_msg)
        raise

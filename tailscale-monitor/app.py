"""Tailscale Monitor - Web dashboard voor Tailscale node monitoring en hardening."""

import logging
import os
import socket
import threading
import time
from flask import Flask, render_template, jsonify, request
from tailscale import get_nodes, get_status, TailscaleNode
from checks import generate_report, NodeReport

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# Eenvoudige thread-safe TTL-cache voor dure Tailscale-aanroepen
_CACHE_TTL = int(os.environ.get("MONITOR_CACHE_TTL", "20"))
_cache_lock = threading.Lock()
_cache = {}  # key -> (timestamp, value)


def cached(key: str, producer):
    """Geeft de gecachte waarde terug als deze jonger is dan _CACHE_TTL, anders produceert en cachet hij opnieuw."""
    now = time.monotonic()
    with _cache_lock:
        entry = _cache.get(key)
        if entry and now - entry[0] < _CACHE_TTL:
            return entry[1]
    value = producer()
    with _cache_lock:
        _cache[key] = (time.monotonic(), value)
    return value


def cached_status() -> dict:
    return cached("status", get_status)


def cached_nodes():
    # get_nodes() roept get_status() intern aan; hier halen we één keer status op en parsen we die
    from tailscale import parse_peers
    status = cached_status()
    if "error" in status:
        return []
    return parse_peers(status)


def cached_report(node_name: str, node_os: str, device_type: str) -> NodeReport:
    return cached(f"report:{node_name}:{node_os}:{device_type}",
                  lambda: generate_report(node_name, node_os, device_type))


@app.route("/")
def index():
    """Hoofdpagina met node overzicht."""
    status = cached_status()
    nodes = cached_nodes()  # één get_status()-aanroep per request dankzij de cache
    
    # Converteer nodes naar dicts voor de template
    nodes_data = []
    for node in nodes:
        nodes_data.append({
            "id": node.id,
            "name": node.name,
            "os": node.os,
            "os_short": node.os_short,
            "device_type": node.device_type,
            "online": node.online,
            "ips": node.ips,
            "last_seen": node.last_seen,
            "tags": node.tags,
            "key_expiry": node.key_expiry,
        })
    
    # Statistieken
    total = len(nodes_data)
    online = sum(1 for n in nodes_data if n["online"])
    offline = total - online
    
    return render_template(
        "dashboard.html",
        nodes=nodes_data,
        total=total,
        online=online,
        offline=offline,
        error=status.get("error")
    )


@app.route("/api/nodes")
def api_nodes():
    """API endpoint voor node data."""
    nodes = cached_nodes()
    return jsonify([
        {
            "id": n.id,
            "name": n.name,
            "os": n.os,
            "os_short": n.os_short,
            "device_type": n.device_type,
            "online": n.online,
            "ips": n.ips,
            "last_seen": n.last_seen,
            "tags": n.tags,
            "key_expiry": n.key_expiry,
        }
        for n in nodes
    ])


@app.route("/api/node/<node_id>/report")
def api_node_report(node_id: str):
    """API endpoint voor hardening rapport van een specifieke node."""
    nodes = cached_nodes()
    node = next((n for n in nodes if n.id == node_id or n.name == node_id), None)
    
    if not node:
        return jsonify({"error": "Node niet gevonden"}), 404
    
    report = cached_report(node.name, node.os, node.device_type)
    
    return jsonify({
        "node_name": report.node_name,
        "node_os": report.node_os,
        "device_type": report.device_type,
        "measured": report.measured,
        "score": report.score,  # None als niets gemeten is
        "measured_on_host": socket.gethostname(),
        "checks": [
            {
                "name": c.name,
                "description": c.description,
                "status": c.status.value,
                "severity": c.severity.value,
                "details": c.details,
                "recommendation": c.recommendation,
                "requires_root": c.requires_root,
            }
            for c in report.checks
        ]
    })


@app.route("/node/<node_id>")
def node_detail(node_id: str):
    """Detailpagina voor een specifieke node."""
    nodes = cached_nodes()
    node = next((n for n in nodes if n.id == node_id or n.name == node_id), None)
    
    if not node:
        return "Node niet gevonden", 404
    
    report = cached_report(node.name, node.os, node.device_type)
    
    # Go-nulwaarde ("0001-01-01...") en lege string tonen als "nooit gezien"
    last_seen = node.last_seen
    if not last_seen or last_seen.startswith("0001-01-01"):
        last_seen = None
    
    return render_template(
        "node_detail.html",
        node={
            "id": node.id,
            "name": node.name,
            "os": node.os,
            "os_short": node.os_short,
            "device_type": node.device_type,
            "online": node.online,
            "ips": node.ips,
            "last_seen": last_seen,
            "created": node.created,
            "tags": node.tags,
            "key_expiry": node.key_expiry,
            "hostinfo": node.hostinfo,
        },
        report=report,
        # Checks draaien lokaal op deze host, niet op de geselecteerde node
        measured_on_host=socket.gethostname(),
    )


@app.route("/api/status")
def api_status():
    """API endpoint voor algemene Tailscale status."""
    status = cached_status()
    # Verwijder gevoelige informatie
    safe_status = {
        "backendState": status.get("BackendState", "unknown"),
        "tailnetName": status.get("Self", {}).get("HostInfo", {}).get("Hostname", "unknown"),
    }
    return jsonify(safe_status)


@app.route("/health")
def health():
    """Health endpoint, geen auth, alleen lokaal bedoeld."""
    status = cached_status()
    with _cache_lock:
        status_entry = _cache.get("status")
    cache_age_s = None
    if status_entry:
        cache_age_s = round(time.monotonic() - status_entry[0], 1)
    backend = status.get("BackendState", "unknown") if "error" not in status else "error"
    return jsonify({
        "status": "ok",
        "tailscale": backend,
        "cache_age_s": cache_age_s,
        "version": "1.0.0",
    })


@app.errorhandler(404)
def not_found(e):
    return render_template("404.html"), 404


if __name__ == "__main__":
    # Config via env; alleen lokaal binden als het default-adres gebruikt wordt
    host = os.environ.get("MONITOR_HOST", "127.0.0.1")
    port = int(os.environ.get("MONITOR_PORT", "5000"))
    app.run(host=host, port=port, debug=False)

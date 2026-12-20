"""Tailscale Monitor - Web dashboard voor Tailscale node monitoring en hardening."""

import logging
from flask import Flask, render_template, jsonify, request
from tailscale import get_nodes, get_status, TailscaleNode
from checks import generate_report, NodeReport

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)


@app.route("/")
def index():
    """Hoofdpagina met node overzicht."""
    status = get_status()
    nodes = get_nodes()
    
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
    nodes = get_nodes()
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
        }
        for n in nodes
    ])


@app.route("/api/node/<node_id>/report")
def api_node_report(node_id: str):
    """API endpoint voor hardening rapport van een specifieke node."""
    nodes = get_nodes()
    node = next((n for n in nodes if n.id == node_id or n.name == node_id), None)
    
    if not node:
        return jsonify({"error": "Node niet gevonden"}), 404
    
    report = generate_report(node.name, node.os, node.device_type)
    
    return jsonify({
        "node_name": report.node_name,
        "node_os": report.node_os,
        "device_type": report.device_type,
        "score": report.score,
        "checks": [
            {
                "name": c.name,
                "description": c.description,
                "status": c.status.value,
                "severity": c.severity.value,
                "details": c.details,
                "recommendation": c.recommendation,
            }
            for c in report.checks
        ]
    })


@app.route("/node/<node_id>")
def node_detail(node_id: str):
    """Detailpagina voor een specifieke node."""
    nodes = get_nodes()
    node = next((n for n in nodes if n.id == node_id or n.name == node_id), None)
    
    if not node:
        return "Node niet gevonden", 404
    
    report = generate_report(node.name, node.os, node.device_type)
    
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
            "last_seen": node.last_seen,
            "created": node.created,
            "tags": node.tags,
            "key_expiry": node.key_expiry,
            "hostinfo": node.hostinfo,
        },
        report=report
    )


@app.route("/api/status")
def api_status():
    """API endpoint voor algemene Tailscale status."""
    status = get_status()
    # Verwijder gevoelige informatie
    safe_status = {
        "backendState": status.get("BackendState", "unknown"),
        "tailnetName": status.get("Self", {}).get("HostInfo", {}).get("Hostname", "unknown"),
    }
    return jsonify(safe_status)


@app.errorhandler(404)
def not_found(e):
    return render_template("404.html"), 404


if __name__ == "__main__":
    # Draai alleen op localhost voor veiligheid
    app.run(host="127.0.0.1", port=5000, debug=False)

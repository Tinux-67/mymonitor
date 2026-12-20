"""Tailscale lokale API client en CLI wrapper."""

import json
import subprocess
import logging
from typing import Optional
from dataclasses import dataclass, field
from datetime import datetime

logger = logging.getLogger(__name__)


@dataclass
class TailscaleNode:
    """Representeert een Tailscale node."""
    id: str
    name: str
    hostinfo: dict = field(default_factory=dict)
    os: str = ""
    online: bool = False
    ips: list = field(default_factory=list)
    last_seen: Optional[str] = None
    created: Optional[str] = None
    tags: list = field(default_factory=list)
    key_expiry: Optional[str] = None

    @property
    def os_short(self) -> str:
        """Geeft een korte OS naam terug."""
        os = self.os.lower()
        if "linux" in os:
            return "linux"
        elif "windows" in os:
            return "windows"
        elif "macos" in os or "darwin" in os:
            return "macos"
        elif "ios" in os or "iphone" in os or "ipad" in os:
            return "ios"
        elif "android" in os:
            return "android"
        return "unknown"

    @property
    def device_type(self) -> str:
        """Bepaalt het apparatus type op basis van naam en OS."""
        name_lower = self.name.lower()
        os_lower = self.os.lower()

        if any(x in name_lower for x in ["pi", "raspberry"]):
            return "raspberrypi"
        elif any(x in name_lower for x in ["vps", "server", "cloud"]):
            return "server"
        elif any(x in name_lower for x in ["phone", "fairphone", "pixel"]):
            return "phone"
        elif any(x in name_lower for x in ["ipad", "tablet"]):
            return "tablet"
        elif any(x in name_lower for x in ["home assistant", "homeassistant", "ha-", "hass", "green"]):
            return "iot"
        elif "linux" in os_lower:
            return "linux"
        return "generic"


def get_tailscale_status_cli() -> Optional[dict]:
    """Haalt Tailscale status op via de CLI (tailscale status --json)."""
    try:
        result = subprocess.run(
            ["tailscale", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=10
        )
        if result.returncode == 0:
            return json.loads(result.stdout)
        else:
            logger.warning(f"Tailscale CLI error: {result.stderr}")
            return None
    except FileNotFoundError:
        logger.error("Tailscale CLI niet gevonden. Is Tailscale geinstalleerd?")
        return None
    except subprocess.TimeoutExpired:
        logger.error("Tailscale CLI timeout")
        return None
    except json.JSONDecodeError as e:
        logger.error(f"Ongeldige JSON van Tailscale CLI: {e}")
        return None


def get_tailscale_status_local_api() -> Optional[dict]:
    """Haalt Tailscale status op via de lokale API (poort 41112)."""
    import requests
    try:
        response = requests.get(
            "http://localhost:41112/localapi/v0/status",
            timeout=5
        )
        if response.status_code == 200:
            return response.json()
        return None
    except requests.exceptions.RequestException:
        return None


def get_status() -> dict:
    """Haalt de Tailscale status op.

    Volgorde: lokale API -> CLI -> lokale API als laatste redmiddel.
    De lokale API accepteert alleen als Self.HostInfo een non-empty dict is:
    die response mist de CLI-velden (HostInfo), waardoor OS/hostname leeg vallen.
    """
    local_api = get_tailscale_status_local_api()
    if local_api and local_api.get("Self", {}).get("HostInfo"):
        return local_api
    
    cli = get_tailscale_status_cli()
    if cli:
        return cli
    
    # Laatste redmiddel: liever een status zonder HostInfo dan een leeg dashboard
    if local_api:
        return local_api
    
    return {"error": "Kon Tailscale status niet ophalen"}


def parse_peers(status: dict) -> list[TailscaleNode]:
    """Parseert de peer lijst uit de status naar TailscaleNode objecten."""
    nodes = []
    
    # Eigen node (this)
    self_node = status.get("Self", {})
    if self_node:
        # CLI: HostInfo.Hostname/OS; lokale API: platte Self.HostName/Self.OS
        hostinfo = self_node.get("HostInfo") or {}
        node = TailscaleNode(
            id=self_node.get("ID", "self"),
            name=hostinfo.get("Hostname") or self_node.get("HostName") or self_node.get("DNSName", "this-device"),
            hostinfo=hostinfo,
            os=hostinfo.get("OS") or self_node.get("OS", ""),
            online=self_node.get("Online", True),
            ips=self_node.get("TailscaleIPs", []),
            created=self_node.get("Created", ""),
            tags=self_node.get("Tags", []),
            key_expiry=self_node.get("KeyExpiry", "")
        )
        nodes.append(node)
    
    # Peers
    peers = status.get("Peer", {})
    for peer_id, peer in peers.items():
        hostinfo = peer.get("HostInfo") or {}
        node = TailscaleNode(
            id=peer_id,
            name=hostinfo.get("Hostname") or peer.get("HostName") or peer.get("DNSName", "unknown"),
            hostinfo=hostinfo,
            os=hostinfo.get("OS") or peer.get("OS", ""),
            online=peer.get("Online", False),
            ips=peer.get("TailscaleIPs", []),
            last_seen=peer.get("LastSeen", ""),
            created=peer.get("Created", ""),
            tags=peer.get("Tags", []),
            key_expiry=peer.get("KeyExpiry", "")
        )
        nodes.append(node)
    
    return nodes


def get_nodes() -> list[TailscaleNode]:
    """Haalt alle Tailscale nodes op."""
    status = get_status()
    if "error" in status:
        return []
    return parse_peers(status)


def get_node_by_name(name: str) -> Optional[TailscaleNode]:
    """Zoekt een node op naam."""
    nodes = get_nodes()
    for node in nodes:
        if node.name.lower() == name.lower() or name.lower() in node.name.lower():
            return node
    return None

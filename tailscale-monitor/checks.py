"""Hardening checks voor Tailscale nodes."""

import subprocess
import re
import logging
from typing import Optional
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger(__name__)


class CheckSeverity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class CheckStatus(Enum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    SKIP = "skip"
    UNKNOWN = "unknown"


@dataclass
class CheckResult:
    """Resultaat van een enkele hardening check."""
    name: str
    description: str
    status: CheckStatus
    severity: CheckSeverity
    details: str = ""
    recommendation: str = ""


@dataclass
class NodeReport:
    """Volledig hardening rapport voor een node."""
    node_name: str
    node_os: str
    device_type: str
    checks: list[CheckResult] = field(default_factory=list)
    
    @property
    def score(self) -> int:
        """Berekent een security score (0-100)."""
        if not self.checks:
            return 0
        
        weights = {
            CheckStatus.PASS: 1.0,
            CheckStatus.WARN: 0.5,
            CheckStatus.FAIL: 0.0,
            CheckStatus.SKIP: 1.0,
            CheckStatus.UNKNOWN: 0.5,
        }
        
        total = sum(weights.get(c.status, 0.5) for c in self.checks)
        return int((total / len(self.checks)) * 100)
    
    @property
    def failed_checks(self) -> list[CheckResult]:
        return [c for c in self.checks if c.status == CheckStatus.FAIL]
    
    @property
    def warning_checks(self) -> list[CheckResult]:
        return [c for c in self.checks if c.status == CheckStatus.WARN]


def run_command(cmd: list[str], timeout: int = 5) -> tuple[str, int]:
    """Voert een commando uit en geeft (output, returncode) terug."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        return result.stdout + result.stderr, result.returncode
    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        return str(e), -1


def check_ssh_config() -> CheckResult:
    """Controleert SSH configuratie op hardeening."""
    output, rc = run_command(["sshd", "-T", "2>/dev/null"])
    
    if rc != 0:
        # Probeer via config file
        output, rc = run_command(["cat", "/etc/ssh/sshd_config"])
    
    if rc != 0:
        return CheckResult(
            name="SSH Configuratie",
            description="Controleert SSH hardening instellingen",
            status=CheckStatus.UNKNOWN,
            severity=CheckSeverity.MEDIUM,
            details="Kon SSH configuratie niet uitlezen",
            recommendation="Controleer handmatig /etc/ssh/sshd_config"
        )
    
    issues = []
    recommendations = []
    
    # Check PermitRootLogin
    if re.search(r"PermitRootLogin\s+yes", output, re.IGNORECASE):
        issues.append("Root login via SSH is toegestaan")
        recommendations.append("Zet PermitRootLogin op 'no' of 'prohibit-password'")
    
    # Check PasswordAuthentication
    if re.search(r"PasswordAuthentication\s+yes", output, re.IGNORECASE):
        issues.append("Wachtwoord authenticatie is ingeschakeld")
        recommendations.append("Gebruik SSH keys en zet PasswordAuthentication op 'no'")
    
    # Check X11Forwarding
    if re.search(r"X11Forwarding\s+yes", output, re.IGNORECASE):
        issues.append("X11 Forwarding is ingeschakeld")
        recommendations.append("Zet X11Forwarding op 'no' tenzij nodig")
    
    if issues:
        return CheckResult(
            name="SSH Configuratie",
            description="Controleert SSH hardening instellingen",
            status=CheckStatus.WARN if len(issues) < 2 else CheckStatus.FAIL,
            severity=CheckSeverity.HIGH,
            details="; ".join(issues),
            recommendation="; ".join(recommendations)
        )
    
    return CheckResult(
        name="SSH Configuratie",
        description="Controleert SSH hardening instellingen",
        status=CheckStatus.PASS,
        severity=CheckSeverity.INFO,
        details="SSH configuratie voldoet aan basis hardening"
    )


def check_firewall() -> CheckResult:
    """Controleert of een firewall actief is."""
    # Check UFW
    output, rc = run_command(["ufw", "status"])
    if rc == 0 and "Status: active" in output:
        return CheckResult(
            name="Firewall (UFW)",
            description="Controleert of UFW firewall actief is",
            status=CheckStatus.PASS,
            severity=CheckSeverity.INFO,
            details="UFW firewall is actief"
        )
    
    # Check nftables
    output, rc = run_command(["nft", "list", "ruleset"])
    if rc == 0 and len(output.strip()) > 0:
        return CheckResult(
            name="Firewall (nftables)",
            description="Controleert of nftables firewall actief is",
            status=CheckStatus.PASS,
            severity=CheckSeverity.INFO,
            details="nftables ruleset is geconfigureerd"
        )
    
    # Check iptables
    output, rc = run_command(["iptables", "-L", "-n"])
    if rc == 0:
        # Kijk of er meer regels zijn dan alleen de default policy
        lines = [l for l in output.split("\n") if l.strip() and not l.startswith("Chain") and not l.startswith("target")]
        if len(lines) > 5:
            return CheckResult(
                name="Firewall (iptables)",
                description="Controleert of iptables firewall actief is",
                status=CheckStatus.WARN,
                severity=CheckSeverity.MEDIUM,
                details="iptables regels gevonden, overweeg overstap naar nftables of UFW",
                recommendation="Overweeg UFW voor eenvoudiger beheer"
            )
    
    return CheckResult(
        name="Firewall",
        description="Controleert of een firewall actief is",
        status=CheckStatus.FAIL,
        severity=CheckSeverity.CRITICAL,
        details="Geen actieve firewall gedetecteerd",
        recommendation="Installeer en configureer UFW: 'sudo apt install ufw && sudo ufw enable'"
    )


def check_automatic_updates() -> CheckResult:
    """Controleert of automatische security updates zijn ingeschakeld."""
    # Check unattended-upgrades
    output, rc = run_command(["systemctl", "is-enabled", "unattended-upgrades"])
    if rc == 0 and "enabled" in output:
        return CheckResult(
            name="Automatische Updates",
            description="Controleert of automatische security updates actief zijn",
            status=CheckStatus.PASS,
            severity=CheckSeverity.INFO,
            details="unattended-upgrades is ingeschakeld"
        )
    
    # Check dnf-automatic (Fedora/RHEL)
    output, rc = run_command(["systemctl", "is-enabled", "dnf-automatic.timer"])
    if rc == 0 and "enabled" in output:
        return CheckResult(
            name="Automatische Updates",
            description="Controleert of automatische security updates actief zijn",
            status=CheckStatus.PASS,
            severity=CheckSeverity.INFO,
            details="dnf-automatic is ingeschakeld"
        )
    
    # Check pacman (Arch)
    output, rc = run_command(["systemctl", "is-enabled", "paccache.timer"])
    
    return CheckResult(
        name="Automatische Updates",
        description="Controleert of automatische security updates actief zijn",
        status=CheckStatus.WARN,
        severity=CheckSeverity.MEDIUM,
        details="Geen automatische security updates gedetecteerd",
        recommendation="Schakel unattended-upgrades in: 'sudo apt install unattended-upgrades && sudo dpkg-reconfigure unattended-upgrades'"
    )


def check_fail2ban() -> CheckResult:
    """Controleert of fail2ban actief is."""
    output, rc = run_command(["systemctl", "is-active", "fail2ban"])
    
    if rc == 0 and "active" in output:
        # Haal aantal jails op
        output, rc = run_command(["fail2ban-client", "status"])
        jail_count = 0
        if rc == 0:
            match = re.search(r"Jail list:\s*(.+)", output)
            if match:
                jails = match.group(1).split()
                jail_count = len(jails)
        
        return CheckResult(
            name="Fail2ban",
            description="Controleert of fail2ban actief is tegen brute-force aanvallen",
            status=CheckStatus.PASS,
            severity=CheckSeverity.INFO,
            details=f"Fail2ban is actief met {jail_count} jail(s)"
        )
    
    return CheckResult(
        name="Fail2ban",
        description="Controleert of fail2ban actief is tegen brute-force aanvallen",
        status=CheckStatus.WARN,
        severity=CheckSeverity.MEDIUM,
        details="Fail2ban is niet actief",
        recommendation="Installeer fail2ban: 'sudo apt install fail2ban && sudo systemctl enable --now fail2ban'"
    )


def check_open_ports() -> CheckResult:
    """Controleert openstaande poorten."""
    output, rc = run_command(["ss", "-tlnp"])
    
    if rc != 0:
        return CheckResult(
            name="Open Poorten",
            description="Controleert openstaande netwerk poorten",
            status=CheckStatus.UNKNOWN,
            severity=CheckSeverity.LOW,
            details="Kon poorten niet uitlezen"
        )
    
    # Parse luistende poorten
    lines = output.strip().split("\n")[1:]  # Skip header
    ports = []
    for line in lines:
        parts = line.split()
        if len(parts) >= 4:
            local_addr = parts[3]
            if ":" in local_addr:
                port = local_addr.split(":")[-1]
                if port.isdigit():
                    ports.append(int(port))
    
    # Veelvoorkomende ঝুঁkiky poorten
    risky_ports = {
        21: "FTP",
        23: "Telnet",
        135: "MS RPC",
        139: "NetBIOS",
        445: "SMB",
        1433: "MSSQL",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        5900: "VNC",
    }
    
    found_risky = [(p, risky_ports[p]) for p in ports if p in risky_ports]
    
    if found_risky:
        port_list = ", ".join(f"{p} ({s})" for p, s in found_risky)
        return CheckResult(
            name="Open Poorten",
            description="Controleert openstaande netwerk poorten",
            status=CheckStatus.WARN,
            severity=CheckSeverity.MEDIUM,
            details=f"Risky poorten open: {port_list}",
            recommendation="Sluit onnodige poorten met de firewall"
        )
    
    return CheckResult(
        name="Open Poorten",
        description="Controleert openstaande netwerk poorten",
        status=CheckStatus.PASS,
        severity=CheckSeverity.INFO,
        details=f"{len(ports)} poorten luisterend, geen bekende risky poorten"
    )


def check_tailscale_acl() -> CheckResult:
    """Controleert Tailscale ACL configuratie (basis check)."""
    # Dit is een placeholder - in productie zou je de Tailscale API raadplegen
    return CheckResult(
        name="Tailscale ACL",
        description="Controleert Tailscale Access Control List configuratie",
        status=CheckStatus.SKIP,
        severity=CheckSeverity.INFO,
        details="Controleer ACLs via de Tailscale admin console",
        recommendation="Zorg dat ACLs het 'least privilege' principe volgen"
    )


def check_disk_encryption() -> CheckResult:
    """Controleert schijf encryptie (LUKS)."""
    output, rc = run_command(["lsblk", "-f"])
    
    if rc != 0:
        return CheckResult(
            name="Schijf Encryptie",
            description="Controleert of schijf encryptie actief is",
            status=CheckStatus.UNKNOWN,
            severity=CheckSeverity.MEDIUM,
            details="Kon schijfinformatie niet uitlezen"
        )
    
    if "crypto_LUKS" in output:
        return CheckResult(
            name="Schijf Encryptie",
            description="Controleert of schijf encryptie actief is",
            status=CheckStatus.PASS,
            severity=CheckSeverity.INFO,
            details="LUKS encryptie gedetecteerd"
        )
    
    return CheckResult(
        name="Schijf Encryptie",
        description="Controleert of schijf encryptie actief is",
        status=CheckStatus.WARN,
        severity=CheckSeverity.MEDIUM,
        details="Geen LUKS encryptie gedetecteerd",
        recommendation="Overweeg full-disk encryptie voor laptops"
    )


def check_selinux_apparmor() -> CheckResult:
    """Controleert of SELinux of AppArmor actief is."""
    # Check SELinux
    output, rc = run_command(["getenforce"])
    if rc == 0:
        if "Enforcing" in output:
            return CheckResult(
                name="Mandatory Access Control",
                description="Controleert SELinux/AppArmor status",
                status=CheckStatus.PASS,
                severity=CheckSeverity.INFO,
                details="SELinux is in enforcing mode"
            )
        else:
            return CheckResult(
                name="Mandatory Access Control",
                description="Controleert SELinux/AppArmor status",
                status=CheckStatus.WARN,
                severity=CheckSeverity.MEDIUM,
                details=f"SELinux status: {output.strip()}",
                recommendation="Zet SELinux op enforcing mode"
            )
    
    # Check AppArmor
    output, rc = run_command(["aa-status"])
    if rc == 0 and "profiles are loaded" in output:
        return CheckResult(
            name="Mandatory Access Control",
            description="Controleert SELinux/AppArmor status",
            status=CheckStatus.PASS,
            severity=CheckSeverity.INFO,
            details="AppArmor is actief"
        )
    
    return CheckResult(
        name="Mandatory Access Control",
        description="Controleert SELinux/AppArmor status",
        status=CheckStatus.WARN,
        severity=CheckSeverity.LOW,
        details="Geen SELinux of AppArmor gedetecteerd",
        recommendation="Overweeg AppArmor of SELinux voor extra beveiliging"
    )


def run_linux_checks() -> list[CheckResult]:
    """Voert alle Linux hardening checks uit."""
    return [
        check_ssh_config(),
        check_firewall(),
        check_automatic_updates(),
        check_fail2ban(),
        check_open_ports(),
        check_disk_encryption(),
        check_selinux_apparmor(),
        check_tailscale_acl(),
    ]


def run_mobile_checks() -> list[CheckResult]:
    """Voert checks uit voor mobiele apparaten (iOS/Android)."""
    return [
        CheckResult(
            name="OS Updates",
            description="Controleert of het besturingssysteem up-to-date is",
            status=CheckStatus.UNKNOWN,
            severity=CheckSeverity.HIGH,
            details="Controleer handmatig op updates",
            recommendation="Zorg dat automatische updates zijn ingeschakeld"
        ),
        CheckResult(
            name="Schermvergrendeling",
            description="Controleert of schermvergrendeling is ingesteld",
            status=CheckStatus.UNKNOWN,
            severity=CheckSeverity.HIGH,
            details="Controleer handmatig in instellingen",
            recommendation="Gebruik een sterke pincode of biometrie"
        ),
        CheckResult(
            name="App Permissions",
            description="Controleert app permissies",
            status=CheckStatus.UNKNOWN,
            severity=CheckSeverity.MEDIUM,
            details="Controleer handmatig app permissies",
            recommendation="Beperk permissies tot wat strikt noodzakelijk is"
        ),
        CheckResult(
            name="Tailscale Key Expiry",
            description="Controleert Tailscale key vervaldatum",
            status=CheckStatus.SKIP,
            severity=CheckSeverity.LOW,
            details="Controleer key vervaldatum in Tailscale admin console",
            recommendation="Stel key expiry in volgens je beveiligingsbeleid"
        ),
    ]


def generate_report(node_name: str, node_os: str, device_type: str) -> NodeReport:
    """Genereert een compleet hardening rapport voor een node."""
    report = NodeReport(
        node_name=node_name,
        node_os=node_os,
        device_type=device_type
    )
    
    os_lower = node_os.lower()
    
    if "linux" in os_lower:
        report.checks = run_linux_checks()
    elif any(x in os_lower for x in ["ios", "android", "iphone", "ipad"]):
        report.checks = run_mobile_checks()
    else:
        # Generic checks voor onbekende OS
        report.checks = [
            CheckResult(
                name="OS Specifieke Checks",
                description="Geen specifieke checks beschikbaar voor dit OS",
                status=CheckStatus.SKIP,
                severity=CheckSeverity.INFO,
                details=f"OS '{node_os}' wordt nog niet ondersteund voor automatische checks"
            )
        ]
    
    return report

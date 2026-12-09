"""Generate defensive response artifacts without applying system changes."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"
SUPPORTED_FIREWALLS = ("ufw", "iptables", "nftables")

SSHD_BASELINE = {
    "permitrootlogin": ("no", "Root should not log in directly; brute-force bots target 'root' first."),
    "passwordauthentication": ("no", "Key-only login defeats password guessing entirely."),
    "permitemptypasswords": ("no", "Accounts with empty passwords must never be reachable."),
    "maxauthtries": ("3", "Limits guesses per connection."),
    "x11forwarding": ("no", "X11 forwarding widens the attack surface and is rarely needed on servers."),
    "pubkeyauthentication": ("yes", "Public-key authentication should stay enabled."),
}

# OpenSSH defaults apply when a setting is absent from the main configuration.
SSHD_DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "permitemptypasswords": "no",
    "maxauthtries": "6",
    "x11forwarding": "no",
    "pubkeyauthentication": "yes",
}


def _validated_block_targets(ips: list[str]) -> tuple[list[str], list[str]]:
    """Return canonical public IPs and a list of rejected input values."""
    accepted: list[str] = []
    rejected: list[str] = []
    for raw in ips:
        try:
            address = ipaddress.ip_address(str(raw).strip())
        except ValueError:
            rejected.append(f"{raw} (not an IP address)")
            continue
        if not address.is_global:
            rejected.append(
                f"{address} (private/reserved; blocking it could cut off our own network)"
            )
        elif str(address) not in accepted:
            accepted.append(str(address))
    return accepted, rejected


def generate_block_rules(ips: list[str], firewall: str = "ufw") -> dict[str, Any]:
    """Generate firewall commands for public IPs; never execute them."""
    if not isinstance(firewall, str):
        return {"error": f"Unsupported firewall {firewall!r}. Choose one of {', '.join(SUPPORTED_FIREWALLS)}."}
    firewall = firewall.lower()
    if firewall not in SUPPORTED_FIREWALLS:
        return {
            "error": f"Unsupported firewall '{firewall}'. Choose one of {', '.join(SUPPORTED_FIREWALLS)}."
        }

    accepted, rejected = _validated_block_targets(ips)
    commands = []
    for ip in accepted:
        is_ipv6 = ":" in ip
        if firewall == "ufw":
            commands.append(f"sudo ufw insert 1 deny from {ip} comment 'ThreatLens'")
        elif firewall == "iptables":
            tool = "ip6tables" if is_ipv6 else "iptables"
            commands.append(
                f"sudo {tool} -I INPUT -s {ip} -j DROP -m comment --comment ThreatLens"
            )
        else:
            family = "ip6" if is_ipv6 else "ip"
            commands.append(
                f'sudo nft add rule inet filter input {family} saddr {ip} drop comment "ThreatLens"'
            )

    return {
        "firewall": firewall,
        "commands": commands,
        "rejected": rejected,
        "note": "Review these commands before running them. ThreatLens never applies firewall changes itself.",
    }


def generate_fail2ban_jail(
    max_retry: int = 5, find_time_minutes: int = 10, ban_time_hours: int = 24
) -> dict[str, Any]:
    """Generate a validated fail2ban sshd jail section."""
    values = (max_retry, find_time_minutes, ban_time_hours)
    bounds = ((1, 20), (1, 1440), (1, 8760))
    if any(type(value) is not int or not low <= value <= high for value, (low, high) in zip(values, bounds)):
        return {
            "error": "Values out of range: max_retry 1-20, find_time_minutes 1-1440, ban_time_hours 1-8760."
        }

    config = (
        "[sshd]\n"
        "enabled  = true\n"
        "port     = ssh\n"
        "backend  = systemd\n"
        f"maxretry = {max_retry}\n"
        f"findtime = {find_time_minutes}m\n"
        f"bantime  = {ban_time_hours}h\n"
    )
    return {
        "path": "/etc/fail2ban/jail.local",
        "config": config,
        "apply_with": "sudo apt install -y fail2ban && sudo systemctl restart fail2ban",
    }


def audit_sshd_config(path: str = "/etc/ssh/sshd_config") -> dict[str, Any]:
    """Compare the main sshd_config with a hardening baseline."""
    config_path = Path(path)
    if config_path.name != "sshd_config" or not config_path.is_file():
        return {"error": "Provide the path to an existing file named sshd_config."}

    settings: dict[str, str] = {}
    for line in config_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("match "):
            break
        parts = line.split(None, 1)
        if len(parts) == 2:
            # sshd uses the first value found for a keyword.
            settings.setdefault(parts[0].lower(), parts[1].split("#", 1)[0].strip().lower())

    findings = []
    for option, (recommended, reason) in SSHD_BASELINE.items():
        current = settings.get(option, SSHD_DEFAULTS[option])
        if current != recommended:
            findings.append(
                {
                    "option": option,
                    "current": current,
                    "recommended": recommended,
                    "why": reason,
                }
            )
    return {
        "file": str(config_path),
        "checked": len(SSHD_BASELINE),
        "issues": findings,
        "note": "Unset values use OpenSSH defaults. Drop-in files in sshd_config.d are not read.",
    }


def save_report(title: str, markdown: str) -> dict[str, Any]:
    """Write a Markdown report under reports/ using a sanitized UTC timestamped name."""
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:60] or "report"
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    target = REPORTS_DIR / f"{stamp}-{slug}.md"
    suffix = 1
    while True:
        try:
            with target.open("x", encoding="utf-8") as report_file:
                report_file.write(f"# {title}\n\n{markdown}\n")
            break
        except FileExistsError:
            target = REPORTS_DIR / f"{stamp}-{slug}-{suffix}.md"
            suffix += 1
    return {"saved_to": str(target.relative_to(BASE_DIR)), "bytes": target.stat().st_size}

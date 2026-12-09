"""Parse SSH authentication logs and web access logs into security findings.

Log files are restricted to the project's ``logs/`` and ``sample_logs/``
directories so callers cannot use path traversal to read arbitrary files.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections import Counter, defaultdict
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
MAX_LOG_BYTES = 20 * 1024 * 1024

SSH_PATTERNS = {
    "failed_password": re.compile(
        r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) "
        r"from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
    ),
    "invalid_user": re.compile(
        r"Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)"
    ),
    "preauth_disconnect": re.compile(
        r"(?:Connection closed|Disconnected) by (?:invalid|authenticating) user "
        r"(?P<user>\S+) (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+) \[preauth\]"
    ),
    "accepted": re.compile(
        r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
    ),
}

ACCESS_LINE = re.compile(
    r'^(?P<ip>[0-9a-fA-F:.]+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) \S+ '
    r'"[^"]*" "(?P<agent>[^"]*)"'
)

WEB_ATTACK_PATTERNS = {
    "path_traversal": re.compile(r"\.\./|%2e%2e%2f|/etc/passwd", re.IGNORECASE),
    "sql_injection": re.compile(
        r"union(?:\s|%20|\+)+select|'(?:\s|%20)*or(?:\s|%20)*1=1|sleep\(",
        re.IGNORECASE,
    ),
    "xss": re.compile(r"<script|%3cscript|javascript:", re.IGNORECASE),
    "sensitive_file": re.compile(
        r"/\.env|/\.git/|/wp-config\.php|/config\.json|\.bak$", re.IGNORECASE
    ),
    "admin_probe": re.compile(
        r"wp-login\.php|/phpmyadmin|/admin\b|/manager/html", re.IGNORECASE
    ),
}

SCANNER_AGENTS = re.compile(
    r"sqlmap|nikto|nuclei|zgrab|masscan|nmap|gobuster|dirbuster|wpscan",
    re.IGNORECASE,
)


def allowed_log_dirs() -> list[Path]:
    """Return the project's real log directories, excluding symlinked directories."""
    project_dir = BASE_DIR.resolve()
    directories = []
    for name in ("logs", "sample_logs"):
        expected_directory = project_dir / name
        directory = expected_directory.resolve()
        if directory == expected_directory and directory.is_dir():
            directories.append(directory)
    extra = os.getenv("THREATLENS_LOG_DIRS", "")
    directories.extend(
        Path(extra_path).resolve()
        for extra_path in extra.split(os.pathsep)
        if extra_path.strip()
    )
    return directories


def resolve_log_path(path: str) -> Path:
    """Resolve a log path and reject anything outside the allowed log directories."""
    candidate = Path(path)
    if not candidate.is_absolute():
        candidate = BASE_DIR / candidate
    candidate = candidate.resolve()
    if not any(candidate.is_relative_to(directory) for directory in allowed_log_dirs()):
        raise ValueError(f"Access denied: {path} is outside the allowed log directories.")
    if not candidate.is_file():
        raise ValueError(f"Log file not found: {path}")
    if candidate.stat().st_size > MAX_LOG_BYTES:
        raise ValueError(f"Log file too large (limit {MAX_LOG_BYTES} bytes): {path}")
    return candidate


def list_log_files() -> list[str]:
    """List regular log files inside the allowed directories."""
    files = []
    for directory in allowed_log_dirs():
        if directory.is_dir():
            for item in sorted(directory.iterdir()):
                resolved_item = item.resolve()
                if (
                    item.is_file()
                    and not item.name.startswith(".")
                    and resolved_item.is_relative_to(directory)
                ):
                    files.append(str(resolved_item.relative_to(BASE_DIR)))
    return files


def is_public_ip(value: str) -> bool:
    """Return whether a value is a valid, globally routable IP address."""
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _read_lines(path: str) -> list[str]:
    """Read a bounded UTF-8 log file from an allowed directory."""
    return resolve_log_path(path).read_text(encoding="utf-8", errors="replace").splitlines()


def analyze_ssh_log(path: str, top: int = 10) -> dict:
    """Summarize SSH failures and successes, deduplicating failures by IP and source port."""
    threshold = int(os.getenv("THREATLENS_BRUTE_FORCE_THRESHOLD", "5"))
    attempts: set[tuple[str, str]] = set()
    users_by_ip: dict[str, set[str]] = defaultdict(set)
    successes = []
    lines = _read_lines(path)

    for line in lines:
        accepted = SSH_PATTERNS["accepted"].search(line)
        if accepted:
            successes.append({"user": accepted["user"], "ip": accepted["ip"]})
            continue
        for kind in ("failed_password", "invalid_user", "preauth_disconnect"):
            match = SSH_PATTERNS[kind].search(line)
            if match:
                attempts.add((match["ip"], match["port"]))
                if match["user"]:
                    users_by_ip[match["ip"]].add(match["user"])
                break

    failures = Counter(ip for ip, _ in attempts)
    attackers = [
        {
            "ip": ip,
            "failed_attempts": count,
            "usernames_tried": sorted(users_by_ip[ip])[:10],
            "brute_force": count >= threshold,
            "public": is_public_ip(ip),
        }
        for ip, count in failures.most_common(top)
    ]
    attacker_ips = set(failures)
    return {
        "file": path,
        "lines_read": len(lines),
        "unique_source_ips": len(failures),
        "total_failed_attempts": sum(failures.values()),
        "top_attackers": attackers,
        "successful_logins": successes[:20],
        "suspicious_successes": [login for login in successes if login["ip"] in attacker_ips],
    }


def analyze_access_log(path: str, top: int = 10) -> dict:
    """Summarize web requests, identifying attack patterns and scanner user agents by IP."""
    per_ip: dict[str, dict] = defaultdict(
        lambda: {
            "requests": 0,
            "errors": 0,
            "attacks": Counter(),
            "scanner_agent": None,
            "sample_paths": [],
        }
    )
    lines = _read_lines(path)
    unparsed = 0

    for line in lines:
        match = ACCESS_LINE.match(line)
        if not match:
            unparsed += 1
            continue
        stats = per_ip[match["ip"]]
        stats["requests"] += 1
        if match["status"].startswith(("4", "5")):
            stats["errors"] += 1
        hits = [
            name
            for name, pattern in WEB_ATTACK_PATTERNS.items()
            if pattern.search(match["path"])
        ]
        for name in hits:
            stats["attacks"][name] += 1
        if hits and len(stats["sample_paths"]) < 3:
            stats["sample_paths"].append(match["path"][:200])
        scanner = SCANNER_AGENTS.search(match["agent"])
        if scanner:
            stats["scanner_agent"] = scanner.group(0).lower()

    def suspicion(item: tuple[str, dict]) -> int:
        """Rank clients by detected attacks, error responses, and scanner signatures."""
        stats = item[1]
        return (
            sum(stats["attacks"].values()) * 3
            + stats["errors"]
            + (10 if stats["scanner_agent"] else 0)
        )

    ranked = sorted(per_ip.items(), key=suspicion, reverse=True)
    suspicious = [
        {
            "ip": ip,
            "requests": stats["requests"],
            "error_responses": stats["errors"],
            "attack_types": dict(stats["attacks"]),
            "scanner_agent": stats["scanner_agent"],
            "sample_paths": stats["sample_paths"],
            "public": is_public_ip(ip),
        }
        for ip, stats in ranked[:top]
        if stats["attacks"] or stats["scanner_agent"]
    ]
    return {
        "file": path,
        "lines_read": len(lines),
        "unparsed_lines": unparsed,
        "unique_client_ips": len(per_ip),
        "suspicious_clients": suspicious,
    }


def extract_public_ips(path: str, limit: int = 25) -> list[str]:
    """Return unique public IP addresses found in a log, ordered by frequency."""
    candidate = re.compile(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b|"
        r"\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7}\b"
    )
    counts: Counter[str] = Counter()
    for line in _read_lines(path):
        for token in candidate.findall(line):
            if is_public_ip(token):
                counts[token] += 1
    return [ip for ip, _ in counts.most_common(limit)]

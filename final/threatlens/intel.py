"""Threat-intelligence enrichment for public IP addresses."""

from __future__ import annotations

import ipaddress
import os
from functools import lru_cache
from typing import Any

import requests

TIMEOUT_SECONDS = 15
USER_AGENT = "ThreatLens/1.0 (FAU COT4930 term project)"


def validate_ip(ip: str) -> str:
    """Normalize an IP and reject private, reserved, or otherwise non-global addresses."""
    try:
        address = ipaddress.ip_address(ip.strip())
    except ValueError as exc:
        raise ValueError(f"Not a valid IP address: {ip!r}") from exc
    if not address.is_global:
        raise ValueError(
            f"{address} is a private or reserved address; "
            "it will not be sent to external services."
        )
    return str(address)


def _get_json(
    url: str,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    """GET a provider endpoint and return its status and JSON object."""
    all_headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        **(headers or {}),
    }
    try:
        response = requests.get(
            url, headers=all_headers, params=params, timeout=TIMEOUT_SECONDS
        )
    except requests.RequestException as exc:
        return 0, {"error": f"request failed: {exc.__class__.__name__}"}

    try:
        body = response.json()
    except ValueError:
        body = {"error": response.text[:200]}
    if not isinstance(body, dict):
        body = {"error": "provider returned an unexpected response"}
    return response.status_code, body


def _missing_key(name: str) -> dict[str, str]:
    return {"error": f"{name} is not set; add it to final/.env to enable this source."}


@lru_cache(maxsize=256)
def shodan_internetdb(ip: str) -> dict[str, Any]:
    """Look up open ports, hostnames, tags, and known vulnerabilities."""
    ip = validate_ip(ip)
    status, body = _get_json(f"https://internetdb.shodan.io/{ip}")
    if status == 404:
        return {"source": "shodan_internetdb", "found": False}
    if status != 200:
        return {
            "source": "shodan_internetdb",
            "error": body.get("error") or body.get("detail") or status,
        }
    vulns = body.get("vulns", [])
    if not isinstance(vulns, list):
        vulns = []
    hostnames = body.get("hostnames", [])
    if not isinstance(hostnames, list):
        hostnames = []
    ports = body.get("ports", [])
    tags = body.get("tags", [])
    return {
        "source": "shodan_internetdb",
        "found": True,
        "ports": ports if isinstance(ports, list) else [],
        "hostnames": hostnames[:5],
        "tags": tags if isinstance(tags, list) else [],
        "vulns": vulns[:15],
        "vuln_count": len(vulns),
    }


@lru_cache(maxsize=256)
def greynoise_community(ip: str) -> dict[str, Any]:
    """Check GreyNoise Community for scanner and benign-service classifications."""
    ip = validate_ip(ip)
    key = os.getenv("GREYNOISE_API_KEY")
    headers = {"key": key} if key else None
    status, body = _get_json(
        f"https://api.greynoise.io/v3/community/{ip}", headers=headers
    )
    if status == 404:
        return {
            "source": "greynoise",
            "found": False,
            "message": body.get("message", "IP not observed"),
        }
    if status != 200:
        return {
            "source": "greynoise",
            "error": body.get("message") or body.get("error") or status,
        }
    return {
        "source": "greynoise",
        "found": True,
        "noise": body.get("noise"),
        "riot": body.get("riot"),
        "classification": body.get("classification"),
        "name": body.get("name"),
        "last_seen": body.get("last_seen"),
    }


@lru_cache(maxsize=256)
def abuseipdb_check(ip: str, max_age_days: int = 90) -> dict[str, Any]:
    """Return AbuseIPDB's confidence score and report history."""
    ip = validate_ip(ip)
    key = os.getenv("ABUSEIPDB_API_KEY")
    if not key:
        return {"source": "abuseipdb", **_missing_key("ABUSEIPDB_API_KEY")}
    status, body = _get_json(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": key},
        params={"ipAddress": ip, "maxAgeInDays": max_age_days},
    )
    if status != 200:
        errors = body.get("errors", [])
        detail = (
            errors[0].get("detail")
            if isinstance(errors, list) and errors and isinstance(errors[0], dict)
            else body.get("error")
        )
        return {"source": "abuseipdb", "error": detail or status}
    data = body.get("data", {})
    if not isinstance(data, dict):
        data = {}
    abuse_confidence = data.get("abuseConfidenceScore", 0)
    if not isinstance(abuse_confidence, (int, float)):
        abuse_confidence = 0
    return {
        "source": "abuseipdb",
        "abuse_confidence": abuse_confidence,
        "total_reports": data.get("totalReports", 0),
        "last_reported": data.get("lastReportedAt"),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
        "usage_type": data.get("usageType"),
        "is_tor": data.get("isTor"),
    }


@lru_cache(maxsize=256)
def otx_ip_reputation(ip: str) -> dict[str, Any]:
    """Count AlienVault OTX threat pulses that reference the IP."""
    address = validate_ip(ip)
    key = os.getenv("OTX_API_KEY")
    if not key:
        return {"source": "otx", **_missing_key("OTX_API_KEY")}
    family = "IPv6" if ":" in address else "IPv4"
    status, body = _get_json(
        f"https://otx.alienvault.com/api/v1/indicators/{family}/{address}/general",
        headers={"X-OTX-API-KEY": key},
    )
    if status != 200:
        return {
            "source": "otx",
            "error": body.get("detail") or body.get("error") or status,
        }
    pulse_info = body.get("pulse_info", {})
    if not isinstance(pulse_info, dict):
        pulse_info = {}
    pulses = pulse_info.get("pulses", [])
    if not isinstance(pulses, list):
        pulses = []
    tags = sorted(
        {
            tag
            for pulse in pulses
            if isinstance(pulse, dict)
            for tag in (
                pulse.get("tags", [])
                if isinstance(pulse.get("tags", []), list)
                else []
            )
            if isinstance(tag, str)
        }
    )
    pulse_count = pulse_info.get("count", 0)
    if not isinstance(pulse_count, int):
        pulse_count = 0
    return {
        "source": "otx",
        "pulse_count": pulse_count,
        "pulse_names": [p.get("name") for p in pulses[:5] if isinstance(p, dict)],
        "tags": tags[:15],
        "country": body.get("country_name"),
        "asn": body.get("asn"),
    }


def risk_score(intel: dict[str, Any], failed_logins: int = 0) -> dict[str, Any]:
    """Combine provider results and local evidence into a risk score and verdict."""
    reasons = []
    score = 0

    abuse = intel.get("abuseipdb", {})
    if "abuse_confidence" in abuse:
        points = round(abuse["abuse_confidence"] * 0.4)
        score += points
        reasons.append(f"AbuseIPDB confidence {abuse['abuse_confidence']}% (+{points})")

    greynoise = intel.get("greynoise", {})
    if greynoise.get("classification") == "malicious":
        score += 25
        reasons.append("GreyNoise classifies it as malicious (+25)")
    elif greynoise.get("noise"):
        score += 10
        reasons.append("GreyNoise sees it mass-scanning the internet (+10)")

    pulses = intel.get("otx", {}).get("pulse_count", 0)
    if pulses:
        points = min(15, pulses * 3)
        score += points
        reasons.append(f"Referenced in {pulses} OTX pulse(s) (+{points})")

    vulns = intel.get("shodan_internetdb", {}).get("vuln_count", 0)
    if vulns:
        points = min(10, vulns)
        score += points
        reasons.append(
            f"Shodan lists {vulns} known CVE(s) on the host, "
            f"suggesting it may be compromised (+{points})"
        )

    if failed_logins:
        points = min(20, failed_logins * 2)
        score += points
        reasons.append(f"{failed_logins} failed logins in our own logs (+{points})")

    if greynoise.get("riot") or greynoise.get("classification") == "benign":
        score = min(score, 20)
        reasons.append(
            f"GreyNoise identifies it as a benign service ({greynoise.get('name')}); "
            "score capped at 20"
        )

    score = min(score, 100)
    verdict = "block" if score >= 60 else "monitor" if score >= 30 else "ignore"
    return {"score": score, "verdict": verdict, "reasons": reasons}


def enrich_ip(ip: str, failed_logins: int = 0) -> dict[str, Any]:
    """Query all providers for an IP and attach a combined risk score."""
    try:
        address = validate_ip(ip)
    except ValueError as exc:
        return {"ip": ip, "error": str(exc)}
    intel = {
        "shodan_internetdb": shodan_internetdb(address),
        "greynoise": greynoise_community(address),
        "abuseipdb": abuseipdb_check(address),
        "otx": otx_ip_reputation(address),
    }
    return {"ip": address, **intel, "risk": risk_score(intel, failed_logins)}

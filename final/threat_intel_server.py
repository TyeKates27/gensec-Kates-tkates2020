"""MCP server exposing the ThreatLens threat-intelligence lookups."""

from pathlib import Path
from typing import Any, Callable

from dotenv import load_dotenv
from fastmcp import FastMCP

from threatlens import intel

load_dotenv(Path(__file__).resolve().parent / ".env")

mcp = FastMCP("threat_intel")


def _safe(lookup: Callable[[str], dict[str, Any]], ip: str) -> dict[str, Any]:
    """Turn invalid-address errors into readable tool results."""
    try:
        return lookup(ip)
    except ValueError as exc:
        return {"ip": ip, "error": str(exc)}


@mcp.tool()
def shodan_lookup(ip: str) -> dict[str, Any]:
    """Shodan InternetDB: open ports, hostnames, tags, and known CVEs for a public IP."""
    return _safe(intel.shodan_internetdb, ip)


@mcp.tool()
def greynoise_lookup(ip: str) -> dict[str, Any]:
    """GreyNoise: determine whether an IP is a scanner, malicious, or benign service."""
    return _safe(intel.greynoise_community, ip)


@mcp.tool()
def abuseipdb_lookup(ip: str) -> dict[str, Any]:
    """AbuseIPDB: abuse confidence, report count, ISP, country, and Tor status."""
    return _safe(intel.abuseipdb_check, ip)


@mcp.tool()
def otx_lookup(ip: str) -> dict[str, Any]:
    """AlienVault OTX: threat-pulse count, names, and tags for a public IP."""
    return _safe(intel.otx_ip_reputation, ip)


@mcp.tool()
def enrich_ip(ip: str, failed_logins: int = 0) -> dict[str, Any]:
    """Query all four providers and return a combined risk score and verdict."""
    return intel.enrich_ip(ip, failed_logins)


if __name__ == "__main__":
    mcp.run(transport="stdio")

"""FastMCP stdio server exposing defensive response-generation tools.

The server only generates commands/configuration for review; it never applies
firewall or system configuration changes.
"""

from fastmcp import FastMCP

from threatlens import response

mcp = FastMCP("responder")


@mcp.tool()
def generate_block_rules(ips: list[str], firewall: str = "ufw") -> dict:
    """Generate, but never run, firewall commands for public IP addresses."""
    return response.generate_block_rules(ips, firewall)


@mcp.tool()
def generate_fail2ban_jail(
    max_retry: int = 5, find_time_minutes: int = 10, ban_time_hours: int = 24
) -> dict:
    """Generate a fail2ban sshd jail using validated retry and duration values."""
    return response.generate_fail2ban_jail(max_retry, find_time_minutes, ban_time_hours)


@mcp.tool()
def audit_sshd_config(path: str = "/etc/ssh/sshd_config") -> dict:
    """Audit the sshd_config hardening baseline using OpenSSH defaults if unset."""
    return response.audit_sshd_config(path)


@mcp.tool()
def save_report(title: str, markdown: str) -> dict:
    """Save a Markdown response report to reports/ using a safe timestamped filename."""
    return response.save_report(title, markdown)


if __name__ == "__main__":
    mcp.run(transport="stdio")

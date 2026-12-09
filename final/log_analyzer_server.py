"""FastMCP stdio server exposing the ThreatLens log-analysis tools."""

from fastmcp import FastMCP

from threatlens import logparse

mcp = FastMCP("log_analyzer")


@mcp.tool()
def list_log_files() -> list[str]:
    """List log files available to the analyzer."""
    return logparse.list_log_files()


@mcp.tool()
def analyze_ssh_log(path: str, top: int = 10) -> dict:
    """Analyze an SSH authentication log for failed attempts and suspicious successes."""
    try:
        return logparse.analyze_ssh_log(path, top)
    except ValueError as exc:
        return {"error": str(exc)}


@mcp.tool()
def analyze_web_access_log(path: str, top: int = 10) -> dict:
    """Analyze a web access log for attack patterns and scanner user agents."""
    try:
        return logparse.analyze_access_log(path, top)
    except ValueError as exc:
        return {"error": str(exc)}


@mcp.tool()
def extract_public_ips(path: str, limit: int = 25) -> list[str] | dict:
    """Extract unique public IP addresses from an allowed log file."""
    try:
        return logparse.extract_public_ips(path, limit)
    except ValueError as exc:
        return {"error": str(exc)}


if __name__ == "__main__":
    mcp.run(transport="stdio")

"""ThreatLens: an agentic SOC assistant for log triage and threat-intel enrichment.

Run from the final/ directory with ``uv run app.py``. Set THREATLENS_MODEL to
choose a different model; the default is Gemini 3 Flash.
"""

import asyncio
import os
from pathlib import Path

from fast_agent import FastAgent

BASE_DIR = Path(__file__).resolve().parent
os.environ.setdefault("FASTAGENT_SKILLS_DIR", str(BASE_DIR / "skills"))

MODEL = os.getenv("THREATLENS_MODEL", "google.gemini-3-flash-preview")

INSTRUCTION = """You are ThreatLens, a defensive security analyst assistant.

You help the user find attacks in their server logs, enrich the attacking IP
addresses with threat intelligence, and recommend defensive actions.

Rules:
- Base every claim on tool results. If a provider returns an error or no data, say so.
- Never send private or reserved IP addresses to threat-intel tools.
- Only recommend blocking an IP when its risk verdict is "block", and explain why.
- You cannot apply firewall or configuration changes. Present generated commands
  for the user to review and run themselves.
- When the user asks for a full triage of a log, follow the log-triage skill.
"""

fast = FastAgent("ThreatLens")


@fast.agent(
    name="threatlens",
    instruction=INSTRUCTION,
    model=MODEL,
    servers=["log_analyzer", "threat_intel", "responder"],
    use_history=True,
)
async def main() -> None:
    """Start an interactive ThreatLens session in the terminal."""
    async with fast.run() as agent:
        await agent.interactive()


if __name__ == "__main__":
    asyncio.run(main())
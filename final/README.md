# ThreatLens: agentic log triage and threat-intel enrichment

ThreatLens is a defensive security agent built with **fast-agent**, **three custom MCP servers**,
and an **agent skill**. You point it at a server log and it:

1. finds attackers (SSH brute force, web exploitation probes, scanner user agents),
2. enriches their IPs with **Shodan InternetDB, GreyNoise, AbuseIPDB, and AlienVault OTX**,
3. scores each IP 0-100 and decides *block / monitor / ignore*,
4. generates firewall rules, a fail2ban jail, and an sshd hardening audit for a human to apply,
5. saves a Markdown incident report.

## Architecture

```
app.py (fast-agent client, Gemini)
 ├── skills/log-triage/SKILL.md     end-to-end triage workflow
 ├── log_analyzer_server.py (MCP)   list_log_files, analyze_ssh_log, analyze_web_access_log, extract_public_ips
 ├── threat_intel_server.py (MCP)   shodan_lookup, greynoise_lookup, abuseipdb_lookup, otx_lookup, enrich_ip
 └── responder_server.py (MCP)      generate_block_rules, generate_fail2ban_jail, audit_sshd_config, save_report
threatlens/                         core logic (logparse, intel, response), unit-tested without network
```

## Setup (course VM)

```bash
cd ~/gensec-code/final              # your clone of the course repository
uv init --bare && uv add -r requirements.txt
cp .env.example .env && nano .env   # paste your AbuseIPDB / OTX / GreyNoise keys
```

`GOOGLE_API_KEY` must be set in the environment (it already is on the course VM).

Export the VM's real SSH log so the agent can analyze live attacks:

```bash
sudo journalctl -u ssh --since "-7d" --no-pager > logs/vm_auth.log
```

## Run

```bash
uv run app.py
```

Example prompts:

- `Which log files can you analyze?`
- `Triage logs/vm_auth.log and save a report.`
- `What attacks are in sample_logs/access.log?`
- `Is <an IP from the report> dangerous? Check every threat intel source.`
- `Audit my SSH server configuration.`

Use another model with `THREATLENS_MODEL=<model> uv run app.py`.

## Tests

```bash
uv run python -m unittest discover -s tests -v
```

## Security design

- **No hard-coded keys.** Keys come from `.env` (git-ignored) or the environment.
- **Log access is sandboxed** to `logs/` and `sample_logs/` (extra folders via `THREATLENS_LOG_DIRS`);
  path traversal such as `../../etc/shadow` is refused.
- **Private IPs never leave the machine.** Internal addresses are not sent to third-party APIs.
- **Human in the loop.** The responder only *generates* firewall and fail2ban changes; it never runs them.

## Limitations

- Free API quotas: GreyNoise Community ~50 lookups/week, AbuseIPDB 1,000/day. Results are cached per session only.
- Parses OpenSSH auth logs and nginx/Apache *combined* access logs only; other formats are not recognized.
- `sample_logs/` uses documentation IP ranges (TEST-NET), so those IPs are detected but not enriched.
- The sshd audit reads the main `sshd_config` only, not `sshd_config.d/` drop-ins.
- Risk weights are heuristics, not a trained model; a clean result does not prove an IP is safe.
- The LLM may summarize tool output imperfectly; the saved report lists the raw evidence it used.

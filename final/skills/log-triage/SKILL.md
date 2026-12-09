---
name: log-triage
description: Use when the user asks to triage, investigate, or produce an incident report for a server log (SSH auth log or web access log). Runs the full workflow of finding attackers in the log, enriching them with threat intelligence, scoring them, recommending defenses, and saving a report.
---

# Log triage workflow

Follow these steps in order. Use only the MCP tools listed; do not guess results.

1. **Pick the log.** If the user did not name a file, call `list_log_files` and ask which one,
   or choose the obvious match (e.g. a file with `auth` or `ssh` in its name for SSH questions).

2. **Find suspicious sources.**
   - SSH logs: call `analyze_ssh_log`. Note every IP with `brute_force: true` and any entry in
     `suspicious_successes` (an IP that failed and then logged in successfully is the most urgent finding).
   - Web logs: call `analyze_web_access_log`. Note IPs with attack types or a scanner user agent.

3. **Enrich the top public IPs.** For at most 5 IPs where `public` is true, call `enrich_ip`,
   passing `failed_logins` from step 2 for SSH sources. Skip private addresses and say they were skipped.
   Free API quotas are small (GreyNoise allows about 50 lookups per week), so do not enrich more than 5.

4. **Decide.** Use each IP's `risk.verdict`:
   - `block`: include it in the block list.
   - `monitor`: mention it, do not block it.
   - `ignore`: mention it briefly (often a benign scanner or cloud service).

5. **Recommend defenses.**
   - Call `generate_block_rules` with the `block` IPs (ask the user which firewall if unknown; default `ufw`).
   - For SSH brute force, also call `generate_fail2ban_jail` and `audit_sshd_config`.

6. **Write the report.** Call `save_report` with a title like "SSH triage - <log file>" and Markdown
   containing these sections:
   - Summary: one paragraph with counts (lines read, unique IPs, failed attempts or attack requests).
   - Findings: a table with IP, local evidence, AbuseIPDB score, GreyNoise class, OTX pulses, risk score, verdict.
   - Recommended actions: the firewall commands, fail2ban config, and sshd issues.
   - Limitations: which providers returned errors or no data.

7. **Reply** with a short summary, the findings table, and the path of the saved report.
   Remind the user that commands were generated, not applied.

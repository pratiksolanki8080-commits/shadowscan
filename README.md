<div align="center">

# ShadowScan

**Find secrets that already leaked — then prove which ones are still live.**

Built for security engineers who are tired of 400 entropy hits and zero actionable ones.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)]()

</div>

---

### The actual pain

Every team has secrets in git history.  
Most scanners dump hundreds of "possible" findings.  
Security people then spend hours deciding which ones are real and which are already rotated.

**ShadowScan does two jobs that matter:**

1. Find high-confidence secret candidates (history + working tree)
2. Optionally **verify** whether the credential is still live (fail-closed, opt-in)

No dashboard. No enterprise sales call. One CLI that security people can actually run.

---

### What it covers

| Surface | How |
|---------|-----|
| Git working tree | Fast path scan |
| Full git history | `git log -p` style extraction |
| Common secret shapes | AWS, GitHub, Slack, OpenAI, Stripe, generic high-entropy |
| Live verification | Opt-in checks for a few high-value types (AWS / GitHub style) |

Designed to be useful on a laptop during an incident or a repo review.

---

### Quick start

```bash
git clone https://github.com/pratiksolanki8080-commits/shadowscan
cd shadowscan
pip install -e .

# Scan current repo (working tree + recent history)
shadowscan .

# Full history (slower)
shadowscan . --history

# Only high-confidence + try to verify live status
shadowscan . --history --verify
```

Example output:

```
[HIGH] github_pat  path=src/config.py:42
       value=ghp_********************************
       verify=LIVE (token accepted)

[MED]  generic_secret  path=scripts/deploy.sh:18
       value=sk-********************************
       verify=skipped

Summary: 2 findings (1 live)
```

---

### Why this is useful for cybersecurity people

- **Incident response:** “Did this key ever hit git?” → answer in one command
- **Repo offboarding / acquisition diligence:** fast history sweep
- **Agent / CI log review:** same patterns show up in agent traces and build logs
- **Less noise:** prioritises known formats over pure entropy spam

It is not a replacement for Gitleaks / TruffleHog at enterprise scale.  
It is a sharp, local, honest tool you can trust when you need a quick true answer.

---

### Design rules

1. Prefer **precision** over recall on the default path  
2. Verification is **opt-in** and clearly marked  
3. Never print full secrets in normal output (redact by default)  
4. Zero required cloud accounts — pure local scan works offline  
5. Exit codes that CI can use (`0` clean, `1` findings, `2` error)

---

### Roadmap

- [x] Core detectors + CLI
- [x] Git history walk
- [x] Redacted output + exit codes
- [ ] More verifiers (Slack, Stripe, OpenAI)
- [ ] SARIF output for PR comments
- [ ] Pre-commit hook wrapper

---

### Built by

**Pratik Solanki**  
Also building [Agent Kill Switch](https://github.com/pratiksolanki8080-commits/agent-kill-switch) and agent infrastructure tools.  
Open to AI / security / platform internships.

If this saves you an hour on an incident, star it.

<div align="center">

# ShadowScan

**A local-first CLI for finding likely credential leaks in files and Git history.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

</div>

ShadowScan scans a repository's working tree and, optionally, recent Git patch history for common credential patterns. It favors actionable, redacted findings over printing raw values.

## Features

- Scans text files in the working tree while skipping common generated and binary directories.
- Optionally inspects added lines in recent Git commit patches.
- Recognizes patterns for AWS access keys, GitHub tokens, Slack tokens, Stripe live keys, OpenAI-style keys, JWTs, and selected generic secret assignments.
- Redacts detected values in normal output.
- De-duplicates findings and returns a non-zero exit code when findings are present.

## Quick start

```bash
git clone https://github.com/pratiksolanki8080-commits/shadowscan
cd shadowscan
python -m venv .venv

# Windows
.venv\\Scripts\\activate

# macOS / Linux
source .venv/bin/activate

pip install -e .
```

Scan the current working tree:

```bash
shadowscan .
```

Include recent Git history:

```bash
shadowscan . --history --max-commits 200
```

## Example output

```text
[HIGH] github_pat  path=src/config.py:42
       value=ghp_********************************

[MED]  generic_secret  path=scripts/deploy.sh:18
       value=sk-********************************

Summary: 2 findings
```

The values above are illustrative. Real output redacts detected values by default.

## How it works

1. Walks eligible files in the working tree.
2. Uses targeted regular expressions for known token shapes.
3. Applies an entropy check to selected generic secret assignments.
4. For history scans, parses added lines from `git log -p` output.
5. De-duplicates matches and reports severity, path, line, and a redacted value.

## Current scope and limitations

- **Live credential verification is not implemented.** The `--verify` CLI option is currently a placeholder and reports that verification is not implemented; it does not contact credential providers.
- Pattern matching can miss secrets and can produce false positives. A clean scan is not proof that a repository contains no credentials.
- The history scan is bounded by `--max-commits` and examines patch additions, not every possible Git object or every historical storage mechanism.
- ShadowScan is a small portfolio tool, not a replacement for mature secret-scanning products in production security programs.

## Development

```bash
pip install -e ".[dev]"
pytest
```

## Roadmap

- Add focused tests for detector patterns and Git-history parsing.
- Add structured JSON / SARIF output.
- Implement provider-specific verification behind explicit opt-in controls.
- Add configurable exclusions and scan-depth controls.

## Author

**Pratik Solanki** · [GitHub](https://github.com/pratiksolanki8080-commits) · [Email](mailto:pratiksolanki8080@gmail.com)


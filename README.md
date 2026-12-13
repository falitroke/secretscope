# SecretScope

[![CI](https://github.com/falitroke/secretscope/actions/workflows/ci.yml/badge.svg)](https://github.com/falitroke/secretscope/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/secretscope)](https://pypi.org/project/secretscope/)
[![Downloads](https://img.shields.io/pypi/dm/secretscope)](https://pypi.org/project/secretscope/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Fast, zero-dependency secret scanner for files, repositories and git history.**

SecretScope hunts for leaked credentials in source trees before they reach production:
API keys, tokens, private keys, database URLs and more — across working files *and*
committed history. Pure standard-library Python, so it drops into any CI image without
extra layers.

```
$ secretscope .
SEV  RULE                       LOCATION                             SECRET
------------------------------------------------------------------------
!!   aws-access-key-id         config/app.env:4                    AKIA******N3QX (20 chars)
 !   jwt                       src/auth.py:88                      eyJh******yJzd (142 chars)

2 finding(s) across 17 file(s) scanned (18 active rules).
```

## Why SecretScope?

- **Zero dependencies** — Python standard library only. Scan inside minimal containers.
- **Scans history, not just HEAD** — `--git` mode parses `git log -p` so keys committed
  years ago and later deleted still surface.
- **Few false positives** — Shannon-entropy gating filters placeholder values like
  `changeme`, while provider-specific patterns keep recall high.
- **CI-friendly output** — human-readable table, JSON, or SARIF 2.1.0 for code scanning.
- **Fails the build** — exits non-zero on any finding (override with `--no-fail`).

## Install

```bash
pip install secretscope
```

Or just copy `src/secretscope/` anywhere — there are no dependencies to resolve.

## Usage

```bash
# scan the current directory
secretscope .

# scan specific paths, machine-readable output
secretscope src/ config/ --format json

# include git-tracked files and full history (optionally capped)
secretscope . --git --history-depth 500

# fail the build only on high-severity findings, emit SARIF
secretscope . --min-severity high --format sarif > results.sarif
```

### Configuration

Create a `.secretscope.ini` to silence noisy rules or paths:

```ini
[scan]
min_severity = medium
max_file_size = 2097152

[allowlist]
rules = generic-api-key
paths = docs/examples/*,tests/fixtures/*
```

CLI flags always take precedence over the config file.

## Rules

| Rule | Severity | Detects |
|------|----------|---------|
| `aws-access-key-id` | high | AKIA/ASIA/... access key IDs |
| `aws-secret-access-key` | high | 40-char secrets near "aws secret" |
| `github-pat` / `github-fine-grained-pat` | high | `ghp_*`, `github_pat_*` tokens |
| `openai-api-key` / `anthropic-api-key` | high | `sk-*`, `sk-ant-*` keys |
| `slack-token` / `slack-webhook` | high/medium | `xox*` tokens, webhook URLs |
| `stripe-secret-key` | high | `sk_live_*` / `rk_live_*` |
| `google-api-key` | high | `AIza*` keys |
| `sendgrid-api-key` | high | `SG.*` keys |
| `npm-token` | high | `npm_*` tokens |
| `private-key-block` | high | PEM private key headers |
| `database-url` | high | URLs with embedded credentials |
| `jwt` | medium | JWT-shaped strings |
| `generic-api-key` | medium | `api_key = ...` style assignments (entropy-gated) |
| `high-entropy-hex` | low | 32+ char hex blobs (entropy-gated) |
| `basic-auth-url` | medium | `https://user:pass@host` URLs |

## Development

```bash
python -m pip install -e ".[dev]"   # or just: pip install pytest
pytest
```

## Roadmap

- [ ] Pre-commit hook entry point
- [ ] Custom rule packs via YAML
- [ ] Baseline mode: only report *new* findings

## Why this exists

Most of my work has been in critical infrastructure environments where a
leaked credential in a repository can turn into an incident report. The
commercial scanners I used were either too heavy for air-gapped machines or
too noisy to triage. I wanted something that runs offline, finishes in
seconds, and explains *why* it flagged a line — entropy plus readable
patterns, no cloud calls. That is exactly what this is.

## Installation

```bash
pip install secretscope
```

Then scan a repository:

```bash
secretscope scan .
```

## About

Maintained by Rafael Fuentes — infrastructure and security engineer with 21+
years in critical systems.

- Blog: https://falifuentes.com
- LinkedIn: https://linkedin.com/in/rafaelfuente

## License

MIT
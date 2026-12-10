# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-09-29

First usable release.

### Added

- Entropy estimator with Shannon-based candidate filtering
- Pattern rule set covering 18 common secret formats (API keys, tokens,
  connection strings, certificates, provider credentials)
- Scanning engine with path allowlists, ignore files and optional git history
  traversal
- Reporters: human-readable table, JSON, and SARIF 2.1.0 for code scanning
- Command line interface with `--fail-level`, `--format` and `--no-fail`
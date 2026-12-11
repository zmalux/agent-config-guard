# Changelog

## Unreleased

### Performance

- Discovery prunes ignored and `--exclude`d directories instead of walking into them and only stats candidate file names; about 20x faster on a synthetic monorepo with a large `node_modules`.
- Instruction rules run a case-folded keyword prefilter before each regular expression, and hidden Unicode controls are found in one pass.
- Line numbers come from a lazily built line index (binary search) and are computed only when a rule fires.
- Report rendering resolves each file path once instead of once per finding.
- Overall: a full scan of the benchmark tree drops from about 1.4 s to 0.2 s, with byte-identical text, JSON and SARIF output.
- Add `scripts/benchmark.py` to measure discovery and scanning.

### Fixed

- A scan root located under a directory named like an ignored one (for example `/ci/build/repo`) no longer skips every file.

## 0.1.1 - 2026-10-28

- Prepare PyPI metadata and a single package-version source; add `--version`.
- Add release-triggered Trusted Publishing with an isolated publishing job.
- Add wheel/source build checks and installed-package smoke checks to CI.
- Add a copyable GitHub Actions integration and first-publication documentation.
- Keep runtime dependency-free; detection rules are unchanged.

All notable changes are documented here.

## 0.1.0 - 2026-10-21

### Added

- Static discovery of common MCP and coding-agent configuration files.
- Deterministic checks for inline credentials, insecure URLs, shell execution, unpinned package runners, privileged host access, suspicious instructions, and hidden Unicode.
- Text, JSON, and SARIF 2.1.0 reports.
- Configurable severity gate for continuous integration.
- Standard-library-only runtime with no process execution or network access.


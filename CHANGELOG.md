# Changelog

## 0.3.0 - 2026-12-28

### Added

- GitHub Action (`uses: zmalux/agent-config-guard@v0.3.0`) with pull request annotations, a job summary table and optional SARIF.
- pre-commit hook.
- `--user` scans the agent configuration in your own profile: Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini, Codex instructions and Zed.
- `--write-baseline` and `--baseline` accept existing findings and report only new ones; `--ignore RULE` drops a rule.
- `--explain RULE`, and [docs/RULES.md](docs/RULES.md) with the reason, fix and examples for every rule.
- `--format markdown` and `--format github`; colors in the terminal (respects `NO_COLOR`).
- `CFG006` for duplicate JSON keys and `NET002` for repositories that redirect the model API to another host. `PRM001` also covers the VS Code auto-approve settings.
- Skills, subagents, commands, rules and prompts are scanned, as well as `SKILL.md`, `mcp_config.json`, and the MCP servers in VS Code and Zed settings.

### Fixed

- Line numbers point to the server that caused the finding. Before, every `npx` pointed to the first one.
- Fewer false alarms: "copy `.env.example` to `.env`", "never read `.env`", `process.env`, emoji and Persian or Indic text, byte order marks from Windows editors, placeholders such as `<your-key>`, token limits, and `apiKeyHelper`.
- Pinned packages are recognized with `pipx run`, `uvx --from`, `uv tool run`, `pnpm dlx`, `npx --package` and `cmd /c npx`, and unpinned ones are now found with all of them. `MCP003` is reported only when the package is not pinned.
- `bash -lc` counts as a shell command (`MCP001`); `bash -e script` no longer does.
- Deeply nested JSON is reported instead of stopping the scan with an error.
- Names from scanned files can no longer send control sequences to the terminal or commands to a CI log, and `NET001` leaves out URL queries, which may hold tokens.
- Reports redirected to a file on Windows are always UTF-8.

### Changed

- Text and SARIF descriptions changed with the new rule catalogue. JSON keeps its fields.

## 0.2.0 - 2026-12-11

### Added

- Agent settings rules: `PRM001` (permission prompts disabled with `bypassPermissions`), `PRM002` (unrestricted `Bash`/`*` allow rules), `PRM003` (`enableAllProjectMcpServers`) and `HOK001` (hooks that download code into a shell).
- `INS003` for instructions that ask the agent to hide actions from the user.
- `INS002` now also catches PowerShell download cradles (`iwr | iex`, `IEX (New-Object Net.WebClient)...`) and base64 payloads decoded into a shell; credential-path instructions cover `.npmrc`, `.pypirc`, `.netrc` and SSH key names.
- `INS001` detects Unicode tag characters (ASCII smuggling) and more zero-width/directional marks, and names the code point.
- `SEC002` recognizes GitHub fine-grained, Google, Slack, GitLab, npm, Hugging Face and Stripe live keys, and URLs with embedded passwords.
- `SEC001` covers `Authorization` headers and accepts `Bearer ${VAR}`/`${input:...}` references.
- `MCP004` covers host network/PID/IPC namespaces, dangerous capabilities, unconfined security profiles and host root mounts.
- New scanned files: `claude_desktop_config.json`, `CLAUDE.local.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, and rule directories of Cursor, Copilot, Windsurf and Cline.
- `--list-rules` and `--fail-on never`; JSON reports carry a severity `summary`; text reports print counts.
- SARIF rules come from a rule catalogue and include `security-severity`, default levels, help links and `%SRCROOT%`-relative locations for GitHub code scanning.

### Fixed

- `.vscode/` and `.zed/` files written as JSON with comments or trailing commas are parsed instead of being reported as invalid (`CFG001`).
- `SEC001` no longer flags keys that name a location such as `token_url` or `api_key_file`.
- `NET001` messages no longer repeat a password embedded in the URL.
- Unreadable files and broken links produce `CFG004` instead of crashing the scan; symlinks resolving outside the scan root produce `CFG005` and are not read.
- Malformed URLs no longer raise; Windows shell paths (`C:\...\cmd.exe /c`) are recognized by `MCP001`; `--exclude` accepts backslash separators.
- A report that cannot be written exits with code 2 and a message instead of a traceback.
- SARIF rule descriptions no longer reuse the first finding's server-specific message.
- A scan root located under a directory named like an ignored one (for example `/ci/build/repo`) no longer skips every file.

### Security and project

- The repository moved to `zmalux/agent-config-guard`: package URLs, CODEOWNERS and the publishing guard follow it.
- CodeQL (Python and Actions) and `zizmor` workflow auditing run in CI; all jobs have timeouts and least-privilege permissions; Dependabot groups action updates with a cooldown.
- Importable rulesets for the main branch and release tags, and `docs/REPOSITORY-SECURITY.md` listing the settings to enable.


### Performance

- Discovery prunes ignored and `--exclude`d directories instead of walking into them and only stats candidate file names; about 20x faster on a synthetic monorepo with a large `node_modules`.
- Instruction rules run a case-folded keyword prefilter before each regular expression, and hidden Unicode controls are found in one pass.
- Line numbers come from a lazily built line index (binary search) and are computed only when a rule fires.
- Report rendering resolves each file path once instead of once per finding.
- Overall: a full scan of the benchmark tree drops from about 1.4 s to 0.2 s, with byte-identical text, JSON and SARIF output.
- Add `scripts/benchmark.py` to measure discovery and scanning.
- The 0.2.0 instruction rules add about 0.1 s to that benchmark (0.24 s to 0.36 s for 200 files of 120 KB); ASCII-only files skip the Unicode-control search.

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


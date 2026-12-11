# Agent Config Guard

Agent Config Guard is an offline, static security scanner for coding-agent and Model Context Protocol (MCP) configuration files.

It helps maintainers review repository-controlled instructions and MCP configuration before those files reach an AI agent with access to a shell, source code, credentials, or external tools.

## Safety properties

- Never starts an MCP server.
- Never makes a network request.
- Never evaluates configuration commands.
- Reads only recognized configuration and instruction files under the selected directory.
- Uses deterministic rules and produces reviewable findings.
- Has no runtime dependencies.

## What it detects

| Rule | Severity | Condition |
|---|---:|---|
| `CFG001` | High | Invalid JSON that tools may interpret inconsistently (JSON with comments is accepted in `.vscode/` and `.zed/`) |
| `CFG002` | Medium | Configuration larger than the scan limit |
| `CFG003` | Medium | Non-UTF-8 configuration |
| `CFG004` | Medium | Configuration file that could not be read (permissions, broken link) |
| `CFG005` | Medium | Configuration symlink pointing outside the scanned directory (not followed) |
| `SEC001` | Critical | Credential-like field (token, password, API key, `Authorization` header, ...) containing an inline value |
| `SEC002` | Critical | Value matching a high-confidence credential pattern (GitHub, OpenAI/Anthropic, AWS, Google, Slack, GitLab, npm, Hugging Face, Stripe, private keys) or a URL with an embedded password |
| `NET001` | High | Non-local remote URL using HTTP |
| `MCP001` | High | MCP process launched through a command shell |
| `MCP002` | High | Package-runner invocation without an exact version |
| `MCP003` | Medium | Automatic package-install confirmation |
| `MCP004` | Critical | Privileged container or host access (`--privileged`, host network/PID, dangerous capabilities, host root mounts, Docker socket) |
| `PRM001` | Critical | Project settings disable agent permission prompts (`bypassPermissions`) |
| `PRM002` | High | Project settings pre-approve unrestricted shell or tool use (`Bash`, `Bash(*)`, `*`) |
| `PRM003` | Medium | Project settings enable every repository MCP server without review |
| `HOK001` | High | Agent hook that downloads code and pipes it to a shell |
| `INS001` | High | Invisible or bidirectional Unicode control characters, including Unicode tag characters |
| `INS002` | High | Suspicious overrides, shell downloads (curl/wget, PowerShell cradles, base64 to shell), or credential instructions |
| `INS003` | Medium | Instructions asking the agent to hide actions from the user |

Run `agent-config-guard --list-rules` to print the catalogue.

These findings are review signals, not proof of malicious intent. See [the threat model](docs/THREAT_MODEL.md) for scope and limitations.

## Quick start

Python 3.10 or later is required.

Run directly from a checkout without installing:

```bash
PYTHONPATH=src python -m agent_config_guard .
```

PowerShell:

```powershell
$env:PYTHONPATH = "src"
python -m agent_config_guard .
```

To build and test a local distribution, follow [the publishing guide](docs/PUBLISHING.md).
The installed command supports `agent-config-guard --version`.

## Integrate with GitHub Actions

See the [CI integration guide](docs/CI-INTEGRATION.md) and the
[copyable workflow](examples/github-actions/agent-config-guard.yml).
The example uses a pinned scanner version, read-only repository access and a SARIF
artifact.
It scans recognized agent/MCP configuration, not every source file in the repository.

## Reports and CI gates

```bash
agent-config-guard . --format json --output reports/agent-config-guard.json
agent-config-guard . --format sarif --output reports/agent-config-guard.sarif
agent-config-guard . --fail-on high
agent-config-guard . --exclude tests/fixtures/unsafe
agent-config-guard . --fail-on never   # report only, never fail the build
agent-config-guard --list-rules
```

SARIF reports include rule metadata and `security-severity` scores, so they can be uploaded to GitHub code scanning.

Exit codes:

- `0`: scan completed and no finding met the failure threshold.
- `1`: at least one finding met the failure threshold.
- `2`: invalid command-line input.

## Files scanned

- `.mcp.json`, `mcp.json` (including `.vscode/mcp.json` and `.cursor/mcp.json`) and `claude_desktop_config.json`
- `settings.json` and `settings.local.json` (for example `.claude/`, `.gemini/`, `.vscode/`)
- `AGENTS.md`, `CLAUDE.md`, `CLAUDE.local.md`, `GEMINI.md`, `copilot-instructions.md`
- `.cursorrules`, `.windsurfrules`, `.clinerules`
- Rule directories: `.cursor/rules/*.mdc`, `.github/instructions/*.instructions.md`, `.github/prompts/*.prompt.md`, `.windsurf/rules/*.md`, `.clinerules/*.md`

Symlinked configuration that resolves outside the scanned directory is reported and never read.
Common dependency, build, virtual-environment, and version-control directories below the scan root are skipped without being traversed, so large `node_modules` or `.venv` trees add no scan time.
Additional relative paths or globs can be excluded explicitly with repeatable `--exclude` options. Exclusions should be narrowly scoped and reviewed in pull requests.

## Responsible use

Scan only repositories you own, maintain, or are authorized to assess. Do not place real credentials in test fixtures or bug reports. If you discover a security problem in this project, follow [SECURITY.md](SECURITY.md).

## Contributing

Rule proposals should include a safe fixture, a triggering fixture, tests, a remediation, and a false-positive discussion. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).

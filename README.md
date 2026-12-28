<p>
  <picture><source media="(max-width: 600px)" srcset="assets/hero-small.svg" /><img src="assets/hero.svg" width="836" alt="Agent Config Guard: offline security scanner for coding agents and MCP servers" /></picture>
</p>

Claude Code, Cursor, Copilot and other coding agents read their settings and instructions **from the repository you open**. A file like `.mcp.json` or `AGENTS.md` can start programs, turn off permission prompts or tell the agent what to do.

**Agent Config Guard** reads those files and tells you what looks risky, before the agent does. It works offline, never runs anything it finds, and has no dependencies besides Python 3.10+.

<p>
  <picture><source media="(max-width: 600px)" srcset="assets/terminal-small.svg" /><img src="assets/terminal.svg" width="836" alt="Scan of an unsafe example: suspicious instructions, an unpinned package, a credential in the file, a server started through a shell and a remote server over plain HTTP. 7 findings: 1 critical, 5 high, 1 medium." /></picture>
</p>

### Try it

```bash
pipx install git+https://github.com/zmalux/agent-config-guard

agent-config-guard                    # the project in this folder
agent-config-guard --user             # your own Claude, Cursor, VS Code... settings
agent-config-guard --explain MCP002   # what a rule means and how to fix it
```

No pipx? `python -m pip install` with the same address works too. Releases on PyPI are named [`kosh-config-guard`](https://pypi.org/project/kosh-config-guard/).

### What it finds

| | Examples | Rules |
|---|---|---|
| **MCP servers** | unpinned `npx`/`uvx` packages, commands hidden in a shell, containers that control the host | `MCP001`–`MCP004` |
| **Permissions** | prompts turned off, `Bash(*)` allowed, every project server enabled | `PRM001`–`PRM003` |
| **Hooks** | scripts downloaded and run automatically | `HOK001` |
| **Instructions** | "ignore previous instructions", reading `~/.ssh`, hiding things from the user, invisible Unicode | `INS001`–`INS003` |
| **Credentials** | tokens, passwords and private keys written in the file | `SEC001`–`SEC002` |
| **Network** | remote servers over HTTP, model traffic sent to another host | `NET001`–`NET002` |
| **The files themselves** | invalid JSON, duplicate keys, links that leave the project | `CFG001`–`CFG006` |

[Every rule, with an example and a fix](docs/RULES.md)

<details>
<summary><b>Files it reads</b></summary>

<br />

- **MCP:** `.mcp.json`, `mcp.json` (also in `.vscode/` and `.cursor/`), `mcp_config.json`, `claude_desktop_config.json`
- **Settings:** `settings.json` and `settings.local.json` (`.claude/`, `.gemini/`, `.vscode/`, `.zed/`)
- **Instructions:** `AGENTS.md`, `CLAUDE.md`, `CLAUDE.local.md`, `GEMINI.md`, `SKILL.md`, `copilot-instructions.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`
- **Folders:** skills, agents, commands, rules and prompts inside `.claude/`, `.agents/`, `.cursor/`, `.github/`, `.codex/` and `.gemini/`, plus Windsurf and Cline rules

Codex's `config.toml` is not read yet. Folders such as `node_modules`, `.venv`, `dist` and `build` are skipped.

</details>

### Use it in your project

**GitHub Actions.** Problems show up next to the line in the pull request, with a table in the job summary.

```yaml
name: Agent config
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          persist-credentials: false
      - uses: zmalux/agent-config-guard@v0.3.0
```

**pre-commit**

```yaml
repos:
  - repo: https://github.com/zmalux/agent-config-guard
    rev: v0.3.0
    hooks:
      - id: agent-config-guard
```

**Already have findings?** Accept the current ones and get warned only about new ones:

```bash
agent-config-guard --write-baseline .agent-config-guard-baseline.json
agent-config-guard --baseline .agent-config-guard-baseline.json
```

[More on CI: options, code scanning and baselines](docs/CI-INTEGRATION.md)

<details>
<summary><b>Useful options</b></summary>

<br />

| Option | What it does |
|---|---|
| `--fail-on LEVEL` | exit with 1 at this severity or above: `info`, `low`, `medium`, `high` (default), `critical` or `never` |
| `--exclude GLOB` | skip a path; can be repeated |
| `--ignore RULE` | do not report a rule; can be repeated |
| `--format FORMAT` | `text`, `json`, `sarif`, `markdown` or `github` |
| `--output FILE` | write the report to a file |
| `--list-rules` | print all rules |

Exit codes: `0` nothing at or above the chosen level, `1` findings, `2` wrong usage or a file error.

</details>

### Good to know

A finding means "look at this", not "this is malware". And a clean result is not a guarantee: the scanner knows common patterns, it does not understand every sentence or check what an MCP package does. The [threat model](docs/THREAT_MODEL.md) explains the limits.

### Contribute

Found a false alarm, or something it should catch? [Open an issue](https://github.com/zmalux/agent-config-guard/issues/new/choose) in Portuguese or English, or read [CONTRIBUTING.md](CONTRIBUTING.md). For a vulnerability in the scanner, use the [security policy](SECURITY.md).

[Apache License 2.0](LICENSE) · [Changelog](CHANGELOG.md) · made by [zmalux](https://github.com/zmalux)

<p>
  <img src="assets/footer.svg" width="836" alt="" />
</p>

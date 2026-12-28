# Agent Config Guard

Offline security scanner for coding-agent and MCP configuration files.

Claude Code, Cursor, Copilot and other coding agents read settings and instructions from the repository you open. This tool reads the same files first and reports what looks risky: unpinned or shell-launched MCP servers, disabled permission prompts, hooks that download code, planted or invisible instructions, and credentials written in the file.

It never runs what it finds, never uses the network and has no runtime dependencies.

```bash
pipx install kosh-config-guard

agent-config-guard                    # the project in this folder
agent-config-guard --user             # your own agent settings
agent-config-guard --explain MCP002   # what a rule means and how to fix it
```

The package is named `kosh-config-guard`; the command is `agent-config-guard`. Python 3.10 or later.

- [Documentation, GitHub Action and pre-commit hook](https://github.com/zmalux/agent-config-guard#readme)
- [All rules](https://github.com/zmalux/agent-config-guard/blob/main/docs/RULES.md)
- [Changelog](https://github.com/zmalux/agent-config-guard/blob/main/CHANGELOG.md)

A finding is a request to look, not proof of malice, and a clean result is not a guarantee.

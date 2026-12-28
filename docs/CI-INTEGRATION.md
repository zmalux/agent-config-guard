# Agent Config Guard in CI

The scanner only reads configuration and instruction files. It does not start MCP servers or contact their addresses, so it is safe to run on pull requests from forks.

## GitHub Action

```yaml
- uses: zmalux/agent-config-guard@v0.3.0
  with:
    fail-on: high
    exclude: |
      tests/fixtures
      docs/examples
    ignore: |
      INS003
    baseline: .agent-config-guard-baseline.json
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | directory to scan |
| `fail-on` | `high` | fail at this severity or above; `never` only reports |
| `exclude` | | paths or globs, one per line |
| `ignore` | | rule IDs, one per line |
| `baseline` | | baseline file with accepted findings |
| `sarif-file` | | also write a SARIF report here |

It adds annotations to the pull request and a table to the job summary. It runs from its own checkout: nothing is downloaded from PyPI. The runner needs Python 3.10 or later, which GitHub-hosted runners have. For the strictest setup, replace the tag with the full commit SHA of the release.

### GitHub code scanning

To keep findings in the Security tab, upload the SARIF file. The complete workflow is in [`examples/github-actions/agent-config-guard.yml`](../examples/github-actions/agent-config-guard.yml). Uploading needs `security-events: write`, which pull requests from forks do not get.

## Any other CI

```console
python -m pip install git+https://github.com/zmalux/agent-config-guard@v0.3.0
agent-config-guard . --format json --output agent-config-guard.json
```

Exit codes: `0` nothing at or above `--fail-on`, `1` findings, `2` wrong usage or a file error.

## Baselines

A baseline lets an existing project adopt the scanner without fixing everything first.

```console
agent-config-guard --write-baseline .agent-config-guard-baseline.json
agent-config-guard --baseline .agent-config-guard-baseline.json
```

- Moving a finding to another line does not make it new. Changing the command, arguments or instruction that caused it does, and so does a second copy.
- The exception is a credential finding: replacing one accepted credential with another in the same field is not reported again. Fix credentials instead of accepting them.
- The file has rule IDs, paths and hashes, never the values.
- Whoever can edit the baseline can silence findings. Review changes to it, and to `ignore` and `exclude`, like code.

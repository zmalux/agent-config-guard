# Repository security settings

Some protections live in GitHub settings, not in files. This page lists them so
they can be reviewed and re-applied. Rulesets are kept as importable JSON in
[`.github/rulesets/`](../.github/rulesets/).

## Branch and tag rulesets

Settings → Rules → Rulesets → New ruleset → **Import a ruleset**, then import:

| File | Protects | Rules |
|---|---|---|
| `protect-main.json` | default branch | no deletion, no force-push, changes only through pull requests with resolved conversations, required CI checks (tests on 3.10–3.13 and on Windows and macOS, the GitHub Action, package build on Linux/Windows, workflow lint, CodeQL) |
| `protect-release-tags.json` | `v*` tags | no deletion, no update, no force-push, so a published release tag can never be moved |

No approving review is required, so a single maintainer can still merge their
own pull request once checks pass. Raise `required_approving_review_count` when
there is a second maintainer.

Equivalent API call (needs a token with repository administration rights):

```console
gh api -X POST repos/zmalux/agent-config-guard/rulesets --input .github/rulesets/protect-main.json
gh api -X POST repos/zmalux/agent-config-guard/rulesets --input .github/rulesets/protect-release-tags.json
```

## Code security

Settings → Advanced Security (or "Code security"):

- Dependabot alerts and Dependabot security updates: on.
- Secret scanning and push protection: on (already enabled).
- Private vulnerability reporting: on (required by SECURITY.md).
- CodeQL: use the advanced setup in `.github/workflows/codeql.yml`; leave default setup off to avoid duplicate analyses.

## Releases

- Settings → General → Releases: enable **immutable releases**, so assets and tags of a published release cannot be changed.
- Settings → Environments → `pypi`: add yourself as required reviewer and restrict deployments to tags matching `v*`. The publishing job is the only one that can request an OIDC token for PyPI.

## Workflows

- Every workflow starts with `permissions: contents: read`; jobs request more only when needed (`id-token: write` for publishing, `security-events: write` for CodeQL).
- Third-party actions are pinned to full commit SHAs; Dependabot proposes updates monthly, after a 7-day cooldown.
- `zizmor` audits workflow files in CI (`workflow-lint` job).
- Settings → Actions → General: set "Workflow permissions" to read-only and leave "Allow GitHub Actions to create and approve pull requests" off.

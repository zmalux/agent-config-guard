# Publishing a release

Release procedure: complete the checks below before treating a version as published.
The existing public v0.1.0 release is preserved. Do not move its tag or replace its assets.

## Every release

1. Bump `__version__` in `src/agent_config_guard/__init__.py` and move the `Unreleased` CHANGELOG entries under the new version.
2. Merge through a pull request with all required checks green.
3. Create a NEW tag `vX.Y.Z` on the merged commit and publish a non-prerelease GitHub release. The publishing workflow verifies that the tag equals `v` + package version.
4. Approve the `pypi` environment deployment when GitHub asks, and confirm the version on https://pypi.org/project/kosh-config-guard/ before announcing it.

## Repository move to `zmalux`

The repository now lives at `zmalux/agent-config-guard`. PyPI Trusted Publishing matches the GitHub owner and repository, and the publisher registered for 0.1.1 names the old owner `wkosh`. Before the first release from `zmalux`, open https://pypi.org/manage/project/kosh-config-guard/settings/publishing/ and add a GitHub publisher with owner `zmalux`, repository `agent-config-guard`, workflow `publish.yml`, environment `pypi`. Remove the old `wkosh` publisher after the new one has published successfully. The `pypi` environment must also exist in this repository.

## First-time setup (history, 0.1.1)

1. Sign in to your own PyPI account and complete its account/email and two-factor requirements.
2. Open https://pypi.org/manage/account/publishing/ and add a pending GitHub publisher:
   - PyPI project name: `kosh-config-guard`
   - Owner: `wkosh`
   - Repository: `agent-config-guard`
   - Workflow filename: `publish.yml`
   - Environment: `pypi`
3. In your GitHub repository settings, create an environment named `pypi`. Configure release approvals and tag restrictions where your plan supports them. The publisher grants this repository/workflow permission to upload the package; check every value before saving.
4. Review and push these source changes to your repository and let CI pass.
5. Create a NEW tag `v0.1.1` pointing to the reviewed commit and publish a non-prerelease GitHub release for it. This triggers `.github/workflows/publish.yml`.
6. The workflow checks the tag/version, runs tests, builds and validates artifacts, tests an installed wheel, and publishes the exact built artifacts through the `pypi` environment. Only the publishing job can request an OIDC token. No permanent API token is required.
7. Confirm the successful workflow result, https://pypi.org/project/kosh-config-guard/0.1.1/ and an installation from the public index before describing the package as published.

A pending publisher does not reserve the project name. If another owner already controls the name, stop and choose a legitimate available name rather than changing credentials or bypassing ownership.

Official references:
- https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/
- https://docs.pypi.org/trusted-publishers/using-a-publisher/

## Local verification

```console
python -m pip install build twine
python -m unittest discover -s tests -v
python -m build
python -m twine check --strict dist/*
python scripts/verify_distribution.py dist/kosh_config_guard-0.1.1-py3-none-any.whl
```

The distribution check installs the local wheel without an index or runtime dependencies into a disposable environment outside the checkout. It exercises the installed command, version, safe and unsafe synthetic configurations, SARIF output, severity failure and missing-path errors.

## Adoption and CVP evidence

Publication is distribution infrastructure, not proof that other people depend on the project. Test installs and maintainer downloads must not be represented as independent users. Keep public links to genuine external integrations and feedback. Use only adoption figures actually supported by the CVP form and their source; GitHub release-download counts are not package-registry monthly-download figures.

## Distribution-name update

The PyPI form rejected `agent-config-guard` as too similar to an existing project. The distribution name is `kosh-config-guard`, identifying the maintainer explicitly. The user registered the pending publisher successfully on 28 October 2026; publication is verified separately through the release workflow and public index. The GitHub repository, Python import and CLI command retain their existing names.

## Verified first publication

Version 0.1.1 was published on 28 October 2026 through [the successful release workflow](https://github.com/wkosh/agent-config-guard/actions/runs/40777547114). Both public-index artifacts were downloaded and their SHA-256 hashes matched PyPI metadata. A fresh environment installed kosh-config-guard==0.1.1 from PyPI and reported CLI version 0.1.1. These verification downloads are maintainer activity, not independent adoption.

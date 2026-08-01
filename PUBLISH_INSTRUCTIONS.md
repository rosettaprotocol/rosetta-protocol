# Publish Rosetta Protocol to GitHub

This package is prepared for the authenticated GitHub account `rosettaprotocol`.

## 1. Verify authentication

```bash
gh auth status
gh auth setup-git
chmod 600 ~/.config/gh/hosts.yml
```

The plain-text credential warning from GitHub CLI means the token is stored in
`~/.config/gh/hosts.yml` because WSL has no keyring helper. Restricting that file to the current
user is the minimum safe configuration.

## 2. Test the clean repository before publication

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
pytest -q --cov=rosetta --cov-branch
python -m rosetta.core.cli run-bundled-conformance
```

## 3. Publish

```bash
chmod +x scripts/publish_to_github.sh
./scripts/publish_to_github.sh
```

The script creates `https://github.com/rosettaprotocol/rosetta-protocol`, pushes `main`, sets the
repository topics and features, creates the annotated `v3.0.0` tag, and starts the release workflow.
It never asks for or prints your GitHub token.

## 4. After the workflow succeeds

In GitHub repository settings:

1. Enable **Private vulnerability reporting** under Security.
2. Enable **Dependabot alerts** and **Dependabot security updates**.
3. Enable **Secret scanning** and **push protection** if available.
4. Add a `main` ruleset requiring the `CI` and `Security` workflows after their first successful run.
5. Enable immutable releases if available for the repository.
6. Connect the repository to Zenodo and create a new patch release only if Zenodo was not enabled
   before `v3.0.0`; Zenodo archives releases created after activation.

## 5. Permanent links for the Schmidt application

```text
Repository: https://github.com/rosettaprotocol/rosetta-protocol
Release: https://github.com/rosettaprotocol/rosetta-protocol/releases/tag/v3.0.0
Specification: https://github.com/rosettaprotocol/rosetta-protocol/blob/main/docs/Rosetta_Protocol_v3.0_Core_Specification.pdf
Verification report: https://github.com/rosettaprotocol/rosetta-protocol/blob/main/docs/Rosetta_Protocol_v3.0_Implementation_Verification_Report.pdf
```

## 6. Add the independent and immutable evidence assets

After the Release workflow is green, place your newest WSL confirmation ZIP and checksum in the
publication package's `release-assets/` directory, then run from the repository root:

```bash
./scripts/finalize_release_assets.sh ../release-assets
```

This adds the signed immutable evidence, public verification key, and WSL reproduction package to
the existing `v3.0.0` GitHub release without committing bulky raw evidence to `main`.

#!/usr/bin/env bash
set -euo pipefail

REPO_OWNER="rosettaprotocol"
REPO_NAME="rosetta-protocol"
REPO_SLUG="${REPO_OWNER}/${REPO_NAME}"

if ! command -v gh >/dev/null 2>&1; then
  echo "gh is required" >&2
  exit 1
fi
if ! gh auth status >/dev/null 2>&1; then
  echo "Authenticate first with: gh auth login --hostname github.com --git-protocol https --web" >&2
  exit 1
fi
if [[ "$(gh api user --jq .login)" != "$REPO_OWNER" ]]; then
  echo "Authenticated account is not ${REPO_OWNER}" >&2
  exit 1
fi
if [[ ! -f pyproject.toml || ! -d src/rosetta || ! -d spec/core ]]; then
  echo "Run this script from the repository root" >&2
  exit 1
fi
if find . -path './.git' -prune -o -type f \
  \( -name '.env' -o -name '*.p12' -o -name '*.pfx' -o -name '*.key' \) \
  -print | grep -q .; then
  echo "Potential secret-bearing files found; publication stopped" >&2
  exit 1
fi

chmod 600 "$HOME/.config/gh/hosts.yml" 2>/dev/null || true
gh auth setup-git

git init
git branch -M main
git config user.name "Hooman David Behzadi"
GITHUB_ID="$(gh api user --jq .id)"
git config user.email "${GITHUB_ID}+${REPO_OWNER}@users.noreply.github.com"

git add .
git status --short
git commit -m "Release Rosetta Protocol 3.0.0 Core 1.0 standards candidate"

if gh repo view "$REPO_SLUG" >/dev/null 2>&1; then
  echo "Repository ${REPO_SLUG} already exists; attaching it as origin"
  git remote remove origin 2>/dev/null || true
  git remote add origin "https://github.com/${REPO_SLUG}.git"
  git push -u origin main
else
  gh repo create "$REPO_NAME" \
    --public \
    --description \
    "Open safety control and evidence standard for autonomous AI agents, with MCP and A2A bindings." \
    --homepage "https://rosettaprotocol.org" \
    --source . \
    --remote origin \
    --push
fi

if ! gh repo edit "$REPO_SLUG" \
  --enable-issues \
  --enable-discussions \
  --enable-projects=false \
  --enable-wiki=false \
  --add-topic ai-agents \
  --add-topic multi-agent-systems \
  --add-topic mcp \
  --add-topic a2a \
  --add-topic ai-safety \
  --add-topic authorization \
  --add-topic reference-monitor \
  --add-topic open-standard; then
  echo "Warning: repository metadata was not fully updated; code publication succeeded." >&2
fi

if ! git rev-parse v3.0.0 >/dev/null 2>&1; then
  git tag -a v3.0.0 -m "Rosetta Protocol 3.0.0 — Core 1.0 standards candidate"
fi
git push origin v3.0.0

echo
echo "Published: https://github.com/${REPO_SLUG}"
echo "The tag push will start the Release workflow."
echo "Check: https://github.com/${REPO_SLUG}/actions"

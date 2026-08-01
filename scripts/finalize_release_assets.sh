#!/usr/bin/env bash
set -euo pipefail

REPO="rosettaprotocol/rosetta-protocol"
TAG="v3.0.0"
ASSET_DIR="${1:-../release-assets}"

if ! gh auth status >/dev/null 2>&1; then
  echo "GitHub CLI is not authenticated" >&2
  exit 1
fi
if ! gh release view "$TAG" --repo "$REPO" >/dev/null 2>&1; then
  echo "Release $TAG does not exist yet. Wait for the Release workflow to finish." >&2
  exit 1
fi
if [[ ! -d "$ASSET_DIR" ]]; then
  echo "Asset directory not found: $ASSET_DIR" >&2
  exit 1
fi

search_dirs=("$ASSET_DIR" "$HOME/rosetta-3.0")
assets=()

for name in \
  RELEASE_MANIFEST.json \
  RELEASE_PUBLIC_KEY.pem \
  SHA256SUMS.txt \
  VERIFY_RELEASE.py \
  Rosetta_v3.0_Verification_Evidence.zip \
  Rosetta_3.0_WSL_Independent_Confirmation.zip \
  Rosetta_3.0_WSL_Independent_Confirmation.zip.sha256; do
  for directory in "${search_dirs[@]}"; do
    if [[ -f "$directory/$name" ]]; then
      assets+=("$directory/$name")
      break
    fi
  done
done

if [[ ${#assets[@]} -eq 0 ]]; then
  echo "No additional release assets were found" >&2
  exit 1
fi

gh release upload "$TAG" "${assets[@]}" --repo "$REPO" --clobber
printf 'Uploaded %s additional release assets.\n' "${#assets[@]}"

#!/usr/bin/env bash
set -euo pipefail

artifact="${1:?usage: scripts/sign-artifact.sh <artifact.json>}"

if ! command -v cosign >/dev/null 2>&1; then
  echo "cosign is required for artifact signing" >&2
  exit 1
fi

test -f "$artifact"

cosign sign-blob \
  --yes \
  --output-signature "${artifact}.sig" \
  --output-certificate "${artifact}.pem" \
  "$artifact"

shasum -a 256 "$artifact" > "${artifact}.sha256"
echo "signed: $artifact"

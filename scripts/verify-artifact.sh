#!/usr/bin/env bash
set -euo pipefail

artifact="${1:?usage: COSIGN_CERT_IDENTITY=<identity> scripts/verify-artifact.sh <artifact.json>}"
: "${COSIGN_CERT_IDENTITY:?set COSIGN_CERT_IDENTITY to the expected certificate identity}"
: "${COSIGN_OIDC_ISSUER:=https://token.actions.githubusercontent.com}"

if ! command -v cosign >/dev/null 2>&1; then
  echo "cosign is required for artifact verification" >&2
  exit 1
fi

test -f "$artifact"
test -f "${artifact}.sig"
test -f "${artifact}.pem"

cosign verify-blob \
  --certificate "${artifact}.pem" \
  --signature "${artifact}.sig" \
  --certificate-identity "$COSIGN_CERT_IDENTITY" \
  --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" \
  "$artifact"

shasum -a 256 -c "${artifact}.sha256"
echo "verified: $artifact"

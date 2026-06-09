# Provenance And Signing

Evaluation artifacts should be reproducible enough for a reviewer to understand what ran, where it ran, and what package or image was tested.

## Image Pinning

Container targets must use digest-pinned image references:

```text
registry.example/target@sha256:<64-hex-digest>
```

Floating tags are rejected. The evaluator also passes `--pull never`, so the target run uses only the image already pulled on the disposable runner host.

## Package Provenance

If package manager resolution was involved, pass a package-provenance file:

```bash
--package-provenance examples/package-provenance.example.json
```

Expected shape:

```json
[
  {
    "manager": "npm",
    "name": "@example/mcp-server",
    "version": "1.2.3",
    "integrity": "sha512-...",
    "source": "https://registry.npmjs.org/@example/mcp-server/-/mcp-server-1.2.3.tgz"
  }
]
```

Record package manager lockfile integrity when available. Do not include tokens or private registry credentials.

## Artifact Hash

Each artifact includes `_artifact_sha256`, computed over the canonical JSON with that field set to null. This is an internal consistency check, not a signature.

## Signing

Use Sigstore Cosign for signed handoff:

```bash
scripts/sign-artifact.sh artifacts/evaluations/<artifact>.json
```

Verification requires the expected certificate identity:

```bash
COSIGN_CERT_IDENTITY='https://github.com/<owner>/<repo>/.github/workflows/<workflow>@refs/heads/main' \
scripts/verify-artifact.sh artifacts/evaluations/<artifact>.json
```

For local signing, use an identity appropriate to the operator environment and record it in the review note.

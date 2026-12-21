# Verifying a release

Every Bindii release is built by the `Release` workflow (`.github/workflows/release.yml`) on GitHub-hosted runners from a `v*` tag, and published with:

- `checksums.txt`, covering every archive, `.deb`, `.rpm` and SBOM, and its Sigstore bundle `checksums.txt.sigstore.json` (keyless signature and certificate);
- SBOMs for every archive and package in SPDX (`*.spdx.json`) and CycloneDX (`*.cdx.json`);
- SLSA build provenance for every file in `checksums.txt`, stored as GitHub attestations;
- container images `ghcr.io/jusso-dev/bindii` and `ghcr.io/jusso-dev/bindii-bouncer-nft` (linux/amd64 and linux/arm64), each signed keylessly with cosign and carrying a provenance attestation, with SBOM attestations (SPDX and CycloneDX) on each platform's manifest;
- image SBOMs for each platform as release assets (`*.image.spdx.json`, `*.image.cdx.json`), listed in `image-sboms.sha256` with its own Sigstore bundle.

Signing is keyless: there is no long-lived Bindii signing key to steal. A signature proves that a specific workflow in this repository, running for a specific tag, produced the artefact. Always check that **identity**, not just that a signature exists.

You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) v2.4 or later, and the [GitHub CLI](https://cli.github.com/) for provenance.

## Archives and packages

```sh
VERSION=v0.1.0
gh release download "$VERSION" -R jusso-dev/bindii \
  -p checksums.txt -p checksums.txt.sigstore.json -p "bindii_*_linux_amd64.deb"

# 1. The checksum file was signed by the release workflow for this tag.
cosign verify-blob \
  --certificate-identity "https://github.com/jusso-dev/bindii/.github/workflows/release.yml@refs/tags/$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle checksums.txt.sigstore.json \
  checksums.txt

# 2. Your download matches the signed checksum.
sha256sum --check --ignore-missing checksums.txt

# 3. Build provenance: where and how it was built.
gh attestation verify bindii_*_linux_amd64.deb -R jusso-dev/bindii
```

Each step must succeed. A failure at step 1 means the checksum file did not come from Bindii's release workflow for that tag; do not install.

## Container images

Verify by digest, then deploy that digest:

```sh
IMAGE=ghcr.io/jusso-dev/bindii
VERSION=v0.1.0
DIGEST=$(docker buildx imagetools inspect "$IMAGE:${VERSION#v}" --format '{{json .Manifest.Digest}}' | tr -d '"')

cosign verify "$IMAGE@$DIGEST" \
  --certificate-identity "https://github.com/jusso-dev/bindii/.github/workflows/release.yml@refs/tags/$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify "oci://$IMAGE@$DIGEST" -R jusso-dev/bindii

# The SBOM attestations (SPDX and CycloneDX) are on each platform's own
# manifest, signed by the same workflow. For the platform you run:
PDIGEST=$(docker buildx imagetools inspect "$IMAGE@$DIGEST" --raw \
  | jq -r '.manifests[] | select(.platform.os == "linux" and .platform.architecture == "amd64") | .digest')
cosign verify-attestation "$IMAGE@$PDIGEST" --type spdxjson \
  --certificate-identity "https://github.com/jusso-dev/bindii/.github/workflows/release.yml@refs/tags/$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  | jq -r '.payload | @base64d | fromjson | .predicate.packages | length'
```

Use `arm64` for arm64 nodes. `cosign verify-attestation --type cyclonedx` checks the CycloneDX SBOM the same way.

The same commands apply to `ghcr.io/jusso-dev/bindii-bouncer-nft`. Image tags are the version without the leading `v` (`0.1.0`), and `latest` for the newest stable release. In production, pin `image@sha256:...` rather than a tag; the Helm chart takes it as `image.digest`.

To enforce this at admission time in Kubernetes, use a policy controller (Sigstore policy-controller, Kyverno or Connaisseur) with the identity and issuer above.

## SBOMs

The SBOM for each archive and package is published next to it and covered by `checksums.txt`, so verifying the checksum file verifies the SBOM too. Image SBOMs are covered by `image-sboms.sha256` (verify it with `cosign verify-blob --bundle image-sboms.sha256.sigstore.json` and the same identity), and are also attached to the images as attestations (above).

```sh
gh release download "$VERSION" -R jusso-dev/bindii -p "bindii_*_linux_amd64.tar.gz.spdx.json"
sha256sum --check --ignore-missing checksums.txt
grype sbom:bindii_${VERSION#v}_linux_amd64.tar.gz.spdx.json   # or any SPDX/CycloneDX consumer
```

## What the release pipeline checks first

Before anything is published, the workflow:

- runs the full test suite with the race detector;
- runs `govulncheck`;
- builds both images and scans them with Trivy, failing on any fixable HIGH or CRITICAL finding.

After publishing it scans the published images (both platforms, by digest) again. A final job then downloads the release and runs the verification steps above as a user would, including the image SBOM attestations.

Builds are reproducible inputs:

- Go modules are pinned by `go.sum`;
- base images are pinned by digest;
- every GitHub Action is pinned by commit;
- binaries are built with `-trimpath`, fixed flags and the commit timestamp.

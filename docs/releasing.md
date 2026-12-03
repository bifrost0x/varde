# Releasing

Releases are made by the maintainer. The only thing published from the default branch is the edge
image (below); no release and no binaries. Images are published on GHCR only.

1. Move the `[Unreleased]` entries in `CHANGELOG.md` under a new `## [x.y.z] - YYYY-MM-DD` heading
   and commit.
   If the release adds migrations, check the way back once: start the previous release on a copy
   of a data directory, start the new release on it, then the previous one again; it has to start
   and show its pages. A migration marked `-- varde: breaks-rollback` makes the previous release
   refuse instead; name that in the changelog.
2. Tag the commit and push the tag:

   ```sh
   git tag -s vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   ```

3. `.github/workflows/release.yml` then
   - refuses a tag on a commit that is not on `main` or whose `ci` run on `main` did not pass (it
     waits up to 30 minutes for a run that is still going, so tag the commit once its push to
     `main` has been checked); the race tests, golangci-lint and fuzz smoke of that run are not
     repeated. It runs the checks whose answer can change after CI (govulncheck, gitleaks over the
     full history) and the cheap ones again (license headers, gofmt, `go vet`) and refuses a tag
     without a changelog section;
   - builds `linux/amd64` and `linux/arm64` images with `-trimpath`, fixed `-ldflags` and
     `SOURCE_DATE_EPOCH` from the tagged commit, with an SBOM and SLSA provenance (`mode=max`);
   - pushes `ghcr.io/bifrost0x/varde:X.Y.Z`, `X.Y` and `latest` (pre-releases get
     only the full version tag);
   - signs the image digest with cosign (keyless, GitHub OIDC);
   - creates the GitHub release with static binaries, `SHA256SUMS`, its cosign bundle
     (`SHA256SUMS.bundle`) and the changelog section.

No repository secret is needed: GHCR and the release use the workflow's `GITHUB_TOKEN`.

The package `ghcr.io/bifrost0x/varde` already exists and is public (the edge image created it).
A package under a new name would start private: set it to public under Package settings › Change
visibility.

Verify a published image (cosign v3 or later; v2 does not find the signatures):

```sh
cosign verify ghcr.io/bifrost0x/varde:X.Y.Z \
  --certificate-identity-regexp 'https://github.com/bifrost0x/varde/\.github/workflows/release\.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Verify downloaded binaries:

```sh
cosign verify-blob --bundle SHA256SUMS.bundle \
  --certificate-identity-regexp 'https://github.com/bifrost0x/varde/\.github/workflows/release\.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

`latest` names the newest release. Deployments should pin a version and, ideally, the digest.

## The edge image

`.github/workflows/edge.yml` builds every push to `main` and pushes it to GHCR as
`ghcr.io/bifrost0x/varde:edge`, signed with cosign; its version reads `edge-<commit>`. It is the
development state: no changelog section, no release checks beyond CI. Until the first release
exists, the same image is also tagged `latest` on GHCR, so that Varde can be installed before a
version is cut; with the first release `latest` moves to that release and stays with releases.

```sh
cosign verify ghcr.io/bifrost0x/varde:edge \
  --certificate-identity 'https://github.com/bifrost0x/varde/.github/workflows/edge.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

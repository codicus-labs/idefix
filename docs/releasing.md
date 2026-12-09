# Releasing

Releases are built by [GoReleaser](https://goreleaser.com) (pinned in
`mise.toml`, configured in `.goreleaser.yaml`) on GitHub Actions, when a
version tag is pushed.

## Cutting a release

1. Make sure `main` is green in CI. CI also builds a snapshot of the release
   on `main` and on pull requests, so a broken release setup shows there
   first.
2. Tag the commit on `main` with the next [semantic version](https://semver.org)
   and push the tag:

   ```sh
   git switch main && git pull
   git tag -a v0.2.0 -m v0.2.0
   git push origin v0.2.0
   ```

   A tag with a suffix, such as `v0.2.0-rc.1`, is released as a pre-release.
3. The `Release` workflow (`.github/workflows/release.yml`) runs the CI checks
   on the tag, then `goreleaser release`, then attests the archives. When it
   finishes, the release is on the repository's Releases page and the image on
   `ghcr.io`.

A failed release can be retried by re-running the workflow; GoReleaser
replaces the assets of an existing release. To move a tag to another commit
instead, delete the release and the tag on GitHub first.

To try the release build locally, without publishing anything:

```sh
mise exec -- goreleaser check
mise exec -- goreleaser release --snapshot --clean   # builds into dist/ and loads the images into Docker
docker run --rm ghcr.io/codicus-labs/idefix:latest-amd64 -version
```

## Changelog

The release notes list the commits since the previous tag, grouped by their
[Conventional Commits](https://www.conventionalcommits.org) type: breaking
changes (`feat!:`), features (`feat:`), fixes (`fix:`) and dependency updates
(`chore(deps):`). `docs:`, `test:`, `ci:` and `style:` commits are left out;
everything else, including commits without a type, is listed under other
changes.

## What a release produces

- **Binaries** of `idefix` for Linux, macOS and Windows on amd64 and arm64,
  statically linked. `idefix -version` prints the version, the commit and the
  commit date.
- **Archives**: `idefix_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows) with
  the binary, `README.md`, the example `idefix.yaml` and the config schema,
  plus `checksums.txt` with their SHA-256 sums.
- **Build provenance attestations** for every file in `checksums.txt`. Check
  an archive with
  `gh attestation verify idefix_<version>_linux_amd64.tar.gz --repo codicus-labs/idefix`.
- **A GitHub Release** with these files and the changelog.
- **A container image** `ghcr.io/codicus-labs/idefix` for `linux/amd64` and
  `linux/arm64`, tagged `X.Y.Z`, `X.Y`, `X` and `latest`. A pre-release gets
  only its exact version tag. The image carries OCI labels and annotations,
  an SBOM and a build provenance attestation.

---
name: release
description: Prepare a Lucifer version bump, run the approved GitHub release workflow, or verify the published Linux xfer archive and tag.
---

# Release Lucifer

Follow the requested scope. For preparation only, stop after opening the version PR.
Dispatch [Release](../../.github/workflows/release.yml) only with explicit release authorization.

## Prepare the version PR

1. Fetch main and tags. Start from a clean origin/main and review changes since the last published tag. Set V to the agreed version without the v prefix. Check GitHub releases (including drafts) and remote tags for v$V. If either exists, inspect the existing run before proceeding. Never move a release tag.
2. Raise the lucifer-xfer package version in Cargo.toml. Run `cargo check --offline` with cached dependencies or `cargo check` to refresh Cargo.lock. Review the diff for unrelated dependency changes.
3. Update CHANGELOG.md and write docs/release-$V.md. Describe compatibility with older peers, supported platforms, verified transfers and known limits. Check README.md against the new behavior.
4. Run the [development checks](../../README.md#development). Open a PR to main and wait for successful checks and review. After merge, verify the version and notes at the intended main SHA.

## Create the draft and publish

1. Check that main still points to the approved SHA. Run `gh workflow run release.yml --ref main` once in kein5/lucifer. Identify the dispatch run and compare its head SHA with the approved SHA. Stop on a mismatch.
2. The workflow uses `gh release create` with --draft and --target set to the run SHA. Let GitHub create v$V through this process. Do not separately push a tag or create a second release.
3. Before the maintainer approves the release environment, inspect the draft title, notes and two assets. Download them as an authorized user into an empty directory and perform the archive checks below. If anything differs, withhold approval and report the run URL. Inspect any existing draft before retrying a failed run.
4. The publish job makes the draft public after approval. Wait for success, then read back the public release even if the run succeeded.

## Verify the published result

Run from the repository with V and SHA set to the approved version and full commit ID.
Confirm the release is public (isDraft is false), the title is Lucifer $V, the tag is v$V,
the notes match docs/release-$V.md and exactly the expected two assets are present.

```sh
gh release view "v$V" --json url,name,tagName,isDraft,body,assets
git fetch origin "refs/tags/v$V:refs/tags/v$V"
test "$(git rev-parse "v$V^{commit}")" = "$SHA"
```

For each archive check use a fresh directory. Stop at any failure.

```sh
dir=$(mktemp -d)
gh release download "v$V" --dir "$dir"
cd "$dir"
archive="lucifer-$V-x86_64-unknown-linux-gnu.tar.gz"
sha256sum --check SHA256SUMS
gh attestation verify "$archive" --repo kein5/lucifer --source-digest "$SHA"
tar -tzf "$archive"
```

Confirm the checksum covers the named archive and the listing contains xfer, LICENSE
and README.md under its versioned directory. Report the release URL, SHA and verification
results. Escalate any discrepancy to the maintainer without replacing published assets.

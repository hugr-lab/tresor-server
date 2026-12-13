# Spec 049: images from release tags, and test builds by hand

- **Status**: implemented (#140; released in 0.11.1)
- **Date**: 2026-12-13
- **Author**: the owner (accepted 2026-12-13)

## Summary

The image is pushed from a release tag (`:vX.Y.Z`) and from a manual run of the Image workflow, on any branch or
main (`:sha-<short>`, for tests). A push to main pushes nothing. `:edge` is gone: the recipes and the docs that
named it name the latest release.

## Problem

Every push to main pushed `:edge` and `:sha-<short>`, with their signatures, attestations and per-platform
manifests. In a few weeks there were 111 such images, 680 package versions in ghcr, which had to be deleted by hand.
Nobody runs them: a release is what is installed. A branch's image, which a test on another repository sometimes
needs, could not be pushed at all.

## Design

- **The Image workflow** (`.github/workflows/image.yml`):
  - A PR: built for both platforms and scanned, never pushed (as before).
  - A tag `v*`: `:vX.Y.Z`, scanned, with an SBOM and provenance, signed (as before).
  - A manual run (`workflow_dispatch`) on any branch, main or a tag: `:sha-<short>`, through the same scan,
    attestations and signature. It never pushes a release tag again: a release comes from its tag's push alone.
  - A push to main: nothing.
- **No `:edge`.** A moving tag that is a test build would go stale between manual runs. What named it names the
  latest release:
  - the Container Apps recipe's `image` default (`main.bicep`, its README, the docs);
  - the chart's `appVersion` in the repository (a release packages the chart with its own);
  - getting started;
  - `scripts/dev/aks_live.sh`'s default.
  The release PR bumps them with the other recipes' defaults.
- **The chart** is pushed from tags only already: unchanged.
- **What is in ghcr stays.** Old `:edge` and `:sha-*` images were deleted by hand; the releases are kept.

## Enforcement & security

- A test build is signed from its branch: `image.yml@refs/heads/<branch>`. Verifying with the release's identity
  (`image.yml@refs/tags/vX.Y.Z`) refuses it. The docs say a `:sha-*` image is for tests only.
- It goes through the same Trivy scan before anything is pushed.

## Testing

- The PR's build runs as before.
- After the merge: a manual run on a branch pushes `:sha-<short>`, signed with the branch's identity; the next
  release's tag pushes `:vX.Y.Z`; a push to main runs no Image workflow.

## Alternatives considered

- **`:edge` moved by a manual run on main**: a tag named for the latest main that is not; the Container Apps
  recipe would install it by default.
- **A tag per branch** (`:branch-<name>`): moves as the branch does. A commit's tag says exactly what was built.
- **Deleting old test builds on a schedule**: keeps making them for nothing.

## Follow-ups

None.

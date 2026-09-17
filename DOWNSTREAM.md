# Gitadel downstream changes

This fork carries changes needed by [Gitadel](https://github.com/Fractal-Tess/gitadel). Upstream is [HeddleCo/sley](https://github.com/HeddleCo/sley).

## Branches

- `main` mirrors upstream `main`. Do not merge downstream changes into it.
- `gitadel` contains upstream plus the downstream changes listed below.
- Start fix and feature branches from `gitadel`, then merge tested changes back into `gitadel`. Update this file in the same pull request.
- Gitadel pins an exact Sley commit, not the moving branch. Updating this branch does not update a running Gitadel instance.

## Included changes

Upstream base: `7a88c646177a7180f3dd7b6354646e38338bc4f5`.

### 2026-09-17: stack-safe integrity checks

Original commit: [`3b15510`](https://github.com/Fractal-Tess/sley/commit/3b15510590bc843f8382aca950744d44d9a8d0e8).

- Replaced recursive object-graph traversal with an explicit work stack, preventing deep histories, trees, and annotated tags from overflowing a worker thread's stack.
- Added regression coverage for 20,000 commits, deeply nested trees and tags, and tree entries following skipped gitlinks.
- Included in Gitadel v0.6.2. Still carried downstream.

### 2026-09-16: native repository APIs

Original commit: [`ee45763`](https://github.com/Fractal-Tess/sley/commit/ee45763e763c06b35748c8f951a40f4ae450c8fb).

- Exposed native repository transport, integrity-checking, and maintenance APIs for embedding in Gitadel.
- Included supporting changes to remote operations, Git protocol handling, refs and reflogs, pack validation, and archive handling.
- Included in Gitadel v0.6.0. Still carried downstream.

The commit links identify the original patches. Rebasing changes their commit IDs; retain these links as provenance and update the upstream base above after each successful upstream update.

## Updating from upstream

Work from a clean checkout. Configure the upstream remote once:

```sh
git remote add upstream https://github.com/HeddleCo/sley.git
```

Fetch both repositories and fast-forward the mirror branch:

```sh
git fetch origin
git fetch upstream
git switch main
git merge --ff-only upstream/main
git push origin main
```

Coordinate with anyone working on downstream branches before rewriting `gitadel`. Record the current `origin/gitadel` commit as `OLD_TIP`, then prepare an update on a temporary branch:

```sh
git rev-parse origin/gitadel
git switch -c update/gitadel-upstream origin/gitadel
git rebase main
```

Resolve conflicts, drop patches already accepted upstream, and update this file. Preserve changelog entries for accepted patches, noting the upstream commit or release that contains them.

Run the relevant Sley tests, including the deep-history regressions. In a Gitadel update branch, update all Sley revisions, refresh `Cargo.lock` and the Nix source hash, run Gitadel's tests, and build the server, frontend, and CLI before publishing the update. Do not deploy an untested upstream revision.

After review and successful validation, publish with an explicit lease, replacing `OLD_TIP` with the commit recorded above:

```sh
git push --force-with-lease=refs/heads/gitadel:OLD_TIP origin HEAD:refs/heads/gitadel
```

If the lease fails, someone updated the branch. Incorporate their changes and validate again; do not bypass the lease. Owners of unfinished feature branches must rebase their work onto the updated `gitadel` branch.

## Shipped revisions

Create an annotated `gitadel-v<VERSION>` tag at the exact Sley commit used by each Gitadel release. Never move or delete these tags. They preserve shipped revisions even when `gitadel` is rebased.

- `gitadel-v0.6.0`: `ee45763e763c06b35748c8f951a40f4ae450c8fb`
- `gitadel-v0.6.1`: `ee45763e763c06b35748c8f951a40f4ae450c8fb`
- `gitadel-v0.6.2`: `3b15510590bc843f8382aca950744d44d9a8d0e8`
- `gitadel-v0.7.0`: `3b15510590bc843f8382aca950744d44d9a8d0e8` (unchanged Sley code; Gitadel CLI authentication and executable-name release)
- `gitadel-v0.7.1`: `3b15510590bc843f8382aca950744d44d9a8d0e8` (unchanged Sley code; Gitadel Docker packaging release)

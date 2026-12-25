## Summary

<!-- Explain what changed and why. -->

## Type of change

- [ ] Bug fix (`fix`)
- [ ] New feature (`feat`)
- [ ] Documentation (`docs`)
- [ ] Refactor / test / CI / chore

## Checklist

- [ ] Targets `dev` (unless this is a release promotion or hotfix targeting `main`)
- [ ] Commit messages follow Conventional Commits with no review-round refs, tool names, or attribution trailers
- [ ] `cargo fmt --check` passed
- [ ] `cargo clippy --all-targets -- -D warnings` passed
- [ ] `cargo test --locked` passed
- [ ] `cargo build --release --locked` passed
- [ ] `CHANGELOG.md` updated under `## [Unreleased]` (if user-visible behavior changed)
- [ ] `JSON_SCHEMA.md` / `SAFETY.md` / `README.md` updated (if governed behavior changed)
- [ ] Namespace test `cargo test --locked --test mount_boundaries -- --ignored` run (if deletion, Trash, or mount code changed)

## Verification

<!-- Commands run and observed results. -->

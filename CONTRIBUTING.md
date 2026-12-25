# Contributing to ghostdu

Thanks for helping improve `ghostdu`. This guide covers the branch flow, commit rules, and checks
every pull request is expected to pass.

## Before you open a PR

- **Security issues:** Please do **not** open a public issue. Follow [SECURITY.md](SECURITY.md)
  to report vulnerabilities privately.
- **Large changes:** Open an issue first describing the problem and proposed scope so we can
  align before you invest in a large diff.
- **Safety boundaries:** Changes touching deletion, Trash moves, mount checks, or Docker pruning
  must uphold the invariants in [SAFETY.md](SAFETY.md).
- **JSON CLI changes:** Keep `--json` payloads compatible with `schema_version: 1` in
  [JSON_SCHEMA.md](JSON_SCHEMA.md) (additive optional fields only, or bump `schema_version`).

## Development setup

The repository pins Rust in [rust-toolchain.toml](rust-toolchain.toml) (`1.99.1`, with `clippy`
and `rustfmt`). Use that version so local results match CI.

```bash
git clone https://github.com/ronimuliawan-coder/ghostdu.git
cd ghostdu
git checkout dev
```

Enable the repository commit-message hook (optional but recommended — matches CI/review rules):

```bash
git config core.hooksPath .githooks
```

## Branch & PR flow

- Base feature and fix branches on **`dev`** and open pull requests targeting **`dev`**.
- `main` holds tagged releases promoted from `dev` with a merge commit (no squash or rebase on
  promotion PRs).
- Keep pull requests focused on one logical change with tests for any changed behavior.
- Update [CHANGELOG.md](CHANGELOG.md) under `## [Unreleased]` for user-visible changes.

## Local checks

Run these before pushing (the same gates enforced by `.github/workflows/ci.yml`):

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

When changing deletion, Trash, or mount-boundary behavior, also run the namespace-isolated
integration test on Linux:

```bash
cargo test --locked --test mount_boundaries -- --ignored
```

CI enforces **100.00% line coverage** with `cargo-tarpaulin` `0.37.6` (using
`GHOSTDU_SKIP_PTY=1` because the live PTY test hangs under `ptrace`):

```bash
GHOSTDU_SKIP_PTY=1 cargo tarpaulin --all-targets --locked --fail-under 100
```

## Commit messages

Commits follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/):

```text
<type>[optional scope][!]: <lowercase imperative description>
```

Allowed types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`,
`revert`.

Please keep commit subjects, bodies, and PR descriptions focused on **what changed and why**:

- Do not reference review rounds, PR discussion threads, or third-party review tool names.
- Do not add `Co-authored-by:`, `Generated-by:`, or other attribution trailers for assistants,
  bots, or tools. (The only exception is Dependabot's literal
  `Signed-off-by: dependabot[bot] <support@github.com>` line on generated dependency branches.)

## License

By contributing, you agree that your contributions will be licensed under the
[MIT License](LICENSE).

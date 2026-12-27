# Changelog

All notable changes to `ghostdu` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Entries describe the effect on the user, not the shape of the diff. Each links the pull request
that carried it.

**Adding an entry:** put it under `## [Unreleased]` in the matching category, in the same pull
request as the change (and keep the local developer QA checklist in sync).

---

## [Unreleased]

### Fixed

- Piping a report into a reader that exits early, such as `head`, no longer causes
  a panic. Scan failures, partial reports and refused operations keep their exit
  codes. If output fails, `--notify` still attempts delivery and `--snapshot-save`
  still applies the retention limit. (#87)

---

## [0.4.0] — 2026-12-27

Find what grew, compare duplicate files and recover items from Trash without leaving the
terminal. The CLI JSON contract stays at `schema_version: 1`.

### Added

- Save a scan with `--snapshot-save`. All roots share ten recent and weekly saves.
  `--since 7d` compares the current scan with the newest matching snapshot at least a week
  old and shows its actual age. Both commands keep their output and return `3` for partial
  scans. Use `--diff-tui BEFORE AFTER` to browse changes between two exports. (#84)
- Press `f` to find duplicate files or run `--dupes` for a read-only report. Matches are
  verified with SHA-256. The default minimum size is 1 MiB, adjustable with `--min-size`.
  Press `a` to select the extras. Changed copies require a rescan, and moving every copy
  to Trash requires confirmation. Shared extents can reduce actual savings. (#82)
- Press `U` to browse Trash in your home directory and on accessible local volumes.
  Press `Enter` to restore an item without overwriting existing paths. Ghostdu flags
  orphaned entries and name conflicts and asks before permanently removing an item. (#81)
- Use `--stale-artifacts` or open System Janitor with `J` to find build and dependency
  directories in idle projects. The default threshold is 90 days, adjustable with
  `--stale-days`. Select stale items individually in Janitor. (#80)
- Set scan defaults, exclusions and safety rules in `~/.config/ghostdu/config.toml`.
  Use `--config FILE` to choose a file or `--no-config` to skip it. A `recheck` rule
  protects matching paths and their descendants from unattended cleanup. A `safe` rule
  cannot override system protection or expand unattended cleanup. (#80)
- Press `i` to see why a path received its safety rating and which bytes count toward
  safe reclaim. Press `v` in terminals at least 110 columns wide to preview file details
  or the eight largest entries in a directory. (#79)
- Press `e` or run `--types` to see space by file extension. Switch scope with `Tab` and
  size mode with `A`. Older snapshots show entry counts when file kinds are unavailable.
  The CLI returns `3` for a partial scan. (#79)
- Enable `--mouse` to scroll, select a row or double-click to open a directory. Mouse
  capture is off by default so terminal text selection still works. (#79)
- Press `g`, then `3`, for a read-only breakdown of Podman storage, package caches,
  systemd journal usage and Flatpak data. These checks run on demand. (#83)
- Run `--check-usage PCT` to check one filesystem. Below the threshold it skips the scan
  and returns `0`. An alert lists up to three cleanup candidates and returns `1`.
  Errors return `2`. Add `--notify` for a desktop notification. (#83)
- Press `b` to inspect Btrfs qgroups and shared extents on demand. Mounted snapshots also
  appear in this view and in `--btrfs-snapshots`. Exclusive and shared sizes depend on
  available quota data. A store's own size excludes nested snapshots. (#78, #84)
- `--exclude` now accepts globs and ordered exceptions such as `--exclude '*.log'`
  `--exclude '!keep.log'`. The last match wins. Plain patterns retain substring matching.
  Excluded directories are pruned before child rules can apply. Invalid globs return `2`.
  (#77)

### Fixed

- Help (`?`) now fits the shortcut descriptions at 72×24 and 80×24 without clipping. (#79)

### Packaging

- The Arch Linux `ghostdu-bin` recipe now supports aarch64 alongside x86_64. (#76)

---

## [0.3.0] — 2026-12-25

Automation CLI (`--json`, `--plan`, `--trash --yes`, `--delete --yes`), frozen `schema_version: 1`
contract, opt-in Btrfs qgroup and extent-tree accounting, CycloneDX SBOM attestations, tightened
classification safety rules, refreshed documentation, and `jiff` migration.

### Added

- Frozen `schema_version: 1` CLI JSON specification in `JSON_SCHEMA.md` covering `summary`, `plan`,
  `trash`, `delete`, `btrfs_qgroups`, `btrfs_extents`, and error payloads, backed by key-set
  contract tests. (#64)
- Opt-in `--btrfs-extents` flag (text or `--json`, `mode: "btrfs_extents"`) walking
  `BTRFS_EXTENT_TREE_OBJECTID` via `BTRFS_IOC_TREE_SEARCH_V2`, `BTRFS_IOC_FS_INFO`, and
  `BTRFS_IOC_GET_FEATURES` for filesystem-wide exclusive vs shared data and metadata extent
  accounting without requiring Btrfs quotas (requires `CAP_SYS_ADMIN`; rejects extent-tree v2). (#63)
- Guarded `--delete --yes` CLI mode (text or `--json`, `mode: "delete"`, reusing strict
  `TargetIdentity` + `NO_SYMLINKS` deletion guardrails, skipping Trash contents and partial scans,
  refusing without `--yes`, and returning exit codes `0` success, `1` fatal/refused, `2` usage,
  `3` partial failure). (#62)
- `--btrfs-qgroups --json` output (`mode: "btrfs_qgroups"`, JSON errors on failures), and clap
  conflicts rejecting `--btrfs-qgroups` combined with `--plan`, `--trash`, or `--yes`. (#61)
- Opt-in `--btrfs-qgroups` flag querying `BTRFS_IOC_GET_SUBVOL_INFO` and
  `BTRFS_IOC_TREE_SEARCH` on the Btrfs quota tree directly in Rust to report per-subvolume
  referenced, exclusive, and shared bytes (requires `CAP_SYS_ADMIN` and enabled quotas; degrades
  explicitly on non-Btrfs, `EPERM`, or disabled quotas). (#58)
- Guarded `--trash --yes` CLI mode (text or `--json`, reusing `TargetIdentity` + FreeDesktop Trash
  guardrails, skipping trash-only entries, refusing without `--yes`, and returning exit codes `0`
  success, `1` fatal/refused, `2` usage, `3` partial failure). (#56)
- Non-interactive `--json` stdout summary (`schema_version: 1`, untruncated direct children,
  `is_complete`, optional live filesystem/Docker/deleted-open data; works with `--import`) and
  `--plan` dry-run cleanup plan (text or `--json`, sharing the TUI Janitor's cleanable-unit
  collector with zero disk mutations). (#55)
- CycloneDX 1.5 JSON SBOM asset (`ghostdu-<version>.cdx.json` and `.sha256` sidecar) plus keyless
  `https://cyclonedx.org/bom` SBOM attestation for tagged release archives in
  `.github/workflows/release.yml`. (#51)
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, structured YAML issue forms, and pull request template.
  (#67)
- Supply-chain policy check (`deny.toml` and pinned `cargo-deny` `0.22.3` CI job) plus fork-PR
  cache isolation (`save-if` on `Swatinem/rust-cache`). (#69)
- Dedicated `SAFETY.md` and privacy-free Explorer and System Janitor screenshots under `assets/`.
  (#66)

### Changed

- Bare `target/` directories lacking a build-tool or cache marker (`Cargo.toml`, `pom.xml`,
  `build.sbt`, or `CACHEDIR.TAG`, and rejecting symlinks or regular files named `target`) and
  name-only `*.log` files outside recognized log locations (`/var/log`, `.local/state/log(s)`,
  or `.npm/_logs`) are now classified `RECHECK` instead of `SAFE`, removing them
  from the TUI `c` filter, Janitor, `--plan`, and unattended CLI cleanup. (#60)
- `--plan` footer and JSON summary now break out `auto_trashable_bytes`, `manual_only_bytes`, and
  `partial_bytes` alongside `trashable_bytes` and `trash_only_bytes`, matching what unattended
  `--trash --yes` actually moves vs skips. (#59)
- Replaced unmaintained `chrono 0.4` (`RUSTSEC-2026-0543`) with `jiff 1.1` (system timezone data,
  no bundled tzdb tables) for item-info timestamps and Trash `DeletionDate`; mtimes outside
  `-9999..=+9999` display `Unknown`. (#70)
- Streamlined `README.md` for readability (keeping all 16 category badge descriptions, both
  source-install snippets, and a collapsed secondary-shortcut table) and updated the contact email
  to `ronimuliawan@proton.me` across `SECURITY.md`, `Cargo.toml`, and `packaging/*/PKGBUILD`. (#66)
- Updated `SECURITY.md` supported versions to `0.3.x` (after CycloneDX SBOM verification commands were
  added in #51).
- Pinned release workflow toolchain from `rust-toolchain.toml`. (#49)

### Fixed

- Aligned `Filesystem` (`156`/`108`/`69`) and `GhostInspector` (`88`) footer chip breakpoints to
  each tier's exact rendered width so rightmost chips do not clip at typical terminal widths, and
  increased fallback background timeouts in clipboard tests to prevent CI flakes. (#68)
- Pointed `.githooks/commit-msg` at `CONTRIBUTING.md` instead of an untracked local path. (#67)
- Made clipboard UI-budget test assertions clock-deterministic. (#65)

---

## [0.2.0] — 2026-12-08

Parallel scanning, ancestry path reconstruction, streaming diff, partial-scan reporting, bounded
deletion traversal, and keyless build provenance.

### Added

- Keyless SLSA build provenance attestations (`actions/attest` in `.github/workflows/release.yml`) for
  tagged release archives, plus `sha256sum -c` and `gh attestation verify` instructions in
  `SECURITY.md`. (#33)
- This changelog (tracked) alongside a local developer QA checklist (untracked in `docs/`, which is
  git-excluded in this repository). (#28)

### Fixed

- Terminal setup now restores raw mode and the alternate screen per surface if interactive startup
  fails partway through, Docker responses reject malformed or `<100` HTTP status lines instead of
  falling back to `HTTP 0`, and Docker and deleted-open size totals use saturating addition to avoid
  wrapping or panic. (#37)
- Streaming `diff` preserves last-wins duplicate-path semantics and enforces strict schema,
  field-type, and duplicate-key validation matching full deserialization; `--import` verifies
  descendant `"path"` ancestry even when JSON object keys appear out of order, and targeted `r`
  rescans handle `"/"` and `--cross-mounts` boundaries consistently. (#38, #41)
- Parallel directory scans resolve bind-mount alias collisions deterministically by canonical name
  order, unwind worker panics cleanly without stalling sibling workers, and validate `statfs` results
  via `MaybeUninit` for Btrfs checks. (#40)

- Snapshot export and import now share a streaming 128 MiB cap (`LimitedReader` / `LimitedWriter`),
  write compact JSON via randomized staging filenames that clean up without touching existing
  destinations on size overflow, and reject conflicting `--export`, `--import`, and `diff`
  combinations at CLI validation. (#34)
- `/proc/mounts` parsing now reads raw bytes and decodes octal escapes byte-wise so non-UTF-8 lines
  and multi-byte UTF-8 mount escapes decode safely. (#34)
- `TargetIdentity::capture` now enables `ResolveFlags::NO_SYMLINKS` so intermediate symlink
  ancestors fail closed while trailing symlink entries remain capturable under `O_NOFOLLOW`. (#34)
- `y` clipboard copies no longer stall the UI thread on slow or broken-pipe helpers: retries share a
  150 ms cumulative UI budget, broken pipes reap off-thread, timed-out helpers fall back on a
  bounded 1500 ms worker, and sequence-guarded polling avoids overwriting newer action errors. (#34)
- Temp and editor backup patterns (`.tmp`, `.temp`, `.bak`, `.swp`, `~`, `.#`) now classify as
  `RECHECK` rather than `SAFE`, `SystemSnapshot` badges read `🔒 SNAPSHOT` (`🔒 SNAP` in narrow
  columns) distinct from `📦 SNAP`, `cli_tests::import_headless_prints_loaded_tree` runs
  deterministically under a PTY, and AUR `PKGBUILD` maintainer metadata is updated. (#34)

- Directory totals from a truncated scan no longer look complete. A scan stopped by `--depth`, a
  mount boundary, a bind-mount alias, an unreadable subtree, or a failed delete reconciliation now
  marks every affected directory and its ancestors as partial; the item panel and `--summary` say
  so, and a later successful refresh clears the marker. Exported snapshots carry the flag under
  format version 2, so **format-1 snapshots cannot be upgraded in place**: rescan the live path
  with `--export` to produce a new v2 baseline (if the directory changed or disappeared, historical
  v1 state cannot be converted); `--import` and `diff` fail on format-1 files with the existing
  clear version error instead of presenting partial totals as complete. (#31)
- Deleting a deeply nested directory no longer aborts the process. The destructive walk was
  recursive, holding a stack frame per level, and a deep enough tree overflowed the stack — with
  `panic = "abort"` in release that is a fatal signal mid-deletion, so no result was returned and
  the view went on describing a partly deleted tree. Both walks are now iterative with one
  directory handle per level, and a target nested deeper than 512 levels is refused **before**
  anything is unlinked, leaving the tree intact. (#27)
- Trash moves are durable in the right order. The `.trashinfo` directory is flushed after the
  metadata is written and before the rename, then the source parent and `files/` after it. A
  durability shortfall after a successful rename is now reported as a warning rather than a
  failure, so an entry that genuinely moved is no longer shown as failed and left in the tree. (#27)
- An unusable shared `.Trash` directory no longer falls back silently. The cause (for example a
  full or read-only shared trash) is carried to the status line, while the per-user `.Trash-<uid>`
  fallback the freedesktop spec allows is still used. (#27)
- A status line for a mixed batch now reports the destination warning alongside the failure
  reason, instead of hiding it whenever any item failed. (#27)

### Changed

- **Breaking snapshot format (`EXPORT_FORMAT_VERSION` 1 → 2):** snapshots now record per-node
  completeness (`is_complete`); format-1 files cannot be converted in place because `--import` and
  `diff` reject v1 snapshots with a clear version error, so users must rescan the live path with
  `--export` to create a fresh v2 baseline. (#31)
- **Parallel directory scanning and stack-backed classification:** directory traversal now runs
  across 2–8 scoped worker threads using `fstatat` metadata reads and single-pass stack-segment path
  classification without per-entry path vector allocations. (#40)
- **Ancestry path reconstruction (`FileEntry` 160 → 128 B):** removed per-node stored paths in favor
  of compact 16-byte `EntryName` values (preserving raw non-UTF-8 bytes when needed) and
  root-anchored `PathCursor` reconstruction, cutting peak RSS on large scans (~36–47% measured on
  `/usr` and `/home`) while keeping v2 JSON snapshot `"path"` output and `diff` compatible. (#41)
- **Single-pass streaming `diff`:** `ghostdu diff` now streams snapshot JSON in a single pass against
  one compact path-to-size map instead of loading two entry trees into memory, and computes
  `Delta::change` in `i128` to avoid `u64` wrapping above `2^63` bytes. (#38)
- **Cached UI summaries and binary-search truncation:** `App` caches visible/selection summaries
  across cursor moves and redraws with age-tier boundary tracking, idle 100 ms polling avoids
  redundant redraws, and width truncation uses binary search over grapheme byte boundaries. (#39)
- **Dependencies and CI/release automation:** upgraded `ratatui` `0.30` and `crossterm` `0.29`
  together (#24), updated `clap` `4.6.9` → `4.6.10` (#32) plus routine Cargo and GitHub Actions
  dependency waves (#17–#21, #25), added `workflow_dispatch` dry-run and strict archive `verify`
  checks to `.github/workflows/release.yml` (#24), ran CI across pull requests targeting any base
  branch (#30), and pinned `cargo-tarpaulin` `0.37.6` (`--locked`) plus `rust-toolchain.toml`
  channel selection in CI (#42).
- **Commit-message law:** allows exactly one attribution trailer: Dependabot's machine sign-off
  `Signed-off-by: dependabot[bot] <support@github.com>`. GitHub credits only the commit author and
  `Co-authored-by:` trailers, so that line cannot alter the contributor list. Every other trailer
  remains rejected, and `Co-authored-by:` remains forbidden for all identities. (#26)

---

## [0.1.1] — 2026-11-25

Deletion-guardrail integrity, a safe Docker prune, and a non-blocking refresh.

### Added

- **Itemized Docker prune.** `p` now presents each reclaimable category with its own size and
  toggle instead of one confirmation that pruned everything. Dangling images default on; stopped
  containers, anonymous volumes and the build cache default off; an empty selection refuses rather
  than doing nothing silently. Named-volume totals are labelled as an upper bound, because a
  default prune keeps volumes newer than the daemon's filter. (#12)
- `SECURITY.md` with a private reporting channel, and a declared MSRV (`rust-version = "1.99.1"`)
  that matches the toolchain CI actually tests. (#16)
- Dependabot configuration: weekly Cargo and GitHub Actions updates, minor and patch grouped so a
  routine wave is one pull request, with the toolchain deliberately left out because the Cargo
  ecosystem cannot see `rust-toolchain.toml`. (#16)

### Changed

- **Refresh no longer freezes the UI.** `r` moved off the UI thread onto the existing
  background-scan path with progress and cancellation. Measured: a release-mode root rescan froze
  the interface for 3.5 s; it now paints progress while it works and keeps the previous tree if the
  scan fails. (#13)
- Startup no longer blocks on Docker or a `/proc` walk; that data loads on first inspector open.
  First frame measured at 142 ms. (#16)
- Test coverage is enforced at 100% by CI (`cargo tarpaulin --fail-under 100`). (#16)

### Fixed

- **Deletion guardrails against bind-mount aliases.** A bind mount of a protected directory could
  bypass the path-based guardrail and let `/etc` be deleted through its alias. Deletion now
  compares `(device, inode)` identity against protected directories, walks ancestors with a
  per-batch mount table, and fails closed on stacked mounts. Also closed: `/lib32` missing from the
  protected set, substring classification such as `/usr` matching `cache`, `/var/log` containment,
  and the `.cache` root losing its badge. (#11)
- Docker client no longer hangs on a stalled daemon: per-read deadlines are clamped to the time
  remaining before a wall-clock deadline, and responses are capped at 64 MiB. (#12)
- Terminal escape sequences in file names, Docker names and error strings can no longer reach the
  terminal; one sanitizer now runs at every render boundary, including the headless report and
  `--diff` output. (#12)
- Item-info disk usage was unhelpful for two entry kinds: directories showed their own inode blocks
  rather than the scanned subtree total, and zero-block files showed `0 B` with no explanation. It
  now reports the subtree total for directories, and the inode figure plus `(sparse or inline)` for
  zero-block files. (#16)
- Directory totals no longer lose the directory's own allocation when children are re-summed. (#16)
- Empty files are no longer labelled as sparse or inline. (#16)

### Packaging

- `v0.1.1` published with all four assets; both `PKGBUILD`s carry the checksums of the **published
  artifacts**, which differ per package (`ghostdu` builds from GitHub's tag archive, `ghostdu-bin`
  from the release asset). A version bump and its sums now move in the same commit. (#15)

---

## [0.1.0] — 2026-10-17

First release: Btrfs CoW sharing and AUR packaging on top of the feature roadmap.

### Added

- **Snapshot export, import and diff.** `--export` writes the scan tree as versioned JSON;
  `--import` browses a snapshot read-only with destructive actions disabled; `diff` reports growth
  deltas between two snapshots. (#5)
- **Btrfs CoW sharing** behind `--cow`, via FIEMAP, showing per-file shared extents in the item
  panel. (#6)
- **File-age heatmap**, age-based sorting, and a stale-only filter for items untouched for 180
  days. (#5)
- **Btrfs subvolume labels** and a snapshot warning for timeshift/snapper layouts. (#5)
- **AUR packaging** (`ghostdu` source package and `ghostdu-bin`) and a release pipeline producing
  x86_64 and aarch64 tarballs with SHA-256 checksums. (#6, #7)
- Shell completions (bash, elvish, fish, powershell, zsh) and a generated man page. (#3)
- Janitor view, top-50 largest files, subshell/open/copy helpers, and process termination for
  deleted-open files. (#2, #3)

### Changed

- 100% line coverage became a hard CI gate, with the live pty test exempted because it hangs under
  instrumentation. (#4)

### Fixed

- FIEMAP `ioctl` retries on `EINTR`; CoW values are labelled as logical sizes. (#6)
- Snapshot import gates live-data refresh and CoW queries, which are meaningless for a recorded
  tree. (#6)
- Release workflow publishes reliably: the tag is materialised for `--notes-from-tag`, ref
  auto-follow is avoided, and the publish job holds least privilege. (#6, #7)

---

## Recorded limitations

Known and tracked, not bugs to re-report.

- Snapshot export, import, and streaming `diff` are each capped at 128 MiB per input (`diff` retains
  only a compact path-to-size map for the `before` snapshot while streaming `after`).
- Excluded parent directories are pruned immediately without descending for later `!PATTERN`
  negation rules (matching `.gitignore` semantics).

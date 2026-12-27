# 👻 ghostdu

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.99.1-brightgreen.svg)](rust-toolchain.toml)
[![Platform](https://img.shields.io/badge/platform-Linux-orange.svg)]()
[![Binary Size](https://img.shields.io/badge/binary-3.1_MiB-purple.svg)]()

**Find out what's eating your Linux disk space — and clean it up without guessing what's safe to delete.**

Most disk analyzers hand you a giant tree of folders and wish you luck. `ghostdu` runs in your terminal, points out the junk in plain view, flags the stuff you should double-check, and refuses to delete critical system files. It starts in one command and defaults to your normal Trash so you can undo mistakes (permanent delete is always opt-in via `d` or `--delete --yes`).

![ghostdu Explorer showing color-coded safety tiers, category badges, and proportional usage bars](assets/explorer.png)

---

## Why you'll like it

- **No mystery folders:** Spot browser caches, old logs, package downloads, app runtimes, `node_modules`, AI models, VM images, and Docker bloat with simple labels.
- **Safer by default:** Color-coded dots tell you what is usually safe to clear, what deserves a second look, what is personal, and what is hands-off.
- **Trash instead of panic:** Send files straight to your desktop Wastebin (Dolphin, Nautilus, Thunar, or `trash-cli`) when you want to undo mistakes, or use permanent delete when you're sure.
- **Finds hidden "ghost" space:** Shows files you already deleted that a running app is still holding open — plus Docker leftovers — in one side panel.
- **Fast scans.** `ghostdu --types` scanned 250,000 generated files and grouped them by extension in **75 ms** (median of seven warm runs, 43.5 MiB peak RSS on a Ryzen 7 7800X3D with NVMe Btrfs, 2026-12-27).

---

## How the safety dots work

Every item gets one of four colors:

| Dot | Meaning | Examples |
| :--- | :--- | :--- |
| 🟢 **SAFE** | Usually regenerates or is already trash | Verified build caches (`target/` inside a Rust/Java/Scala project or with `CACHEDIR.TAG`), logs inside `/var/log`, `.local/state/log(s)`, or `.npm/_logs`, browser caches, crash dumps, Steam shader caches, Trash |
| 🟡 **RECHECK** | Safe only if you don't need it right now | `node_modules`, `.venv`, AI models (`*.gguf`, `*.safetensors`), ISOs, VM disks, snapshots, Wine/Proton saves, bare `target/` folders, loose `*.log` files, `~/.cache` itself, `/var/log` itself, temp/backup files |
| ⚪ **USER** | Your personal files | Documents, photos, source code, configs |
| 🔴 **SYSTEM** | Protected OS files | `/`, `/bin`, `/boot`, `/etc`, `/lib`, `/usr`, `/tmp` mount — **deletion is blocked** |

Press **`c`** anytime to show only 🟢 **SAFE** items, or **`J`** to open the **Janitor** checklist and pick exactly what to clear:

![ghostdu System Janitor modal listing cleanable Browser, Build, Trash, and Log categories](assets/janitor.png)

For the technical safety rules, Linux kernel requirements, Docker permissions, and Trash recovery details, see [SAFETY.md](SAFETY.md).

---

## Install

**Arch Linux (AUR):**

```bash
yay -S ghostdu-bin   # prebuilt binary (fast)
# or
yay -S ghostdu       # build from source
```

**From source (any Linux, requires Rust `1.99.1`+):**

```bash
# Clone the repository
git clone https://github.com/ronimuliawan-coder/ghostdu.git
cd ghostdu

# Install directly to ~/.cargo/bin
cargo install --path .

# Or build an optimized release binary manually
cargo build --release
install -m 755 target/release/ghostdu ~/.local/bin/ghostdu
```

Or grab a release tarball (with checksums, SBOM, and build provenance) from [Releases](https://github.com/ronimuliawan-coder/ghostdu/releases).

---

## Quick start

Just run `ghostdu` in any folder:

```bash
ghostdu            # scan current folder
ghostdu ~          # scan your home folder
ghostdu /          # scan your whole system
```

### Everyday keys

| Key | What it does |
| :--- | :--- |
| `↑` / `↓` or `j` / `k` | Move up and down |
| `Enter` / `→` / `l` | Open folder |
| `Backspace` / `←` / `h` | Go back up |
| `Space` | Select or unselect an item (`a` toggles all visible) |
| `t` or `w` | Move to Trash / Wastebin |
| `d` / `D` | Delete permanently (always asks first) |
| `c` | Show only 🟢 **SAFE** items |
| `J` | Open the System Janitor checklist |
| `T` | Show the 50 largest files |
| `Tab` or `g` | Switch to the Docker & open-deleted-files panel |
| `/` | Search in the current folder (`Esc` clears) |
| `s` | Change sort order (size, name, items, age) |
| `i` | Inspect full file details (includes `Reason:` and `Safe Reclaim:` breakdown) |
| `v` | Toggle right-hand preview pane (wide terminals `≥ 110` cols; default off) |
| `e` | Open file-type / extension breakdown modal (`Tab` scope, `A` disk/apparent) |
| `U` | Open FreeDesktop Trash restore browser (`Enter`/`r` restore, `d` purge confirm) |
| `f` | Open duplicate file finder modal (`Space` select, `a` extras, `t`/`Enter` Trash) |
| `?` | Show every keyboard shortcut |
| `q` / `Ctrl+C` | Quit |

<details>
<summary><b>More shortcuts</b></summary>

| Key | Action |
| :--- | :--- |
| `PgDn` / `PgUp` | Page down / up |
| `Home` / `End` | Jump to top / bottom |
| `\` / `~` | Jump to `/` / home directory |
| `G` | Cycle ghost filter (*All* → *Hide Ghost* → *Ghost ONLY*) |
| `m` | Toggle stale-only filter (items untouched ≥ 180 days) |
| `A` | Toggle apparent size vs disk usage |
| `r` / `R` / `F5` | Refresh current folder / rescan entire tree |
| `o` | Open highlighted path with desktop handler (`xdg-open`) |
| `y` | Copy highlighted path to clipboard |
| `!` | Open `$SHELL` in current directory, rescan on exit |
| `b` / `B` | Open on-demand Btrfs qgroups, extent-tree, & snapshot space-holders modal (`r` refreshes; requires `CAP_SYS_ADMIN` for qgroups/extents) |
| `1` / `2` / `3` | Switch Ghost Inspector tab (Docker, Deleted-open files, or read-only System Hogs) |
| `p` | Prune Docker dangling resources (Ghost Inspector Tab 1) |
| `K` | Terminate process holding deleted-open file (Ghost Inspector Tab 2) |

</details>

---

## Command-line mode (scripts & automation)

Want a report without opening the full screen?

```bash
ghostdu --summary ~                 # readable text report (auto-enabled when piped)
ghostdu --json ~                    # machine-readable summary (schema_version: 1)
ghostdu --plan ~                    # preview safe cleanup items — changes nothing
ghostdu --trash --yes ~             # move planned safe items to Trash
ghostdu --delete --yes ~            # permanently delete planned safe items (skips Trash contents & partial scans)
```

Snapshots, analysis, and extra tools:

```bash
ghostdu --export before.json /var   # save a scan snapshot
ghostdu --import before.json        # browse a snapshot read-only (works with --json, --types, --stale-artifacts)
ghostdu diff before.json after.json # see what grew between two scans
ghostdu --diff-tui before.json after.json # top 10 changes per category (j/k move, Tab/f filter, s sort)

ghostdu --snapshot-save ~           # save under $XDG_STATE_HOME/ghostdu/snapshots/ (10 recent and weekly saves total)
ghostdu --since 7d ~                # compare with the newest matching baseline at least 7d old (m/h/d/w)

ghostdu --types ~                   # text extension breakdown (keeps schema_version: 1 untouched)
ghostdu --stale-artifacts --stale-days 90 ~/Projects # dev build dirs in dormant projects (read-only)
ghostdu --dupes --min-size 1048576 ~ # 3-stage SHA-256 duplicate finder (skips hardlinks/symlinks/FIFOs)
ghostdu --btrfs-snapshots /home     # read-only mounted Btrfs snapshot space-holders
ghostdu --check-usage 85 --notify ~ # exit 0 below 85% (no scan), 1 for an alert, 2 on error

sudo ghostdu --btrfs-qgroups /home  # Btrfs subvolume/qgroup space (needs quotas enabled)
sudo ghostdu --btrfs-extents /home  # Btrfs extent-tree CoW accounting (no quotas needed)

# Exclude by substring, glob (*, ?, **, [...], \x), or ordered negation (!PATTERN)
ghostdu --exclude '*.log' --exclude '!keep.log' ~
# Excluded parent dirs are pruned immediately; exclude contents to keep a descendant:
ghostdu --exclude 'build/*' --exclude '!build/release' .

# Opt-in mouse support (default off so terminal drag-to-select stays unmodified)
ghostdu --mouse ~
```

The file-type report counts regular files and skips symlinks, sockets, FIFOs, and devices.
New snapshots record an optional `is_regular` field on leaves. Older snapshots lack this
distinction, so their counts are labeled **entries** and may include special files. A partial
scan shows a warning in the modal and returns exit code `3` with `--types`.

Duplicate scans skip Trash, and changed copies require a rescan before moving files.
The estimate assumes you keep the first path in each group, as the **`a`** shortcut does,
and permanently remove the extras. It counts allocated blocks and excludes copies
with other hard links. Shared extents can reduce the actual savings. Moving files
to Trash keeps their blocks in use until you empty it.

The **`b`** modal and `--btrfs-snapshots` show exclusive and shared space for mounted
snapshots when qgroup data is available. A **`[STORE]`** row identifies a container
such as `/.snapshots`. Its own qgroup excludes nested snapshots. Only separately
mounted snapshots appear with their own sizes.

### Usage alerts and System Hogs

`--check-usage` compares used space with used space plus the space available to ordinary
users. Reserved blocks don't count as available. At or above the threshold, the alert
lists up to three complete cleanup candidates on the checked filesystem. It skips Trash
and items requiring manual selection. It stops at mount boundaries even with
`--cross-mounts`. A failed desktop notification leaves the alert exit code unchanged.

Press **`g`**, then **`3`** to inspect System Hogs. The package estimate keeps the two
newest distinct versions of each package per architecture in each Pacman, yay or paru
cache. It uses package versions and releases, so copying archives preserves their order.
The read-only walk allows linked cache ancestors such as `~/.cache` and skips symlinks
inside each tree.

### Trash recovery

Press **`U`** to browse Trash. Listings load in the background, so you can close the browser
with **`Esc`** during a slow scan. **`R`** reloads the list. The browser checks home Trash
and accessible local volumes, skipping virtual filesystems, automounts and common network
mounts such as NFS and CIFS.

Folder sizes include allocated blocks under the folder, counting hard links once per entry.
An incomplete size appears as **Unknown**. Entries with missing or invalid dates sort last.
Use **`Enter`** to restore without overwriting an existing destination. **`d`** followed by
**`y`** permanently removes the selected entry. See [Trash recovery safeguards](SAFETY.md#trash-interruption-and-recovery).

### Configuration file (`~/.config/ghostdu/config.toml`)

`ghostdu` loads `$XDG_CONFIG_HOME/ghostdu/config.toml` (or `~/.config/ghostdu/config.toml`) if present. Use `--config <FILE>` to select another file, `--config /dev/stdin` for piped settings or `--no-config` to skip loading settings. The input limit is 64 KiB.

CLI flags override config defaults. Use `--no-cross-mounts`, `--no-apparent-size` or `--no-mouse` to turn off an individual setting while keeping exclusions and safety rules. When both forms are present, the last one wins.

The supported TOML subset uses the keys below, double-quoted strings with escapes, and `[[rules]]` tables. The `exclude` array can span lines and include comments and a trailing comma. Invalid settings, unknown keys (including `yes`), invalid globs and `safety = "system"` cause exit code `2`.

```toml
apparent_size = false
cross_mounts = false
sort = "size"            # size | size-asc | name | items | age | age-asc
stale_days = 90
mouse = false
exclude = ["*.log", "!keep.log"]

[[rules]]
pattern = "*.tmpcache"
safety = "safe"          # only "safe" or "recheck"; never downgrades protected System paths
label = "local temp cache"
```

A `recheck` rule keeps the matching path and its contents out of Janitor, unattended cleanup and JSON safe totals, even when a scan starts inside the protected directory. Manual selection still shows a warning. A `safe` rule cannot expand unattended cleanup or JSON safe totals.

For stale artifacts, ghostdu checks activity across the enclosing Git checkout or project marked by a manifest such as `Cargo.toml`, `package.json`, `pyproject.toml` or `settings.gradle`. Only markers and sources within the scanned tree are available. Without a marker, the artifact's parent is the project. Select stale artifacts individually in Janitor.

### Optional systemd user timer (growth snapshots)

`--snapshot-save` and `--since` both omit the snapshot store from the scan.
`--since` matches the canonical directory, ordered exclusions, depth and mount
policy. It skips unusable files with a warning and prints the chosen baseline's age.
An incomplete scan still produces a snapshot or comparison. `--snapshot-save`
returns exit code `3` for a partial save, and `--since` returns `3` if either
the saved baseline or the live scan is partial.
For files without growth metadata, use `--import`, `diff` or `--diff-tui` directly.
These commands accept symlinks to regular files.

All directories share a limit of ten saved files. Ghostdu keeps the first save of
the current UTC week and each of the previous five weeks, then fills the remaining
slots with the most recent saves. With the daily timer below, one directory builds
enough history for `--since 4w` after four weeks. Saving several directories or
changing scan settings can leave fewer matching baselines for each one.

```ini
# ~/.config/systemd/user/ghostdu-snapshot.service
[Unit]
Description=Save ghostdu home snapshot

[Service]
Type=oneshot
ExecStart=%h/.local/bin/ghostdu --snapshot-save %h
```

```ini
# ~/.config/systemd/user/ghostdu-snapshot.timer
[Unit]
Description=Daily ghostdu home snapshot

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

Run `ghostdu --help` for every flag (`--cross-mounts`/`--cm`, `--exclude`, `--depth`, `--safe-only`, `--ghost-only`, `--hide-ghost`, `--apparent-size`, `--cow`, `--sort`, `--config`, `--no-config`, `--mouse`, `--print-completions`, `--print-manpage`). See [JSON_SCHEMA.md](JSON_SCHEMA.md) for the frozen JSON format and exit codes (`0` ok, `1` error/refused, `2` bad flags, `3` partial).

---

## What gets recognized (16 badges)

High-impact disk consumers across Linux desktop and developer setups are automatically labeled:

- `🗑️ TRASH` — Wastebin & FreeDesktop trash
- `📜 LOGS` — System & application logs (`/var/log`, journal)
- `📦 FLATPAK` — Flatpak apps & runtimes
- `📦 SNAP` — Snap packages & version revisions
- `📦 DEPS` — Project dependency trees (`node_modules`, `.venv`, `vendor/`)
- `🎮 GAME` — Steam shader caches, Proton compatdata, Wine prefixes
- `🤖 AI` — Local AI/LLM weights (Ollama, Hugging Face, GGUF, Safetensors)
- `💿 VM/ISO` — Virtual disks (`.qcow2`, `.vdi`) and installer ISOs
- `🌐 BROWSER` — Web browser caches (Chrome, Firefox, Brave, Edge, Discord, Slack)
- `💥 CRASH` — Systemd core dumps and crash reports
- `🔒 SNAPSHOT` — Timeshift and Snapper snapshots (`🔒 SNAP` in narrow columns)
- `🐳 DOCKER` — Docker images, containers, volumes, and BuildKit caches
- `🦭 PODMAN` — Rootless Podman container storage
- `👻 GHOST` — Unlinked open files held open by active processes
- `📦 PKG` — Package manager archives (`pacman`, `apt`, `dnf`, `yay`, `paru`)
- `👻 CACHE` — Build, compiler, and thumbnail caches (marker-backed `target/`, `.cache` contents)

---

## Development & Security

- Run `cargo test` for the test suite (unit and integration tests, plus environment-gated ignored tests; 100.00% line coverage enforced in CI via `cargo tarpaulin`).
- Safety model, Linux kernel requirements, and Trash recovery: [SAFETY.md](SAFETY.md).
- Reporting a security issue: [SECURITY.md](SECURITY.md).
- Release history: [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under the [MIT License](LICENSE).

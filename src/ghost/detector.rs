use crate::fs::entry::{DeleteSafety, GhostKind};
use std::path::{Component, Path};

/// Case-insensitive ASCII suffix match without allocating a lowercased copy.
/// Byte comparison is safe (no char-boundary panic).
// ponytail: ASCII-only folding; these ASCII suffixes can't match non-ASCII names either way
fn has_suffix_ignore_ascii_case(name: &str, suffix: &str) -> bool {
    name.len() >= suffix.len()
        && name.as_bytes()[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

struct BestMatch {
    rank: u8,
    kind: GhostKind,
}

impl BestMatch {
    fn record(&mut self, rank: u8, kind: GhostKind) {
        if rank < self.rank {
            self.rank = rank;
            self.kind = kind;
        }
    }
}

/// Collects non-root path component byte slices on the stack for paths up to
/// 64 segments deep (falling back to the heap only for pathological nesting)
/// and reports whether the path started at `/`.
fn with_path_segments<R>(path: &Path, f: impl FnOnce(bool, &[&[u8]]) -> R) -> R {
    const STACK_CAP: usize = 64;
    let mut stack: [&[u8]; STACK_CAP] = [b""; STACK_CAP];
    let mut len = 0usize;
    let mut heap: Vec<&[u8]> = Vec::new();
    let mut has_root = false;

    for comp in path.components() {
        match comp {
            Component::RootDir => has_root = true,
            _ => {
                let bytes = comp.as_os_str().as_encoded_bytes();
                if heap.is_empty() && len < STACK_CAP {
                    stack[len] = bytes;
                    len += 1;
                } else {
                    if heap.is_empty() {
                        heap.reserve(STACK_CAP + 8);
                        heap.extend_from_slice(&stack[..len]);
                    }
                    heap.push(bytes);
                }
            }
        }
    }

    if heap.is_empty() {
        f(has_root, &stack[..len])
    } else {
        f(has_root, &heap)
    }
}

/// Evaluates root-anchored rules (`/var/...`, `/run/...`, `/timeshift...`)
/// once in O(1) slice matches before scanning interior components.
fn apply_root_prefix_rules(segs: &[&[u8]], file_name: &str, best: &mut BestMatch) {
    match segs.first().copied() {
        Some(b"var") => {
            if segs.starts_with(&[b"var", b"lib", b"systemd", b"coredump"])
                || segs.starts_with(&[b"var", b"crash"])
                || file_name.starts_with("core.")
            {
                best.record(2, GhostKind::CoreDump);
            }
            if segs.starts_with(&[b"var", b"lib", b"docker"]) {
                let (rank, kind) = match segs.get(3).copied() {
                    Some(b"overlay2") => (4, GhostKind::DockerOverlay),
                    Some(b"volumes") => (5, GhostKind::DockerVolume),
                    Some(b"containers") => (6, GhostKind::DockerContainer),
                    Some(b"buildkit") => (7, GhostKind::DockerBuildkit),
                    _ => (8, GhostKind::DockerUser),
                };
                best.record(rank, kind);
            } else if matches!(segs, [b"var", b"run", third, ..] if third.starts_with(b"docker")) {
                best.record(8, GhostKind::DockerUser);
            }
            if segs.starts_with(&[b"var", b"lib", b"flatpak"]) {
                best.record(10, GhostKind::Flatpak);
            } else if segs.starts_with(&[b"var", b"lib", b"snapd"]) {
                best.record(11, GhostKind::SnapPackage);
            } else if segs.starts_with(&[b"var", b"lib", b"libvirt", b"images"]) {
                best.record(12, GhostKind::VmOrIso);
            }
            if segs.starts_with(&[b"var", b"log"]) {
                best.record(16, GhostKind::LogFiles);
            }
            if segs.starts_with(&[b"var", b"cache", b"pacman", b"pkg"])
                || segs.starts_with(&[b"var", b"cache", b"apt", b"archives"])
                || segs.starts_with(&[b"var", b"cache", b"dnf"])
            {
                best.record(18, GhostKind::PackageCache);
            }
        }
        Some(b"run") if segs.starts_with(&[b"run", b"timeshift", b"backup"]) => {
            best.record(3, GhostKind::SystemSnapshot);
        }
        Some(b"timeshift") => best.record(3, GhostKind::SystemSnapshot),
        _ => {}
    }
}

fn classify_dot_cache(
    tail: &[&[u8]],
    parent: &[&[u8]],
    has_root: bool,
    is_first_dot_cache: bool,
    best: &mut BestMatch,
) {
    match tail.first().copied() {
        Some(b"torch") if matches!(tail.get(1).copied(), Some(b"hub" | b"checkpoints")) => {
            best.record(13, GhostKind::AiModel);
        }
        Some(
            b"google-chrome" | b"chromium" | b"BraveSoftware" | b"microsoft-edge" | b"opera"
            | b"vivaldi",
        ) => best.record(15, GhostKind::BrowserCache),
        Some(b"mozilla") if tail.get(1).copied() == Some(b"firefox") => {
            best.record(15, GhostKind::BrowserCache);
        }
        Some(b"yay" | b"paru") => best.record(18, GhostKind::PackageCache),
        _ => {}
    }
    if is_first_dot_cache {
        let recognized = match tail.first().copied() {
            None => is_home_cache_root_segs(has_root, parent),
            Some(next) => RECOGNIZED_CACHE_UNITS
                .iter()
                .any(|unit| next == unit.as_bytes()),
        };
        if recognized {
            best.record(19, GhostKind::BuildCache);
        }
    }
}

fn classify_filename_rules(
    file_name: &str,
    saw_local_state: bool,
    saw_log_seg: bool,
    best: &mut BestMatch,
) {
    if file_name == ".Trashes" {
        best.record(1, GhostKind::Trash);
    } else if file_name.ends_with(".coredump") {
        best.record(2, GhostKind::CoreDump);
    } else if file_name == ".var" {
        best.record(10, GhostKind::Flatpak);
    } else if has_suffix_ignore_ascii_case(file_name, ".iso")
        || has_suffix_ignore_ascii_case(file_name, ".qcow2")
        || has_suffix_ignore_ascii_case(file_name, ".vdi")
        || has_suffix_ignore_ascii_case(file_name, ".vmdk")
        || has_suffix_ignore_ascii_case(file_name, ".ova")
        || has_suffix_ignore_ascii_case(file_name, ".qcow")
    {
        best.record(12, GhostKind::VmOrIso);
    } else if has_suffix_ignore_ascii_case(file_name, ".gguf")
        || has_suffix_ignore_ascii_case(file_name, ".safetensors")
    {
        best.record(13, GhostKind::AiModel);
    } else if matches!(file_name, ".wine32" | ".wine64") {
        best.record(14, GhostKind::GamingCompat);
    } else if (saw_local_state
        && (file_name.eq_ignore_ascii_case("log") || file_name.eq_ignore_ascii_case("logs")))
        || (saw_log_seg && file_name.eq_ignore_ascii_case("journal"))
        || has_suffix_ignore_ascii_case(file_name, ".log")
        || has_suffix_ignore_ascii_case(file_name, ".log.gz")
        || has_suffix_ignore_ascii_case(file_name, ".log.1")
        || has_suffix_ignore_ascii_case(file_name, ".log.old")
    {
        best.record(16, GhostKind::LogFiles);
    } else if matches!(
        file_name,
        "node_modules" | "vendor" | ".venv" | "venv" | "site-packages" | "dist-packages"
    ) {
        best.record(17, GhostKind::DependencyTree);
    } else if matches!(
        file_name,
        "target"
            | "__pycache__"
            | ".pytest_cache"
            | ".next"
            | ".nuxt"
            | ".svelte-kit"
            | ".turbo"
            | ".gradle"
            | "go-build"
            | ".mypy_cache"
            | ".ruff_cache"
            | "ccache"
    ) {
        best.record(19, GhostKind::BuildCache);
    }
}

pub fn classify_path(path: &Path) -> GhostKind {
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    with_path_segments(path, |has_root, segs| {
        let mut best = BestMatch {
            rank: u8::MAX,
            kind: GhostKind::None,
        };
        if has_root {
            apply_root_prefix_rules(segs, file_name, &mut best);
        }

        let mut saw_dot_cache = false;
        let mut saw_local_state = false;
        let mut saw_log_seg = false;

        for (i, &seg) in segs.iter().enumerate() {
            if seg == b".Trash" || seg.starts_with(b".Trash-") {
                return GhostKind::Trash;
            }
            let tail = &segs[i + 1..];
            match seg {
                b".local" => match tail {
                    [b"share", b"Trash", ..] => return GhostKind::Trash,
                    [b"share", b"docker", ..] => best.record(8, GhostKind::DockerUser),
                    [b"share", b"containers", ..] => best.record(9, GhostKind::PodmanUser),
                    [b"share", b"flatpak", ..] => best.record(10, GhostKind::Flatpak),
                    [b"share", b"lutris", b"runners" | b"pfx", ..] => {
                        best.record(14, GhostKind::GamingCompat);
                    }
                    [b"state", ..] => saw_local_state = true,
                    _ => {}
                },
                b"timeshift" if tail.first().copied() == Some(b"snapshots") => {
                    best.record(3, GhostKind::SystemSnapshot);
                }
                b".snapshots" => best.record(3, GhostKind::SystemSnapshot),
                b".docker" => best.record(8, GhostKind::DockerUser),
                b".config" if tail.first().copied() == Some(b"containers") => {
                    best.record(9, GhostKind::PodmanUser);
                }
                b".var" if tail.first().copied() == Some(b"app") => {
                    best.record(10, GhostKind::Flatpak);
                }
                b"snap" => best.record(11, GhostKind::SnapPackage),
                b"VirtualBox VMs" => best.record(12, GhostKind::VmOrIso),
                b".vagrant.d" if tail.first().copied() == Some(b"boxes") => {
                    best.record(12, GhostKind::VmOrIso);
                }
                b".ollama" if tail.first().copied() == Some(b"models") => {
                    best.record(13, GhostKind::AiModel);
                }
                b"ollama" if matches!(tail, [b".ollama", b"models", ..]) => {
                    best.record(13, GhostKind::AiModel);
                }
                b"huggingface" if tail.first().copied() == Some(b"hub") => {
                    best.record(13, GhostKind::AiModel);
                }
                b".cache" => {
                    classify_dot_cache(tail, &segs[..i], has_root, !saw_dot_cache, &mut best);
                    saw_dot_cache = true;
                }
                b"steamapps"
                    if matches!(tail.first().copied(), Some(b"shadercache" | b"compatdata")) =>
                {
                    best.record(14, GhostKind::GamingCompat);
                }
                b".wine" => best.record(14, GhostKind::GamingCompat),
                b"heroic" if matches!(tail.first().copied(), Some(b"tools" | b"prefixes")) => {
                    best.record(14, GhostKind::GamingCompat);
                }
                b"discord" | b"Slack"
                    if matches!(tail.first().copied(), Some(b"Cache" | b"Code Cache")) =>
                {
                    best.record(15, GhostKind::BrowserCache);
                }
                b"Code" if matches!(tail.first().copied(), Some(b"Cache" | b"CachedData")) => {
                    best.record(15, GhostKind::BrowserCache);
                }
                b".npm" if tail.first().copied() == Some(b"_logs") => {
                    best.record(16, GhostKind::LogFiles);
                }
                b"log" => saw_log_seg = true,
                b"node_modules" | b".venv" | b"venv" | b"vendor" | b"site-packages"
                | b"dist-packages" => best.record(17, GhostKind::DependencyTree),
                b"__pycache__" | b".pytest_cache" | b".next" | b".nuxt" | b".turbo"
                | b".gradle" | b"go-build" | b".mypy_cache" | b".ruff_cache" => {
                    best.record(19, GhostKind::BuildCache);
                }
                b".cargo" if matches!(tail.first().copied(), Some(b"registry" | b"git")) => {
                    best.record(19, GhostKind::BuildCache);
                }
                _ => {}
            }
        }

        if !file_name.is_empty() {
            classify_filename_rules(file_name, saw_local_state, saw_log_seg, &mut best);
        }
        best.kind
    })
}

/// Well-known cache directory names. Compared per path segment (byte-exact, so
/// non-UTF-8 segments never match) rather than by substring.
const RECOGNIZED_CACHE_UNITS: [&str; 10] = [
    "thumbnails",
    "fontconfig",
    "mesa_shader_cache",
    "pip",
    "uv",
    "npm",
    "yarn",
    "pnpm",
    "cargo",
    "mozilla",
];

fn is_home_cache_root_segs(has_root: bool, parent_segs: &[&[u8]]) -> bool {
    has_root
        && matches!(
            parent_segs,
            [b"root"] | [b"home", _] | [b"var", b"roothome"] | [b"var", b"home", _]
        )
}

/// True when `path`'s parent is a home directory: `/home/<user>`, `/root`, or
/// their canonical OSTree forms `/var/home/<user>` and `/var/roothome` (the
/// scanner canonicalizes before classifying, and OSTree's documented layout
/// resolves `/home` and `/root` there). A penultimate `home` elsewhere in the
/// path (`/mnt/home/alice/.cache`) is not a home. Exotic `XDG_CACHE_HOME`
/// overrides fall through to UserData — the conservative direction.
fn is_home_cache_root(path: &Path) -> bool {
    let parent = path.parent().unwrap_or(Path::new(""));
    with_path_segments(parent, is_home_cache_root_segs)
}

fn is_critical_system_bytes(p: &[u8]) -> bool {
    if !p.starts_with(b"/") {
        return false;
    }
    match p.get(1) {
        None => true,
        Some(b'b') => {
            p == b"/bin" || p.starts_with(b"/bin/") || p == b"/boot" || p.starts_with(b"/boot/")
        }
        Some(b'd') => p == b"/dev",
        Some(b'e') => p == b"/etc" || p.starts_with(b"/etc/"),
        Some(b'l') => {
            p == b"/lib"
                || p.starts_with(b"/lib/")
                || p == b"/lib64"
                || p.starts_with(b"/lib64/")
                || p == b"/lib32"
                || p.starts_with(b"/lib32/")
        }
        Some(b'p') => p == b"/proc",
        Some(b'r') => p == b"/run" || p == b"/root",
        Some(b's') => p == b"/sbin" || p.starts_with(b"/sbin/") || p == b"/sys",
        Some(b'u') => p == b"/usr" || p.starts_with(b"/usr/"),
        Some(b'v') => p == b"/var" || p == b"/var/lib" || p == b"/var/lib/systemd",
        _ => false,
    }
}

/// True when `path` lies inside a recognized system or application log location
/// (`/var/log`, consecutive `.local/state/log(s)`, or consecutive `.npm/_logs`).
/// Name-only `*.log` files and nested personal `log`/`journal` folders elsewhere
/// remain visible as `LogFiles` but require manual `Recheck` rather than `Safe`.
pub fn is_known_log_path(path: &Path) -> bool {
    if path.starts_with("/var/log") {
        return true;
    }
    let mut prev_prev: Option<&std::ffi::OsStr> = None;
    let mut prev: Option<&std::ffi::OsStr> = None;
    for comp in path.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        if (prev == Some(std::ffi::OsStr::new(".npm")) && seg == "_logs")
            || (prev_prev == Some(std::ffi::OsStr::new(".local"))
                && prev == Some(std::ffi::OsStr::new("state"))
                && (seg == "log" || seg == "logs"))
        {
            return true;
        }
        prev_prev = prev;
        prev = Some(seg);
    }
    false
}

/// True when `path` is a real directory (not a symlink or regular file) named
/// `target` backed by a build-tool or cache marker (`CACHEDIR.TAG` inside, or
/// sibling `Cargo.toml`, `pom.xml`, `build.sbt`, or `CACHEDIR.TAG`).
pub fn has_target_build_marker(path: &Path) -> bool {
    if !std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir()) {
        return false;
    }
    if path.join("CACHEDIR.TAG").is_file() {
        return true;
    }
    path.parent().is_some_and(|parent| {
        ["Cargo.toml", "pom.xml", "build.sbt", "CACHEDIR.TAG"]
            .iter()
            .any(|marker| parent.join(marker).is_file())
    })
}

/// Machine-distinguishable reason explaining why `classify_safety` assigned a
/// particular `DeleteSafety` tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafetyReason {
    CriticalSystemPath,
    HomeCacheRoot,
    UnmarkedTargetDir,
    MarkedTargetDir,
    Trash,
    BuildCache,
    PackageCache,
    BrowserCache,
    CoreDump,
    DeletedOpen,
    SteamShaderCache,
    GameCompatData,
    VarLogRoot,
    UnscopedLogPath,
    KnownLogLocation,
    RecheckGhostCategory,
    SystemTempMount,
    TempOrBackupFile,
    PersonalOrDefault,
}

impl SafetyReason {
    /// Short single-line explanation displayed in the Item Info modal.
    pub fn summary(self) -> &'static str {
        match self {
            Self::CriticalSystemPath => "critical OS path (deletion blocked)",
            Self::HomeCacheRoot => "home .cache root (contains mixed app data)",
            Self::UnmarkedTargetDir => "bare target/ lacks build marker or CACHEDIR.TAG",
            Self::MarkedTargetDir => "target/ backed by build marker or CACHEDIR.TAG",
            Self::Trash => "FreeDesktop Trash / Wastebin",
            Self::BuildCache => "recognized build or compiler cache",
            Self::PackageCache => "package manager download cache",
            Self::BrowserCache => "regenerable browser or app cache",
            Self::CoreDump => "crash dump or coredump file",
            Self::DeletedOpen => "unlinked file held open by a process",
            Self::SteamShaderCache => "Steam shader cache (regenerates)",
            Self::GameCompatData => "game compatdata or Wine prefix (may hold saves)",
            Self::VarLogRoot => "/var/log container (inspect entries individually)",
            Self::UnscopedLogPath => "log file/dir outside known log locations",
            Self::KnownLogLocation => "log in /var/log, .local/state/log(s), or .npm/_logs",
            Self::RecheckGhostCategory => "deps, model, VM/ISO, snapshot, app, or container data",
            Self::SystemTempMount => "protected /tmp or /var/tmp mount root",
            Self::TempOrBackupFile => "temp, swap, or editor backup file",
            Self::PersonalOrDefault => "personal data, source code, or config",
        }
    }
}

/// Classifies a path and its ghost kind into a Deletion Safety Tier together
/// with the exact `SafetyReason` that fired, so callers and UI explanations
/// share one source of truth.
pub fn classify_safety_with_reason(path: &Path, ghost: GhostKind) -> (DeleteSafety, SafetyReason) {
    classify_with_directory_check(path, ghost, true)
}

/// A scanned leaf cannot be a marked target directory. In particular, explaining
/// an imported file must never probe a similarly named directory on this host.
pub(crate) fn file_safety_reason(path: &Path, ghost: GhostKind) -> SafetyReason {
    classify_with_directory_check(path, ghost, false).1
}

fn classify_with_directory_check(
    path: &Path,
    ghost: GhostKind,
    check_directory: bool,
) -> (DeleteSafety, SafetyReason) {
    let p = path.as_os_str().as_encoded_bytes();

    // 1. Critical System Directories & contents under critical system roots (audit H1, M5).
    // /run and /dev prefixes are omitted so deleted-open cleanup under /dev/shm stays reachable.
    if is_critical_system_bytes(p) {
        return (DeleteSafety::System, SafetyReason::CriticalSystemPath);
    }

    // The home cache root carries the CACHE badge, but sweeping the whole
    // cache home can take files the classifier itself calls UserData
    // individually (e.g. `.cache/personal/notes.txt`) — so the root is
    // Recheck, like the /var/log container, while well-known units beneath
    // it stay Safe (review round 5, Qodo finding c0643b8e).
    if ghost == GhostKind::BuildCache && is_home_cache_root(path) {
        return (DeleteSafety::Recheck, SafetyReason::HomeCacheRoot);
    }

    // Bare `target/` directories lacking a build-tool or cache marker stay
    // visible as BuildCache but require Recheck so user folders named `target`
    // never enter Safe filters, Janitor, or unattended cleanup plans.
    if ghost == GhostKind::BuildCache && path.file_name() == Some(std::ffi::OsStr::new("target")) {
        return if check_directory && has_target_build_marker(path) {
            (DeleteSafety::Safe, SafetyReason::MarkedTargetDir)
        } else {
            (DeleteSafety::Recheck, SafetyReason::UnmarkedTargetDir)
        };
    }

    // 2. Safe to remove (Caches, Trashes, Crash Dumps, verified Logs, Ephemeral Caches)
    match ghost {
        GhostKind::Trash => return (DeleteSafety::Safe, SafetyReason::Trash),
        GhostKind::BuildCache => return (DeleteSafety::Safe, SafetyReason::BuildCache),
        GhostKind::PackageCache => return (DeleteSafety::Safe, SafetyReason::PackageCache),
        GhostKind::BrowserCache => return (DeleteSafety::Safe, SafetyReason::BrowserCache),
        GhostKind::CoreDump => return (DeleteSafety::Safe, SafetyReason::CoreDump),
        GhostKind::DeletedOpen => return (DeleteSafety::Safe, SafetyReason::DeletedOpen),
        // Steam shadercache is 100% safe to remove; compatdata / wine prefixes contain saves so recheck.
        GhostKind::GamingCompat => {
            return if p.windows(12).any(|w| w == b"/shadercache") {
                (DeleteSafety::Safe, SafetyReason::SteamShaderCache)
            } else {
                (DeleteSafety::Recheck, SafetyReason::GameCompatData)
            };
        }
        // Only logs inside recognized log locations are Safe; `/var/log` itself
        // and name-only `*.log` files elsewhere require Recheck.
        GhostKind::LogFiles => {
            return if p == b"/var/log" || p == b"/var/log/" {
                (DeleteSafety::Recheck, SafetyReason::VarLogRoot)
            } else if !is_known_log_path(path) {
                (DeleteSafety::Recheck, SafetyReason::UnscopedLogPath)
            } else {
                (DeleteSafety::Safe, SafetyReason::KnownLogLocation)
            };
        }
        // Dependencies, AI weights, ISOs, Snapshots, Flatpak/Snap app data, Docker volumes require recheck.
        GhostKind::DockerOverlay
        | GhostKind::DockerBuildkit
        | GhostKind::DependencyTree
        | GhostKind::AiModel
        | GhostKind::VmOrIso
        | GhostKind::SystemSnapshot
        | GhostKind::Flatpak
        | GhostKind::SnapPackage
        | GhostKind::DockerVolume
        | GhostKind::DockerContainer
        | GhostKind::DockerUser
        | GhostKind::PodmanUser => {
            return (DeleteSafety::Recheck, SafetyReason::RecheckGhostCategory);
        }
        GhostKind::None => {}
    }

    // Root temp mount points are protected system directories
    if p == b"/tmp" || p == b"/var/tmp" {
        return (DeleteSafety::System, SafetyReason::SystemTempMount);
    }

    // Ephemeral temporary files and editor backup/swap files require recheck before bulk removal
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if file_name.ends_with(".tmp")
        || file_name.ends_with(".temp")
        || file_name.ends_with(".bak")
        || file_name.ends_with(".swp")
        || file_name.ends_with("~")
        || file_name.starts_with(".#")
    {
        return (DeleteSafety::Recheck, SafetyReason::TempOrBackupFile);
    }

    // Default to UserData
    (DeleteSafety::UserData, SafetyReason::PersonalOrDefault)
}

/// Classifies a path and its ghost kind into a Deletion Safety Tier:
/// - Safe: Caches, trash, crash dumps, verified log locations, marker-backed build caches
/// - Recheck: Dependencies, models, ISOs, VM disks, snapshots, unverified `target/` or `*.log`, backups/temp files
/// - UserData: Documents, source code, personal files, configuration (permanent loss)
/// - System: Critical OS roots and directories (/usr, /etc, /boot, /bin, etc. — deletion blocked)
pub fn classify_safety(path: &Path, ghost: GhostKind) -> DeleteSafety {
    classify_safety_with_reason(path, ghost).0
}

/// Returns true if a given path is an inherently virtual/pseudo Linux filesystem
/// that should never be traversed when analyzing disk usage.
pub fn is_virtual_fs_path(path: &Path) -> bool {
    let p = path.as_os_str().as_encoded_bytes();
    if !p.starts_with(b"/") {
        return false;
    }
    match p.get(1) {
        Some(b'p') => p == b"/proc" || p.starts_with(b"/proc/"),
        Some(b's') => p == b"/sys" || p.starts_with(b"/sys/"),
        Some(b'd') => p == b"/dev" || p.starts_with(b"/dev/"),
        Some(b'r') => p == b"/run" || p.starts_with(b"/run/"),
        Some(b'v') => p.starts_with(b"/var/lib/snapd/mnt/"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn starts_with_segments(components: &[Component<'_>], segments: &[&str]) -> bool {
        let mut iter = components.iter();
        match iter.next() {
            Some(Component::RootDir) => {}
            _ => return false,
        }
        for segment in segments {
            match iter.next() {
                Some(component)
                    if component.as_os_str().as_encoded_bytes() == segment.as_bytes() => {}
                _ => return false,
            }
        }
        true
    }

    fn contains_segments(components: &[Component<'_>], segments: &[&str]) -> bool {
        if segments.is_empty() {
            return false;
        }
        let body = match components {
            [Component::RootDir, rest @ ..] => rest,
            all => all,
        };
        if segments.len() > body.len() {
            return false;
        }
        body.windows(segments.len()).any(|window| {
            window.iter().zip(segments).all(|(component, segment)| {
                component.as_os_str().as_encoded_bytes() == segment.as_bytes()
            })
        })
    }

    fn any_component_starts_with(path: &Path, prefix: &str) -> bool {
        path.components().any(|component| {
            component
                .as_os_str()
                .as_encoded_bytes()
                .starts_with(prefix.as_bytes())
        })
    }

    #[test]
    fn test_virtual_fs_skipping() {
        assert!(is_virtual_fs_path(&PathBuf::from("/proc")));
        assert!(is_virtual_fs_path(&PathBuf::from("/proc/1/stat")));
        assert!(is_virtual_fs_path(&PathBuf::from("/sys")));
        assert!(is_virtual_fs_path(&PathBuf::from("/sys/kernel/debug")));
        assert!(is_virtual_fs_path(&PathBuf::from("/dev")));
        assert!(is_virtual_fs_path(&PathBuf::from("/dev/shm")));
        assert!(is_virtual_fs_path(&PathBuf::from("/run")));
        assert!(is_virtual_fs_path(&PathBuf::from("/run/user/1000")));

        // Normal filesystems must NOT be skipped
        assert!(!is_virtual_fs_path(&PathBuf::from("/home")));
        assert!(!is_virtual_fs_path(&PathBuf::from("/home/ron")));
        assert!(!is_virtual_fs_path(&PathBuf::from("/var")));
        assert!(!is_virtual_fs_path(&PathBuf::from("/usr")));
        assert!(!is_virtual_fs_path(&PathBuf::from("/etc")));
    }

    #[test]
    fn test_ghost_classification() {
        assert_eq!(
            classify_path(&PathBuf::from("/var/lib/docker/overlay2/abc")),
            GhostKind::DockerOverlay
        );
        assert_eq!(
            classify_path(&PathBuf::from("/var/lib/docker/volumes/my-vol")),
            GhostKind::DockerVolume
        );
        assert_eq!(
            classify_path(&PathBuf::from("/var/lib/docker/containers/c123")),
            GhostKind::DockerContainer
        );
        assert_eq!(
            classify_path(&PathBuf::from("/var/lib/docker/buildkit/cache")),
            GhostKind::DockerBuildkit
        );
        assert_eq!(
            classify_path(&PathBuf::from("/var/lib/docker/network/files/local-kv.db")),
            GhostKind::DockerUser
        );
        assert_eq!(
            classify_path(&PathBuf::from("/var/run/docker.sock")),
            GhostKind::DockerUser
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/.local/share/docker")),
            GhostKind::DockerUser
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/.local/share/containers")),
            GhostKind::PodmanUser
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/.local/share/Trash/files/doc.pdf")),
            GhostKind::Trash
        );
        assert_eq!(
            classify_path(&PathBuf::from("/mnt/storage/.Trash-1000/old.zip")),
            GhostKind::Trash
        );
        assert_eq!(
            classify_path(&PathBuf::from("/var/lib/systemd/coredump/core.bash.1000")),
            GhostKind::CoreDump
        );
        assert_eq!(
            classify_path(&PathBuf::from("/run/timeshift/backup/2026-09-01")),
            GhostKind::SystemSnapshot
        );
        // Cubic round 6: Timeshift's store can live on another mount.
        assert_eq!(
            classify_path(&PathBuf::from("/mnt/backup/timeshift/snapshots/2026-09-01")),
            GhostKind::SystemSnapshot
        );
        assert_eq!(
            classify_path(&PathBuf::from("/.snapshots/42/snapshot")),
            GhostKind::SystemSnapshot
        );
        assert_eq!(
            classify_path(&PathBuf::from("/var/lib/flatpak/app/org.videolan.VLC")),
            GhostKind::Flatpak
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/.var/app/com.discordapp.Discord")),
            GhostKind::Flatpak
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/snap/spotify/current")),
            GhostKind::SnapPackage
        );
        assert_eq!(
            classify_path(&PathBuf::from("/var/lib/libvirt/images/arch.qcow2")),
            GhostKind::VmOrIso
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/Downloads/archlinux.iso")),
            GhostKind::VmOrIso
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/Downloads/archlinux.ISO")),
            GhostKind::VmOrIso
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/models/mistral.GGUF")),
            GhostKind::AiModel
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/project/APP.LOG")),
            GhostKind::LogFiles
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/.ollama/models/blobs/sha256-abc")),
            GhostKind::AiModel
        );
        assert_eq!(
            classify_path(&PathBuf::from(
                "/home/ron/.cache/huggingface/hub/models--meta--llama"
            )),
            GhostKind::AiModel
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/models/mistral.safetensors")),
            GhostKind::AiModel
        );
        assert_eq!(
            classify_path(&PathBuf::from(
                "/home/ron/.local/share/Steam/steamapps/shadercache/12345"
            )),
            GhostKind::GamingCompat
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/.wine/drive_c")),
            GhostKind::GamingCompat
        );
        assert_eq!(
            classify_path(&PathBuf::from(
                "/home/ron/.cache/google-chrome/Default/Cache"
            )),
            GhostKind::BrowserCache
        );
        assert_eq!(
            classify_path(&PathBuf::from(
                "/home/ron/.cache/mozilla/firefox/profile/cache2"
            )),
            GhostKind::BrowserCache
        );
        assert_eq!(
            classify_path(&PathBuf::from("/var/log/pacman.log")),
            GhostKind::LogFiles
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/project/app.log")),
            GhostKind::LogFiles
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/project/node_modules")),
            GhostKind::DependencyTree
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/project/.venv")),
            GhostKind::DependencyTree
        );
        assert_eq!(
            classify_path(&PathBuf::from("/var/cache/pacman/pkg")),
            GhostKind::PackageCache
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/.cache/yay/google-chrome")),
            GhostKind::PackageCache
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/project/target")),
            GhostKind::BuildCache
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/.cache/thumbnails")),
            GhostKind::BuildCache
        );
        // An ancestor `.cache` alone must not bless arbitrary contents.
        assert_eq!(
            classify_path(&PathBuf::from("/home/alice/.cache/personal")),
            GhostKind::None
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/alice/.cache/personal/notes.txt")),
            GhostKind::None
        );
        // Recognised units outside `.cache` are personal paths, not caches.
        assert_eq!(
            classify_path(&PathBuf::from("/home/alice/pip/notes.txt")),
            GhostKind::None
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/alice/projects/cargo/report.txt")),
            GhostKind::None
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/.cache/pip/cache.dat")),
            GhostKind::BuildCache
        );
        // Units nested below an unrecognized directory are not caches.
        assert_eq!(
            classify_path(&PathBuf::from("/home/alice/.cache/personal/pip/notes.txt")),
            GhostKind::None
        );
        // The XDG cache root itself is a cache unit (user-found-issues #1).
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/.cache")),
            GhostKind::BuildCache
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/documents/photo.jpg")),
            GhostKind::None
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/.docker/config.json")),
            GhostKind::DockerUser
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/.local/state/app/log")),
            GhostKind::LogFiles
        );
        assert_eq!(
            classify_safety(&PathBuf::from("/var/log"), GhostKind::LogFiles),
            DeleteSafety::Recheck
        );
    }

    #[test]
    fn test_safety_classification() {
        // System protected paths
        assert_eq!(
            classify_safety(&PathBuf::from("/"), GhostKind::None),
            DeleteSafety::System
        );
        assert_eq!(
            classify_safety(&PathBuf::from("/usr"), GhostKind::None),
            DeleteSafety::System
        );
        assert_eq!(
            classify_safety(&PathBuf::from("/usr/bin/python"), GhostKind::None),
            DeleteSafety::System
        );
        assert_eq!(
            classify_safety(&PathBuf::from("/etc/fstab"), GhostKind::None),
            DeleteSafety::System
        );
        assert_eq!(
            classify_safety(&PathBuf::from("/boot"), GhostKind::None),
            DeleteSafety::System
        );
        assert_eq!(
            classify_safety(&PathBuf::from("/tmp"), GhostKind::None),
            DeleteSafety::System
        );

        // Safe to remove (caches, trash, logs, coredumps)
        assert_eq!(
            classify_safety(
                &PathBuf::from("/home/ron/.local/share/Trash"),
                GhostKind::Trash
            ),
            DeleteSafety::Safe
        );
        // Synthetic nonexistent `target/` lacks a build marker, so it requires Recheck.
        assert_eq!(
            classify_safety(
                &PathBuf::from("/home/ron/project/target"),
                GhostKind::BuildCache
            ),
            DeleteSafety::Recheck
        );
        // Real filesystem checks for `target/` markers (dir, file, symlink, bare) and log dirs.
        let dir = tempfile::tempdir().unwrap();
        let cargo_target = dir.path().join("rust-proj").join("target");
        std::fs::create_dir_all(&cargo_target).unwrap();
        std::fs::write(dir.path().join("rust-proj").join("Cargo.toml"), "[package]").unwrap();
        assert_eq!(
            classify_safety(&cargo_target, GhostKind::BuildCache),
            DeleteSafety::Safe
        );
        let tagged_target = dir.path().join("tagged").join("target");
        std::fs::create_dir_all(&tagged_target).unwrap();
        std::fs::write(tagged_target.join("CACHEDIR.TAG"), "Signature").unwrap();
        assert_eq!(
            classify_safety(&tagged_target, GhostKind::BuildCache),
            DeleteSafety::Safe
        );
        let bare_target = dir.path().join("docs").join("target");
        std::fs::create_dir_all(&bare_target).unwrap();
        assert_eq!(
            classify_safety(&bare_target, GhostKind::BuildCache),
            DeleteSafety::Recheck
        );
        let file_target = dir.path().join("file-proj").join("target");
        std::fs::create_dir_all(file_target.parent().unwrap()).unwrap();
        std::fs::write(
            file_target.parent().unwrap().join("Cargo.toml"),
            "[package]",
        )
        .unwrap();
        std::fs::write(&file_target, "not a dir").unwrap();
        assert_eq!(
            classify_safety(&file_target, GhostKind::BuildCache),
            DeleteSafety::Recheck
        );
        let link_target = dir.path().join("link-proj").join("target");
        std::fs::create_dir_all(link_target.parent().unwrap()).unwrap();
        std::fs::write(
            link_target.parent().unwrap().join("Cargo.toml"),
            "[package]",
        )
        .unwrap();
        std::os::unix::fs::symlink(&cargo_target, &link_target).unwrap();
        assert_eq!(
            classify_safety(&link_target, GhostKind::BuildCache),
            DeleteSafety::Recheck
        );
        assert_eq!(
            classify_safety(
                &PathBuf::from("/home/ron/.local/state/logs/app.log"),
                GhostKind::LogFiles
            ),
            DeleteSafety::Safe
        );
        assert_eq!(
            classify_safety(
                &PathBuf::from("/home/ron/.local/state/app/log"),
                GhostKind::LogFiles
            ),
            DeleteSafety::Recheck
        );
        assert_eq!(
            classify_safety(
                &PathBuf::from("/home/ron/.npm/_logs/debug.log"),
                GhostKind::LogFiles
            ),
            DeleteSafety::Safe
        );
        assert_eq!(
            classify_safety(
                &PathBuf::from("/mnt/log/journal/sys.journal"),
                GhostKind::LogFiles
            ),
            DeleteSafety::Recheck
        );
        assert_eq!(
            classify_safety(
                &PathBuf::from("/var/log/journal/sys.journal"),
                GhostKind::LogFiles
            ),
            DeleteSafety::Safe
        );
        assert_eq!(
            classify_safety(
                &PathBuf::from("/home/ron/docs/notes.log"),
                GhostKind::LogFiles
            ),
            DeleteSafety::Recheck
        );
        assert_eq!(
            classify_safety(
                &PathBuf::from("/home/ron/.cache/google-chrome"),
                GhostKind::BrowserCache
            ),
            DeleteSafety::Safe
        );
        assert_eq!(
            classify_safety(
                &PathBuf::from("/var/lib/systemd/coredump"),
                GhostKind::CoreDump
            ),
            DeleteSafety::Safe
        );
        assert_eq!(
            classify_safety(&PathBuf::from("/var/log/pacman.log"), GhostKind::LogFiles),
            DeleteSafety::Safe
        );
        assert_eq!(
            classify_safety(&PathBuf::from("/tmp/scratch.tmp"), GhostKind::None),
            DeleteSafety::Recheck
        );
        for name in [
            "/tmp/scratch.temp",
            "/home/ron/notes.bak",
            "/home/ron/.main.rs.swp",
            "/home/ron/notes.txt~",
            "/home/ron/.#draft.md",
        ] {
            assert_eq!(
                classify_safety(&PathBuf::from(name), GhostKind::None),
                DeleteSafety::Recheck,
                "{name} must require recheck"
            );
        }
        assert_eq!(
            classify_safety(&PathBuf::from("/tmp/scratch.txt"), GhostKind::None),
            DeleteSafety::UserData
        );
        assert_eq!(
            classify_safety(
                &PathBuf::from("/home/ron/.local/share/Steam/steamapps/shadercache"),
                GhostKind::GamingCompat
            ),
            DeleteSafety::Safe
        );

        // Recheck items (deps, models, ISOs, snapshots)
        assert_eq!(
            classify_safety(
                &PathBuf::from("/home/ron/project/node_modules"),
                GhostKind::DependencyTree
            ),
            DeleteSafety::Recheck
        );
        assert_eq!(
            classify_safety(
                &PathBuf::from("/home/ron/ai/llama.safetensors"),
                GhostKind::AiModel
            ),
            DeleteSafety::Recheck
        );
        assert_eq!(
            classify_safety(
                &PathBuf::from("/home/ron/Downloads/arch.iso"),
                GhostKind::VmOrIso
            ),
            DeleteSafety::Recheck
        );
        assert_eq!(
            classify_safety(
                &PathBuf::from("/.snapshots/1/snapshot"),
                GhostKind::SystemSnapshot
            ),
            DeleteSafety::Recheck
        );
        assert_eq!(
            classify_safety(&PathBuf::from("/home/ron/.wine"), GhostKind::GamingCompat),
            DeleteSafety::Recheck
        );

        // User data
        assert_eq!(
            classify_safety(
                &PathBuf::from("/home/ron/Documents/notes.txt"),
                GhostKind::None
            ),
            DeleteSafety::UserData
        );
        assert_eq!(
            classify_safety(
                &PathBuf::from("/home/ron/Projects/src/main.rs"),
                GhostKind::None
            ),
            DeleteSafety::UserData
        );
    }

    #[test]
    fn segment_helpers_are_component_exact() {
        fn components_of(path: &Path) -> Vec<Component<'_>> {
            path.components().collect()
        }
        assert!(starts_with_segments(
            &components_of(Path::new("/var/log/journal")),
            &["var", "log"]
        ));
        assert!(!starts_with_segments(
            &components_of(Path::new("/home/u/var/log")),
            &["var", "log"]
        ));
        assert!(!starts_with_segments(
            &components_of(Path::new("var/log")),
            &["var", "log"]
        ));
        assert!(contains_segments(
            &components_of(Path::new("/home/u/.local/share/Trash/files")),
            &[".local", "share", "Trash"]
        ));
        assert!(!contains_segments(
            &components_of(Path::new("/home/u/myvar/lib/docker")),
            &["var", "lib", "docker"]
        ));
        assert!(!contains_segments(
            &components_of(Path::new("/home/u/.docker-backup")),
            &[".docker"]
        ));
        assert!(!contains_segments(
            &components_of(Path::new("/var/log")),
            &[]
        ));
        // Relative paths (snapshot imports) classify on their components too.
        assert!(contains_segments(
            &components_of(Path::new("u/.cache/pip")),
            &[".cache", "pip"]
        ));
        assert!(any_component_starts_with(
            Path::new("/mnt/storage/.Trash-1000/x"),
            ".Trash-"
        ));
        assert!(!any_component_starts_with(
            Path::new("/mnt/storage/trash-1000"),
            ".Trash-"
        ));
    }

    /// Audit H1: on layouts where /bin, /sbin and /lib32 are real directories,
    /// their contents classified as deletable User tier. usr-merge layouts were
    /// already saved by `prepare_target`'s canonicalization to /usr/...; this
    /// closes the classification itself.
    #[test]
    fn system_dir_contents_are_blocked_regardless_of_usr_merge() {
        for path in [
            "/bin",
            "/sbin",
            "/lib32",
            "/bin/ls",
            "/sbin/fsck.ext4",
            "/lib32/libc.so.6",
        ] {
            assert_eq!(
                classify_safety(Path::new(path), GhostKind::None),
                DeleteSafety::System,
                "{path} must be System"
            );
        }
    }

    /// Audit H1, classification-level defense: /run and /dev are
    /// scanner-skipped virtual filesystems, so a hand-built or imported path
    /// under them cannot present as User tier. /run/timeshift backup content is
    /// deliberately System: a live mounted snapshot must not be rm'd.
    #[test]
    fn virtual_fs_subtrees_keep_the_classifier_in_charge() {
        // /dev and /run are deliberately not blanket System prefixes: deleted-open
        // ghost cleanup legitimately targets live /dev/shm files, and the scanner
        // already skips virtual filesystems, so imported paths there keep the
        // classifier's judgment instead of a blanket block (audit H1 scoped the
        // prefix additions to /bin, /sbin, /lib32).
        assert_eq!(
            classify_safety(
                &PathBuf::from("/dev/shm/ghostdu-orphan"),
                GhostKind::DeletedOpen
            ),
            DeleteSafety::Safe
        );
        assert_eq!(
            classify_safety(&PathBuf::from("/run/user/1000/leftover"), GhostKind::None),
            DeleteSafety::UserData
        );
    }

    /// Audit M4: a user directory literally named `var` cannot borrow system
    /// location classifications. Previously `contains("/var/log")`,
    /// `contains("/var/crash")`, `contains("/var/lib/docker")` and
    /// `contains(".docker")` matched these innocent paths — some into Safe tier.
    #[test]
    fn user_paths_cannot_borrow_system_location_names() {
        assert_eq!(
            classify_path(&PathBuf::from("/home/u/var/logging/notes.txt")),
            GhostKind::None
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/u/var/lib/docker/x")),
            GhostKind::None
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/u/var/crash-reports/x.txt")),
            GhostKind::None
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/u/.docker-backup/data")),
            GhostKind::None
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/u/var/core.dump.txt")),
            GhostKind::None
        );
        // Root-anchored system locations still classify.
        assert_eq!(
            classify_path(&PathBuf::from("/var/log/journal")),
            GhostKind::LogFiles
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/u/.docker/config")),
            GhostKind::DockerUser
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/u/.local/share/Trash/files/x")),
            GhostKind::Trash
        );
        // The /var/run socket rule matches only the component directly beneath
        // it (review round 2): the daemon socket and docker directories stay,
        // unrelated nested names do not borrow the badge.
        assert_eq!(
            classify_path(&PathBuf::from("/var/run/docker.sock")),
            GhostKind::DockerUser
        );
        assert_eq!(
            classify_path(&PathBuf::from("/var/run/docker/network/files/local-kv.db")),
            GhostKind::DockerUser
        );
        assert_eq!(
            classify_path(&PathBuf::from("/var/run/work/docker-notes")),
            GhostKind::None
        );
    }

    /// Audit M5: /usr contents are System unconditionally. The removed carve-out
    /// let a /usr path merely spelling "cache"/"flatpak"/"snap" fall through to
    /// User tier — the wrong direction for a destructive-path check.
    #[test]
    fn usr_contents_are_system_without_substring_carve_outs() {
        for path in [
            "/usr/share/doc/cache-notes",
            "/usr/lib/snapd/squashfs",
            "/usr/local/flatpak-doc",
        ] {
            assert_eq!(
                classify_safety(Path::new(path), GhostKind::None),
                DeleteSafety::System,
                "{path} must be System"
            );
        }
    }

    /// User-found-issues #1: the XDG cache root itself classifies as BuildCache
    /// so `~/.cache` regains its CACHE badge; the tightened unit matching had
    /// declassified the root. Deeper personal nesting stays UserData.
    #[test]
    fn cache_root_classifies_as_build_cache() {
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/.cache")),
            GhostKind::BuildCache
        );
        // Non-home `.cache` roots are not the XDG cache root (review round 3);
        // relative snapshot paths classify the same way.
        assert_eq!(classify_path(&PathBuf::from("/.cache")), GhostKind::None);
        assert_eq!(classify_path(&PathBuf::from("u/.cache")), GhostKind::None);
        assert_eq!(
            classify_path(&PathBuf::from("/root/.cache")),
            GhostKind::BuildCache
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/u/proj/.cache")),
            GhostKind::None
        );
        // Cubic round 6: a penultimate `home` deeper in the path is not a home
        // root, so the root stays personal data rather than a cache home.
        let foreign_home = PathBuf::from("/mnt/home/alice/.cache");
        assert_eq!(classify_path(&foreign_home), GhostKind::None);
        assert_eq!(
            classify_safety(&foreign_home, classify_path(&foreign_home)),
            DeleteSafety::UserData
        );
        // Canonical OSTree layouts (Qodo round 6): the scanner classifies
        // canonical paths, so /home and /root arrive as /var/home and
        // /var/roothome and must keep the cache-root classification.
        for path in ["/var/home/alice/.cache", "/var/roothome/.cache"] {
            let path = PathBuf::from(path);
            assert_eq!(classify_path(&path), GhostKind::BuildCache, "{path:?}");
            assert_eq!(
                classify_safety(&path, GhostKind::BuildCache),
                DeleteSafety::Recheck,
                "{path:?}"
            );
        }
        assert_eq!(
            classify_path(&PathBuf::from("/var/home/alice/proj/.cache")),
            GhostKind::None
        );
        // `/var/home` parents user homes; it is not a home itself.
        assert_eq!(
            classify_path(&PathBuf::from("/var/home/.cache")),
            GhostKind::None
        );
        assert_eq!(
            classify_path(&PathBuf::from("/home/ron/.cache/personal/notes.txt")),
            GhostKind::None
        );
        // The cache home root is Recheck: its sweep can take individually-
        // UserData files, so it wants the second confirmation (round 5).
        assert_eq!(
            classify_safety(&PathBuf::from("/home/ron/.cache"), GhostKind::BuildCache),
            DeleteSafety::Recheck
        );
        // Well-known units beneath it stay one-key Safe.
        assert_eq!(
            classify_safety(
                &PathBuf::from("/home/ron/.cache/pip"),
                GhostKind::BuildCache
            ),
            DeleteSafety::Safe
        );
    }

    #[test]
    fn fast_classifier_matches_deep_and_extended_rules() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let deep = PathBuf::from(format!("{}/target", "/a".repeat(70)));
        assert_eq!(classify_path(&deep), GhostKind::BuildCache);
        assert_eq!(
            classify_path(&PathBuf::from(format!("{}/.Trash-1000/f", "/d".repeat(68)))),
            GhostKind::Trash
        );

        let cases = [
            ("/var/crash/app.crash", GhostKind::CoreDump),
            ("/var/tmp/core.1234", GhostKind::CoreDump),
            ("/home/u/crash.coredump", GhostKind::CoreDump),
            ("/mnt/usb/.Trashes", GhostKind::Trash),
            ("/timeshift/snapshots/daily", GhostKind::SystemSnapshot),
            ("/home/u/.config/containers/storage", GhostKind::PodmanUser),
            ("/var/lib/snapd/cache", GhostKind::SnapPackage),
            ("/home/u/VirtualBox VMs/win", GhostKind::VmOrIso),
            ("/home/u/.vagrant.d/boxes/ubuntu", GhostKind::VmOrIso),
            ("/srv/ollama/.ollama/models/blob", GhostKind::AiModel),
            ("/home/u/.cache/torch/hub/model", GhostKind::AiModel),
            (
                "/home/u/.local/share/lutris/runners/ge",
                GhostKind::GamingCompat,
            ),
            ("/home/u/heroic/tools/wine", GhostKind::GamingCompat),
            ("/home/u/.wine32", GhostKind::GamingCompat),
            ("/home/u/.config/Slack/Cache/f", GhostKind::BrowserCache),
            ("/home/u/.config/Code/Cache/f", GhostKind::BrowserCache),
            ("/home/u/.npm/_logs/err.log", GhostKind::LogFiles),
            ("/var/log/journal/abc", GhostKind::LogFiles),
            ("/home/u/log/journal", GhostKind::LogFiles),
            ("/home/u/proj/__pycache__/m.pyc", GhostKind::BuildCache),
            ("/home/u/proj/.cargo/registry/src", GhostKind::BuildCache),
            ("/home/u/proj/.var", GhostKind::Flatpak),
        ];
        for (p, expected) in cases {
            assert_eq!(classify_path(Path::new(p)), expected, "{p}");
        }

        // Non-UTF-8 filenames do not trigger UTF-8 suffix rules.
        let invalid = PathBuf::from(OsString::from_vec(b"/home/u/bad\xff.iso".to_vec()));
        assert_eq!(classify_path(&invalid), GhostKind::None);
        assert_eq!(
            classify_safety(&invalid, GhostKind::None),
            DeleteSafety::UserData
        );

        assert_eq!(
            classify_safety(Path::new("/var/tmp"), GhostKind::None),
            DeleteSafety::System
        );
        assert_eq!(
            classify_safety(Path::new("rel/file"), GhostKind::None),
            DeleteSafety::UserData
        );
        assert!(!is_virtual_fs_path(Path::new("rel/proc")));
    }

    #[test]
    fn classify_safety_with_reason_explains_every_rule() {
        let dir = tempfile::tempdir().unwrap();
        let marked = dir.path().join("proj/target");
        std::fs::create_dir_all(&marked).unwrap();
        std::fs::write(dir.path().join("proj/Cargo.toml"), "[package]\n").unwrap();
        let bare = dir.path().join("notes/target");
        std::fs::create_dir_all(&bare).unwrap();

        let cases = [
            (
                Path::new("/etc/hosts"),
                GhostKind::None,
                DeleteSafety::System,
                SafetyReason::CriticalSystemPath,
            ),
            (
                Path::new("/home/ron/.cache"),
                GhostKind::BuildCache,
                DeleteSafety::Recheck,
                SafetyReason::HomeCacheRoot,
            ),
            (
                bare.as_path(),
                GhostKind::BuildCache,
                DeleteSafety::Recheck,
                SafetyReason::UnmarkedTargetDir,
            ),
            (
                marked.as_path(),
                GhostKind::BuildCache,
                DeleteSafety::Safe,
                SafetyReason::MarkedTargetDir,
            ),
            (
                Path::new("/home/ron/.local/share/Trash/files/a"),
                GhostKind::Trash,
                DeleteSafety::Safe,
                SafetyReason::Trash,
            ),
            (
                Path::new("/home/ron/.cache/pip"),
                GhostKind::BuildCache,
                DeleteSafety::Safe,
                SafetyReason::BuildCache,
            ),
            (
                Path::new("/var/cache/pacman/pkg"),
                GhostKind::PackageCache,
                DeleteSafety::Safe,
                SafetyReason::PackageCache,
            ),
            (
                Path::new("/home/ron/.cache/google-chrome"),
                GhostKind::BrowserCache,
                DeleteSafety::Safe,
                SafetyReason::BrowserCache,
            ),
            (
                Path::new("/var/lib/systemd/coredump/a"),
                GhostKind::CoreDump,
                DeleteSafety::Safe,
                SafetyReason::CoreDump,
            ),
            (
                Path::new("/dev/shm/deleted"),
                GhostKind::DeletedOpen,
                DeleteSafety::Safe,
                SafetyReason::DeletedOpen,
            ),
            (
                Path::new("/home/ron/.steam/steamapps/shadercache"),
                GhostKind::GamingCompat,
                DeleteSafety::Safe,
                SafetyReason::SteamShaderCache,
            ),
            (
                Path::new("/home/ron/.wine"),
                GhostKind::GamingCompat,
                DeleteSafety::Recheck,
                SafetyReason::GameCompatData,
            ),
            (
                Path::new("/var/log"),
                GhostKind::LogFiles,
                DeleteSafety::Recheck,
                SafetyReason::VarLogRoot,
            ),
            (
                Path::new("/home/ron/notes/app.log"),
                GhostKind::LogFiles,
                DeleteSafety::Recheck,
                SafetyReason::UnscopedLogPath,
            ),
            (
                Path::new("/var/log/pacman.log"),
                GhostKind::LogFiles,
                DeleteSafety::Safe,
                SafetyReason::KnownLogLocation,
            ),
            (
                Path::new("/home/ron/app/node_modules"),
                GhostKind::DependencyTree,
                DeleteSafety::Recheck,
                SafetyReason::RecheckGhostCategory,
            ),
            (
                Path::new("/tmp"),
                GhostKind::None,
                DeleteSafety::System,
                SafetyReason::SystemTempMount,
            ),
            (
                Path::new("/home/ron/draft.bak"),
                GhostKind::None,
                DeleteSafety::Recheck,
                SafetyReason::TempOrBackupFile,
            ),
            (
                Path::new("/home/ron/notes.md"),
                GhostKind::None,
                DeleteSafety::UserData,
                SafetyReason::PersonalOrDefault,
            ),
        ];

        for (path, ghost, expected_safety, expected_reason) in cases {
            let (safety, reason) = classify_safety_with_reason(path, ghost);
            assert_eq!(safety, expected_safety, "{}", path.display());
            assert_eq!(reason, expected_reason, "{}", path.display());
            assert!(!reason.summary().is_empty(), "{}", path.display());
            assert!(
                reason.summary().chars().count() <= 62,
                "reason summary too wide ({}): {}",
                reason.summary().chars().count(),
                reason.summary()
            );
        }
    }
}

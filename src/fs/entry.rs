use serde::{Deserialize, Serialize, Serializer};
use std::path::PathBuf;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

/// Filesystem paths are arbitrary bytes; JSON export must not fail on
/// non-UTF-8 names (the scanner accepts them), so serialize lossily.
#[allow(clippy::ptr_arg)] // serde's serialize_with requires the field type here
fn lossy_path<S: Serializer>(path: &PathBuf, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&path.to_string_lossy())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[allow(dead_code)]
pub enum GhostKind {
    None,
    DockerOverlay,
    DockerVolume,
    DockerContainer,
    DockerBuildkit,
    DockerUser,
    PodmanUser,
    BuildCache,
    PackageCache,
    DeletedOpen,
    Trash,
    LogFiles,
    Flatpak,
    SnapPackage,
    DependencyTree,
    GamingCompat,
    AiModel,
    VmOrIso,
    BrowserCache,
    CoreDump,
    SystemSnapshot,
}

#[allow(dead_code)]
impl GhostKind {
    pub fn is_ghost(&self) -> bool {
        !matches!(self, GhostKind::None)
    }

    pub fn is_docker(&self) -> bool {
        matches!(
            self,
            GhostKind::DockerOverlay
                | GhostKind::DockerVolume
                | GhostKind::DockerContainer
                | GhostKind::DockerBuildkit
                | GhostKind::DockerUser
                | GhostKind::PodmanUser
        )
    }

    pub fn label(&self) -> &'static str {
        match self {
            GhostKind::None => "",
            GhostKind::DockerOverlay => "🐳 Docker-Overlay",
            GhostKind::DockerVolume => "🐳 Docker-Volume",
            GhostKind::DockerContainer => "🐳 Docker-Container",
            GhostKind::DockerBuildkit => "🐳 Docker-Buildkit",
            GhostKind::DockerUser => "🐳 Docker-User",
            GhostKind::PodmanUser => "🦭 Podman",
            GhostKind::BuildCache => "👻 Build-Cache",
            GhostKind::PackageCache => "📦 Pkg-Cache",
            GhostKind::DeletedOpen => "👻 Deleted-Open",
            GhostKind::Trash => "🗑️ Wastebin/Trash",
            GhostKind::LogFiles => "📜 System/App Logs",
            GhostKind::Flatpak => "📦 Flatpak",
            GhostKind::SnapPackage => "📦 Snap Package",
            GhostKind::DependencyTree => "📦 Dependencies",
            GhostKind::GamingCompat => "🎮 Game/Shaders",
            GhostKind::AiModel => "🤖 AI Model",
            GhostKind::VmOrIso => "💿 VM Disk / ISO",
            GhostKind::BrowserCache => "🌐 Browser Cache",
            GhostKind::CoreDump => "💥 Crash Dump",
            GhostKind::SystemSnapshot => "🔒 Snapshot",
        }
    }

    pub fn badge(&self) -> &'static str {
        match self {
            GhostKind::None => "",
            GhostKind::DockerOverlay
            | GhostKind::DockerVolume
            | GhostKind::DockerContainer
            | GhostKind::DockerBuildkit
            | GhostKind::DockerUser => "🐳 DOCKER",
            GhostKind::PodmanUser => "🦭 PODMAN",
            GhostKind::BuildCache => "👻 CACHE",
            GhostKind::PackageCache => "📦 PKG",
            GhostKind::DeletedOpen => "👻 GHOST",
            GhostKind::Trash => "🗑️ TRASH",
            GhostKind::LogFiles => "📜 LOGS",
            GhostKind::Flatpak => "📦 FLATPAK",
            GhostKind::SnapPackage => "📦 SNAP",
            GhostKind::DependencyTree => "📦 DEPS",
            GhostKind::GamingCompat => "🎮 GAME",
            GhostKind::AiModel => "🤖 AI",
            GhostKind::VmOrIso => "💿 VM/ISO",
            GhostKind::BrowserCache => "🌐 BROWSER",
            GhostKind::CoreDump => "💥 CRASH",
            GhostKind::SystemSnapshot => "🔒 SNAPSHOT",
        }
    }

    /// Compact badge embedded inside the `Name` column on narrow layouts so
    /// filenames remain readable beside the lock marker.
    pub fn narrow_badge(&self) -> &'static str {
        match self {
            GhostKind::SystemSnapshot => "🔒 SNAP",
            _ => self.badge(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[allow(dead_code)]
pub enum DeleteSafety {
    Safe,    // 🟢 Safe to remove, transient/ephemeral/cache
    Recheck, // 🟡 Recheck/reproducible with cost (deps, models, isos)
    #[default]
    UserData, // ⚪ User personal files or source code
    System,  // 🔴 Critical system directory/file - deletion blocked or dangerous
}

#[allow(dead_code)]
impl DeleteSafety {
    pub fn glyph(&self) -> &'static str {
        match self {
            DeleteSafety::Safe => "🟢",
            DeleteSafety::Recheck => "🟡",
            DeleteSafety::UserData => "⚪",
            DeleteSafety::System => "🔴",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            DeleteSafety::Safe => "Safe to Remove",
            DeleteSafety::Recheck => "Caution / Reproducible",
            DeleteSafety::UserData => "User Data",
            DeleteSafety::System => "System Protected",
        }
    }

    pub fn badge(&self) -> &'static str {
        match self {
            DeleteSafety::Safe => "SAFE",
            DeleteSafety::Recheck => "RECHECK",
            DeleteSafety::UserData => "USER",
            DeleteSafety::System => "SYSTEM",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            DeleteSafety::Safe => "Temporary cache, trash, or build artifact — safe to delete; automatically recreated if needed.",
            DeleteSafety::Recheck => "Dependency tree, downloaded model, or VM disk — safe to purge, but requires network or time to restore.",
            DeleteSafety::UserData => "Personal file, source code, or configuration — permanent loss if deleted.",
            DeleteSafety::System => "Critical operating system directory or binary — deletion is blocked to prevent breaking your OS.",
        }
    }

    pub fn is_safe(&self) -> bool {
        matches!(self, DeleteSafety::Safe)
    }

    pub fn is_system(&self) -> bool {
        matches!(self, DeleteSafety::System)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct FileEntry {
    pub name: String,
    #[serde(serialize_with = "lossy_path")]
    pub path: PathBuf,
    pub size: u64,             // Apparent file size in bytes
    pub disk_usage: u64,       // Allocated disk space (blocks * 512)
    pub reclaimable: u64,      // Conservative blocks freed; excludes all multiply-linked files
    pub items_count: usize,    // Total recursive items count
    pub safe_reclaimable: u64, // Precomputed recursive safe reclaimable bytes
    pub safe_items: usize,     // Precomputed recursive safe items count
    pub is_dir: bool,
    pub is_symlink: bool,
    pub dev: u64,
    pub ino: u64,
    pub ghost_kind: GhostKind,
    pub delete_safety: DeleteSafety,
    pub has_err: bool, // e.g. permission denied
    /// True when every visible entry beneath this node was scanned and counted.
    /// Depth caps, mount boundaries, inode aliases and read errors leave the
    /// totals a lower bound; `--exclude` and virtual filesystems are omitted
    /// from the tree by design and do not count as truncation. Defaults to
    /// false so a snapshot without the field never claims a complete total;
    /// format-1 snapshots are rejected before import.
    #[serde(default)]
    pub is_complete: bool,
    /// True when this node's own listing was cut short (read_dir/getdents
    /// failure), as opposed to an incomplete child. Incremental recalc uses
    /// it to keep the node partial after its children are repaired. Not
    /// serialized: `is_complete` is the exported aggregate and imported
    /// snapshots are browse-only.
    #[serde(skip)]
    pub own_incomplete: bool,
    /// Last modification time as unix seconds; 0 means unknown. Drives the
    /// age heatmap, age sorting, and the stale-only filter. Defaults to 0 so
    /// pre-mtime version-1 snapshots still deserialize (their trees simply
    /// show no age badges until rescanned).
    #[serde(default)]
    pub mtime_secs: i64,
    /// The entry's own inode mtime, before directory aggregation. Directories
    /// report the newest content in `mtime_secs`, but incremental updates
    /// must reseed from this value so the aggregate can also move older.
    /// Defaults to 0 like `mtime_secs` for pre-mtime snapshots.
    #[serde(default)]
    pub own_mtime_secs: i64,
    pub children: Vec<FileEntry>,
}

/// Explorer age-heatmap tier for one mtime, evaluated against `now_secs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeTier {
    Hot,
    Active,
    Warm,
    Cold,
    Unknown,
}

const DAY_SECS: i64 = 86400;

/// Current wall-clock time as non-negative seconds since the Unix epoch.
pub fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Earliest Unix timestamp strictly after `now_secs` at which `age_tier` or
/// stale filtering for `mtime_secs` changes, or `None` once `Cold` / `Unknown`.
pub fn next_age_tier_transition(mtime_secs: i64, now_secs: i64) -> Option<i64> {
    if mtime_secs <= 0 {
        return None;
    }
    let threshold = match now_secs.saturating_sub(mtime_secs) {
        age if age < 7 * DAY_SECS => 7 * DAY_SECS,
        age if age < 30 * DAY_SECS => 30 * DAY_SECS,
        age if age < 180 * DAY_SECS => 180 * DAY_SECS,
        _ => return None,
    };
    mtime_secs.checked_add(threshold)
}

/// Tier boundaries only; rendering maps tiers to glyphs and colors.
pub fn age_tier(mtime_secs: i64, now_secs: i64) -> AgeTier {
    if mtime_secs <= 0 {
        return AgeTier::Unknown;
    }
    match now_secs.saturating_sub(mtime_secs) {
        age if age < 7 * DAY_SECS => AgeTier::Hot,
        age if age < 30 * DAY_SECS => AgeTier::Active,
        age if age < 180 * DAY_SECS => AgeTier::Warm,
        _ => AgeTier::Cold,
    }
}

/// Compact explorer glyph per tier; unknown mtimes show nothing rather than
/// a misleading Cold badge.
pub fn age_glyph(tier: AgeTier) -> &'static str {
    match tier {
        AgeTier::Hot => "🔥",
        AgeTier::Active => "⚡",
        AgeTier::Warm => "💤",
        AgeTier::Cold => "🧊",
        AgeTier::Unknown => "",
    }
}

impl FileEntry {
    #[allow(clippy::too_many_arguments)]
    pub fn new_file(
        name: String,
        path: PathBuf,
        size: u64,
        disk_usage: u64,
        is_symlink: bool,
        dev: u64,
        ino: u64,
        ghost_kind: GhostKind,
        delete_safety: DeleteSafety,
    ) -> Self {
        let (safe_reclaimable, safe_items) = if delete_safety == DeleteSafety::Safe {
            (disk_usage, 1)
        } else {
            (0, 0)
        };
        Self {
            name,
            path,
            size,
            disk_usage,
            reclaimable: disk_usage,
            items_count: 1,
            safe_reclaimable,
            safe_items,
            is_dir: false,
            is_symlink,
            dev,
            ino,
            ghost_kind,
            delete_safety,
            has_err: false,
            is_complete: true,
            own_incomplete: false,
            mtime_secs: 0,
            own_mtime_secs: 0,
            children: Vec::new(),
        }
    }

    pub fn new_dir(
        name: String,
        path: PathBuf,
        dev: u64,
        ino: u64,
        ghost_kind: GhostKind,
        delete_safety: DeleteSafety,
    ) -> Self {
        Self {
            name,
            path,
            size: 0,
            disk_usage: 0,
            reclaimable: 0,
            items_count: 1,
            safe_reclaimable: 0,
            safe_items: 0,
            is_dir: true,
            is_symlink: false,
            dev,
            ino,
            ghost_kind,
            delete_safety,
            has_err: false,
            is_complete: true,
            own_incomplete: false,
            mtime_secs: 0,
            own_mtime_secs: 0,
            children: Vec::new(),
        }
    }

    pub fn display_size(&self, apparent: bool) -> u64 {
        if apparent {
            self.size
        } else {
            self.disk_usage
        }
    }

    #[inline]
    pub fn safe_reclaimable_bytes(&self) -> u64 {
        if self.delete_safety == DeleteSafety::Safe {
            self.reclaimable
        } else {
            self.safe_reclaimable
        }
    }

    #[inline]
    pub fn safe_items_count(&self) -> usize {
        if self.delete_safety == DeleteSafety::Safe && self.is_dir {
            1
        } else {
            self.safe_items
        }
    }
}

/// Versioned `--export` envelope. Bump on breaking tree-shape changes;
/// `--import`/`diff` reject unknown versions. Version 2 adds `is_complete`.
pub const EXPORT_FORMAT_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportEnvelope {
    pub format_version: u32,
    pub tool_version: String,
    pub root: FileEntry,
}

impl ExportEnvelope {
    pub fn wrap(root: FileEntry) -> Self {
        Self {
            format_version: EXPORT_FORMAT_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            root,
        }
    }

    /// Reject exports from an unknown format before importing.
    pub fn check_format_version(&self) -> std::io::Result<()> {
        if self.format_version != EXPORT_FORMAT_VERSION {
            return Err(std::io::Error::other(format!(
                "Unsupported export format version {} (this tool reads {})",
                self.format_version, EXPORT_FORMAT_VERSION
            )));
        }
        Ok(())
    }
}

pub fn format_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;
    const TIB: u64 = GIB * 1024;

    if bytes >= TIB {
        format!("{:.2} TiB", bytes as f64 / TIB as f64)
    } else if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{} B", bytes)
    }
}

pub fn format_count_short(count: usize) -> String {
    if count >= 1_000_000_000 {
        format!("{:.1}B", count as f64 / 1_000_000_000.0)
    } else if count >= 1_000_000 {
        format!("{:.1}M", count as f64 / 1_000_000.0)
    } else if count >= 1_000 {
        format!("{:.1}k", count as f64 / 1_000.0)
    } else {
        format!("{}", count)
    }
}

pub fn format_count(count: usize) -> String {
    let s = format_count_short(count);
    if count == 1 {
        format!("{} item", s)
    } else {
        format!("{} items", s)
    }
}

/// Truncates string from the end to fit within `max_width` terminal columns,
/// appending "..." if truncated. Never splits a grapheme cluster.
/// Uses binary search over grapheme boundaries (`O(n log g)` without inner
/// heap allocations) while measuring full prefix widths for exact multi-codepoint
/// sequence sizing (audit M17).
pub fn truncate_end_by_width(s: &str, max_width: usize) -> String {
    if s.width() <= max_width {
        return s.to_string();
    }
    let marker = if max_width > 3 { "..." } else { "" };
    let budget = max_width - marker.len();
    let ends: Vec<usize> = s.grapheme_indices(true).map(|(i, g)| i + g.len()).collect();
    let fit_count = ends.partition_point(|&end| s[..end].width() <= budget);
    let end = fit_count.checked_sub(1).map_or(0, |idx| ends[idx]);
    format!("{}{}", &s[..end], marker)
}

/// Truncates string from the beginning to fit within `max_width` terminal columns,
/// prepending "..." if truncated. Never splits a grapheme cluster.
pub fn truncate_start_by_width(s: &str, max_width: usize) -> String {
    if s.width() <= max_width {
        return s.to_string();
    }
    let marker = if max_width > 3 { "..." } else { "" };
    let budget = max_width - marker.len();
    let starts: Vec<usize> = s.grapheme_indices(true).map(|(i, _)| i).collect();
    let pos = starts.partition_point(|&start| s[start..].width() > budget);
    let start = starts.get(pos).copied().unwrap_or(s.len());
    format!("{}{}", marker, &s[start..])
}

/// Renders C0 control characters (including ESC, the terminal-escape injection
/// vector) as visible control pictures, so a crafted file, directory or
/// process name cannot rewrite the screen or title through render boundaries
/// (audit M1). DEL becomes the symbol-for-delete picture. Char-level on
/// purpose: bytes 0x80–0x9f are UTF-8 continuation bytes of legitimate
/// characters, and C1 code points carried in valid UTF-8 are two bytes the
/// terminal cannot misread as escape leads, so they pass through untouched.
/// Display-only: scan, export and snapshot data stay raw.
pub fn sanitize_control_chars(text: &str) -> std::borrow::Cow<'_, str> {
    let needs_sanitizing = text.chars().any(|c| c < '\u{20}' || c == '\u{7f}');
    if !needs_sanitizing {
        return std::borrow::Cow::Borrowed(text);
    }
    std::borrow::Cow::Owned(
        text.chars()
            .map(|c| match c {
                '\u{7f}' => '\u{2421}',
                c if c < '\u{20}' => char::from_u32(0x2400 + c as u32).unwrap_or('\u{fffd}'),
                _ => c,
            })
            .collect(),
    )
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[test]
    fn legacy_snapshot_without_mtime_parses() {
        let entry = FileEntry::new_file(
            "f".to_string(),
            PathBuf::from("/f"),
            10,
            10,
            false,
            1,
            100,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        let mut v = serde_json::to_value(&entry).unwrap();
        v.as_object_mut().unwrap().remove("mtime_secs");
        let back: FileEntry = serde_json::from_value(v).unwrap();
        assert_eq!(back.mtime_secs, 0);
    }

    #[test]
    fn snapshot_without_completeness_parses_as_incomplete() {
        let entry = FileEntry::new_file(
            "f".to_string(),
            PathBuf::from("/f"),
            10,
            10,
            false,
            1,
            100,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        let mut v = serde_json::to_value(&entry).unwrap();
        v.as_object_mut().unwrap().remove("is_complete");
        let back: FileEntry = serde_json::from_value(v).unwrap();
        assert!(!back.is_complete);
    }

    #[test]
    fn version_one_envelope_reports_the_version_error() {
        let entry = FileEntry::new_file(
            "f".to_string(),
            PathBuf::from("/f"),
            10,
            10,
            false,
            1,
            100,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        let mut v = serde_json::to_value(ExportEnvelope::wrap(entry)).unwrap();
        v["format_version"] = serde_json::json!(1);
        fn strip_completeness(value: &mut serde_json::Value) {
            match value {
                serde_json::Value::Object(map) => {
                    map.remove("is_complete");
                    for child in map.values_mut() {
                        strip_completeness(child);
                    }
                }
                serde_json::Value::Array(items) => {
                    for child in items {
                        strip_completeness(child);
                    }
                }
                _ => {}
            }
        }
        strip_completeness(&mut v);
        // Missing fields deserialize conservatively, so the version guard is
        // what rejects the old snapshot, with its precise message.
        let envelope: ExportEnvelope = serde_json::from_value(v).unwrap();
        assert!(!envelope.root.is_complete);
        let error = envelope.check_format_version().unwrap_err();
        assert!(error
            .to_string()
            .contains("Unsupported export format version 1"));
    }

    #[test]
    fn every_kind_reports_labels() {
        let kinds = [
            GhostKind::None,
            GhostKind::DockerOverlay,
            GhostKind::DockerVolume,
            GhostKind::DockerContainer,
            GhostKind::DockerBuildkit,
            GhostKind::DockerUser,
            GhostKind::PodmanUser,
            GhostKind::BuildCache,
            GhostKind::PackageCache,
            GhostKind::DeletedOpen,
            GhostKind::Trash,
            GhostKind::LogFiles,
            GhostKind::Flatpak,
            GhostKind::SnapPackage,
            GhostKind::DependencyTree,
            GhostKind::GamingCompat,
            GhostKind::AiModel,
            GhostKind::VmOrIso,
            GhostKind::BrowserCache,
            GhostKind::CoreDump,
            GhostKind::SystemSnapshot,
        ];
        for kind in kinds {
            let _ = kind.label();
            let _ = kind.badge();
            let _ = kind.narrow_badge();
            let _ = kind.is_ghost();
            let _ = kind.is_docker();
        }
        assert!(!GhostKind::None.is_ghost());
        assert!(GhostKind::DockerOverlay.is_docker());
        assert!(!GhostKind::Trash.is_docker());
        assert_ne!(
            GhostKind::SnapPackage.badge(),
            GhostKind::SystemSnapshot.badge()
        );
        assert_eq!(GhostKind::SystemSnapshot.narrow_badge(), "🔒 SNAP");
        assert_eq!(GhostKind::Trash.narrow_badge(), GhostKind::Trash.badge());
    }

    #[test]
    fn every_safety_tier_reports() {
        let tiers = [
            DeleteSafety::Safe,
            DeleteSafety::Recheck,
            DeleteSafety::UserData,
            DeleteSafety::System,
        ];
        for tier in tiers {
            assert!(!tier.glyph().is_empty());
            assert!(!tier.label().is_empty());
            assert!(!tier.badge().is_empty());
            assert!(!tier.description().is_empty());
        }
        assert!(DeleteSafety::Safe.is_safe());
        assert!(!DeleteSafety::UserData.is_safe());
        assert!(DeleteSafety::System.is_system());
        assert!(!DeleteSafety::Safe.is_system());
        assert_eq!(DeleteSafety::default(), DeleteSafety::UserData);
    }

    #[test]
    fn sizes_counts_and_constructors() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(512), "512 B");
        assert_eq!(format_size(2048), "2.0 KiB");
        assert_eq!(format_size(3 * 1024 * 1024), "3.0 MiB");
        assert_eq!(format_size(2 * 1024 * 1024 * 1024), "2.00 GiB");
        assert_eq!(format_size(5 * 1024 * 1024 * 1024 * 1024), "5.00 TiB");
        assert_eq!(format_count_short(999), "999");
        assert_eq!(format_count_short(1500), "1.5k");
        assert_eq!(format_count_short(2_500_000), "2.5M");
        assert_eq!(format_count_short(3_000_000_000), "3.0B");
        assert_eq!(format_count(1), "1 item");
        assert_eq!(format_count(5), "5 items");

        let file = FileEntry::new_file(
            "f".to_string(),
            PathBuf::from("/f"),
            10,
            4096,
            false,
            1,
            2,
            GhostKind::BuildCache,
            DeleteSafety::Safe,
        );
        assert_eq!(file.display_size(true), 10);
        assert_eq!(file.display_size(false), 4096);
        assert_eq!(file.safe_reclaimable_bytes(), 4096);
        assert_eq!(file.safe_items_count(), 1);

        let user = FileEntry::new_file(
            "u".to_string(),
            PathBuf::from("/u"),
            10,
            4096,
            false,
            1,
            3,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        assert_eq!(user.safe_reclaimable_bytes(), 0);
        assert_eq!(user.safe_items_count(), 0);

        let dir = FileEntry::new_dir(
            "d".to_string(),
            PathBuf::from("/d"),
            1,
            4,
            GhostKind::None,
            DeleteSafety::Safe,
        );
        assert!(dir.is_dir && !dir.is_symlink);
        assert_eq!(dir.safe_reclaimable_bytes(), 0);
        assert_eq!(dir.safe_items_count(), 1);
    }

    #[test]
    fn truncation_edges() {
        assert_eq!(truncate_end_by_width("", 5), "");
        assert_eq!(truncate_end_by_width("abc", 5), "abc");
        assert_eq!(truncate_end_by_width("abcdef", 4), "a...");
        assert_eq!(truncate_end_by_width("abcdef", 3), "abc");
        assert_eq!(truncate_end_by_width("abcdef", 0), "");
        assert_eq!(truncate_start_by_width("", 5), "");
        assert_eq!(truncate_start_by_width("abc", 5), "abc");
        assert_eq!(truncate_start_by_width("abcdef", 4), "...f");
        assert_eq!(truncate_start_by_width("abcdef", 3), "def");
        // Grapheme clusters never split (markers only apply past width 3).
        assert_eq!(truncate_end_by_width("xe\u{301}yz", 2), "xe\u{301}");
        assert_eq!(truncate_end_by_width("xye\u{301}zzz", 5), "xy...");
        assert_eq!(truncate_start_by_width("xye\u{301}", 2), "ye\u{301}");
        assert_eq!(truncate_start_by_width("zzzzye\u{301}", 5), "...ye\u{301}");
        // When even a single grapheme + "..." exceeds max_width, only "..." fits.
        assert_eq!(truncate_end_by_width("😀😀😀", 4), "...");
        assert_eq!(truncate_start_by_width("😀😀😀", 4), "...");
    }

    #[test]
    fn age_tier_boundaries_and_glyphs() {
        const DAY: i64 = 86400;
        let now = 1_000_000_000;
        assert_eq!(age_tier(now, now), AgeTier::Hot);
        assert_eq!(age_tier(now - 6 * DAY, now), AgeTier::Hot);
        assert_eq!(age_tier(now - 7 * DAY, now), AgeTier::Active);
        assert_eq!(age_tier(now - 29 * DAY, now), AgeTier::Active);
        assert_eq!(age_tier(now - 30 * DAY, now), AgeTier::Warm);
        assert_eq!(age_tier(now - 179 * DAY, now), AgeTier::Warm);
        assert_eq!(age_tier(now - 180 * DAY, now), AgeTier::Cold);
        assert_eq!(age_tier(now - 400 * DAY, now), AgeTier::Cold);
        assert_eq!(age_tier(0, now), AgeTier::Unknown);
        assert_eq!(age_tier(-100, now), AgeTier::Unknown);
        assert_eq!(age_glyph(AgeTier::Hot), "🔥");
        assert_eq!(age_glyph(AgeTier::Active), "⚡");
        assert_eq!(age_glyph(AgeTier::Warm), "💤");
        assert_eq!(age_glyph(AgeTier::Cold), "🧊");
        assert_eq!(age_glyph(AgeTier::Unknown), "");

        assert_eq!(next_age_tier_transition(0, now), None);
        assert_eq!(next_age_tier_transition(-10, now), None);
        assert_eq!(next_age_tier_transition(now, now), Some(now + 7 * DAY));
        assert_eq!(
            next_age_tier_transition(now - 7 * DAY, now),
            Some(now + 23 * DAY)
        );
        assert_eq!(
            next_age_tier_transition(now - 30 * DAY, now),
            Some(now + 150 * DAY)
        );
        assert_eq!(next_age_tier_transition(now - 180 * DAY, now), None);
        assert_eq!(next_age_tier_transition(i64::MAX, i64::MAX), None);
        assert!(unix_now_secs() >= 0);
    }

    /// Audit M1: control characters render as pictures so a crafted name
    /// cannot inject terminal escape sequences; legitimate multibyte
    /// characters survive untouched, and clean strings stay borrowed.
    #[test]
    fn control_chars_render_as_pictures_and_multibyte_survives() {
        // Clean text is borrowed unchanged.
        match sanitize_control_chars("héllo wörld") {
            std::borrow::Cow::Borrowed(text) => assert_eq!(text, "héllo wörld"),
            std::borrow::Cow::Owned(_) => panic!("clean text must not allocate"),
        }
        // The ESC-injection vector becomes a visible picture.
        let sanitized = sanitize_control_chars("evil\u{1b}]0;pwned\u{7}");
        assert_eq!(sanitized, "evil\u{241b}]0;pwned\u{2407}");
        assert!(!sanitized.contains('\u{1b}'));
        // Newlines, tabs, carriage returns and DEL are all defused.
        assert_eq!(
            sanitize_control_chars("a\nb\tc\rd\u{7f}"),
            "a\u{240a}b\u{2409}c\u{240d}d\u{2421}"
        );
        // C1 code points and multibyte characters pass through byte-safely.
        assert_eq!(sanitize_control_chars("résumé\u{85}"), "résumé\u{85}");
    }
}

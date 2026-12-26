use serde::{
    de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor},
    Deserialize, Serialize, Serializer,
};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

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

/// Compact entry filename storing valid UTF-8 inline as a `Box<str>` and
/// preserving raw OS bytes out-of-line only for non-UTF-8 filenames. Keeps
/// `size_of::<EntryName>() == 16` (`size_of::<FileEntry>() == 128`) while
/// making live filesystem operations lossless on non-UTF-8 paths.
#[derive(Debug, Clone, Eq)]
pub enum EntryName {
    Utf8(Box<str>),
    NonUtf8(Box<(Box<str>, Box<[u8]>)>),
}

impl EntryName {
    pub fn from_os_str(raw: &OsStr) -> Self {
        let bytes = raw.as_encoded_bytes();
        match std::str::from_utf8(bytes) {
            Ok(s) => Self::Utf8(Box::from(s)),
            Err(_) => Self::NonUtf8(Box::new((
                Box::from(raw.to_string_lossy().as_ref()),
                Box::from(bytes),
            ))),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Utf8(s) => s,
            Self::NonUtf8(pair) => &pair.0,
        }
    }

    pub fn as_os_bytes(&self) -> &[u8] {
        match self {
            Self::Utf8(s) => s.as_bytes(),
            Self::NonUtf8(pair) => &pair.1,
        }
    }

    pub fn as_os_str(&self) -> &OsStr {
        OsStr::from_bytes(self.as_os_bytes())
    }
}

impl Deref for EntryName {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for EntryName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<OsStr> for EntryName {
    fn as_ref(&self) -> &OsStr {
        self.as_os_str()
    }
}

impl fmt::Display for EntryName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq for EntryName {
    fn eq(&self, other: &Self) -> bool {
        self.as_os_bytes() == other.as_os_bytes()
    }
}

impl Hash for EntryName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_os_bytes().hash(state);
    }
}

impl PartialEq<str> for EntryName {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for EntryName {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialOrd for EntryName {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for EntryName {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str()
            .cmp(other.as_str())
            .then_with(|| self.as_os_bytes().cmp(other.as_os_bytes()))
    }
}

impl From<&str> for EntryName {
    fn from(s: &str) -> Self {
        Self::Utf8(Box::from(s))
    }
}

impl From<String> for EntryName {
    fn from(s: String) -> Self {
        Self::Utf8(s.into_boxed_str())
    }
}

impl From<&OsStr> for EntryName {
    fn from(s: &OsStr) -> Self {
        Self::from_os_str(s)
    }
}

impl From<OsString> for EntryName {
    fn from(s: OsString) -> Self {
        Self::from_os_str(s.as_os_str())
    }
}

impl Serialize for EntryName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for EntryName {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::from)
    }
}

const RULE_RECHECK: u8 = 1 << 3;
const CONTAINS_RECHECK: u8 = 1 << 4;
const SCAN_OWN_INCOMPLETE: u8 = 1 << 0;
const SCAN_OWN_HAS_EXCLUDED: u8 = 1 << 1;
const SCAN_HAS_EXCLUDED_DESCENDANT: u8 = 1 << 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct FileEntry {
    pub name: EntryName,
    pub size: u64,             // Apparent file size in bytes
    pub disk_usage: u64,       // Allocated disk space (blocks * 512)
    pub reclaimable: u64,      // Conservative blocks freed; excludes all multiply-linked files
    pub items_count: usize,    // Total recursive items count
    pub safe_reclaimable: u64, // Precomputed recursive safe reclaimable bytes
    pub safe_items: usize,     // Precomputed recursive safe items count
    pub is_dir: bool,
    pub is_symlink: bool,
    /// File kind for leaf reports. Older snapshots cannot distinguish regular
    /// files from sockets, devices and FIFOs without touching the live path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) is_regular: Option<bool>,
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
    /// Packed non-serialized scan metadata (keeps `FileEntry` at 128 bytes):
    /// - `SCAN_OWN_INCOMPLETE`: this node's own listing was cut short
    ///   (read_dir/getdents failure), as opposed to an incomplete child.
    ///   Incremental recalc keeps the node partial after children are repaired.
    /// - `SCAN_OWN_HAS_EXCLUDED`: a direct child was skipped by `--exclude`.
    /// - `SCAN_HAS_EXCLUDED_DESCENDANT`: this node or any descendant had a
    ///   child skipped by `--exclude`. Whole-directory cleanup planners descend
    ///   instead of emitting this directory as one target.
    #[serde(skip)]
    scan_flags: u8,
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
        name: impl Into<EntryName>,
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
            name: name.into(),
            size,
            disk_usage,
            reclaimable: disk_usage,
            items_count: 1,
            safe_reclaimable,
            safe_items,
            is_dir: false,
            is_symlink,
            is_regular: Some(!is_symlink),
            dev,
            ino,
            ghost_kind,
            delete_safety,
            has_err: false,
            is_complete: true,
            scan_flags: 0,
            mtime_secs: 0,
            own_mtime_secs: 0,
            children: Vec::new(),
        }
    }

    pub fn new_dir(
        name: impl Into<EntryName>,
        dev: u64,
        ino: u64,
        ghost_kind: GhostKind,
        delete_safety: DeleteSafety,
    ) -> Self {
        Self {
            name: name.into(),
            size: 0,
            disk_usage: 0,
            reclaimable: 0,
            items_count: 1,
            safe_reclaimable: 0,
            safe_items: 0,
            is_dir: true,
            is_symlink: false,
            is_regular: None,
            dev,
            ino,
            ghost_kind,
            delete_safety,
            has_err: false,
            is_complete: true,
            scan_flags: 0,
            mtime_secs: 0,
            own_mtime_secs: 0,
            children: Vec::new(),
        }
    }

    #[inline]
    pub fn own_incomplete(&self) -> bool {
        self.scan_flags & SCAN_OWN_INCOMPLETE != 0
    }

    #[inline]
    pub fn set_own_incomplete(&mut self, value: bool) {
        self.set_scan_flag(SCAN_OWN_INCOMPLETE, value);
    }

    #[inline]
    pub fn own_has_excluded(&self) -> bool {
        self.scan_flags & SCAN_OWN_HAS_EXCLUDED != 0
    }

    #[inline]
    pub fn set_own_has_excluded(&mut self, value: bool) {
        self.set_scan_flag(SCAN_OWN_HAS_EXCLUDED, value);
    }

    #[inline]
    pub fn has_excluded_descendant(&self) -> bool {
        self.scan_flags & SCAN_HAS_EXCLUDED_DESCENDANT != 0
    }

    #[inline]
    pub fn set_has_excluded_descendant(&mut self, value: bool) {
        self.set_scan_flag(SCAN_HAS_EXCLUDED_DESCENDANT, value);
    }

    #[inline]
    pub(crate) fn restrict_cleanup(&mut self) {
        self.set_scan_flag(RULE_RECHECK, true);
    }

    pub(crate) fn rule_recheck(&self) -> bool {
        self.scan_flags & RULE_RECHECK != 0
    }

    pub(crate) fn contains_recheck(&self) -> bool {
        self.scan_flags & CONTAINS_RECHECK != 0
    }

    pub(crate) fn refresh_rule_flags(&mut self) {
        self.set_scan_flag(
            CONTAINS_RECHECK,
            self.children
                .iter()
                .any(|c| c.rule_recheck() || c.contains_recheck()),
        );
    }

    /// Shared by full rule application and incremental ancestor recomputation.
    pub(crate) fn update_safe_totals(&mut self, child_bytes: u64, child_items: usize) {
        (self.safe_reclaimable, self.safe_items) = if self.rule_recheck() {
            (0, 0)
        } else if self.delete_safety == DeleteSafety::Safe && !self.contains_recheck() {
            (self.reclaimable, 1)
        } else {
            (child_bytes, child_items)
        };
    }

    fn set_scan_flag(&mut self, mask: u8, value: bool) {
        if value {
            self.scan_flags |= mask;
        } else {
            self.scan_flags &= !mask;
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
        if self.delete_safety == DeleteSafety::Safe && !self.contains_recheck() {
            self.reclaimable
        } else {
            self.safe_reclaimable
        }
    }

    #[inline]
    pub fn safe_items_count(&self) -> usize {
        if self.delete_safety == DeleteSafety::Safe && self.is_dir && !self.contains_recheck() {
            1
        } else {
            self.safe_items
        }
    }
}

/// Completed directory tree anchored at its canonical root path.
#[derive(Debug, Clone)]
pub struct ScannedTree {
    pub root_path: PathBuf,
    pub root: FileEntry,
}

/// Reusable path buffer for tree walks without per-node `PathBuf` allocations.
#[derive(Clone)]
pub(crate) struct PathCursor {
    bytes: Vec<u8>,
}

impl PathCursor {
    pub(crate) fn new(root: &Path) -> Self {
        let raw = root.as_os_str().as_encoded_bytes();
        let mut bytes = Vec::with_capacity(raw.len() + 256);
        bytes.extend_from_slice(raw);
        Self { bytes }
    }

    #[inline]
    pub(crate) fn as_path(&self) -> &Path {
        Path::new(OsStr::from_bytes(&self.bytes))
    }

    #[inline]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn push_bytes(&mut self, segment: &[u8]) -> usize {
        let saved = self.bytes.len();
        if !self.bytes.is_empty() && !self.bytes.ends_with(b"/") {
            self.bytes.push(b'/');
        }
        self.bytes.extend_from_slice(segment);
        saved
    }

    #[inline]
    pub(crate) fn push_entry_name(&mut self, name: &EntryName) -> usize {
        self.push_bytes(name.as_os_bytes())
    }

    #[inline]
    pub(crate) fn pop_to(&mut self, saved: usize) {
        self.bytes.truncate(saved);
    }

    pub(crate) fn matches_joined(parent: &[u8], segment: &[u8], actual: &[u8]) -> bool {
        let sep = usize::from(!parent.is_empty() && !parent.ends_with(b"/"));
        actual.len() == parent.len() + sep + segment.len()
            && actual.starts_with(parent)
            && (sep == 0 || actual[parent.len()] == b'/')
            && actual[parent.len() + sep..] == *segment
    }
}

/// Versioned `--export` envelope. Bump on breaking tree-shape changes;
/// `--import`/`diff` reject unknown versions. Version 2 adds `is_complete`.
/// In memory only `root_path` is stored alongside `FileEntry`; v2 JSON still
/// emits and validates `"path"` on every node by reconstructing ancestry.
pub const EXPORT_FORMAT_VERSION: u32 = 2;

#[derive(Debug, Clone)]
pub struct ExportEnvelope {
    pub format_version: u32,
    pub tool_version: String,
    pub root_path: PathBuf,
    pub root: FileEntry,
}

impl ExportEnvelope {
    pub fn wrap(root_path: impl Into<PathBuf>, root: FileEntry) -> Self {
        Self {
            format_version: EXPORT_FORMAT_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            root_path: root_path.into(),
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

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
pub(crate) enum EnvelopeField {
    FormatVersion,
    ToolVersion,
    Root,
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
pub(crate) enum NodeField {
    Name,
    Path,
    Size,
    DiskUsage,
    Reclaimable,
    ItemsCount,
    SafeReclaimable,
    SafeItems,
    IsDir,
    IsSymlink,
    IsRegular,
    Dev,
    Ino,
    GhostKind,
    DeleteSafety,
    HasErr,
    IsComplete,
    MtimeSecs,
    OwnMtimeSecs,
    Children,
    #[serde(other)]
    Other,
}

pub(crate) const ENV_FORMAT_VERSION: u32 = 1 << 0;
pub(crate) const ENV_TOOL_VERSION: u32 = 1 << 1;
pub(crate) const ENV_ROOT: u32 = 1 << 2;

pub(crate) const REQUIRED_ENV_FIELDS: &[(u32, &str)] = &[
    (ENV_FORMAT_VERSION, "format_version"),
    (ENV_TOOL_VERSION, "tool_version"),
    (ENV_ROOT, "root"),
];

pub(crate) const NODE_NAME: u32 = 1 << 0;
pub(crate) const NODE_PATH: u32 = 1 << 1;
pub(crate) const NODE_SIZE: u32 = 1 << 2;
pub(crate) const NODE_DISK_USAGE: u32 = 1 << 3;
pub(crate) const NODE_RECLAIMABLE: u32 = 1 << 4;
pub(crate) const NODE_ITEMS_COUNT: u32 = 1 << 5;
pub(crate) const NODE_SAFE_RECLAIMABLE: u32 = 1 << 6;
pub(crate) const NODE_SAFE_ITEMS: u32 = 1 << 7;
pub(crate) const NODE_IS_DIR: u32 = 1 << 8;
pub(crate) const NODE_IS_SYMLINK: u32 = 1 << 9;
pub(crate) const NODE_DEV: u32 = 1 << 10;
pub(crate) const NODE_INO: u32 = 1 << 11;
pub(crate) const NODE_GHOST_KIND: u32 = 1 << 12;
pub(crate) const NODE_DELETE_SAFETY: u32 = 1 << 13;
pub(crate) const NODE_HAS_ERR: u32 = 1 << 14;
pub(crate) const NODE_CHILDREN: u32 = 1 << 15;
pub(crate) const NODE_IS_COMPLETE: u32 = 1 << 16;
pub(crate) const NODE_MTIME_SECS: u32 = 1 << 17;
pub(crate) const NODE_OWN_MTIME_SECS: u32 = 1 << 18;
pub(crate) const NODE_IS_REGULAR: u32 = 1 << 19;

pub(crate) const REQUIRED_NODE_FIELDS: &[(u32, &str)] = &[
    (NODE_NAME, "name"),
    (NODE_PATH, "path"),
    (NODE_SIZE, "size"),
    (NODE_DISK_USAGE, "disk_usage"),
    (NODE_RECLAIMABLE, "reclaimable"),
    (NODE_ITEMS_COUNT, "items_count"),
    (NODE_SAFE_RECLAIMABLE, "safe_reclaimable"),
    (NODE_SAFE_ITEMS, "safe_items"),
    (NODE_IS_DIR, "is_dir"),
    (NODE_IS_SYMLINK, "is_symlink"),
    (NODE_DEV, "dev"),
    (NODE_INO, "ino"),
    (NODE_GHOST_KIND, "ghost_kind"),
    (NODE_DELETE_SAFETY, "delete_safety"),
    (NODE_HAS_ERR, "has_err"),
    (NODE_CHILDREN, "children"),
];

pub(crate) fn mark_field<E: de::Error>(
    seen: &mut u32,
    bit: u32,
    name: &'static str,
) -> Result<(), E> {
    if (*seen & bit) != 0 {
        return Err(E::duplicate_field(name));
    }
    *seen |= bit;
    Ok(())
}

pub(crate) fn require_fields<E: de::Error>(
    seen: u32,
    required: &[(u32, &'static str)],
) -> Result<(), E> {
    for &(bit, name) in required {
        if (seen & bit) == 0 {
            return Err(E::missing_field(name));
        }
    }
    Ok(())
}

struct ExportNode<'a> {
    path: &'a Path,
    entry: &'a FileEntry,
}

struct ExportChildren<'a> {
    parent_path: &'a Path,
    children: &'a [FileEntry],
}

impl Serialize for ExportChildren<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        if self.children.is_empty() {
            return serializer.serialize_seq(Some(0))?.end();
        }
        let mut seq = serializer.serialize_seq(Some(self.children.len()))?;
        let mut cursor = PathCursor::new(self.parent_path);
        for child in self.children {
            let saved = cursor.push_entry_name(&child.name);
            let path = cursor.as_path();
            let node = ExportNode { path, entry: child };
            seq.serialize_element(&node)?;
            cursor.pop_to(saved);
        }
        seq.end()
    }
}

impl Serialize for ExportNode<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let lossy = self.path.to_string_lossy();
        let fields = 19 + usize::from(self.entry.is_regular.is_some());
        let mut st = serializer.serialize_struct("FileEntry", fields)?;
        st.serialize_field("name", &self.entry.name)?;
        st.serialize_field("path", lossy.as_ref())?;
        st.serialize_field("size", &self.entry.size)?;
        st.serialize_field("disk_usage", &self.entry.disk_usage)?;
        st.serialize_field("reclaimable", &self.entry.reclaimable)?;
        st.serialize_field("items_count", &self.entry.items_count)?;
        st.serialize_field("safe_reclaimable", &self.entry.safe_reclaimable)?;
        st.serialize_field("safe_items", &self.entry.safe_items)?;
        st.serialize_field("is_dir", &self.entry.is_dir)?;
        st.serialize_field("is_symlink", &self.entry.is_symlink)?;
        if let Some(regular) = self.entry.is_regular {
            st.serialize_field("is_regular", &regular)?;
        }
        st.serialize_field("dev", &self.entry.dev)?;
        st.serialize_field("ino", &self.entry.ino)?;
        st.serialize_field("ghost_kind", &self.entry.ghost_kind)?;
        st.serialize_field("delete_safety", &self.entry.delete_safety)?;
        st.serialize_field("has_err", &self.entry.has_err)?;
        st.serialize_field("is_complete", &self.entry.is_complete)?;
        st.serialize_field("mtime_secs", &self.entry.mtime_secs)?;
        st.serialize_field("own_mtime_secs", &self.entry.own_mtime_secs)?;
        st.serialize_field(
            "children",
            &ExportChildren {
                parent_path: self.path,
                children: &self.entry.children,
            },
        )?;
        st.end()
    }
}

impl Serialize for ExportEnvelope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("ExportEnvelope", 3)?;
        st.serialize_field("format_version", &self.format_version)?;
        st.serialize_field("tool_version", &self.tool_version)?;
        st.serialize_field(
            "root",
            &ExportNode {
                path: &self.root_path,
                entry: &self.root,
            },
        )?;
        st.end()
    }
}

pub(crate) fn validate_child_name<E: de::Error>(name: &str) -> Result<(), E> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(E::custom(format!("Invalid child entry name {name:?}")));
    }
    Ok(())
}

pub(crate) fn path_mismatch_error<E: de::Error>() -> E {
    E::custom("Snapshot child path does not match parent/name")
}

pub(crate) fn check_child_path<E: de::Error>(
    parent: &[u8],
    segment: &[u8],
    actual: &[u8],
) -> Result<(), E> {
    if !PathCursor::matches_joined(parent, segment, actual) {
        return Err(path_mismatch_error());
    }
    Ok(())
}

fn verify_deferred_paths<E: de::Error>(
    children: &[FileEntry],
    cursor: &mut PathCursor,
    paths: &mut std::vec::IntoIter<Box<str>>,
) -> Result<(), E> {
    for child in children {
        let saved = cursor.push_entry_name(&child.name);
        if let Some(actual) = paths.next() {
            if cursor.as_bytes() != actual.as_bytes() {
                return Err(path_mismatch_error());
            }
        }
        verify_deferred_paths(&child.children, cursor, paths)?;
        cursor.pop_to(saved);
    }
    Ok(())
}

struct ChildPathSeed<'a>(&'a [u8], &'a [u8]);

impl<'de> DeserializeSeed<'de> for ChildPathSeed<'_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for ChildPathSeed<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a path string")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
        check_child_path(self.0, self.1, value.as_bytes())
    }
}

struct ExportChildrenSeed<'a>(&'a mut PathCursor, Option<&'a mut Vec<Box<str>>>);

impl<'de> DeserializeSeed<'de> for ExportChildrenSeed<'_> {
    type Value = Vec<FileEntry>;

    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Vec<FileEntry>, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for ExportChildrenSeed<'_> {
    type Value = Vec<FileEntry>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a sequence of FileEntry objects")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<FileEntry>, A::Error> {
        let ExportChildrenSeed(cursor, mut deferred) = self;
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(entry) =
            seq.next_element_seed(ExportNodeSeed(None, cursor, deferred.as_deref_mut()))?
        {
            out.push(entry);
        }
        Ok(out)
    }
}

struct ExportNodeSeed<'a>(
    Option<&'a mut Option<PathBuf>>,
    &'a mut PathCursor,
    Option<&'a mut Vec<Box<str>>>,
);

impl<'de> DeserializeSeed<'de> for ExportNodeSeed<'_> {
    type Value = FileEntry;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<FileEntry, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ExportNodeSeed<'_> {
    type Value = FileEntry;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a FileEntry object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<FileEntry, A::Error> {
        let ExportNodeSeed(mut root_slot, cursor, mut deferred) = self;
        let my_deferred_idx = deferred.as_deref_mut().map(|buf| {
            buf.push(Box::from(""));
            buf.len() - 1
        });
        let mut own_deferred: Option<Vec<Box<str>>> = None;
        let mut seen = 0u32;
        let mut name: Option<EntryName> = None;
        let mut deferred_path: Option<String> = None;
        let mut size = None;
        let mut disk_usage = None;
        let mut reclaimable = None;
        let mut items_count = None;
        let mut safe_reclaimable = None;
        let mut safe_items = None;
        let mut is_dir = None;
        let mut is_symlink = None;
        let mut is_regular = None;
        let mut dev = None;
        let mut ino = None;
        let mut ghost_kind = None;
        let mut delete_safety = None;
        let mut has_err = None;
        let mut is_complete = None;
        let mut mtime_secs = None;
        let mut own_mtime_secs = None;
        let mut children = None;

        while let Some(key) = map.next_key::<NodeField>()? {
            match key {
                NodeField::Name => {
                    mark_field(&mut seen, NODE_NAME, "name")?;
                    let raw: String = map.next_value()?;
                    if root_slot.is_none() {
                        validate_child_name(&raw)?;
                    }
                    let parsed = EntryName::from(raw);
                    if let Some(actual) = deferred_path.take() {
                        check_child_path(
                            cursor.as_bytes(),
                            parsed.as_os_bytes(),
                            actual.as_bytes(),
                        )?;
                    }
                    name = Some(parsed);
                }
                NodeField::Path => {
                    mark_field(&mut seen, NODE_PATH, "path")?;
                    if let Some(ref mut slot) = root_slot {
                        **slot = Some(map.next_value()?);
                    } else if let Some(idx) = my_deferred_idx {
                        let actual: String = map.next_value()?;
                        deferred.as_deref_mut().unwrap()[idx] = actual.into_boxed_str();
                    } else if let Some(ref n) = name {
                        let seed = ChildPathSeed(cursor.as_bytes(), n.as_os_bytes());
                        map.next_value_seed(seed)?;
                    } else {
                        deferred_path = Some(map.next_value()?);
                    }
                }
                NodeField::Size => {
                    mark_field(&mut seen, NODE_SIZE, "size")?;
                    size = Some(map.next_value()?);
                }
                NodeField::DiskUsage => {
                    mark_field(&mut seen, NODE_DISK_USAGE, "disk_usage")?;
                    disk_usage = Some(map.next_value()?);
                }
                NodeField::Reclaimable => {
                    mark_field(&mut seen, NODE_RECLAIMABLE, "reclaimable")?;
                    reclaimable = Some(map.next_value()?);
                }
                NodeField::ItemsCount => {
                    mark_field(&mut seen, NODE_ITEMS_COUNT, "items_count")?;
                    items_count = Some(map.next_value()?);
                }
                NodeField::SafeReclaimable => {
                    mark_field(&mut seen, NODE_SAFE_RECLAIMABLE, "safe_reclaimable")?;
                    safe_reclaimable = Some(map.next_value()?);
                }
                NodeField::SafeItems => {
                    mark_field(&mut seen, NODE_SAFE_ITEMS, "safe_items")?;
                    safe_items = Some(map.next_value()?);
                }
                NodeField::IsDir => {
                    mark_field(&mut seen, NODE_IS_DIR, "is_dir")?;
                    is_dir = Some(map.next_value()?);
                }
                NodeField::IsSymlink => {
                    mark_field(&mut seen, NODE_IS_SYMLINK, "is_symlink")?;
                    is_symlink = Some(map.next_value()?);
                }
                NodeField::IsRegular => {
                    mark_field(&mut seen, NODE_IS_REGULAR, "is_regular")?;
                    is_regular = Some(map.next_value()?);
                }
                NodeField::Dev => {
                    mark_field(&mut seen, NODE_DEV, "dev")?;
                    dev = Some(map.next_value()?);
                }
                NodeField::Ino => {
                    mark_field(&mut seen, NODE_INO, "ino")?;
                    ino = Some(map.next_value()?);
                }
                NodeField::GhostKind => {
                    mark_field(&mut seen, NODE_GHOST_KIND, "ghost_kind")?;
                    ghost_kind = Some(map.next_value()?);
                }
                NodeField::DeleteSafety => {
                    mark_field(&mut seen, NODE_DELETE_SAFETY, "delete_safety")?;
                    delete_safety = Some(map.next_value()?);
                }
                NodeField::HasErr => {
                    mark_field(&mut seen, NODE_HAS_ERR, "has_err")?;
                    has_err = Some(map.next_value()?);
                }
                NodeField::IsComplete => {
                    mark_field(&mut seen, NODE_IS_COMPLETE, "is_complete")?;
                    is_complete = Some(map.next_value()?);
                }
                NodeField::MtimeSecs => {
                    mark_field(&mut seen, NODE_MTIME_SECS, "mtime_secs")?;
                    mtime_secs = Some(map.next_value()?);
                }
                NodeField::OwnMtimeSecs => {
                    mark_field(&mut seen, NODE_OWN_MTIME_SECS, "own_mtime_secs")?;
                    own_mtime_secs = Some(map.next_value()?);
                }
                NodeField::Children => {
                    mark_field(&mut seen, NODE_CHILDREN, "children")?;
                    if let Some(buf) = deferred.as_deref_mut() {
                        children =
                            Some(map.next_value_seed(ExportChildrenSeed(cursor, Some(buf)))?);
                    } else {
                        let saved = if let Some(ref slot) = root_slot {
                            slot.as_ref()
                                .map(|rp| cursor.push_bytes(rp.as_os_str().as_encoded_bytes()))
                        } else {
                            name.as_ref().map(|n| cursor.push_entry_name(n))
                        };
                        if let Some(mark) = saved {
                            let parsed = map.next_value_seed(ExportChildrenSeed(cursor, None));
                            cursor.pop_to(mark);
                            children = Some(parsed?);
                        } else {
                            let mut buf = Vec::new();
                            let seed = ExportChildrenSeed(cursor, Some(&mut buf));
                            children = Some(map.next_value_seed(seed)?);
                            own_deferred = Some(buf);
                        }
                    }
                }
                NodeField::Other => {
                    let _: IgnoredAny = map.next_value()?;
                }
            }
        }
        require_fields(seen, REQUIRED_NODE_FIELDS)?;
        let children = children.unwrap();
        if let Some(buf) = own_deferred {
            let saved = if let Some(Some(ref root_path)) = root_slot.as_deref() {
                cursor.push_bytes(root_path.as_os_str().as_encoded_bytes())
            } else {
                cursor.push_entry_name(name.as_ref().unwrap())
            };
            let check = verify_deferred_paths(&children, cursor, &mut buf.into_iter());
            cursor.pop_to(saved);
            check?;
        }
        let mut entry = FileEntry::new_dir(
            name.unwrap(),
            dev.unwrap(),
            ino.unwrap(),
            ghost_kind.unwrap(),
            delete_safety.unwrap(),
        );
        entry.size = size.unwrap();
        entry.disk_usage = disk_usage.unwrap();
        entry.reclaimable = reclaimable.unwrap();
        entry.items_count = items_count.unwrap();
        entry.safe_reclaimable = safe_reclaimable.unwrap();
        entry.safe_items = safe_items.unwrap();
        entry.is_dir = is_dir.unwrap();
        entry.is_symlink = is_symlink.unwrap();
        entry.is_regular = is_regular;
        entry.has_err = has_err.unwrap();
        entry.is_complete = is_complete.unwrap_or(false);
        entry.mtime_secs = mtime_secs.unwrap_or(0);
        entry.own_mtime_secs = own_mtime_secs.unwrap_or(0);
        entry.children = children;
        Ok(entry)
    }
}

struct ExportEnvelopeVisitor;

impl<'de> Visitor<'de> for ExportEnvelopeVisitor {
    type Value = ExportEnvelope;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an ExportEnvelope object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ExportEnvelope, A::Error> {
        let mut seen = 0u32;
        let mut format_version = None;
        let mut tool_version = None;
        let mut root_path: Option<PathBuf> = None;
        let mut root: Option<FileEntry> = None;
        let mut cursor = PathCursor::new(Path::new(""));
        while let Some(key) = map.next_key::<EnvelopeField>()? {
            match key {
                EnvelopeField::FormatVersion => {
                    mark_field(&mut seen, ENV_FORMAT_VERSION, "format_version")?;
                    format_version = Some(map.next_value()?);
                }
                EnvelopeField::ToolVersion => {
                    mark_field(&mut seen, ENV_TOOL_VERSION, "tool_version")?;
                    tool_version = Some(map.next_value()?);
                }
                EnvelopeField::Root => {
                    mark_field(&mut seen, ENV_ROOT, "root")?;
                    let seed = ExportNodeSeed(Some(&mut root_path), &mut cursor, None);
                    root = Some(map.next_value_seed(seed)?);
                }
                EnvelopeField::Other => {
                    let _: IgnoredAny = map.next_value()?;
                }
            }
        }
        require_fields(seen, REQUIRED_ENV_FIELDS)?;
        Ok(ExportEnvelope {
            format_version: format_version.unwrap(),
            tool_version: tool_version.unwrap(),
            root_path: root_path.unwrap(),
            root: root.unwrap(),
        })
    }
}

impl<'de> Deserialize<'de> for ExportEnvelope {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(ExportEnvelopeVisitor)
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
        let mut dir = FileEntry::new_dir(
            "root".to_string(),
            1,
            1,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        dir.children.push(FileEntry::new_file(
            "f".to_string(),
            10,
            10,
            false,
            1,
            100,
            GhostKind::None,
            DeleteSafety::UserData,
        ));
        let mut v = serde_json::to_value(ExportEnvelope::wrap("/r", dir)).unwrap();
        assert_eq!(v["root"]["path"], "/r");
        assert_eq!(v["root"]["children"][0]["path"], "/r/f");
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
        assert_eq!(envelope.root_path, PathBuf::from("/r"));
        assert!(!envelope.root.is_complete);
        let error = envelope.check_format_version().unwrap_err();
        assert!(error
            .to_string()
            .contains("Unsupported export format version 1"));
    }

    #[test]
    fn file_entry_omits_path_and_reconstructs_root_and_nested_paths() {
        use std::collections::HashSet;
        use std::ffi::{OsStr, OsString};
        use std::os::unix::ffi::OsStrExt;

        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<EntryName>(), 16);
            assert_eq!(std::mem::size_of::<FileEntry>(), 128);
        }

        // Lossless non-UTF-8 vs UTF-8 EntryName handling and ordering.
        let raw_ff = OsStr::from_bytes(b"bad\xff");
        let raw_fe = OsStr::from_bytes(b"bad\xfe");
        let raw_utf = OsStr::from_bytes("bad\u{FFFD}".as_bytes());
        let name_ff = EntryName::from(raw_ff);
        let name_fe = EntryName::from(OsString::from(raw_fe));
        let name_utf = EntryName::from(raw_utf);
        assert_eq!(name_ff.as_os_bytes(), b"bad\xff");
        assert_eq!(name_fe.as_os_str(), raw_fe);
        assert_eq!(name_ff.as_str(), "bad\u{FFFD}");
        assert_eq!(AsRef::<str>::as_ref(&name_ff), "bad\u{FFFD}");
        assert_eq!(AsRef::<OsStr>::as_ref(&name_ff), raw_ff);
        assert_eq!(format!("{name_ff}"), "bad\u{FFFD}");
        assert!(name_ff == *"bad\u{FFFD}");
        assert!(name_ff == "bad\u{FFFD}");
        assert_ne!(name_ff, name_fe);
        assert_ne!(name_ff, name_utf);
        assert!(name_fe < name_ff);
        assert!(name_utf <= name_fe || name_fe < name_utf);
        let mut set = HashSet::new();
        set.insert(name_ff.clone());
        set.insert(name_fe.clone());
        set.insert(name_utf);
        assert_eq!(set.len(), 3);

        let mut root_cursor = PathCursor::new(Path::new("/"));
        let saved = root_cursor.push_bytes(b"etc");
        assert_eq!(root_cursor.as_path(), Path::new("/etc"));
        root_cursor.pop_to(saved);
        assert_eq!(root_cursor.as_path(), Path::new("/"));

        let mut empty_cursor = PathCursor::new(Path::new(""));
        let saved = empty_cursor.push_bytes(b"rel");
        assert_eq!(empty_cursor.as_path(), Path::new("rel"));
        empty_cursor.pop_to(saved);
        assert_eq!(empty_cursor.as_path(), Path::new(""));

        let mut dir = FileEntry::new_dir(
            "/".to_string(),
            1,
            1,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        dir.children.push(FileEntry::new_file(
            name_ff,
            10,
            10,
            false,
            1,
            2,
            GhostKind::None,
            DeleteSafety::UserData,
        ));
        let json = serde_json::to_vec(&ExportEnvelope::wrap("/", dir)).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(parsed["root"]["path"], "/");
        assert_eq!(parsed["root"]["children"][0]["path"], "/bad\u{FFFD}");
        let back: ExportEnvelope = serde_json::from_slice(&json).unwrap();
        assert_eq!(back.root_path, PathBuf::from("/"));
        assert_eq!(back.root.children.len(), 1);

        let mut with_extras = parsed;
        with_extras["future_envelope_field"] = serde_json::json!({"ok": true});
        with_extras["root"]["future_node_field"] = serde_json::json!([1, 2]);
        let roundtrip: ExportEnvelope = serde_json::from_value(with_extras).unwrap();
        assert_eq!(roundtrip.root_path, PathBuf::from("/"));
        assert_eq!(roundtrip.root.children.len(), 1);

        // Reordered keys ("path" before "name", "children" before "name", and root "children" before "path").
        let child_template = |name: &str, path: &str| {
            format!(
                r#"{{"path":{path:?},"name":{name:?},"size":1,"disk_usage":1,"reclaimable":1,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":false,"is_symlink":false,"dev":1,"ino":2,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"children":[]}}"#
            )
        };
        let reordered_ok = format!(
            r#"{{"format_version":2,"tool_version":"0.1.1","root":{{"name":"r","path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"children":[{{"children":[{}],"path":"/r/sub","name":"sub","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":3,"ghost_kind":"None","delete_safety":"UserData","has_err":false}},{}]}}}}"#,
            child_template("leaf", "/r/sub/leaf"),
            child_template("f", "/r/f")
        );
        let parsed_reordered: ExportEnvelope = serde_json::from_str(&reordered_ok).unwrap();
        assert_eq!(parsed_reordered.root.children.len(), 2);

        let root_children_first = format!(
            r#"{{"format_version":2,"tool_version":"0.1.1","root":{{"name":"r","children":[{{"name":"sub","children":[{}],"path":"/r/sub","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":3,"ghost_kind":"None","delete_safety":"UserData","has_err":false}}],"path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false}}}}"#,
            child_template("leaf", "/r/sub/leaf")
        );
        let parsed_rcf: ExportEnvelope = serde_json::from_str(&root_children_first).unwrap();
        assert_eq!(parsed_rcf.root.children.len(), 1);

        // Reject invalid child names, mismatched child paths (including key-reordered subtrees),
        // and non-string child paths.
        let bad_type = r#"{"format_version":2,"tool_version":"0.1.1","root":{"name":"r","path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"children":[{"name":"f","path":123,"size":1,"disk_usage":1,"reclaimable":1,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":false,"is_symlink":false,"dev":1,"ino":2,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"children":[]}]}}"#.to_string();
        for bad_json in [
            format!(
                r#"{{"format_version":2,"tool_version":"0.1.1","root":{{"name":"r","path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"children":[{}]}}}}"#,
                child_template("../escape", "/r/../escape")
            ),
            format!(
                r#"{{"format_version":2,"tool_version":"0.1.1","root":{{"name":"r","path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"children":[{}]}}}}"#,
                child_template("/etc/passwd", "/etc/passwd")
            ),
            format!(
                r#"{{"format_version":2,"tool_version":"0.1.1","root":{{"name":"r","path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"children":[{}]}}}}"#,
                child_template("f", "/wrong/f")
            ),
            format!(
                r#"{{"format_version":2,"tool_version":"0.1.1","root":{{"name":"r","children":[{}],"path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false}}}}"#,
                child_template("f", "/wrong/f")
            ),
            format!(
                r#"{{"format_version":2,"tool_version":"0.1.1","root":{{"name":"r","path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"children":[{{"children":[{}],"path":"/r/sub","name":"sub","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":3,"ghost_kind":"None","delete_safety":"UserData","has_err":false}}]}}}}"#,
                child_template("leaf", "/wrong/leaf")
            ),
            r#"{"format_version":2,"tool_version":"0.1.1","root":{"name":"r","path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"children":[{"name":"f","path":"/wrong/f","size":1,"disk_usage":1,"reclaimable":1,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":false,"is_symlink":false,"dev":1,"ino":2,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"children":[]}]}}"#.to_string(),
            bad_type,
        ] {
            assert!(
                serde_json::from_str::<ExportEnvelope>(&bad_json).is_err(),
                "expected rejection for {bad_json}"
            );
        }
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

        let dir = FileEntry::new_dir("d".to_string(), 1, 4, GhostKind::None, DeleteSafety::Safe);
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

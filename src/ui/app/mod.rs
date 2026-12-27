use crate::fs::entry::{DeleteSafety, FileEntry};
use crate::fs::mount_info::{
    preview_metadata, query_fs_info, DetailedItemInfo, FsMountInfo, PreviewMetadata,
};
use crate::fs::scanner::ScannerOptions;
use crate::ghost::{
    fetch_docker_disk_info, scan_deleted_open_files, DeletedOpenFile, DockerDiskInfo,
};
use crate::ops::TargetIdentities;
use std::cell::{Cell, RefCell};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

mod actions;
mod janitor;
mod navigation;
mod selection;

#[cfg(test)]
mod behavior_tests;
#[cfg(test)]
mod reconciliation_tests;
#[cfg(test)]
mod state_tests;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveView {
    Filesystem,
    GhostInspector,
    TopFiles,
    Janitor,
    HelpModal,
    ConfirmModal,
    ItemInfoModal,
    BtrfsModal,
    TypesModal,
    TrashModal,
    DupesModal,
}

/// Snapshot shown inside the opt-in `b` / `B` Btrfs modal. Populated lazily
/// on a background thread so startup and normal scans pay zero cost.
#[derive(Debug, Clone)]
pub struct BtrfsSummary {
    pub holders: Result<Vec<crate::fs::btrfs::BtrfsSnapshotHolder>, String>,
    pub target: PathBuf,
    pub loading: bool,
    pub note: Option<String>,
    pub qgroups: Option<Result<crate::fs::btrfs::QgroupReport, String>>,
    pub extents: Option<Result<crate::fs::btrfs::ExtentReport, String>>,
}

impl BtrfsSummary {
    pub fn loading(target: PathBuf) -> Self {
        Self {
            holders: Ok(Vec::new()),
            target,
            loading: true,
            note: None,
            qgroups: None,
            extents: None,
        }
    }

    pub fn from_results(
        target: PathBuf,
        qgroups: Result<crate::fs::btrfs::QgroupReport, String>,
        extents: Result<crate::fs::btrfs::ExtentReport, String>,
    ) -> Self {
        Self {
            holders: Ok(Vec::new()),
            target,
            loading: false,
            note: None,
            qgroups: Some(qgroups),
            extents: Some(extents),
        }
    }
}

#[cfg(not(tarpaulin_include))]
fn spawn_btrfs_query(
    target: PathBuf,
    seq: u64,
    tx: crossbeam_channel::Sender<(u64, BtrfsSummary)>,
    in_flight: Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        struct ResetInFlight(Arc<AtomicBool>);
        impl Drop for ResetInFlight {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _guard = ResetInFlight(in_flight);
        let qgroups = crate::fs::btrfs::query_btrfs_qgroups(&target).map_err(|e| e.to_string());
        let extents = crate::fs::btrfs::query_btrfs_extents(&target).map_err(|e| e.to_string());
        let holders = crate::fs::btrfs::snapshot_holders(&target, qgroups.as_ref().ok())
            .map_err(|e| e.to_string());
        let mut summary = BtrfsSummary::from_results(target, qgroups, extents);
        summary.holders = holders;
        let _ = tx.send((seq, summary));
    });
}

/// Leaderboard size; the ranking heap never holds more entries.
const TOP_FILES_LIMIT: usize = 50;

/// One ranked row of the Top-50 leaderboard. Snapshot data for display; the
/// destructive actions re-verify the live target before touching disk.
#[derive(Debug, Clone)]
pub struct TopFile {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    pub disk_usage: u64,
    pub safety: DeleteSafety,
}

/// Scope of the Janitor view: the current directory or the whole scan tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JanitorScope {
    Current,
    Global,
}

/// One toggleable janitor row. A directory unit covers its whole subtree;
/// grouped loose files share their parent row but only trash the listed files.
#[derive(Debug, Clone)]
pub struct JanitorItem {
    pub display: String,
    pub targets: Vec<PathBuf>,
    pub size: u64,
    /// Trash contents cannot be trashed again; only permanent delete applies.
    pub trash_only_delete: bool,
    pub selected: bool,
}

#[derive(Debug, Clone)]
pub struct JanitorCategory {
    pub title: &'static str,
    pub items: Vec<JanitorItem>,
    pub expanded: bool,
    /// Sum of item sizes, computed at build so rendering never re-sums.
    pub total: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GhostFilterMode {
    ShowAll,
    HideGhost,
    GhostOnly,
}

impl GhostFilterMode {
    pub fn next(&self) -> Self {
        match self {
            GhostFilterMode::ShowAll => GhostFilterMode::HideGhost,
            GhostFilterMode::HideGhost => GhostFilterMode::GhostOnly,
            GhostFilterMode::GhostOnly => GhostFilterMode::ShowAll,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            GhostFilterMode::ShowAll => "All Files",
            GhostFilterMode::HideGhost => "Ghost Files Hidden",
            GhostFilterMode::GhostOnly => "Ghost Files ONLY",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortMode {
    BySizeDesc,
    BySizeAsc,
    ByName,
    ByItems,
    ByAgeDesc,
    ByAgeAsc,
}

impl SortMode {
    pub fn next(&self) -> Self {
        match self {
            SortMode::BySizeDesc => SortMode::BySizeAsc,
            SortMode::BySizeAsc => SortMode::ByName,
            SortMode::ByName => SortMode::ByItems,
            SortMode::ByItems => SortMode::ByAgeDesc,
            SortMode::ByAgeDesc => SortMode::ByAgeAsc,
            SortMode::ByAgeAsc => SortMode::BySizeDesc,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            SortMode::BySizeDesc => "Size (desc)",
            SortMode::BySizeAsc => "Size (asc)",
            SortMode::ByName => "Name",
            SortMode::ByItems => "Item Count",
            SortMode::ByAgeDesc => "Age (oldest)",
            SortMode::ByAgeAsc => "Age (newest)",
        }
    }
}

/// Builds the status line for a trash action.
///
/// Pure so the degraded-destination and partial-failure wordings are testable
/// without performing a real move.
fn trash_status_message(
    moved: usize,
    failed: usize,
    first_failure: Option<&str>,
    warning: Option<&str>,
) -> String {
    // A note can belong to moves that *did* succeed, so a batch that also has
    // failures must still report it; otherwise a degraded destination is hidden
    // for exactly the runs the user is most likely to inspect.
    let note = match warning {
        Some(note) => format!(" — {note}"),
        None => String::new(),
    };
    if failed > 0 {
        let reason = first_failure.unwrap_or("unknown error");
        return format!("Moved {moved} to wastebin, {failed} failed: {reason}{note}");
    }
    format!("✔ Moved {moved} items to Wastebin{note}")
}

#[derive(Debug)]
pub enum ConfirmAction {
    MoveToTrash,
    PermanentDelete,
    DockerPrune,
    KillProcess {
        pid: u32,
        name: String,
        start_time: u64,
        /// Pinned handle to the confirmed instance. Signals go through it, so
        /// PID reuse cannot redirect them. `None` only on kernels predating
        /// pidfd (below the app's 5.6 floor): execution refuses without one.
        pidfd: Option<rustix::fd::OwnedFd>,
    },
}

mod tracked_root {
    use std::ops::Deref;

    use crate::fs::FileEntry;

    /// Read-only wrapper around the root `FileEntry` that forces mutations
    /// through `&mut App` accessors so derived UI caches stay coherent.
    #[derive(Debug, Clone)]
    pub struct TrackedRoot(std::sync::Arc<FileEntry>);

    impl TrackedRoot {
        pub(super) fn new(entry: FileEntry) -> Self {
            Self(std::sync::Arc::new(entry))
        }

        pub(super) fn as_mut(&mut self, tree_epoch: &mut u64) -> &mut FileEntry {
            *tree_epoch = tree_epoch.wrapping_add(1);
            std::sync::Arc::make_mut(&mut self.0)
        }
    }

    impl Deref for TrackedRoot {
        type Target = FileEntry;

        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }
}

pub(crate) struct ActiveClipboardAttempt {
    pub(crate) child: Option<std::process::Child>,
    pub(crate) stop_writer: Arc<AtomicBool>,
    pub(crate) write_ok: bool,
}

#[derive(Default)]
pub(crate) struct ClipboardGateState {
    pub(crate) seq: u64,
    pub(crate) active: Option<ActiveClipboardAttempt>,
}

pub(crate) type ClipboardGate = Arc<std::sync::Mutex<ClipboardGateState>>;

pub(crate) struct ClipboardJobHandle {
    pub(crate) seq: u64,
    pub(crate) tx: crossbeam_channel::Sender<(u64, String)>,
    pub(crate) cancel: Arc<AtomicBool>,
    pub(crate) gate: ClipboardGate,
}

pub use tracked_root::TrackedRoot;

pub struct App {
    pub root_path: PathBuf,
    canonical_root_path: PathBuf,
    pub root_entry: TrackedRoot,
    /// Scan flags in effect; refreshes reuse them so CLI options persist.
    pub scan_options: ScannerOptions,
    pub path_stack: Vec<usize>, // Index stack navigating into child directories
    pub selected_paths: HashSet<PathBuf>,
    selected_identities: TargetIdentities,
    action_identities: TargetIdentities,
    pub active_view: ActiveView,
    pub previous_view: ActiveView,
    pub ghost_filter: GhostFilterMode,
    pub sort_mode: SortMode,
    pub apparent_size: bool,
    pub cursor_index: usize,
    pub scroll_offset: Cell<usize>,
    pub search_query: String,
    pub is_searching: bool,
    pub status_message: Option<(String, std::time::Instant)>,
    status_seq: u64,
    pub pending_action: Option<ConfirmAction>,
    pub action_targets: Vec<PathBuf>,
    pub action_total_size: u64,
    /// Scroll offset for the multi-target list in the confirmation modal.
    pub confirm_list_offset: usize,
    /// Itemized Docker prune selection (audit H4), indexed like
    /// `prune_categories()`. Dangling images default on; the three
    /// unfiltered destructive categories must be opted into explicitly.
    pub docker_prune_selection: [bool; 4],
    /// Cursor inside the itemized Docker prune modal.
    pub docker_prune_cursor: usize,
    pub action_safety_blocked: bool,
    pub action_has_recheck: bool,
    pub action_has_system: bool,
    pub safe_only_filter: bool,
    pub stale_only_filter: bool,

    // Ghost Inspector data
    /// Whether the Docker and deleted-open data has been fetched yet. Startup
    /// only needs the filesystem view, so the queries that can block on a live
    /// daemon are deferred until the inspector is first opened. Explicit state
    /// (rather than a defaulted `DockerDiskInfo`) so "not fetched yet" cannot
    /// be rendered as "no Docker daemon".
    ghost_loaded: bool,
    pub docker_info: DockerDiskInfo,
    pub deleted_open_files: Vec<DeletedOpenFile>,
    pub hidden_hogs: Vec<crate::ghost::HiddenHogEntry>,
    pub(crate) hogs_rx: Option<crossbeam_channel::Receiver<Vec<crate::ghost::HiddenHogEntry>>>,
    pub ghost_tab_index: usize, // 0 = Docker, 1 = Deleted-Open Files, 2 = System Hogs
    pub ghost_cursor_index: usize,
    pub top_files: Vec<TopFile>,
    pub top_cursor: usize,
    pub janitor_cats: Vec<JanitorCategory>,
    pub janitor_cursor: usize,
    pub janitor_scope: JanitorScope,
    /// Selected-byte total, refreshed on rebuild/toggle so rendering is O(page).
    pub janitor_selected_bytes: u64,
    pub janitor_offset: Cell<usize>,
    pub ghost_docker_scroll_offset: Cell<usize>,
    pub ghost_deleted_scroll_offset: Cell<usize>,
    pub ghost_hogs_scroll_offset: Cell<usize>,

    // Global Filesystem and Detailed Item Info
    pub fs_info: Option<FsMountInfo>,
    pub item_info: Option<DetailedItemInfo>,
    pub btrfs_summary: Option<BtrfsSummary>,
    /// Btrfs subvolume boundaries (mount path -> subvolume name), loaded once
    /// from mountinfo. Empty on non-btrfs systems or unreadable mountinfo.
    pub btrfs_subvols: HashMap<PathBuf, String>,
    /// Show per-file CoW sharing in the item panel (`--cow` flag).
    pub cow: bool,
    /// Toggleable right-hand preview pane on wide terminals (`v` key, >= 110 cols).
    pub show_preview: bool,
    /// Scope for the `e` file-type breakdown modal (`false` = current dir, `true` = whole scan).
    pub types_scope_global: bool,
    /// Project inactivity threshold (days) for stale dev-artifact detection in Janitor.
    pub stale_days: u64,
    /// Custom `[[rules]]` loaded from `config.toml` (never downgrade `System`).
    pub config_rules: Vec<crate::config::CustomSafetyRule>,
    /// Entries loaded lazily for the `U` Trash Browser modal.
    trash_rx: Option<crossbeam_channel::Receiver<crate::ops::trash_restore::TrashListing>>,
    pub trash_incomplete: bool,
    pub trash_entries: Vec<crate::ops::TrashEntry>,
    pub trash_cursor: usize,
    pub trash_scroll: Cell<usize>,
    pub trash_confirm_delete: bool,
    /// Opt-in mouse capture (`--mouse` or `config.toml` `mouse = true`). Default off
    /// so terminal drag-to-select stays unmodified.
    pub mouse_enabled: bool,
    /// Tracked data-row region from the last filesystem render for accurate hit-testing.
    pub last_table_rect: Cell<ratatui::layout::Rect>,
    /// Tracks the previous left click `(row_idx, timestamp)` for double-click enter.
    pub last_click: Option<(usize, std::time::Instant)>,
    /// Opt-in duplicate file finder (`f` key) state; never runs at startup.
    pub dupes_report: Option<crate::ops::DuplicateReport>,
    pub dupes_loading: bool,
    pub dupes_cursor: usize,
    pub dupes_scroll: Cell<usize>,
    pub dupes_confirm_all: bool,
    pub dupes_min_bytes: u64,
    dupes_tx: crossbeam_channel::Sender<(u64, crate::ops::DuplicateReport)>,
    dupes_rx: crossbeam_channel::Receiver<(u64, crate::ops::DuplicateReport)>,
    dupes_seq: u64,
    dupes_epoch: u64,
    dupes_in_flight: Arc<AtomicBool>,
    dupes_cancel: Arc<AtomicBool>,
    pub dupes_progress: crate::ops::DuplicateProgress,
    dupes_latest: Arc<std::sync::Mutex<crate::ops::DuplicateProgress>>,
    /// Snapshot imported from `--import`: browse-only. Every destructive or
    /// rescanning path refuses with a status message instead of touching the
    /// live filesystem (remote dev/ino can never verify locally, and a
    /// remote PID table must never signal local processes).
    pub imported: bool,

    clipboard_tx: crossbeam_channel::Sender<(u64, String)>,
    clipboard_rx: crossbeam_channel::Receiver<(u64, String)>,
    clipboard_seq: u64,
    clipboard_status_seq: u64,
    clipboard_cancel: Option<Arc<AtomicBool>>,
    clipboard_gate: ClipboardGate,
    btrfs_tx: crossbeam_channel::Sender<(u64, BtrfsSummary)>,
    btrfs_rx: crossbeam_channel::Receiver<(u64, BtrfsSummary)>,
    btrfs_seq: u64,
    btrfs_in_flight: Arc<AtomicBool>,
    tree_epoch: u64,
    visible_cache: RefCell<Option<VisibleChildrenCache>>,
    selection_cache: RefCell<Option<SelectionSummaryCache>>,
    preview: RefCell<PreviewState>,
    types_cache: RefCell<Option<(TypesKey, Arc<crate::fs::ExtensionBreakdown>)>>,
}

#[derive(PartialEq, Eq)]
struct TypesKey {
    tree_epoch: u64,
    scope: Option<Vec<usize>>,
    apparent_size: bool,
    max_rows: usize,
}

#[derive(Clone, PartialEq, Eq)]
struct PreviewKey {
    path: PathBuf,
    cow: bool,
    tree_epoch: u64,
}

#[derive(Default)]
enum PreviewState {
    #[default]
    Idle,
    Loading(
        PreviewKey,
        crossbeam_channel::Receiver<Option<PreviewMetadata>>,
    ),
    Ready(PreviewKey, Option<PreviewMetadata>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VisibleCacheKey {
    dir_ptr: usize,
    children_ptr: usize,
    children_len: usize,
    dir_disk_usage: u64,
    dir_size: u64,
    dir_items_count: usize,
    dir_mtime_secs: i64,
    tree_epoch: u64,
    ghost_filter: GhostFilterMode,
    sort_mode: SortMode,
    apparent_size: bool,
    safe_only_filter: bool,
    stale_only_filter: bool,
    search_query: String,
}

#[derive(Debug, Clone)]
struct VisibleChildrenCache {
    key: VisibleCacheKey,
    stale_floor: Option<i64>,
    stale_ceil: Option<i64>,
    indices: Vec<usize>,
    #[cfg(test)]
    rebuilds: usize,
}

fn stale_validity_window(children: &[FileEntry], now_secs: i64) -> (Option<i64>, Option<i64>) {
    let mut floor: Option<i64> = None;
    let mut ceil: Option<i64> = None;
    for entry in children {
        if entry.mtime_secs <= 0 {
            continue;
        }
        if let Some(cutoff) = entry.mtime_secs.checked_add(180 * 86400) {
            if cutoff <= now_secs {
                floor = Some(floor.map_or(cutoff, |f| f.max(cutoff)));
            } else {
                ceil = Some(ceil.map_or(cutoff, |c| c.min(cutoff)));
            }
        }
    }
    (floor, ceil)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SelectionCacheKey {
    tree_epoch: u64,
    root_items_count: usize,
    root_disk_usage: u64,
    root_size: u64,
    apparent_size: bool,
    selected_len: usize,
    selected_fingerprint: u64,
}

#[derive(Debug, Clone)]
struct SelectionSummaryCache {
    key: SelectionCacheKey,
    total_size: u64,
    #[cfg(test)]
    rebuilds: usize,
}

fn hash_paths_fingerprint(paths: &HashSet<PathBuf>) -> u64 {
    let mut acc = 0u64;
    for path in paths {
        let mut h = DefaultHasher::new();
        path.hash(&mut h);
        acc = acc.wrapping_add(h.finish());
    }
    acc
}

impl App {
    pub fn new(root_path: impl Into<PathBuf>, root_entry: FileEntry) -> Self {
        let root_path = root_path.into();
        // Capture the canonical opening root once so later symlink replacement
        // on disk cannot redefine the subtree mount-boundary anchor.
        let canonical_root_path = root_path
            .canonicalize()
            .unwrap_or_else(|_| root_path.clone());
        // Startup deliberately does NOT query Docker or /proc: those are only
        // needed by the Ghost Inspector, and a wedged Docker daemon would
        // otherwise stall the first frame by up to its 4s read timeout (or
        // 14s wall clock). `ensure_ghost_loaded` fetches them on first open.
        let fs_info = query_fs_info(&root_path);
        let btrfs_subvols = std::fs::read("/proc/self/mountinfo")
            .map(|topology| crate::fs::scanner::parse_btrfs_subvolumes(&topology))
            .unwrap_or_default();
        let (clipboard_tx, clipboard_rx) = crossbeam_channel::unbounded();
        let (btrfs_tx, btrfs_rx) = crossbeam_channel::unbounded();
        let (dupes_tx, dupes_rx) = crossbeam_channel::unbounded();

        Self {
            root_path,
            canonical_root_path,
            root_entry: TrackedRoot::new(root_entry),
            scan_options: ScannerOptions::default(),
            path_stack: Vec::new(),
            selected_paths: HashSet::new(),
            selected_identities: TargetIdentities::new(),
            action_identities: TargetIdentities::new(),
            active_view: ActiveView::Filesystem,
            previous_view: ActiveView::Filesystem,
            ghost_filter: GhostFilterMode::ShowAll,
            sort_mode: SortMode::BySizeDesc,
            apparent_size: false,
            cursor_index: 0,
            scroll_offset: Cell::new(0),
            search_query: String::new(),
            is_searching: false,
            status_message: None,
            status_seq: 0,
            pending_action: None,
            action_targets: Vec::new(),
            action_total_size: 0,
            confirm_list_offset: 0,
            docker_prune_selection: [true, false, false, false],
            docker_prune_cursor: 0,
            action_safety_blocked: false,
            action_has_recheck: false,
            action_has_system: false,
            safe_only_filter: false,
            stale_only_filter: false,
            ghost_loaded: false,
            docker_info: DockerDiskInfo::default(),
            deleted_open_files: Vec::new(),
            hidden_hogs: Vec::new(),
            hogs_rx: None,
            ghost_tab_index: 0,
            ghost_cursor_index: 0,
            top_files: Vec::new(),
            top_cursor: 0,
            janitor_cats: Vec::new(),
            janitor_cursor: 0,
            janitor_scope: JanitorScope::Global,
            janitor_selected_bytes: 0,
            janitor_offset: Cell::new(0),
            ghost_docker_scroll_offset: Cell::new(0),
            ghost_deleted_scroll_offset: Cell::new(0),
            ghost_hogs_scroll_offset: Cell::new(0),
            fs_info,
            btrfs_subvols,
            cow: false,
            show_preview: false,
            types_scope_global: false,
            stale_days: crate::ops::DEFAULT_STALE_DAYS,
            config_rules: Vec::new(),
            trash_rx: None,
            trash_incomplete: false,
            trash_entries: Vec::new(),
            trash_cursor: 0,
            trash_scroll: Cell::new(0),
            trash_confirm_delete: false,
            mouse_enabled: false,
            last_table_rect: Cell::new(ratatui::layout::Rect::default()),
            last_click: None,
            dupes_report: None,
            dupes_loading: false,
            dupes_cursor: 0,
            dupes_scroll: Cell::new(0),
            dupes_confirm_all: false,
            dupes_min_bytes: crate::ops::DEFAULT_MIN_DUPE_BYTES,
            dupes_tx,
            dupes_rx,
            dupes_seq: 0,
            dupes_epoch: 0,
            dupes_in_flight: Arc::new(AtomicBool::new(false)),
            dupes_cancel: Arc::new(AtomicBool::new(false)),
            dupes_progress: Default::default(),
            dupes_latest: Default::default(),
            imported: false,
            item_info: None,
            btrfs_summary: None,
            clipboard_tx,
            clipboard_rx,
            clipboard_seq: 0,
            clipboard_status_seq: 0,
            clipboard_cancel: None,
            clipboard_gate: Arc::new(std::sync::Mutex::new(ClipboardGateState::default())),
            btrfs_tx,
            btrfs_rx,
            btrfs_seq: 0,
            btrfs_in_flight: Arc::new(AtomicBool::new(false)),
            tree_epoch: 0,
            visible_cache: RefCell::new(None),
            selection_cache: RefCell::new(None),
            preview: RefCell::default(),
            types_cache: RefCell::new(None),
        }
    }

    /// Toggle the opt-in wide-terminal preview pane (`v` key).
    pub fn toggle_preview(&mut self) {
        self.show_preview = !self.show_preview;
        if self.show_preview {
            self.set_status("Preview pane: ON (auto-hidden below 110 cols)");
        } else {
            // Retain an in-flight job so repeated toggles cannot launch more.
            if matches!(self.preview.get_mut(), PreviewState::Ready(..)) {
                *self.preview.get_mut() = PreviewState::Idle;
            }
            self.set_status("Preview pane: OFF");
        }
    }

    /// At most one lookup per App is in flight. A busy worker never queues
    /// intermediate cursor positions. Completion triggers a fresh draw, which
    /// only consumes a result for the exact path, tree revision and CoW mode.
    pub(crate) fn preview_file_info(&self, path: &Path) -> Result<PreviewMetadata, &'static str> {
        if self.imported {
            return Err("Snapshot (read-only)");
        }
        let mut state = self.preview.borrow_mut();
        let key = PreviewKey {
            path: path.to_path_buf(),
            cow: self.cow,
            tree_epoch: self.tree_epoch,
        };
        match &*state {
            PreviewState::Ready(saved, result) if *saved == key => {
                return result.clone().ok_or("Unavailable on disk");
            }
            PreviewState::Loading(..) => return Err("Loading metadata…"),
            _ => {}
        }
        let (tx, rx) = crossbeam_channel::bounded(1);
        let target = key.path.clone();
        let cow = key.cow;
        // If thread creation fails, dropping the sender produces the same
        // unavailable result as a vanished file, without blocking the UI.
        let _ = std::thread::Builder::new().spawn(move || {
            let _ = tx.send(preview_metadata(&target, cow));
        });
        *state = PreviewState::Loading(key, rx);
        Err("Loading metadata…")
    }

    pub fn poll_preview(&mut self) -> bool {
        let state = self.preview.get_mut();
        let PreviewState::Loading(key, rx) = state else {
            return false;
        };
        let result = match rx.try_recv() {
            Ok(info) => info,
            Err(crossbeam_channel::TryRecvError::Empty) => return false,
            Err(crossbeam_channel::TryRecvError::Disconnected) => None,
        };
        *state = if self.show_preview
            && !self.imported
            && self.tree_epoch == key.tree_epoch
            && self.cow == key.cow
        {
            PreviewState::Ready(key.clone(), result)
        } else {
            PreviewState::Idle
        };
        true
    }

    #[cfg(test)]
    pub(crate) fn seed_preview_file_info(&self, path: PathBuf, info: PreviewMetadata) {
        *self.preview.borrow_mut() = PreviewState::Ready(
            PreviewKey {
                path,
                cow: self.cow,
                tree_epoch: self.tree_epoch,
            },
            Some(info),
        );
    }

    /// Cancels any active background clipboard worker, terminates any in-flight
    /// clipboard child process under the gate, and issues a fresh
    /// job handle for the latest `y` press.
    pub(crate) fn begin_clipboard_job(&mut self) -> ClipboardJobHandle {
        if let Some(prev) = self.clipboard_cancel.take() {
            prev.store(true, Ordering::Release);
        }
        self.clipboard_seq = self.clipboard_seq.wrapping_add(1);
        let cancel = Arc::new(AtomicBool::new(false));
        self.clipboard_cancel = Some(Arc::clone(&cancel));
        let stale = {
            let mut gate = self.clipboard_gate.lock().expect("clipboard gate poisoned");
            gate.seq = self.clipboard_seq;
            gate.active.take()
        };
        if let Some(attempt) = stale {
            attempt.stop_writer.store(true, Ordering::Release);
            if let Some(mut child) = attempt.child {
                let _ = child.kill();
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
            }
        }
        ClipboardJobHandle {
            seq: self.clipboard_seq,
            tx: self.clipboard_tx.clone(),
            cancel,
            gate: Arc::clone(&self.clipboard_gate),
        }
    }

    pub(crate) fn apply_clipboard_start(&mut self, status: String) {
        self.set_status(status);
        self.clipboard_status_seq = self.status_seq;
    }

    /// Applies completed background clipboard status updates only when neither a
    /// newer copy job nor any other UI status message has superseded it.
    /// Returns `true` if a status message changed so the render loop can redraw.
    pub fn poll_clipboard(&mut self) -> bool {
        let mut updated = false;
        while let Ok((seq, message)) = self.clipboard_rx.try_recv() {
            if seq == self.clipboard_seq && self.status_seq == self.clipboard_status_seq {
                self.set_status(message);
                updated = true;
            }
        }
        updated
    }

    /// Resolve the directory target for the on-demand Btrfs summary modal.
    fn selected_btrfs_target(&self) -> PathBuf {
        let cur = self.current_path();
        self.visible_children()
            .get(self.cursor_index)
            .filter(|entry| entry.is_dir && !entry.is_symlink)
            .map(|entry| cur.join(entry.name.as_os_str()))
            .unwrap_or(cur)
    }

    /// Open the opt-in duplicate file finder modal (`f` key).
    pub fn open_dupes_modal(&mut self) {
        if self.imported {
            self.set_status("Duplicate finder is unavailable for imported snapshots");
            return;
        }
        self.previous_view = self.active_view;
        self.active_view = ActiveView::DupesModal;
        if (self.dupes_epoch != self.tree_epoch || self.dupes_report.is_none())
            && !self.dupes_loading
        {
            self.start_dupes_scan();
        }
    }

    pub fn dupes_has_btrfs_warning(&self) -> bool {
        self.has_snapshot_volumes()
            || self
                .fs_info
                .as_ref()
                .is_some_and(|info| info.fs_type == "btrfs")
    }

    pub fn start_dupes_scan(&mut self) {
        if self.dupes_in_flight.swap(true, Ordering::AcqRel) {
            self.set_status("Duplicate scan already running");
            return;
        }
        self.dupes_seq = self.dupes_seq.wrapping_add(1);
        let seq = self.dupes_seq;
        self.dupes_loading = true;
        self.dupes_epoch = self.tree_epoch;
        self.dupes_report = None;
        self.dupes_confirm_all = false;
        self.dupes_cursor = 0;
        self.dupes_scroll.set(0);
        self.dupes_progress = Default::default();
        self.dupes_latest = Default::default();
        let cancel = Arc::new(AtomicBool::new(false));
        self.dupes_cancel = Arc::clone(&cancel);
        let root_path = self.root_path.clone();
        let root_entry = self.root_entry.clone();
        let min_bytes = self.dupes_min_bytes;
        let has_btrfs = self.dupes_has_btrfs_warning();
        let tx = self.dupes_tx.clone();
        let in_flight = Arc::clone(&self.dupes_in_flight);
        let latest = Arc::clone(&self.dupes_latest);
        std::thread::spawn(move || {
            struct ResetInFlight(Arc<AtomicBool>);
            impl Drop for ResetInFlight {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let guard = ResetInFlight(in_flight);
            let report = crate::ops::find_duplicates(
                &root_path,
                &root_entry,
                min_bytes,
                has_btrfs,
                &cancel,
                Some(&|p| {
                    // Coalesce chunk updates into a single consistent snapshot per UI tick.
                    *latest.lock().expect("duplicate progress poisoned") = p;
                }),
            );
            // A reopened modal can launch its replacement as soon as it receives this result.
            drop(guard);
            let _ = tx.send((seq, report));
        });
    }

    pub fn cancel_dupes_scan(&mut self) {
        self.dupes_cancel.store(true, Ordering::Release);
        self.dupes_confirm_all = false;
    }

    #[cfg(test)]
    pub(crate) fn set_dupes_in_flight_for_test(&self, value: bool) {
        self.dupes_in_flight.store(value, Ordering::Release);
    }

    pub fn poll_dupes(&mut self) -> bool {
        let mut updated = false;
        while let Ok((seq, report)) = self.dupes_rx.try_recv() {
            if seq == self.dupes_seq {
                self.dupes_loading = false;
                let cancelled = report.cancelled || self.dupes_cancel.load(Ordering::Acquire);
                if cancelled || self.dupes_epoch != self.tree_epoch {
                    self.dupes_report = None;
                    if cancelled && self.active_view == ActiveView::DupesModal {
                        self.start_dupes_scan();
                    } else {
                        self.set_status("Duplicate scan cancelled or outdated. Press r to rescan");
                    }
                    updated = true;
                    continue;
                }
                let count = report.groups.len();
                self.dupes_report = Some(report);
                self.dupes_cursor = 0;
                self.dupes_scroll.set(0);
                self.set_status(format!("Found {count} duplicate group(s)"));
                updated = true;
            }
        }
        if self.dupes_loading {
            let latest = *self
                .dupes_latest
                .lock()
                .expect("duplicate progress poisoned");
            updated |= self.dupes_progress != latest;
            self.dupes_progress = latest;
        }
        updated
    }

    pub fn dupes_flat_rows(&self) -> Vec<(usize, usize)> {
        let Some(ref report) = self.dupes_report else {
            return Vec::new();
        };
        let mut rows = Vec::new();
        for (gi, group) in report.groups.iter().enumerate() {
            for fi in 0..group.files.len() {
                rows.push((gi, fi));
            }
        }
        rows
    }

    pub fn dupes_toggle_current(&mut self) {
        let rows = self.dupes_flat_rows();
        let Some(&(gi, fi)) = rows.get(self.dupes_cursor) else {
            return;
        };
        if let Some(report) = self.dupes_report.as_mut() {
            let file = &mut report.groups[gi].files[fi];
            file.selected = !file.selected;
            self.dupes_confirm_all = false;
        }
    }

    pub fn dupes_select_extras(&mut self) {
        if let Some(report) = self.dupes_report.as_mut() {
            for group in &mut report.groups {
                for (idx, file) in group.files.iter_mut().enumerate() {
                    file.selected = idx > 0;
                }
            }
            self.dupes_confirm_all = false;
            self.set_status("Selected extra copies (kept first copy in each group)");
        }
    }

    pub fn dupes_trash_selected(&mut self, confirmed_all: bool) {
        let Some(ref report) = self.dupes_report else {
            return;
        };
        if !report
            .groups
            .iter()
            .flat_map(|g| &g.files)
            .any(|f| f.selected)
        {
            self.set_status("Select duplicate copies with Space or 'a' first");
            return;
        }
        if !confirmed_all && crate::ops::selected_groups_losing_all_copies(&report.groups) > 0 {
            self.dupes_confirm_all = true;
            self.set_status("All copies in a group selected — press y to confirm or n to cancel");
            return;
        }
        self.dupes_confirm_all = false;
        if self.dupes_loading || self.dupes_epoch != self.tree_epoch {
            self.dupes_report = None;
            self.set_status("Duplicate files changed. Press r to rescan before moving copies");
            return;
        }
        let res = crate::ops::trash_duplicate_files(&report.groups, confirmed_all);
        if !res.failed.is_empty() {
            self.dupes_report = None;
        }
        let moved: std::collections::HashSet<PathBuf> = res.succeeded.iter().cloned().collect();
        if !moved.is_empty() {
            let current = self.current_path();
            for path in &moved {
                self.selected_paths.remove(path);
                self.selected_identities.remove(path);
            }
            self.apply_tree_updates(moved.iter().cloned().map(|p| (p, None)).collect());
            self.navigate_to_path(&current);
            self.refresh_fs_info();
            self.dupes_epoch = self.tree_epoch;
        }
        if let Some(report) = self.dupes_report.as_mut() {
            for group in &mut report.groups {
                group.files.retain(|f| !moved.contains(&f.path));
            }
            report.groups.retain(|g| g.files.len() >= 2);
        }
        self.dupes_cursor = self
            .dupes_cursor
            .min(self.dupes_flat_rows().len().saturating_sub(1));
        let first_err = res.failed.first().map(|(_, e)| e.as_str());
        let first_warn = res.warnings.first().map(|(_, w)| w.as_str());
        self.set_status(trash_status_message(
            res.succeeded.len(),
            res.failed.len(),
            first_err,
            first_warn,
        ));
    }

    /// Open the in-TUI FreeDesktop Trash restore browser (`U` key).
    pub fn open_trash_modal(&mut self) {
        if self.imported {
            self.set_status("Trash browser is unavailable for imported snapshots");
            return;
        }
        self.refresh_trash_entries();
        self.previous_view = self.active_view;
        self.active_view = ActiveView::TrashModal;
    }

    pub(crate) fn trash_loading(&self) -> bool {
        self.trash_rx.is_some()
    }

    pub fn refresh_trash_entries(&mut self) {
        // Keep at most one worker, even across repeated reloads or close/open.
        // Old rows must not remain actionable while their replacements load.
        if self.trash_loading() {
            return;
        }
        self.trash_entries.clear();
        self.trash_confirm_delete = false;
        self.trash_incomplete = false;
        let job = crate::ops::trash_restore::trash_listing_job();
        let (tx, rx) = crossbeam_channel::bounded(1);
        let _ = std::thread::Builder::new().spawn(move || {
            let _ = tx.send(job());
        });
        self.trash_rx = Some(rx);
    }

    pub fn poll_trash(&mut self) -> bool {
        let Some(rx) = &self.trash_rx else {
            return false;
        };
        match rx.try_recv() {
            Ok(listing) => {
                self.trash_entries = listing.entries;
                self.trash_incomplete = listing.incomplete;
                self.trash_cursor = self
                    .trash_cursor
                    .min(self.trash_entries.len().saturating_sub(1));
            }
            Err(crossbeam_channel::TryRecvError::Empty) => return false,
            Err(crossbeam_channel::TryRecvError::Disconnected) => {
                self.trash_incomplete = true;
                self.set_status("Trash listing failed. Press R to retry");
            }
        }
        self.trash_rx = None;
        true
    }

    pub fn restore_selected_trash(&mut self) {
        let Some(entry) = self.trash_entries.get(self.trash_cursor).cloned() else {
            return;
        };
        match crate::ops::restore_trash_entry(&entry) {
            Ok(warning) => {
                self.set_status(format!(
                    "Restored {}{}",
                    entry.original_path.display(),
                    warning.map_or_else(String::new, |e| format!(" (cleanup warning: {e})"))
                ));
                self.refresh_trash_entries();
            }
            Err(err) => self.set_status(format!("Restore failed: {err}")),
        }
    }

    pub fn purge_selected_trash(&mut self) {
        let Some(entry) = self.trash_entries.get(self.trash_cursor).cloned() else {
            self.trash_confirm_delete = false;
            return;
        };
        match crate::ops::delete_trash_entry_permanently(&entry) {
            Ok(warning) => {
                self.set_status(format!(
                    "Permanently deleted {}{}",
                    entry.entry_name,
                    warning.map_or_else(String::new, |e| format!(" (cleanup warning: {e})"))
                ));
                self.refresh_trash_entries();
            }
            Err(err) => {
                self.trash_confirm_delete = false;
                self.set_status(format!("Delete failed: {err}"));
            }
        }
    }

    /// Open the in-memory file-type / extension breakdown modal (`e` / `E` key).
    pub fn open_types_modal(&mut self) {
        self.previous_view = self.active_view;
        self.types_scope_global = false;
        self.active_view = ActiveView::TypesModal;
    }

    pub(crate) fn close_types_modal(&mut self) {
        self.types_cache.get_mut().take();
        self.active_view = self.previous_view;
    }

    /// Cache only the displayed rows and totals, never the full extension map.
    pub(crate) fn types_breakdown(&self, max_rows: usize) -> Arc<crate::fs::ExtensionBreakdown> {
        let key = TypesKey {
            tree_epoch: self.tree_epoch,
            scope: (!self.types_scope_global).then(|| self.path_stack.clone()),
            apparent_size: self.apparent_size,
            max_rows,
        };
        let mut cache = self.types_cache.borrow_mut();
        if let Some((saved, report)) = cache.as_ref() {
            if *saved == key {
                return Arc::clone(report);
            }
        }
        let entry = if self.types_scope_global {
            &*self.root_entry
        } else {
            self.current_dir_entry()
        };
        let report = Arc::new(crate::fs::collect_extension_breakdown(
            entry,
            self.apparent_size,
            max_rows,
        ));
        *cache = Some((key, Arc::clone(&report)));
        report
    }

    /// Open the opt-in Btrfs qgroup / extent summary modal (`b` / `B` key).
    pub fn open_btrfs_summary(&mut self) {
        let target = self.selected_btrfs_target();
        self.previous_view = self.active_view;
        self.active_view = ActiveView::BtrfsModal;
        self.start_btrfs_query(target);
    }

    /// Re-run Btrfs qgroup and extent-tree queries for the active target.
    pub fn refresh_btrfs_summary(&mut self) {
        let target = self
            .btrfs_summary
            .as_ref()
            .map(|s| s.target.clone())
            .unwrap_or_else(|| self.selected_btrfs_target());
        self.start_btrfs_query(target);
    }

    fn start_btrfs_query(&mut self, target: PathBuf) {
        if self.imported {
            self.btrfs_seq = self.btrfs_seq.wrapping_add(1);
            self.btrfs_summary = Some(BtrfsSummary {
                holders: Ok(Vec::new()),
                target,
                loading: false,
                note: Some("Imported snapshot — live Btrfs queries are unavailable.".to_string()),
                qgroups: None,
                extents: None,
            });
            return;
        }
        if self.btrfs_in_flight.swap(true, Ordering::AcqRel) {
            self.set_status("Btrfs query already running");
            return;
        }
        self.btrfs_seq = self.btrfs_seq.wrapping_add(1);
        self.btrfs_summary = Some(BtrfsSummary::loading(target.clone()));
        spawn_btrfs_query(
            target,
            self.btrfs_seq,
            self.btrfs_tx.clone(),
            Arc::clone(&self.btrfs_in_flight),
        );
    }

    /// Apply completed background Btrfs summary results when their sequence
    /// still matches the latest request. Returns `true` when updated.
    pub fn poll_btrfs(&mut self) -> bool {
        let mut updated = false;
        while let Ok((seq, summary)) = self.btrfs_rx.try_recv() {
            if seq == self.btrfs_seq {
                self.btrfs_summary = Some(summary);
                updated = true;
            }
        }
        updated
    }

    /// True when a snapshot-like btrfs subvolume is mounted anywhere:
    /// deletions there may free 0 bytes while snapshots hold the extents.
    /// Always false for imported snapshots, whose live topology is absent.
    pub fn has_snapshot_volumes(&self) -> bool {
        !self.imported && crate::fs::scanner::has_snapshot_subvolumes(&self.btrfs_subvols)
    }

    /// Fetch the Docker and deleted-open data the first time the Ghost
    /// Inspector is opened. Kept out of `new` so startup never waits on a
    /// Docker daemon; a later refresh goes through `refresh_ghost_info`.
    pub fn ensure_ghost_loaded(&mut self) {
        if !self.ghost_loaded {
            self.ghost_loaded = true;
            self.refresh_ghost_info();
        }
    }

    pub(crate) fn start_hog_scan(&mut self) {
        if self.hogs_rx.is_some() {
            return;
        }
        let (tx, rx) = crossbeam_channel::bounded(1);
        self.hogs_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(crate::ghost::scan_linux_hidden_hogs());
        });
    }

    pub fn poll_hogs(&mut self) -> bool {
        let Some(rx) = &self.hogs_rx else {
            return false;
        };
        match rx.try_recv() {
            Ok(entries) => self.hidden_hogs = entries,
            Err(crossbeam_channel::TryRecvError::Empty) => return false,
            Err(_) => self.set_status("Could not inspect system hogs"),
        }
        self.hogs_rx = None;
        true
    }

    /// Refresh Docker and deleted-open files. System hogs are queried only on tab 3.
    pub fn refresh_ghost_info(&mut self) {
        self.ghost_loaded = true;
        self.docker_info = fetch_docker_disk_info();
        self.deleted_open_files = scan_deleted_open_files();
        self.set_status("Refreshed Docker & Ghost files data");
    }

    pub fn set_status(&mut self, msg: impl Into<String>) {
        self.status_seq = self.status_seq.wrapping_add(1);
        self.status_message = Some((
            crate::fs::entry::sanitize_control_chars(&msg.into()).into_owned(),
            std::time::Instant::now(),
        ));
    }

    pub fn current_status(&self) -> Option<&str> {
        if let Some((ref msg, time)) = self.status_message {
            if time.elapsed().as_secs() < 5 {
                return Some(msg.as_str());
            }
        }
        None
    }

    /// Mutable access to the root tree; bumps `tree_epoch` so UI caches
    /// never serve stale orderings or selected-byte totals after an edit.
    pub fn root_entry_mut(&mut self) -> &mut FileEntry {
        self.root_entry.as_mut(&mut self.tree_epoch)
    }
}

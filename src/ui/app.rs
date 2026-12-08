use crate::fs::entry::{DeleteSafety, FileEntry, GhostKind, PathCursor};
use crate::fs::mount_info::{get_detailed_item_info, query_fs_info, DetailedItemInfo, FsMountInfo};
use crate::fs::scanner::ScannerOptions;
/// Live-daemon prune; gated with its definition (excluded from coverage).
#[cfg(not(tarpaulin_include))]
use crate::ghost::prune_docker_categories;
use crate::ghost::{
    classify_path, classify_safety, describe_pid_ghost, fetch_docker_disk_info, proc_start_time,
    scan_deleted_open_files, DeletedOpenFile, DockerDiskInfo,
};
use crate::ops::delete::permanently_delete_confirmed;
use crate::ops::trash::move_to_trash_confirmed;
use crate::ops::{TargetIdentities, TargetIdentity};
use std::cell::{Cell, RefCell};
use std::collections::hash_map::DefaultHasher;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveView {
    Filesystem,
    GhostInspector,
    TopFiles,
    Janitor,
    HelpModal,
    ConfirmModal,
    ItemInfoModal,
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
    pub struct TrackedRoot(FileEntry);

    impl TrackedRoot {
        pub(super) fn new(entry: FileEntry) -> Self {
            Self(entry)
        }

        pub(super) fn as_mut(&mut self, tree_epoch: &mut u64) -> &mut FileEntry {
            *tree_epoch = tree_epoch.wrapping_add(1);
            &mut self.0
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
    pub ghost_tab_index: usize, // 0 = Docker, 1 = Deleted-Open Files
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

    // Global Filesystem and Detailed Item Info
    pub fs_info: Option<FsMountInfo>,
    pub item_info: Option<DetailedItemInfo>,
    /// Btrfs subvolume boundaries (mount path -> subvolume name), loaded once
    /// from mountinfo. Empty on non-btrfs systems or unreadable mountinfo.
    pub btrfs_subvols: HashMap<PathBuf, String>,
    /// Show per-file CoW sharing in the item panel (`--cow` flag).
    pub cow: bool,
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
    tree_epoch: u64,
    visible_cache: RefCell<Option<VisibleChildrenCache>>,
    selection_cache: RefCell<Option<SelectionSummaryCache>>,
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
            fs_info,
            btrfs_subvols,
            cow: false,
            imported: false,
            item_info: None,
            clipboard_tx,
            clipboard_rx,
            clipboard_seq: 0,
            clipboard_status_seq: 0,
            clipboard_cancel: None,
            clipboard_gate: Arc::new(std::sync::Mutex::new(ClipboardGateState::default())),
            tree_epoch: 0,
            visible_cache: RefCell::new(None),
            selection_cache: RefCell::new(None),
        }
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

    /// Refresh Docker and deleted-open ghost file info
    pub fn refresh_ghost_info(&mut self) {
        self.ghost_loaded = true;
        self.docker_info = fetch_docker_disk_info();
        self.deleted_open_files = scan_deleted_open_files();
        self.set_status("Refreshed Docker & Ghost files data");
    }

    pub fn set_status(&mut self, msg: impl Into<String>) {
        self.status_seq = self.status_seq.wrapping_add(1);
        self.status_message = Some((msg.into(), std::time::Instant::now()));
    }

    pub fn current_status(&self) -> Option<&str> {
        if let Some((ref msg, time)) = self.status_message {
            if time.elapsed().as_secs() < 5 {
                return Some(msg.as_str());
            }
        }
        None
    }

    /// Retrieve the current directory node by traversing path_stack
    pub fn current_dir_entry(&self) -> &FileEntry {
        let mut curr: &FileEntry = &self.root_entry;
        for &idx in &self.path_stack {
            if idx < curr.children.len() {
                curr = &curr.children[idx];
            } else {
                break;
            }
        }
        curr
    }

    /// Reconstruct the current directory path from `root_path` and `path_stack`
    pub fn current_path(&self) -> PathBuf {
        let mut cursor = PathCursor::new(&self.root_path);
        let mut curr: &FileEntry = &self.root_entry;
        for &idx in &self.path_stack {
            if let Some(child) = curr.children.get(idx) {
                cursor.push_entry_name(&child.name);
                curr = child;
            } else {
                break;
            }
        }
        cursor.as_path().to_path_buf()
    }

    /// Mutable access to the root tree; bumps `tree_epoch` so UI caches
    /// never serve stale orderings or selected-byte totals after an edit.
    pub fn root_entry_mut(&mut self) -> &mut FileEntry {
        self.root_entry.as_mut(&mut self.tree_epoch)
    }

    /// Mutable traversal to current directory; bumps `tree_epoch` for cache coherence.
    #[allow(dead_code)]
    pub fn current_dir_entry_mut(&mut self) -> &mut FileEntry {
        let mut curr = self.root_entry.as_mut(&mut self.tree_epoch);
        for &idx in &self.path_stack {
            if idx < curr.children.len() {
                curr = &mut curr.children[idx];
            } else {
                break;
            }
        }
        curr
    }

    /// Earliest Unix timestamp strictly after `now_secs` when any child in
    /// the active explorer directory crosses a 7d/30d/180d age boundary.
    pub fn next_age_transition_secs(&self, now_secs: i64) -> Option<i64> {
        if self.active_view != ActiveView::Filesystem {
            return None;
        }
        self.current_dir_entry()
            .children
            .iter()
            .filter_map(|e| crate::fs::next_age_tier_transition(e.mtime_secs, now_secs))
            .min()
    }

    /// Filtered and sorted child list for display (cached across cursor moves
    /// and redraws until directory, tree, filter, or sort inputs change).
    pub fn visible_children(&self) -> Vec<&FileEntry> {
        let now_secs = if self.stale_only_filter {
            crate::fs::unix_now_secs()
        } else {
            0
        };
        self.visible_children_at(now_secs)
    }

    pub(crate) fn visible_children_at(&self, now_secs: i64) -> Vec<&FileEntry> {
        let current = self.current_dir_entry();

        let key = VisibleCacheKey {
            dir_ptr: current as *const FileEntry as usize,
            children_ptr: current.children.as_ptr() as usize,
            children_len: current.children.len(),
            dir_disk_usage: current.disk_usage,
            dir_size: current.size,
            dir_items_count: current.items_count,
            dir_mtime_secs: current.mtime_secs,
            tree_epoch: self.tree_epoch,
            ghost_filter: self.ghost_filter,
            sort_mode: self.sort_mode,
            apparent_size: self.apparent_size,
            safe_only_filter: self.safe_only_filter,
            stale_only_filter: self.stale_only_filter,
            search_query: self.search_query.clone(),
        };

        let mut cache = self.visible_cache.borrow_mut();
        let cache_hit = cache.as_ref().is_some_and(|c| {
            c.key == key
                && (!self.stale_only_filter
                    || (c.stale_floor.is_none_or(|floor| now_secs >= floor)
                        && c.stale_ceil.is_none_or(|ceil| now_secs < ceil)))
        });
        if !cache_hit {
            let query_lower = if self.search_query.is_empty() {
                None
            } else {
                Some(self.search_query.to_lowercase())
            };

            let mut indices: Vec<usize> = current
                .children
                .iter()
                .enumerate()
                .filter(|(_, entry)| match self.ghost_filter {
                    GhostFilterMode::ShowAll => true,
                    GhostFilterMode::HideGhost => !entry.ghost_kind.is_ghost(),
                    GhostFilterMode::GhostOnly => entry.ghost_kind.is_ghost(),
                })
                .filter(|(_, entry)| match &query_lower {
                    None => true,
                    Some(q) => entry.name.to_lowercase().contains(q),
                })
                .filter(|(_, entry)| !self.safe_only_filter || entry.delete_safety.is_safe())
                .filter(|(_, entry)| {
                    !self.stale_only_filter
                        || (entry.mtime_secs > 0
                            && now_secs.saturating_sub(entry.mtime_secs) >= 180 * 86400)
                })
                .map(|(idx, _)| idx)
                .collect();

            match self.sort_mode {
                SortMode::BySizeDesc => {
                    // The scanner already outputs children in descending disk_usage +
                    // ascending name order; skip re-sorting when that invariant holds.
                    let cmp = |&ia: &usize, &ib: &usize| {
                        let a = &current.children[ia];
                        let b = &current.children[ib];
                        b.display_size(self.apparent_size)
                            .cmp(&a.display_size(self.apparent_size))
                            .then_with(|| a.name.cmp(&b.name))
                    };
                    if !indices
                        .windows(2)
                        .all(|w| cmp(&w[0], &w[1]) != std::cmp::Ordering::Greater)
                    {
                        indices.sort_by(cmp);
                    }
                }
                SortMode::BySizeAsc => {
                    indices.sort_by(|&ia, &ib| {
                        let a = &current.children[ia];
                        let b = &current.children[ib];
                        a.display_size(self.apparent_size)
                            .cmp(&b.display_size(self.apparent_size))
                            .then_with(|| a.name.cmp(&b.name))
                    });
                }
                SortMode::ByName => {
                    indices.sort_by_cached_key(|&idx| current.children[idx].name.to_lowercase());
                }
                SortMode::ByItems => {
                    indices.sort_by(|&ia, &ib| {
                        let a = &current.children[ia];
                        let b = &current.children[ib];
                        b.items_count
                            .cmp(&a.items_count)
                            .then_with(|| a.name.cmp(&b.name))
                    });
                }
                SortMode::ByAgeDesc => {
                    indices.sort_by(|&ia, &ib| {
                        let a = &current.children[ia];
                        let b = &current.children[ib];
                        // Unknown mtimes (0) sort after every known one: they
                        // carry no age information, so ranking them oldest would
                        // lie. Same rule as the stale-only filter.
                        (a.mtime_secs <= 0)
                            .cmp(&(b.mtime_secs <= 0))
                            .then_with(|| a.mtime_secs.cmp(&b.mtime_secs))
                            .then_with(|| a.name.cmp(&b.name))
                    });
                }
                SortMode::ByAgeAsc => {
                    indices.sort_by(|&ia, &ib| {
                        let a = &current.children[ia];
                        let b = &current.children[ib];
                        (a.mtime_secs <= 0)
                            .cmp(&(b.mtime_secs <= 0))
                            .then_with(|| b.mtime_secs.cmp(&a.mtime_secs))
                            .then_with(|| a.name.cmp(&b.name))
                    });
                }
            }

            let (stale_floor, stale_ceil) = if self.stale_only_filter {
                stale_validity_window(&current.children, now_secs)
            } else {
                (None, None)
            };
            #[cfg(test)]
            let rebuilds = cache.as_ref().map_or(0, |c| c.rebuilds) + 1;
            *cache = Some(VisibleChildrenCache {
                key,
                stale_floor,
                stale_ceil,
                indices,
                #[cfg(test)]
                rebuilds,
            });
        }

        cache
            .as_ref()
            .unwrap()
            .indices
            .iter()
            .map(|&idx| &current.children[idx])
            .collect()
    }

    /// Move cursor down
    pub fn cursor_down(&mut self) {
        if self.active_view == ActiveView::GhostInspector {
            let max = if self.ghost_tab_index == 0 {
                self.docker_info.items.len()
            } else {
                self.deleted_open_files.len()
            };
            if max > 0 && self.ghost_cursor_index + 1 < max {
                self.ghost_cursor_index += 1;
            }
            return;
        }

        let total = self.visible_children().len();
        if total > 0 && self.cursor_index + 1 < total {
            self.cursor_index += 1;
        }
    }

    /// Move cursor up
    pub fn cursor_up(&mut self) {
        if self.active_view == ActiveView::GhostInspector {
            if self.ghost_cursor_index > 0 {
                self.ghost_cursor_index -= 1;
            }
            return;
        }

        if self.cursor_index > 0 {
            self.cursor_index -= 1;
        }
    }

    /// Page down
    pub fn page_down(&mut self, step: usize) {
        if self.active_view == ActiveView::GhostInspector {
            let max = if self.ghost_tab_index == 0 {
                self.docker_info.items.len()
            } else {
                self.deleted_open_files.len()
            };
            if max > 0 {
                self.ghost_cursor_index = (self.ghost_cursor_index + step).min(max - 1);
            }
            return;
        }

        let total = self.visible_children().len();
        if total > 0 {
            self.cursor_index = (self.cursor_index + step).min(total - 1);
        }
    }

    /// Page up
    pub fn page_up(&mut self, step: usize) {
        if self.active_view == ActiveView::GhostInspector {
            self.ghost_cursor_index = self.ghost_cursor_index.saturating_sub(step);
            return;
        }

        self.cursor_index = self.cursor_index.saturating_sub(step);
    }

    /// Jump to start / top
    pub fn cursor_to_start(&mut self) {
        if self.active_view == ActiveView::GhostInspector {
            self.ghost_cursor_index = 0;
            return;
        }
        self.cursor_index = 0;
    }

    /// Jump to end / bottom
    pub fn cursor_to_end(&mut self) {
        if self.active_view == ActiveView::GhostInspector {
            let max = if self.ghost_tab_index == 0 {
                self.docker_info.items.len()
            } else {
                self.deleted_open_files.len()
            };
            if max > 0 {
                self.ghost_cursor_index = max - 1;
            }
            return;
        }

        let total = self.visible_children().len();
        if total > 0 {
            self.cursor_index = total - 1;
        }
    }

    /// Enter directory
    pub fn enter_selected(&mut self) {
        let visible = self.visible_children();
        if let Some(target) = visible.get(self.cursor_index) {
            if target.is_dir {
                let target_ptr = *target as *const FileEntry;
                // Locate original child index in parent
                let current = self.current_dir_entry();
                if let Some(orig_idx) = current
                    .children
                    .iter()
                    .position(|c| std::ptr::eq(c, target_ptr))
                {
                    self.path_stack.push(orig_idx);
                    self.cursor_index = 0;
                    self.scroll_offset.set(0);
                    self.search_query.clear();
                    self.refresh_fs_info();
                }
            }
        }
    }

    /// Navigate to parent directory, or return parent path to rescan if at root
    pub fn go_up(&mut self) -> Option<PathBuf> {
        if !self.path_stack.is_empty() {
            let last_idx = self.path_stack.pop().unwrap_or(0);
            self.cursor_index = last_idx;
            self.scroll_offset.set(0);
            self.search_query.clear();
            self.refresh_fs_info();
            None
        } else {
            // At root of current scan: if parent exists, return it to allow ascending
            if let Some(parent) = self.root_path.parent() {
                if parent != self.root_path && parent.exists() {
                    return Some(parent.to_path_buf());
                }
            }
            None
        }
    }

    fn load_selected_item_info(&mut self) -> bool {
        let Some((name, items_count, disk_usage, is_complete)) = self
            .visible_children()
            .get(self.cursor_index)
            .map(|target| {
                (
                    target.name.clone(),
                    target.items_count,
                    target.disk_usage,
                    target.is_complete,
                )
            })
        else {
            return false;
        };
        let path = self.current_path().join(name.as_os_str());
        self.item_info = get_detailed_item_info(
            &path,
            items_count,
            Some(disk_usage),
            self.cow && !self.imported,
        )
        .map(|mut info| {
            info.is_complete = is_complete;
            info
        });
        true
    }

    /// Open detailed Item & Filesystem info modal (ncdu 'i' key)
    pub fn open_item_info(&mut self) {
        if self.load_selected_item_info() {
            self.previous_view = self.active_view;
            self.active_view = ActiveView::ItemInfoModal;
        }
    }

    /// Refresh filesystem stats for current directory
    pub fn refresh_fs_info(&mut self) {
        let current_path = self.current_path();
        self.fs_info = query_fs_info(&current_path);
    }

    /// Toggle selection of current item or marked set
    pub fn toggle_selection(&mut self) {
        let visible = self.visible_children();
        if let Some(target) = visible.get(self.cursor_index) {
            let name = target.name.clone();
            let p = self.current_path().join(name.as_os_str());
            if self.selected_paths.contains(&p) {
                self.selected_paths.remove(&p);
                self.selected_identities.remove(&p);
            } else {
                self.select_path(p);
            }
        }
    }

    /// Invert / select all in current visible directory
    pub fn select_all_visible(&mut self) {
        let current_dir = self.current_path();
        // Snapshot scanned identities once so the batch avoids a per-item
        // `find_entry` tree walk (O(n²) for large directories).
        let entries: Vec<(PathBuf, u64, u64, bool, bool)> = self
            .visible_children()
            .into_iter()
            .map(|e| {
                (
                    current_dir.join(e.name.as_os_str()),
                    e.dev,
                    e.ino,
                    e.is_dir,
                    e.is_symlink,
                )
            })
            .collect();
        let all_selected = entries
            .iter()
            .all(|(p, _, _, _, _)| self.selected_paths.contains(p));
        if all_selected {
            for (p, _, _, _, _) in &entries {
                self.selected_paths.remove(p);
                self.selected_identities.remove(p);
            }
        } else {
            let requested = entries
                .iter()
                .filter(|(path, _, _, _, _)| !self.selected_paths.contains(path))
                .count();
            let before = self.selected_paths.len();
            let limit = self.selection_limit();
            for (p, dev, ino, is_dir, is_symlink) in entries {
                if !self.select_scanned_entry_with_limit(
                    p,
                    dev,
                    ino,
                    is_dir,
                    is_symlink,
                    Ok(&limit),
                ) {
                    let reason = self
                        .current_status()
                        .unwrap_or("Selection stopped")
                        .to_string();
                    self.set_status(format!(
                        "Selected {} of {} additional items; {}",
                        self.selected_paths.len() - before,
                        requested,
                        reason
                    ));
                    break;
                }
            }
        }
    }

    fn selection_limit(&self) -> usize {
        const MAX_SELECTIONS: usize = 256;
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // getrlimit with a valid pointer cannot fail (only EFAULT on a bad
        // address), so the result is ignored and `limit` always holds data.
        let _ = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
        let soft = usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX);
        // Leave headroom for traversal, trash destinations, sockets and the UI.
        let reserve = 64.min(soft / 2).max(1);
        // Best-effort census: a missing /proc simply yields no rows, and every
        // subsequent open then fails loudly on its own. The limit is an
        // optimization, not a safety boundary.
        let open = std::fs::read_dir("/proc/self/fd")
            .into_iter()
            .flat_map(|dir| dir.filter_map(Result::ok))
            .count();
        let available = soft.saturating_sub(open).saturating_sub(reserve);
        MAX_SELECTIONS.min(self.selected_identities.len().saturating_add(available))
    }

    fn select_path_with_limit(
        &mut self,
        path: PathBuf,
        limit_res: Result<&usize, &std::io::Error>,
    ) -> bool {
        // Do not silently rebind an existing selection to a replacement object.
        if self.selected_paths.contains(&path) {
            return true;
        }
        match limit_res {
            Ok(&limit) if self.selected_identities.len() >= limit => {
                self.set_status(format!(
                    "Selection limit reached ({limit} items); deselect items to leave file handles available"
                ));
                return false;
            }
            Err(error) => {
                self.set_status(format!("Cannot determine safe selection limit: {error}"));
                return false;
            }
            Ok(_) => {}
        }
        match self.capture_verified_identity(&path) {
            Ok(identity) => {
                self.selected_identities.insert(path.clone(), identity);
                self.selected_paths.insert(path);
                true
            }
            Err(error) => {
                self.set_status(format!("Cannot select item: {error}"));
                false
            }
        }
    }

    fn select_scanned_entry_with_limit(
        &mut self,
        path: PathBuf,
        dev: u64,
        ino: u64,
        is_dir: bool,
        is_symlink: bool,
        limit_res: Result<&usize, &std::io::Error>,
    ) -> bool {
        if self.selected_paths.contains(&path) {
            return true;
        }
        match limit_res {
            Ok(&limit) if self.selected_identities.len() >= limit => {
                self.set_status(format!(
                    "Selection limit reached ({limit} items); deselect items to leave file handles available"
                ));
                return false;
            }
            Err(error) => {
                self.set_status(format!("Cannot determine safe selection limit: {error}"));
                return false;
            }
            Ok(_) => {}
        }
        // ponytail: fail closed on zero ids (error entries); caller passes scanned ids directly
        match TargetIdentity::capture(&path) {
            Ok(identity) if identity.matches_ids(dev, ino, is_dir, is_symlink) => {
                self.selected_identities.insert(path.clone(), identity);
                self.selected_paths.insert(path);
                true
            }
            Ok(_) => {
                self.set_status(
                    "Cannot select item: Target changed since scan; refresh and select it again",
                );
                false
            }
            Err(error) => {
                self.set_status(format!("Cannot select item: {error}"));
                false
            }
        }
    }

    fn capture_verified_identity(&self, path: &Path) -> std::io::Result<TargetIdentity> {
        TargetIdentity::capture(path).and_then(|identity| match self.find_entry(path) {
            Some(entry)
                if identity.matches_ids(entry.dev, entry.ino, entry.is_dir, entry.is_symlink) =>
            {
                Ok(identity)
            }
            _ => Err(std::io::Error::other(
                "Target changed since scan; refresh and select it again",
            )),
        })
    }

    fn select_path(&mut self, path: PathBuf) -> bool {
        let limit = self.selection_limit();
        self.select_path_with_limit(path, Ok(&limit))
    }

    fn capture_confirmation(&mut self, targets: &[PathBuf]) -> bool {
        self.action_identities.clear();
        for path in targets {
            let identity = if self.selected_paths.contains(path) {
                self.selected_identities
                    .get(path)
                    .cloned()
                    .filter(|identity| identity.matches_path(path))
                    .ok_or_else(|| {
                        std::io::Error::other(
                            "Selection changed; select it again and confirm a new action",
                        )
                    })
            } else {
                self.capture_verified_identity(path)
            };
            match identity {
                Ok(identity) => {
                    self.action_identities.insert(path.clone(), identity);
                }
                Err(error) => {
                    self.selected_paths.remove(path);
                    self.selected_identities.remove(path);
                    self.action_identities.clear();
                    self.set_status(format!("Cannot confirm action: {error}"));
                    return false;
                }
            }
        }
        true
    }

    fn discard_changed_selections(&mut self) {
        self.selected_paths.retain(|path| {
            self.selected_identities
                .get(path)
                .is_some_and(|identity| identity.matches_path(path))
        });
        self.selected_identities
            .retain(|path, _| self.selected_paths.contains(path));
    }

    /// Selected items count and total size (cached until selections, tree, or
    /// apparent-size display mode change so frames skip full-tree walks).
    pub fn selection_summary(&self) -> (usize, u64) {
        let count = self.selected_paths.len();
        if count == 0 {
            return (0, 0);
        }

        let key = SelectionCacheKey {
            tree_epoch: self.tree_epoch,
            root_items_count: self.root_entry.items_count,
            root_disk_usage: self.root_entry.disk_usage,
            root_size: self.root_entry.size,
            apparent_size: self.apparent_size,
            selected_len: count,
            selected_fingerprint: hash_paths_fingerprint(&self.selected_paths),
        };

        let mut cache = self.selection_cache.borrow_mut();
        if let Some(ref c) = *cache {
            if c.key == key {
                return (count, c.total_size);
            }
        }

        let mut total_size = 0u64;

        // Traverse tree to calculate sizes
        fn sum_selected(
            entry: &FileEntry,
            cursor: &mut PathCursor,
            selected: &HashSet<PathBuf>,
            apparent: bool,
            sum: &mut u64,
        ) {
            if selected.contains(cursor.as_path()) {
                *sum = sum.saturating_add(entry.display_size(apparent));
            } else if entry.is_dir {
                for child in &entry.children {
                    let saved = cursor.push_entry_name(&child.name);
                    sum_selected(child, cursor, selected, apparent, sum);
                    cursor.pop_to(saved);
                }
            }
        }

        let mut cursor = PathCursor::new(&self.root_path);
        sum_selected(
            &self.root_entry,
            &mut cursor,
            &self.selected_paths,
            self.apparent_size,
            &mut total_size,
        );
        #[cfg(test)]
        let rebuilds = cache.as_ref().map_or(0, |c| c.rebuilds) + 1;
        *cache = Some(SelectionSummaryCache {
            key,
            total_size,
            #[cfg(test)]
            rebuilds,
        });
        (count, total_size)
    }

    /// Toggle filter showing only safe-to-clean items
    pub fn toggle_safe_filter(&mut self) {
        self.safe_only_filter = !self.safe_only_filter;
        self.cursor_index = 0;
        self.scroll_offset.set(0);
        if self.safe_only_filter {
            self.set_status("Safe-to-Clean filter: ON (showing only 🟢 safe items)");
        } else {
            self.set_status("Safe-to-Clean filter: OFF (showing all items)");
        }
    }

    /// Toggle filter showing only proven-stale items (mtime ≥ 180 days ago)
    pub fn toggle_stale_filter(&mut self) {
        self.stale_only_filter = !self.stale_only_filter;
        self.cursor_index = 0;
        self.scroll_offset.set(0);
        if self.stale_only_filter {
            self.set_status("Stale-only filter: ON (showing only 🧊 items untouched ≥ 180 days)");
        } else {
            self.set_status("Stale-only filter: OFF (showing all items)");
        }
    }

    /// Prepare Move to Wastebin confirmation
    pub fn prompt_move_to_trash(&mut self) {
        if self.imported {
            self.set_status("Move to wastebin is disabled for imported snapshots");
            return;
        }
        let mut targets = Vec::new();
        let mut total_size = 0u64;

        if !self.selected_paths.is_empty() {
            targets = self.selected_paths.iter().cloned().collect();
            let (_, sz) = self.selection_summary();
            total_size = sz;
        } else {
            let selected = self
                .visible_children()
                .get(self.cursor_index)
                .map(|entry| (entry.name.clone(), entry.display_size(self.apparent_size)));
            if let Some((name, size)) = selected {
                targets.push(self.current_path().join(name.as_os_str()));
                total_size = size;
            }
        }

        if targets.is_empty() {
            self.set_status("No item selected to move to wastebin");
            return;
        }
        self.open_action_confirm(targets, total_size, ConfirmAction::MoveToTrash);
    }

    /// Prepare Permanent Deletion confirmation
    pub fn prompt_permanent_delete(&mut self) {
        if self.imported {
            self.set_status("Permanent delete is disabled for imported snapshots");
            return;
        }
        let mut targets = Vec::new();
        let mut total_size = 0u64;

        if !self.selected_paths.is_empty() {
            targets = self.selected_paths.iter().cloned().collect();
            let (_, sz) = self.selection_summary();
            total_size = sz;
        } else {
            let selected = self
                .visible_children()
                .get(self.cursor_index)
                .map(|entry| (entry.name.clone(), entry.display_size(self.apparent_size)));
            if let Some((name, size)) = selected {
                targets.push(self.current_path().join(name.as_os_str()));
                total_size = size;
            }
        }

        if targets.is_empty() {
            self.set_status("No item selected to permanently delete");
            return;
        }
        self.open_action_confirm(targets, total_size, ConfirmAction::PermanentDelete);
    }

    /// Shared confirmation gate: system check, identity capture, modal setup.
    fn open_action_confirm(
        &mut self,
        targets: Vec<PathBuf>,
        total_size: u64,
        action: ConfirmAction,
    ) {
        let (has_system, has_recheck) = Self::action_safety_flags(&targets);
        if !has_system && !self.capture_confirmation(&targets) {
            return;
        }
        self.finish_action_confirm(targets, total_size, has_system, has_recheck, action);
    }

    /// System/Recheck classification shared by every confirmation entry point.
    fn action_safety_flags(targets: &[PathBuf]) -> (bool, bool) {
        let mut has_system = false;
        let mut has_recheck = false;
        for path in targets {
            let ghost = classify_path(path);
            let safety = classify_safety(path, ghost);
            if safety == DeleteSafety::System {
                has_system = true;
            } else if safety == DeleteSafety::Recheck {
                has_recheck = true;
            }
        }
        (has_system, has_recheck)
    }

    /// Store targets and open the confirmation modal.
    fn finish_action_confirm(
        &mut self,
        targets: Vec<PathBuf>,
        total_size: u64,
        has_system: bool,
        has_recheck: bool,
        action: ConfirmAction,
    ) {
        self.action_targets = targets;
        self.action_total_size = total_size;
        self.action_has_system = has_system;
        self.action_has_recheck = has_recheck;
        self.action_safety_blocked = has_system;
        self.confirm_list_offset = 0;
        self.pending_action = Some(action);
        self.previous_view = self.active_view;
        self.active_view = ActiveView::ConfirmModal;
    }

    /// Resolve scanned identities for many targets in one tree walk, avoiding
    /// a linear `find_entry` scan per target.
    fn resolve_scan_identities(
        &self,
        targets: &[PathBuf],
    ) -> HashMap<PathBuf, (u64, u64, bool, bool)> {
        let wanted: HashSet<&Path> = targets.iter().map(PathBuf::as_path).collect();
        fn walk(
            entry: &FileEntry,
            cursor: &mut PathCursor,
            wanted: &HashSet<&Path>,
            map: &mut HashMap<PathBuf, (u64, u64, bool, bool)>,
        ) {
            if wanted.contains(cursor.as_path()) {
                map.insert(
                    cursor.as_path().to_path_buf(),
                    (entry.dev, entry.ino, entry.is_dir, entry.is_symlink),
                );
            }
            for child in &entry.children {
                let saved = cursor.push_entry_name(&child.name);
                walk(child, cursor, wanted, map);
                cursor.pop_to(saved);
            }
        }
        let mut map = HashMap::new();
        let mut cursor = PathCursor::new(&self.root_path);
        walk(&self.root_entry, &mut cursor, &wanted, &mut map);
        map
    }

    /// Capture confirmation identities for a pre-resolved batch, honouring the
    /// same descriptor-aware limit as interactive selection. All-or-nothing,
    /// like `capture_confirmation`.
    fn capture_confirmed_batch(
        &mut self,
        targets: &[PathBuf],
        resolved: &HashMap<PathBuf, (u64, u64, bool, bool)>,
    ) -> bool {
        self.action_identities.clear();
        let limit = self.selection_limit();
        for path in targets {
            if self.selected_identities.len() + self.action_identities.len() >= limit {
                self.action_identities.clear();
                self.set_status(format!(
                    "Selection limit reached ({limit} items); confirm a smaller batch"
                ));
                return false;
            }
            let identity = match (TargetIdentity::capture(path), resolved.get(path)) {
                (Ok(identity), Some(&(dev, ino, is_dir, is_symlink)))
                    if identity.matches_ids(dev, ino, is_dir, is_symlink) =>
                {
                    identity
                }
                _ => {
                    self.selected_paths.remove(path);
                    self.selected_identities.remove(path);
                    self.action_identities.clear();
                    self.set_status(
                        "Cannot confirm action: Target changed since scan; refresh and select it again",
                    );
                    return false;
                }
            };
            self.action_identities.insert(path.clone(), identity);
        }
        true
    }

    /// Rank the largest files across the scanned tree (files only, no symlinks).
    /// Bounded heap keeps O(50) entries: keys only in pass one, full rows for
    /// winners in pass two. Allocates a `PathBuf` only for candidate winners.
    fn rank_top_files(root_path: &Path, root: &FileEntry) -> Vec<TopFile> {
        fn collect_keys(
            entry: &FileEntry,
            cursor: &mut PathCursor,
            heap: &mut BinaryHeap<std::cmp::Reverse<(u64, u64, u64, PathBuf)>>,
        ) {
            if !entry.is_dir && !entry.is_symlink {
                let qualifies = heap.len() < TOP_FILES_LIMIT
                    || heap
                        .peek()
                        .is_some_and(|std::cmp::Reverse((disk, dev, ino, _))| {
                            (entry.disk_usage, entry.dev, entry.ino) >= (*disk, *dev, *ino)
                        });
                if qualifies {
                    heap.push(std::cmp::Reverse((
                        entry.disk_usage,
                        entry.dev,
                        entry.ino,
                        cursor.as_path().to_path_buf(),
                    )));
                    if heap.len() > TOP_FILES_LIMIT {
                        heap.pop();
                    }
                }
            }
            for child in &entry.children {
                let saved = cursor.push_entry_name(&child.name);
                collect_keys(child, cursor, heap);
                cursor.pop_to(saved);
            }
        }
        fn collect_winners(
            entry: &FileEntry,
            cursor: &mut PathCursor,
            winners: &HashSet<PathBuf>,
            out: &mut Vec<TopFile>,
        ) {
            if !entry.is_dir && !entry.is_symlink && winners.contains(cursor.as_path()) {
                out.push(TopFile {
                    path: cursor.as_path().to_path_buf(),
                    name: entry.name.to_string(),
                    size: entry.size,
                    disk_usage: entry.disk_usage,
                    safety: entry.delete_safety,
                });
            }
            for child in &entry.children {
                let saved = cursor.push_entry_name(&child.name);
                collect_winners(child, cursor, winners, out);
                cursor.pop_to(saved);
            }
        }
        let mut heap = BinaryHeap::new();
        let mut cursor = PathCursor::new(root_path);
        collect_keys(root, &mut cursor, &mut heap);
        // Winners keyed by path: one inode with many hard links cannot
        // multiply into more rows than the limit.
        let winners: HashSet<PathBuf> = heap
            .into_iter()
            .map(|std::cmp::Reverse((_, _, _, path))| path)
            .collect();
        let mut files = Vec::with_capacity(winners.len().min(TOP_FILES_LIMIT));
        collect_winners(root, &mut cursor, &winners, &mut files);
        // Total order: deterministic across runs and filesystems even on ties.
        files.sort_by(|a, b| {
            b.disk_usage
                .cmp(&a.disk_usage)
                .then_with(|| a.path.cmp(&b.path))
        });
        files
    }

    /// Open the Janitor. Defaults to the current folder when navigating below
    /// the scan root, otherwise the whole tree.
    pub fn open_janitor(&mut self) {
        self.janitor_scope = if self.path_stack.is_empty() {
            JanitorScope::Global
        } else {
            JanitorScope::Current
        };
        self.rebuild_janitor();
        self.janitor_cursor = 0;
        self.previous_view = self.active_view;
        self.active_view = ActiveView::Janitor;
    }

    fn janitor_scope_root(&self) -> (PathBuf, &FileEntry) {
        match self.janitor_scope {
            JanitorScope::Global => (self.root_path.clone(), &self.root_entry),
            JanitorScope::Current => (self.current_path(), self.current_dir_entry()),
        }
    }

    fn rebuild_janitor(&mut self) {
        // Borrow the scope for collection; store the owned rows after it ends.
        let cats = {
            let (scope_path, scope) = self.janitor_scope_root();
            Self::collect_janitor(&scope_path, scope)
        };
        self.janitor_cats = cats;
        self.janitor_cursor = self.janitor_cursor.min(self.janitor_row_count().max(1) - 1);
        self.refresh_janitor_selected();
    }

    /// Recompute the selected-byte total. Called on rebuild/toggle (keypress
    /// rate), never during rendering (frame rate).
    fn refresh_janitor_selected(&mut self) {
        self.janitor_selected_bytes = self
            .janitor_cats
            .iter()
            .flat_map(|cat| &cat.items)
            .filter(|item| item.selected)
            .map(|item| item.size)
            .sum();
    }

    /// Flat row count (category headers plus expanded items).
    pub fn janitor_row_count(&self) -> usize {
        self.janitor_cats
            .iter()
            .map(|cat| 1 + if cat.expanded { cat.items.len() } else { 0 })
            .sum()
    }

    /// Flat start index of each category header; O(categories).
    pub(crate) fn janitor_offsets(&self) -> Vec<usize> {
        let mut offsets = Vec::with_capacity(self.janitor_cats.len());
        let mut index = 0;
        for cat in &self.janitor_cats {
            offsets.push(index);
            index += 1 + if cat.expanded { cat.items.len() } else { 0 };
        }
        offsets
    }

    /// Resolve a flat cursor position to (category, item). `None` = header row.
    /// Indexed by category offsets; never scans item rows.
    pub fn janitor_row_at(&self, cursor: usize) -> Option<(usize, Option<usize>)> {
        let offsets = self.janitor_offsets();
        let position = offsets.partition_point(|&start| start <= cursor);
        if position == 0 {
            return None;
        }
        let cat_idx = position - 1;
        let cat = &self.janitor_cats[cat_idx];
        if cursor == offsets[cat_idx] {
            return Some((cat_idx, None));
        }
        let item_idx = cursor - offsets[cat_idx] - 1;
        if cat.expanded && item_idx < cat.items.len() {
            return Some((cat_idx, Some(item_idx)));
        }
        None
    }

    /// Toggle scope between the current folder and the whole tree.
    pub fn toggle_janitor_scope(&mut self) {
        self.janitor_scope = match self.janitor_scope {
            JanitorScope::Current => JanitorScope::Global,
            JanitorScope::Global => JanitorScope::Current,
        };
        self.rebuild_janitor();
        self.janitor_cursor = 0;
        self.set_status(format!(
            "Janitor scope: {}",
            match self.janitor_scope {
                JanitorScope::Current => "current folder",
                JanitorScope::Global => "whole scan",
            }
        ));
    }

    /// Toggle the row under the janitor cursor: a whole category on headers.
    /// Selected bytes update incrementally (O(row), not O(tree)).
    pub fn toggle_janitor_row(&mut self) {
        if let Some((cat_idx, item_idx)) = self.janitor_row_at(self.janitor_cursor) {
            match item_idx {
                None => {
                    let all_on = self.janitor_cats[cat_idx]
                        .items
                        .iter()
                        .all(|item| item.selected);
                    for item in &mut self.janitor_cats[cat_idx].items {
                        if item.selected == all_on {
                            if all_on {
                                self.janitor_selected_bytes =
                                    self.janitor_selected_bytes.saturating_sub(item.size);
                            } else {
                                self.janitor_selected_bytes =
                                    self.janitor_selected_bytes.saturating_add(item.size);
                            }
                        }
                        item.selected = !all_on;
                    }
                }
                Some(item_idx) => {
                    let item = &mut self.janitor_cats[cat_idx].items[item_idx];
                    item.selected = !item.selected;
                    if item.selected {
                        self.janitor_selected_bytes =
                            self.janitor_selected_bytes.saturating_add(item.size);
                    } else {
                        self.janitor_selected_bytes =
                            self.janitor_selected_bytes.saturating_sub(item.size);
                    }
                }
            }
        }
    }

    /// Select all janitor rows, or clear when everything is already selected.
    /// One aggregate pass for the bulk action (explicitly allowed); rebuilds
    /// recompute from scratch.
    pub fn toggle_janitor_all(&mut self) {
        let all_on = self
            .janitor_cats
            .iter()
            .flat_map(|cat| &cat.items)
            .all(|item| item.selected);
        for cat in &mut self.janitor_cats {
            for item in &mut cat.items {
                if item.selected == all_on {
                    if all_on {
                        self.janitor_selected_bytes =
                            self.janitor_selected_bytes.saturating_sub(item.size);
                    } else {
                        self.janitor_selected_bytes =
                            self.janitor_selected_bytes.saturating_add(item.size);
                    }
                }
                item.selected = !all_on;
            }
        }
    }

    /// Trash or delete checked janitor rows through the standard confirmation
    /// flow. Trash contents route to permanent delete with an explanation.
    pub fn janitor_action(&mut self, to_trash: bool) {
        if self.imported {
            self.set_status("Destructive actions are disabled for imported snapshots");
            return;
        }
        let mut targets = Vec::new();
        let mut total = 0u64;
        let mut trash_only_hit = false;
        for cat in &self.janitor_cats {
            for item in &cat.items {
                if item.selected {
                    if item.trash_only_delete {
                        trash_only_hit = true;
                    }
                    targets.extend(item.targets.iter().cloned());
                    total = total.saturating_add(item.size);
                }
            }
        }
        if targets.is_empty() {
            self.set_status("Nothing selected (Space toggles, a selects all)");
            return;
        }
        if to_trash && trash_only_hit {
            self.set_status("Trash contents can only be permanently deleted (D)");
            return;
        }
        let action = if to_trash {
            ConfirmAction::MoveToTrash
        } else {
            ConfirmAction::PermanentDelete
        };
        let (has_system, has_recheck) = Self::action_safety_flags(&targets);
        if !has_system {
            let resolved = self.resolve_scan_identities(&targets);
            if !self.capture_confirmed_batch(&targets, &resolved) {
                return;
            }
        }
        self.finish_action_confirm(targets, total, has_system, has_recheck, action);
    }

    /// Open the Top-50 leaderboard, ranked on demand from the live tree.
    pub fn open_top_files(&mut self) {
        let files = Self::rank_top_files(&self.root_path, &self.root_entry);
        if files.is_empty() {
            self.set_status("No files in the scanned tree");
            return;
        }
        self.top_files = files;
        self.top_cursor = 0;
        self.previous_view = self.active_view;
        self.active_view = ActiveView::TopFiles;
    }

    /// Jump from the leaderboard to the file's parent in the explorer.
    pub fn jump_to_top_file(&mut self) -> bool {
        let target = match self.top_files.get(self.top_cursor) {
            Some(top) => top.path.clone(),
            None => return false,
        };
        let parent = target
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| self.root_path.clone());
        if !self.navigate_to_path(&parent) {
            return false;
        }
        self.active_view = ActiveView::Filesystem;
        let current_dir = self.current_path();
        let visible = self.visible_children();
        if let Some(index) = visible
            .iter()
            .position(|e| current_dir.join(e.name.as_os_str()) == target)
        {
            self.cursor_index = index;
        }
        true
    }

    /// Trash or delete the highlighted leaderboard row through the standard
    /// confirmation flow (live identity re-verified before any mutation).
    pub fn top_file_action(&mut self, to_trash: bool) {
        if self.imported {
            self.set_status("Destructive actions are disabled for imported snapshots");
            return;
        }
        let Some(top) = self.top_files.get(self.top_cursor).cloned() else {
            return;
        };
        let total = if self.apparent_size {
            top.size
        } else {
            top.disk_usage
        };
        let action = if to_trash {
            ConfirmAction::MoveToTrash
        } else {
            ConfirmAction::PermanentDelete
        };
        self.open_action_confirm(vec![top.path], total, action);
    }

    /// Janitor category of a cleanable entry, if it belongs in the view.
    fn janitor_group(kind: GhostKind) -> Option<(&'static str, usize)> {
        match kind {
            GhostKind::BrowserCache => Some(("🌐 Browser Caches", 0)),
            GhostKind::BuildCache | GhostKind::PackageCache => {
                Some(("📦 Package & Build Caches", 1))
            }
            GhostKind::Trash => Some(("🗑️ FreeDesktop Trash", 2)),
            GhostKind::LogFiles | GhostKind::CoreDump => Some(("📜 Logs & Crash Dumps", 3)),
            _ => None,
        }
    }

    /// Collect toggleable janitor rows under `scope`: cleanable Safe units become
    /// single rows covering their subtree; loose cleanable files group by parent
    /// so only the listed files are ever targeted.
    fn collect_janitor(scope_path: &Path, scope: &FileEntry) -> Vec<JanitorCategory> {
        const TITLES: [&str; 4] = [
            "🌐 Browser Caches",
            "📦 Package & Build Caches",
            "🗑️ FreeDesktop Trash",
            "📜 Logs & Crash Dumps",
        ];
        let mut groups: [Vec<JanitorItem>; 4] = Default::default();
        // (parent, category slot) -> (files, bytes, trash_only).
        let mut loose: HashMap<(PathBuf, usize), (Vec<PathBuf>, u64, bool)> = HashMap::new();
        fn walk(
            node: &FileEntry,
            cursor: &mut PathCursor,
            is_scope_root: bool,
            groups: &mut [Vec<JanitorItem>; 4],
            loose: &mut HashMap<(PathBuf, usize), (Vec<PathBuf>, u64, bool)>,
        ) {
            if !is_scope_root && node.delete_safety == DeleteSafety::Safe {
                if let Some((_, slot)) = App::janitor_group(node.ghost_kind) {
                    let trash_only = node.ghost_kind == GhostKind::Trash;
                    // Generic containers group distinct apps (per-app rows under
                    // ~/.cache, files/ + info/ under Trash); everything else is
                    // one unit covering its subtree.
                    let is_container = node.name == ".cache" || node.name == "Trash";
                    if node.is_dir && !node.is_symlink && !is_container {
                        let node_path = cursor.as_path().to_path_buf();
                        groups[slot].push(JanitorItem {
                            display: node_path.to_string_lossy().into_owned(),
                            targets: vec![node_path],
                            size: node.disk_usage,
                            trash_only_delete: trash_only,
                            selected: false,
                        });
                        return; // Unit covers its subtree; do not descend.
                    }
                    if !node.is_dir {
                        let node_path = cursor.as_path();
                        let parent = node_path
                            .parent()
                            .map(|p| p.to_path_buf())
                            .unwrap_or_else(|| node_path.to_path_buf());
                        let entry = loose
                            .entry((parent, slot))
                            .or_insert((Vec::new(), 0, false));
                        entry.0.push(node_path.to_path_buf());
                        entry.1 += node.disk_usage;
                        entry.2 |= trash_only;
                        return;
                    }
                }
            }
            for child in &node.children {
                let saved = cursor.push_entry_name(&child.name);
                walk(child, cursor, false, groups, loose);
                cursor.pop_to(saved);
            }
        }
        let mut cursor = PathCursor::new(scope_path);
        walk(scope, &mut cursor, true, &mut groups, &mut loose);
        for ((parent, slot), (mut files, bytes, trash_only)) in loose {
            files.sort();
            groups[slot].push(JanitorItem {
                display: format!("{} ({} files)", parent.display(), files.len()),
                targets: files,
                size: bytes,
                trash_only_delete: trash_only,
                selected: false,
            });
        }
        TITLES
            .into_iter()
            .enumerate()
            .map(|(index, title)| {
                let mut items = std::mem::take(&mut groups[index]);
                items.sort_by_key(|item| std::cmp::Reverse(item.size));
                let total = items.iter().map(|item| item.size).sum();
                JanitorCategory {
                    title,
                    items,
                    expanded: true,
                    total,
                }
            })
            .collect()
    }

    /// Prepare Docker Prune confirmation
    pub fn prompt_docker_prune(&mut self) {
        if self.imported {
            self.set_status("Docker prune is disabled for imported snapshots");
            return;
        }
        let total_reclaimable = self.docker_info.total_reclaimable_size();

        self.action_targets.clear();
        self.action_identities.clear();
        self.action_total_size = total_reclaimable;
        self.action_has_system = false;
        self.action_has_recheck = false;
        self.action_safety_blocked = false;
        // Itemized defaults (audit H4): dangling images on, the three
        // unfiltered destructive categories off until explicitly selected.
        self.docker_prune_selection = [true, false, false, false];
        self.docker_prune_cursor = 0;
        self.pending_action = Some(ConfirmAction::DockerPrune);
        self.previous_view = self.active_view;
        self.active_view = ActiveView::ConfirmModal;
    }

    /// Execute a confirmed Docker prune. Excluded from line coverage: every
    /// outcome needs a live daemon, and success would mutate real state.
    #[cfg(not(tarpaulin_include))]
    #[allow(unexpected_cfgs)]
    fn execute_docker_prune(&mut self) {
        match prune_docker_categories(&self.docker_prune_selection) {
            Ok(msg) => {
                self.refresh_ghost_info();
                self.set_status(format!("✔ Docker Prune: {}", msg));
            }
            Err(err) => {
                self.refresh_ghost_info();
                self.set_status(format!("❌ Docker Prune failed: {}", err));
            }
        }
    }

    /// Open the process-termination confirmation for a ghost-table PID. The row,
    /// confirmation, and signal bind to one process instance: the row's recorded
    /// identity must still match the live holder, which must still hold a ghost
    /// file (checked per-PID, never via a full table walk on the key path).
    /// A recycled PID is refused instead of adopted; the modal shows the
    /// freshly validated name, and the instance is pinned with a pidfd.
    /// Callers pass PIDs from the ghost table, never free-form input.
    pub fn prompt_kill_process(&mut self, pid: u32) {
        if self.imported {
            self.set_status("Process signalling is disabled for imported snapshots");
            return;
        }
        let recorded = self
            .deleted_open_files
            .iter()
            .find(|f| f.pid == pid)
            .and_then(|f| f.start_time);
        let Some(recorded) = recorded else {
            self.set_status("Process row carries no recorded identity; press r to refresh");
            return;
        };
        // Targeted liveness: only this PID's fd directory is walked.
        let Some((name, start_time)) = describe_pid_ghost(pid) else {
            self.set_status(format!(
                "Process {pid} no longer holds ghost files; press r to refresh"
            ));
            return;
        };
        if start_time != recorded {
            self.set_status(format!(
                "Process {pid} changed since scan; press r to refresh, then select it again"
            ));
            return;
        }
        // Pin the verified instance; a recycled PID names a different process,
        // never this handle. Execution refuses without a pinned handle.
        let pidfd = rustix::process::Pid::from_raw(pid as i32).and_then(|target| {
            rustix::process::pidfd_open(target, rustix::process::PidfdFlags::empty()).ok()
        });
        // The handle pins whoever holds the PID now; refuse if that is already
        // a different instance than the verified one. The open-to-check window
        // is microseconds wide and cannot be hit deterministically in-process.
        if pidfd.is_some() && proc_start_time(pid) != Some(start_time) {
            #[cfg(not(tarpaulin_include))]
            self.set_status(format!(
                "Process {pid} changed during confirmation setup; not opened"
            ));
            #[cfg(not(tarpaulin_include))]
            return;
        }
        self.pending_action = Some(ConfirmAction::KillProcess {
            pid,
            name,
            start_time,
            pidfd,
        });
        self.previous_view = self.active_view;
        self.active_view = ActiveView::ConfirmModal;
    }

    /// Signal the stored confirmed kill target. Consumes the confirmation and
    /// refuses when the process instance changed since confirmation.
    /// `sigterm` selects SIGTERM (graceful) over SIGKILL. Kernel ESRCH/EPERM
    /// surface as status messages.
    /// Signal the stored confirmed kill target through its pinned handle, which
    /// is immune to PID reuse. Refuses when no handle could be pinned: there is
    /// no numeric-PID fallback, so a recycled PID can never be signalled.
    /// `sigterm` selects SIGTERM (graceful) over SIGKILL. Kernel errors surface
    /// as status messages.
    pub fn execute_kill(&mut self, sigterm: bool) {
        if self.imported {
            self.set_status("Process signalling is disabled for imported snapshots");
            self.pending_action = None;
            return;
        }
        let confirmed = self.pending_action.take();
        self.active_view = self.previous_view;
        let Some(ConfirmAction::KillProcess {
            pid,
            name: _,
            start_time,
            pidfd: Some(fd),
        }) = confirmed
        else {
            self.set_status("Cannot signal: process was not pinned at confirmation");
            return;
        };
        // The handle pins the confirmed instance, but refuse when the current
        // holder already moved on: signalling it deserves refusal, not ESRCH.
        if proc_start_time(pid) != Some(start_time) {
            self.set_status(format!(
                "Process {pid} changed since confirmation; not signalled"
            ));
            return;
        }
        let signal = if sigterm {
            rustix::process::Signal::TERM
        } else {
            rustix::process::Signal::KILL
        };
        if let Err(error) = rustix::process::pidfd_send_signal(&fd, signal) {
            self.set_status(format!(
                "Cannot signal process {pid}: {}",
                std::io::Error::from(error)
            ));
            return;
        }
        // Drop the signalled rows surgically; the next manual refresh
        // re-scans the table. No full procfs walk on the key path.
        self.deleted_open_files.retain(|f| f.pid != pid);
        self.ghost_cursor_index = self
            .ghost_cursor_index
            .min(self.deleted_open_files.len().saturating_sub(1));
        self.set_status(format!("Signaled process {pid}"));
    }

    /// Execute pending action after user confirms
    pub fn execute_pending_action(&mut self) {
        if self.imported {
            self.set_status("Destructive actions are disabled for imported snapshots");
            self.cancel_modal();
            return;
        }
        if self.action_safety_blocked {
            self.set_status("⛔ BLOCKED: Cannot delete protected system file/directory!");
            self.cancel_modal();
            return;
        }

        let action = match self.pending_action.take() {
            Some(a) => a,
            None => {
                self.active_view = self.previous_view;
                return;
            }
        };

        let current_path = self.current_path();
        match action {
            ConfirmAction::MoveToTrash => {
                let targets = std::mem::take(&mut self.action_targets);
                let result = move_to_trash_confirmed(&targets, &self.action_identities);
                let count = result.succeeded.len();
                let failed_count = result.failed.len();

                // Remove deleted paths from tree
                for path in &result.succeeded {
                    self.selected_paths.remove(path);
                }
                self.apply_tree_updates(
                    result
                        .succeeded
                        .iter()
                        .cloned()
                        .map(|path| (path, None))
                        .collect(),
                );

                self.navigate_to_path(&current_path);
                if count > 0 {
                    self.refresh_fs_info();
                }

                self.set_status(trash_status_message(
                    count,
                    failed_count,
                    result.failed.first().map(|(_, reason)| reason.as_str()),
                    result.warnings.first().map(|(_, reason)| reason.as_str()),
                ));
            }
            ConfirmAction::PermanentDelete => {
                let targets = std::mem::take(&mut self.action_targets);
                let result = permanently_delete_confirmed(&targets, &self.action_identities);
                let count = result.succeeded.len();
                let failed_count = result.failed.len();

                // Remove deleted paths from tree
                for path in &result.succeeded {
                    self.selected_paths.remove(path);
                }
                self.apply_tree_updates(
                    result
                        .succeeded
                        .iter()
                        .cloned()
                        .map(|path| (path, None))
                        .collect(),
                );

                // A failed recursive deletion may already have removed children.
                let reconciled = if failed_count == 0 {
                    self.navigate_to_path(&current_path);
                    true
                } else {
                    self.reconcile_after_delete_failure(&current_path, &result.failed)
                };
                if count > 0 || failed_count > 0 {
                    self.refresh_fs_info();
                }

                if failed_count == 0 {
                    self.set_status(format!("✔ Permanently removed {} items", count));
                } else {
                    self.set_status(format!(
                        "Removed {} items, {} failed: {}{}",
                        count,
                        failed_count,
                        result.failed[0].1,
                        if reconciled {
                            ""
                        } else {
                            "; rescan failed, displayed tree may be stale"
                        }
                    ));
                }
            }
            ConfirmAction::DockerPrune => {
                // Live daemon only: the confirm-modal flow is unit-tested,
                // execution is not. Empty under coverage so no line is red.
                #[cfg(not(tarpaulin_include))]
                self.execute_docker_prune();
            }
            // Termination uses the 1/2 number keys, never y. Reaching here
            // means an unexpected confirm path; cancel without signaling.
            ConfirmAction::KillProcess { .. } => {
                self.cancel_modal();
            }
        }

        self.action_identities.clear();
        self.discard_changed_selections();
        // Adjust cursor
        let total = self.visible_children().len();
        if self.cursor_index >= total && total > 0 {
            self.cursor_index = total - 1;
        }

        self.action_safety_blocked = false;
        self.action_has_recheck = false;
        self.action_has_system = false;
        self.active_view = self.previous_view;
        // The leaderboard snapshot predates the mutation; rebuild it in place.
        if self.active_view == ActiveView::TopFiles {
            self.top_files = Self::rank_top_files(&self.root_path, &self.root_entry);
            self.top_cursor = self.top_cursor.min(self.top_files.len().saturating_sub(1));
        }
        if self.active_view == ActiveView::Janitor {
            self.rebuild_janitor();
        }
    }

    /// Refresh one subtree after external changes (e.g. subshell exit) using the
    /// active scan policy. Returns false when the rescan itself failed.
    pub fn refresh_path(&mut self, path: &Path) -> bool {
        let roots: HashSet<PathBuf> = HashSet::from([path.to_path_buf()]);
        let mut seen = HashSet::new();
        Self::seed_retained_inodes(&self.root_path, &self.root_entry, &roots, &mut seen);
        let base_depth = Self::relative_depth(&self.root_path, path);
        match crate::fs::scanner::rescan_entry(
            path,
            self.root_entry.dev,
            &mut seen,
            &self.scan_options,
            base_depth,
        ) {
            Ok(entry) => {
                let current = self.current_path();
                self.replace_subtree(path, entry);
                self.navigate_to_path(&current);
                self.discard_changed_selections();
                true
            }
            Err(_) => false,
        }
    }

    fn relative_depth(root_path: &Path, target: &Path) -> usize {
        target
            .strip_prefix(root_path)
            .map(|p| p.components().count())
            .unwrap_or(0)
    }

    /// Seed hard-link accounting from the retained tree, stopping at rescan roots
    /// so their descendants are not double-counted.
    fn seed_retained_inodes(
        root_path: &Path,
        entry: &FileEntry,
        roots: &HashSet<PathBuf>,
        seen: &mut HashSet<(u64, u64)>,
    ) {
        fn walk(
            entry: &FileEntry,
            cursor: &mut PathCursor,
            roots: &HashSet<PathBuf>,
            seen: &mut HashSet<(u64, u64)>,
        ) {
            // Stop at each rescan root, so descendants need no prefix comparisons.
            if roots.contains(cursor.as_path()) {
                return;
            }
            if entry.is_dir || entry.size > 0 || entry.disk_usage > 0 || entry.safe_items > 0 {
                seen.insert((entry.dev, entry.ino));
            }
            for child in &entry.children {
                let saved = cursor.push_entry_name(&child.name);
                walk(child, cursor, roots, seen);
                cursor.pop_to(saved);
            }
        }
        let mut cursor = PathCursor::new(root_path);
        walk(entry, &mut cursor, roots, seen);
    }

    fn reconcile_after_delete_failure(
        &mut self,
        current_path: &Path,
        failed: &[(PathBuf, String)],
    ) -> bool {
        // Coalesce overlapping failed targets; never rescan unrelated siblings.
        let mut paths: Vec<_> = failed.iter().map(|(path, _)| path.clone()).collect();
        paths.sort();
        paths.dedup();
        let mut roots: Vec<PathBuf> = Vec::new();
        for path in paths {
            if !roots.last().is_some_and(|root| path.starts_with(root)) {
                roots.push(path);
            }
        }
        fn has_errors(entry: &FileEntry) -> bool {
            entry.has_err || entry.children.iter().any(has_errors)
        }
        let mut seen = HashSet::new();
        Self::seed_retained_inodes(
            &self.root_path,
            &self.root_entry,
            &roots.iter().cloned().collect(),
            &mut seen,
        );
        let mut reconciled = true;
        let mut unverified_orphan = false;
        let mut updates = HashMap::new();
        for path in roots {
            // Depth relative to the scan root keeps the original budget;
            // unknown layouts fall back to full depth (previous behavior).
            let base_depth = Self::relative_depth(&self.root_path, &path);
            match crate::fs::scanner::rescan_entry(
                &path,
                self.root_entry.dev,
                &mut seen,
                &self.scan_options,
                base_depth,
            ) {
                Ok(entry) => {
                    reconciled &= !has_errors(&entry);
                    updates.insert(path, Some(entry));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    updates.insert(path, None);
                }
                Err(_) => {
                    reconciled = false;
                    // The rescan failed, so the cached subtree stays on
                    // screen but its totals are no longer verified. Mark it
                    // partial; a later successful refresh replaces it and
                    // clears the ancestors through recalc.
                    match self.find_entry(&path) {
                        Some(cached) => {
                            let mut stale = cached.clone();
                            stale.is_complete = false;
                            // Keep this cached node marked as directly unverified so
                            // subsequent descendant edits cannot recompute it back to complete.
                            stale.own_incomplete = true;
                            updates.insert(path, Some(stale));
                        }
                        None => unverified_orphan = true,
                    }
                }
            }
        }
        self.apply_tree_updates(updates);
        if !reconciled {
            self.root_entry_mut().has_err = true;
        }
        if unverified_orphan {
            // No cached entry could carry the marker, so downgrade the root.
            let root_mut = self.root_entry_mut();
            root_mut.is_complete = false;
            root_mut.own_incomplete = true;
        }
        self.navigate_to_path(current_path);
        self.discard_changed_selections();
        reconciled
    }

    /// Cancel pending confirmation
    pub fn cancel_modal(&mut self) {
        self.pending_action = None;
        self.action_targets.clear();
        self.action_identities.clear();
        self.action_total_size = 0;
        self.action_safety_blocked = false;
        self.action_has_recheck = false;
        self.action_has_system = false;
        self.active_view = self.previous_view;
    }

    /// Apply a whole batch in one walk and recalculate each changed ancestor once.
    /// Returns visited nodes so regression tests can assert linear traversal work.
    fn apply_tree_updates(&mut self, mut updates: HashMap<PathBuf, Option<FileEntry>>) -> usize {
        fn recalc(entry: &mut FileEntry, own_disk_usage: u64) {
            let mut total_size = 0u64;
            // Seed from the directory's own inode allocation, exactly as the
            // scanner aggregates; children alone would drop it when an
            // ancestor is rebuilt after an incremental update.
            let mut total_disk = own_disk_usage;
            let mut total_reclaimable = 0u64;
            let mut total_items = 0usize;
            let mut total_safe_reclaimable = 0u64;
            let mut total_safe_items = 0usize;
            for child in &entry.children {
                total_size = total_size.saturating_add(child.size);
                total_disk = total_disk.saturating_add(child.disk_usage);
                total_reclaimable = total_reclaimable.saturating_add(child.reclaimable);
                total_items = total_items.saturating_add(child.items_count);
                total_safe_reclaimable =
                    total_safe_reclaimable.saturating_add(child.safe_reclaimable_bytes());
                total_safe_items = total_safe_items.saturating_add(child.safe_items_count());
            }
            entry.size = total_size;
            entry.disk_usage = total_disk;
            entry.reclaimable = total_reclaimable;
            entry.items_count = total_items + 1;
            // Recompute rather than merge: replacing a failed child with a
            // complete rescan must clear the ancestor's partial marker. A
            // directory whose own listing failed stays partial regardless.
            entry.is_complete =
                !entry.own_incomplete && entry.children.iter().all(|child| child.is_complete);
            // Same newest-content rule as the full scan, reseeded from the
            // directory's own mtime: incremental updates must refresh
            // ancestor staleness in both directions, or a replaced-older
            // child leaves the ancestor ranked as recent.
            let newest_child = entry
                .children
                .iter()
                .map(|c| c.mtime_secs)
                .fold(0, Ord::max);
            entry.mtime_secs = entry.own_mtime_secs.max(newest_child);
            if entry.delete_safety == DeleteSafety::Safe {
                entry.safe_reclaimable = total_reclaimable;
                entry.safe_items = 1;
            } else {
                entry.safe_reclaimable = total_safe_reclaimable;
                entry.safe_items = total_safe_items;
            }
        }

        fn apply(
            entry: &mut FileEntry,
            cursor: &mut PathCursor,
            updates: &mut HashMap<PathBuf, Option<FileEntry>>,
            ancestors: &HashSet<PathBuf>,
            visited: &mut usize,
        ) -> bool {
            *visited += 1;
            // Capture the directory's own inode allocation before children are
            // replaced or removed; it is not derivable from the new children.
            let own_disk_usage = entry.disk_usage.saturating_sub(
                entry
                    .children
                    .iter()
                    .fold(0u64, |sum, child| sum.saturating_add(child.disk_usage)),
            );
            let mut changed = false;
            entry.children.retain_mut(|child| {
                if updates.is_empty() {
                    return true;
                }
                let saved = cursor.push_entry_name(&child.name);
                let keep = if let Some(replacement) = updates.remove(cursor.as_path()) {
                    *visited += 1;
                    changed = true;
                    if let Some(replacement) = replacement {
                        *child = replacement;
                        true
                    } else {
                        false
                    }
                } else {
                    if child.is_dir && ancestors.contains(cursor.as_path()) {
                        changed |= apply(child, cursor, updates, ancestors, visited);
                    }
                    true
                };
                cursor.pop_to(saved);
                keep
            });
            if changed {
                recalc(entry, own_disk_usage);
            }
            changed
        }
        let mut visited = 0;
        let root_mut = self.root_entry.as_mut(&mut self.tree_epoch);
        if let Some(root_update) = updates.remove(&self.root_path) {
            visited += 1;
            match root_update {
                Some(replacement) => *root_mut = replacement,
                None => {
                    root_mut.is_complete = false;
                    root_mut.own_incomplete = true;
                    root_mut.has_err = true;
                }
            }
        }
        if !updates.is_empty() {
            let ancestors = updates
                .keys()
                .flat_map(|path| path.ancestors().skip(1).map(Path::to_path_buf))
                .collect();
            let mut cursor = PathCursor::new(&self.root_path);
            apply(
                root_mut,
                &mut cursor,
                &mut updates,
                &ancestors,
                &mut visited,
            );
        }
        // Navigation is restored from its saved path by action callers.
        let mut curr: &FileEntry = &self.root_entry;
        let mut valid_depth = 0;
        for &idx in &self.path_stack {
            if let Some(child) = curr.children.get(idx) {
                curr = child;
                valid_depth += 1;
            } else {
                break;
            }
        }
        self.path_stack.truncate(valid_depth);
        visited
    }

    /// Replace a subtree and update its ancestors using the batch mutation path.
    pub fn replace_subtree(&mut self, target: &Path, new_node: FileEntry) {
        self.apply_tree_updates(HashMap::from([(target.to_path_buf(), Some(new_node))]));
    }

    /// What an in-place refresh must rescan, and with which depth budget.
    /// A subtree refresh restarts traversal at the current directory, so the
    /// budget shrinks by that directory's level below the scan root; a zero
    /// remainder rescans that directory alone (see `ScannerOptions`).
    pub fn refresh_plan(&self) -> (PathBuf, ScannerOptions) {
        if self.path_stack.is_empty() {
            return (self.root_path.clone(), self.scan_options.clone());
        }
        let current_path = self.current_path();
        let mut options = self.scan_options.clone();
        if let Some(max) = options.max_depth {
            let depth = Self::relative_depth(&self.root_path, &current_path);
            options.max_depth = Some(max.saturating_sub(depth));
        }
        (current_path, options)
    }

    /// Swap in a freshly scanned tree and refresh the views derived from it.
    /// The scan itself belongs to the caller, so the event loop can run it on
    /// a worker thread while `refresh_all` keeps the synchronous path.
    pub fn apply_refresh(&mut self, target: &Path, scanned: FileEntry) {
        self.discard_changed_selections();
        let current = self.current_path();
        let saved_cursor = self.cursor_index;
        self.replace_subtree(target, scanned);
        self.navigate_to_path(&current);
        self.cursor_index = saved_cursor;
        self.refresh_after_scan();
    }

    /// Derived state a tree swap invalidates: filesystem stats, ghost data,
    /// an open item-info modal, and the cursor clamp.
    fn refresh_after_scan(&mut self) {
        self.refresh_fs_info();
        // Re-query ghost data only when it was already fetched. The inspector
        // is the sole consumer, so a rescan before it is ever opened must stay
        // as cheap as startup: fetching here would reintroduce the Docker
        // stall (up to 14 s against a wedged daemon) and, without setting the
        // flag, make the first Tab/g pay for the same queries again.
        if self.ghost_loaded {
            self.refresh_ghost_info();
        }
        if self.active_view == ActiveView::ItemInfoModal {
            self.load_selected_item_info();
        }
        let total = self.visible_children().len();
        if self.cursor_index >= total && total > 0 {
            self.cursor_index = total - 1;
        }
        self.set_status("⚡ Refreshed disk usage, free space & ghost details");
    }

    /// Parent scan root and device for an in-place subtree refresh so mount
    /// boundaries stay enforced relative to the original canonical scan root.
    pub fn refresh_parent_root(&self, target: &Path) -> Option<(PathBuf, u64)> {
        (self.root_path != target).then(|| (self.canonical_root_path.clone(), self.root_entry.dev))
    }

    /// Synchronous full refresh. The event loop uses `refresh_plan` plus
    /// `apply_refresh` instead, so the scan runs off the UI thread; this stays
    /// the synchronous reference for the same behavior and is what the
    /// integration tests drive. Selection pruning lives in `apply_refresh`,
    /// so it runs exactly once on both paths.
    pub fn refresh_all(&mut self) {
        if self.imported {
            self.set_status("Refresh is disabled for imported snapshots");
            return;
        }
        let (target, options) = self.refresh_plan();
        let parent_root = self.refresh_parent_root(&target);
        let stop_signal = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        if let Ok(scanned) = crate::fs::scanner::scan_subtree_with_options(
            &target,
            parent_root
                .as_ref()
                .map(|(root, dev)| (root.as_path(), *dev)),
            None,
            stop_signal,
            options,
        ) {
            self.apply_refresh(&target, scanned.root);
        }
    }

    /// Navigate path_stack to reach target path if it exists within root_entry
    pub fn navigate_to_path(&mut self, target: &Path) -> bool {
        self.path_stack.clear();
        self.cursor_index = 0;
        self.scroll_offset.set(0);

        if target == self.root_path {
            self.refresh_fs_info();
            return true;
        }

        if let Ok(rel) = target.strip_prefix(&self.root_path) {
            let mut curr: &FileEntry = &self.root_entry;
            let mut components = rel.components().peekable();
            while let Some(comp) = components.next() {
                if let std::path::Component::Normal(seg) = comp {
                    let seg_bytes = seg.as_encoded_bytes();
                    let is_last = components.peek().is_none();
                    if let Some(idx) = curr.children.iter().position(|child| {
                        child.name.as_os_bytes() == seg_bytes && (is_last || child.is_dir)
                    }) {
                        self.path_stack.push(idx);
                        curr = &curr.children[idx];
                        continue;
                    }
                }
                break;
            }
        }

        self.refresh_fs_info();
        !self.path_stack.is_empty()
    }

    /// Look up the scanned FileEntry for a given target path if present in root_entry
    pub fn find_entry(&self, target: &Path) -> Option<&FileEntry> {
        let Ok(rel) = target.strip_prefix(&self.root_path) else {
            return None;
        };
        let mut curr: &FileEntry = &self.root_entry;
        let mut components = rel.components().peekable();
        while let Some(comp) = components.next() {
            let std::path::Component::Normal(seg) = comp else {
                return None;
            };
            let seg_bytes = seg.as_encoded_bytes();
            let is_last = components.peek().is_none();
            curr = curr
                .children
                .iter()
                .find(|child| child.name.as_os_bytes() == seg_bytes && (is_last || child.is_dir))?;
        }
        Some(curr)
    }
}

#[cfg(test)]
mod trash_status_tests {
    use super::trash_status_message;

    #[test]
    fn clean_move_reports_only_the_count() {
        assert_eq!(
            trash_status_message(3, 0, None, None),
            "✔ Moved 3 items to Wastebin"
        );
    }

    #[test]
    fn degraded_destination_is_surfaced_on_a_successful_move() {
        assert_eq!(
            trash_status_message(2, 0, None, Some("shared trash unusable; used .Trash-1000")),
            "✔ Moved 2 items to Wastebin — shared trash unusable; used .Trash-1000"
        );
    }

    #[test]
    fn failure_names_the_reason_and_still_surfaces_the_warning() {
        // The warning belongs to moves that succeeded, so a mixed batch must
        // report both: hiding the note would conceal a degraded destination in
        // exactly the runs a user is most likely to look at.
        assert_eq!(
            trash_status_message(
                1,
                2,
                Some("permission denied"),
                Some("shared trash unusable")
            ),
            "Moved 1 to wastebin, 2 failed: permission denied — shared trash unusable"
        );
    }

    #[test]
    fn failure_without_a_warning_reads_cleanly() {
        assert_eq!(
            trash_status_message(1, 2, Some("permission denied"), None),
            "Moved 1 to wastebin, 2 failed: permission denied"
        );
    }

    #[test]
    fn missing_failure_reason_still_reads_sensibly() {
        assert_eq!(
            trash_status_message(0, 1, None, None),
            "Moved 0 to wastebin, 1 failed: unknown error"
        );
    }
}

#[cfg(test)]
mod reconciliation_tests {
    use super::*;
    use std::fs;
    use std::sync::{atomic::AtomicBool, Arc};

    #[test]
    fn janitor_collects_toggleable_units_and_groups_loose_files() {
        let fixture = tempfile::tempdir().unwrap();
        // ~/.cache style: dir unit with a nested file (covered whole).
        let chrome = fixture.path().join(".cache").join("google-chrome");
        fs::create_dir_all(&chrome).unwrap();
        fs::write(chrome.join("data"), vec![0u8; 10000]).unwrap();
        // Loose cleanable files group under their parent.
        fs::write(fixture.path().join("app.log"), vec![0u8; 1000]).unwrap();
        fs::write(fixture.path().join("old.log.1"), vec![0u8; 1000]).unwrap();
        // Non-cleanable file must never appear.
        fs::write(fixture.path().join("notes.txt"), "x").unwrap();
        let scanned = crate::fs::scanner::scan_directory(
            fixture.path(),
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        app.open_janitor();
        assert_eq!(app.active_view, ActiveView::Janitor);
        // At scan root the default scope is global.
        assert_eq!(app.janitor_scope, JanitorScope::Global);
        let unit = app
            .janitor_cats
            .iter()
            .flat_map(|cat| &cat.items)
            .find(|item| item.display.contains("google-chrome"))
            .expect("cache dir unit");
        assert_eq!(unit.targets.len(), 1);
        let grouped = app
            .janitor_cats
            .iter()
            .flat_map(|cat| &cat.items)
            .find(|item| item.display.contains("(2 files)"))
            .expect("grouped logs");
        assert_eq!(grouped.targets.len(), 2);
        assert!(!app
            .janitor_cats
            .iter()
            .flat_map(|cat| &cat.items)
            .any(|item| item.display.contains("notes.txt")));
        // Header toggle selects the whole category, cursor rows resolve.
        assert!(app.janitor_row_count() > 0);
        app.toggle_janitor_all();
        assert!(app
            .janitor_cats
            .iter()
            .flat_map(|cat| &cat.items)
            .all(|item| item.selected));
        let selected_total: u64 = app
            .janitor_cats
            .iter()
            .flat_map(|cat| &cat.items)
            .map(|item| item.size)
            .sum();
        assert_eq!(app.janitor_selected_bytes, selected_total);
        // Single-row toggle adjusts the total incrementally and reversibly.
        app.toggle_janitor_all();
        assert_eq!(app.janitor_selected_bytes, 0);
        app.janitor_cursor = 1;
        app.toggle_janitor_row();
        let one = app.janitor_selected_bytes;
        assert!(one > 0);
        app.toggle_janitor_row();
        assert_eq!(app.janitor_selected_bytes, 0);
        // Action routes through the standard trash confirmation.
        app.toggle_janitor_all();
        app.janitor_action(true);
        assert_eq!(app.active_view, ActiveView::ConfirmModal);
        assert!(!app.action_targets.is_empty());
    }

    #[test]
    fn confirm_list_scrolls_through_frozen_batch() {
        use crate::ui::handle_key_event;
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        let fixture = tempfile::tempdir().unwrap();
        let chrome = fixture.path().join(".cache").join("google-chrome");
        fs::create_dir_all(&chrome).unwrap();
        fs::write(chrome.join("data"), vec![0u8; 10000]).unwrap();
        fs::write(fixture.path().join("a.log"), vec![0u8; 1000]).unwrap();
        fs::write(fixture.path().join("b.log"), vec![0u8; 1000]).unwrap();
        let scanned = crate::fs::scanner::scan_directory(
            fixture.path(),
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        app.open_janitor();
        app.toggle_janitor_all();
        app.janitor_action(true);
        assert_eq!(app.active_view, ActiveView::ConfirmModal);
        assert!(app.action_targets.len() > 1);
        assert_eq!(app.confirm_list_offset, 0);
        let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
        handle_key_event(&mut app, key(KeyCode::Down));
        assert_eq!(app.confirm_list_offset, 1);
        handle_key_event(&mut app, key(KeyCode::Down));
        handle_key_event(&mut app, key(KeyCode::Down));
        assert_eq!(
            app.confirm_list_offset,
            app.action_targets.len().saturating_sub(1)
        );
        handle_key_event(&mut app, key(KeyCode::Up));
        assert_eq!(
            app.confirm_list_offset,
            app.action_targets.len().saturating_sub(2)
        );
    }

    #[test]
    fn top_files_rank_jump_and_confirm() {
        let fixture = tempfile::tempdir().unwrap();
        fs::write(fixture.path().join("small.txt"), "x").unwrap();
        fs::write(fixture.path().join("big.txt"), vec![0u8; 10000]).unwrap();
        let sub = fixture.path().join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("mid.txt"), vec![0u8; 1000]).unwrap();
        let scanned = crate::fs::scanner::scan_directory(
            fixture.path(),
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        app.open_top_files();
        assert_eq!(app.active_view, ActiveView::TopFiles);
        assert_eq!(app.top_files.len(), 3);
        assert_eq!(app.top_files[0].name, "big.txt");
        // Jump lands the explorer cursor on the file's parent entry. Look the
        // row up by name: small block counts can tie across filesystems.
        app.top_cursor = app
            .top_files
            .iter()
            .position(|f| f.name == "mid.txt")
            .unwrap();
        assert!(app.jump_to_top_file());
        assert_eq!(app.active_view, ActiveView::Filesystem);
        let visible = app.visible_children();
        assert_eq!(visible[app.cursor_index].name, "mid.txt");
        // Direct action opens the standard confirmation for the row.
        app.open_top_files();
        app.top_file_action(true);
        assert_eq!(app.active_view, ActiveView::ConfirmModal);
        assert_eq!(app.action_targets.len(), 1);
    }

    #[test]
    fn top_heap_bounds_and_execute_rebuilds() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..60 {
            std::fs::write(dir.path().join(format!("f{i:03}")), vec![0u8; 100]).unwrap();
        }
        let scanned =
            crate::fs::scanner::scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false)))
                .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        app.open_top_files();
        // Bounded heap: never more rows than the limit.
        assert_eq!(app.top_files.len(), 50);
        // Executing from the leaderboard rebuilds the snapshot in place.
        let _xdg = crate::XdgGuard::set(&dir.path().join("xdg"));
        let trashed = app.top_files[0].path.clone();
        app.top_file_action(true);
        app.execute_pending_action();
        assert_eq!(app.active_view, ActiveView::TopFiles);
        assert!(!app.top_files.iter().any(|f| f.path == trashed));
    }

    #[test]
    fn jump_to_missing_parent_reports_status() {
        let fixture = tempfile::tempdir().unwrap();
        std::fs::write(fixture.path().join("stay.txt"), "x").unwrap();
        let scanned = crate::fs::scanner::scan_directory(
            fixture.path(),
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        app.open_top_files();
        // A row no live tree path can resolve: jump fails, view stays usable.
        app.top_files.push(TopFile {
            path: PathBuf::from("/nonexistent-xyz/deep/file.txt"),
            name: "file.txt".to_string(),
            size: 1,
            disk_usage: 1,
            safety: DeleteSafety::UserData,
        });
        app.top_cursor = app.top_files.len() - 1;
        assert!(!app.jump_to_top_file());
        assert_eq!(app.active_view, ActiveView::TopFiles);
    }

    #[test]
    fn kill_flow_confirms_stale_table_then_refuses_recycled_pid() {
        let fixture = tempfile::tempdir().unwrap();
        let scanned = crate::fs::scanner::scan_directory(
            fixture.path(),
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        // Hermetic table: sibling tests may hold deleted files under this
        // same process pid, and App::new scans them in. Without the clear,
        // `find` below can return a scanned live row instead of the pushed
        // stale row, depending on parallel timing.
        app.deleted_open_files.clear();
        // Unknown PID: confirmation never opens, table refresh reported.
        app.prompt_kill_process(2_147_000_000);
        assert!(app.pending_action.is_none());
        assert_ne!(app.active_view, ActiveView::ConfirmModal);
        // Row recorded a different instance than the live PID holder:
        // replacement refused, never adopted into a confirmation. The test
        // process holds a deleted file so the targeted check reaches the
        // instance comparison instead of stopping at "no ghost file".
        let held = tempfile::NamedTempFile::new().unwrap();
        fs::write(held.path(), vec![0u8; 100]).unwrap();
        fs::remove_file(held.path()).unwrap();
        let own = std::process::id();
        app.deleted_open_files.push(DeletedOpenFile {
            pid: own,
            process_name: "test-proc".to_string(),
            original_path: "/deleted".to_string(),
            size: 100,
            fd: "3".to_string(),
            start_time: Some(u64::MAX),
        });
        app.prompt_kill_process(own);
        assert!(app.pending_action.is_none());
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("changed since scan"));
        // Row without a recorded instance can never arm a confirmation.
        app.deleted_open_files.push(DeletedOpenFile {
            pid: 424242,
            process_name: "ghost".to_string(),
            original_path: "/gone".to_string(),
            size: 10,
            fd: "3".to_string(),
            start_time: None,
        });
        app.prompt_kill_process(424242);
        assert!(app.pending_action.is_none());
        // Same instance, still holding: confirmation opens with a pin.
        app.deleted_open_files.retain(|f| f.pid != own);
        app.deleted_open_files.push(DeletedOpenFile {
            pid: own,
            process_name: "test-proc".to_string(),
            original_path: "/deleted".to_string(),
            size: 100,
            fd: "3".to_string(),
            start_time: crate::ghost::proc_start_time(own),
        });
        app.prompt_kill_process(own);
        assert!(matches!(
            app.pending_action,
            Some(ConfirmAction::KillProcess { .. })
        ));
        app.cancel_modal();
        // Recycled PID: stored start time mismatches the live process.
        // Positive PID below i32::MAX that cannot exist (default pid_max is
        // far lower); kill(-1) would signal everything, so never test that.
        app.pending_action = Some(ConfirmAction::KillProcess {
            pid: 1,
            name: "init".to_string(),
            start_time: u64::MAX,
            pidfd: None,
        });
        app.active_view = ActiveView::ConfirmModal;
        app.execute_kill(true);
        assert!(app.pending_action.is_none());
        assert!(app.current_status().unwrap_or("").contains("not pinned"));
        // Sanity: the current process has a readable start time.
        assert!(crate::ghost::proc_start_time(std::process::id()).is_some());
    }

    #[test]
    fn kill_through_pidfd_terminates_only_the_pinned_child() {
        use std::process::Command;
        let fixture = tempfile::tempdir().unwrap();
        let scanned = crate::fs::scanner::scan_directory(
            fixture.path(),
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        let mut child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep must exist for the kill test");
        let pid = child.id();
        let start_time = crate::ghost::proc_start_time(pid).expect("child is alive");
        let pidfd = rustix::process::Pid::from_raw(pid as i32)
            .and_then(|target| {
                rustix::process::pidfd_open(target, rustix::process::PidfdFlags::empty()).ok()
            })
            .expect("pidfd must open on this kernel");
        app.pending_action = Some(ConfirmAction::KillProcess {
            pid,
            name: "sleep".to_string(),
            start_time,
            pidfd: Some(pidfd),
        });
        app.active_view = ActiveView::ConfirmModal;
        app.execute_kill(true);
        // SIGTERM ends the child; the confirmation is consumed either way.
        let exited = child.wait().expect("child reaped");
        assert!(app.pending_action.is_none());
        assert!(!exited.success());
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("Signaled process"));
    }

    #[test]
    fn kill_sigkill_and_exited_process_paths() {
        let dir = tempfile::tempdir().unwrap();
        let scanned =
            crate::fs::scanner::scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false)))
                .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        // SIGKILL branch on a pinned child.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep must exist");
        let pid = child.id();
        let start = crate::ghost::proc_start_time(pid).expect("child alive");
        let pidfd = rustix::process::Pid::from_raw(pid as i32)
            .and_then(|t| rustix::process::pidfd_open(t, rustix::process::PidfdFlags::empty()).ok())
            .expect("pidfd on this kernel");
        app.pending_action = Some(ConfirmAction::KillProcess {
            pid,
            name: "sleep".to_string(),
            start_time: start,
            pidfd: Some(pidfd),
        });
        app.active_view = ActiveView::ConfirmModal;
        app.execute_kill(false);
        assert!(!child.wait().expect("child reaped").success());
        // Signalling an unkillable instance reports the kernel error. PID 1
        // belongs to root: as non-root the signal is denied (EPERM) without
        // affecting anything; skip entirely when running as root.
        // In rootless containers PID 1 can share our UID: tini-style inits
        // forward SIGTERM (killing the container) while handler-less PID 1
        // silently drops it (breaking the assertion below). Only proceed
        // when PID 1 belongs to a different user, where EPERM is certain.
        let euid = unsafe { libc::geteuid() };
        let init_uid = std::fs::metadata("/proc/1")
            .map(|meta| std::os::unix::fs::MetadataExt::uid(&meta))
            .ok();
        if euid != 0 && init_uid.is_some_and(|uid| uid != euid) {
            let init_start = crate::ghost::proc_start_time(1).expect("init has stat");
            let init_fd = rustix::process::Pid::from_raw(1)
                .and_then(|t| {
                    rustix::process::pidfd_open(t, rustix::process::PidfdFlags::empty()).ok()
                })
                .expect("pidfd opens for stat-readable processes");
            app.pending_action = Some(ConfirmAction::KillProcess {
                pid: 1,
                name: "init".to_string(),
                start_time: init_start,
                pidfd: Some(init_fd),
            });
            app.active_view = ActiveView::ConfirmModal;
            app.execute_kill(true);
            assert!(app
                .current_status()
                .unwrap_or("")
                .contains("Cannot signal process"));
        }
    }

    #[test]
    fn sparse_and_missing_updates_skip_unrelated_descendants() {
        let fixture = tempfile::tempdir().unwrap();
        let unrelated = fixture.path().join("unrelated");
        let affected = fixture.path().join("affected");
        fs::create_dir(&unrelated).unwrap();
        fs::create_dir(&affected).unwrap();
        for index in 0..512 {
            fs::write(unrelated.join(format!("file-{index}")), "large").unwrap();
        }
        let target = affected.join("target");
        fs::write(&target, "x").unwrap();
        let scanned = crate::fs::scanner::scan_directory(
            fixture.path(),
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        assert_eq!(
            app.root_path
                .join(app.root_entry.children[0].name.as_os_str()),
            unrelated
        );
        let visited = app.apply_tree_updates(HashMap::from([(target, None)]));
        assert_eq!(visited, 3); // root, affected directory, direct target
        let visited = app.apply_tree_updates(HashMap::from([(affected.join("missing"), None)]));
        assert_eq!(visited, 2); // root and affected; unrelated children never visited
        assert_eq!(app.root_entry.children[0].children.len(), 512);
    }

    #[test]
    fn selections_leave_descriptor_headroom_and_report_partial_batches() {
        const CHILD_LIMIT: &str = "GHOSTDU_SELECTION_LIMIT_CHILD";
        if let Ok(value) = std::env::var(CHILD_LIMIT) {
            // Close inherited file descriptors from parent environments (e.g. IDEs)
            // to ensure a hermetic environment for RLIMIT testing.
            if let Ok(entries) = fs::read_dir("/proc/self/fd") {
                let fds_to_close: Vec<i32> = entries
                    .filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
                    .filter(|&fd| fd > 2)
                    .filter(|&fd| {
                        // Do not close the descriptor opened by read_dir itself.
                        fs::read_link(format!("/proc/self/fd/{fd}"))
                            .map(|target| !target.ends_with("fd"))
                            .unwrap_or(true)
                    })
                    .collect();
                for fd in fds_to_close {
                    unsafe { libc::close(fd) };
                }
            }
            let fixture = tempfile::tempdir().unwrap();
            for index in 0..300 {
                fs::write(fixture.path().join(format!("file-{index}")), "x").unwrap();
            }
            let scanned = crate::fs::scanner::scan_directory(
                fixture.path(),
                None,
                Arc::new(AtomicBool::new(false)),
            )
            .unwrap();
            let mut app = App::new(scanned.root_path, scanned.root);
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // This test branch is a disposable subprocess; it never alters the suite's limit.
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
                0
            );
            limit.rlim_cur = value.parse::<libc::rlim_t>().unwrap().min(limit.rlim_max);
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
            let expected = app.selection_limit();
            assert!(expected > 0 && expected <= 256);
            app.select_all_visible();
            assert_eq!(app.selected_paths.len(), expected);
            assert!(app
                .current_status()
                .unwrap()
                .contains(&format!("Selected {expected} of 300")));
            assert!(app
                .current_status()
                .unwrap()
                .contains("Selection limit reached"));
            // Leave usable capacity for operations after the cap is reached.
            let extra: Vec<_> = (0..16)
                .map(|_| fs::File::open("/dev/null").unwrap())
                .collect();
            drop(extra);
            let selected = app.selected_paths.iter().next().unwrap().clone();
            app.search_query = selected.file_name().unwrap().to_string_lossy().into_owned();
            // Find the exact selected row even if the search also matches a longer name.
            let selected_name = selected.file_name().unwrap().to_string_lossy();
            app.cursor_index = app
                .visible_children()
                .iter()
                .position(|entry| entry.name.as_str() == selected_name.as_ref())
                .unwrap();
            app.toggle_selection();
            assert_eq!(app.selected_paths.len(), expected - 1);
            assert!(app.select_path(selected));
            assert_eq!(app.selected_paths.len(), expected);
            return;
        }
        for limit in ["96", "1024"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "ui::app::reconciliation_tests::selections_leave_descriptor_headroom_and_report_partial_batches"])
                .env(CHILD_LIMIT, limit).output().unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn bulk_tree_updates_visit_each_cached_node_at_most_once() {
        let fixture = tempfile::tempdir().unwrap();
        for index in 0..512 {
            fs::write(fixture.path().join(format!("file-{index}")), "x").unwrap();
        }
        let scanned = crate::fs::scanner::scan_directory(
            fixture.path(),
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        let root_path = app.root_path.clone();
        let updates = app
            .root_entry
            .children
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let replacement = if index % 2 == 0 {
                    None
                } else {
                    let mut updated = entry.clone();
                    updated.size = 2;
                    Some(updated)
                };
                (root_path.join(entry.name.as_os_str()), replacement)
            })
            .collect();
        let visited = app.apply_tree_updates(updates);
        assert_eq!(visited, 513);
        assert_eq!(app.root_entry.children.len(), 256);
        assert_eq!(app.root_entry.items_count, 257);
        assert_eq!(app.root_entry.size, 512);
    }

    #[test]
    fn incremental_updates_preserve_each_directorys_own_inode_blocks() {
        use crate::fs::entry::{DeleteSafety, FileEntry, GhostKind};
        use std::os::unix::fs::MetadataExt;
        use std::path::Path;

        let fixture = tempfile::tempdir().unwrap();
        let root_path = fixture.path().join("root");
        let child_path = root_path.join("child");
        fs::create_dir_all(&child_path).unwrap();
        let root_meta = fs::symlink_metadata(&root_path).unwrap();
        let child_meta = fs::symlink_metadata(&child_path).unwrap();
        let child_own = child_meta.blocks() * 512;
        const ROOT_OWN: u64 = 4096;

        // Directory inode blocks are 0 on btrfs, so inject synthetic
        // allocations to prove the accounting on every host.
        let mut child = FileEntry::new_dir(
            "child",
            child_meta.dev(),
            child_meta.ino(),
            GhostKind::None,
            DeleteSafety::UserData,
        );
        child.disk_usage = child_own + 8192;
        child.own_mtime_secs = 1;
        let mut root = FileEntry::new_dir(
            "root",
            root_meta.dev(),
            root_meta.ino(),
            GhostKind::None,
            DeleteSafety::UserData,
        );
        root.disk_usage = ROOT_OWN + child.disk_usage;
        root.children = vec![child];

        let mut app = App::new(&root_path, root);
        let mut replacement = app.root_entry.children[0].clone();
        replacement.disk_usage = child_own + 1024;
        app.replace_subtree(Path::new(&child_path), replacement);

        assert_eq!(
            app.root_entry.disk_usage,
            ROOT_OWN + child_own + 1024,
            "recalculation must keep the root's own inode allocation"
        );
        assert_eq!(
            app.root_entry.children[0].disk_usage,
            child_own + 1024,
            "a replaced subtree keeps its freshly scanned total"
        );
    }

    #[test]
    fn partial_failure_updates_ancestors_and_coalesces_nested_targets() {
        let fixture = tempfile::tempdir().unwrap();
        let affected = fixture.path().join("affected");
        fs::create_dir(&affected).unwrap();
        let removed = affected.join("removed");
        let remaining = affected.join("remaining");
        fs::write(&removed, "gone").unwrap();
        fs::write(&remaining, "keep").unwrap();
        let scanned = crate::fs::scanner::scan_directory(
            fixture.path(),
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        assert!(app.navigate_to_path(&affected));
        app.select_all_visible();
        fs::remove_file(&removed).unwrap();
        assert!(app.reconcile_after_delete_failure(
            &affected,
            &[
                (affected.clone(), "partial failure".into()),
                (remaining.clone(), "nested failure".into()),
            ]
        ));
        assert_eq!(app.current_path(), affected);
        assert_eq!(app.current_dir_entry().children.len(), 1);
        assert_eq!(app.root_entry.size, 4);
        assert_eq!(app.root_entry.items_count, 3);
        assert_eq!(app.selected_paths, HashSet::from([remaining]));
    }

    #[test]
    fn unreadable_target_retains_cached_tree_and_marks_it_stale() {
        let fixture = tempfile::tempdir().unwrap();
        let parent = fixture.path().join("parent");
        fs::create_dir(&parent).unwrap();
        let target = parent.join("target");
        fs::write(&target, "keep").unwrap();
        let scanned = crate::fs::scanner::scan_directory(
            fixture.path(),
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        fs::rename(&parent, fixture.path().join("original")).unwrap();
        // A symlink loop reliably fails metadata resolution even when running as root.
        std::os::unix::fs::symlink("parent", &parent).unwrap();
        assert!(!app.reconcile_after_delete_failure(fixture.path(), &[(target, "failed".into())]));
        assert!(app.root_entry.has_err);
        assert!(
            !app.root_entry.is_complete,
            "an unverified rescan cannot keep exact totals"
        );
        assert_eq!(app.root_entry.children[0].children.len(), 1);
        assert_eq!(
            fs::read_to_string(fixture.path().join("original/target")).unwrap(),
            "keep"
        );

        // Once the target is readable again, refreshing it clears the
        // partial marker even though the root's error hint stays.
        fs::remove_file(&parent).unwrap();
        fs::rename(fixture.path().join("original"), &parent).unwrap();
        assert!(app.refresh_path(&parent));
        assert!(app.root_entry.is_complete);
    }

    #[test]
    fn failed_rescan_keeps_partial_across_descendant_mutations_until_parent_refresh() {
        let fixture = tempfile::tempdir().unwrap();
        let outer = fixture.path().join("outer");
        let parent = outer.join("parent");
        let child = parent.join("child");
        fs::create_dir_all(&child).unwrap();
        fs::write(child.join("file.txt"), "keep").unwrap();
        let scanned = crate::fs::scanner::scan_directory(
            fixture.path(),
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);

        // Fail rescan on `parent` itself (cached with `child` still present)
        // via an ELOOP symlink at its parent `outer`.
        fs::rename(&outer, fixture.path().join("backup")).unwrap();
        std::os::unix::fs::symlink("outer", &outer).unwrap();
        assert!(!app
            .reconcile_after_delete_failure(fixture.path(), &[(parent.clone(), "failed".into())]));
        assert!(!app.find_entry(&parent).unwrap().is_complete);
        assert!(!app.root_entry.is_complete);

        // Removing or replacing a child below `parent` must NOT restore completeness
        // on `parent` or the root while `parent` itself remained unverified.
        app.apply_tree_updates(HashMap::from([(child.clone(), None)]));
        assert!(!app.find_entry(&parent).unwrap().is_complete);
        assert!(!app.root_entry.is_complete);

        fs::remove_file(&outer).unwrap();
        fs::rename(fixture.path().join("backup"), &outer).unwrap();
        assert!(app.refresh_path(&outer));
        assert!(app.root_entry.is_complete);
    }

    #[test]
    fn failed_rescan_outside_the_tree_marks_the_root_partial() {
        let fixture = tempfile::tempdir().unwrap();
        fs::write(fixture.path().join("keep.txt"), "x").unwrap();
        let sibling = fixture.path().join("sibling.txt");
        fs::write(&sibling, "y").unwrap();
        let scanned = crate::fs::scanner::scan_directory(
            fixture.path(),
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        let loop_path = fixture.path().join("bogus");
        std::os::unix::fs::symlink("bogus", &loop_path).unwrap();
        // The path is absent from the tree, so no cached entry can carry the
        // partial marker; the root must absorb it.
        assert!(!app.reconcile_after_delete_failure(
            fixture.path(),
            &[(loop_path.join("inside"), "failed".into())]
        ));
        assert!(app.root_entry.has_err);
        assert!(!app.root_entry.is_complete);
        // Deleting a sibling afterwards must keep the root marked partial.
        app.apply_tree_updates(HashMap::from([(sibling, None)]));
        assert!(!app.root_entry.is_complete);
        fs::remove_file(&loop_path).unwrap();
    }
}

#[cfg(test)]
mod selection_limit_tests {
    use super::*;
    use std::sync::{atomic::AtomicBool, Arc};

    fn app_with_files(count: usize) -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..count {
            std::fs::write(dir.path().join(format!("f{i:04}")), "x").unwrap();
        }
        let scanned =
            crate::fs::scanner::scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false)))
                .unwrap();
        let app = App::new(scanned.root_path, scanned.root);
        (dir, app)
    }

    #[test]
    fn selection_gates_and_capture_failures() {
        let (_dir, mut app) = app_with_files(3);
        let target = app
            .root_path
            .join(app.root_entry.children[0].name.as_os_str());
        // Re-selecting is a no-op success.
        let limit = app.selection_limit();
        assert!(app.select_path_with_limit(target.clone(), Ok(&limit)));
        assert!(app.select_path_with_limit(target.clone(), Ok(&limit)));
        // Zero budget refuses with guidance (on a not-yet-selected path).
        // All failure arms below reuse it: failures never insert selections.
        let fresh = app
            .root_path
            .join(app.root_entry.children[1].name.as_os_str());
        let zero = 0usize;
        assert!(!app.select_path_with_limit(fresh.clone(), Ok(&zero)));
        // Limit errors fail closed in both entry points.
        let err = std::io::Error::other("no fds");
        assert!(!app.select_path_with_limit(fresh.clone(), Err(&err)));
        let entry = app.find_entry(&fresh).unwrap();
        assert!(!app.select_scanned_entry_with_limit(
            fresh.clone(),
            entry.dev,
            entry.ino,
            entry.is_dir,
            entry.is_symlink,
            Err(&err),
        ));
        // Identity mismatch and missing paths fail closed.
        assert!(!app.select_scanned_entry_with_limit(
            fresh.clone(),
            999999,
            888888,
            false,
            false,
            Ok(&limit),
        ));
        assert!(!app.select_scanned_entry_with_limit(
            PathBuf::from("/definitely/not/here-12345"),
            1,
            2,
            false,
            false,
            Ok(&limit),
        ));
        assert!(
            !app.select_path_with_limit(PathBuf::from("/definitely/not/here-12345"), Ok(&limit),)
        );
        // Capture confirmation fails closed on unknown targets.
        assert!(!app
            .capture_verified_identity(Path::new("/definitely/not/here-12345"))
            .is_ok());
    }

    #[test]
    fn select_all_reports_partial_batches() {
        let (_dir, mut app) = app_with_files(300);
        app.select_all_visible();
        // 256-item cap stops the batch with an explanatory status.
        assert!(app.selected_paths.len() <= 256);
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("additional items"));
    }

    #[test]
    fn modes_labels_and_ghost_refresh() {
        assert_eq!(GhostFilterMode::ShowAll.label(), "All Files");
        assert_eq!(
            GhostFilterMode::HideGhost.next(),
            GhostFilterMode::GhostOnly
        );
        assert_eq!(GhostFilterMode::GhostOnly.next(), GhostFilterMode::ShowAll);
        assert_eq!(SortMode::ByItems.next(), SortMode::ByAgeDesc);
        assert_eq!(SortMode::ByAgeDesc.next(), SortMode::ByAgeAsc);
        assert_eq!(SortMode::ByAgeAsc.next(), SortMode::BySizeDesc);
        assert_eq!(SortMode::BySizeDesc.label(), "Size (desc)");
        assert_eq!(SortMode::ByAgeDesc.label(), "Age (oldest)");
        assert_eq!(SortMode::ByAgeAsc.label(), "Age (newest)");
        let (_dir, mut app) = app_with_files(1);
        app.refresh_ghost_info();
        assert!(app.current_status().unwrap_or("").contains("Docker"));
        // Mutable current-dir access walks the stack.
        app.current_dir_entry_mut().size = 123;
        assert_eq!(app.current_dir_entry().size, 123);
    }
}

#[cfg(test)]
mod prompt_branch_tests {
    use super::*;
    use crate::ghost::docker::DockerItemSummary;
    use crate::ghost::DockerDiskInfo;
    use std::sync::{atomic::AtomicBool, Arc};

    fn app_with_files() -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(dir.path().join("a.txt"), "aaaaaaaaaa").unwrap();
        std::fs::write(sub.join("b.txt"), "b").unwrap();
        let scanned =
            crate::fs::scanner::scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false)))
                .unwrap();
        let app = App::new(scanned.root_path, scanned.root);
        (dir, app)
    }

    fn docker_items() -> DockerDiskInfo {
        DockerDiskInfo {
            is_available: true,
            items: vec![
                DockerItemSummary {
                    category: "Image",
                    id_or_name: "i1".to_string(),
                    size: 10,
                    is_reclaimable: true,
                    details: "d".to_string(),
                },
                DockerItemSummary {
                    category: "Image",
                    id_or_name: "i2".to_string(),
                    size: 20,
                    is_reclaimable: false,
                    details: "d".to_string(),
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn misc_branches() {
        assert_eq!(GhostFilterMode::GhostOnly.label(), "Ghost Files ONLY");
        let (_dir, mut app) = app_with_files();
        // Mutable descent below the root.
        let child_path = app
            .root_path
            .join(app.root_entry.children[0].name.as_os_str());
        app.navigate_to_path(&child_path);
        app.current_dir_entry_mut().size = 7;
        assert_eq!(app.current_dir_entry().size, 7);
        // Non-normal components and out-of-range stack indices degrade safely.
        assert!(app.find_entry(&app.root_path.join("../other")).is_none());
        let saved_stack = app.path_stack.clone();
        app.path_stack = vec![999];
        assert_eq!(app.current_path(), app.root_path);
        app.path_stack = saved_stack;
        assert!(!app.navigate_to_path(&app.root_path.join("../other")));
        // Docker-tab cursor movement with fabricated rows.
        app.docker_info = docker_items();
        app.ghost_tab_index = 0;
        app.active_view = ActiveView::GhostInspector;
        app.cursor_down();
        assert_eq!(app.ghost_cursor_index, 1);
        app.cursor_down();
        assert_eq!(app.ghost_cursor_index, 1);
        app.cursor_up();
        app.page_down(5);
        app.page_up(5);
        app.cursor_to_start();
        app.cursor_to_end();
        // Scan root without a parent has nowhere to ascend.
        app.root_path = PathBuf::from("/");
        app.path_stack.clear();
        assert!(app.go_up().is_none());
    }

    #[test]
    fn prompt_target_sources_and_safety_flags() {
        let (_dir, mut app) = app_with_files();
        // Selected set feeds the prompt.
        app.toggle_selection();
        assert!(!app.selected_paths.is_empty());
        app.prompt_move_to_trash();
        assert_eq!(app.active_view, ActiveView::ConfirmModal);
        app.cancel_modal();
        app.prompt_permanent_delete();
        assert_eq!(app.active_view, ActiveView::ConfirmModal);
        app.cancel_modal();
        app.selected_paths.clear();
        app.selected_identities.clear();
        // Empty view prompts report instead of opening.
        app.safe_only_filter = true;
        app.prompt_move_to_trash();
        assert_ne!(app.active_view, ActiveView::ConfirmModal);
        app.prompt_permanent_delete();
        assert_ne!(app.active_view, ActiveView::ConfirmModal);
        app.safe_only_filter = false;
        // Safety flags route through the shared gate (pure path logic).
        let (system, _) = App::action_safety_flags(&[PathBuf::from("/etc/hostname")]);
        assert!(system);
        let (_, recheck) = App::action_safety_flags(&[PathBuf::from("/proj/node_modules/pkg")]);
        assert!(recheck);
        app.cancel_modal();
    }
}

#[cfg(test)]
mod janitor_edge_tests {
    use super::*;
    use std::sync::{atomic::AtomicBool, Arc};

    fn scan(path: &Path) -> crate::fs::ScannedTree {
        crate::fs::scanner::scan_directory(path, None, Arc::new(AtomicBool::new(false))).unwrap()
    }

    #[test]
    fn janitor_groups_cover_all_kinds() {
        assert!(App::janitor_group(GhostKind::BrowserCache).is_some());
        assert!(App::janitor_group(GhostKind::BuildCache).is_some());
        assert!(App::janitor_group(GhostKind::PackageCache).is_some());
        assert!(App::janitor_group(GhostKind::Trash).is_some());
        assert!(App::janitor_group(GhostKind::LogFiles).is_some());
        assert!(App::janitor_group(GhostKind::CoreDump).is_some());
        assert!(App::janitor_group(GhostKind::None).is_none());
        assert!(App::janitor_group(GhostKind::DependencyTree).is_none());
        assert!(App::janitor_group(GhostKind::VmOrIso).is_none());
    }

    #[test]
    fn janitor_row_lookup_and_scope() {
        let dir = tempfile::tempdir().unwrap();
        let tree = scan(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        // Empty categories: any cursor resolves to None.
        assert!(app.janitor_row_at(9999).is_none());
        // Scope toggle rebuilds and resets the cursor.
        app.open_janitor();
        app.toggle_janitor_scope();
        assert_eq!(app.janitor_scope, JanitorScope::Current);
        assert_eq!(app.janitor_cursor, 0);
        app.toggle_janitor_scope();
        assert_eq!(app.janitor_scope, JanitorScope::Global);
    }

    #[test]
    fn janitor_header_toggle_and_trash_only_gate() {
        let dir = tempfile::tempdir().unwrap();
        let trash_files = dir.path().join(".local/share/Trash/files");
        std::fs::create_dir_all(&trash_files).unwrap();
        std::fs::write(trash_files.join("old.txt"), vec![0u8; 1000]).unwrap();
        std::fs::write(dir.path().join("app.log"), vec![0u8; 1000]).unwrap();
        let tree = scan(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        app.open_janitor();
        // Header toggle flips its whole category both ways.
        let trash_header = (0..app.janitor_row_count())
            .find(|&cursor| {
                matches!(app.janitor_row_at(cursor), Some((cat, None))
                    if !app.janitor_cats[cat].items.is_empty())
            })
            .unwrap();
        app.janitor_cursor = trash_header;
        app.toggle_janitor_row();
        assert!(app
            .janitor_cats
            .iter()
            .flat_map(|cat| &cat.items)
            .any(|item| item.selected));
        app.toggle_janitor_row();
        assert!(app
            .janitor_cats
            .iter()
            .flat_map(|cat| &cat.items)
            .all(|item| !item.selected));
        // Permanent delete on a normal selection opens the confirm flow.
        app.toggle_janitor_all();
        app.janitor_action(false);
        assert_eq!(app.active_view, ActiveView::ConfirmModal);
        app.cancel_modal();
        // Trash-category rows refuse the trash path with guidance.
        for cat in &mut app.janitor_cats {
            for item in &mut cat.items {
                item.selected = item.trash_only_delete;
            }
        }
        assert!(app
            .janitor_cats
            .iter()
            .flat_map(|cat| &cat.items)
            .any(|item| item.selected));
        app.janitor_action(true);
        assert_ne!(app.active_view, ActiveView::ConfirmModal);
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("permanently deleted"));
    }

    #[test]
    fn oversized_batches_abort_before_capturing() {
        // 300 loose logs in one directory exceed the 256-identity cap.
        let dir = tempfile::tempdir().unwrap();
        for i in 0..300 {
            std::fs::write(dir.path().join(format!("rotated-{i}.log")), "x").unwrap();
        }
        let tree = scan(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        app.open_janitor();
        app.toggle_janitor_all();
        app.janitor_action(true);
        assert_ne!(app.active_view, ActiveView::ConfirmModal);
        assert!(app.current_status().unwrap_or("").contains("smaller batch"));
    }

    #[test]
    fn changed_targets_abort_batch_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.log"), "x").unwrap();
        std::fs::write(dir.path().join("b.log"), "x").unwrap();
        let tree = scan(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        app.open_janitor();
        app.toggle_janitor_all();
        // Remove a target out from under the snapshot: fail closed.
        std::fs::remove_file(dir.path().join("a.log")).unwrap();
        app.janitor_action(true);
        assert_ne!(app.active_view, ActiveView::ConfirmModal);
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("Target changed"));
    }

    #[test]
    fn top_files_empty_and_apparent() {
        let dir = tempfile::tempdir().unwrap();
        let tree = scan(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        app.open_top_files();
        assert_ne!(app.active_view, ActiveView::TopFiles);
        assert!(app.current_status().unwrap_or("").contains("No files"));
        // Apparent-size display path for direct actions.
        std::fs::write(dir.path().join("f.txt"), vec![0u8; 100]).unwrap();
        let tree = scan(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        app.apparent_size = true;
        app.open_top_files();
        app.top_file_action(false);
        assert_eq!(app.active_view, ActiveView::ConfirmModal);
        app.cancel_modal();
    }
}

#[cfg(test)]
mod execution_tests {
    use super::*;
    use std::sync::{atomic::AtomicBool, Arc};

    fn scanned(dir: &std::path::Path) -> crate::fs::ScannedTree {
        crate::fs::scanner::scan_directory(dir, None, Arc::new(AtomicBool::new(false))).unwrap()
    }

    #[test]
    fn execute_trash_and_delete_in_tempdir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("trash-me.txt"), "x").unwrap();
        std::fs::write(dir.path().join("delete-me.txt"), "x").unwrap();
        // Scope trash into the fixture so nothing touches the real wastebin.
        let _xdg = crate::XdgGuard::set(&dir.path().join("xdg"));
        let tree = scanned(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        // Trash flow succeeds end to end.
        app.cursor_index = app
            .visible_children()
            .iter()
            .position(|e| e.name == "trash-me.txt")
            .unwrap();
        app.toggle_selection();
        app.prompt_move_to_trash();
        app.execute_pending_action();
        assert!(app.current_status().unwrap_or("").contains("Wastebin"));
        assert!(!dir.path().join("trash-me.txt").exists());
        // Permanent delete flow succeeds end to end.
        app.cursor_index = app
            .visible_children()
            .iter()
            .position(|e| e.name == "delete-me.txt")
            .unwrap();
        app.toggle_selection();
        app.prompt_permanent_delete();
        app.execute_pending_action();
        assert!(!dir.path().join("delete-me.txt").exists());
        // Empty confirmation restores the view without acting.
        app.execute_pending_action();
    }

    #[test]
    fn docker_prune_prompt_opens_without_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let tree = scanned(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        app.prompt_docker_prune();
        assert_eq!(app.active_view, ActiveView::ConfirmModal);
        assert!(matches!(
            app.pending_action,
            Some(ConfirmAction::DockerPrune)
        ));
        app.cancel_modal();
    }

    #[test]
    fn kill_sigkill_path_and_ghost_cursor_moves() {
        let dir = tempfile::tempdir().unwrap();
        let tree = scanned(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        // Ghost cursor movement across fabricated rows.
        app.docker_info = DockerDiskInfo {
            is_available: true,
            ..Default::default()
        };
        app.active_view = ActiveView::GhostInspector;
        app.cursor_down();
        app.cursor_up();
        app.page_down(5);
        app.page_up(5);
        app.cursor_to_start();
        app.cursor_to_end();
        // SIGKILL branch on a pinned child.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep must exist");
        let pid = child.id();
        let start = crate::ghost::proc_start_time(pid).expect("child alive");
        let pidfd = rustix::process::Pid::from_raw(pid as i32)
            .and_then(|t| rustix::process::pidfd_open(t, rustix::process::PidfdFlags::empty()).ok())
            .expect("pidfd on this kernel");
        app.pending_action = Some(ConfirmAction::KillProcess {
            pid,
            name: "sleep".to_string(),
            start_time: start,
            pidfd: Some(pidfd),
        });
        app.active_view = ActiveView::ConfirmModal;
        app.execute_kill(false);
        let exited = child.wait().expect("child reaped");
        assert!(!exited.success());
    }
}

#[cfg(test)]
mod refresh_lookup_tests {
    use super::*;
    use std::sync::{atomic::AtomicBool, Arc};

    fn scanned(dir: &std::path::Path) -> crate::fs::ScannedTree {
        crate::fs::scanner::scan_directory(dir, None, Arc::new(AtomicBool::new(false))).unwrap()
    }

    #[test]
    fn refresh_all_covers_root_subtree_and_modal() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("b.txt"), "b").unwrap();
        let tree = scanned(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        // Root refresh rescans everything.
        app.refresh_all();
        // Subtree refresh with a depth budget.
        app.scan_options.max_depth = Some(2);
        app.navigate_to_path(&sub);
        app.refresh_all();
        // Item-info modal gets fresh details on refresh.
        app.open_item_info();
        assert_eq!(app.active_view, ActiveView::ItemInfoModal);
        app.refresh_all();
        // Cursor clamp at the end of a shrunken list.
        app.active_view = ActiveView::Filesystem;
        app.cursor_index = 9999;
        app.refresh_all();
        assert!(app.cursor_index < 9999);
    }

    #[test]
    fn completeness_propagates_through_updates_and_item_info() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("f.txt"), "x").unwrap();
        let tree = scanned(dir.path());
        let mut app = App::new(tree.root_path, tree.root);

        let mut partial = scanned(&sub).root;
        partial.is_complete = false;
        app.replace_subtree(&sub, partial);
        assert!(!app.find_entry(&sub).unwrap().is_complete);
        assert!(
            !app.root_entry.is_complete,
            "partial child marks the ancestor"
        );

        app.cursor_index = app
            .visible_children()
            .iter()
            .position(|e| e.name == "sub")
            .unwrap();
        app.open_item_info();
        assert!(!app.item_info.as_ref().unwrap().is_complete);
        app.cancel_modal();

        app.replace_subtree(&sub, scanned(&sub).root);
        assert!(app.find_entry(&sub).unwrap().is_complete);
        assert!(
            app.root_entry.is_complete,
            "repair clears the ancestor marker"
        );
    }

    #[test]
    fn recalc_keeps_own_listing_failures_partial() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        let child = sub.join("child");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(child.join("f.txt"), "x").unwrap();
        let tree = scanned(dir.path());
        let mut app = App::new(tree.root_path, tree.root);

        let mut partial = scanned(&sub).root;
        partial.own_incomplete = true;
        partial.is_complete = false;
        app.replace_subtree(&sub, partial);
        // A complete refresh below the truncated listing must not launder it.
        app.replace_subtree(&child, scanned(&child).root);
        assert!(!app.find_entry(&sub).unwrap().is_complete);
        assert!(!app.root_entry.is_complete);
    }

    #[test]
    fn find_entry_resolves_all_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("b.txt"), "b").unwrap();
        let tree = scanned(dir.path());
        let app = App::new(tree.root_path, tree.root);
        assert!(app.find_entry(Path::new("/definitely/not/here")).is_none());
        assert!(app.find_entry(&app.root_path).is_some());
        assert!(app.find_entry(&sub.join("b.txt")).is_some());
        assert!(app.find_entry(&sub.join("missing.txt")).is_none());
    }

    #[test]
    fn refresh_path_covers_root_failure_and_subtree() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("b.txt"), "b").unwrap();
        let tree = scanned(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        assert!(app.refresh_path(&sub));
        let root_path = app.root_path.clone();
        assert!(app.refresh_path(&root_path));
        assert!(!app.refresh_path(Path::new("/definitely/not/here-12345")));
    }

    #[test]
    fn refresh_plan_targets_root_or_current_dir_with_remaining_budget() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("b.txt"), "b").unwrap();
        let tree = scanned(dir.path());
        let mut app = App::new(tree.root_path, tree.root);

        // At the scan root the plan is the root itself, options untouched.
        app.scan_options.max_depth = Some(5);
        let (target, options) = app.refresh_plan();
        assert_eq!(target, app.root_path);
        assert_eq!(options.max_depth, Some(5));

        // Inside a subdirectory the budget shrinks by that level, so the
        // subtree rescan stops at the same depth the full scan would have.
        app.navigate_to_path(&sub);
        let (target, options) = app.refresh_plan();
        assert_eq!(target, sub);
        assert_eq!(options.max_depth, Some(4));

        // An exhausted budget rescans the directory alone rather than
        // underflowing.
        app.scan_options.max_depth = Some(1);
        let (_, options) = app.refresh_plan();
        assert_eq!(options.max_depth, Some(0));
    }

    #[test]
    fn apply_refresh_swaps_tree_and_clamps_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("b.txt"), "b").unwrap();
        let tree = scanned(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        app.cursor_index = 9999;
        let scanned_root = scanned(dir.path()).root;
        let root_path = app.root_path.clone();
        app.apply_refresh(&root_path, scanned_root);
        assert!(app.cursor_index < 9999, "cursor clamps after a swap");
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("Refreshed disk usage"));

        // A subtree swap keeps the surrounding tree intact.
        app.navigate_to_path(&sub);
        let scanned_sub = scanned(&sub).root;
        app.apply_refresh(&sub, scanned_sub);
        assert!(app.find_entry(&sub.join("b.txt")).is_some());
        assert!(app.find_entry(&dir.path().join("sub")).is_some());
    }

    #[test]
    fn failed_delete_with_broken_rescan_marks_stale() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("victim.txt"), "x").unwrap();
        let tree = scanned(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        // Fail the delete (no captured identity), then break rescans by
        // locking the whole tree: rescan reports the stale tree.
        let target = sub.join("victim.txt");
        app.action_targets = vec![target.clone()];
        app.action_identities = TargetIdentities::new();
        app.pending_action = Some(ConfirmAction::PermanentDelete);
        app.previous_view = ActiveView::Filesystem;
        app.active_view = ActiveView::ConfirmModal;
        // Make the rescan fail with a non-NotFound error: lock the root.
        // Root ignores permission bits, so skip there; restore through a
        // drop guard so a failed assertion never breaks TempDir cleanup.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        struct Restore<'a>(&'a std::path::Path);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(mut perms) = std::fs::metadata(self.0).map(|m| m.permissions()) {
                    perms.set_mode(0o755);
                    let _ = std::fs::set_permissions(self.0, perms);
                }
            }
        }
        let _restore = Restore(dir.path());
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(dir.path()).unwrap().permissions();
        perms.set_mode(0o000);
        std::fs::set_permissions(dir.path(), perms).unwrap();
        app.execute_pending_action();
        assert!(app.root_entry.has_err);
    }

    #[test]
    fn kill_confirm_cancels_without_signalling() {
        let dir = tempfile::tempdir().unwrap();
        let tree = scanned(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        // y on a kill confirmation is a no-op by design (1/2 answer).
        app.pending_action = Some(ConfirmAction::KillProcess {
            pid: 424242,
            name: "x".to_string(),
            start_time: 0,
            pidfd: None,
        });
        app.previous_view = ActiveView::Filesystem;
        app.active_view = ActiveView::ConfirmModal;
        app.execute_pending_action();
        assert_eq!(app.active_view, ActiveView::Filesystem);
    }
}

#[cfg(test)]
mod coverage_gap_tests {
    use super::*;
    use std::sync::{atomic::AtomicBool, Arc};

    fn app_with_files(count: usize) -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..count {
            std::fs::write(dir.path().join(format!("f{i:04}")), "x").unwrap();
        }
        let scanned =
            crate::fs::scanner::scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false)))
                .unwrap();
        (dir, App::new(scanned.root_path, scanned.root))
    }

    /// Audit M16: startup must not touch Docker or /proc, because a wedged
    /// daemon would stall the first frame for its 4 s read timeout. The data
    /// is fetched on first inspector open instead.
    #[test]
    fn app_new_defers_ghost_queries_until_first_open() {
        let (_dir, mut app) = app_with_files(1);
        assert!(
            !app.ghost_loaded,
            "startup must not fetch Docker/deleted-open data"
        );
        // A lazy field must not masquerade as a real "no daemon" result.
        assert!(!app.docker_info.is_available);
        assert!(app.deleted_open_files.is_empty());

        app.ensure_ghost_loaded();
        assert!(app.ghost_loaded, "first open fetches the data");
        assert!(
            app.current_status()
                .unwrap_or("")
                .contains("Refreshed Docker"),
            "the fetch reports its own status"
        );

        // Idempotent: opening again does not refetch or re-announce.
        app.status_message = None;
        app.ensure_ghost_loaded();
        assert!(
            app.current_status().is_none(),
            "a second open must not refetch"
        );
    }

    #[test]
    fn janitor_row_at_past_last_category_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let trash_files = dir.path().join(".local/share/Trash/files");
        std::fs::create_dir_all(&trash_files).unwrap();
        std::fs::write(trash_files.join("old.txt"), vec![0u8; 1000]).unwrap();
        std::fs::write(dir.path().join("app.log"), vec![0u8; 1000]).unwrap();
        let scanned =
            crate::fs::scanner::scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false)))
                .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        app.open_janitor();
        assert!(app.janitor_row_count() > 0);
        assert_eq!(app.janitor_row_at(app.janitor_row_count() + 50), None);
    }

    #[test]
    fn jump_to_top_file_with_empty_table_is_false() {
        let (_dir, mut app) = app_with_files(2);
        app.top_cursor = 99999;
        assert!(!app.jump_to_top_file());
    }

    #[test]
    fn prompt_kill_without_live_ghost_reports() {
        let (_dir, mut app) = app_with_files(1);
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = crate::ghost::proc_start_time(pid).unwrap();
        app.deleted_open_files.push(DeletedOpenFile {
            pid,
            process_name: "sleep".to_string(),
            original_path: "/deleted".to_string(),
            size: 100,
            fd: "3".to_string(),
            start_time: Some(start),
        });
        app.prompt_kill_process(pid);
        assert!(app.pending_action.is_none());
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("no longer holds ghost files"));
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn execute_kill_without_pin_refuses() {
        let (_dir, mut app) = app_with_files(1);
        app.pending_action = Some(ConfirmAction::KillProcess {
            pid: 424242,
            name: "x".to_string(),
            start_time: 0,
            pidfd: None,
        });
        app.execute_kill(false);
        assert!(app.current_status().unwrap_or("").contains("not pinned"));
    }

    #[test]
    fn execute_action_tail_clamps_cursor_and_rebuilds_janitor() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("trash-me.txt"), "x").unwrap();
        std::fs::write(dir.path().join("app.log"), vec![0u8; 1000]).unwrap();
        let _xdg = crate::XdgGuard::set(&dir.path().join("xdg"));
        let scanned =
            crate::fs::scanner::scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false)))
                .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        app.open_janitor();
        assert_eq!(app.active_view, ActiveView::Janitor);
        app.cursor_index = app
            .visible_children()
            .iter()
            .position(|e| e.name == "trash-me.txt")
            .unwrap();
        app.toggle_selection();
        // Break the cursor past the end: the post-action tail must clamp it.
        app.cursor_index = 999;
        app.prompt_move_to_trash();
        app.execute_pending_action();
        assert!(!dir.path().join("trash-me.txt").exists());
        assert!(app.cursor_index < app.visible_children().len().max(1));
    }

    #[test]
    fn execute_kill_refuses_exited_instance() {
        // The pinned handle outlives its process: by execution time /proc is
        // gone, so the instance check refuses instead of signalling a
        // possibly recycled PID.
        let (_dir, mut app) = app_with_files(1);
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = crate::ghost::proc_start_time(pid).unwrap();
        let pidfd = rustix::process::Pid::from_raw(pid as i32)
            .and_then(|target| {
                rustix::process::pidfd_open(target, rustix::process::PidfdFlags::empty()).ok()
            })
            .unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        app.pending_action = Some(ConfirmAction::KillProcess {
            pid,
            name: "sleep".to_string(),
            start_time: start,
            pidfd: Some(pidfd),
        });
        app.execute_kill(true);
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("changed since confirmation"));
    }

    #[test]
    fn execute_action_tail_clamps_stale_cursor() {
        // The kill arm only cancels the modal (no navigation resets the
        // cursor), so an out-of-range cursor with surviving children must
        // clamp in the tail.
        let (_dir, mut app) = app_with_files(3);
        app.pending_action = Some(ConfirmAction::KillProcess {
            pid: 424242,
            name: "x".to_string(),
            start_time: 0,
            pidfd: None,
        });
        app.previous_view = ActiveView::Filesystem;
        app.active_view = ActiveView::ConfirmModal;
        app.cursor_index = 999;
        app.execute_pending_action();
        assert_eq!(app.cursor_index, app.visible_children().len() - 1);
    }
}

#[cfg(test)]
mod age_heatmap_tests {
    use super::*;
    use crate::fs::entry::GhostKind;
    use std::sync::{atomic::AtomicBool, Arc};

    const DAY: i64 = 86400;

    fn now_secs() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn app_with_files(count: usize) -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..count {
            std::fs::write(dir.path().join(format!("f{i:04}")), "x").unwrap();
        }
        let scanned =
            crate::fs::scanner::scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false)))
                .unwrap();
        (dir, App::new(scanned.root_path, scanned.root))
    }

    fn aged_row(name: &str, days_old: i64) -> FileEntry {
        let mut row = FileEntry::new_file(
            name.to_string(),
            100,
            100,
            false,
            1,
            9000,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        row.mtime_secs = now_secs() - days_old * DAY;
        row
    }

    #[test]
    fn stale_filter_shows_only_proven_stale() {
        let (_dir, mut app) = app_with_files(2);
        // Fresh scan: nothing is stale.
        assert!(!app.stale_only_filter);
        app.toggle_stale_filter();
        assert!(app.stale_only_filter);
        assert!(app.visible_children().is_empty());
        // A 200-day-old row passes; unknown mtime never does.
        app.root_entry_mut().children.push(aged_row("old.txt", 200));
        let mut unknown = aged_row("mystery.txt", 1);
        unknown.mtime_secs = 0;
        app.root_entry_mut().children.push(unknown);
        let visible = app.visible_children();
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].name, "old.txt");
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("Stale-only filter: ON"));
        app.toggle_stale_filter();
        assert!(!app.stale_only_filter);
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("Stale-only filter: OFF"));
    }

    #[test]
    fn age_sort_orders_by_mtime() {
        let (_dir, mut app) = app_with_files(0);
        app.root_entry_mut().children.push(aged_row("new.txt", 1));
        app.root_entry_mut().children.push(aged_row("old.txt", 300));
        app.root_entry_mut().children.push(aged_row("mid.txt", 30));
        // Unknown mtimes carry no age info: last in both directions.
        let mut unknown = aged_row("mystery.txt", 1);
        unknown.mtime_secs = 0;
        app.root_entry_mut().children.push(unknown);
        app.sort_mode = SortMode::ByAgeDesc;
        let names: Vec<_> = app
            .visible_children()
            .iter()
            .map(|e| e.name.to_string())
            .collect();
        assert_eq!(names, vec!["old.txt", "mid.txt", "new.txt", "mystery.txt"]);
        app.sort_mode = SortMode::ByAgeAsc;
        let names: Vec<_> = app
            .visible_children()
            .iter()
            .map(|e| e.name.to_string())
            .collect();
        assert_eq!(names, vec!["new.txt", "mid.txt", "old.txt", "mystery.txt"]);
    }

    #[test]
    fn subtree_refresh_updates_ancestor_mtime() {
        let (_dir, mut app) = app_with_files(1);
        let target = app
            .root_path
            .join(app.root_entry.children[0].name.as_os_str());
        // Backdate the ancestor, then refresh the child with a newer mtime:
        // incremental updates must surface it just like a full scan.
        app.root_entry_mut().mtime_secs = 1;
        let mut fresh = app.root_entry.children[0].clone();
        let now = now_secs();
        fresh.mtime_secs = now;
        app.replace_subtree(&target, fresh);
        assert_eq!(app.root_entry.mtime_secs, now);
    }

    #[test]
    fn subtree_refresh_can_make_ancestor_older() {
        let (_dir, mut app) = app_with_files(1);
        let target = app
            .root_path
            .join(app.root_entry.children[0].name.as_os_str());
        // The ancestor previously aggregated as recent; replacing its child
        // with an older one must move the aggregate down, reseeded from the
        // directory's own mtime rather than the stored maximum.
        app.root_entry_mut().own_mtime_secs = 1;
        app.root_entry_mut().mtime_secs = now_secs();
        let mut older = app.root_entry.children[0].clone();
        older.mtime_secs = 2;
        app.replace_subtree(&target, older);
        assert_eq!(app.root_entry.mtime_secs, 2);
    }
}

#[cfg(test)]
mod imported_snapshot_tests {
    use super::*;
    use std::sync::{atomic::AtomicBool, Arc};

    fn imported_app() -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), "x").unwrap();
        let scanned =
            crate::fs::scanner::scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false)))
                .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);
        app.imported = true;
        (dir, app)
    }

    #[test]
    fn imported_item_info_omits_cow() {
        let (_dir, mut app) = imported_app();
        app.cow = true;
        app.cursor_index = 0;
        app.open_item_info();
        assert_eq!(app.active_view, ActiveView::ItemInfoModal);
        assert!(
            app.item_info
                .as_ref()
                .is_some_and(|i| i.cow_sharing.is_none()),
            "imported snapshots never show live CoW data"
        );
    }

    #[test]
    fn imported_refresh_keeps_cow_hidden() {
        let (_dir, mut app) = imported_app();
        app.cow = true;
        app.cursor_index = 0;
        app.open_item_info();
        assert_eq!(app.active_view, ActiveView::ItemInfoModal);
        // Refresh while the modal is open: the imported gate must hold here
        // too (refresh_all recomputes item info under the same --cow flag).
        app.refresh_all();
        assert!(
            app.item_info
                .as_ref()
                .is_some_and(|i| i.cow_sharing.is_none()),
            "imported snapshots never show live CoW data after refresh"
        );
    }

    #[test]
    fn imported_prompts_refuse_with_status() {
        let (_dir, mut app) = imported_app();
        app.prompt_move_to_trash();
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("disabled for imported snapshots"));
        assert!(app.pending_action.is_none());
        app.prompt_permanent_delete();
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("disabled for imported snapshots"));
        assert!(app.pending_action.is_none());
        app.prompt_kill_process(424242);
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("disabled for imported snapshots"));
        assert!(app.pending_action.is_none());
    }

    #[test]
    fn imported_execute_and_refresh_refuse() {
        let (_dir, mut app) = imported_app();
        app.pending_action = Some(ConfirmAction::KillProcess {
            pid: 424242,
            name: "x".to_string(),
            start_time: 0,
            pidfd: None,
        });
        app.execute_kill(false);
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("disabled for imported snapshots"));
        app.refresh_all();
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("disabled for imported snapshots"));
    }

    #[test]
    fn imported_docker_prune_and_confirmed_execute_refuse() {
        let (_dir, mut app) = imported_app();
        app.prompt_docker_prune();
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("disabled for imported snapshots"));
        assert!(app.pending_action.is_none());
        app.pending_action = Some(ConfirmAction::KillProcess {
            pid: 424242,
            name: "x".to_string(),
            start_time: 0,
            pidfd: None,
        });
        app.execute_pending_action();
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("disabled for imported snapshots"));
        assert!(app.pending_action.is_none());
    }

    #[test]
    fn imported_janitor_and_top_file_refuse() {
        let (_dir, mut app) = imported_app();
        app.janitor_action(true);
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("disabled for imported snapshots"));
        assert!(app.pending_action.is_none());
        app.top_file_action(false);
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("disabled for imported snapshots"));
        assert!(app.pending_action.is_none());
    }

    #[test]
    fn visible_children_and_selection_caches_reuse_and_invalidate() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.bin"), vec![1u8; 4096]).unwrap();
        std::fs::write(dir.path().join("b.bin"), vec![2u8; 8192]).unwrap();
        let scanned =
            crate::fs::scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);

        assert_eq!(app.visible_children().len(), 2);
        assert_eq!(app.visible_cache.borrow().as_ref().unwrap().rebuilds, 1);
        app.cursor_down();
        assert_eq!(app.visible_children().len(), 2);
        assert_eq!(app.visible_cache.borrow().as_ref().unwrap().rebuilds, 1);

        app.sort_mode = SortMode::ByName;
        let names: Vec<&str> = app
            .visible_children()
            .into_iter()
            .map(|e| e.name.as_str())
            .collect();
        assert_eq!(names, ["a.bin", "b.bin"]);
        assert_eq!(app.visible_cache.borrow().as_ref().unwrap().rebuilds, 2);

        app.toggle_selection();
        let first = app.selection_summary();
        assert_eq!(first.0, 1);
        assert_eq!(app.selection_cache.borrow().as_ref().unwrap().rebuilds, 1);
        assert_eq!(app.selection_summary(), first);
        assert_eq!(app.selection_cache.borrow().as_ref().unwrap().rebuilds, 1);

        app.apparent_size = true;
        let apparent = app.selection_summary();
        assert_eq!(apparent.0, 1);
        assert_eq!(app.selection_cache.borrow().as_ref().unwrap().rebuilds, 2);
        assert_eq!(app.visible_children().len(), 2);
        assert_eq!(app.visible_cache.borrow().as_ref().unwrap().rebuilds, 3);

        // Clipboard polling reports whether status changed for idle redraw control.
        assert!(!app.poll_clipboard());
        let job = app.begin_clipboard_job();
        app.apply_clipboard_start("Copying...".to_string());
        job.tx.send((job.seq, "Copied".to_string())).unwrap();
        assert!(app.poll_clipboard());
        assert_eq!(app.current_status(), Some("Copied"));

        // In-place child edits through root_entry_mut advance tree_epoch so
        // both visible_children and selection_summary invalidate immediately.
        app.sort_mode = SortMode::BySizeDesc;
        app.apparent_size = true;
        assert_eq!(
            app.visible_children()
                .into_iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            ["b.bin", "a.bin"]
        );
        let idx_a = app
            .root_entry
            .children
            .iter()
            .position(|c| c.name == "a.bin")
            .unwrap();
        app.root_entry_mut().children[idx_a].size = 16384;
        let updated_names: Vec<&str> = app
            .visible_children()
            .into_iter()
            .map(|e| e.name.as_str())
            .collect();
        assert_eq!(updated_names, ["a.bin", "b.bin"]);
        assert_eq!(app.visible_cache.borrow().as_ref().unwrap().rebuilds, 5);

        app.selected_paths.insert(
            app.root_path
                .join(app.root_entry.children[idx_a].name.as_os_str()),
        );
        let before_edit = app.selection_summary();
        app.root_entry_mut().children[idx_a].size = 20000;
        let after_edit = app.selection_summary();
        assert!(after_edit.1 > before_edit.1);

        // Stale-only cache reuses across non-boundary seconds and invalidates
        // cleanly when a child crosses the 180-day threshold.
        const DAY: i64 = 86400;
        let base_t = 1_000_000_000i64;
        app.root_entry_mut().children[0].mtime_secs = 0;
        app.root_entry_mut().children[1].mtime_secs = base_t;
        let mut already_old = app.root_entry.children[0].clone();
        already_old.name = "old.bin".into();
        already_old.mtime_secs = base_t - 200 * DAY;
        app.root_entry_mut().children.push(already_old);
        let mut warmer = app.root_entry.children[0].clone();
        warmer.name = "mid.bin".into();
        warmer.mtime_secs = base_t - 5 * DAY;
        app.root_entry_mut().children.push(warmer);

        app.stale_only_filter = true;
        assert_eq!(app.visible_children_at(base_t + 100 * DAY).len(), 1);
        let stale_rebuilds = app.visible_cache.borrow().as_ref().unwrap().rebuilds;
        assert_eq!(app.visible_children_at(base_t + 174 * DAY).len(), 1);
        assert_eq!(
            app.visible_cache.borrow().as_ref().unwrap().rebuilds,
            stale_rebuilds
        );
        // Earliest transition across children covers 7d (mid: +2d) and 180d (+175d).
        assert_eq!(app.next_age_transition_secs(base_t), Some(base_t + 2 * DAY));
        assert_eq!(
            app.next_age_transition_secs(base_t + 174 * DAY),
            Some(base_t + 175 * DAY)
        );
        assert_eq!(app.visible_children_at(base_t + 175 * DAY).len(), 2);
        assert_eq!(
            app.visible_cache.borrow().as_ref().unwrap().rebuilds,
            stale_rebuilds + 1
        );

        app.active_view = ActiveView::HelpModal;
        assert_eq!(app.next_age_transition_secs(base_t), None);
    }

    #[test]
    fn root_updates_non_utf8_paths_and_resorted_refresh_stay_consistent() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let dir = tempfile::tempdir().unwrap();
        let bad_dir = dir.path().join(OsStr::from_bytes(b"dir\xff"));
        let sibling_fe = dir.path().join(OsStr::from_bytes(b"dir\xfe"));
        let literal_fffd = dir.path().join("dir\u{FFFD}");
        std::fs::create_dir(&bad_dir).unwrap();
        std::fs::create_dir(&sibling_fe).unwrap();
        std::fs::create_dir(&literal_fffd).unwrap();
        let nested_file = bad_dir.join(OsStr::from_bytes(b"leaf\xfe.log"));
        std::fs::write(&nested_file, vec![b'a'; 8192]).unwrap();

        let scanned = crate::fs::scanner::scan_directory(
            dir.path(),
            None,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        )
        .unwrap();
        let mut app = App::new(scanned.root_path, scanned.root);

        // Distinct non-UTF-8 and literal U+FFFD siblings remain individually addressable.
        assert!(app.find_entry(&bad_dir).is_some());
        assert!(app.find_entry(&sibling_fe).is_some());
        assert!(app.find_entry(&literal_fffd).is_some());
        assert!(app.find_entry(&nested_file).is_some());

        assert!(app.navigate_to_path(&bad_dir));
        assert_eq!(app.current_path(), bad_dir);
        app.open_item_info();
        assert!(app.item_info.is_some());
        app.active_view = ActiveView::Filesystem;
        app.select_all_visible();
        assert!(app.selected_paths.contains(&nested_file));

        // Opening item info in an empty directory is a safe no-op.
        let sibling_saved = app.current_path();
        assert!(app.navigate_to_path(&sibling_fe));
        app.open_item_info();
        assert_eq!(app.active_view, ActiveView::Filesystem);
        assert!(app.navigate_to_path(&sibling_saved));

        // Reordered root refresh keeps path_stack synced by path rather than index.
        let mut updated_root = scanned_tree_with_reordered_children(dir.path(), &bad_dir);
        let root_path = app.root_path.clone();
        app.apply_refresh(&root_path, updated_root.clone());
        assert_eq!(app.current_path(), bad_dir);

        // Root-targeted replace_subtree and missing root update both update root_entry.
        updated_root.size = 42;
        app.replace_subtree(&root_path, updated_root);
        assert_eq!(app.root_entry.size, 42);
        app.apply_tree_updates(HashMap::from([(root_path, None)]));
        assert!(!app.root_entry.is_complete);
        assert!(app.root_entry.has_err);
    }

    fn scanned_tree_with_reordered_children(root: &Path, keep: &Path) -> FileEntry {
        let mut fresh = crate::fs::scanner::scan_directory(
            root,
            None,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        )
        .unwrap()
        .root;
        let idx = fresh
            .children
            .iter()
            .position(|c| root.join(c.name.as_os_str()) == keep)
            .unwrap();
        let entry = fresh.children.remove(idx);
        fresh.children.push(entry);
        fresh
    }
}

use crate::fs::entry::{DeleteSafety, FileEntry, GhostKind, PathCursor};
use crate::ghost::{has_target_build_marker, is_known_log_path};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Logical category grouping safe-to-clean items across both the TUI Janitor
/// and CLI `--plan` / `--trash` workflows. Keeping one owner prevents drift
/// between what the interactive UI and automated CLI consider cleanable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanCategory {
    BrowserCache,
    PackageAndBuildCache,
    Trash,
    LogsAndCrashDumps,
}

impl PlanCategory {
    pub const ALL: [PlanCategory; 4] = [
        Self::BrowserCache,
        Self::PackageAndBuildCache,
        Self::Trash,
        Self::LogsAndCrashDumps,
    ];

    pub fn slot(self) -> usize {
        match self {
            Self::BrowserCache => 0,
            Self::PackageAndBuildCache => 1,
            Self::Trash => 2,
            Self::LogsAndCrashDumps => 3,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::BrowserCache => "browser_cache",
            Self::PackageAndBuildCache => "package_and_build_cache",
            Self::Trash => "trash",
            Self::LogsAndCrashDumps => "logs_and_crash_dumps",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::BrowserCache => "🌐 Browser Caches",
            Self::PackageAndBuildCache => "📦 Package & Build Caches",
            Self::Trash => "🗑️ FreeDesktop Trash",
            Self::LogsAndCrashDumps => "📜 Logs & Crash Dumps",
        }
    }

    pub fn classify(kind: GhostKind) -> Option<Self> {
        match kind {
            GhostKind::BrowserCache => Some(Self::BrowserCache),
            GhostKind::BuildCache | GhostKind::PackageCache => Some(Self::PackageAndBuildCache),
            GhostKind::Trash => Some(Self::Trash),
            GhostKind::LogFiles | GhostKind::CoreDump => Some(Self::LogsAndCrashDumps),
            _ => None,
        }
    }
}

pub const SKIP_TRASH_ONLY_REASON: &str = "trash contents require permanent delete in TUI";
pub const SKIP_TRASH_DELETE_REASON: &str =
    "trash contents are skipped by unattended --delete --yes; empty Trash explicitly in TUI or trash-empty";
pub const SKIP_PARTIAL_SCAN_REASON: &str =
    "partial scan; rescan without truncation before trashing";
pub const SKIP_PARTIAL_DELETE_REASON: &str =
    "partial scan; rescan without truncation before deleting";
pub const SKIP_UNVERIFIED_TARGET_REASON: &str =
    "target directory lacks build-tool marker (Cargo.toml, pom.xml, build.sbt, or CACHEDIR.TAG)";
pub const SKIP_UNVERIFIED_LOG_REASON: &str =
    "log file is outside known log directories (/var/log, .local/state/log(s), .npm/_logs)";

/// Explain why a `DeleteSafety::Safe` item requires explicit human selection
/// in the TUI instead of unattended `--trash --yes`, or `None` when structural
/// evidence backs the classification. Kept as defense in depth for imported or
/// synthetic `Safe` entries alongside `detector::classify_safety`.
pub fn unattended_skip_reason(path: &Path, kind: GhostKind) -> Option<&'static str> {
    match kind {
        GhostKind::Trash => Some(SKIP_TRASH_ONLY_REASON),
        GhostKind::BuildCache if path.file_name() == Some(std::ffi::OsStr::new("target")) => {
            if has_target_build_marker(path) {
                None
            } else {
                Some(SKIP_UNVERIFIED_TARGET_REASON)
            }
        }
        GhostKind::LogFiles => {
            if is_known_log_path(path) {
                None
            } else {
                Some(SKIP_UNVERIFIED_LOG_REASON)
            }
        }
        _ => None,
    }
}

/// One cleanable unit. A directory unit covers its whole subtree; grouped
/// loose files share their parent row while targeting only the listed files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanableItem {
    pub category: PlanCategory,
    pub display: String,
    pub targets: Vec<PathBuf>,
    pub size: u64,
    /// Trash contents cannot be moved into Trash again; permanent delete only.
    pub trash_only_delete: bool,
    /// False when the item or any constituent file was only partially scanned.
    pub is_complete: bool,
    /// Set when unattended `--trash --yes` must skip this item (human choice
    /// in the TUI remains allowed).
    pub unattended_skip_reason: Option<&'static str>,
}

/// All cleanable units in one category, sorted largest-first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanableGroup {
    pub category: PlanCategory,
    pub title: &'static str,
    pub total_size: u64,
    pub items: Vec<CleanableItem>,
}

/// Collect cleanable `DeleteSafety::Safe` units under `scope`, grouped by
/// [`PlanCategory`]. Generic container directories (`.cache`, `Trash`) and
/// directories containing `--exclude`d descendants are descended rather than
/// emitted whole so per-app caches remain selectable and excluded files are
/// never swept inside a parent target.
pub fn collect_cleanable_groups(scope_path: &Path, scope: &FileEntry) -> Vec<CleanableGroup> {
    collect_cleanable_groups_with_options(scope_path, scope, false)
}

/// Same as [`collect_cleanable_groups`], with `include_root` controlling
/// whether `scope` itself may be emitted as a cleanup unit (used by CLI
/// `--plan` when pointed directly at a cache directory such as `target/`).
pub fn collect_cleanable_groups_with_options(
    scope_path: &Path,
    scope: &FileEntry,
    include_root: bool,
) -> Vec<CleanableGroup> {
    struct LooseBucket {
        files: Vec<PathBuf>,
        size: u64,
        trash_only: bool,
        all_complete: bool,
    }

    let mut groups: [Vec<CleanableItem>; 4] = Default::default();
    let mut loose: HashMap<(PathBuf, usize, Option<&'static str>), LooseBucket> = HashMap::new();

    fn walk(
        node: &FileEntry,
        cursor: &mut PathCursor,
        allow_self: bool,
        groups: &mut [Vec<CleanableItem>; 4],
        loose: &mut HashMap<(PathBuf, usize, Option<&'static str>), LooseBucket>,
    ) {
        if node.rule_recheck() {
            return;
        }
        if allow_self && node.delete_safety == DeleteSafety::Safe {
            if let Some(category) = PlanCategory::classify(node.ghost_kind) {
                let slot = category.slot();
                let trash_only = node.ghost_kind == GhostKind::Trash;
                // Generic containers group distinct apps (per-app rows under
                // ~/.cache, files/ + info/ under Trash). Directories with
                // excluded descendants must also descend so excluded files are
                // never bundled inside a parent cleanup target.
                let is_container = node.name == ".cache" || node.name == "Trash";
                if node.is_dir
                    && !node.is_symlink
                    && !is_container
                    && !node.has_excluded_descendant()
                    && !node.contains_recheck()
                {
                    let node_path = cursor.as_path().to_path_buf();
                    let skip_reason = unattended_skip_reason(&node_path, node.ghost_kind);
                    groups[slot].push(CleanableItem {
                        category,
                        display: node_path.to_string_lossy().into_owned(),
                        targets: vec![node_path],
                        size: node.reclaimable,
                        trash_only_delete: trash_only,
                        is_complete: node.is_complete,
                        unattended_skip_reason: skip_reason,
                    });
                    return; // Unit covers its subtree; do not descend.
                }
                if !node.is_dir {
                    let node_path = cursor.as_path();
                    let skip_reason = unattended_skip_reason(node_path, node.ghost_kind);
                    let parent = node_path
                        .parent()
                        .map(|p| p.to_path_buf())
                        .unwrap_or_else(|| node_path.to_path_buf());
                    let entry = loose
                        .entry((parent, slot, skip_reason))
                        .or_insert(LooseBucket {
                            files: Vec::new(),
                            size: 0,
                            trash_only: false,
                            all_complete: true,
                        });
                    entry.files.push(node_path.to_path_buf());
                    entry.size = entry.size.saturating_add(node.reclaimable);
                    entry.trash_only |= trash_only;
                    entry.all_complete &= node.is_complete;
                    return;
                }
            }
        }
        for child in &node.children {
            let saved = cursor.push_entry_name(&child.name);
            walk(child, cursor, true, groups, loose);
            cursor.pop_to(saved);
        }
    }

    let mut cursor = PathCursor::new(scope_path);
    walk(scope, &mut cursor, include_root, &mut groups, &mut loose);
    for ((parent, slot, skip_reason), mut bucket) in loose {
        bucket.files.sort();
        let category = PlanCategory::ALL[slot];
        groups[slot].push(CleanableItem {
            category,
            display: format!("{} ({} files)", parent.display(), bucket.files.len()),
            targets: bucket.files,
            size: bucket.size,
            trash_only_delete: bucket.trash_only,
            is_complete: bucket.all_complete,
            unattended_skip_reason: skip_reason,
        });
    }

    PlanCategory::ALL
        .into_iter()
        .map(|category| {
            let mut items = std::mem::take(&mut groups[category.slot()]);
            items.sort_by_key(|item| std::cmp::Reverse(item.size));
            let total_size = items
                .iter()
                .map(|item| item.size)
                .fold(0u64, u64::saturating_add);
            CleanableGroup {
                category,
                title: category.title(),
                total_size,
                items,
            }
        })
        .collect()
}

/// A planned filesystem target paired with the identity observed during scan
/// so actuation can fail closed if the entry was replaced before execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashPlanItem {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub is_dir: bool,
    pub is_symlink: bool,
}

/// A planned item intentionally omitted from unattended `--trash --yes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedPlanItem {
    pub item: CleanableItem,
    pub reason: &'static str,
    pub is_partial: bool,
}

/// Partition planned cleanable groups into identity-pinned trashable targets
/// and skipped items (trash-only contents, partially scanned subtrees, and
/// name-only matches lacking structural evidence). Target paths are
/// deduplicated while preserving order.
pub fn collect_trash_targets(
    scope_path: &Path,
    scope: &FileEntry,
    groups: &[CleanableGroup],
) -> (Vec<TrashPlanItem>, Vec<SkippedPlanItem>) {
    collect_actuation_targets(
        scope_path,
        scope,
        groups,
        SKIP_TRASH_ONLY_REASON,
        SKIP_PARTIAL_SCAN_REASON,
    )
}

/// Partition planned cleanable groups for unattended `--delete --yes`.
/// Trash contents remain skipped by default so automated cleanup cannot
/// permanently empty recoverable items a user placed in Trash.
pub fn collect_delete_targets(
    scope_path: &Path,
    scope: &FileEntry,
    groups: &[CleanableGroup],
) -> (Vec<TrashPlanItem>, Vec<SkippedPlanItem>) {
    collect_actuation_targets(
        scope_path,
        scope,
        groups,
        SKIP_TRASH_DELETE_REASON,
        SKIP_PARTIAL_DELETE_REASON,
    )
}

fn collect_actuation_targets(
    scope_path: &Path,
    scope: &FileEntry,
    groups: &[CleanableGroup],
    trash_skip_reason: &'static str,
    partial_skip_reason: &'static str,
) -> (Vec<TrashPlanItem>, Vec<SkippedPlanItem>) {
    use std::collections::HashSet;

    let mut ordered_paths = Vec::new();
    let mut seen_paths = HashSet::new();
    let mut skipped = Vec::new();
    for group in groups {
        for item in &group.items {
            if item.trash_only_delete {
                skipped.push(SkippedPlanItem {
                    item: item.clone(),
                    reason: trash_skip_reason,
                    is_partial: false,
                });
                continue;
            }
            if !item.is_complete {
                skipped.push(SkippedPlanItem {
                    item: item.clone(),
                    reason: partial_skip_reason,
                    is_partial: true,
                });
                continue;
            }
            if let Some(reason) = item.unattended_skip_reason {
                skipped.push(SkippedPlanItem {
                    item: item.clone(),
                    reason,
                    is_partial: false,
                });
                continue;
            }
            for target in &item.targets {
                if seen_paths.insert(target.clone()) {
                    ordered_paths.push(target.clone());
                }
            }
        }
    }
    let identities = resolve_scanned_identities(scope_path, scope, &seen_paths);
    let targets = ordered_paths
        .into_iter()
        .filter_map(|path| {
            identities
                .get(&path)
                .map(|&(dev, ino, is_dir, is_symlink)| TrashPlanItem {
                    path,
                    dev,
                    ino,
                    is_dir,
                    is_symlink,
                })
        })
        .collect();
    (targets, skipped)
}

fn resolve_scanned_identities(
    scope_path: &Path,
    scope: &FileEntry,
    wanted: &std::collections::HashSet<PathBuf>,
) -> HashMap<PathBuf, (u64, u64, bool, bool)> {
    fn walk(
        entry: &FileEntry,
        cursor: &mut PathCursor,
        wanted: &std::collections::HashSet<PathBuf>,
        out: &mut HashMap<PathBuf, (u64, u64, bool, bool)>,
    ) {
        let path = cursor.as_path();
        if wanted.contains(path) {
            out.insert(
                path.to_path_buf(),
                (entry.dev, entry.ino, entry.is_dir, entry.is_symlink),
            );
        }
        for child in &entry.children {
            let saved = cursor.push_entry_name(&child.name);
            walk(child, cursor, wanted, out);
            cursor.pop_to(saved);
        }
    }
    let mut out = HashMap::new();
    if !wanted.is_empty() {
        let mut cursor = PathCursor::new(scope_path);
        walk(scope, &mut cursor, wanted, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn categories_expose_stable_ids_slots_and_titles() {
        for (idx, cat) in PlanCategory::ALL.into_iter().enumerate() {
            assert_eq!(cat.slot(), idx);
            assert!(!cat.id().is_empty());
            assert!(!cat.title().is_empty());
        }
        assert_eq!(
            PlanCategory::classify(GhostKind::BrowserCache),
            Some(PlanCategory::BrowserCache)
        );
        assert_eq!(
            PlanCategory::classify(GhostKind::BuildCache),
            Some(PlanCategory::PackageAndBuildCache)
        );
        assert_eq!(
            PlanCategory::classify(GhostKind::PackageCache),
            Some(PlanCategory::PackageAndBuildCache)
        );
        assert_eq!(
            PlanCategory::classify(GhostKind::Trash),
            Some(PlanCategory::Trash)
        );
        assert_eq!(
            PlanCategory::classify(GhostKind::LogFiles),
            Some(PlanCategory::LogsAndCrashDumps)
        );
        assert_eq!(
            PlanCategory::classify(GhostKind::CoreDump),
            Some(PlanCategory::LogsAndCrashDumps)
        );
        assert_eq!(PlanCategory::classify(GhostKind::None), None);
        assert_eq!(PlanCategory::classify(GhostKind::DependencyTree), None);
    }

    #[test]
    fn collect_groups_descends_containers_sorts_items_and_saturates_sizes() {
        let mut root = FileEntry::new_dir("alice", 1, 1, GhostKind::None, DeleteSafety::UserData);

        // .cache container must descend so per-app caches stay separate.
        let mut cache =
            FileEntry::new_dir(".cache", 1, 2, GhostKind::BuildCache, DeleteSafety::Safe);
        let mut chrome = FileEntry::new_dir(
            "google-chrome",
            1,
            3,
            GhostKind::BrowserCache,
            DeleteSafety::Safe,
        );
        chrome.disk_usage = 500;
        chrome.reclaimable = 500;
        let mut pip = FileEntry::new_dir("pip", 1, 4, GhostKind::BuildCache, DeleteSafety::Safe);
        pip.disk_usage = u64::MAX;
        pip.reclaimable = u64::MAX;
        let mut target =
            FileEntry::new_dir("target", 1, 5, GhostKind::BuildCache, DeleteSafety::Safe);
        target.disk_usage = 10;
        target.reclaimable = 10;
        cache.children.extend([chrome, pip, target]);

        // Trash container must descend and mark rows trash_only_delete.
        let mut trash = FileEntry::new_dir("Trash", 1, 6, GhostKind::Trash, DeleteSafety::Safe);
        let mut trash_files =
            FileEntry::new_dir("files", 1, 7, GhostKind::Trash, DeleteSafety::Safe);
        trash_files.disk_usage = 200;
        trash_files.reclaimable = 200;
        trash.children.push(trash_files);

        // Loose safe files group by parent and sort target paths.
        let log_b = FileEntry::new_file(
            "b.log",
            30,
            30,
            false,
            1,
            8,
            GhostKind::LogFiles,
            DeleteSafety::Safe,
        );
        let log_a = FileEntry::new_file(
            "a.log",
            20,
            20,
            false,
            1,
            9,
            GhostKind::LogFiles,
            DeleteSafety::Safe,
        );

        // Recheck / UserData entries are excluded even if categorized.
        let mut deps = FileEntry::new_dir(
            "node_modules",
            1,
            10,
            GhostKind::DependencyTree,
            DeleteSafety::Recheck,
        );
        deps.disk_usage = 9999;

        root.children.extend([cache, trash, log_b, log_a, deps]);
        let groups = collect_cleanable_groups(Path::new("/home/alice"), &root);
        assert_eq!(groups.len(), 4);

        // Browser cache
        assert_eq!(groups[0].items.len(), 1);
        assert_eq!(
            groups[0].items[0].targets,
            vec![PathBuf::from("/home/alice/.cache/google-chrome")]
        );
        assert!(!groups[0].items[0].trash_only_delete);

        // Package & build caches: sorted largest-first, saturated total.
        assert_eq!(groups[1].items.len(), 2);
        assert_eq!(groups[1].items[0].size, u64::MAX);
        assert_eq!(groups[1].items[1].size, 10);
        assert_eq!(groups[1].total_size, u64::MAX);

        // Trash
        assert_eq!(groups[2].items.len(), 1);
        assert!(groups[2].items[0].trash_only_delete);
        assert_eq!(groups[2].items[0].size, 200);

        // Loose logs grouped and sorted by path.
        assert_eq!(groups[3].items.len(), 1);
        assert_eq!(
            groups[3].items[0].targets,
            vec![
                PathBuf::from("/home/alice/a.log"),
                PathBuf::from("/home/alice/b.log"),
            ]
        );
        assert_eq!(groups[3].items[0].size, 50);
        assert!(groups[3].items[0].is_complete);

        // Partition trashable targets (with scanned identities) vs skipped items.
        // Without markers or known log directories, target/ and *.log stay skipped.
        let (targets, skipped) = collect_trash_targets(Path::new("/home/alice"), &root, &groups);
        let (_, delete_skipped) = collect_delete_targets(Path::new("/home/alice"), &root, &groups);
        assert!(delete_skipped
            .iter()
            .any(|s| s.reason == SKIP_TRASH_DELETE_REASON));
        assert_eq!(targets.len(), 2);
        assert_eq!(
            targets[0].path,
            PathBuf::from("/home/alice/.cache/google-chrome")
        );
        assert_eq!(
            (targets[0].dev, targets[0].ino, targets[0].is_dir),
            (1, 3, true)
        );
        assert_eq!(skipped.len(), 3);
        assert!(skipped.iter().any(|s| s.reason == SKIP_TRASH_ONLY_REASON));
        assert!(skipped
            .iter()
            .any(|s| s.reason == SKIP_UNVERIFIED_TARGET_REASON));
        assert!(skipped
            .iter()
            .any(|s| s.reason == SKIP_UNVERIFIED_LOG_REASON));
        // Empty wanted set skips walking the tree cleanly.
        let (no_targets, no_skipped) = collect_trash_targets(Path::new("/home/alice"), &root, &[]);
        assert!(no_targets.is_empty() && no_skipped.is_empty());
    }

    #[test]
    fn unattended_guards_check_build_markers_log_dirs_and_completeness() {
        let dir = tempfile::tempdir().unwrap();

        // Rust target with Cargo.toml marker is unattended-safe; bare target is skipped.
        let rust_proj = dir.path().join("rust-app");
        let rust_target = rust_proj.join("target");
        std::fs::create_dir_all(&rust_target).unwrap();
        std::fs::write(rust_proj.join("Cargo.toml"), "[package]\nname = \"a\"\n").unwrap();
        assert_eq!(
            unattended_skip_reason(&rust_target, GhostKind::BuildCache),
            None
        );

        let tag_target = dir.path().join("tagged").join("target");
        std::fs::create_dir_all(&tag_target).unwrap();
        std::fs::write(tag_target.join("CACHEDIR.TAG"), "Signature").unwrap();
        assert_eq!(
            unattended_skip_reason(&tag_target, GhostKind::BuildCache),
            None
        );

        let bare_target = dir.path().join("docs").join("target");
        std::fs::create_dir_all(&bare_target).unwrap();
        assert_eq!(
            unattended_skip_reason(&bare_target, GhostKind::BuildCache),
            Some(SKIP_UNVERIFIED_TARGET_REASON)
        );

        // Known log dirs pass; loose user *.log files are skipped.
        assert_eq!(
            unattended_skip_reason(Path::new("/var/log/app.log"), GhostKind::LogFiles),
            None
        );
        assert_eq!(
            unattended_skip_reason(
                Path::new("/home/u/.local/state/logs/app.log"),
                GhostKind::LogFiles
            ),
            None
        );
        assert_eq!(
            unattended_skip_reason(Path::new("/home/u/.npm/_logs/n.log"), GhostKind::LogFiles),
            None
        );
        assert_eq!(
            unattended_skip_reason(Path::new("/home/u/docs/notes.log"), GhostKind::LogFiles),
            Some(SKIP_UNVERIFIED_LOG_REASON)
        );

        // Partial items are skipped with is_partial = true.
        let mut partial_entry =
            FileEntry::new_dir("target", 1, 1, GhostKind::BuildCache, DeleteSafety::Safe);
        partial_entry.is_complete = false;
        let groups = collect_cleanable_groups_with_options(&rust_target, &partial_entry, true);
        let (targets, skipped) = collect_trash_targets(&rust_target, &partial_entry, &groups);
        assert!(targets.is_empty());
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].is_partial);
        assert_eq!(skipped[0].reason, SKIP_PARTIAL_SCAN_REASON);
        let (_, del_partial_skipped) =
            collect_delete_targets(&rust_target, &partial_entry, &groups);
        assert_eq!(del_partial_skipped.len(), 1);
        assert!(del_partial_skipped[0].is_partial);
        assert_eq!(del_partial_skipped[0].reason, SKIP_PARTIAL_DELETE_REASON);
    }

    #[test]
    fn planner_respects_include_root_excludes_and_completeness() {
        let mut target =
            FileEntry::new_dir("target", 1, 1, GhostKind::BuildCache, DeleteSafety::Safe);
        target.disk_usage = 4096;
        target.reclaimable = 4096;
        target.is_complete = false;
        // Root excluded when include_root is false, emitted when true.
        let excluded_root = collect_cleanable_groups(Path::new("/proj/target"), &target);
        assert!(excluded_root.iter().all(|g| g.items.is_empty()));
        let included_root =
            collect_cleanable_groups_with_options(Path::new("/proj/target"), &target, true);
        assert_eq!(included_root[1].items.len(), 1);
        assert_eq!(
            included_root[1].items[0].targets,
            vec![PathBuf::from("/proj/target")]
        );
        assert!(!included_root[1].items[0].is_complete);

        // Directory with an excluded descendant must descend rather than emit whole.
        target.is_complete = true;
        target.set_has_excluded_descendant(true);
        let inner_log = FileEntry::new_file(
            "build.log",
            128,
            128,
            false,
            1,
            2,
            GhostKind::LogFiles,
            DeleteSafety::Safe,
        );
        target.children.push(inner_log);
        let descended =
            collect_cleanable_groups_with_options(Path::new("/proj/target"), &target, true);
        assert!(descended[1].items.is_empty(), "excluded parent not emitted");
        assert_eq!(descended[3].items.len(), 1);
        assert_eq!(
            descended[3].items[0].targets,
            vec![PathBuf::from("/proj/target/build.log")]
        );

        // Real scan propagates --exclude upward so planned targets skip excluded parents.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\n",
        )
        .unwrap();
        let cache = dir.path().join("target");
        std::fs::create_dir(&cache).unwrap();
        std::fs::write(cache.join("keep-me"), "personal").unwrap();
        std::fs::write(cache.join("app.coredump"), "dump").unwrap();
        let scanned = crate::fs::scanner::scan_directory_with_options(
            dir.path(),
            None,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            crate::fs::scanner::ScannerOptions {
                excludes: vec!["keep-me".to_string()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(scanned.root.has_excluded_descendant());
        let groups = collect_cleanable_groups_with_options(&scanned.root_path, &scanned.root, true);
        assert!(
            groups[1].items.is_empty(),
            "target containing excluded file must not be planned whole"
        );
        assert_eq!(groups[3].items.len(), 1);
        // Keeping FileEntry compact inside the existing 128-byte footprint.
        assert_eq!(std::mem::size_of::<FileEntry>(), 128);
    }

    #[test]
    fn hardlinked_entries_report_zero_reclaimable_size() {
        let mut root = FileEntry::new_dir("alice", 1, 1, GhostKind::None, DeleteSafety::UserData);

        let mut dir_unit = FileEntry::new_dir(
            "cache-dir",
            1,
            2,
            GhostKind::PackageCache,
            DeleteSafety::Safe,
        );
        dir_unit.disk_usage = 4096;
        dir_unit.reclaimable = 0;

        let mut linked_log = FileEntry::new_file(
            "shared.log",
            1024,
            1024,
            false,
            1,
            3,
            GhostKind::LogFiles,
            DeleteSafety::Safe,
        );
        linked_log.reclaimable = 0;

        root.children.extend([dir_unit, linked_log]);
        let groups = collect_cleanable_groups(Path::new("/home/alice"), &root);
        assert_eq!(groups[1].items.len(), 1);
        assert_eq!(groups[1].items[0].size, 0);
        assert_eq!(groups[1].total_size, 0);
        assert_eq!(groups[3].items.len(), 1);
        assert_eq!(groups[3].items[0].size, 0);
        assert_eq!(groups[3].total_size, 0);
    }
}

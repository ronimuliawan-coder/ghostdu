use crate::fs::entry::{DeleteSafety, FileEntry, GhostKind, PathCursor};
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
/// [`PlanCategory`]. Generic container directories (`.cache`, `Trash`) are
/// descended rather than emitted whole so per-app caches and trash entries
/// stay independently selectable.
pub fn collect_cleanable_groups(scope_path: &Path, scope: &FileEntry) -> Vec<CleanableGroup> {
    let mut groups: [Vec<CleanableItem>; 4] = Default::default();
    // (parent, category slot) -> (files, bytes, trash_only).
    let mut loose: HashMap<(PathBuf, usize), (Vec<PathBuf>, u64, bool)> = HashMap::new();

    fn walk(
        node: &FileEntry,
        cursor: &mut PathCursor,
        is_scope_root: bool,
        groups: &mut [Vec<CleanableItem>; 4],
        loose: &mut HashMap<(PathBuf, usize), (Vec<PathBuf>, u64, bool)>,
    ) {
        if !is_scope_root && node.delete_safety == DeleteSafety::Safe {
            if let Some(category) = PlanCategory::classify(node.ghost_kind) {
                let slot = category.slot();
                let trash_only = node.ghost_kind == GhostKind::Trash;
                // Generic containers group distinct apps (per-app rows under
                // ~/.cache, files/ + info/ under Trash); everything else is
                // one unit covering its subtree.
                let is_container = node.name == ".cache" || node.name == "Trash";
                if node.is_dir && !node.is_symlink && !is_container {
                    let node_path = cursor.as_path().to_path_buf();
                    groups[slot].push(CleanableItem {
                        category,
                        display: node_path.to_string_lossy().into_owned(),
                        targets: vec![node_path],
                        size: node.disk_usage,
                        trash_only_delete: trash_only,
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
                    entry.1 = entry.1.saturating_add(node.disk_usage);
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
        let category = PlanCategory::ALL[slot];
        groups[slot].push(CleanableItem {
            category,
            display: format!("{} ({} files)", parent.display(), files.len()),
            targets: files,
            size: bytes,
            trash_only_delete: trash_only,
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
        let mut pip = FileEntry::new_dir("pip", 1, 4, GhostKind::BuildCache, DeleteSafety::Safe);
        pip.disk_usage = u64::MAX;
        let mut target =
            FileEntry::new_dir("target", 1, 5, GhostKind::BuildCache, DeleteSafety::Safe);
        target.disk_usage = 10;
        cache.children.extend([chrome, pip, target]);

        // Trash container must descend and mark rows trash_only_delete.
        let mut trash = FileEntry::new_dir("Trash", 1, 6, GhostKind::Trash, DeleteSafety::Safe);
        let mut trash_files =
            FileEntry::new_dir("files", 1, 7, GhostKind::Trash, DeleteSafety::Safe);
        trash_files.disk_usage = 200;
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
    }
}

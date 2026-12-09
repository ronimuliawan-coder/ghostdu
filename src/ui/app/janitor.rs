use crate::fs::entry::{DeleteSafety, FileEntry, GhostKind, PathCursor};
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::{
    ActiveView, App, ConfirmAction, JanitorCategory, JanitorItem, JanitorScope, TopFile,
    TOP_FILES_LIMIT,
};

impl App {
    /// Rank the largest files across the scanned tree (files only, no symlinks).
    /// Bounded heap keeps O(50) entries: keys only in pass one, full rows for
    /// winners in pass two. Allocates a `PathBuf` only for candidate winners.
    pub(super) fn rank_top_files(root_path: &Path, root: &FileEntry) -> Vec<TopFile> {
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

    pub(super) fn rebuild_janitor(&mut self) {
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
    pub(super) fn janitor_group(kind: GhostKind) -> Option<(&'static str, usize)> {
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
}

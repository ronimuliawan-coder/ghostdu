const STALE_TITLE: &str = "Stale Dev Artifacts";
use crate::fs::entry::{FileEntry, PathCursor};
use crate::ops::plan::collect_cleanable_groups;
use std::collections::{BinaryHeap, HashSet};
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

    /// A scoped Janitor still needs sibling activity from the project in
    /// the scanned tree. Stop at the first enclosing project or the scope.
    fn stale_scan_root(&self) -> (PathBuf, &FileEntry) {
        let mut path = self.root_path.clone();
        let mut dir: &FileEntry = &self.root_entry;
        if self.janitor_scope == JanitorScope::Current {
            for &index in &self.path_stack {
                if crate::ops::stale::starts_project(dir, false) || index >= dir.children.len() {
                    break;
                }
                dir = &dir.children[index];
                path.push(dir.name.as_os_str());
            }
        }
        (path, dir)
    }

    pub(super) fn rebuild_janitor(&mut self) {
        // Borrow the scope for collection; store the owned rows after it ends.
        let cats = {
            let (scope_path, scope) = self.janitor_scope_root();
            self.collect_janitor(&scope_path, scope)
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
                None if self.janitor_cats[cat_idx].title == STALE_TITLE => {
                    self.set_status("Select stale artifacts individually")
                }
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
            .filter(|cat| cat.title != STALE_TITLE)
            .flat_map(|cat| &cat.items)
            .all(|item| item.selected);
        for cat in &mut self.janitor_cats {
            if cat.title == STALE_TITLE {
                continue;
            }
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
        let (has_system, has_recheck) = self.action_safety_flags(&targets);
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
    #[cfg(test)]
    pub(super) fn janitor_group(
        kind: crate::fs::entry::GhostKind,
    ) -> Option<(&'static str, usize)> {
        crate::ops::plan::PlanCategory::classify(kind)
            .map(|category| (category.title(), category.slot()))
    }

    /// Collect toggleable janitor rows under `scope` using the shared planner
    /// plus a separate opt-in `Stale Dev Artifacts` section (kept out of
    /// `ops::plan` so unattended `--trash`/`--delete --yes` never touches `RECHECK`).
    fn collect_janitor(&self, scope_path: &Path, scope: &FileEntry) -> Vec<JanitorCategory> {
        let mut cats: Vec<JanitorCategory> = collect_cleanable_groups(scope_path, scope)
            .into_iter()
            .map(|mut group| {
                group.items.retain(|item| item.is_complete);
                group.total_size = group
                    .items
                    .iter()
                    .fold(0u64, |n, item| n.saturating_add(item.size));
                JanitorCategory {
                    title: group.title,
                    items: group
                        .items
                        .into_iter()
                        .map(|item| JanitorItem {
                            display: item.display,
                            targets: item.targets,
                            size: item.size,
                            trash_only_delete: item.trash_only_delete,
                            selected: false,
                        })
                        .collect(),
                    expanded: true,
                    total: group.total_size,
                }
            })
            .collect();
        let (base_path, base) = self.stale_scan_root();
        let mut stale = crate::ops::collect_stale_dev_artifacts(
            &base_path,
            base,
            crate::fs::unix_now_secs(),
            self.stale_days,
        );
        let planned: std::collections::BTreeSet<&Path> = cats
            .iter()
            .flat_map(|c| &c.items)
            .flat_map(|i| &i.targets)
            .map(PathBuf::as_path)
            .collect();
        stale.retain(|item| {
            item.safety != crate::fs::entry::DeleteSafety::UserData
                && item.path != scope_path
                && item.path.starts_with(scope_path)
                && !item.path.ancestors().any(|p| planned.contains(p))
                && !planned
                    .range(item.path.as_path()..)
                    .next()
                    .is_some_and(|p| p.starts_with(&item.path))
        });
        if !stale.is_empty() {
            let total = stale
                .iter()
                .fold(0u64, |acc, item| acc.saturating_add(item.size));
            let items = stale
                .into_iter()
                .map(|item| {
                    let rel = item
                        .path
                        .strip_prefix(scope_path)
                        .unwrap_or(&item.path)
                        .to_string_lossy();
                    JanitorItem {
                        display: format!(
                            "{rel} ({}d idle, {})",
                            item.idle_days,
                            item.safety.badge()
                        ),
                        targets: vec![item.path],
                        size: item.size,
                        trash_only_delete: false,
                        selected: false,
                    }
                })
                .collect();
            cats.push(JanitorCategory {
                title: STALE_TITLE,
                items,
                expanded: true,
                total,
            });
        }
        cats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::entry::{DeleteSafety, GhostKind};

    #[test]
    fn scoped_janitor_uses_sibling_activity_without_offering_sibling_artifacts() {
        let now = crate::fs::unix_now_secs();
        let old = now - 200 * 86_400;
        let mut root = FileEntry::new_dir("ws", 1, 1, GhostKind::None, DeleteSafety::UserData);
        let mut repo = FileEntry::new_dir("repo", 1, 5, GhostKind::None, DeleteSafety::UserData);
        let mut manifest = FileEntry::new_file(
            "package.json",
            1,
            1,
            false,
            1,
            2,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        manifest.mtime_secs = old;
        let mut module = FileEntry::new_dir("pkg", 1, 3, GhostKind::None, DeleteSafety::UserData);
        let artifact = FileEntry::new_dir(
            "node_modules",
            1,
            4,
            GhostKind::DependencyTree,
            DeleteSafety::Recheck,
        );
        module.children.extend([manifest.clone(), artifact.clone()]);
        manifest.mtime_secs = now;
        repo.children.extend([module, manifest, artifact]);
        root.children.push(repo);
        let mut app = App::new(Path::new("/ws"), root);
        app.path_stack = vec![0, 0];
        app.open_janitor();
        assert!(app.janitor_cats.iter().all(|c| c.items.is_empty()));
        app.root_entry_mut().children[0].children[1].mtime_secs = old;
        app.rebuild_janitor();
        let items: Vec<_> = app.janitor_cats.iter().flat_map(|c| &c.items).collect();
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].targets,
            [PathBuf::from("/ws/repo/pkg/node_modules")]
        );
    }

    #[test]
    fn restricted_ancestor_blocks_janitor_and_warns_on_manual_selection_after_refresh() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("protected/project");
        let path = project.join("target");
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(project.join("Cargo.toml"), "").unwrap();
        let target = FileEntry::new_dir("target", 1, 2, GhostKind::BuildCache, DeleteSafety::Safe);
        let mut root = FileEntry::new_dir("project", 1, 1, GhostKind::None, DeleteSafety::UserData);
        root.children.push(target.clone());
        let mut app = App::new(&project, root.clone());
        assert_eq!(
            app.action_safety_flags(std::slice::from_ref(&path)),
            (false, false)
        );
        app.config_rules =
            crate::config::parse_config("[[rules]]\npattern=\"**/protected\"\nsafety=\"recheck\"")
                .unwrap()
                .rules;
        app.replace_subtree(&project, root);
        assert_eq!(
            app.action_safety_flags(std::slice::from_ref(&path)),
            (false, true)
        );
        app.open_janitor();
        assert!(app.janitor_cats.iter().all(|c| c.items.is_empty()));
        app.replace_subtree(&path, target);
        assert_eq!(app.root_entry.safe_items_count(), 0);
        assert_eq!(
            app.find_entry(&path).unwrap().delete_safety,
            DeleteSafety::Recheck
        );
        app.rebuild_janitor();
        assert!(app.janitor_cats.iter().all(|c| c.items.is_empty()));
    }

    #[test]
    fn janitor_includes_stale_dev_artifacts_category_when_present() {
        let old = crate::fs::unix_now_secs() - 200 * 86_400;
        let mut root = FileEntry::new_dir("ws", 0, 0, GhostKind::None, DeleteSafety::UserData);
        let mut pkg = FileEntry::new_file(
            "package.json",
            64,
            64,
            false,
            1,
            1,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        pkg.mtime_secs = old;
        root.children.push(pkg);
        root.children.push(FileEntry::new_dir(
            "node_modules",
            4096,
            4096,
            GhostKind::DependencyTree,
            DeleteSafety::Recheck,
        ));
        root.children.push(FileEntry::new_dir(
            "target",
            4096,
            4096,
            GhostKind::BuildCache,
            DeleteSafety::Safe,
        ));
        root.children.push(FileEntry::new_dir(
            "dist",
            4096,
            4096,
            GhostKind::None,
            DeleteSafety::UserData,
        ));
        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("target");
        std::fs::create_dir(&target_dir).unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "").unwrap();
        let mut app = App::new(dir.path(), root);
        app.open_janitor();
        let stale_cat = app
            .janitor_cats
            .iter()
            .find(|cat| cat.title.starts_with("Stale Dev Artifacts"))
            .expect("stale category present");
        assert_eq!(stale_cat.items.len(), 1);
        assert!(stale_cat.items[0].display.contains("RECHECK"));
        assert!(!stale_cat.items[0].selected);
        app.janitor_cursor = app.janitor_row_count() - 2;
        app.toggle_janitor_row();
        app.toggle_janitor_all();
        assert!(!app.janitor_cats.last().unwrap().items[0].selected);
        assert_eq!(app.janitor_cats.iter().flat_map(|c| &c.items).count(), 2);
        app.root_entry_mut().children[1].set_has_excluded_descendant(true);
        app.root_entry_mut().children[2].is_complete = false;
        app.rebuild_janitor();
        assert!(app.janitor_cats.iter().all(|c| c.items.is_empty()));

        let mut target = FileEntry::new_dir(
            "target",
            4096,
            4096,
            GhostKind::BuildCache,
            DeleteSafety::Safe,
        );
        target.children.push(FileEntry::new_dir(
            "keep",
            1,
            1,
            GhostKind::BuildCache,
            DeleteSafety::Safe,
        ));
        app.config_rules =
            crate::config::parse_config("[[rules]]\npattern = \"**/keep\"\nsafety = \"recheck\"")
                .unwrap()
                .rules;
        let path = target_dir.as_path();
        assert!(!app.action_safety_flags(&[path.to_owned()]).1);
        app.replace_subtree(path, target);
        assert!(app.find_entry(path).unwrap().contains_recheck());
        assert!(app.action_safety_flags(&[path.to_owned()]).1);
        let keep = path.join("keep");
        app.replace_subtree(&keep, app.find_entry(&keep).unwrap().clone());
        assert_eq!(app.find_entry(path).unwrap().safe_items_count(), 0);
        app.rebuild_janitor();
        assert!(app.janitor_cats.iter().all(|c| c.items.is_empty()));
    }
}

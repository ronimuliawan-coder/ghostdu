use crate::fs::entry::{DeleteSafety, FileEntry, PathCursor};
use crate::ghost::{classify_path, classify_safety};
use crate::ops::TargetIdentity;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::{
    hash_paths_fingerprint, ActiveView, App, ConfirmAction, SelectionCacheKey,
    SelectionSummaryCache,
};

impl App {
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

    pub(super) fn selection_limit(&self) -> usize {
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

    pub(super) fn select_path_with_limit(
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

    pub(super) fn select_scanned_entry_with_limit(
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

    pub(super) fn capture_verified_identity(&self, path: &Path) -> std::io::Result<TargetIdentity> {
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

    pub(super) fn select_path(&mut self, path: PathBuf) -> bool {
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

    pub(super) fn discard_changed_selections(&mut self) {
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
    pub(super) fn open_action_confirm(
        &mut self,
        targets: Vec<PathBuf>,
        total_size: u64,
        action: ConfirmAction,
    ) {
        let (has_system, has_recheck) = self.action_safety_flags(&targets);
        if !has_system && !self.capture_confirmation(&targets) {
            return;
        }
        self.finish_action_confirm(targets, total_size, has_system, has_recheck, action);
    }

    /// System/Recheck classification shared by every confirmation entry point.
    pub(super) fn action_safety_flags(&self, targets: &[PathBuf]) -> (bool, bool) {
        let mut has_system = false;
        let mut has_recheck = false;
        for path in targets {
            let ghost = classify_path(path);
            let safety = classify_safety(path, ghost);
            if safety == DeleteSafety::System {
                has_system = true;
            } else if safety != DeleteSafety::Safe
                || (self.root_entry.contains_recheck()
                    && self
                        .find_entry(path)
                        .is_some_and(FileEntry::contains_recheck))
                || crate::config::match_custom_rule(path, safety, &self.config_rules)
                    .is_some_and(|rule| rule.safety == DeleteSafety::Recheck)
            {
                has_recheck = true;
            }
        }
        (has_system, has_recheck)
    }

    /// Store targets and open the confirmation modal.
    pub(super) fn finish_action_confirm(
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
    pub(super) fn resolve_scan_identities(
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
    pub(super) fn capture_confirmed_batch(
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
}

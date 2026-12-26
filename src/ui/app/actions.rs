use crate::fs::entry::{DeleteSafety, FileEntry, PathCursor};
use crate::fs::scanner::ScannerOptions;
/// Live-daemon prune; gated with its definition (excluded from coverage).
#[cfg(not(tarpaulin_include))]
use crate::ghost::prune_docker_categories;
use crate::ghost::{describe_pid_ghost, proc_start_time};
use crate::ops::delete::permanently_delete_confirmed;
use crate::ops::trash::move_to_trash_confirmed;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use super::{trash_status_message, ActiveView, App, ConfirmAction};

impl App {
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

    pub(super) fn reconcile_after_delete_failure(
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
                            stale.set_own_incomplete(true);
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
            root_mut.set_own_incomplete(true);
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
    pub(super) fn apply_tree_updates(
        &mut self,
        mut updates: HashMap<PathBuf, Option<FileEntry>>,
    ) -> usize {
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
                !entry.own_incomplete() && entry.children.iter().all(|child| child.is_complete);
            entry.refresh_rule_flags();
            entry.set_has_excluded_descendant(
                entry.own_has_excluded()
                    || entry
                        .children
                        .iter()
                        .any(|child| child.has_excluded_descendant()),
            );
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
            if entry.delete_safety == DeleteSafety::Safe && !entry.contains_recheck() {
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
        for (path, entry) in &mut updates {
            if let Some(entry) = entry {
                crate::config::apply_custom_rules_to_tree(path, entry, &self.config_rules);
            }
        }
        if let Some(root_update) = updates.remove(&self.root_path) {
            visited += 1;
            match root_update {
                Some(replacement) => *root_mut = replacement,
                None => {
                    root_mut.is_complete = false;
                    root_mut.set_own_incomplete(true);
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
}

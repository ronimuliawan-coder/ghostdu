use crate::fs::entry::{FileEntry, PathCursor};
use crate::fs::mount_info::{get_detailed_item_info, query_fs_info};
use std::path::{Path, PathBuf};

use super::{
    stale_validity_window, ActiveView, App, GhostFilterMode, SortMode, VisibleCacheKey,
    VisibleChildrenCache,
};

impl App {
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

    pub(super) fn load_selected_item_info(&mut self) -> bool {
        let Some((name, items_count, disk_usage, is_complete, safe_reclaimable_bytes)) = self
            .visible_children()
            .get(self.cursor_index)
            .map(|target| {
                (
                    target.name.clone(),
                    target.items_count,
                    target.disk_usage,
                    target.is_complete,
                    target.safe_reclaimable_bytes(),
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
            info.safe_reclaimable_bytes = Some(safe_reclaimable_bytes);
            if let Some(rule) =
                crate::config::match_custom_rule(&path, info.delete_safety, &self.config_rules)
            {
                info.delete_safety = rule.safety;
                info.custom_safety_reason = Some(rule.display_reason());
            }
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

use crate::fs::entry::{DeleteSafety, FileEntry};
use crate::ghost::DeletedOpenFile;
use std::collections::HashMap;
use std::path::Path;

use super::*;
#[cfg(test)]
mod refresh_lookup_tests {
    use super::*;
    use std::sync::{atomic::AtomicBool, Arc};

    fn scanned(dir: &std::path::Path) -> crate::fs::ScannedTree {
        crate::fs::scanner::scan_directory(dir, None, Arc::new(AtomicBool::new(false))).unwrap()
    }

    #[test]
    fn duplicate_progress_redraws_only_for_new_samples_or_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let tree = scanned(dir.path());
        let mut app = App::new(tree.root_path, tree.root);
        app.dupes_loading = true;
        assert!(!app.poll_dupes());
        app.dupes_latest.lock().unwrap().hashed = 2;
        assert!(app.poll_dupes());
        app.dupes_latest.lock().unwrap().full_total = 1048576;
        assert!(app.poll_dupes());
        for bytes in [65536, 131072] {
            app.dupes_latest.lock().unwrap().full_bytes = bytes;
            assert!(app.poll_dupes());
            assert_eq!(app.dupes_progress.full_bytes, bytes);
            assert!(!app.poll_dupes());
        }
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
        partial.set_own_incomplete(true);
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
        let log_dir = dir.path().join(".local/state/logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(log_dir.join("app.log"), vec![0u8; 1000]).unwrap();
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
        let mut child = crate::spawn_clean_sleep("30");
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
        let log_dir = dir.path().join(".local/state/logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(log_dir.join("app.log"), vec![0u8; 1000]).unwrap();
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
        let mut child = crate::spawn_clean_sleep("30");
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

    #[test]
    fn btrfs_summary_handles_imported_loading_and_stale_poll() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let mut root = FileEntry::new_dir(
            "root",
            1,
            1,
            crate::fs::entry::GhostKind::None,
            DeleteSafety::UserData,
        );
        root.children.push(FileEntry::new_dir(
            "sub",
            1,
            2,
            crate::fs::entry::GhostKind::None,
            DeleteSafety::UserData,
        ));
        let mut app = App::new(dir.path().to_path_buf(), root);

        app.imported = true;
        app.open_btrfs_summary();
        assert_eq!(app.active_view, ActiveView::BtrfsModal);
        assert!(app
            .btrfs_summary
            .as_ref()
            .and_then(|s| s.note.as_deref())
            .unwrap_or("")
            .contains("Imported snapshot"));

        app.imported = false;
        // Pre-mark in-flight so no real background thread races poll_btrfs under ptrace.
        app.btrfs_in_flight.store(true, Ordering::Release);
        app.refresh_btrfs_summary();
        assert_eq!(app.current_status(), Some("Btrfs query already running"));
        app.btrfs_in_flight.store(false, Ordering::Release);
        app.btrfs_seq = app.btrfs_seq.wrapping_add(1);
        app.btrfs_summary = Some(BtrfsSummary::loading(dir.path().to_path_buf()));
        let stale_seq = app.btrfs_seq.wrapping_sub(1);
        let cur_seq = app.btrfs_seq;
        app.btrfs_tx
            .send((
                stale_seq,
                BtrfsSummary::from_results(
                    dir.path().to_path_buf(),
                    Err("stale".to_string()),
                    Err("stale".to_string()),
                ),
            ))
            .unwrap();
        assert!(!app.poll_btrfs());
        assert!(app.btrfs_summary.as_ref().unwrap().loading);

        app.btrfs_tx
            .send((
                cur_seq,
                BtrfsSummary::from_results(
                    sub.clone(),
                    Err("perm".to_string()),
                    Err("perm".to_string()),
                ),
            ))
            .unwrap();
        assert!(app.poll_btrfs());
        assert!(!app.btrfs_summary.as_ref().unwrap().loading);
        assert_eq!(app.btrfs_summary.as_ref().unwrap().target, sub);
        // Also cover the live spawn arm cleanly (non-blocking).
        app.refresh_btrfs_summary();
        assert!(app.btrfs_summary.as_ref().unwrap().loading);
    }
}

#[test]
fn preview_rejects_stale_results_and_handles_a_disconnected_worker() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first");
    let second = dir.path().join("second");
    std::fs::write(&first, "a").unwrap();
    std::fs::write(&second, "b").unwrap();
    let tree =
        crate::fs::scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();
    let mut app = App::new(tree.root_path, tree.root);
    app.show_preview = true;
    let key = PreviewKey {
        path: first.clone(),
        cow: false,
        tree_epoch: app.tree_epoch,
    };
    let (tx, rx) = crossbeam_channel::bounded(1);
    *app.preview.get_mut() = PreviewState::Loading(key.clone(), rx);
    assert!(!app.poll_preview());
    assert_eq!(
        app.preview_file_info(&second).unwrap_err(),
        "Loading metadata…"
    );
    tx.send(preview_metadata(&first, false)).unwrap();
    assert!(app.poll_preview());
    // A delayed result for the old path must not appear on the new row.
    assert_eq!(
        app.preview_file_info(&second).unwrap_err(),
        "Loading metadata…"
    );
    app.root_entry_mut().is_complete = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !app.poll_preview() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::yield_now();
    }
    assert!(matches!(app.preview.get_mut(), PreviewState::Idle));
    let (tx, rx) = crossbeam_channel::bounded(1);
    *app.preview.get_mut() = PreviewState::Loading(
        PreviewKey {
            tree_epoch: app.tree_epoch,
            ..key
        },
        rx,
    );
    drop(tx);
    assert!(app.poll_preview());
    assert_eq!(
        app.preview_file_info(&first).unwrap_err(),
        "Unavailable on disk"
    );
}

#[test]
fn trash_reloads_coalesce_and_remain_closable_during_slow_io() {
    use crate::ui::events::handle_key_event;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let dir = tempfile::tempdir().unwrap();
    let root = FileEntry::new_dir(
        "root",
        0,
        0,
        crate::fs::entry::GhostKind::None,
        DeleteSafety::UserData,
    );
    let mut app = App::new(dir.path(), root);
    assert!(!app.poll_trash());
    let (tx, rx) = crossbeam_channel::bounded(1);
    app.trash_rx = Some(rx);
    app.open_trash_modal();
    app.refresh_trash_entries();
    assert!(!app.poll_trash());
    handle_key_event(&mut app, KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(app.active_view, ActiveView::Filesystem);
    app.open_trash_modal();
    drop(tx);
    assert!(app.poll_trash());
    assert!(!app.trash_loading() && app.trash_incomplete);
    assert!(app
        .current_status()
        .unwrap()
        .contains("Trash listing failed"));
}

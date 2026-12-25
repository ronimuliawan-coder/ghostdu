use crate::fs::entry::GhostKind;
use crate::ghost::DockerDiskInfo;
use std::path::{Path, PathBuf};

use super::*;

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
        let log_dir = dir.path().join(".local/state/logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(log_dir.join("app.log"), vec![0u8; 1000]).unwrap();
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
        // 300 loose logs inside a known log directory exceed the 256-identity cap.
        let dir = tempfile::tempdir().unwrap();
        let log_dir = dir.path().join(".local/state/logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        for i in 0..300 {
            std::fs::write(log_dir.join(format!("rotated-{i}.log")), "x").unwrap();
        }
        let tree = scan(&log_dir);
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
        let log_dir = dir.path().join(".local/state/logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(log_dir.join("a.log"), "x").unwrap();
        std::fs::write(log_dir.join("b.log"), "x").unwrap();
        let tree = scan(&log_dir);
        let mut app = App::new(tree.root_path, tree.root);
        app.open_janitor();
        app.toggle_janitor_all();
        // Remove a target out from under the snapshot: fail closed.
        std::fs::remove_file(log_dir.join("a.log")).unwrap();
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
        let mut child = crate::spawn_clean_sleep("30");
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

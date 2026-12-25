use crate::fs::entry::DeleteSafety;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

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
    fs::write(fixture.path().join("a.coredump"), vec![0u8; 1000]).unwrap();
    fs::write(fixture.path().join("b.coredump"), vec![0u8; 1000]).unwrap();
    // Non-cleanable file must never appear.
    fs::write(fixture.path().join("notes.txt"), "x").unwrap();
    let scanned =
        crate::fs::scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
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
    fs::write(fixture.path().join("a.coredump"), vec![0u8; 1000]).unwrap();
    fs::write(fixture.path().join("b.coredump"), vec![0u8; 1000]).unwrap();
    let scanned =
        crate::fs::scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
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
    let scanned =
        crate::fs::scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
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
    let scanned =
        crate::fs::scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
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
    let scanned =
        crate::fs::scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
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
    let fixture = tempfile::tempdir().unwrap();
    let scanned =
        crate::fs::scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
            .unwrap();
    let mut app = App::new(scanned.root_path, scanned.root);
    let mut child = crate::spawn_clean_sleep("30");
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
            .and_then(|t| rustix::process::pidfd_open(t, rustix::process::PidfdFlags::empty()).ok())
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
    let scanned =
        crate::fs::scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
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
    let scanned =
        crate::fs::scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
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
    let scanned =
        crate::fs::scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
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
    let scanned =
        crate::fs::scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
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
    let scanned =
        crate::fs::scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
            .unwrap();
    let mut app = App::new(scanned.root_path, scanned.root);

    // Fail rescan on `parent` itself (cached with `child` still present)
    // via an ELOOP symlink at its parent `outer`.
    fs::rename(&outer, fixture.path().join("backup")).unwrap();
    std::os::unix::fs::symlink("outer", &outer).unwrap();
    assert!(
        !app.reconcile_after_delete_failure(fixture.path(), &[(parent.clone(), "failed".into())])
    );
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
    let scanned =
        crate::fs::scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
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

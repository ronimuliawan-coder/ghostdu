use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

// Test directory scanner & sizing
#[test]
fn test_scanner_and_inode_dedup() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let base = temp_dir.path();

    // Create directory structure:
    // base/
    //   file1.txt (1000 bytes)
    //   hardlink_to_file1.txt (hardlink, shares inode!)
    //   subdir/
    //     file2.txt (2000 bytes)
    //     ghost_dir/ (named node_modules)
    //       cache.bin (5000 bytes)
    let file1_path = base.join("file1.txt");
    let hardlink_path = base.join("hardlink_to_file1.txt");
    let subdir_path = base.join("subdir");
    let file2_path = subdir_path.join("file2.txt");
    let ghost_dir_path = subdir_path.join("node_modules");
    let cache_bin_path = ghost_dir_path.join("cache.bin");

    fs::create_dir_all(&ghost_dir_path).unwrap();

    let data1000 = vec![b'A'; 1000];
    let mut f1 = File::create(&file1_path).unwrap();
    f1.write_all(&data1000).unwrap();
    drop(f1);

    // Create hard link
    fs::hard_link(&file1_path, &hardlink_path).unwrap();

    let data2000 = vec![b'B'; 2000];
    let mut f2 = File::create(&file2_path).unwrap();
    f2.write_all(&data2000).unwrap();
    drop(f2);

    let data5000 = vec![b'C'; 5000];
    let mut f3 = File::create(&cache_bin_path).unwrap();
    f3.write_all(&data5000).unwrap();
    drop(f3);

    // Run scanner
    let stop_signal = Arc::new(AtomicBool::new(false));
    let root_entry = ghostdu_scanner::scan_directory(base, None, stop_signal)
        .unwrap()
        .root;

    assert_eq!(root_entry.children.len(), 3); // file1.txt, hardlink_to_file1.txt, subdir

    // Verify apparent size: 1000 (file1) + 0 (hardlink deduped!) + 2000 (file2) + 5000 (cache) = 8000 bytes!
    // Without inode dedup it would have been 9000 bytes!
    assert_eq!(root_entry.size, 8000);

    // Verify node_modules was classified as DependencyTree
    let subdir = root_entry
        .children
        .iter()
        .find(|c| c.name == "subdir")
        .unwrap();
    let node_modules = subdir
        .children
        .iter()
        .find(|c| c.name == "node_modules")
        .unwrap();
    assert_eq!(
        node_modules.ghost_kind,
        ghostdu_scanner::GhostKind::DependencyTree
    );
    assert!(node_modules.ghost_kind.is_ghost());
}

#[test]
fn test_permanent_delete() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let file_path = temp_dir.path().join("to_delete.txt");
    let dir_path = temp_dir.path().join("dir_to_delete");
    fs::create_dir_all(&dir_path).unwrap();
    fs::write(&file_path, "erase me").unwrap();
    fs::write(dir_path.join("subfile.txt"), "erase me too").unwrap();

    assert!(file_path.exists());
    assert!(dir_path.exists());

    let targets = vec![file_path.clone(), dir_path.clone()];
    let res = ghostdu_scanner::permanently_delete(&targets);

    assert_eq!(res.succeeded.len(), 2);
    assert_eq!(res.failed.len(), 0);
    assert!(!file_path.exists());
    assert!(!dir_path.exists());
}

#[test]
fn test_move_to_trash() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let file_path = temp_dir.path().join("test_trash.txt");
    fs::write(&file_path, "move to wastebin test").unwrap();
    assert!(file_path.exists());

    let res = ghostdu_scanner::move_to_trash(std::slice::from_ref(&file_path));
    // FreeDesktop trash on /tmp or $HOME:
    if res.succeeded.len() == 1 {
        assert!(!file_path.exists());
    } else {
        // Some container/isolated tempfs might not have trash directory mounted
        assert_eq!(res.failed.len(), 1);
    }
}

#[test]
fn test_app_state_and_navigation() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let base = temp_dir.path();

    let sub_a = base.join("dir_a");
    let sub_b = base.join("dir_b");
    fs::create_dir_all(&sub_a).unwrap();
    fs::create_dir_all(&sub_b).unwrap();
    fs::write(sub_a.join("a.txt"), "hello world").unwrap();
    fs::write(sub_b.join("b.txt"), "antigravity").unwrap();

    let stop_signal = Arc::new(AtomicBool::new(false));
    let scanned = ghostdu_scanner::scan_directory(base, None, stop_signal).unwrap();

    let mut app = ghostdu::ui::App::new(scanned.root_path, scanned.root);
    assert_eq!(app.visible_children().len(), 2);

    // Test cursor movement
    assert_eq!(app.cursor_index, 0);
    app.cursor_down();
    assert_eq!(app.cursor_index, 1);
    app.cursor_down(); // bounded at max
    assert_eq!(app.cursor_index, 1);
    app.cursor_up();
    assert_eq!(app.cursor_index, 0);

    // Test entering directory
    app.enter_selected();
    assert_eq!(app.path_stack.len(), 1);
    assert_eq!(app.visible_children().len(), 1);

    // Test going up
    app.go_up();
    assert_eq!(app.path_stack.len(), 0);
    assert_eq!(app.visible_children().len(), 2);

    // Test selection
    assert_eq!(app.selected_paths.len(), 0);
    app.toggle_selection();
    assert_eq!(app.selected_paths.len(), 1);
    let (sel_cnt, _) = app.selection_summary();
    assert_eq!(sel_cnt, 1);
    app.toggle_selection();
    assert_eq!(app.selected_paths.len(), 0);

    // Test select all
    app.select_all_visible();
    assert_eq!(app.selected_paths.len(), 2);
    app.select_all_visible();
    assert_eq!(app.selected_paths.len(), 0);

    // Test search filter
    app.search_query = "dir_a".to_string();
    let filtered = app.visible_children();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "dir_a");
    app.search_query.clear();
    assert_eq!(app.visible_children().len(), 2);

    // Test ghost filter cycling
    assert_eq!(app.ghost_filter, ghostdu::ui::GhostFilterMode::ShowAll);
    app.ghost_filter = app.ghost_filter.next();
    assert_eq!(app.ghost_filter, ghostdu::ui::GhostFilterMode::HideGhost);
    app.ghost_filter = app.ghost_filter.next();
    assert_eq!(app.ghost_filter, ghostdu::ui::GhostFilterMode::GhostOnly);
    app.ghost_filter = app.ghost_filter.next();
    assert_eq!(app.ghost_filter, ghostdu::ui::GhostFilterMode::ShowAll);

    // Test sorting cycling
    assert_eq!(app.sort_mode, ghostdu::ui::SortMode::BySizeDesc);
    app.sort_mode = app.sort_mode.next();
    assert_eq!(app.sort_mode, ghostdu::ui::SortMode::BySizeAsc);
    app.sort_mode = app.sort_mode.next();
    assert_eq!(app.sort_mode, ghostdu::ui::SortMode::ByName);
    app.sort_mode = app.sort_mode.next();
    assert_eq!(app.sort_mode, ghostdu::ui::SortMode::ByItems);

    // Test confirm modals
    app.prompt_move_to_trash();
    assert_eq!(app.active_view, ghostdu::ui::ActiveView::ConfirmModal);
    assert!(matches!(
        app.pending_action,
        Some(ghostdu::ui::ConfirmAction::MoveToTrash)
    ));
    app.cancel_modal();
    assert_eq!(app.active_view, ghostdu::ui::ActiveView::Filesystem);
    assert!(app.pending_action.is_none());

    app.prompt_permanent_delete();
    assert_eq!(app.active_view, ghostdu::ui::ActiveView::ConfirmModal);
    assert!(matches!(
        app.pending_action,
        Some(ghostdu::ui::ConfirmAction::PermanentDelete)
    ));
    app.cancel_modal();
    assert_eq!(app.active_view, ghostdu::ui::ActiveView::Filesystem);

    // Test page down / up and bounds
    app.cursor_to_end();
    assert_eq!(app.cursor_index, 1);
    app.cursor_to_start();
    assert_eq!(app.cursor_index, 0);
    app.page_down(10);
    assert_eq!(app.cursor_index, 1);
    app.page_up(10);
    assert_eq!(app.cursor_index, 0);

    // Test parent ascension when at root of scan
    let parent = app.go_up();
    assert!(parent.is_some());
    assert_eq!(parent.unwrap(), base.parent().unwrap());

    // Test item info modal ('i' key)
    assert!(
        app.fs_info.is_some(),
        "app.fs_info should be loaded on init"
    );
    app.open_item_info();
    assert_eq!(app.active_view, ghostdu::ui::ActiveView::ItemInfoModal);
    assert!(app.item_info.is_some());
    let item_info = app.item_info.as_ref().unwrap();
    assert!(item_info.name == "dir_a" || item_info.name == "dir_b");
    assert!(item_info.is_dir);
    assert!(item_info.fs_info.is_some());
}

#[test]
fn test_in_place_refresh() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let base = temp_dir.path();
    let f1 = base.join("f1.txt");
    fs::write(&f1, "12345").unwrap(); // 5 bytes

    let stop_signal = Arc::new(AtomicBool::new(false));
    let scanned = ghostdu_scanner::scan_directory(base, None, stop_signal).unwrap();
    let mut app = ghostdu::ui::App::new(scanned.root_path, scanned.root);

    assert_eq!(app.visible_children().len(), 1);
    assert_eq!(app.root_entry.size, 5);

    // Write a second file while app is running
    let f2 = base.join("f2.txt");
    fs::write(&f2, "6789012345").unwrap(); // 10 bytes

    // Refresh in-place without restarting!
    app.refresh_all();

    assert_eq!(app.visible_children().len(), 2);
    assert_eq!(app.root_entry.size, 15);
    assert!(app.current_status().is_some());
    assert!(app.current_status().unwrap().contains("Refreshed"));

    // Test refresh while navigating inside a subdirectory
    let sub = base.join("subfolder");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("sub_a.txt"), "sub_a").unwrap();

    app.refresh_all();
    assert_eq!(app.visible_children().len(), 3);

    // Enter subfolder
    let sub_idx = app
        .visible_children()
        .iter()
        .position(|c| c.name == "subfolder")
        .unwrap();
    app.cursor_index = sub_idx;
    app.enter_selected();
    assert_eq!(app.path_stack.len(), 1);
    assert_eq!(app.visible_children().len(), 1);

    // Add another file in subfolder
    fs::write(sub.join("sub_b.txt"), "sub_b").unwrap();
    app.refresh_all();

    // Still in subfolder, now seeing 2 files!
    assert_eq!(app.path_stack.len(), 1);
    assert_eq!(app.visible_children().len(), 2);
}

#[test]
fn test_small_terminal_rendering() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let base = temp_dir.path();
    fs::write(base.join("test.txt"), "content").unwrap();

    let stop_signal = Arc::new(AtomicBool::new(false));
    let scanned = ghostdu_scanner::scan_directory(base, None, stop_signal).unwrap();
    let mut app = ghostdu::ui::App::new(scanned.root_path, scanned.root);

    // Test a variety of terminal dimensions from wide to tiny, including 112 (the user's terminal size)
    let sizes = [
        (120, 30), // Widescreen
        (112, 30), // User reported cutoff width
        (105, 25), // Transition zone
        (95, 25),  // Pre-100 threshold
        (80, 24),  // Standard
        (70, 18),  // Medium
        (60, 14),  // Small
        (45, 10),  // Narrow & Short
        (35, 6),   // Tiny
        (20, 3),   // Extreme
    ];

    for &(w, h) in &sizes {
        let backend = ratatui::backend::TestBackend::new(w, h);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();

        // Filesystem View
        app.active_view = ghostdu::ui::ActiveView::Filesystem;
        let frame = terminal.draw(|f| ghostdu::ui::render_ui(f, &app)).unwrap();
        // Verify buffer has no "items items" anywhere
        for y in 0..h {
            let mut row = String::new();
            for x in 0..w {
                row.push_str(frame.buffer[(x, y)].symbol());
            }
            assert!(
                !row.contains("items items"),
                "Width {w} Row {y} contained duplicate 'items items': {row}"
            );
        }

        // Help Modal
        app.active_view = ghostdu::ui::ActiveView::HelpModal;
        terminal.draw(|f| ghostdu::ui::render_ui(f, &app)).unwrap();

        // Item Info Modal
        app.active_view = ghostdu::ui::ActiveView::ItemInfoModal;
        app.item_info = ghostdu::fs::get_detailed_item_info(
            &app.root_path,
            1,
            Some(app.root_entry.disk_usage),
            false,
        );
        let frame_modal = terminal.draw(|f| ghostdu::ui::render_ui(f, &app)).unwrap();
        for y in 0..h {
            let mut row = String::new();
            for x in 0..w {
                row.push_str(frame_modal.buffer[(x, y)].symbol());
            }
            assert!(
                !row.contains("items items"),
                "Modal Width {w} Row {y} contained duplicate 'items items': {row}"
            );
        }

        // Ghost Inspector View
        app.active_view = ghostdu::ui::ActiveView::GhostInspector;
        terminal.draw(|f| ghostdu::ui::render_ui(f, &app)).unwrap();
    }
}

#[test]
fn test_category_taxonomy_scanning() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let base = temp_dir.path();

    // Create subdirs and files representing various categories
    let trash_dir = base.join(".Trash-1000");
    fs::create_dir_all(&trash_dir).unwrap();
    fs::write(trash_dir.join("discarded.dat"), "trash content").unwrap();

    let node_modules_dir = base.join("node_modules");
    fs::create_dir_all(&node_modules_dir).unwrap();
    fs::write(node_modules_dir.join("index.js"), "module.exports = {}").unwrap();

    let target_dir = base.join("target");
    fs::create_dir_all(&target_dir).unwrap();
    fs::write(target_dir.join("build.rs"), "fn main() {}").unwrap();

    let log_file = base.join("system.log");
    fs::write(&log_file, "log line").unwrap();

    let ai_file = base.join("weights.safetensors");
    fs::write(&ai_file, "tensor weights").unwrap();

    let iso_file = base.join("installer.iso");
    fs::write(&iso_file, "iso header").unwrap();

    let normal_file = base.join("notes.txt");
    fs::write(&normal_file, "hello world").unwrap();

    let stop_signal = Arc::new(AtomicBool::new(false));
    let scanned = ghostdu_scanner::scan_directory(base, None, stop_signal).unwrap();
    let root = &scanned.root;

    let find_child = |name: &str| root.children.iter().find(|c| c.name == name).unwrap();

    assert_eq!(
        find_child(".Trash-1000").ghost_kind,
        ghostdu_scanner::GhostKind::Trash
    );
    assert_eq!(find_child(".Trash-1000").ghost_kind.badge(), "🗑️ TRASH");

    assert_eq!(
        find_child("node_modules").ghost_kind,
        ghostdu_scanner::GhostKind::DependencyTree
    );
    assert_eq!(find_child("node_modules").ghost_kind.badge(), "📦 DEPS");

    assert_eq!(
        find_child("target").ghost_kind,
        ghostdu_scanner::GhostKind::BuildCache
    );
    assert_eq!(find_child("target").ghost_kind.badge(), "👻 CACHE");

    assert_eq!(
        find_child("system.log").ghost_kind,
        ghostdu_scanner::GhostKind::LogFiles
    );
    assert_eq!(find_child("system.log").ghost_kind.badge(), "📜 LOGS");

    assert_eq!(
        find_child("weights.safetensors").ghost_kind,
        ghostdu_scanner::GhostKind::AiModel
    );
    assert_eq!(
        find_child("weights.safetensors").ghost_kind.badge(),
        "🤖 AI"
    );

    assert_eq!(
        find_child("installer.iso").ghost_kind,
        ghostdu_scanner::GhostKind::VmOrIso
    );
    assert_eq!(find_child("installer.iso").ghost_kind.badge(), "💿 VM/ISO");

    assert_eq!(
        find_child("notes.txt").ghost_kind,
        ghostdu_scanner::GhostKind::None
    );
    assert_eq!(find_child("notes.txt").ghost_kind.badge(), "");

    // Check Deletion Safety Tiers
    assert_eq!(
        find_child(".Trash-1000").delete_safety,
        ghostdu_scanner::DeleteSafety::Safe
    );
    assert_eq!(
        find_child("target").delete_safety,
        ghostdu_scanner::DeleteSafety::Recheck
    );
    assert_eq!(
        find_child("system.log").delete_safety,
        ghostdu_scanner::DeleteSafety::Recheck
    );
    assert_eq!(
        find_child("node_modules").delete_safety,
        ghostdu_scanner::DeleteSafety::Recheck
    );
    assert_eq!(
        find_child("weights.safetensors").delete_safety,
        ghostdu_scanner::DeleteSafety::Recheck
    );
    assert_eq!(
        find_child("installer.iso").delete_safety,
        ghostdu_scanner::DeleteSafety::Recheck
    );
    assert_eq!(
        find_child("notes.txt").delete_safety,
        ghostdu_scanner::DeleteSafety::UserData
    );

    // Verify safe reclaimable calculation (bare target and system.log require Recheck)
    assert!(root.safe_reclaimable_bytes() > 0);
    assert_eq!(root.safe_items_count(), 1); // .Trash-1000 only

    // Verify Safe-Only filter in App
    let mut app = ghostdu::ui::App::new(scanned.root_path, scanned.root);
    assert_eq!(app.visible_children().len(), 7);

    app.toggle_safe_filter();
    assert!(app.safe_only_filter);
    let safe_children = app.visible_children();
    assert_eq!(safe_children.len(), 1);
    for child in safe_children {
        assert_eq!(child.delete_safety, ghostdu_scanner::DeleteSafety::Safe);
    }
}

#[test]
fn test_system_deletion_guardrail() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let safe_file = temp_dir.path().join("cache.tmp");
    fs::write(&safe_file, "cleanable").unwrap();

    let stop_signal = Arc::new(AtomicBool::new(false));
    let scanned = ghostdu_scanner::scan_directory(temp_dir.path(), None, stop_signal).unwrap();
    let mut app = ghostdu::ui::App::new(scanned.root_path, scanned.root);

    // 1. Trying to delete a critical system path (e.g. /etc or /usr) must be actively blocked!
    app.action_targets = vec![PathBuf::from("/etc")];
    app.action_total_size = 1024;
    let ghost = ghostdu_scanner::classify_path(&PathBuf::from("/etc"));
    let safety = ghostdu_scanner::classify_safety(&PathBuf::from("/etc"), ghost);
    assert_eq!(safety, ghostdu_scanner::DeleteSafety::System);

    app.action_has_system = true;
    app.action_safety_blocked = true;
    app.pending_action = Some(ghostdu::ui::ConfirmAction::PermanentDelete);

    // Attempting execution must NOT delete anything and must disarm
    app.execute_pending_action();
    assert!(app.pending_action.is_none());
    assert!(app.status_message.as_ref().unwrap().0.contains("BLOCKED"));

    // Verify /etc is obviously still there
    assert!(PathBuf::from("/etc").exists());
}

#[test]
fn test_symlink_to_directory_deletion_preserves_target() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let base = temp_dir.path();

    // Create target directory with file inside
    let target_dir = base.join("real_photos");
    fs::create_dir_all(&target_dir).unwrap();
    let photo_file = target_dir.join("photo.jpg");
    fs::write(&photo_file, "precious data").unwrap();

    // Create symlink to directory: ~/symlink_to_photos -> ~/real_photos
    let symlink_path = base.join("symlink_to_photos");
    std::os::unix::fs::symlink(&target_dir, &symlink_path).unwrap();

    // Confirm setup
    assert!(symlink_path.exists());
    assert!(symlink_path.is_dir()); // follows link!
    assert!(photo_file.exists());

    // Call permanently_delete on the SYMLINK
    let res = ghostdu_scanner::permanently_delete(std::slice::from_ref(&symlink_path));
    assert_eq!(res.succeeded.len(), 1);
    assert_eq!(res.succeeded[0], symlink_path);
    assert!(res.failed.is_empty());

    // The symlink must be gone
    assert!(!symlink_path.exists());
    // CRITICAL INVARIANT: The target directory and its contents MUST be 100% intact!
    assert!(target_dir.exists(), "Target directory must not be deleted!");
    assert!(
        photo_file.exists(),
        "Files inside target directory must not be deleted!"
    );
    assert_eq!(fs::read_to_string(&photo_file).unwrap(), "precious data");
}

#[test]
fn test_backend_deletion_safety_gate() {
    // 1. Direct call to permanently_delete with /etc must fail without touching disk
    let res = ghostdu_scanner::permanently_delete(&[PathBuf::from("/etc")]);
    assert!(res.succeeded.is_empty());
    assert_eq!(res.failed.len(), 1);
    assert!(res.failed[0].1.contains("Blocked: Protected system"));

    // 2. Direct call to move_to_trash with /usr must fail
    let res_trash = ghostdu_scanner::move_to_trash(&[PathBuf::from("/usr")]);
    assert!(res_trash.succeeded.is_empty());
    assert_eq!(res_trash.failed.len(), 1);
    assert!(res_trash.failed[0].1.contains("Blocked: Protected system"));

    // 3. Symlink pointing to /etc CAN be safely unlinked without touching /etc
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let link_to_etc = temp_dir.path().join("my_link_to_etc");
    std::os::unix::fs::symlink("/etc", &link_to_etc).unwrap();

    let res_link = ghostdu_scanner::permanently_delete(std::slice::from_ref(&link_to_etc));
    assert_eq!(res_link.succeeded.len(), 1);
    assert!(!link_to_etc.exists());
    assert!(std::path::Path::new("/etc").exists());

    // 4. Non-symlink traversal path resolving to /etc is rejected by canonical check
    let sneaky_path = temp_dir.path().join("../../../../../../../../../etc");
    if sneaky_path.canonicalize().is_ok() {
        let res_sneaky = ghostdu_scanner::permanently_delete(&[sneaky_path]);
        assert!(res_sneaky.succeeded.is_empty());
        assert_eq!(res_sneaky.failed.len(), 1);
        assert!(res_sneaky.failed[0].1.contains("Blocked: Protected system"));
    }
}

#[test]
fn test_docker_system_df_parsing_fixture() {
    let canned_json = r#"{
        "Images": [
            {
                "Id": "sha256:dangling1234567890abcdef",
                "RepoTags": ["<none>:<none>"],
                "Size": 500000000,
                "Containers": 0
            },
            {
                "Id": "sha256:taggedused1234567890abcdef",
                "RepoTags": ["ubuntu:latest"],
                "Size": 700000000,
                "Containers": 2
            },
            {
                "Id": "sha256:taggedunused123456789abcdef",
                "RepoTags": ["alpine:3.19"],
                "Size": 10000000,
                "Containers": 0
            }
        ],
        "Containers": [
            {
                "Id": "c1",
                "Names": ["/my-stopped-app"],
                "SizeRw": 50000,
                "State": "exited",
                "Status": "Exited (0) 2 hours ago"
            },
            {
                "Id": "c2",
                "Names": ["/my-dead-container"],
                "SizeRw": 30000,
                "State": "dead",
                "Status": "Dead"
            },
            {
                "Id": "c3",
                "Names": ["/my-running-web"],
                "SizeRw": 90000,
                "State": "running",
                "Status": "Up 3 hours"
            }
        ],
        "Volumes": [
            {
                "Name": "dangling_vol",
                "UsageData": {
                    "Size": 120000000,
                    "RefCount": 0
                }
            }
        ],
        "BuildCache": [
            {
                "ID": "bc1",
                "Size": 200000000,
                "Reclaimable": true
            }
        ]
    }"#;

    let info = ghostdu_scanner::parse_docker_df_json(canned_json).expect("parse canned docker df");
    assert!(info.is_available);
    assert_eq!(info.images_count, 3);
    // Only the untagged image with containers == 0 is dangling (500 MB), NOT alpine (tagged)!
    assert_eq!(info.images_reclaimable_size, 500000000);
    // Containers: stopped (exited + dead) = 50000 + 30000 = 80000 bytes reclaimable
    assert_eq!(info.containers_count, 3);
    assert_eq!(info.containers_reclaimable_size, 80000);
    // Volume: 120 MB reclaimable
    assert_eq!(info.volumes_reclaimable_size, 120000000);
    // Build Cache: 200 MB reclaimable
    assert_eq!(info.build_cache_total_size, 200000000);
    assert_eq!(info.build_cache_reclaimable_size, 200000000);
}

#[test]
fn test_non_ascii_unicode_safety() {
    let non_ascii_inputs = [
        "café/résumé.txt",
        "📁 photos/🎉 party.png",
        "ドキュメント/日本語.md",
        "Здравствуйте/мир.log",
        "🚀🔥💻✨/data",
    ];

    for s in &non_ascii_inputs {
        let count = s.chars().count();
        for max_len in 0..count + 10 {
            // Slicing using char count and take should never panic
            if count > max_len && max_len > 3 {
                let head: String = s.chars().take(max_len - 3).collect();
                let display = format!("{}...", head);
                assert!(display.ends_with("..."));
            }
        }
    }
}

#[test]
fn test_scanner_cross_mount_option() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let base = temp_dir.path();
    let sub = base.join("subdir");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("file.txt"), "hello").unwrap();

    let stop_signal = Arc::new(AtomicBool::new(false));
    let options = ghostdu_scanner::ScannerOptions {
        cross_mounts: false,
        ..Default::default()
    };
    let root = ghostdu_scanner::scan_directory_with_options(base, None, stop_signal, options)
        .unwrap()
        .root;
    assert_eq!(root.children.len(), 1);
}

#[test]
fn test_scan_excludes_and_depth_cap() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let base = temp_dir.path();
    let excluded = base.join("node_modules");
    let deep = base.join("deep").join("deeper");
    fs::create_dir_all(&excluded).unwrap();
    fs::create_dir_all(&deep).unwrap();
    fs::write(excluded.join("dep.js"), "x").unwrap();
    fs::write(base.join("top.txt"), "x").unwrap();
    fs::write(deep.join("nested.txt"), "x").unwrap();

    let stop_signal = Arc::new(AtomicBool::new(false));
    let root = ghostdu_scanner::scan_directory_with_options(
        base,
        None,
        stop_signal,
        ghostdu_scanner::ScannerOptions {
            excludes: vec!["node_modules".to_string()],
            ..Default::default()
        },
    )
    .unwrap()
    .root;
    assert!(root.children.iter().all(|e| e.name != "node_modules"));

    let stop_signal = Arc::new(AtomicBool::new(false));
    let shallow = ghostdu_scanner::scan_directory_with_options(
        base,
        None,
        stop_signal,
        ghostdu_scanner::ScannerOptions {
            max_depth: Some(1),
            ..Default::default()
        },
    )
    .unwrap()
    .root;
    let deep_entry = shallow.children.iter().find(|e| e.name == "deep").unwrap();
    assert!(deep_entry.children.is_empty());

    let stop_signal = Arc::new(AtomicBool::new(false));
    let root_only = ghostdu_scanner::scan_directory_with_options(
        base,
        None,
        stop_signal,
        ghostdu_scanner::ScannerOptions {
            max_depth: Some(0),
            ..Default::default()
        },
    )
    .unwrap()
    .root;
    assert!(root_only.children.is_empty());
}

#[test]
#[cfg(unix)]
fn test_export_supports_non_utf8_names() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let raw = [b'n', b'a', 0xFF, b'm', b'e'];
    let name = OsStr::from_bytes(&raw);
    fs::write(temp_dir.path().join(name), "x").unwrap();

    let stop_signal = Arc::new(AtomicBool::new(false));
    let scanned = ghostdu_scanner::scan_directory(temp_dir.path(), None, stop_signal).unwrap();
    // Serde's PathBuf serializer rejects non-UTF-8; the export path must not.
    let expected_path = scanned.root_path.join(name).to_string_lossy().into_owned();
    let envelope = ghostdu::fs::ExportEnvelope::wrap(scanned.root_path, scanned.root);
    let json = serde_json::to_string_pretty(&envelope).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    let entry = &parsed["root"]["children"][0];
    assert_eq!(entry["name"], "na\u{FFFD}me");
    assert_eq!(entry["path"], expected_path);
}

#[test]
fn test_export_envelope_carries_version() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    fs::write(temp_dir.path().join("a.txt"), "x").unwrap();
    let stop_signal = Arc::new(AtomicBool::new(false));
    let scanned = ghostdu_scanner::scan_directory(temp_dir.path(), None, stop_signal).unwrap();
    let expected_root_path = scanned.root_path.clone();
    let envelope = ghostdu::fs::ExportEnvelope::wrap(scanned.root_path, scanned.root);
    assert_eq!(envelope.format_version, ghostdu::fs::EXPORT_FORMAT_VERSION);
    let json = serde_json::to_string(&envelope).unwrap();
    // Round-trips through the future --import path.
    let back: ghostdu::fs::ExportEnvelope = serde_json::from_str(&json).unwrap();
    assert_eq!(back.format_version, ghostdu::fs::EXPORT_FORMAT_VERSION);
    assert_eq!(back.root_path, expected_root_path);
    assert_eq!(back.root.children.len(), 1);
    assert!(back.root.is_complete, "a full scan round-trips as complete");
    back.check_format_version().unwrap();
}

#[test]
fn test_export_envelope_rejects_unknown_version() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    fs::write(temp_dir.path().join("a.txt"), "x").unwrap();
    let stop_signal = Arc::new(AtomicBool::new(false));
    let scanned = ghostdu_scanner::scan_directory(temp_dir.path(), None, stop_signal).unwrap();
    let mut envelope = ghostdu::fs::ExportEnvelope::wrap(scanned.root_path, scanned.root);
    envelope.format_version += 1;
    let error = envelope.check_format_version().unwrap_err();
    assert!(error
        .to_string()
        .contains("Unsupported export format version"));
}

#[test]
fn test_reclaimable_precomputed_aggregates_o1() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let base = temp_dir.path();
    let cache_dir = base.join(".cache").join("thumbnails");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(cache_dir.join("cached.dat"), vec![0u8; 10000]).unwrap();
    let user_dir = base.join("Documents");
    fs::create_dir_all(&user_dir).unwrap();
    fs::write(user_dir.join("notes.txt"), "my notes").unwrap();

    let stop_signal = Arc::new(AtomicBool::new(false));
    let root = ghostdu_scanner::scan_directory(base, None, stop_signal)
        .unwrap()
        .root;

    // safe_reclaimable_bytes and safe_items_count are precomputed and O(1)
    assert!(root.safe_reclaimable_bytes() > 0);
    assert_eq!(root.safe_items_count(), 1); // .cache is 1 safe directory
}

#[test]
fn test_target_substring_safety_and_cargo_cache_roots() {
    // 1. Files inside an arbitrary path containing '/target/' must NOT be classified as BuildCache
    let doc_in_target = PathBuf::from("/home/user/Documents/target/financial_report.pdf");
    assert_ne!(
        ghostdu_scanner::classify_path(&doc_in_target),
        ghostdu_scanner::GhostKind::BuildCache
    );

    // 2. Exact cargo registry and git roots MUST be classified as BuildCache
    let cargo_registry = PathBuf::from("/home/user/.cargo/registry");
    let cargo_git = PathBuf::from("/home/user/.cargo/git");
    assert_eq!(
        ghostdu_scanner::classify_path(&cargo_registry),
        ghostdu_scanner::GhostKind::BuildCache
    );
    assert_eq!(
        ghostdu_scanner::classify_path(&cargo_git),
        ghostdu_scanner::GhostKind::BuildCache
    );
}

#[test]
fn test_unicode_width_truncation_with_wide_characters() {
    use unicode_width::UnicodeWidthStr;

    // String with 2-column wide characters (Japanese and Emoji)
    let wide_str = "🚀 こんにちは世界 📦";

    let trunc_end = ghostdu_scanner::truncate_end_by_width(wide_str, 12);
    assert!(trunc_end.width() <= 12);
    assert!(trunc_end.ends_with("..."));

    let trunc_start = ghostdu_scanner::truncate_start_by_width(wide_str, 12);
    assert!(trunc_start.width() <= 12);
    assert!(trunc_start.starts_with("..."));
}

#[test]
fn test_truncation_measures_complete_unicode_sequences() {
    use unicode_width::UnicodeWidthStr;

    let inputs = [
        "",
        "plain ASCII filename.txt",
        "日本語のファイル名.txt",
        "❤️❤️❤️❤️❤️❤️",
        "👩‍💻👩‍💻👩‍💻/notes.txt",
        "e\u{301}e\u{301}/notes.txt",
    ];
    for input in inputs {
        for max_width in 0..=input.width() + 3 {
            for truncate in [
                ghostdu_scanner::truncate_end_by_width,
                ghostdu_scanner::truncate_start_by_width,
            ] {
                let result = truncate(input, max_width);
                assert!(
                    result.width() <= max_width,
                    "{input:?} truncated to {max_width} cells produced {result:?} ({} cells)",
                    result.width()
                );
                if input.width() <= max_width {
                    assert_eq!(result, input);
                }
            }
        }
    }
}

#[test]
fn cli_closed_stdout_preserves_command_status() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("sub")).unwrap();
    fs::write(dir.path().join("sub/file"), "keep").unwrap();

    for (args, code, diagnostic) in [
        (&[][..], 0, ""),
        (&["--summary"], 0, ""),
        (&["--json"], 0, ""),
        (&["--plan"], 0, ""),
        (&["--print-completions", "bash"], 0, ""),
        (&["--print-completions", "elvish"], 0, ""),
        (&["--print-completions", "fish"], 0, ""),
        (&["--print-completions", "powershell"], 0, ""),
        (&["--print-completions", "zsh"], 0, ""),
        (&["--print-manpage"], 0, ""),
        (&["--delete", "--json"], 1, "without --yes"),
        (&["--json", "--exclude", "["], 2, "ghostdu error"),
        (&["--types", "--depth", "0"], 3, "incomplete scan"),
    ] {
        // Close before spawn so even a one-line report deterministically hits EPIPE.
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_ghostdu"))
            .arg("--no-config")
            .args(args)
            .arg(dir.path())
            .stdout(writer)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{args:?}: {stderr}");
        if code == 0 {
            assert!(stderr.is_empty(), "{args:?}: {stderr}");
        } else {
            assert!(stderr.contains(diagnostic), "{args:?}: {stderr}");
            assert!(!stderr.contains("Broken pipe"), "{args:?}: {stderr}");
        }
    }
    assert_eq!(fs::read(dir.path().join("sub/file")).unwrap(), b"keep");
}

#[test]
fn cli_refusal_survives_a_closed_combined_pipe() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_ghostdu"))
        .args(["--no-config", "--trash", "--json"])
        .arg(tempfile::tempdir().unwrap().path())
        .stdout(writer.try_clone().unwrap())
        .stderr(writer)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
}

#[test]
fn cli_reports_other_stdout_failures() {
    let dir = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ghostdu"))
        .args(["--no-config", "--summary"])
        .arg(dir.path())
        .stdout(File::options().write(true).open("/dev/full").unwrap())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("ghostdu error"));
}

#[test]
fn snapshot_retention_runs_even_when_stdout_is_full() {
    use ghostdu::snapshots::{
        list_snapshots_sorted, open_store, snapshot_filename, MAX_SAVED_SNAPSHOTS,
    };

    let root = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let store = state.path().join("ghostdu/snapshots");
    open_store(&store, true).unwrap();
    for epoch in 1..=MAX_SAVED_SNAPSHOTS as u64 {
        fs::write(store.join(snapshot_filename(epoch)), "{}").unwrap();
    }

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ghostdu"))
        .env("XDG_STATE_HOME", state.path())
        .args(["--no-config", "--snapshot-save"])
        .arg(root.path())
        .stdout(File::options().write(true).open("/dev/full").unwrap())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let saved = list_snapshots_sorted(&store).unwrap();
    assert_eq!(saved.len(), MAX_SAVED_SNAPSHOTS);
    let latest = &saved.last().unwrap().1;
    let snapshot: ghostdu::fs::ExportEnvelope =
        serde_json::from_reader(File::open(latest).unwrap()).unwrap();
    assert_eq!(snapshot.root_path, root.path().canonicalize().unwrap());
}

#[test]
fn test_summary_columns_align_for_unicode_names() {
    use unicode_width::UnicodeWidthStr;

    let dir = tempfile::tempdir().unwrap();
    let names = [
        "ascii.txt".to_string(),
        "日本語.log".to_string(),
        "e\u{301}👩‍💻.txt".to_string(),
        "❤️".repeat(24),
        "界".repeat(24),
    ];
    for name in &names {
        fs::write(dir.path().join(name), "").unwrap();
    }
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ghostdu"))
        .arg("--summary")
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let rows: Vec<_> = stdout
        .lines()
        .filter(|line| line.starts_with("     📄 "))
        .collect();
    assert_eq!(rows.len(), names.len());
    for row in rows {
        let size_start = row.find("0 B").unwrap();
        assert_eq!(row[..size_start].width(), 46, "{row}");
        let bar_start = row.find('[').unwrap();
        assert_eq!(row[..bar_start].width(), 59, "{row}");
        if let Some(category_start) = row.find("📜 LOGS") {
            assert_eq!(row[..category_start].width(), 79, "{row}");
        }
    }
}

#[test]
fn json_honors_restrictions_from_piped_config_and_snapshot() {
    use std::process::{Command, Stdio};
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("protected");
    fs::create_dir_all(repo.join("target")).unwrap();
    fs::write(repo.join("Cargo.toml"), "").unwrap();
    fs::write(repo.join("target/data"), [1; 8192]).unwrap();
    let snapshot = tmp.path().join("tree.json");
    let bin = env!("CARGO_BIN_EXE_ghostdu");
    assert!(Command::new(bin)
        .args(["--no-config", "--export"])
        .arg(&snapshot)
        .arg(&repo)
        .status()
        .unwrap()
        .success());
    for imported in [false, true] {
        let mut cmd = Command::new(bin);
        cmd.args(["--config", "/dev/stdin", "--json"]);
        if imported {
            cmd.arg("--import").arg(&snapshot);
        } else {
            cmd.arg(&repo);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        stdin
            .write_all(b"[[rules]]\npattern=\"**/protected\"\nsafety=\"recheck\"\n")
            .unwrap();
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["live"], !imported);
        assert_eq!(report["safe_reclaimable"], 0);
        assert_eq!(report["safe_items"], 0);
        assert!(report["children"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["safe_items"] == 0 && c["safe_reclaimable"] == 0));
    }
}

#[test]
fn test_summary_flags_truncated_scan() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    fs::write(sub.join("payload.bin"), vec![0u8; 8192]).unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ghostdu"))
        .arg("--summary")
        .arg("--depth")
        .arg("1")
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("PARTIAL SCAN"), "{stdout}");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ghostdu"))
        .arg("--summary")
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("PARTIAL SCAN"), "{stdout}");
}

#[test]
fn test_item_info_refresh_preserves_previous_view() {
    let mut root = ghostdu_scanner::FileEntry::new_dir(
        "root".to_string(),
        1,
        1,
        ghostdu_scanner::GhostKind::None,
        ghostdu_scanner::DeleteSafety::UserData,
    );
    root.children.push(ghostdu_scanner::FileEntry::new_file(
        "file.txt".to_string(),
        100,
        1024,
        false,
        1,
        2,
        ghostdu_scanner::GhostKind::None,
        ghostdu_scanner::DeleteSafety::UserData,
    ));
    let mut app = ghostdu::ui::App::new("/test", root);

    // Initial view: Filesystem
    assert_eq!(app.active_view, ghostdu::ui::ActiveView::Filesystem);

    // Open modal: previous_view becomes Filesystem, active_view becomes ItemInfoModal
    app.open_item_info();
    assert_eq!(app.active_view, ghostdu::ui::ActiveView::ItemInfoModal);
    assert_eq!(app.previous_view, ghostdu::ui::ActiveView::Filesystem);

    // Trigger 'r' event
    let key = crossterm::event::KeyEvent::new(
        crossterm::event::KeyCode::Char('r'),
        crossterm::event::KeyModifiers::NONE,
    );
    ghostdu::ui::handle_key_event(&mut app, key);

    // CRITICAL BUG CHECK: previous_view MUST remain Filesystem, not get overwritten by ItemInfoModal!
    assert_eq!(app.previous_view, ghostdu::ui::ActiveView::Filesystem);

    // Now press 'q' or 'Esc' to close modal
    let esc_key = crossterm::event::KeyEvent::new(
        crossterm::event::KeyCode::Esc,
        crossterm::event::KeyModifiers::NONE,
    );
    ghostdu::ui::handle_key_event(&mut app, esc_key);
    assert_eq!(app.active_view, ghostdu::ui::ActiveView::Filesystem);
}

// Minimal exposure for integration testing
mod ghostdu_scanner {
    pub use ghostdu::fs::entry::{
        truncate_end_by_width, truncate_start_by_width, DeleteSafety, FileEntry, GhostKind,
    };
    pub use ghostdu::fs::scanner::{scan_directory, scan_directory_with_options, ScannerOptions};
    pub use ghostdu::ghost::{classify_path, classify_safety, parse_docker_df_json};
    pub use ghostdu::ops::delete::permanently_delete;
    pub use ghostdu::ops::trash::move_to_trash;
}

#[test]
fn test_truncation_preserves_grapheme_boundaries() {
    use unicode_segmentation::UnicodeSegmentation;
    use unicode_width::UnicodeWidthStr;

    for cluster in ["e\u{301}", "👩‍💻", "❤️", "🇮🇩", "👍🏽"] {
        let input = cluster.repeat(6);
        for width in 0..=input.width() + 1 {
            for (truncate, from_start) in [
                (
                    ghostdu_scanner::truncate_end_by_width as fn(&str, usize) -> String,
                    false,
                ),
                (
                    ghostdu_scanner::truncate_start_by_width as fn(&str, usize) -> String,
                    true,
                ),
            ] {
                let output = truncate(&input, width);
                assert!(output.width() <= width);
                let retained = if from_start {
                    output.trim_start_matches('.')
                } else {
                    output.trim_end_matches('.')
                };
                assert!(
                    retained.graphemes(true).all(|g| g == cluster),
                    "{input:?} -> {output:?}"
                );
                if input.width() <= width {
                    assert_eq!(output, input);
                }
            }
        }
    }
    assert_eq!(
        ghostdu_scanner::truncate_start_by_width("xe\u{301}", 1),
        "e\u{301}"
    );
    assert_eq!(
        ghostdu_scanner::truncate_end_by_width("e\u{301}x", 1),
        "e\u{301}"
    );
}

#[test]
fn test_duplicate_safe_hardlink_stored_totals() {
    let dir = tempfile::tempdir().unwrap();
    let log_dir = dir.path().join(".local/state/logs");
    fs::create_dir_all(&log_dir).unwrap();
    let original = log_dir.join("original.log");
    fs::write(&original, vec![b'x'; 4096]).unwrap();
    fs::hard_link(&original, log_dir.join("alias.log")).unwrap();
    let root = ghostdu_scanner::scan_directory(&log_dir, None, Arc::new(AtomicBool::new(false)))
        .unwrap()
        .root;
    let duplicate = root
        .children
        .iter()
        .find(|entry| entry.disk_usage == 0)
        .unwrap();
    let counted = root
        .children
        .iter()
        .find(|entry| entry.disk_usage != 0)
        .unwrap();
    assert_eq!((duplicate.safe_reclaimable, duplicate.safe_items), (0, 0));
    assert_eq!(duplicate.safe_items_count(), 0);
    assert_eq!(counted.safe_reclaimable, 0);
    assert_eq!(counted.safe_reclaimable_bytes(), 0);
    assert_eq!(counted.safe_items, 1);
    assert_eq!(root.safe_reclaimable, 0);
    assert_eq!(root.safe_items, 1);
}

#[test]
fn test_snap_archives_are_not_virtual_filesystems() {
    use ghostdu::ghost::is_virtual_fs_path;
    for path in ["/var/lib/snapd/snaps", "/var/lib/snapd/snaps/core_123.snap"] {
        assert!(!is_virtual_fs_path(std::path::Path::new(path)));
    }
    assert!(is_virtual_fs_path(std::path::Path::new(
        "/var/lib/snapd/mnt/core"
    )));
    assert!(is_virtual_fs_path(std::path::Path::new("/proc/1/stat")));
}

#[test]
fn test_external_hardlinks_do_not_inflate_safe_directory_savings() {
    let fixture = tempfile::tempdir().unwrap();
    fs::write(fixture.path().join("Cargo.toml"), "[package]\n").unwrap();
    let safe = fixture.path().join("target");
    fs::create_dir(&safe).unwrap();
    fs::write(safe.join("linked"), vec![b'x'; 8192]).unwrap();
    fs::hard_link(safe.join("linked"), fixture.path().join("outside")).unwrap();
    fs::write(safe.join("single"), vec![b'x'; 4096]).unwrap();
    let scanned =
        ghostdu_scanner::scan_directory(&safe, None, Arc::new(AtomicBool::new(false))).unwrap();
    let root = &scanned.root;
    let linked = root.children.iter().find(|e| e.name == "linked").unwrap();
    let single = root
        .children
        .iter()
        .find(|e| e.name == "single")
        .unwrap()
        .clone();
    assert!(linked.disk_usage > 0);
    assert_eq!(linked.reclaimable, 0);
    assert_eq!(root.safe_reclaimable_bytes(), single.disk_usage);
    assert_eq!(root.safe_reclaimable, single.disk_usage);
    // UI recomputation must preserve conservative estimates as subtrees change.
    let mut app = ghostdu::ui::App::new(scanned.root_path, scanned.root);
    let expected_disk = single.disk_usage;
    app.replace_subtree(&safe.join("single"), single);
    assert_eq!(app.root_entry.safe_reclaimable_bytes(), expected_disk);
}

#[test]
fn test_failed_deletion_reconciles_stale_tree() {
    let dir = tempfile::tempdir().unwrap();
    let removed = dir.path().join("removed");
    fs::write(&removed, "already gone").unwrap();
    fs::write(dir.path().join("remaining"), "keep").unwrap();
    let scanned =
        ghostdu_scanner::scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false)))
            .unwrap();
    let mut app = ghostdu::ui::App::new(scanned.root_path, scanned.root);
    app.search_query = "removed".into();
    app.toggle_selection();
    app.prompt_permanent_delete();
    fs::remove_file(&removed).unwrap();
    app.search_query.clear();
    app.execute_pending_action();
    assert_eq!(app.root_entry.children.len(), 1);
    assert_eq!(app.root_entry.children[0].name, "remaining");
    assert!(app.selected_paths.is_empty());
    assert!(app.current_status().unwrap().contains("1 failed"));
}

#[test]
fn test_cleanup_preserves_navigation_when_preceding_sibling_is_removed() {
    for fail_one in [false, true] {
        let fixture = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c"] {
            fs::create_dir(fixture.path().join(name)).unwrap();
        }
        let mut scanned =
            ghostdu_scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
                .unwrap();
        scanned
            .root
            .children
            .sort_by(|left, right| left.name.cmp(&right.name));
        let current = fixture.path().join("b");
        let mut app = ghostdu::ui::App::new(scanned.root_path, scanned.root);
        app.sort_mode = ghostdu::ui::SortMode::ByName;
        app.toggle_selection(); // a
        if fail_one {
            app.cursor_to_end(); // c
            app.toggle_selection();
        }
        app.prompt_permanent_delete();
        if fail_one {
            fs::rename(fixture.path().join("c"), fixture.path().join("old-c")).unwrap();
            fs::create_dir(fixture.path().join("c")).unwrap();
        }
        assert!(app.navigate_to_path(&current));
        app.execute_pending_action();
        assert_eq!(app.current_path(), current);
        assert!(!fixture.path().join("a").exists());
        assert!(fixture.path().join("c").exists());
        if fail_one {
            assert!(app.current_status().unwrap().contains("1 failed"));
        }
    }
}

#[test]
fn confirmation_rejects_replacement_files_directories_and_symlinks() {
    for trash in [false, true] {
        for kind in ["file", "directory", "symlink"] {
            let fixture = tempfile::tempdir().unwrap();
            let source = fixture.path().join("selected");
            match kind {
                "directory" => fs::create_dir(&source).unwrap(),
                "symlink" => std::os::unix::fs::symlink("missing-target", &source).unwrap(),
                _ => fs::write(&source, "original").unwrap(),
            }
            let scanned = ghostdu_scanner::scan_directory(
                fixture.path(),
                None,
                Arc::new(AtomicBool::new(false)),
            )
            .unwrap();
            let mut app = ghostdu::ui::App::new(scanned.root_path, scanned.root);
            if trash {
                app.prompt_move_to_trash();
            } else {
                app.prompt_permanent_delete();
            }
            assert!(app.pending_action.is_some());
            fs::rename(&source, fixture.path().join("original")).unwrap();
            fs::write(&source, "replacement must survive").unwrap();
            app.execute_pending_action();
            assert_eq!(
                fs::read_to_string(&source).unwrap(),
                "replacement must survive"
            );
            assert!(fs::symlink_metadata(fixture.path().join("original")).is_ok());
            assert!(app.current_status().unwrap().contains("Target changed"));
        }
    }
}

#[test]
fn stale_selections_require_new_confirmation_and_refresh_discards_them() {
    for refresh in [false, true] {
        let fixture = tempfile::tempdir().unwrap();
        let source = fixture.path().join("selected");
        fs::write(&source, "original").unwrap();
        let scanned =
            ghostdu_scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
                .unwrap();
        let mut app = ghostdu::ui::App::new(scanned.root_path, scanned.root);
        app.toggle_selection();
        fs::rename(&source, fixture.path().join("original")).unwrap();
        fs::write(&source, "replacement").unwrap();
        if refresh {
            app.refresh_all();
        } else {
            app.prompt_permanent_delete();
            assert!(app.pending_action.is_none());
            assert!(app.current_status().unwrap().contains("Selection changed"));
        }
        assert!(app.selected_paths.is_empty());
        assert_eq!(fs::read_to_string(&source).unwrap(), "replacement");
    }
}

#[test]
fn failed_deletion_rescans_only_affected_subtrees_and_preserves_hardlink_totals() {
    let fixture = tempfile::tempdir().unwrap();
    let root_path = fixture.path().join("root");
    let affected = root_path.join("affected");
    let unrelated = root_path.join("unrelated");
    fs::create_dir_all(&affected).unwrap();
    fs::create_dir(&unrelated).unwrap();
    fs::write(affected.join("old"), "old payload").unwrap();
    let shared = unrelated.join("shared");
    fs::write(&shared, vec![b'x'; 8192]).unwrap();
    let scanned =
        ghostdu_scanner::scan_directory(&root_path, None, Arc::new(AtomicBool::new(false)))
            .unwrap();
    let expected_disk = scanned
        .root
        .children
        .iter()
        .find(|child| child.name == "unrelated")
        .unwrap()
        .disk_usage;
    let mut app = ghostdu::ui::App::new(scanned.root_path, scanned.root);
    app.search_query = "affected".into();
    app.prompt_permanent_delete();
    fs::rename(&affected, fixture.path().join("original")).unwrap();
    fs::create_dir(&affected).unwrap();
    fs::hard_link(&shared, affected.join("shared-link")).unwrap();
    // A full-root scan would discover this. Reconciliation must leave it for a user refresh.
    fs::write(unrelated.join("not-part-of-reconciliation"), "new sibling").unwrap();
    app.execute_pending_action();
    let updated = app
        .root_entry
        .children
        .iter()
        .find(|child| child.name == "affected")
        .unwrap();
    assert_eq!(updated.children.len(), 1);
    assert_eq!(updated.children[0].name, "shared-link");
    // The recreated directory keeps its own inode allocation, while the
    // hardlink contributes nothing because the inode is already counted in
    // `unrelated`. Both terms are filesystem-dependent (ext4 allocates a
    // directory block, btrfs may not), so derive them from the live tree.
    let affected_own = fs::symlink_metadata(&affected).unwrap().blocks() * 512;
    assert_eq!(updated.children[0].disk_usage, 0);
    assert_eq!(updated.disk_usage, affected_own);
    let retained = app
        .root_entry
        .children
        .iter()
        .find(|child| child.name == "unrelated")
        .unwrap();
    assert_eq!(retained.children.len(), 1);
    let root_own = fs::symlink_metadata(&root_path).unwrap().blocks() * 512;
    assert_eq!(
        app.root_entry.disk_usage,
        root_own + affected_own + expected_disk,
        "the shared inode must stay counted once, and neither directory may lose its own blocks"
    );
    assert_eq!(app.root_entry.items_count, 5);
    assert!(app.current_status().unwrap().contains("1 failed"));
}

#[test]
fn replacement_between_scan_and_confirmation_or_selection_is_rejected() {
    let fixture = tempfile::tempdir().unwrap();
    let file_path = fixture.path().join("target.txt");
    fs::write(&file_path, "initial").unwrap();
    let scanned =
        ghostdu_scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
            .unwrap();

    // Rename original file away so its inode remains allocated and cannot be recycled
    fs::rename(&file_path, fixture.path().join("original.txt")).unwrap();
    fs::write(&file_path, "replaced with different ino").unwrap();

    // 1. Attempting to select the replaced item must fail closed
    let mut app = ghostdu::ui::App::new(&scanned.root_path, scanned.root.clone());
    app.toggle_selection();
    assert!(app.selected_paths.is_empty());
    assert!(app
        .current_status()
        .unwrap()
        .contains("Target changed since scan"));

    // 2. Attempting to confirm action on replaced cursor item must fail closed
    let mut app2 = ghostdu::ui::App::new(scanned.root_path, scanned.root);
    app2.prompt_permanent_delete();
    assert!(app2.pending_action.is_none());
    assert!(app2
        .current_status()
        .unwrap()
        .contains("Target changed since scan"));

    // 3. Verify nested subdirectory target replacement also traverses and fails closed
    let nested_dir = fixture.path().join("sub/nested");
    fs::create_dir_all(&nested_dir).unwrap();
    let nested_file = nested_dir.join("inner.txt");
    fs::write(&nested_file, "nested initial").unwrap();
    let scanned_nested =
        ghostdu_scanner::scan_directory(fixture.path(), None, Arc::new(AtomicBool::new(false)))
            .unwrap();

    fs::rename(&nested_file, nested_dir.join("inner_original.txt")).unwrap();
    fs::write(&nested_file, "nested replaced").unwrap();

    let mut app3 = ghostdu::ui::App::new(scanned_nested.root_path, scanned_nested.root);
    assert!(app3.navigate_to_path(&nested_dir));
    app3.toggle_selection();
    assert!(app3.selected_paths.is_empty());
    assert!(app3
        .current_status()
        .unwrap()
        .contains("Target changed since scan"));
}

/// PATH-controlled desktop/clipboard tests. Each arm runs inside a dedicated
/// subprocess whose `PATH` is supplied at `Command::spawn` time, avoiding
/// process-global `set_var` races across concurrent integration tests.
mod desktop_handoff_tests {
    use ghostdu::ui::{handle_key_event, ActiveView, App, EventResult};
    use std::os::unix::fs::PermissionsExt;

    fn test_app() -> (tempfile::TempDir, App) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        let scanned = ghostdu::fs::scan_directory(
            dir.path(),
            None,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        )
        .unwrap();
        let app = App::new(scanned.root_path, scanned.root);
        (dir, app)
    }

    fn key(code: crossterm::event::KeyCode) -> crossterm::event::KeyEvent {
        crossterm::event::KeyEvent::new(code, crossterm::event::KeyModifiers::NONE)
    }

    fn fake_tool(dir: &std::path::Path, name: &str, body: &str) {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn has_direct_child(parent_pid: u32) -> std::io::Result<bool> {
        for entry in std::fs::read_dir("/proc")? {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.parse::<u32>().is_err() {
                continue;
            }
            let stat = match std::fs::read(entry.path().join("stat")) {
                Ok(stat) => stat,
                Err(err)
                    if err.kind() == std::io::ErrorKind::NotFound
                        || err.kind() == std::io::ErrorKind::PermissionDenied
                        || err.raw_os_error() == Some(libc::ESRCH) =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            };
            // Field 4 (ppid) is index 1 after the last ')' closing `comm`;
            // scan raw bytes so non-UTF-8 `comm` names never fail decoding.
            let Some(close_idx) = stat.iter().rposition(|&b| b == b')') else {
                continue;
            };
            if let Some(ppid_bytes) = stat[close_idx + 1..]
                .split(|b| b.is_ascii_whitespace())
                .filter(|s| !s.is_empty())
                .nth(1)
            {
                if std::str::from_utf8(ppid_bytes)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    == Some(parent_pid)
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn wait_for_opener_reaped(pid_file: &std::path::Path) {
        std::fs::metadata("/proc/self/stat").expect("procfs must be readable");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let opener_pid: u32 = loop {
            if let Ok(raw) = std::fs::read_to_string(pid_file) {
                if raw.ends_with('\n') {
                    if let Ok(pid) = raw.trim().parse::<u32>() {
                        break pid;
                    }
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "fake xdg-open helper never recorded its PID"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        };

        let proc_stat = std::path::PathBuf::from(format!("/proc/{opener_pid}/stat"));
        loop {
            match std::fs::read_to_string(&proc_stat) {
                Ok(_) => {}
                Err(err)
                    if err.kind() == std::io::ErrorKind::NotFound
                        || err.raw_os_error() == Some(libc::ESRCH) =>
                {
                    break;
                }
                Err(err) => panic!("failed to observe {proc_stat:?}: {err}"),
            }
            assert!(
                std::time::Instant::now() < deadline,
                "spawned xdg-open child {opener_pid} remained in /proc (unreaped/zombie)"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        let own_pid = std::process::id();
        while has_direct_child(own_pid).expect("procfs scan must succeed") {
            assert!(
                std::time::Instant::now() < deadline,
                "spawned desktop helper left an unreaped direct child"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn write_worker_record(
        record_file: &std::path::Path,
        arm: &str,
        expected_path: &std::path::Path,
        token: &str,
    ) {
        use std::os::unix::ffi::OsStrExt;
        let mut bytes = format!("{arm}\0{token}\0").into_bytes();
        bytes.extend_from_slice(expected_path.as_os_str().as_bytes());
        std::fs::write(record_file, bytes).unwrap();
    }

    fn verified_worker_arm(arm_env: &str, token_file_env: &str, token_env: &str) -> Option<String> {
        use std::os::unix::ffi::OsStrExt;
        if !std::env::args().any(|arg| arg == "--exact") {
            return None;
        }
        let arm = std::env::var(arm_env).ok()?;
        let token_file = std::env::var_os(token_file_env)?;
        let token = std::env::var(token_env).ok()?;
        let actual_path = std::env::var_os("PATH")?;
        let recorded = std::fs::read(token_file).ok()?;
        let mut parts = recorded.splitn(3, |&b| b == 0);
        let expected_arm = parts.next()?;
        let expected_token = parts.next()?;
        let expected_path = parts.next()?;
        if expected_arm != arm.as_bytes()
            || expected_token != token.as_bytes()
            || actual_path.as_bytes() != expected_path
        {
            return None;
        }
        Some(arm)
    }

    #[test]
    fn open_and_copy_both_arms() {
        const ARM_ENV: &str = "GHOSTDU_DESKTOP_TEST_ARM";
        const TOKEN_FILE_ENV: &str = "GHOSTDU_DESKTOP_TEST_TOKEN_FILE";
        const TOKEN_ENV: &str = "GHOSTDU_DESKTOP_TEST_TOKEN";
        const OPENER_PID_ENV: &str = "GHOSTDU_OPENER_PID_FILE";

        match verified_worker_arm(ARM_ENV, TOKEN_FILE_ENV, TOKEN_ENV).as_deref() {
            Some("present") => {
                let pid_file = std::path::PathBuf::from(std::env::var_os(OPENER_PID_ENV).unwrap());
                let (_dir, mut app) = test_app();
                assert!(matches!(
                    handle_key_event(&mut app, key(crossterm::event::KeyCode::Char('o'))),
                    EventResult::Continue
                ));
                assert!(app.current_status().unwrap_or("").contains("Opened"));
                wait_for_opener_reaped(&pid_file);
                assert!(matches!(
                    handle_key_event(&mut app, key(crossterm::event::KeyCode::Char('y'))),
                    EventResult::Continue
                ));
                let copy_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
                while app.current_status().unwrap_or("").starts_with("Copying ")
                    && std::time::Instant::now() < copy_deadline
                {
                    app.poll_clipboard();
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                assert!(app.current_status().unwrap_or("").contains("Copied"));
                assert_eq!(app.active_view, ActiveView::Filesystem);
                return;
            }
            Some("missing") => {
                let (_dir, mut app) = test_app();
                assert!(matches!(
                    handle_key_event(&mut app, key(crossterm::event::KeyCode::Char('o'))),
                    EventResult::Continue
                ));
                assert!(app.current_status().unwrap_or("").contains("Cannot open"));
                assert!(matches!(
                    handle_key_event(&mut app, key(crossterm::event::KeyCode::Char('y'))),
                    EventResult::Continue
                ));
                assert!(app
                    .current_status()
                    .unwrap_or("")
                    .contains("No clipboard tool"));
                assert_eq!(app.active_view, ActiveView::Filesystem);
                return;
            }
            _ => {}
        }

        let tools = tempfile::tempdir().unwrap();
        let pid_file = tools.path().join("opener.pid");
        fake_tool(
            tools.path(),
            "xdg-open",
            "#!/bin/sh\necho \"$$\" > \"$GHOSTDU_OPENER_PID_FILE\"\nwhile IFS= read -r line; do :; done\nexit 0\n",
        );
        // Consume stdin like a real clipboard tool: a bare `exit 0` can win
        // the race against our write (especially under ptrace), breaking the
        // pipe deterministically. Pure shell builtins only: the test PATH
        // contains nothing else.
        fake_tool(
            tools.path(),
            "wl-copy",
            "#!/bin/sh\nwhile IFS= read -r line; do :; done\nexit 0\n",
        );

        let token_dir = tempfile::tempdir().unwrap();
        let exe = std::env::current_exe().unwrap();
        let missing_path = token_dir.path().join("empty-path");
        std::fs::create_dir(&missing_path).unwrap();

        let present_token = format!("present-{}", std::process::id());
        let present_token_file = token_dir.path().join("present.token");
        write_worker_record(&present_token_file, "present", tools.path(), &present_token);
        let present_status = std::process::Command::new(&exe)
            .args(["--exact", "desktop_handoff_tests::open_and_copy_both_arms"])
            .env(ARM_ENV, "present")
            .env(TOKEN_FILE_ENV, &present_token_file)
            .env(TOKEN_ENV, &present_token)
            .env(OPENER_PID_ENV, &pid_file)
            .env("PATH", tools.path())
            .status()
            .unwrap();
        assert!(present_status.success(), "present desktop arm failed");

        let missing_token = format!("missing-{}", std::process::id());
        let missing_token_file = token_dir.path().join("missing.token");
        write_worker_record(
            &missing_token_file,
            "missing",
            &missing_path,
            &missing_token,
        );
        let missing_status = std::process::Command::new(&exe)
            .args(["--exact", "desktop_handoff_tests::open_and_copy_both_arms"])
            .env(ARM_ENV, "missing")
            .env(TOKEN_FILE_ENV, &missing_token_file)
            .env(TOKEN_ENV, &missing_token)
            .env_remove(OPENER_PID_ENV)
            .env("PATH", &missing_path)
            .status()
            .unwrap();
        assert!(missing_status.success(), "missing desktop arm failed");
    }
}

#[test]
fn test_temp_and_backup_files_require_recheck_and_hide_under_safe_filter() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    fs::write(temp_dir.path().join("draft.bak"), "backup").unwrap();
    fs::write(temp_dir.path().join("scratch.tmp"), "temp").unwrap();
    fs::write(temp_dir.path().join("notes.log"), "user-log").unwrap();
    fs::write(temp_dir.path().join("daemon.coredump"), "crash").unwrap();

    let stop_signal = Arc::new(AtomicBool::new(false));
    let scanned = ghostdu_scanner::scan_directory(temp_dir.path(), None, stop_signal).unwrap();
    let mut app = ghostdu::ui::App::new(scanned.root_path, scanned.root);

    let names_before: Vec<_> = app
        .visible_children()
        .iter()
        .map(|e| (e.name.to_string(), e.delete_safety))
        .collect();
    assert!(names_before.contains(&(
        "draft.bak".to_string(),
        ghostdu_scanner::DeleteSafety::Recheck
    )));
    assert!(names_before.contains(&(
        "scratch.tmp".to_string(),
        ghostdu_scanner::DeleteSafety::Recheck
    )));
    assert!(names_before.contains(&(
        "notes.log".to_string(),
        ghostdu_scanner::DeleteSafety::Recheck
    )));

    app.toggle_safe_filter();
    let safe_names: Vec<_> = app
        .visible_children()
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(safe_names, vec!["daemon.coredump"]);
}

#[test]
fn cli_trash_enforces_yes_and_moves_safe_targets_to_isolated_xdg_trash() {
    use std::process::Command;

    let xdg = tempfile::tempdir().expect("create isolated XDG_DATA_HOME");
    let root = tempfile::tempdir().expect("create scan fixture");

    // Verified Rust target (sibling Cargo.toml) moves to Trash.
    let rust_proj = root.path().join("project");
    let safe_dir = rust_proj.join("target");
    fs::create_dir_all(&safe_dir).unwrap();
    fs::write(rust_proj.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    fs::write(safe_dir.join("artifact.bin"), "build-output").unwrap();

    // Known log directory entry moves to Trash.
    let known_log_dir = root.path().join(".local/state/logs");
    fs::create_dir_all(&known_log_dir).unwrap();
    let known_log = known_log_dir.join("app.log");
    fs::write(&known_log, "runtime-log").unwrap();

    // Bare name-only matches must be skipped in unattended --trash --yes.
    let bare_target = root.path().join("docs/target");
    fs::create_dir_all(&bare_target).unwrap();
    fs::write(bare_target.join("keep.txt"), "user-notes").unwrap();
    let bare_log = root.path().join("docs/notes.log");
    fs::write(&bare_log, "journal").unwrap();

    // Recheck dir stays untouched.
    let recheck_dir = root.path().join("node_modules");
    fs::create_dir(&recheck_dir).unwrap();
    fs::write(recheck_dir.join("index.js"), "pkg").unwrap();

    let bin = env!("CARGO_BIN_EXE_ghostdu");

    let missing_yes = Command::new(bin)
        .args(["--trash", "--json"])
        .arg(root.path())
        .env("XDG_DATA_HOME", xdg.path())
        .output()
        .unwrap();
    assert_eq!(missing_yes.status.code(), Some(1));
    let missing_yes_json: serde_json::Value = serde_json::from_slice(&missing_yes.stdout).unwrap();
    assert_eq!(missing_yes_json["exit_code"], 1);
    assert!(missing_yes_json["error"]
        .as_str()
        .unwrap()
        .contains("--yes"));
    assert!(safe_dir.exists(), "missing --yes must not touch disk");

    let dangling_yes = Command::new(bin)
        .arg("--yes")
        .arg(root.path())
        .env("XDG_DATA_HOME", xdg.path())
        .output()
        .unwrap();
    assert_eq!(dangling_yes.status.code(), Some(2));

    let diff_conflict = Command::new(bin)
        .args(["--trash", "--yes", "--json", "diff", "a.json", "b.json"])
        .env("XDG_DATA_HOME", xdg.path())
        .output()
        .unwrap();
    assert_eq!(diff_conflict.status.code(), Some(2));
    let diff_json: serde_json::Value = serde_json::from_slice(&diff_conflict.stdout).unwrap();
    assert_eq!(diff_json["exit_code"], 2);
    assert!(diff_json["error"].as_str().unwrap().contains("diff"));

    let missing_path = Command::new(bin)
        .args(["--json", "/nonexistent-ghostdu-path-for-test"])
        .env("XDG_DATA_HOME", xdg.path())
        .output()
        .unwrap();
    assert_eq!(missing_path.status.code(), Some(1));
    let missing_path_json: serde_json::Value =
        serde_json::from_slice(&missing_path.stdout).unwrap();
    assert_eq!(missing_path_json["exit_code"], 1);
    assert!(missing_path_json["error"]
        .as_str()
        .unwrap()
        .contains("does not exist"));

    // Partial scan refuses to trash incomplete target/ and exits 3.
    let partial_root = tempfile::tempdir().expect("create partial scan fixture");
    let partial_proj = partial_root.path().join("partial_proj");
    let partial_target = partial_proj.join("target");
    fs::create_dir_all(&partial_target).unwrap();
    fs::write(partial_proj.join("Cargo.toml"), "[package]\nname = \"p\"\n").unwrap();
    fs::write(partial_target.join("artifact.bin"), "keep-me").unwrap();
    let partial_run = Command::new(bin)
        .args(["--trash", "--yes", "--depth", "1", "--json"])
        .arg(&partial_proj)
        .env("XDG_DATA_HOME", xdg.path())
        .output()
        .unwrap();
    assert_eq!(
        partial_run.status.code(),
        Some(3),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&partial_run.stdout),
        String::from_utf8_lossy(&partial_run.stderr),
    );
    let partial_report: serde_json::Value = serde_json::from_slice(&partial_run.stdout).unwrap();
    assert_eq!(partial_report["exit_code"], 3);
    assert_eq!(partial_report["succeeded"].as_array().unwrap().len(), 0);
    assert_eq!(partial_report["skipped"].as_array().unwrap().len(), 1);
    assert!(partial_target.exists(), "partial target must stay on disk");

    // Bare name-only matches are classified Recheck during live scans, so they
    // never enter the cleanup plan or unattended --trash --yes.
    let plan_out = Command::new(bin)
        .args(["--plan", "--json"])
        .arg(root.path())
        .env("XDG_DATA_HOME", xdg.path())
        .output()
        .unwrap();
    assert_eq!(plan_out.status.code(), Some(0));
    let plan_json: serde_json::Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(plan_json["total_items"], 2);
    assert_eq!(plan_json["manual_only_bytes"], 0);

    let executed = Command::new(bin)
        .args(["--trash", "--yes", "--json"])
        .arg(root.path())
        .env("XDG_DATA_HOME", xdg.path())
        .output()
        .unwrap();
    assert_eq!(
        executed.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&executed.stdout),
        String::from_utf8_lossy(&executed.stderr),
    );
    let report: serde_json::Value = serde_json::from_slice(&executed.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["mode"], "trash");
    assert_eq!(report["dry_run"], false);
    assert_eq!(report["exit_code"], 0);
    assert_eq!(report["failed"].as_array().unwrap().len(), 0);
    let succeeded = report["succeeded"].as_array().unwrap();
    assert_eq!(succeeded.len(), 2);
    assert!(succeeded
        .iter()
        .any(|v| v.as_str().unwrap().ends_with("/project/target")));
    assert!(succeeded
        .iter()
        .any(|v| v.as_str().unwrap().ends_with("/.local/state/logs")));
    assert_eq!(report["skipped"].as_array().unwrap().len(), 0);
    assert!(!safe_dir.exists(), "verified cargo target should move");
    assert!(!known_log.exists(), "known log file should move");
    assert!(
        !known_log_dir.exists(),
        "known log directory should move as one unit"
    );
    assert!(bare_target.exists(), "bare target/ must remain untouched");
    assert!(bare_log.exists(), "bare *.log must remain untouched");
    assert!(recheck_dir.exists(), "recheck dir must remain untouched");

    let info_entries: Vec<_> = fs::read_dir(xdg.path().join("Trash/info"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(info_entries.len(), 2);
    let mut saw_artifact = false;
    let mut saw_log = false;
    for info_path in info_entries {
        let stored = info_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .strip_suffix(".trashinfo")
            .unwrap()
            .to_string();
        let info = fs::read_to_string(&info_path).unwrap();
        assert!(info.contains("[Trash Info]"));
        if info.contains("/project/target") {
            saw_artifact = xdg
                .path()
                .join("Trash/files")
                .join(&stored)
                .join("artifact.bin")
                .exists();
        } else if info.contains("/.local/state/logs") {
            saw_log = xdg
                .path()
                .join("Trash/files")
                .join(&stored)
                .join("app.log")
                .exists();
        }
    }
    assert!(saw_artifact && saw_log);
}

#[test]
fn cli_btrfs_qgroups_conflicts_and_json_errors() {
    use std::process::Command;
    let bin = env!("CARGO_BIN_EXE_ghostdu");

    for args in [
        &["--btrfs-qgroups", "--plan", "/proc"][..],
        &["--btrfs-qgroups", "--trash", "/proc"][..],
        &["--btrfs-qgroups", "--yes", "/proc"][..],
    ] {
        let out = Command::new(bin).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
    }

    let non_btrfs = Command::new(bin)
        .args(["--btrfs-qgroups", "--json", "/proc"])
        .output()
        .unwrap();
    assert_eq!(non_btrfs.status.code(), Some(1));
    let parsed: serde_json::Value = serde_json::from_slice(&non_btrfs.stdout).unwrap();
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["mode"], "btrfs_qgroups");
    assert_eq!(parsed["exit_code"], 1);
    assert!(parsed["error"].as_str().unwrap().contains("Btrfs"));
}

#[test]
fn cli_delete_enforces_yes_skips_trash_and_deletes_verified_targets() {
    use std::process::Command;

    let root = tempfile::tempdir().expect("create delete fixture");
    let rust_proj = root.path().join("project");
    let safe_dir = rust_proj.join("target");
    fs::create_dir_all(&safe_dir).unwrap();
    fs::write(rust_proj.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    fs::write(safe_dir.join("artifact.bin"), "build-output").unwrap();

    let log_dir = root.path().join(".local/state/logs");
    fs::create_dir_all(&log_dir).unwrap();
    fs::write(log_dir.join("app.log"), "runtime-log").unwrap();

    let trash_files = root.path().join(".local/share/Trash/files");
    fs::create_dir_all(&trash_files).unwrap();
    let trashed_item = trash_files.join("keep.txt");
    fs::write(&trashed_item, "recoverable").unwrap();

    let bare_target = root.path().join("docs/target");
    fs::create_dir_all(&bare_target).unwrap();
    fs::write(bare_target.join("keep.txt"), "user-notes").unwrap();
    let bare_log = root.path().join("docs/notes.log");
    fs::write(&bare_log, "journal").unwrap();

    let recheck_dir = root.path().join("node_modules");
    fs::create_dir(&recheck_dir).unwrap();
    fs::write(recheck_dir.join("index.js"), "pkg").unwrap();

    let bin = env!("CARGO_BIN_EXE_ghostdu");

    let missing_yes = Command::new(bin)
        .args(["--delete", "--json"])
        .arg(root.path())
        .output()
        .unwrap();
    assert_eq!(missing_yes.status.code(), Some(1));
    let missing_yes_json: serde_json::Value = serde_json::from_slice(&missing_yes.stdout).unwrap();
    assert_eq!(missing_yes_json["mode"], "delete");
    assert_eq!(missing_yes_json["exit_code"], 1);
    assert!(safe_dir.exists(), "missing --yes must not delete");

    let conflict = Command::new(bin)
        .args(["--delete", "--trash", "--yes"])
        .arg(root.path())
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));

    let partial_root = tempfile::tempdir().unwrap();
    let partial_proj = partial_root.path().join("p");
    let partial_target = partial_proj.join("target");
    fs::create_dir_all(&partial_target).unwrap();
    fs::write(partial_proj.join("Cargo.toml"), "[package]\n").unwrap();
    fs::write(partial_target.join("a.bin"), "x").unwrap();
    let partial = Command::new(bin)
        .args(["--delete", "--yes", "--depth", "1", "--json"])
        .arg(&partial_proj)
        .output()
        .unwrap();
    assert_eq!(partial.status.code(), Some(3));
    let partial_val: serde_json::Value = serde_json::from_slice(&partial.stdout).unwrap();
    assert_eq!(
        partial_val["skipped"][0]["reason"],
        ghostdu::ops::plan::SKIP_PARTIAL_DELETE_REASON
    );
    assert!(partial_target.exists());

    // Even when zero cleanable targets exist, --depth 0 marks the root
    // incomplete so unattended --delete --yes and --trash --yes must exit 3.
    let plain_dir = tempfile::tempdir().unwrap();
    fs::write(plain_dir.path().join("note.txt"), "keep").unwrap();
    for flag in ["--delete", "--trash"] {
        let truncated = Command::new(bin)
            .args([flag, "--yes", "--depth", "0", "--json"])
            .arg(plain_dir.path())
            .output()
            .unwrap();
        assert_eq!(truncated.status.code(), Some(3), "flag={flag}");
    }

    let executed = Command::new(bin)
        .args(["--delete", "--yes", "--json"])
        .arg(root.path())
        .output()
        .unwrap();
    assert_eq!(
        executed.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&executed.stdout),
        String::from_utf8_lossy(&executed.stderr),
    );
    let report: serde_json::Value = serde_json::from_slice(&executed.stdout).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["mode"], "delete");
    assert_eq!(report["dry_run"], false);
    assert_eq!(report["exit_code"], 0);
    assert_eq!(report["succeeded"].as_array().unwrap().len(), 2);
    assert_eq!(report["failed"].as_array().unwrap().len(), 0);
    let skipped = report["skipped"].as_array().unwrap();
    assert_eq!(skipped.len(), 1);
    assert_eq!(
        skipped[0]["reason"],
        ghostdu::ops::plan::SKIP_TRASH_DELETE_REASON
    );
    assert!(!safe_dir.exists());
    assert!(!log_dir.exists());
    assert!(trashed_item.exists(), "Trash contents must stay skipped");
    assert!(bare_target.exists());
    assert!(bare_log.exists());
    assert!(recheck_dir.exists());
}

#[test]
fn cli_btrfs_extents_conflicts_and_json_errors() {
    use std::process::Command;
    let bin = env!("CARGO_BIN_EXE_ghostdu");

    for args in [
        &["--btrfs-extents", "--btrfs-qgroups", "/proc"][..],
        &["--btrfs-extents", "--plan", "/proc"][..],
        &["--btrfs-extents", "--delete", "--yes", "/proc"][..],
    ] {
        let out = Command::new(bin).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
    }

    let non_btrfs = Command::new(bin)
        .args(["--btrfs-extents", "--json", "/proc"])
        .output()
        .unwrap();
    assert_eq!(non_btrfs.status.code(), Some(1));
    let parsed: serde_json::Value = serde_json::from_slice(&non_btrfs.stdout).unwrap();
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["mode"], "btrfs_extents");
    assert_eq!(parsed["exit_code"], 1);
    assert!(parsed["error"].as_str().unwrap().contains("Btrfs"));
}

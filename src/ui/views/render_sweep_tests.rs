use super::*;
use crate::fs::entry::{DeleteSafety, GhostKind};
use crate::fs::scanner::scan_directory;
use crate::ghost::docker::DockerItemSummary;
use crate::ghost::{DeletedOpenFile, DockerDiskInfo};
use crate::ui::app::ConfirmAction;
use crate::ui::app::{GhostFilterMode, JanitorCategory, JanitorItem, SortMode};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use std::sync::{atomic::AtomicBool, Arc};

struct Fixture {
    _dir: tempfile::TempDir,
    app: App,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    std::fs::write(dir.path().join("a.txt"), "aaaaaaaaaa").unwrap();
    std::fs::write(sub.join("b.txt"), "b").unwrap();
    // Safe-classified content exercises safe totals, badges, and filters.
    let cache = dir.path().join(".cache").join("thumbnails");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("thumb.png"), vec![0u8; 1000]).unwrap();
    std::os::unix::fs::symlink("a.txt", dir.path().join("link.txt")).unwrap();
    let scanned = scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();
    Fixture {
        app: App::new(scanned.root_path, scanned.root),
        _dir: dir,
    }
}

fn render(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| render_ui(f, app)).unwrap();
    terminal.backend().to_string()
}

fn available_docker() -> DockerDiskInfo {
    DockerDiskInfo {
        is_available: true,
        error_message: None,
        images_total_size: 100,
        images_reclaimable_size: 50,
        images_count: 2,
        containers_total_size: 30,
        containers_reclaimable_size: 10,
        containers_count: 1,
        volumes_total_size: 20,
        volumes_reclaimable_size: 0,
        volumes_count: 1,
        build_cache_total_size: 40,
        build_cache_reclaimable_size: 40,
        items: vec![
            DockerItemSummary {
                category: "Image",
                id_or_name: "abc123".to_string(),
                size: 60,
                is_reclaimable: true,
                details: "dangling".to_string(),
            },
            DockerItemSummary {
                category: "BuildCache",
                id_or_name: "bc1".to_string(),
                size: 40,
                is_reclaimable: true,
                details: "layer".to_string(),
            },
            DockerItemSummary {
                category: "Container",
                id_or_name: "c1".to_string(),
                size: 30,
                is_reclaimable: false,
                details: "running".to_string(),
            },
            DockerItemSummary {
                category: "Network",
                id_or_name: "n1".to_string(),
                size: 5,
                is_reclaimable: false,
                details: "custom".to_string(),
            },
        ],
    }
}

#[test]
fn filesystem_sizes_and_filters() {
    let mut fx = fixture();
    let out = render(&fx.app, 100, 30);
    assert!(out.contains("a.txt"));
    // Rich state so conditional spans appear at every header size.
    fx.app.toggle_selection();
    fx.app.safe_only_filter = true;
    fx.app.search_query = "a".to_string();
    // Synthetic rows of every ghost kind + error/symlink/dir shapes, so
    // the badge match and name styles render deterministically.
    {
        use crate::fs::entry::{DeleteSafety, FileEntry, GhostKind};
        use crate::ghost::classify_safety;
        use std::path::PathBuf;
        let kinds = [
            GhostKind::None,
            GhostKind::DockerOverlay,
            GhostKind::DockerVolume,
            GhostKind::DockerContainer,
            GhostKind::DockerBuildkit,
            GhostKind::DockerUser,
            GhostKind::PodmanUser,
            GhostKind::BuildCache,
            GhostKind::PackageCache,
            GhostKind::DeletedOpen,
            GhostKind::Trash,
            GhostKind::LogFiles,
            GhostKind::Flatpak,
            GhostKind::SnapPackage,
            GhostKind::DependencyTree,
            GhostKind::GamingCompat,
            GhostKind::AiModel,
            GhostKind::VmOrIso,
            GhostKind::BrowserCache,
            GhostKind::CoreDump,
            GhostKind::SystemSnapshot,
        ];
        for (i, kind) in kinds.iter().enumerate() {
            let path = PathBuf::from(format!("/synth/k{i}"));
            let safety = classify_safety(&path, *kind);
            let mut row = FileEntry::new_file(
                format!("k{i}"),
                100,
                4096,
                false,
                1,
                1000 + i as u64,
                *kind,
                safety,
            );
            if i == 0 {
                row.has_err = true;
            }
            fx.app.root_entry_mut().children.push(row);
        }
        fx.app.root_entry_mut().children.push(FileEntry::new_file(
            "link".to_string(),
            10,
            10,
            true,
            1,
            2000,
            GhostKind::None,
            DeleteSafety::UserData,
        ));
        // A System-safety row exercises the protected-name embedding.
        fx.app.root_entry_mut().children.push(FileEntry::new_file(
            "hosts".to_string(),
            10,
            10,
            false,
            1,
            2001,
            GhostKind::None,
            DeleteSafety::System,
        ));
        // Gradient sizes exercise every size-color band.
        for (name, bytes) in [
            ("huge.bin", 11 * 1024 * 1024 * 1024),
            ("big.bin", 2 * 1024 * 1024 * 1024),
            ("med.bin", 150 * 1024 * 1024),
        ] {
            fx.app.root_entry_mut().children.push(FileEntry::new_file(
                name.to_string(),
                bytes,
                bytes,
                false,
                1,
                3000 + bytes,
                GhostKind::None,
                DeleteSafety::UserData,
            ));
        }
        // Filler rows push the table past any viewport so scrolled
        // indicators (up/down/both) all render.
        for i in 0..50 {
            fx.app.root_entry_mut().children.push(FileEntry::new_file(
                format!("fill{i:02}"),
                10,
                10,
                false,
                1,
                4000 + i,
                GhostKind::None,
                DeleteSafety::UserData,
            ));
        }
        // Render again unfiltered so every synthetic row is visible.
        fx.app.safe_only_filter = false;
        fx.app.search_query.clear();
        fx.app.is_searching = false;
        for (width, height) in [(100, 30), (40, 20), (100, 12)] {
            let _ = render(&fx.app, width, height);
        }
        // And again filtered, so filter spans appear at every size.
        fx.app.safe_only_filter = true;
    }
    for (width, height) in [
        (100, 30),
        (40, 20),
        (100, 12),
        (60, 7),
        (100, 4),
        (30, 30),
        (50, 30),
        (70, 30),
        (140, 30),
    ] {
        let _ = render(&fx.app, width, height);
    }
    // Every responsive width tier, so each options-row fallback renders.
    for width in (20..150).step_by(1) {
        let _ = render(&fx.app, width, 30);
    }
    // Narrow, short, and tiny terminals take compact paths.
    let tiny = render(&fx.app, 20, 2);
    assert!(tiny.contains("Terminal too small"));
    // Display modes each change the render.
    let app = &mut fx.app;
    app.safe_only_filter = false;
    app.ghost_filter = GhostFilterMode::HideGhost;
    let _ = render(app, 100, 30);
    app.ghost_filter = GhostFilterMode::GhostOnly;
    let _ = render(app, 100, 30);
    app.ghost_filter = GhostFilterMode::ShowAll;
    app.apparent_size = true;
    let _ = render(app, 100, 30);
    app.apparent_size = false;
    for mode in [
        SortMode::BySizeDesc,
        SortMode::BySizeAsc,
        SortMode::ByName,
        SortMode::ByItems,
        SortMode::ByAgeDesc,
        SortMode::ByAgeAsc,
    ] {
        app.sort_mode = mode;
        let _ = render(app, 100, 30);
    }
    app.is_searching = true;
    app.search_query = "a".to_string();
    let _ = render(app, 100, 30);
    app.is_searching = false;
    app.set_status("hello status");
    let out = render(app, 100, 30);
    assert!(out.contains("hello status"));
    // Unfiltered from here: scroll math needs the full child list.
    app.search_query.clear();
    // Cursor deep past the list exercises scroll clamping.
    app.cursor_index = 10_000;
    let _ = render(app, 100, 30);
    // Explicit scroll offsets exercise every scroll indicator.
    app.cursor_index = 25;
    app.scroll_offset.set(4);
    let _ = render(app, 100, 30);
    app.scroll_offset.set(20);
    let _ = render(app, 100, 30);
    app.cursor_index = 70;
    app.scroll_offset.set(50);
    let _ = render(app, 100, 30);
    app.cursor_index = 76;
    app.scroll_offset.set(60);
    let _ = render(app, 100, 30);
    app.cursor_index = 0;
    app.scroll_offset.set(0);
    // Park the cursor on the System row and render every width tier, so
    // both the wide badge and the compact SYSTEM row render while visible.
    if let Some(index) = app
        .visible_children()
        .iter()
        .position(|e| e.name == "hosts")
    {
        app.cursor_index = index;
        app.scroll_offset.set(index.saturating_sub(5));
        for width in [100, 60, 40, 30, 25, 20] {
            let _ = render(app, width, 30);
        }
        app.cursor_index = 0;
        app.scroll_offset.set(0);
    }
    // Empty visible table shows the zero-items indicator.
    app.search_query = "zzz-no-match".to_string();
    let _ = render(app, 100, 30);
    app.search_query.clear();
    // Stale scroll offset above the cursor scrolls back into view.
    app.scroll_offset.set(10_000);
    let _ = render(app, 100, 30);
    app.scroll_offset.set(0);
    // Near-full disk exercises the warning bar colors.
    if let Some(ref mut fs) = app.fs_info {
        fs.use_percent = 95.0;
    }
    let _ = render(app, 100, 30);
    if let Some(ref mut fs) = app.fs_info {
        fs.use_percent = 80.0;
    }
    let _ = render(app, 100, 30);
}

#[test]
fn ghost_inspector_scroll_paths_with_overflowing_rows() {
    // The scroll indicator and scrollbar only render once the row count
    // exceeds the viewport. Startup no longer prefetches Docker data, so
    // this has to be fabricated explicitly rather than arriving from a
    // live daemon on the developer's machine.
    let mut fx = fixture();
    let app = &mut fx.app;
    app.active_view = ActiveView::GhostInspector;
    app.ghost_tab_index = 0;
    let mut docker = available_docker();
    docker.items = (0..40)
        .map(|i| DockerItemSummary {
            category: "Image",
            id_or_name: format!("img{i:03}"),
            size: 100 + i as u64,
            is_reclaimable: i % 2 == 0,
            details: "unused".to_string(),
        })
        .collect();
    app.docker_info = docker;
    // Small viewport so 40 rows overflow it.
    let out = render(app, 100, 12);
    assert!(out.contains("img000"), "first row is visible");
    assert!(
        out.contains("1/40"),
        "the scroll indicator must appear when rows overflow"
    );

    // Scrolled to the end: the scrollbar renders and the offset advances.
    app.ghost_cursor_index = 39;
    let out = render(app, 100, 12);
    assert!(out.contains("40/40"), "cursor reaches the last row");
    assert!(
        app.ghost_docker_scroll_offset.get() > 0,
        "the window must scroll to keep the cursor visible"
    );
}

#[test]
fn ghost_inspector_tabs() {
    let mut fx = fixture();
    let app = &mut fx.app;
    app.active_view = ActiveView::GhostInspector;
    // Unavailable daemon branch (typical in CI).
    let _ = render(app, 100, 30);
    // Unavailable daemon without an error message takes the fallback.
    app.docker_info = DockerDiskInfo {
        is_available: false,
        error_message: None,
        ..Default::default()
    };
    app.ghost_tab_index = 0;
    let _ = render(app, 100, 30);
    // Available daemon with items.
    app.docker_info = available_docker();
    app.ghost_cursor_index = 1;
    let out = render(app, 100, 30);
    assert!(out.contains("abc123"));
    // Available daemon with zero items renders the empty table.
    app.docker_info.items.clear();
    let _ = render(app, 100, 30);
    // Deleted-open tab: empty, then fabricated rows.
    app.ghost_tab_index = 1;
    app.ghost_cursor_index = 0;
    app.deleted_open_files = Vec::new();
    let _ = render(app, 100, 30);
    app.deleted_open_files = vec![DeletedOpenFile {
        pid: 1234,
        process_name: "testproc".to_string(),
        original_path: "/tmp/gone".to_string(),
        size: 4096,
        fd: "3".to_string(),
        start_time: Some(999),
    }];
    let out = render(app, 100, 30);
    assert!(out.contains("testproc"));
    let _ = render(app, 40, 20);
    // Many rows exercise scrolling and the scrollbar.
    app.deleted_open_files = (0..30)
        .map(|i| DeletedOpenFile {
            pid: 2000 + i,
            process_name: format!("proc{i}"),
            original_path: format!("/tmp/gone{i}"),
            size: 4096,
            fd: "3".to_string(),
            start_time: Some(999),
        })
        .collect();
    app.ghost_cursor_index = 15;
    let _ = render(app, 100, 30);
    app.ghost_cursor_index = 29;
    let _ = render(app, 100, 30);
}

#[test]
fn top_files_states() {
    let mut fx = fixture();
    let app = &mut fx.app;
    app.open_top_files();
    let out = render(app, 100, 30);
    assert!(out.contains("Top 50"));
    app.apparent_size = true;
    let _ = render(app, 100, 30);
    app.apparent_size = false;
    app.top_cursor = 1;
    let _ = render(app, 40, 20);
}

#[test]
fn janitor_states() {
    let mut fx = fixture();
    let app = &mut fx.app;
    app.open_janitor();
    let _ = render(app, 100, 30);
    // Collapse a non-empty category and move the cursor.
    let target = app
        .janitor_cats
        .iter()
        .position(|cat| !cat.items.is_empty())
        .unwrap_or(0);
    app.janitor_cats[target].expanded = false;
    app.janitor_cursor = 2;
    let _ = render(app, 100, 30);
    let _ = render(app, 40, 20);
    // Current-folder scope exercises the scope label.
    app.janitor_scope = crate::ui::app::JanitorScope::Current;
    let _ = render(app, 100, 30);
}

/// Audit M1: every TUI render boundary showing a file, directory, process,
/// Docker or status string turns control characters into pictures, so a
/// crafted name cannot inject terminal escapes.
#[test]
fn control_characters_never_reach_the_render_buffer() {
    let evil = "evil\u{1b}]0;pwned\u{7}";
    let dir = tempfile::Builder::new().prefix(evil).tempdir().unwrap();
    std::fs::write(dir.path().join(evil), "x").unwrap();
    let scanned = scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();
    let mut app = App::new(scanned.root_path, scanned.root);
    // Filesystem table + header path.
    let out = render(&app, 140, 30);
    assert!(!out.contains('\u{1b}'), "ESC reached the filesystem view");
    assert!(!out.contains('\u{7}'), "BEL reached the filesystem view");
    // Status footer.
    app.set_status(format!("status {evil}"));
    let out = render(&app, 140, 30);
    assert!(!out.contains('\u{1b}'), "ESC reached the status footer");
    // Janitor rows.
    app.janitor_cats = vec![JanitorCategory {
        title: "Cache",
        items: vec![JanitorItem {
            display: evil.to_string(),
            targets: Vec::new(),
            size: 1,
            trash_only_delete: false,
            selected: false,
        }],
        expanded: true,
        total: 1,
    }];
    app.active_view = ActiveView::Janitor;
    let out = render(&app, 100, 30);
    assert!(!out.contains('\u{1b}'), "ESC reached the janitor");
    // Docker tab: crafted item names/details and daemon error.
    app.active_view = ActiveView::GhostInspector;
    app.ghost_tab_index = 0;
    let mut docker = available_docker();
    docker.items[0].id_or_name = evil.to_string();
    docker.items[0].details = evil.to_string();
    app.docker_info = docker;
    let out = render(&app, 140, 30);
    assert!(!out.contains('\u{1b}'), "ESC reached the Docker tab");
    app.docker_info.is_available = false;
    app.docker_info.error_message = Some(evil.to_string());
    let out = render(&app, 140, 30);
    assert!(!out.contains('\u{1b}'), "ESC reached the Docker error");
    // Deleted-open tab: crafted process name and original path.
    app.ghost_tab_index = 1;
    app.deleted_open_files = vec![DeletedOpenFile {
        pid: 1,
        process_name: evil.to_string(),
        original_path: format!("/gone/{evil}"),
        size: 4096,
        fd: "3".to_string(),
        start_time: Some(1),
    }];
    let out = render(&app, 140, 30);
    assert!(!out.contains('\u{1b}'), "ESC reached the deleted-open tab");
}

/// Qodo round 1 on PR #12: the itemized Docker modal must fit all eleven
/// information lines at a normal 80x24 terminal, including the volume
/// warning, instead of clipping the last row.
#[test]
fn docker_prune_modal_is_not_clipped_at_80x24() {
    let mut fx = fixture();
    fx.app.prompt_docker_prune();
    let out = render(&fx.app, 80, 24);
    for text in ["images", "containers", "volumes", "build cache"] {
        assert!(out.contains(text), "missing category {text}");
    }
    assert!(out.contains("Docker <23 removes named too."));
    // The upper bound belongs to the volume row only, not to any row that
    // happens to show the glyph elsewhere in the buffer (Qodo round 2).
    let volume_row = out
        .lines()
        .find(|line| line.contains('[') && line.contains("volumes"))
        .expect("volumes row");
    assert!(volume_row.contains('≤'), "volumes row: {volume_row}");
    let image_row = out
        .lines()
        .find(|line| line.contains('[') && line.contains("images"))
        .expect("images row");
    assert!(!image_row.contains('≤'), "images row: {image_row}");
}

/// Audit M1: the scan-progress path is untrusted too.
#[test]
fn scan_progress_sanitizes_current_path() {
    let backend = TestBackend::new(80, 20);
    let mut terminal = Terminal::new(backend).unwrap();
    let progress = crate::fs::scanner::ScanProgress {
        files_scanned: 1,
        bytes_scanned: 1,
        current_path: std::path::PathBuf::from("/tmp/evil\u{1b}]0;pwned\u{7}"),
        is_finished: false,
        is_retrying: false,
    };
    terminal
        .draw(|f| render_scan_progress(f, "⠋", &progress, 1.0))
        .unwrap();
    let out = terminal.backend().to_string();
    assert!(!out.contains('\u{1b}'));
    assert!(!out.contains('\u{7}'));
    assert!(out.contains("Analyzing disk usage"));

    let retry_progress = crate::fs::scanner::ScanProgress {
        is_retrying: true,
        ..progress
    };
    terminal
        .draw(|f| render_scan_progress(f, "⠋", &retry_progress, 1.5))
        .unwrap();
    let retry_out = terminal.backend().to_string();
    assert!(retry_out.contains("Retrying canonical scan"));
}

#[test]
fn confirm_modals() {
    let mut fx = fixture();
    let app = &mut fx.app;
    // Trash confirm, safe and recheck variants.
    app.prompt_move_to_trash();
    let _ = render(app, 100, 30);
    app.action_has_recheck = true;
    let _ = render(app, 100, 30);
    app.action_has_recheck = false;
    app.cancel_modal();
    // Permanent delete confirm, safe and recheck variants.
    app.prompt_permanent_delete();
    app.action_has_recheck = false;
    let _ = render(app, 100, 30);
    app.action_has_recheck = true;
    let _ = render(app, 100, 30);
    app.action_has_recheck = false;
    app.cancel_modal();
    // Multi-target list with scroll offset in both directions, from the
    // Janitor view so the scope label renders too.
    app.action_targets = vec![
        std::path::PathBuf::from("/a/0"),
        std::path::PathBuf::from("/a/1"),
        std::path::PathBuf::from("/a/2"),
        std::path::PathBuf::from("/a/3"),
        std::path::PathBuf::from("/a/4"),
        std::path::PathBuf::from("/a/5"),
        std::path::PathBuf::from("/a/6"),
        std::path::PathBuf::from("/a/7"),
    ];
    app.action_total_size = 8;
    app.pending_action = Some(ConfirmAction::MoveToTrash);
    app.previous_view = ActiveView::Janitor;
    app.active_view = ActiveView::ConfirmModal;
    let _ = render(app, 100, 30);
    app.janitor_scope = crate::ui::app::JanitorScope::Current;
    let _ = render(app, 100, 30);
    app.janitor_scope = crate::ui::app::JanitorScope::Global;
    app.confirm_list_offset = 2;
    let out = render(app, 100, 30);
    assert!(out.contains("more"));
    // Same target list from a non-Janitor view: no scope label.
    app.previous_view = ActiveView::Filesystem;
    let _ = render(app, 100, 30);
    app.cancel_modal();
    // Blocked-system variant.
    app.action_safety_blocked = true;
    app.pending_action = Some(ConfirmAction::MoveToTrash);
    app.active_view = ActiveView::ConfirmModal;
    let _ = render(app, 100, 30);
    app.action_targets = vec![std::path::PathBuf::from("/etc/ssh")];
    let _ = render(app, 100, 30);
    app.cancel_modal();
    app.action_safety_blocked = false;
    // Confirm modal over every backdrop view.
    for previous in [
        ActiveView::GhostInspector,
        ActiveView::TopFiles,
        ActiveView::Janitor,
    ] {
        app.prompt_move_to_trash();
        app.previous_view = previous;
        let _ = render(app, 100, 30);
        app.cancel_modal();
    }
    // Missing fs info takes the fallback header branch.
    app.fs_info = None;
    let _ = render(app, 100, 30);
    let _ = render(app, 60, 7);
    let _ = render(app, 100, 12);
    // Docker prune + kill confirms, both footer widths.
    app.pending_action = Some(ConfirmAction::DockerPrune);
    app.action_total_size = 42;
    app.active_view = ActiveView::ConfirmModal;
    let _ = render(app, 100, 30);
    app.pending_action = Some(ConfirmAction::KillProcess {
        pid: 99,
        name: "sleep".to_string(),
        start_time: 1,
        pidfd: None,
    });
    app.active_view = ActiveView::ConfirmModal;
    let _ = render(app, 100, 30);
    let _ = render(app, 40, 20);
    app.cancel_modal();
}

#[test]
fn help_and_item_info() {
    let mut fx = fixture();
    let app = &mut fx.app;
    app.previous_view = ActiveView::Filesystem;
    app.active_view = ActiveView::HelpModal;
    let _ = render(app, 100, 30);
    let _ = render(app, 40, 20);
    app.active_view = ActiveView::Filesystem;
    app.open_item_info();
    assert_eq!(app.active_view, ActiveView::ItemInfoModal);
    let _ = render(app, 100, 30);
    let _ = render(app, 40, 20);
    // Compact modal layout on short terminals.
    let _ = render(app, 60, 12);
    app.cancel_modal();
    // Every safety tier and entry shape gets an info modal.
    for name in ["sub", "link.txt", "hosts", "huge.bin", "k18"] {
        if let Some(index) = app.visible_children().iter().position(|e| e.name == name) {
            app.cursor_index = index;
            app.open_item_info();
            assert_eq!(app.active_view, ActiveView::ItemInfoModal);
            let _ = render(app, 100, 30);
            app.cancel_modal();
        }
    }
}

#[test]
fn item_info_tiers() {
    // The modal derives kind and safety from the live path, so each tier
    // needs a real path that classifies into it.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("node_modules/pkg")).unwrap();
    std::fs::write(dir.path().join("node_modules/pkg/index.js"), "x").unwrap();
    std::fs::create_dir_all(dir.path().join(".cache")).unwrap();
    std::fs::write(dir.path().join(".cache/thumb"), vec![0u8; 100]).unwrap();
    std::fs::write(dir.path().join("Cargo.toml"), "[package]\n").unwrap();
    std::fs::create_dir_all(dir.path().join("target/debug")).unwrap();
    std::fs::write(dir.path().join("target/debug/app"), "x").unwrap();
    std::fs::write(dir.path().join("plain.txt"), "x").unwrap();
    let scanned = scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();
    let mut app = App::new(scanned.root_path, scanned.root);
    // Ghost + Recheck.
    for name in ["node_modules", "pkg"] {
        let index = app
            .visible_children()
            .iter()
            .position(|e| e.name == name)
            .unwrap_or_else(|| panic!("{name} visible"));
        app.cursor_index = index;
        app.enter_selected();
    }
    let index = app
        .visible_children()
        .iter()
        .position(|e| e.name == "index.js")
        .expect("index.js visible");
    app.cursor_index = index;
    app.open_item_info();
    assert_eq!(app.active_view, ActiveView::ItemInfoModal);
    let _ = render(&app, 100, 30);
    app.cancel_modal();
    app.go_up();
    app.go_up();
    // Ghost + Safe.
    let index = app
        .visible_children()
        .iter()
        .position(|e| e.name == ".cache")
        .expect(".cache visible");
    app.cursor_index = index;
    app.enter_selected();
    let index = app
        .visible_children()
        .iter()
        .position(|e| e.name == "thumb")
        .expect("thumb visible");
    app.cursor_index = index;
    app.open_item_info();
    assert_eq!(app.active_view, ActiveView::ItemInfoModal);
    let _ = render(&app, 100, 30);
    app.cancel_modal();
    app.go_up();
    // Ghost + Safe (build cache).
    let index = app
        .visible_children()
        .iter()
        .position(|e| e.name == "target")
        .expect("target visible");
    app.cursor_index = index;
    app.open_item_info();
    assert_eq!(app.active_view, ActiveView::ItemInfoModal);
    let _ = render(&app, 100, 30);
    app.cancel_modal();
    // Plain file badge.
    let index = app
        .visible_children()
        .iter()
        .position(|e| e.name == "plain.txt")
        .expect("plain.txt visible");
    app.cursor_index = index;
    app.open_item_info();
    assert_eq!(app.active_view, ActiveView::ItemInfoModal);
    let _ = render(&app, 100, 30);
    app.cancel_modal();
    // System tier from a live system path.
    app.item_info = crate::fs::mount_info::get_detailed_item_info(
        std::path::Path::new("/etc/hosts"),
        0,
        None,
        true,
    );
    assert!(app.item_info.is_some(), "/etc/hosts must exist");
    app.previous_view = ActiveView::Filesystem;
    app.active_view = ActiveView::ItemInfoModal;
    let _ = render(&app, 100, 30);
    app.cancel_modal();
}

#[test]
fn item_info_marks_partial_totals() {
    let mut fx = fixture();
    let index = fx
        .app
        .visible_children()
        .iter()
        .position(|e| e.name == "sub")
        .expect("sub visible");
    fx.app.cursor_index = index;
    fx.app.open_item_info();
    assert!(fx.app.item_info.as_ref().unwrap().is_complete);
    let complete = render(&fx.app, 100, 30);
    assert!(!complete.contains("partial scan"), "{complete}");

    fx.app.item_info.as_mut().unwrap().is_complete = false;
    let partial = render(&fx.app, 100, 30);
    assert!(partial.contains("⚠ partial scan"), "{partial}");
}

#[test]
fn item_info_shows_cow_sharing() {
    let mut fx = fixture();
    let index = fx
        .app
        .visible_children()
        .iter()
        .position(|e| e.name == "a.txt")
        .expect("a.txt visible");
    fx.app.cursor_index = index;
    fx.app.open_item_info();
    // Synthetic sharing (no filesystem dependency): the CoW line renders
    // whenever the query produced a value.
    fx.app.item_info.as_mut().expect("item info").cow_sharing = Some((300, 100));
    let out = render(&fx.app, 100, 30);
    assert!(out.contains("shared /"), "CoW sharing line renders");
}

#[test]
fn age_heatmap_glyphs() {
    use crate::fs::entry::{DeleteSafety, FileEntry, GhostKind};
    let mut fx = fixture();
    // One row per tier plus an unknown: all visible without scrolling.
    // Margins are days wide against the same clock production reads.
    const DAY: i64 = 86400;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    for (i, (name, days)) in [
        ("age-hot", 1),
        ("age-active", 10),
        ("age-warm", 100),
        ("age-cold", 300),
    ]
    .iter()
    .enumerate()
    {
        let mut row = FileEntry::new_file(
            name.to_string(),
            100,
            100,
            false,
            1,
            9200 + i as u64,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        row.mtime_secs = now - days * DAY;
        fx.app.root_entry_mut().children.push(row);
    }
    let out = render(&fx.app, 100, 30);
    assert!(out.contains("🔥"), "hot glyph renders");
    assert!(out.contains("⚡"), "active glyph renders");
    assert!(out.contains("💤"), "warm glyph renders");
    assert!(out.contains("🧊"), "cold glyph renders");
}

#[test]
fn btrfs_subvolume_badges_and_snapshot_warning() {
    use std::path::PathBuf;
    let mut fx = fixture();
    let app = &mut fx.app;
    // Fabricate mount topology: a subvolume boundary on the first
    // visible row plus a snapshot store elsewhere.
    let first = app
        .current_path()
        .join(app.visible_children()[0].name.as_os_str());
    app.btrfs_subvols.insert(first, "@home".to_string());
    app.btrfs_subvols
        .insert(PathBuf::from("/@/.snapshots"), "/@/.snapshots".to_string());
    assert!(app.has_snapshot_volumes());
    let out = render(app, 100, 30);
    assert!(out.contains("⛁@home"), "subvolume badge renders");
    let wide = render(app, 140, 30);
    assert!(
        wide.contains("snapshots present"),
        "snapshot warning renders"
    );
}

#[test]
fn imported_snapshot_hides_topology() {
    use std::path::PathBuf;
    let mut fx = fixture();
    let app = &mut fx.app;
    let first = app
        .current_path()
        .join(app.visible_children()[0].name.as_os_str());
    app.btrfs_subvols.insert(first, "@home".to_string());
    app.btrfs_subvols
        .insert(PathBuf::from("/@/.snapshots"), "/@/.snapshots".to_string());
    app.imported = true;
    assert!(!app.has_snapshot_volumes());
    let out = render(app, 100, 30);
    assert!(!out.contains("⛁"), "no subvolume badges for imports");
    assert!(
        !out.contains("snapshots present"),
        "no snapshot warning for imports"
    );
}

#[test]
fn compact_header_shows_snapshot_warning() {
    let mut fx = fixture();
    fx.app.btrfs_subvols.insert(
        std::path::PathBuf::from("/@/.snapshots"),
        "/@/.snapshots".to_string(),
    );
    assert!(fx.app.has_snapshot_volumes());
    let out = render(&fx.app, 100, 7);
    assert!(out.contains("snap"), "compact header carries the warning");
}

#[test]
fn narrow_snapshot_badge_preserves_filename() {
    let mut fx = fixture();
    let mut snap = crate::fs::FileEntry::new_dir(
        "daily-root-snapshot".to_string(),
        1,
        99,
        GhostKind::SystemSnapshot,
        DeleteSafety::System,
    );
    snap.disk_usage = 4096;
    fx.app.root_entry_mut().children.insert(0, snap);

    let narrow = render(&fx.app, 36, 15);
    assert!(narrow.contains("🔒 SNAP"));
    assert!(
        narrow.contains("daily"),
        "snapshot filename must stay visible in ultra-narrow rows: {narrow}"
    );

    let wide = render(&fx.app, 120, 15);
    assert!(wide.contains("🔒 SNAPSHOT"));
}

#[test]
fn footer_chips_fit_without_clipping() {
    let mut fx = fixture();
    for width in [43, 68, 69, 80, 107, 108, 115, 120, 155, 156, 160] {
        let out = render(&fx.app, width, 15);
        assert!(
            out.contains("[q] Quit"),
            "filesystem footer clipped at width {width}: {out}"
        );
    }

    fx.app.active_view = ActiveView::GhostInspector;
    for width in [60, 80, 87, 88, 100] {
        let out = render(&fx.app, width, 15);
        assert!(
            out.contains("[q] Back"),
            "ghost inspector footer clipped at width {width}: {out}"
        );
    }
}

#[test]
fn btrfs_modal_renders_all_states() {
    use crate::fs::btrfs::{ExtentReport, QgroupEntry, QgroupReport, QgroupStatus, SubvolInfo};
    use crate::ui::app::BtrfsSummary;

    let mut fx = fixture();
    fx.app.active_view = ActiveView::BtrfsModal;
    // None state returns early without panicking.
    let _ = render(&fx.app, 90, 26);

    // Imported snapshot note.
    fx.app.imported = true;
    fx.app.open_btrfs_summary();
    let note_out = render(&fx.app, 90, 26);
    assert!(note_out.contains("Imported snapshot"));
    assert!(note_out.contains("[b / q / Esc] Close Btrfs"));

    // Loading state.
    fx.app.btrfs_summary = Some(BtrfsSummary::loading(fx.app.root_path.clone()));
    assert!(render(&fx.app, 90, 26).contains("Querying Btrfs"));

    // Empty qgroups + error extents.
    fx.app.btrfs_summary = Some(BtrfsSummary::from_results(
        fx.app.root_path.clone(),
        Ok(QgroupReport {
            subvol: SubvolInfo {
                treeid: 256,
                name: "@home".to_string(),
                parent_id: 5,
                generation: 10,
            },
            status: QgroupStatus {
                is_enabled: true,
                is_inconsistent: false,
                is_simple_mode: false,
            },
            entries: Vec::new(),
        }),
        Err("CAP_SYS_ADMIN required".to_string()),
    ));
    let empty_out = render(&fx.app, 90, 26);
    assert!(empty_out.contains("No qgroup entries reported."));
    assert!(empty_out.contains("CAP_SYS_ADMIN required"));

    // Single entry fits without truncation (exercises `entries.len() <= max_rows`).
    fx.app.btrfs_summary = Some(BtrfsSummary::from_results(
        fx.app.root_path.clone(),
        Ok(QgroupReport {
            subvol: SubvolInfo {
                treeid: 256,
                name: "@home".to_string(),
                parent_id: 5,
                generation: 10,
            },
            status: QgroupStatus {
                is_enabled: true,
                is_inconsistent: false,
                is_simple_mode: false,
            },
            entries: vec![QgroupEntry {
                qgroupid: 256,
                level: 0,
                subvol_id: Some(256),
                referenced_bytes: 4096,
                exclusive_bytes: 1024,
                shared_bytes: Some(3072),
            }],
        }),
        Err("CAP_SYS_ADMIN required".to_string()),
    ));
    let summary = fx.app.btrfs_summary.as_mut().unwrap();
    summary.holders = Err("mountinfo unreadable".into());
    assert!(render(&fx.app, 90, 26).contains("Snapshot mounts unavailable"));
    fx.app.btrfs_summary.as_mut().unwrap().holders = Ok(["a", "b", "c"]
        .map(|name| crate::fs::btrfs::BtrfsSnapshotHolder {
            mount_path: format!("/.snapshots/{name}").into(),
            subvol_name: format!("@snapshots/{name}"),
            is_snapshot_like: true,
            exclusive_bytes: Some(1024),
            shared_bytes: Some(8192),
        })
        .to_vec());
    let single_out = render(&fx.app, 90, 26);
    assert!(
        single_out.contains("0/256    rfer   4.0 KiB │ excl   1.0 KiB │ shared   3.0 KiB *"),
        "expected full selected qgroup row with marker:\n{single_out}"
    );
    assert!(single_out.contains("Snapshots (read-only):"));
    assert!(render(&fx.app, 80, 24).contains("excl 1.0 KiB, shared 8.0 KiB"));
    assert!(single_out.contains("more snapshots"));
    assert!(!single_out.contains("more qgroups"));

    // Populated (>6 rows, inconsistent + squota + level > 0) + extents + error qgroups.
    let mut entries = vec![QgroupEntry {
        qgroupid: 256,
        level: 0,
        subvol_id: Some(256),
        referenced_bytes: 4096,
        exclusive_bytes: 1024,
        shared_bytes: Some(3072),
    }];
    for i in 1..=6u64 {
        entries.push(QgroupEntry {
            qgroupid: (1u64 << 48) | i,
            level: 1,
            subvol_id: None,
            referenced_bytes: 8192,
            exclusive_bytes: 2048,
            shared_bytes: None,
        });
    }
    fx.app.btrfs_summary = Some(BtrfsSummary::from_results(
        fx.app.root_path.clone(),
        Ok(QgroupReport {
            subvol: SubvolInfo {
                treeid: 256,
                name: "@home".to_string(),
                parent_id: 5,
                generation: 10,
            },
            status: QgroupStatus {
                is_enabled: true,
                is_inconsistent: true,
                is_simple_mode: true,
            },
            entries,
        }),
        Ok(ExtentReport {
            fs_nodesize: 16384,
            data_extents: 10,
            data_total_bytes: 40960,
            data_exclusive_bytes: 20480,
            data_shared_bytes: 20480,
            metadata_extents: 4,
            metadata_total_bytes: 65536,
            metadata_exclusive_bytes: 65536,
            metadata_shared_bytes: 0,
            max_refs: 3,
        }),
    ));
    let full_out = render(&fx.app, 90, 26);
    assert!(full_out.contains("inconsistent, squota"));
    assert!(full_out.contains("0/256"));
    assert!(full_out.contains("(+3 more qgroups)"));
    assert!(full_out.contains("Data: 10 extents"));
    assert!(full_out.contains("Max refs: 3"));

    // 7 level-0 qgroups where selected subvol (treeid=306) is 7th: still rendered with `*`.
    let many_l0: Vec<_> = (300..=306u64)
        .map(|id| QgroupEntry {
            qgroupid: id,
            level: 0,
            subvol_id: Some(id),
            referenced_bytes: 1024,
            exclusive_bytes: 512,
            shared_bytes: Some(512),
        })
        .collect();
    fx.app.btrfs_summary = Some(BtrfsSummary::from_results(
        fx.app.root_path.clone(),
        Ok(QgroupReport {
            subvol: SubvolInfo {
                treeid: 306,
                name: "subvol-306".to_string(),
                parent_id: 5,
                generation: 10,
            },
            status: QgroupStatus {
                is_enabled: true,
                is_inconsistent: false,
                is_simple_mode: false,
            },
            entries: many_l0,
        }),
        Ok(ExtentReport {
            fs_nodesize: 16384,
            data_extents: 2,
            data_total_bytes: 8192,
            data_exclusive_bytes: 4096,
            data_shared_bytes: 4096,
            metadata_extents: 1,
            metadata_total_bytes: 16384,
            metadata_exclusive_bytes: 16384,
            metadata_shared_bytes: 0,
            max_refs: 2,
        }),
    ));
    let short_out = render(&fx.app, 80, 20);
    assert!(short_out.contains("0/306"));
    assert!(short_out.contains("Data: 2 extents"));

    // Wide help modal at 80x24 keeps `m` and `q` visible.
    fx.app.active_view = ActiveView::HelpModal;
    let help_out = render(&fx.app, 80, 24);
    assert!(
        help_out.contains("Stale-only (🧊≥180d)"),
        "missing stale filter row in help modal:\n{help_out}"
    );
    assert!(
        help_out.contains("q / Ctrl+C"),
        "missing quit row in help modal:\n{help_out}"
    );
    assert!(help_out.contains("i / b"));
    fx.app.active_view = ActiveView::BtrfsModal;

    fx.app.btrfs_summary = Some(BtrfsSummary::from_results(
        fx.app.root_path.clone(),
        Err("quotas disabled".to_string()),
        Err("not btrfs".to_string()),
    ));
    assert!(render(&fx.app, 90, 26).contains("quotas disabled"));
}

#[test]
fn item_info_shows_safety_reason_and_reclaimable_notes() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("proj");
    let marked = proj.join("target");
    std::fs::create_dir_all(&marked).unwrap();
    std::fs::write(proj.join("Cargo.toml"), "[package]\n").unwrap();
    let artifact = marked.join("app.bin");
    std::fs::write(&artifact, vec![1u8; 4096]).unwrap();

    let original = dir.path().join("orig.bin");
    std::fs::write(&original, vec![2u8; 4096]).unwrap();
    let hardlink = dir.path().join("link.bin");
    std::fs::hard_link(&original, &hardlink).unwrap();

    let scanned = scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();
    let mut app = App::new(scanned.root_path, scanned.root);

    let proj_idx = app
        .visible_children()
        .iter()
        .position(|e| e.name == "proj")
        .expect("proj visible");
    app.cursor_index = proj_idx;
    app.open_item_info();
    let dir_out = render(&app, 80, 24);
    assert!(dir_out.contains("Reason:"), "missing Reason:\n{dir_out}");
    assert!(
        dir_out.contains("personal data, source code, or config"),
        "missing dir safety reason:\n{dir_out}"
    );
    assert!(
        dir_out.contains("Safe Reclaim:"),
        "missing dir Safe Reclaim line:\n{dir_out}"
    );
    assert!(
        dir_out.contains("unique 🟢 Safe bytes; no dir blocks/hardlinks"),
        "missing Safe payload explanation:\n{dir_out}"
    );
    app.cancel_modal();

    let link_idx = app
        .visible_children()
        .iter()
        .position(|e| e.name == "link.bin")
        .expect("link.bin visible");
    app.cursor_index = link_idx;
    app.open_item_info();
    let link_out = render(&app, 80, 24);
    assert!(
        link_out.contains("hardlinked ×2; excluded from 🟢 Safe total"),
        "missing hardlink Safe Reclaim note:\n{link_out}"
    );
    app.cancel_modal();
}

#[test]
fn wide_help_modal_fits_all_rows_without_clipping() {
    let mut fx = fixture();
    fx.app.active_view = ActiveView::HelpModal;
    let expected_rows = [
        "NAVIGATION & BROWSING",
        "j / Down    Cursor down",
        "k / Up      Cursor up",
        "PgDn/PgUp   Page down / up",
        "Enter / l   Enter folder",
        "Bksp / h    Parent folder",
        "\\  /  ~     Root / Home",
        "Home / End  Top / Bottom",
        "i / b       Item info / Btrfs",
        "T / J       Top 50 / Janitor",
        "! / o / y   Shell / Open / Copy",
        "s           Cycle sort order",
        "A           Apparent size",
        "c           Safe-only (🟢)",
        "m           Stale-only (🧊≥180d)",
        "/           Live search / filter",
        "q / Ctrl+C  Quit ghostdu",
        "SELECTION & REMOVAL",
        "Space       Select / deselect",
        "a           Select all visible",
        "t / w       Move to Wastebin",
        "d / D       Permanent delete",
        "SAFETY TIERS & GHOST",
        "🟢 Safe     Caches, Trash, Dumps",
        "🟡 Recheck  Deps, AI, ISOs",
        "⚪ User     Code, personal",
        "🔴 System   Protected (locked)",
        "Tab / g     Ghost / Docker",
        "v           Preview pane (wide)",
        "e           File types modal",
        "U           Trash restore",
        "f           Duplicate finder",
        "?           Toggle this help",
    ];
    for width in [72, 80, 100] {
        let out = render(&fx.app, width, 24);
        assert!(
            out.contains("ghostdu Keyboard Shortcuts (? or Esc to close)"),
            "title clipped at width {width}:\n{out}"
        );
        for row in expected_rows {
            assert!(
                out.contains(row),
                "wide help modal missing or clipped '{row}' at width {width}:\n{out}"
            );
        }
    }
}

#[test]
fn preview_pane_renders_directory_file_and_breakpoints() {
    use crate::fs::entry::{FileEntry, GhostKind};
    use crate::ui::events::handle_key_event;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("alpha");
    std::fs::create_dir_all(&sub).unwrap();
    for i in 0..10 {
        std::fs::write(sub.join(format!("f{i}.bin")), vec![0u8; (i + 1) * 512]).unwrap();
    }
    let empty_sub = dir.path().join("empty");
    std::fs::create_dir_all(&empty_sub).unwrap();
    let file_path = dir.path().join("notes.log");
    std::fs::write(&file_path, vec![1u8; 4096]).unwrap();
    std::os::unix::fs::symlink(&file_path, dir.path().join("notes.link")).unwrap();

    let scanned = scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();
    let mut app = App::new(scanned.root_path, scanned.root);

    // Default off at wide terminal.
    assert!(!app.show_preview);
    assert!(!render(&app, 120, 24).contains(" Preview ─"));

    // Toggle on via `v` key; auto-hides below 110 cols.
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
    );
    assert!(app.show_preview);
    assert!(!render(&app, 109, 24).contains(" Preview ─"));

    // Directory preview at exact threshold (110 cols): top 8 + overflow note.
    let alpha_idx = app
        .visible_children()
        .iter()
        .position(|e| e.name == "alpha")
        .unwrap();
    app.cursor_index = alpha_idx;
    let dir_out = render(&app, 110, 24);
    assert!(
        dir_out.contains(" Preview ─"),
        "missing preview:\n{dir_out}"
    );
    assert!(dir_out.contains("Top entries:"));
    assert!(dir_out.contains("f9.bin"));
    assert!(
        dir_out.contains("(+2 more)"),
        "missing overflow:\n{dir_out}"
    );

    // Empty subdirectory.
    let empty_idx = app
        .visible_children()
        .iter()
        .position(|e| e.name == "empty")
        .unwrap();
    app.cursor_index = empty_idx;
    let empty_sub_out = render(&app, 120, 24);
    assert!(empty_sub_out.contains("(empty directory)"));
    app.root_entry_mut()
        .children
        .iter_mut()
        .find(|c| c.name == "empty")
        .unwrap()
        .is_complete = false;
    let partial = render(&app, 120, 24);
    assert!(
        partial.contains("Partial directory listing") && !partial.contains("(empty directory)")
    );

    // File preview (live + cache hit + CoW line seeded on non-Btrfs CI).
    let file_idx = app
        .visible_children()
        .iter()
        .position(|e| e.name == "notes.log")
        .unwrap();
    app.cursor_index = file_idx;
    let wait_for_preview = |app: &mut App| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !app.poll_preview() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
    };
    assert!(render(&app, 130, 24).contains("Loading metadata"));
    wait_for_preview(&mut app);
    let file_out = render(&app, 130, 24);
    assert!(file_out.contains("Disk:"));
    assert!(file_out.contains("Apparent:"));
    assert!(file_out.contains("Age:"));
    assert!(file_out.contains("Mode:"));
    assert!(file_out.contains("Owner:"));
    assert!(file_out.contains("Reason:"));
    // Second render hits preview cache.
    assert!(render(&app, 130, 24).contains("Owner:"));

    // Seed CoW sharing + ghost badge & verify CoW line renders.
    let mut cow_info = crate::fs::mount_info::preview_metadata(&file_path, false).unwrap();
    cow_info.cow_sharing = Some((2048, 2048));
    app.seed_preview_file_info(file_path.clone(), cow_info);
    let cow_out = render(&app, 130, 24);
    assert!(cow_out.contains("CoW:"), "missing CoW line:\n{cow_out}");
    assert!(cow_out.contains("shared /"));

    // Imported snapshot skips live disk metadata.
    app.imported = true;
    let imported_out = render(&app, 130, 24);
    assert!(imported_out.contains("Snapshot (read-only)"));
    assert!(imported_out.contains("Reason:"));

    // Missing live file degrades cleanly.
    app.imported = false;
    std::fs::remove_file(&file_path).unwrap();
    app.cow = true;
    assert!(render(&app, 130, 24).contains("Loading metadata"));
    wait_for_preview(&mut app);
    let vanished_out = render(&app, 130, 24);
    assert!(vanished_out.contains("Unavailable on disk"));

    // Age formatting covers Unknown, today, 1d ago, and old files.
    let now = 2_000_000_000i64;
    assert_eq!(super::filesystem::format_preview_age(0, now), "Unknown");
    assert!(super::filesystem::format_preview_age(now - 60, now).contains("today"));
    assert!(super::filesystem::format_preview_age(now - 90_000, now).contains("1d ago"));
    assert!(super::filesystem::format_preview_age(now - 40 * 86_400, now).contains("40d ago"));

    // Symlink preview renders symlink icon and hits metadata.
    let link_idx = app
        .visible_children()
        .iter()
        .position(|e| e.name == "notes.link")
        .unwrap();
    app.cursor_index = link_idx;
    assert!(render(&app, 120, 24).contains("notes.link"));
    wait_for_preview(&mut app);
    assert!(render(&app, 120, 24).contains("Owner:"));

    // Empty parent directory renders empty preview message.
    let empty_root = FileEntry::new_dir("empty", 0, 0, GhostKind::None, DeleteSafety::UserData);
    let mut empty_app = App::new(dir.path().to_path_buf(), empty_root);
    empty_app.show_preview = true;
    assert!(render(&empty_app, 120, 24).contains("(empty directory)"));

    // Safe and System safety color arms in preview pane.
    let mut tier_root = FileEntry::new_dir("tiers", 0, 0, GhostKind::None, DeleteSafety::UserData);
    tier_root.children.push(FileEntry::new_file(
        "safe.bin",
        10,
        10,
        false,
        1,
        1,
        GhostKind::BuildCache,
        DeleteSafety::Safe,
    ));
    tier_root.children.push(FileEntry::new_file(
        "sys.bin",
        10,
        10,
        false,
        1,
        2,
        GhostKind::None,
        DeleteSafety::System,
    ));
    let mut tier_app = App::new(dir.path().to_path_buf(), tier_root);
    tier_app.show_preview = true;
    tier_app.imported = true;
    tier_app.cursor_index = tier_app
        .visible_children()
        .iter()
        .position(|e| e.name == "safe.bin")
        .unwrap();
    let safe_out = render(&tier_app, 120, 24);
    assert!(
        safe_out.contains("🟢"),
        "missing Safe glyph in preview:\n{safe_out}"
    );
    tier_app.cursor_index = tier_app
        .visible_children()
        .iter()
        .position(|e| e.name == "sys.bin")
        .unwrap();
    let sys_out = render(&tier_app, 120, 24);
    assert!(
        sys_out.contains("🔴"),
        "missing System glyph in preview:\n{sys_out}"
    );

    // Toggle off clears preview.
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
    );
    assert!(!app.show_preview);
    assert!(!render(&app, 120, 24).contains(" Preview ─"));
}

#[test]
fn types_modal_toggles_scope_size_mode_and_renders_empty_and_other() {
    use crate::ui::events::handle_key_event;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    for i in 0..16 {
        std::fs::write(sub.join(format!("item.{i:02}")), vec![0u8; (i + 1) * 128]).unwrap();
    }
    let scanned = scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();
    let mut app = App::new(scanned.root_path, scanned.root);

    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE),
    );
    assert_eq!(app.active_view, ActiveView::TypesModal);
    // Walk nested files, preserving the chosen scope's completeness.
    let wide = render(&app, 80, 24);
    assert!(wide.contains("File Types / Extensions"));
    assert!(wide.contains("Current folder"));
    assert!(wide.contains("Other ("));
    assert!(!wide.contains("Partial scan"));
    let cached = app.types_breakdown(14);
    let _ = render(&app, 80, 24);
    assert!(Arc::ptr_eq(&cached, &app.types_breakdown(14)));
    app.root_entry_mut().is_complete = false;
    assert!(render(&app, 80, 24).contains("Partial scan"));
    assert!(!Arc::ptr_eq(&cached, &app.types_breakdown(14)));
    app.path_stack.push(0);
    assert!(!render(&app, 80, 24).contains("Partial scan"));

    // Toggle scope and size mode.
    handle_key_event(&mut app, KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
    assert!(app.types_scope_global);
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('A'), KeyModifiers::SHIFT),
    );
    assert!(app.apparent_size);
    let global = render(&app, 80, 24);
    assert!(global.contains("Whole scan"));
    assert!(global.contains("Partial scan"));
    assert!(global.contains("apparent"));
    let resized = app.types_breakdown(5);
    assert_eq!(resized.rows.len(), 5);
    assert!(render(&app, 60, 12).contains("Partial scan"));
    assert!(Arc::ptr_eq(&resized, &app.types_breakdown(5)));

    // Close via Esc.
    handle_key_event(&mut app, KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(app.active_view, ActiveView::Filesystem);
    assert_eq!(Arc::strong_count(&resized), 1);

    // Empty dir message.
    let empty_root = crate::fs::entry::FileEntry::new_dir(
        "empty",
        0,
        0,
        crate::fs::entry::GhostKind::None,
        DeleteSafety::UserData,
    );
    let mut empty_app = App::new(dir.path().to_path_buf(), empty_root);
    empty_app.open_types_modal();
    assert!(render(&empty_app, 80, 24).contains("No regular files found."));
}

#[test]
fn custom_config_rule_overrides_reason_in_info_and_preview() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("custom.cache");
    std::fs::write(&target, vec![1u8; 2048]).unwrap();
    let cfg = crate::config::parse_config(
        "[[rules]]\npattern = \"*.cache\"\nsafety = \"safe\"\nlabel = \"my temp\"\n",
    )
    .unwrap();
    let scanned = scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();
    let mut app = App::new(scanned.root_path, scanned.root);
    app.config_rules = cfg.rules;
    app.cursor_index = 0;

    app.open_item_info();
    let info_out = render(&app, 80, 24);
    assert!(
        info_out.contains("config rule: my temp"),
        "missing custom reason in info modal:\n{info_out}"
    );
    app.cancel_modal();

    app.show_preview = true;
    let preview_out = render(&app, 120, 24);
    assert!(
        preview_out.contains("config rule: my temp"),
        "missing custom reason in preview pane:\n{preview_out}"
    );
}

#[test]
fn trash_modal_navigates_restores_and_confirms_purge() {
    use crate::ui::events::handle_key_event;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let trash = dir.path().join("Trash");
    for sub in [trash.clone(), trash.join("files"), trash.join("info")] {
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let dest_dir = dir.path().join("dest");
    std::fs::create_dir_all(&dest_dir).unwrap();
    std::fs::write(trash.join("files/a.txt"), "hello").unwrap();
    std::fs::write(
        trash.join("info/a.txt.trashinfo"),
        format!(
            "[Trash Info]\nPath={}\nDeletionDate=2026-12-26T00:00:00\n",
            dest_dir.join("a.txt").display()
        ),
    )
    .unwrap();
    std::fs::write(
        trash.join("info/b.txt.trashinfo"),
        format!(
            "[Trash Info]\nPath={}\nDeletionDate=2026-12-25T00:00:00\n",
            dest_dir.join("b.txt").display()
        ),
    )
    .unwrap();
    // Colliding destination triggers [EXISTS] badge and restore error branch.
    std::fs::write(trash.join("files/c.txt"), "trashed").unwrap();
    std::fs::write(dest_dir.join("c.txt"), "live").unwrap();
    std::fs::write(
        trash.join("info/c.txt.trashinfo"),
        format!(
            "[Trash Info]\nPath={}\nDeletionDate=2026-12-24T00:00:00\n",
            dest_dir.join("c.txt").display()
        ),
    )
    .unwrap();
    let _xdg = crate::XdgGuard::set(dir.path());

    let root = crate::fs::entry::FileEntry::new_dir(
        "root",
        0,
        0,
        crate::fs::entry::GhostKind::None,
        DeleteSafety::UserData,
    );
    let mut app = App::new(dir.path().to_path_buf(), root);

    let finish_listing = |app: &mut App| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !app.poll_trash() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
    };

    // Imported snapshot refuses.
    app.imported = true;
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('U'), KeyModifiers::SHIFT),
    );
    assert_eq!(app.active_view, ActiveView::Filesystem);

    // Open live browser and render TrashModal footer chips (no status message).
    app.imported = false;
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('U'), KeyModifiers::SHIFT),
    );
    assert_eq!(app.active_view, ActiveView::TrashModal);
    let loading = render(&app, 80, 24);
    assert!(loading.contains("Loading Trash") && !loading.contains("Trash is empty"));
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE),
    );
    assert!(!app.trash_confirm_delete);
    finish_listing(&mut app);
    app.trash_incomplete = true;
    let size = app.trash_entries[0].size.take();
    assert!(render(&app, 80, 24).contains("Unknown"));
    app.trash_entries[0].size = size;
    let count = app.trash_entries.len();
    app.trash_entries.resize(16, app.trash_entries[0].clone());
    app.trash_confirm_delete = true;
    let partial = render(&app, 80, 24);
    assert!(partial.contains("Partial listing") && partial.contains("[y] Yes"));
    app.trash_entries.truncate(count);
    app.trash_confirm_delete = false;
    app.trash_incomplete = false;
    app.status_message = None;
    let out = render(&app, 80, 24);
    assert!(out.contains("Trash Restore / Browser"));
    assert!(out.contains("[ORPHAN]"));
    assert!(out.contains("[EXISTS]"));
    assert!(out.contains("[Enter/r] Restore"));

    // Move down to orphan, confirm cancel, then confirm purge.
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
    );
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE),
    );
    assert!(render(&app, 80, 24).contains("Permanently delete selected"));
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE),
    );
    assert!(!app.trash_confirm_delete);
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE),
    );
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
    );
    finish_listing(&mut app);
    assert_eq!(app.trash_entries.len(), 2);

    // Navigate to colliding entry (index 1) and verify restore error status.
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
    );
    handle_key_event(&mut app, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app
        .status_message
        .as_ref()
        .map(|(s, _)| s.as_str())
        .unwrap_or("")
        .contains("Restore failed:"));

    // Move back up, reload, purge colliding entry after breaking metadata to hit error arm.
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE),
    );
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT),
    );
    finish_listing(&mut app);
    // Restore first entry (a.txt).
    handle_key_event(&mut app, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    finish_listing(&mut app);
    assert!(dest_dir.join("a.txt").exists());
    // Trigger purge error arm on remaining entry by removing its payload before confirming.
    std::fs::remove_file(trash.join("files/c.txt")).unwrap();
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE),
    );
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
    );
    assert!(app
        .status_message
        .as_ref()
        .map(|(s, _)| s.as_str())
        .unwrap_or("")
        .contains("Delete failed:"));
    // Reload shows it as orphan now; purge it cleanly, then exercise empty restore/purge.
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('R'), KeyModifiers::SHIFT),
    );
    finish_listing(&mut app);
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE),
    );
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
    );
    finish_listing(&mut app);
    assert!(render(&app, 80, 24).contains("Trash is empty."));
    app.restore_selected_trash();
    app.purge_selected_trash();

    // Close modal.
    handle_key_event(&mut app, KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(app.active_view, ActiveView::Filesystem);
}

#[test]
fn duplicate_finder_restarts_if_reopened_before_cancel_is_polled() {
    use crate::ui::events::handle_key_event;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let mut fx = fixture();
    let app = &mut fx.app;
    for key in [KeyCode::Char('f'), KeyCode::Esc, KeyCode::Char('f')] {
        handle_key_event(app, KeyEvent::new(key, KeyModifiers::NONE));
    }
    assert_eq!(app.active_view, ActiveView::DupesModal);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while app.dupes_loading {
        app.poll_dupes();
        assert!(std::time::Instant::now() < deadline);
        std::thread::yield_now();
    }
    assert!(app.dupes_report.is_some());
}

#[test]
fn duplicate_finder_displays_sampling_and_streamed_bytes() {
    let mut fx = fixture();
    let app = &mut fx.app;
    app.active_view = ActiveView::DupesModal;
    app.dupes_loading = true;
    app.dupes_progress.candidates = 3;
    app.dupes_progress.hashed = 2;
    assert!(render(app, 80, 24).contains("Sampling files — 2 / 3"));
    app.dupes_progress.full_total = 1 << 20;
    app.dupes_progress.full_bytes = 1 << 16;
    assert!(render(app, 80, 24).contains("Verifying full files — 64.0 KiB / 1.0 MiB"));
}

#[test]
fn duplicate_finder_explains_incomplete_tree_and_hash_skips_separately() {
    let mut fx = fixture();
    let app = &mut fx.app;
    app.active_view = ActiveView::DupesModal;
    app.dupes_report = Some(crate::ops::DuplicateReport::default());
    for complete in [false, true] {
        app.root_entry_mut().is_complete = complete;
        for skipped in [0, 2] {
            app.dupes_report.as_mut().unwrap().skipped = skipped;
            let out = render(app, 80, 24);
            assert_eq!(out.contains("directory scan was incomplete"), !complete);
            assert_eq!(out.contains("skipped during hashing"), skipped > 0);
            assert!(!out.contains("0 files skipped"));
        }
    }
}

#[test]
fn dupes_modal_navigates_guards_all_copies_and_trashes() {
    use crate::ui::events::handle_key_event;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let dir = tempfile::tempdir().unwrap();
    let xdg = tempfile::tempdir().unwrap();
    let _xdg = crate::XdgGuard::set(xdg.path());
    std::fs::write(dir.path().join("d1.bin"), vec![0xab; 4096]).unwrap();
    std::fs::write(dir.path().join("d2.bin"), vec![0xab; 4096]).unwrap();
    let scanned = scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();
    let mut app = App::new(scanned.root_path, scanned.root);
    app.dupes_min_bytes = 128;

    // Imported snapshot refuses.
    app.imported = true;
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE),
    );
    assert_eq!(app.active_view, ActiveView::Filesystem);

    // Live scan opens modal, renders loading state, and delivers report.
    app.imported = false;
    // Single-flight guard rejects stacked rescan deterministically.
    app.set_dupes_in_flight_for_test(true);
    app.start_dupes_scan();
    assert!(app
        .status_message
        .as_ref()
        .map(|(s, _)| s.as_str())
        .unwrap_or("")
        .contains("already running"));
    app.set_dupes_in_flight_for_test(false);
    // Now run the live background scan and deliver its report.
    app.dupes_report = None;
    assert!(app.dupes_flat_rows().is_empty());
    app.dupes_loading = false;
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE),
    );
    assert_eq!(app.active_view, ActiveView::DupesModal);
    handle_key_event(&mut app, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app.dupes_report.is_none());
    let _ = render(&app, 80, 24);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while app.dupes_loading {
        app.poll_dupes();
        assert!(std::time::Instant::now() < deadline, "dupes scan timed out");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(!app.dupes_loading);
    if let Some(ref mut rep) = app.dupes_report {
        rep.has_btrfs_warning = true;
        rep.skipped = 1;
    }
    app.status_message = None;
    let list_out = render(&app, 80, 24);
    assert!(list_out.contains("Duplicate File Finder"));
    assert!(list_out.contains("Btrfs reflinks/snapshots"));
    assert!(list_out.contains("d1.bin"));
    assert!(list_out.contains("Partial scan"));

    // Trash with nothing selected prompts user.
    handle_key_event(&mut app, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
    assert!(app
        .status_message
        .as_ref()
        .map(|(s, _)| s.as_str())
        .unwrap_or("")
        .contains("Select duplicate copies"));

    // Select both copies to hit all-copies confirmation guard, cancel with 'n'.
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE),
    );
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
    );
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE),
    );
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE),
    );
    assert!(app.dupes_confirm_all);
    assert!(render(&app, 80, 24).contains("Delete ALL copies"));
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE),
    );
    assert!(!app.dupes_confirm_all);

    // Move up, press 'a' to select extra copies only, trash cleanly.
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE),
    );
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE),
    );
    let old_report = app.dupes_report.clone().unwrap();
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('w'), KeyModifiers::NONE),
    );
    assert!(dir.path().join("d1.bin").exists());
    assert!(!dir.path().join("d2.bin").exists());
    assert_eq!(app.root_entry.children.len(), 1);
    assert!(render(&app, 80, 24).contains("No duplicate files found."));

    // Exercise confirm-all 'y' path directly with a fresh synthetic single-copy group.
    app.dupes_report = Some(crate::ops::DuplicateReport {
        groups: vec![crate::ops::DuplicateGroup {
            size: 16,
            digest: [0u8; 32],
            files: vec![crate::ops::DuplicateFile {
                path: dir.path().join("missing.bin"),
                stamp: None,
                size: 16,
                reclaimable: 0,
                dev: 0,
                ino: 0,
                selected: true,
            }],
        }],
        ..Default::default()
    });
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE),
    );
    assert!(app.dupes_confirm_all);
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
    );
    assert!(!app.dupes_confirm_all);

    assert!(app.dupes_report.is_none());
    // Reject the old report before the missing file can trigger an ordinary move failure.
    app.dupes_report = Some(old_report);
    app.root_entry_mut().is_complete = false;
    app.dupes_trash_selected(false);
    assert!(app.dupes_report.is_none());
    assert_eq!(
        app.current_status(),
        Some("Duplicate files changed. Press r to rescan before moving copies")
    );
    // Restart scan via 'r' then close via Esc.
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE),
    );
    handle_key_event(&mut app, KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert_eq!(app.active_view, ActiveView::Filesystem);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while app.dupes_loading {
        app.poll_dupes();
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(!app.dupes_loading && app.dupes_report.is_none());
}

#[test]
fn ghost_inspector_hogs_tab_renders_empty_populated_and_navigation() {
    use crate::ui::events::handle_key_event;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    let mut fx = fixture();
    let app = &mut fx.app;
    app.active_view = ActiveView::GhostInspector;
    app.ghost_tab_index = 2;
    app.ghost_cursor_index = 0;
    assert!(render(app, 100, 24).contains("No Linux hidden-hog data"));
    let (tx, rx) = crossbeam_channel::bounded(1);
    app.hogs_rx = Some(rx);
    handle_key_event(app, KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));
    assert!(!app.poll_hogs());
    assert!(render(app, 100, 24).contains("Inspecting system hogs"));
    drop(tx);
    assert!(app.poll_hogs());
    let (tx, rx) = crossbeam_channel::bounded(1);
    app.hogs_rx = Some(rx);
    tx.send(vec![
        crate::ghost::HiddenHogEntry {
            source: "Podman",
            status: "not installed".to_string(),
            size_bytes: None,
            reclaimable_bytes: None,
            details: "absent".to_string(),
        },
        crate::ghost::HiddenHogEntry {
            source: "Pacman / AUR",
            status: "read-only".to_string(),
            size_bytes: Some(8 * 1024 * 1024),
            reclaimable_bytes: Some(2 * 1024 * 1024),
            details: "cache \u{1b}[31mevil".to_string(),
        },
    ])
    .unwrap();
    assert!(app.poll_hogs());
    let out = render(app, 100, 24);
    assert!(out.contains("System Hogs"));
    assert!(out.contains("Pacman / AUR"));
    assert!(out.contains("Read-only"));
    assert!(!out.contains('\u{1b}'));

    // Tab 2 cursor down & end.
    handle_key_event(app, KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(app.ghost_cursor_index, 1);
    handle_key_event(app, KeyEvent::new(KeyCode::End, KeyModifiers::NONE));
    assert_eq!(app.ghost_cursor_index, 1);
    let _ = render(app, 80, 24);
}

#[test]
fn mouse_hit_testing_scroll_single_and_double_click() {
    use crate::ui::events::{handle_mouse_event, hit_test_table_row};
    use crossterm::event::{KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("folder");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(sub.join("inside.txt"), vec![1u8; 16384]).unwrap();
    std::fs::write(dir.path().join("file.txt"), vec![2u8; 1024]).unwrap();
    let scanned = scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();
    let mut app = App::new(scanned.root_path, scanned.root);

    // Render populates tracked data-row Rect.
    let _ = render(&app, 80, 24);
    let rect = app.last_table_rect.get();
    assert!(rect.height > 0);
    assert_eq!((rect.x, rect.width), (1, 78));
    assert_eq!(hit_test_table_row(rect, 0, 2, rect.x, rect.y), Some(0));
    assert_eq!(hit_test_table_row(rect, 0, 2, rect.x, rect.y + 1), Some(1));
    assert_eq!(hit_test_table_row(rect, 0, 2, rect.x, rect.y + 5), None);
    assert_eq!(
        hit_test_table_row(rect, 0, 2, rect.x + rect.width, rect.y),
        None
    );
    assert_eq!(hit_test_table_row(rect, 0, 2, rect.x, rect.y - 1), None);

    let ev = |kind, column, row| MouseEvent {
        kind,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    };

    app.active_view = ActiveView::ConfirmModal;
    assert!(!handle_mouse_event(
        &mut app,
        ev(MouseEventKind::ScrollDown, rect.x, rect.y)
    ));
    assert_eq!(app.cursor_index, 0);
    app.active_view = ActiveView::Filesystem;
    // Wheel scrolls cursor down/up safely.
    assert!(handle_mouse_event(
        &mut app,
        ev(MouseEventKind::ScrollDown, rect.x, rect.y)
    ));
    assert_eq!(app.cursor_index, 1);
    assert!(handle_mouse_event(
        &mut app,
        ev(MouseEventKind::ScrollUp, rect.x, rect.y)
    ));
    assert_eq!(app.cursor_index, 0);

    // Short borderless tables use the full width. A too-small terminal
    // clears old targets, even though no filesystem view is drawn.
    let _ = render(&app, 80, 6);
    assert_eq!(app.last_table_rect.get().width, 80);
    let _ = render(&app, 8, 2);
    assert_eq!(app.last_table_rect.get(), Rect::default());
    let _ = render(&app, 80, 24);

    // Outside click and right-click are ignored (never destructive).
    for col in [0, 79] {
        for _ in 0..2 {
            assert!(!handle_mouse_event(
                &mut app,
                ev(MouseEventKind::Down(MouseButton::Left), col, rect.y)
            ));
        }
    }
    assert!(app.path_stack.is_empty());
    assert!(!handle_mouse_event(
        &mut app,
        ev(MouseEventKind::Down(MouseButton::Left), rect.x, rect.y + 9)
    ));
    assert!(!handle_mouse_event(
        &mut app,
        ev(MouseEventKind::Down(MouseButton::Right), rect.x, rect.y)
    ));

    // Single-click selects row 1 (never deletes), then double-click enters row 0 ("folder").
    assert!(handle_mouse_event(
        &mut app,
        ev(MouseEventKind::Down(MouseButton::Left), rect.x, rect.y + 1)
    ));
    assert_eq!(app.cursor_index, 1);
    assert!(dir.path().join("file.txt").exists());
    assert!(handle_mouse_event(
        &mut app,
        ev(MouseEventKind::Down(MouseButton::Left), rect.x, rect.y)
    ));
    assert_eq!(app.cursor_index, 0);
    assert!(!handle_mouse_event(
        &mut app,
        ev(MouseEventKind::Moved, rect.x + 1, rect.y)
    ));
    assert!(handle_mouse_event(
        &mut app,
        ev(MouseEventKind::Down(MouseButton::Left), rect.x + 1, rect.y)
    ));
    assert_eq!(app.path_stack.len(), 1);
}

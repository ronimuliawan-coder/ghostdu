//! Run explicitly with `cargo test --test mount_boundaries -- --ignored` on Linux
//! with unshare, mount, and user namespaces available. All mounts live in a child namespace.
use ghostdu::fs::scanner::{scan_directory_with_options, ScannerOptions};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

#[test]
#[ignore = "requires Linux user/mount namespaces and mount/unshare utilities"]
fn bind_mount_boundaries_and_ancestor_cycles() {
    const SUBCASE_ENV: &str = "GHOSTDU_MOUNT_SUBCASE";
    const FIXTURE_ENV: &str = "GHOSTDU_MOUNT_FIXTURE";
    if let (Some(subcase), Some(fixture_dir)) = (
        std::env::var(SUBCASE_ENV).ok(),
        std::env::var_os(FIXTURE_ENV).map(std::path::PathBuf::from),
    ) {
        if std::env::var_os("GHOSTDU_MOUNT_TEST_CHILD").is_some()
            && std::env::args().any(|arg| arg == "--exact")
            && fixture_dir.join("mount-subcase-token").is_file()
        {
            run_mount_trash_subcase(&subcase, &fixture_dir);
            return;
        }
    }
    if std::env::var_os("GHOSTDU_MOUNT_TEST_CHILD").is_none() {
        let output = Command::new("timeout")
            .args(["30s", "unshare", "--user", "--map-root-user", "--mount"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "bind_mount_boundaries_and_ancestor_cycles",
                "--nocapture",
            ])
            .env("GHOSTDU_MOUNT_TEST_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    assert!(Command::new("mount")
        .args(["--make-rprivate", "/"])
        .status()
        .unwrap()
        .success());
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("scan");
    let external = fixture.path().join("external");
    let bind = root.join("same device mount");
    let ancestor = root.join("ancestor");
    let other_device = root.join("other-device");
    for path in [&external, &bind, &ancestor, &other_device] {
        fs::create_dir_all(path).unwrap();
    }
    fs::write(root.join("local"), b"1234567").unwrap();
    fs::write(external.join("bound"), b"12345").unwrap();
    assert!(Command::new("mount")
        .arg("--bind")
        .arg(&external)
        .arg(&bind)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("mount")
        .arg("--bind")
        .arg(&root)
        .arg(&ancestor)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("mount")
        .args(["-t", "tmpfs", "tmpfs"])
        .arg(&other_device)
        .status()
        .unwrap()
        .success());
    fs::write(other_device.join("separate"), b"123456789").unwrap();
    assert_eq!(
        fs::metadata(&root).unwrap().dev(),
        fs::metadata(&bind).unwrap().dev()
    );
    assert_ne!(
        fs::metadata(&root).unwrap().dev(),
        fs::metadata(&other_device).unwrap().dev()
    );

    for cross_mounts in [false, true] {
        let tree = scan_directory_with_options(
            &root,
            None,
            Arc::new(AtomicBool::new(false)),
            ScannerOptions {
                cross_mounts,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(tree.root.size, if cross_mounts { 21 } else { 7 });
        assert!(
            !tree.root.is_complete,
            "skipped or aliased mounts leave the root partial"
        );
        for mount in [&bind, &other_device] {
            let mount_name = mount.file_name().unwrap();
            let entry = tree
                .root
                .children
                .iter()
                .find(|entry| entry.name.as_os_str() == mount_name)
                .unwrap();
            assert_eq!(entry.children.len(), usize::from(cross_mounts));
            assert_eq!(
                entry.is_complete, cross_mounts,
                "a mount boundary is truncation unless cross_mounts scans it"
            );
        }
        let cycle = tree
            .root
            .children
            .iter()
            .find(|entry| entry.name == "ancestor")
            .unwrap();
        assert!(cycle.children.is_empty());
        assert!(!cycle.is_complete, "an inode alias is not descended");
    }
    // Failure reconciliation and in-place refresh must keep the original scan's mount exclusions.
    for target in [&bind, &ancestor, &other_device] {
        let tree = scan_directory_with_options(
            &root,
            None,
            Arc::new(AtomicBool::new(false)),
            ScannerOptions::default(),
        )
        .unwrap();
        let mut app = ghostdu::ui::App::new(tree.root_path, tree.root);
        let target_name = target.file_name().unwrap().to_string_lossy().into_owned();
        app.search_query = target_name.clone();
        app.prompt_permanent_delete();
        app.execute_pending_action();
        assert!(app.current_status().unwrap().contains("1 failed"));
        assert_eq!(app.root_entry.size, 7);
        assert!(app
            .root_entry
            .children
            .iter()
            .find(|entry| entry.name.as_str() == target_name)
            .unwrap()
            .children
            .is_empty());

        // Pressing `r` inside a skipped mount placeholder must stay blocked without --cross-mounts.
        assert!(app.navigate_to_path(target));
        app.refresh_all();
        assert_eq!(app.root_entry.size, 7);
        assert!(app.current_dir_entry().children.is_empty());
        assert!(!app.current_dir_entry().is_complete);
    }

    // With --cross-mounts enabled, in-place refresh inside mount subtrees scans normally.
    for target in [&bind, &other_device] {
        let opts = ScannerOptions {
            cross_mounts: true,
            ..Default::default()
        };
        let tree = scan_directory_with_options(
            &root,
            None,
            Arc::new(AtomicBool::new(false)),
            opts.clone(),
        )
        .unwrap();
        let mut app = ghostdu::ui::App::new(tree.root_path, tree.root);
        app.scan_options = opts;
        assert!(app.navigate_to_path(target));
        app.refresh_all();
        assert_eq!(app.root_entry.size, 21);
        assert_eq!(app.current_dir_entry().children.len(), 1);
        assert!(app.current_dir_entry().is_complete);
    }

    // Redirecting the opening root to a same-device bind mount after scan fails
    // restricted subtree refreshes instead of entering the replacement mount.
    let orig_root = fixture.path().join("orig-scan");
    let orig_sub = orig_root.join("sub");
    fs::create_dir_all(&orig_sub).unwrap();
    fs::write(orig_sub.join("orig"), b"abc").unwrap();
    let redirect_src = fixture.path().join("redirect-src");
    fs::create_dir_all(redirect_src.join("sub")).unwrap();
    fs::write(redirect_src.join("sub/replaced"), b"1234567890").unwrap();
    let replacement = fixture.path().join("replacement-mnt");
    fs::create_dir_all(&replacement).unwrap();
    assert!(Command::new("mount")
        .arg("--bind")
        .arg(&redirect_src)
        .arg(&replacement)
        .status()
        .unwrap()
        .success());
    let orig_tree = scan_directory_with_options(
        &orig_root,
        None,
        Arc::new(AtomicBool::new(false)),
        ScannerOptions::default(),
    )
    .unwrap();
    let mut redirect_app = ghostdu::ui::App::new(orig_tree.root_path, orig_tree.root);
    assert!(redirect_app.navigate_to_path(&orig_sub));
    fs::remove_dir_all(&orig_root).unwrap();
    std::os::unix::fs::symlink(&replacement, &orig_root).unwrap();
    redirect_app.refresh_all();
    assert_eq!(redirect_app.root_entry.size, 3);
    assert!(redirect_app
        .current_dir_entry()
        .children
        .iter()
        .all(|entry| entry.name == "orig"));
    assert!(Command::new("umount")
        .arg(&replacement)
        .status()
        .unwrap()
        .success());
    // Removal must reject both mount points and ancestors containing mounted data.
    for target in [&root, &bind, &ancestor, &other_device] {
        let trash_result = ghostdu::ops::move_to_trash(&[target]);
        assert!(trash_result.succeeded.is_empty());
        assert_eq!(trash_result.failed.len(), 1);
        let result = ghostdu::ops::permanently_delete(&[target]);
        assert!(result.succeeded.is_empty());
        assert_eq!(result.failed.len(), 1);
        assert_eq!(fs::read(root.join("local")).unwrap(), b"1234567");
        assert_eq!(fs::read(external.join("bound")).unwrap(), b"12345");
        assert_eq!(
            fs::read(other_device.join("separate")).unwrap(),
            b"123456789"
        );
    }
    // Each trash scenario below inherits the active user/mount namespace in a
    // dedicated subprocess receiving its `HOME` and `XDG_DATA_HOME` via
    // `Command::env`, avoiding runtime `std::env::set_var` mutations.
    let invalid_xdg = fixture.path().join("invalid-xdg");
    fs::create_dir(&invalid_xdg).unwrap();
    fs::write(invalid_xdg.join("Trash"), "not a directory").unwrap();
    let synthetic_home = other_device.join("home");
    fs::create_dir(&synthetic_home).unwrap();
    let same_mount_xdg = other_device.join("invalid-data");
    fs::create_dir(&same_mount_xdg).unwrap();
    fs::write(same_mount_xdg.join("Trash"), "not a directory").unwrap();
    let batch_data = fixture.path().join("batch-data");
    fs::write(fixture.path().join("mount-subcase-token"), "active").unwrap();

    for (subcase, xdg_home) in [
        ("1", &invalid_xdg),
        ("2", &same_mount_xdg),
        ("3", &batch_data),
    ] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "bind_mount_boundaries_and_ancestor_cycles",
                "--nocapture",
            ])
            .env("GHOSTDU_MOUNT_TEST_CHILD", "1")
            .env(SUBCASE_ENV, subcase)
            .env(FIXTURE_ENV, fixture.path())
            .env("HOME", &synthetic_home)
            .env("XDG_DATA_HOME", xdg_home)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "mount trash subcase {subcase} failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // Audit H2 regression: a bind alias of /etc must be undeletable — the alias
    // root itself (NO_XDEV) and, under cross_mounts scans, everything beneath
    // it (mountinfo fs-root guardrail). The bind is remounted read-only so a
    // guard regression cannot unlink the real /etc/hosts before the assertion
    // fails (Qodo round 6); the source mount stays writable.
    let etc_alias = root.join("etc-alias");
    fs::create_dir_all(&etc_alias).unwrap();
    assert!(Command::new("mount")
        .arg("--bind")
        .arg("/etc")
        .arg(&etc_alias)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("mount")
        .args(["-o", "remount,bind,ro"])
        .arg(&etc_alias)
        .status()
        .unwrap()
        .success());
    assert!(
        etc_alias.join("hosts").exists(),
        "bind of /etc must expose hosts"
    );
    let alias_tree = scan_directory_with_options(
        &root,
        None,
        Arc::new(AtomicBool::new(false)),
        ScannerOptions {
            cross_mounts: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(alias_tree
        .root
        .children
        .iter()
        .any(|entry| entry.name == "etc-alias"));
    let result = ghostdu::ops::permanently_delete(&[etc_alias.join("hosts")]);
    // Unmount before asserting so a failed assertion cannot leave the alias
    // mounted and cleanup always runs.
    assert!(
        Command::new("umount")
            .arg(&etc_alias)
            .status()
            .unwrap()
            .success(),
        "etc-alias mount must unmount"
    );
    assert!(result.succeeded.is_empty(), "{:?}", result.succeeded);
    assert_eq!(result.failed.len(), 1);
    assert!(
        result.failed[0].1.contains("bind mount") || result.failed[0].1.contains("alias"),
        "unexpected failure message: {}",
        result.failed[0].1
    );
    assert!(Path::new("/etc/hosts").exists(), "/etc/hosts must survive");

    // Sibling bind aliases pointing at the same target must deterministically
    // attach children and safety classification to canonical earliest path.
    let alias_a = root.join("a_alias").join("target");
    let alias_z = root.join("z_alias").join("node_modules");
    fs::create_dir_all(&alias_a).unwrap();
    fs::create_dir_all(&alias_z).unwrap();
    for m in [&alias_a, &alias_z] {
        assert!(Command::new("mount")
            .arg("--bind")
            .arg(&external)
            .arg(m)
            .status()
            .unwrap()
            .success());
    }
    let first_alias = scan_directory_with_options(
        &root,
        None,
        Arc::new(AtomicBool::new(false)),
        ScannerOptions {
            cross_mounts: true,
            ..Default::default()
        },
    )
    .unwrap();
    for _ in 0..8 {
        let again = scan_directory_with_options(
            &root,
            None,
            Arc::new(AtomicBool::new(false)),
            ScannerOptions {
                cross_mounts: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(again.root.safe_items, first_alias.root.safe_items);
        assert_eq!(
            again.root.safe_reclaimable,
            first_alias.root.safe_reclaimable
        );
        assert_eq!(again.root.size, first_alias.root.size);
        let a_dir = again
            .root
            .children
            .iter()
            .find(|c| c.name == "a_alias")
            .unwrap();
        let z_dir = again
            .root
            .children
            .iter()
            .find(|c| c.name == "z_alias")
            .unwrap();
        assert_eq!(a_dir.children[0].children.len(), 1);
        assert!(z_dir.children[0].children.is_empty());
        assert!(!z_dir.children[0].is_complete);
    }
    for m in [&alias_a, &alias_z] {
        assert!(Command::new("umount").arg(m).status().unwrap().success());
    }

    // TempDir cleanup must happen after unmounting the synthetic filesystems.
    for mount in [&ancestor, &bind, &other_device] {
        assert!(Command::new("umount")
            .arg(mount)
            .status()
            .unwrap()
            .success());
    }
}

fn run_mount_trash_subcase(subcase: &str, fixture_dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let root = fixture_dir.join("scan");
    let other_device = root.join("other-device");
    let trash_source = other_device.join("trash-file");
    let shared_trash = other_device.join(".Trash");
    match subcase {
        "1" => {
            let same_mount_source = fixture_dir.join("same-mount-source");
            fs::write(&same_mount_source, "preserve").unwrap();
            let result = ghostdu::ops::move_to_trash(&[&same_mount_source]);
            assert!(result.succeeded.is_empty());
            assert_eq!(
                result.failed[0].1,
                std::io::Error::from_raw_os_error(libc::ENOTDIR).to_string()
            );
            assert_eq!(fs::read_to_string(&same_mount_source).unwrap(), "preserve");

            // Trashing a normal file on another volume uses that volume's private trash.
            fs::write(&trash_source, "restore me").unwrap();
            let result = ghostdu::ops::move_to_trash(&[&trash_source]);
            assert!(result.failed.is_empty(), "{:?}", result.failed);
            assert_eq!(result.succeeded.len(), 1);
            assert!(!trash_source.exists());
            let private_trash = fs::read_dir(&other_device)
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|path| {
                    path.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with(".Trash-")
                })
                .unwrap();
            let stored = fs::read_dir(private_trash.join("files"))
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            assert_eq!(fs::read_to_string(stored).unwrap(), "restore me");
            let metadata = fs::read_dir(private_trash.join("info"))
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            assert!(fs::read_to_string(metadata)
                .unwrap()
                .contains("Path=trash-file\n"));

            // Also support the FreeDesktop sticky shared .Trash/<uid> layout.
            fs::create_dir(&shared_trash).unwrap();
            fs::set_permissions(&shared_trash, fs::Permissions::from_mode(0o1777)).unwrap();
            fs::write(&trash_source, "shared location").unwrap();
            let result = ghostdu::ops::move_to_trash(&[&trash_source]);
            assert!(result.failed.is_empty(), "{:?}", result.failed);
            let user_trash = fs::read_dir(&shared_trash)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let stored = fs::read_dir(user_trash.join("files"))
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            assert_eq!(fs::read_to_string(stored).unwrap(), "shared location");
        }
        "2" => {
            // A broken XDG trash on the source mount must not redirect into the volume trash.
            fs::write(&trash_source, "must stay").unwrap();
            let result = ghostdu::ops::move_to_trash(&[&trash_source]);
            assert!(result.succeeded.is_empty());
            assert_eq!(
                result.failed[0].1,
                std::io::Error::from_raw_os_error(libc::ENOTDIR).to_string()
            );
            assert_eq!(fs::read_to_string(&trash_source).unwrap(), "must stay");
        }
        "3" => {
            // One batch alternates source mounts: each uses its own cached destination.
            let batch_data = fixture_dir.join("batch-data");
            let user_trash = fs::read_dir(&shared_trash)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let mut batch = Vec::new();
            for index in 0..3 {
                for directory in [&root, &other_device] {
                    let path = directory.join(format!("batch-{index}"));
                    fs::write(&path, "batch payload").unwrap();
                    batch.push(path);
                }
            }
            let result = ghostdu::ops::move_to_trash(&batch);
            assert!(result.failed.is_empty(), "{:?}", result.failed);
            assert_eq!(result.succeeded.len(), 6);
            assert_eq!(
                fs::read_dir(batch_data.join("Trash/files"))
                    .unwrap()
                    .count(),
                3
            );
            assert_eq!(fs::read_dir(user_trash.join("files")).unwrap().count(), 4);
        }
        other => panic!("unexpected mount trash subcase: {other}"),
    }
}

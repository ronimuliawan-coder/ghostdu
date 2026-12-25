use std::collections::HashMap;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_WALK_ENTRIES: usize = 20_000;
const MAX_CMD_OUTPUT_BYTES: usize = 64 * 1024;
const CMD_TIMEOUT: Duration = Duration::from_secs(2);
const PACMAN_KEEP_VERSIONS: usize = 2;

/// Read-only disk-usage summary for one Linux-native "hidden hog" source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenHogEntry {
    pub source: &'static str,
    pub status: String,
    pub size_bytes: Option<u64>,
    pub reclaimable_bytes: Option<u64>,
    pub details: String,
}

/// Scans Podman, Pacman/AUR caches, systemd journal, and Flatpak storage lazily
/// on demand (never invoked during `App::new` or default directory scans).
/// Strictly read-only: never invokes `sudo` or prunes anything.
pub fn scan_linux_hidden_hogs() -> Vec<HiddenHogEntry> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let data_home = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from);
    let cache_home = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from);
    scan_linux_hidden_hogs_with_env(
        home.as_deref(),
        runtime_dir.as_deref(),
        data_home.as_deref(),
        cache_home.as_deref(),
        Path::new("/var/cache/pacman/pkg"),
        Path::new("/var/lib/flatpak"),
        "journalctl",
    )
}

fn scan_linux_hidden_hogs_with_env(
    home: Option<&Path>,
    runtime_dir: Option<&Path>,
    data_home: Option<&Path>,
    cache_home: Option<&Path>,
    pacman_dir: &Path,
    flatpak_sys_dir: &Path,
    journal_bin: &str,
) -> Vec<HiddenHogEntry> {
    let resolved_data = data_home
        .map(PathBuf::from)
        .or_else(|| home.map(|h| h.join(".local/share")));
    let resolved_cache = cache_home
        .map(PathBuf::from)
        .or_else(|| home.map(|h| h.join(".cache")));

    let podman_sock = runtime_dir
        .map(|d| d.join("podman/podman.sock"))
        .unwrap_or_else(|| {
            let uid = unsafe { libc::geteuid() };
            PathBuf::from(format!("/run/user/{uid}/podman/podman.sock"))
        });
    let podman_storage = resolved_data
        .as_ref()
        .map(|d| d.join("containers/storage"))
        .unwrap_or_else(|| PathBuf::from("/nonexistent/containers/storage"));
    let mut entries = vec![inspect_podman(&podman_sock, &podman_storage)];

    let yay_dir = resolved_cache
        .as_ref()
        .map(|d| d.join("yay"))
        .unwrap_or_else(|| PathBuf::from("/nonexistent/yay"));
    let paru_dir = resolved_cache
        .as_ref()
        .map(|d| d.join("paru"))
        .unwrap_or_else(|| PathBuf::from("/nonexistent/paru"));
    entries.push(inspect_pacman_and_aur(pacman_dir, &yay_dir, &paru_dir));

    entries.push(inspect_systemd_journal(journal_bin));

    let flatpak_user = resolved_data
        .as_ref()
        .map(|d| d.join("flatpak"))
        .unwrap_or_else(|| PathBuf::from("/nonexistent/flatpak"));
    let flatpak_var_app = home
        .map(|h| h.join(".var/app"))
        .unwrap_or_else(|| PathBuf::from("/nonexistent/var/app"));
    entries.push(inspect_flatpak(
        &flatpak_user,
        flatpak_sys_dir,
        &flatpak_var_app,
    ));
    entries
}

/// Bounded recursive directory byte walk using `symlink_metadata` (never follows
/// symlinks). Returns `(total_bytes, truncated)`.
pub(crate) fn bounded_dir_size(root: &Path, limit: usize) -> Option<(u64, bool)> {
    let meta = std::fs::symlink_metadata(root).ok()?;
    if !meta.is_dir() {
        return None;
    }
    let mut total = 0u64;
    let mut seen = 0usize;
    let mut truncated = false;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for item in rd.flatten() {
            seen += 1;
            if seen > limit {
                truncated = true;
                return Some((total, truncated));
            }
            let Ok(m) = std::fs::symlink_metadata(item.path()) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() {
                stack.push(item.path());
            } else if m.is_file() {
                total = total.saturating_add(m.blocks().saturating_mul(512));
            }
        }
    }
    Some((total, truncated))
}

/// Inspects rootless Podman socket and container storage directory (read-only).
pub fn inspect_podman(socket_path: &Path, storage_dir: &Path) -> HiddenHogEntry {
    let has_socket = std::fs::symlink_metadata(socket_path).is_ok();
    let storage = bounded_dir_size(storage_dir, MAX_WALK_ENTRIES);
    if !has_socket && storage.is_none() {
        return HiddenHogEntry {
            source: "Podman",
            status: "not installed".to_string(),
            size_bytes: None,
            reclaimable_bytes: None,
            details: "No rootless socket or container storage found".to_string(),
        };
    }
    let (size_bytes, truncated) = match storage {
        Some((b, t)) => (Some(b), t),
        None => (Some(0), false),
    };
    let sock_note = if has_socket {
        "socket present"
    } else {
        "socket inactive"
    };
    let cap_note = if truncated { " (capped)" } else { "" };
    HiddenHogEntry {
        source: "Podman",
        status: "read-only".to_string(),
        size_bytes,
        reclaimable_bytes: None,
        details: format!("{sock_note}; storage dir{cap_note} (use `podman system df`)"),
    }
}

/// Strips `-<ver>-<rel>-<arch>.pkg.tar.*` from an Arch package filename to
/// group versions of the same package stem for reclaimable cache estimation.
pub fn parse_pacman_pkg_stem(file_name: &str) -> Option<&str> {
    let pkg_idx = file_name.find(".pkg.tar")?;
    let base = &file_name[..pkg_idx];
    let mut parts = base.rsplitn(4, '-');
    let _arch = parts.next()?;
    let _pkgrel = parts.next()?;
    let _pkgver = parts.next()?;
    let name = parts.next()?;
    (!name.is_empty()).then_some(name)
}

/// Sums Pacman package cache and AUR helper caches (`yay`, `paru`) and
/// estimates reclaimable bytes if keeping the newest 2 versions per package.
pub fn inspect_pacman_and_aur(
    pacman_dir: &Path,
    yay_dir: &Path,
    paru_dir: &Path,
) -> HiddenHogEntry {
    let mut total = 0u64;
    let mut reclaimable = 0u64;
    let mut found_any = false;
    let mut notes = Vec::new();

    if let Ok(rd) = std::fs::read_dir(pacman_dir) {
        found_any = true;
        let mut by_pkg: HashMap<String, Vec<(std::time::SystemTime, u64)>> = HashMap::new();
        let mut pac_total = 0u64;
        for entry in rd.flatten() {
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let bytes = meta.blocks().saturating_mul(512);
            pac_total = pac_total.saturating_add(bytes);
            if let Some(stem) = entry.file_name().to_str().and_then(parse_pacman_pkg_stem) {
                let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                by_pkg
                    .entry(stem.to_string())
                    .or_default()
                    .push((mtime, bytes));
            }
        }
        for mut versions in by_pkg.into_values() {
            if versions.len() > PACMAN_KEEP_VERSIONS {
                versions.sort_by_key(|a| std::cmp::Reverse(a.0));
                for (_, bytes) in versions.into_iter().skip(PACMAN_KEEP_VERSIONS) {
                    reclaimable = reclaimable.saturating_add(bytes);
                }
            }
        }
        total = total.saturating_add(pac_total);
        notes.push("pacman".to_string());
    }

    for (label, dir) in [("yay", yay_dir), ("paru", paru_dir)] {
        if let Some((bytes, _)) = bounded_dir_size(dir, MAX_WALK_ENTRIES) {
            found_any = true;
            total = total.saturating_add(bytes);
            notes.push(label.to_string());
        }
    }

    if !found_any {
        return HiddenHogEntry {
            source: "Pacman / AUR",
            status: "not installed".to_string(),
            size_bytes: None,
            reclaimable_bytes: None,
            details: "No pacman/yay/paru cache directories found".to_string(),
        };
    }

    HiddenHogEntry {
        source: "Pacman / AUR",
        status: "read-only".to_string(),
        size_bytes: Some(total),
        reclaimable_bytes: Some(reclaimable),
        details: format!(
            "Caches: {} (reclaimable estimates keeping {PACMAN_KEEP_VERSIONS} versions)",
            notes.join(", ")
        ),
    }
}

/// Parses `journalctl --disk-usage` output into bytes (e.g., `"1.2G"`, `"512.0 MiB"`).
pub fn parse_journal_disk_usage(output: &str) -> Option<u64> {
    let after = output
        .find("take up ")
        .map(|i| &output[i + "take up ".len()..])
        .unwrap_or(output);
    let mut chars = after.trim_start().char_indices().peekable();
    let mut num_end = 0usize;
    while let Some(&(idx, ch)) = chars.peek() {
        if ch.is_ascii_digit() || ch == '.' {
            num_end = idx + ch.len_utf8();
            chars.next();
        } else {
            break;
        }
    }
    if num_end == 0 {
        return None;
    }
    let val: f64 = after.trim_start()[..num_end].parse().ok()?;
    let unit = after.trim_start()[num_end..]
        .split_whitespace()
        .next()
        .unwrap_or("B");
    let mult: f64 = match unit.trim_end_matches('.') {
        "B" => 1.0,
        "K" | "KiB" => 1024.0,
        "M" | "MiB" => 1024.0 * 1024.0,
        "G" | "GiB" => 1024.0 * 1024.0 * 1024.0,
        "T" | "TiB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    let scaled = val * mult;
    if !scaled.is_finite() || scaled < 0.0 {
        return None;
    }
    Some(scaled.round().min(u64::MAX as f64) as u64)
}

/// Runs a short-lived read-only command with a wall-clock timeout and bounded
/// stdout capture (`MAX_CMD_OUTPUT_BYTES`), killing and reaping on timeout.
pub(crate) fn run_command_bounded(
    bin: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> Result<String, &'static str> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "not installed")?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(15));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("timed out");
            }
        }
    }
    let mut buf = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let _ = stdout.take(max_bytes as u64).read_to_end(&mut buf);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Queries `journalctl --disk-usage` with a strict 2 s deadline and 64 KiB cap.
pub fn inspect_systemd_journal(bin: &str) -> HiddenHogEntry {
    match run_command_bounded(bin, &["--disk-usage"], CMD_TIMEOUT, MAX_CMD_OUTPUT_BYTES) {
        Ok(out) => match parse_journal_disk_usage(&out) {
            Some(bytes) => HiddenHogEntry {
                source: "systemd journal",
                status: "read-only".to_string(),
                size_bytes: Some(bytes),
                reclaimable_bytes: None,
                details: out.lines().next().unwrap_or("").trim().to_string(),
            },
            None => HiddenHogEntry {
                source: "systemd journal",
                status: "unavailable".to_string(),
                size_bytes: None,
                reclaimable_bytes: None,
                details: "Could not parse journalctl --disk-usage output".to_string(),
            },
        },
        Err(reason) => HiddenHogEntry {
            source: "systemd journal",
            status: reason.to_string(),
            size_bytes: None,
            reclaimable_bytes: None,
            details: format!("journalctl {reason}"),
        },
    }
}

/// Inspects user/system Flatpak repositories and `~/.var/app/*/cache` folders.
pub fn inspect_flatpak(user_dir: &Path, system_dir: &Path, var_app_dir: &Path) -> HiddenHogEntry {
    let mut total = 0u64;
    let mut cache_bytes = 0u64;
    let mut found_any = false;
    let mut truncated = false;

    for dir in [user_dir, system_dir] {
        if let Some((b, t)) = bounded_dir_size(dir, MAX_WALK_ENTRIES) {
            found_any = true;
            total = total.saturating_add(b);
            truncated |= t;
        }
    }

    let mut app_count = 0usize;
    if let Ok(rd) = std::fs::read_dir(var_app_dir) {
        found_any = true;
        for entry in rd.flatten() {
            let cache_dir = entry.path().join("cache");
            if let Some((b, t)) = bounded_dir_size(&cache_dir, MAX_WALK_ENTRIES) {
                app_count += 1;
                cache_bytes = cache_bytes.saturating_add(b);
                total = total.saturating_add(b);
                truncated |= t;
            }
        }
    }

    if !found_any {
        return HiddenHogEntry {
            source: "Flatpak",
            status: "not installed".to_string(),
            size_bytes: None,
            reclaimable_bytes: None,
            details: "No Flatpak data or ~/.var/app directories found".to_string(),
        };
    }

    let cap_note = if truncated { " (capped)" } else { "" };
    HiddenHogEntry {
        source: "Flatpak",
        status: "read-only".to_string(),
        size_bytes: Some(total),
        reclaimable_bytes: Some(cache_bytes),
        details: format!("{app_count} app cache(s) in ~/.var/app{cap_note}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsers_cover_pacman_stems_and_journal_units() {
        assert_eq!(
            parse_pacman_pkg_stem("linux-6.12.1.arch1-1-x86_64.pkg.tar.zst"),
            Some("linux")
        );
        assert_eq!(
            parse_pacman_pkg_stem("foo-bar-1.0-2-any.pkg.tar.xz"),
            Some("foo-bar")
        );
        assert_eq!(parse_pacman_pkg_stem("README.txt"), None);
        assert_eq!(parse_pacman_pkg_stem("-1.0-1-any.pkg.tar.zst"), None);

        assert_eq!(
            parse_journal_disk_usage(
                "Archived and active journals take up 1.5G in the file system.\n"
            ),
            Some((1.5 * 1024.0 * 1024.0 * 1024.0) as u64)
        );
        assert_eq!(
            parse_journal_disk_usage("512.0 MiB"),
            Some(512 * 1024 * 1024)
        );
        assert_eq!(parse_journal_disk_usage("2.0 KiB"), Some(2048));
        assert_eq!(parse_journal_disk_usage("100 B"), Some(100));
        assert_eq!(parse_journal_disk_usage("1 T"), Some(1024u64.pow(4)));
        assert_eq!(parse_journal_disk_usage("no digits"), None);
        assert_eq!(parse_journal_disk_usage("12.0 ZB"), None);
        let huge = format!("{} T", "9".repeat(310));
        assert_eq!(parse_journal_disk_usage(&huge), None);
    }

    #[test]
    fn probes_inspect_fixtures_degrade_and_enforce_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");

        // Podman missing vs present (storage + symlink skipped + cap hit).
        assert_eq!(inspect_podman(&missing, &missing).status, "not installed");
        let sock = dir.path().join("podman.sock");
        std::fs::write(&sock, b"").unwrap();
        let p_store = dir.path().join("containers/storage");
        std::fs::create_dir_all(&p_store).unwrap();
        std::fs::write(p_store.join("layer.bin"), vec![1u8; 4096]).unwrap();
        std::os::unix::fs::symlink(p_store.join("layer.bin"), p_store.join("link")).unwrap();
        let pod = inspect_podman(&sock, &p_store);
        assert_eq!(pod.status, "read-only");
        assert!(pod.details.contains("socket present"));
        assert!(pod.size_bytes.unwrap() >= 4096);
        let (_, capped) = bounded_dir_size(&p_store, 1).unwrap();
        assert!(capped);
        assert!(bounded_dir_size(&sock, 10).is_none());

        // Podman socket only (no storage dir) and storage only (no socket).
        assert_eq!(inspect_podman(&sock, &missing).size_bytes, Some(0));
        assert!(inspect_podman(&missing, &p_store)
            .details
            .contains("socket inactive"));

        // Pacman + AUR missing vs populated with 3 versions (keep 2, 1 reclaimable).
        assert_eq!(
            inspect_pacman_and_aur(&missing, &missing, &missing).status,
            "not installed"
        );
        let pac = dir.path().join("pacman");
        let yay = dir.path().join("yay");
        std::fs::create_dir_all(&pac).unwrap();
        std::fs::create_dir_all(&yay).unwrap();
        for v in ["1.0", "1.1", "1.2"] {
            let p = pac.join(format!("pkg-{v}-1-x86_64.pkg.tar.zst"));
            std::fs::write(&p, vec![2u8; 8192]).unwrap();
        }
        std::fs::write(pac.join("misc.db"), vec![3u8; 4096]).unwrap();
        std::fs::write(yay.join("cache.tar"), vec![4u8; 4096]).unwrap();
        let pac_entry = inspect_pacman_and_aur(&pac, &yay, &missing);
        assert_eq!(pac_entry.status, "read-only");
        assert!(pac_entry.reclaimable_bytes.unwrap() >= 4096);
        assert!(pac_entry.details.contains("pacman, yay"));

        // Flatpak missing vs populated with ~/.var/app/<id>/cache.
        assert_eq!(
            inspect_flatpak(&missing, &missing, &missing).status,
            "not installed"
        );
        let fp_user = dir.path().join("flatpak");
        let fp_var = dir.path().join("var_app");
        std::fs::create_dir_all(&fp_user).unwrap();
        std::fs::write(fp_user.join("repo"), vec![5u8; 4096]).unwrap();
        let app_cache = fp_var.join("org.example.App/cache");
        std::fs::create_dir_all(&app_cache).unwrap();
        std::fs::write(app_cache.join("blob"), vec![6u8; 4096]).unwrap();
        let fp_entry = inspect_flatpak(&fp_user, &missing, &fp_var);
        assert_eq!(fp_entry.status, "read-only");
        assert!(fp_entry.reclaimable_bytes.unwrap() >= 4096);
        assert!(fp_entry.details.contains("1 app cache(s)"));

        // Bounded subprocess: missing binary, valid parse, unparseable output, timeout.
        assert_eq!(
            inspect_systemd_journal("/nonexistent-ghostdu-journalctl").status,
            "not installed"
        );
        assert_eq!(
            run_command_bounded("echo", &["hello"], Duration::from_secs(1), 64)
                .unwrap()
                .trim(),
            "hello"
        );
        assert_eq!(
            run_command_bounded("sleep", &["5"], Duration::from_millis(50), 64).unwrap_err(),
            "timed out"
        );
        assert_eq!(inspect_systemd_journal("echo").status, "unavailable");

        // Live read-only scan and None-env fallback return all 4 entries without panicking.
        assert_eq!(scan_linux_hidden_hogs().len(), 4);
        assert_eq!(
            scan_linux_hidden_hogs_with_env(None, None, None, None, &missing, &missing, "echo")
                .len(),
            4
        );
    }
}

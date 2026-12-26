use std::collections::HashMap;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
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

/// A single entry budget and inode set per probe, including outer cache directories.
struct Walk {
    left: usize,
    partial: bool,
    seen: std::collections::HashSet<(u64, u64)>,
}

impl Walk {
    fn new(left: usize) -> Self {
        Self {
            left,
            partial: false,
            seen: Default::default(),
        }
    }

    fn reserve_entry(&mut self) -> bool {
        if self.left == 0 {
            self.partial = true;
            return false;
        }
        self.left -= 1;
        true
    }

    fn entries(&mut self, dir: &Path) -> Option<Vec<(PathBuf, std::fs::Metadata)>> {
        use rustix::fs::{openat2, Mode, OFlags, ResolveFlags, CWD};
        let handle = match openat2(
            CWD,
            dir,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(handle) => handle,
            Err(e) => {
                self.partial |= e != rustix::io::Errno::NOENT;
                return None;
            }
        };
        let mut items = Vec::new();
        let result = (|| -> io::Result<()> {
            for item in std::fs::read_dir(format!("/proc/self/fd/{}", handle.as_raw_fd()))? {
                if !self.reserve_entry() {
                    break;
                }
                let item = item?;
                let m = item.metadata()?;
                if (m.is_file() || m.is_dir()) && self.seen.insert((m.dev(), m.ino())) {
                    items.push((dir.join(item.file_name()), m));
                }
            }
            Ok(())
        })();
        self.partial |= result.is_err();
        Some(items)
    }

    fn size(&mut self, root: &Path) -> Option<u64> {
        let mut stack = self.entries(root)?;
        let mut total = 0u64;
        while let Some((path, meta)) = stack.pop() {
            if meta.is_dir() {
                if self.left == 0 {
                    self.partial = true;
                } else if let Some(children) = self.entries(&path) {
                    stack.extend(children);
                }
            } else {
                total = total.saturating_add(meta.blocks().saturating_mul(512));
            }
        }
        Some(total)
    }

    fn status(&self) -> String {
        if self.partial { "partial" } else { "read-only" }.to_string()
    }
}

/// Inspects rootless Podman socket and container storage directory (read-only).
pub fn inspect_podman(socket_path: &Path, storage_dir: &Path) -> HiddenHogEntry {
    let has_socket = std::fs::symlink_metadata(socket_path).is_ok();
    let mut walk = Walk::new(MAX_WALK_ENTRIES);
    let storage = walk.size(storage_dir);
    if !has_socket && storage.is_none() && !walk.partial {
        return HiddenHogEntry {
            source: "Podman",
            status: "not installed".to_string(),
            size_bytes: None,
            reclaimable_bytes: None,
            details: "No rootless socket or container storage found".to_string(),
        };
    }
    let size_bytes = storage.or_else(|| (!walk.partial).then_some(0));
    let sock_note = if has_socket {
        "socket present"
    } else {
        "socket inactive"
    };
    let cap_note = if walk.partial {
        " (capped or inaccessible)"
    } else {
        ""
    };
    HiddenHogEntry {
        source: "Podman",
        status: walk.status(),
        size_bytes,
        reclaimable_bytes: None,
        details: format!("{sock_note}; storage dir{cap_note} (use `podman system df`)"),
    }
}

/// Strips `-<ver>-<rel>-<arch>.pkg.tar.*` from an Arch package filename to
/// group versions of the same package stem for reclaimable cache estimation.
pub fn parse_pacman_pkg_stem(file_name: &str) -> Option<&str> {
    if file_name.ends_with(".sig") || file_name.ends_with(".part") {
        return None;
    }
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

    let mut walk = Walk::new(MAX_WALK_ENTRIES);
    if let Some(rd) = walk.entries(pacman_dir) {
        found_any = true;
        let mut by_pkg: HashMap<String, Vec<(std::time::SystemTime, u64)>> = HashMap::new();
        let mut pac_total = 0u64;
        for (path, meta) in rd {
            if !meta.is_file() {
                continue;
            }
            let bytes = meta.blocks().saturating_mul(512);
            pac_total = pac_total.saturating_add(bytes);
            if let Some(stem) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(parse_pacman_pkg_stem)
            {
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
        if let Some(bytes) = walk.size(dir) {
            found_any = true;
            total = total.saturating_add(bytes);
            notes.push(label.to_string());
        }
    }

    if !found_any && !walk.partial {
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
        status: walk.status(),
        size_bytes: found_any.then_some(total),
        reclaimable_bytes: (!walk.partial).then_some(reclaimable),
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
pub fn run_command_bounded(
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
    let mut stdout = child.stdout.take().expect("piped stdout");
    let fd = stdout.as_raw_fd();
    // SAFETY: stdout owns this live descriptor for the duration of both calls.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    let nonblocking =
        flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0;
    let start = Instant::now();
    let mut buf = Vec::new();
    let mut chunk = [0; 8192];
    let result = (|| loop {
        if !nonblocking || start.elapsed() >= timeout {
            break Err("timed out");
        }
        let read = match stdout.read(&mut chunk) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
            result => Some(result.map_err(|_| "read failed")?),
        };
        match read {
            Some(0) => {
                if let Some(status) = child.try_wait().map_err(|_| "command failed")? {
                    break status
                        .success()
                        .then(|| String::from_utf8_lossy(&buf).into_owned())
                        .ok_or("command failed");
                }
            }
            Some(n) => {
                if n > max_bytes - buf.len() {
                    break Err("output limit exceeded");
                }
                buf.extend_from_slice(&chunk[..n]);
                continue;
            }
            None => (),
        }
        std::thread::sleep(Duration::from_millis(2));
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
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
    let mut walk = Walk::new(MAX_WALK_ENTRIES);

    for dir in [user_dir, system_dir] {
        if let Some(b) = walk.size(dir) {
            found_any = true;
            total = total.saturating_add(b);
        }
    }

    let mut app_count = 0usize;
    if let Some(rd) = walk.entries(var_app_dir) {
        found_any = true;
        for (path, m) in rd {
            if !m.is_dir() {
                continue;
            }
            if !walk.reserve_entry() {
                break;
            }
            if let Some(b) = walk.size(&path.join("cache")) {
                app_count += 1;
                cache_bytes = cache_bytes.saturating_add(b);
                total = total.saturating_add(b);
            }
        }
    }

    if !found_any && !walk.partial {
        return HiddenHogEntry {
            source: "Flatpak",
            status: "not installed".to_string(),
            size_bytes: None,
            reclaimable_bytes: None,
            details: "No Flatpak data or ~/.var/app directories found".to_string(),
        };
    }

    let cap_note = if walk.partial {
        " (capped or inaccessible)"
    } else {
        ""
    };
    HiddenHogEntry {
        source: "Flatpak",
        status: walk.status(),
        size_bytes: found_any.then_some(total),
        reclaimable_bytes: (!walk.partial).then_some(cache_bytes),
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
        let mut walk = Walk::new(1);
        walk.size(&p_store).unwrap();
        assert!(walk.partial);
        assert!(walk.size(&sock).is_none());
        assert_eq!(inspect_podman(&missing, &sock).status, "partial");
        std::fs::hard_link(p_store.join("layer.bin"), p_store.join("another")).unwrap();
        assert_eq!(Walk::new(10).size(&p_store), pod.size_bytes);
        std::os::unix::fs::symlink(&p_store, dir.path().join("linked")).unwrap();
        assert_eq!(
            inspect_flatpak(&dir.path().join("linked"), &missing, &missing).status,
            "partial"
        );
        assert!(parse_pacman_pkg_stem("pkg-1-2-any.pkg.tar.zst.sig").is_none());
        assert!(run_command_bounded("false", &[], Duration::from_secs(1), 64).is_err());
        assert!(run_command_bounded("yes", &[], Duration::from_secs(1), 64).is_err());
        assert_eq!(
            run_command_bounded("sh", &["-c", "sleep 0.2 &"], Duration::from_millis(40), 64),
            Err("timed out")
        );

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

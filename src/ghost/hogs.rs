use rustix::fs::{openat, Mode, OFlags, CWD};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;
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

struct WalkEntry {
    parent: Rc<OwnedFd>,
    name: OsString,
    meta: std::fs::Metadata,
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

    // A configured ancestor (e.g. ~/.cache) may be a link. Open the final
    // directory without following links, then resolve only single names
    // beneath pinned parents. This read-only walk does not require openat2.
    fn open_dir(&mut self, parent: BorrowedFd<'_>, dir: &Path) -> Option<OwnedFd> {
        match openat(
            parent,
            dir,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(handle) => Some(handle),
            Err(e) => {
                self.partial |= e != rustix::io::Errno::NOENT;
                None
            }
        }
    }

    fn entries(&mut self, parent: BorrowedFd<'_>, dir: &Path) -> Option<Vec<WalkEntry>> {
        let handle = Rc::new(self.open_dir(parent, dir)?);
        let mut items = Vec::new();
        let result = (|| -> io::Result<()> {
            for item in std::fs::read_dir(format!("/proc/self/fd/{}", handle.as_raw_fd()))? {
                if !self.reserve_entry() {
                    break;
                }
                let item = item?;
                // DirEntry::metadata inspects the link itself, including dangling links.
                let m = item.metadata()?;
                if (m.is_file() || m.is_dir()) && self.seen.insert((m.dev(), m.ino())) {
                    items.push(WalkEntry {
                        parent: Rc::clone(&handle),
                        name: item.file_name(),
                        meta: m,
                    });
                }
            }
            Ok(())
        })();
        self.partial |= result.is_err();
        Some(items)
    }

    fn size(&mut self, root: &Path) -> Option<u64> {
        self.visit(CWD, root, &mut |_, _| {})
    }

    /// Count allocated blocks once. Report only singly linked bytes to the estimator.
    fn visit(
        &mut self,
        parent: BorrowedFd<'_>,
        root: &Path,
        on_file: &mut dyn FnMut(&OsStr, u64),
    ) -> Option<u64> {
        let mut stack = self.entries(parent, root)?;
        let mut total = 0u64;
        while let Some(WalkEntry { parent, name, meta }) = stack.pop() {
            if meta.is_dir() {
                if self.left == 0 {
                    self.partial = true;
                } else if let Some(children) = self.entries(parent.as_fd(), Path::new(&name)) {
                    stack.extend(children);
                }
            } else {
                let bytes = meta.blocks().saturating_mul(512);
                total = total.saturating_add(bytes);
                on_file(&name, if meta.nlink() == 1 { bytes } else { 0 });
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

/// Extract the package name from an Arch package archive, ignoring sidecars.
pub fn parse_pacman_pkg_stem(file_name: &str) -> Option<&str> {
    package_parts(file_name).map(|(name, _, _)| name)
}

/// Return name, architecture and [epoch:]pkgver-pkgrel.
fn package_parts(file_name: &str) -> Option<(&str, &str, &str)> {
    let (base, suffix) = file_name.rsplit_once(".pkg.tar")?;
    if !matches!(
        suffix,
        "" | ".zst" | ".xz" | ".gz" | ".bz2" | ".lz4" | ".lzo" | ".lrz" | ".Z"
    ) {
        return None;
    }
    let (package, arch) = base.rsplit_once('-')?;
    let (prefix, release) = package.rsplit_once('-')?;
    let (name, version) = prefix.rsplit_once('-')?;
    if [name, version, release, arch].contains(&"") {
        return None;
    }
    Some((name, arch, &package[name.len() + 1..]))
}

fn number_order(left: &str, right: &str) -> Ordering {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

// Arch compares runs of letters and digits separately. An attached letter
// suffix precedes the plain release, while another dotted component follows it.
fn part_order(mut left: &str, mut right: &str) -> Ordering {
    while !left.is_empty() && !right.is_empty() {
        let trim = |c: char| !c.is_ascii_alphanumeric();
        let a = left.trim_start_matches(trim);
        let b = right.trim_start_matches(trim);
        let separators = (left.len() - a.len()).cmp(&(right.len() - b.len()));
        left = a;
        right = b;
        if a.is_empty() || b.is_empty() {
            break;
        }
        if !separators.is_eq() {
            return separators;
        }
        let numeric = a.as_bytes()[0].is_ascii_digit();
        let other_numeric = b.as_bytes()[0].is_ascii_digit();
        if numeric != other_numeric {
            return numeric.cmp(&other_numeric);
        }
        let same_kind = |c: char| {
            if numeric {
                c.is_ascii_digit()
            } else {
                c.is_ascii_alphabetic()
            }
        };
        left = a.trim_start_matches(same_kind);
        right = b.trim_start_matches(same_kind);
        let x = &a[..a.len() - left.len()];
        let y = &b[..b.len() - right.len()];
        let order = if numeric {
            number_order(x, y)
        } else {
            x.cmp(y)
        };
        if !order.is_eq() {
            return order;
        }
    }
    let suffix = |s: &str| match s.as_bytes().first() {
        None => 0,
        Some(c) if c.is_ascii_alphabetic() => -1,
        Some(_) => 1,
    };
    suffix(left).cmp(&suffix(right))
}

fn version_order(a: &str, b: &str) -> Ordering {
    let (epoch_a, a) = a.split_once(':').unwrap_or(("0", a));
    let (epoch_b, b) = b.split_once(':').unwrap_or(("0", b));
    let (version_a, release_a) = a.rsplit_once('-').unwrap_or((a, ""));
    let (version_b, release_b) = b.rsplit_once('-').unwrap_or((b, ""));
    number_order(epoch_a, epoch_b)
        .then_with(|| part_order(version_a, version_b))
        .then_with(|| part_order(release_a, release_b))
}

/// Keep the two newest distinct versions per package and architecture in
/// each cache. Unrelated build files contribute only to total disk usage.
pub fn inspect_pacman_and_aur(
    pacman_dir: &Path,
    yay_dir: &Path,
    paru_dir: &Path,
) -> HiddenHogEntry {
    let mut total = 0u64;
    let mut reclaimable = 0u64;
    let mut notes = Vec::new();
    let mut walk = Walk::new(MAX_WALK_ENTRIES);
    for (label, dir) in [("pacman", pacman_dir), ("yay", yay_dir), ("paru", paru_dir)] {
        let mut packages = HashMap::new();
        let size = walk.visit(CWD, dir, &mut |name, bytes| {
            if let Some((pkg, arch, version)) = name.to_str().and_then(package_parts) {
                packages
                    .entry((pkg.to_owned(), arch.to_owned()))
                    .or_insert_with(Vec::new)
                    .push((version.to_owned(), bytes));
            }
        });
        if let Some(bytes) = size {
            total = total.saturating_add(bytes);
            notes.push(label);
        }
        for mut files in packages.into_values() {
            files.sort_unstable_by(|a, b| version_order(&b.0, &a.0));
            let versions = files.chunk_by(|a, b| version_order(&a.0, &b.0).is_eq());
            for (_, bytes) in versions.skip(PACMAN_KEEP_VERSIONS).flatten() {
                reclaimable = reclaimable.saturating_add(*bytes);
            }
        }
    }
    let found_any = !notes.is_empty();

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
    if let Some(rd) = walk.entries(CWD, var_app_dir) {
        found_any = true;
        for entry in rd {
            if !entry.meta.is_dir() {
                continue;
            }
            if !walk.reserve_entry() {
                break;
            }
            if let Some(app) = walk.open_dir(entry.parent.as_fd(), Path::new(&entry.name)) {
                if let Some(b) = walk.visit(app.as_fd(), Path::new("cache"), &mut |_, bytes| {
                    cache_bytes = cache_bytes.saturating_add(bytes);
                }) {
                    app_count += 1;
                    total = total.saturating_add(b);
                }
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
    fn nested_walk_handles_budget_and_skips_external_and_dangling_links() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let child = root.join("child");
        std::fs::create_dir_all(&child).unwrap();
        let local = child.join("inside");
        std::fs::write(&local, vec![1; 4096]).unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, vec![2; 65536]).unwrap();
        for (target, name) in [
            (outside, "external"),
            (dir.path().join("absent"), "dangling"),
            (dir.path().to_path_buf(), "cycle"),
        ] {
            std::os::unix::fs::symlink(target, child.join(name)).unwrap();
        }
        let mut walk = Walk::new(5);
        assert_eq!(
            walk.size(&root),
            Some(std::fs::metadata(local).unwrap().blocks() * 512)
        );
        assert!(!walk.partial);
        let mut capped = Walk::new(1);
        assert_eq!(capped.size(&root), Some(0));
        assert!(capped.partial);
    }

    #[test]
    fn cache_ancestors_can_be_links_but_children_cannot_redirect_the_walk() {
        let dir = tempfile::tempdir().unwrap();
        let actual = dir.path().join("actual");
        let linked = dir.path().join(".cache");
        let sub = actual.join("yay/pkg");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("file"), vec![1; 4096]).unwrap();
        std::os::unix::fs::symlink(&actual, &linked).unwrap();
        let missing = dir.path().join("absent");
        let report = inspect_pacman_and_aur(&missing, &linked.join("yay"), &missing);
        assert_eq!(report.status, "read-only");
        assert_eq!(
            report.size_bytes,
            Some(std::fs::metadata(sub.join("file")).unwrap().blocks() * 512)
        );
    }

    #[test]
    fn package_versions_compare_epochs_runs_suffixes_and_releases() {
        for (old, new) in [
            ("1.0rc1-1", "1.0-1"),
            ("1.0-1", "1.0.1-1"),
            ("1.0a-1", "1.0b-1"),
            ("1.a-1", "1.1-1"),
            ("1.1-1", "1..1-1"),
            ("1.0-2.2", "1.0-2.11"),
            ("1.10-1", "2:0.1-1"),
            ("1-1", "1.-1"),
        ] {
            assert!(
                version_order(old, new).is_lt(),
                "{old} should precede {new}"
            );
            assert!(version_order(new, old).is_gt());
        }
        assert!(version_order("1.01-1", "1.1-1").is_eq());
    }

    #[test]
    fn package_savings_cover_nested_helpers_and_ignore_file_times() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        for source in ["yay", "paru", "pacman"] {
            let cache = dir.path().join(source);
            let folder = if source == "pacman" {
                cache.clone()
            } else {
                cache.join("build/name")
            };
            std::fs::create_dir_all(&folder).unwrap();
            let file = |v: &str| folder.join(format!("pkg-name-{v}-x86_64.pkg.tar.zst"));
            for (v, n, age) in [("2:1.0-1", 6, 1), ("1.10-2", 4, 2), ("1.9-3", 2, 3)] {
                std::fs::write(file(v), vec![1; 4096 * n]).unwrap();
                std::fs::File::open(file(v))
                    .unwrap()
                    .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(age))
                    .unwrap();
            }
            let expected = std::fs::metadata(file("1.9-3")).unwrap().blocks() * 512;
            // Repacked archives share a retained version. Other architectures
            // have separate histories, and an outside link prevents savings.
            std::fs::write(file("2:1.0-1").with_extension("xz"), vec![2; 8192]).unwrap();
            std::fs::write(
                folder.join("pkg-name-0.1-1-aarch64.pkg.tar.zst"),
                vec![3; 8192],
            )
            .unwrap();
            std::fs::write(file("0.2-1"), vec![4; 8192]).unwrap();
            std::fs::hard_link(file("0.2-1"), dir.path().join(format!("linked-{source}"))).unwrap();
            let report = match source {
                "pacman" => inspect_pacman_and_aur(&cache, &missing, &missing),
                "yay" => inspect_pacman_and_aur(&missing, &cache, &missing),
                _ => inspect_pacman_and_aur(&missing, &missing, &cache),
            };
            assert_eq!(report.reclaimable_bytes, Some(expected), "{source}");
        }
    }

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
        std::fs::hard_link(app_cache.join("blob"), dir.path().join("outside")).unwrap();
        let linked = inspect_flatpak(&fp_user, &missing, &fp_var);
        assert_eq!(linked.size_bytes, fp_entry.size_bytes);
        assert_eq!(linked.reclaimable_bytes, Some(0));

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
        // Exercise success even if the test host has no systemd journal.
        use std::os::unix::fs::PermissionsExt;
        let journal = dir.path().join("journalctl");
        std::fs::write(
            &journal,
            "#!/bin/sh\necho 'Archived and active journals take up 12M in the file system.'\n",
        )
        .unwrap();
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            inspect_systemd_journal(journal.to_str().unwrap()).size_bytes,
            Some(12 * 1024 * 1024)
        );

        // Live read-only scan and None-env fallback return all 4 entries without panicking.
        assert_eq!(scan_linux_hidden_hogs().len(), 4);
        assert_eq!(
            scan_linux_hidden_hogs_with_env(None, None, None, None, &missing, &missing, "echo")
                .len(),
            4
        );
    }
}

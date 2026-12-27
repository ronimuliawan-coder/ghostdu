use super::trash::{data_home_path, open_directory, sync_directory, validate_private};
use super::{delete, FileStamp};
use crate::fs::scanner::decode_mount_path;
use rustix::fs::{renameat_with, unlinkat, AtFlags, RenameFlags};
use std::collections::HashSet;
use std::ffi::{CString, OsString};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Maximum accepted `.trashinfo` metadata file size (16 KiB).
pub const MAX_TRASHINFO_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashEntry {
    pub trash_root: PathBuf,
    pub entry_name: String,
    pub original_path: PathBuf,
    pub deletion_date: String,
    /// Allocated bytes including descendants, or None if the walk was incomplete.
    pub size: Option<u64>,
    pub exists_at_dest: bool,
    pub orphaned: bool,
    sidecar: FileStamp,
    payload: Option<FileStamp>,
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strictly percent-decodes a FreeDesktop `.trashinfo` `Path=` value.
/// Rejects malformed `%` escapes, embedded NUL bytes, empty paths, and `.`/`..`
/// traversal components.
pub fn decode_trash_path(encoded: &str) -> Result<PathBuf, String> {
    if encoded.is_empty() {
        return Err("Empty Path in .trashinfo".to_string());
    }
    let raw = encoded.as_bytes();
    let mut bytes = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let b = if raw[i] == b'%' {
            if i + 2 >= raw.len() {
                return Err("Truncated percent escape in .trashinfo Path".to_string());
            }
            let hi = hex_val(raw[i + 1])
                .ok_or_else(|| "Invalid percent escape in .trashinfo Path".to_string())?;
            let lo = hex_val(raw[i + 2])
                .ok_or_else(|| "Invalid percent escape in .trashinfo Path".to_string())?;
            i += 3;
            (hi << 4) | lo
        } else {
            let b = raw[i];
            i += 1;
            b
        };
        if b == 0 {
            return Err("NUL byte in .trashinfo Path".to_string());
        }
        bytes.push(b);
    }
    if bytes
        .split(|&b| b == b'/')
        .any(|seg| seg == b"." || seg == b"..")
    {
        return Err("Relative traversal ('.' or '..') in .trashinfo Path".to_string());
    }
    Ok(PathBuf::from(OsString::from_vec(bytes)))
}

/// Parses a bounded FreeDesktop `.trashinfo` document.
/// Home Trash (`topdir = None`) requires an absolute `Path=`; mount-local
/// `.Trash-<uid>` (`topdir = Some(root)`) requires relative paths resolved under `root`.
pub fn parse_trashinfo(bytes: &[u8], topdir: Option<&Path>) -> Result<(PathBuf, String), String> {
    if bytes.len() as u64 > MAX_TRASHINFO_BYTES {
        return Err(".trashinfo exceeds size limit".to_string());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ".trashinfo is not valid UTF-8")?;
    let mut saw_header = false;
    let mut raw_path: Option<&str> = None;
    let mut deletion_date: Option<&str> = None;

    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line == "[Trash Info]" {
            saw_header = true;
            continue;
        }
        if !saw_header {
            continue;
        }
        if let Some(rest) = line.strip_prefix("Path=") {
            raw_path = Some(rest);
        } else if let Some(rest) = line.strip_prefix("DeletionDate=") {
            deletion_date = Some(rest);
        }
    }
    if !saw_header {
        return Err("Missing [Trash Info] header".to_string());
    }
    let decoded = decode_trash_path(raw_path.ok_or_else(|| "Missing Path= entry".to_string())?)?;
    let original_path = match topdir {
        Some(_) if decoded.is_absolute() => {
            return Err("Mount-local Trash Path must be relative".to_string());
        }
        Some(root) => root.join(decoded),
        None if !decoded.is_absolute() => {
            return Err("Home Trash Path must be absolute".to_string());
        }
        _ => decoded,
    };
    if original_path.file_name().is_none() || original_path.parent().is_none() {
        return Err("Invalid restore target path".to_string());
    }
    let date = deletion_date
        .filter(|s| {
            s.len() == 19 && jiff::civil::DateTime::strptime("%Y-%m-%dT%H:%M:%S", s).is_ok()
        })
        .unwrap_or("Unknown")
        .to_string();
    Ok((original_path, date))
}

fn validate_entry_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(io::Error::other("Invalid trash entry name"));
    }
    Ok(())
}

fn open_trash_dirs(trash_root: &Path) -> io::Result<(File, File, File)> {
    let root = open_directory_from_path(trash_root)?;
    validate_private(&root)?;
    let files = open_directory(&root, Path::new("files"), true)?;
    let info = open_directory(&root, Path::new("info"), true)?;
    validate_private(&files)?;
    validate_private(&info)?;
    Ok((root, files, info))
}

fn open_directory_from_path(path: &Path) -> io::Result<File> {
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return Err(io::Error::other("Path must be absolute"));
    }
    super::trash::open_data_directory(path, false)
}

fn open_entry(dir: &File, name: &str) -> io::Result<File> {
    use rustix::fs::{openat2, Mode, OFlags, ResolveFlags};
    Ok(File::from(openat2(
        dir,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?))
}

fn payload_at(dir: &File, name: &str) -> io::Result<Option<File>> {
    match open_entry(dir, name) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn stamp(file: &File) -> io::Result<FileStamp> {
    Ok(FileStamp::from_meta(&file.metadata()?))
}

#[derive(Default)]
pub struct TrashListing {
    pub entries: Vec<TrashEntry>,
    pub incomplete: bool,
}

pub fn list_trash_entries() -> TrashListing {
    let job = trash_listing_job();
    job()
}

/// Capture the configured home on the caller, keeping all filesystem access
/// (including reading the mount table) on the worker.
pub(crate) fn trash_listing_job() -> impl FnOnce() -> TrashListing {
    let home = data_home_path().ok();
    #[cfg(test)]
    let isolated = super::trash::has_test_data_home_override();
    move || {
        let mounts = fs::read("/proc/self/mountinfo").ok();
        #[cfg(test)]
        let mounts = mounts.map(|mut data| {
            if isolated {
                data.clear();
            }
            data
        });
        list_trash_entries_from(home.as_deref(), mounts.as_deref())
    }
}

// Skip known network and virtual filesystems before the first path lookup.
// Even a metadata probe can trigger an automount.
const SKIP_TRASH_FS: &[&[u8]] = &[
    b"autofs",
    b"nfs",
    b"nfs4",
    b"cifs",
    b"smb3",
    b"9p",
    b"ceph",
    b"fuse.sshfs",
    b"fuse.gvfsd-fuse",
    b"fuse.portal",
    b"fusectl",
    b"sysfs",
    b"debugfs",
    b"tracefs",
    b"proc",
    b"devtmpfs",
    b"devpts",
    b"cgroup",
    b"cgroup2",
    b"securityfs",
    b"configfs",
    b"pstore",
    b"mqueue",
    b"bpf",
    b"hugetlbfs",
    b"nsfs",
];

fn local_trash_mounts(mounts: &[u8]) -> HashSet<PathBuf> {
    mounts
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            let mut fields = line.split(|&b| b == b' ');
            let point = fields.nth(4)?;
            fields.find(|&field| field == b"-")?;
            let kind = fields.next()?;
            (!SKIP_TRASH_FS.contains(&kind)).then(|| decode_mount_path(point))
        })
        .collect()
}

fn list_trash_entries_from(home: Option<&Path>, mounts: Option<&[u8]>) -> TrashListing {
    let mut listing = TrashListing {
        entries: Vec::new(),
        incomplete: home.is_none() || mounts.is_none(),
    };
    let mut add = |dir: &Path, top: Option<&Path>| match collect_trash_entries_in(
        dir,
        top,
        &mut listing.entries,
    ) {
        Ok(skipped) => listing.incomplete |= skipped,
        Err(e) => {
            // A missing home Trash is normal. A discovered Trash missing
            // either of its subdirectories could hide recoverable data.
            listing.incomplete |= top.is_some()
                || e.kind() != io::ErrorKind::NotFound
                || dir.symlink_metadata().is_ok();
        }
    };
    if let Some(home) = home {
        add(&home.join("Trash"), None);
    }
    let uid = unsafe { libc::geteuid() }.to_string();
    let private = format!(".Trash-{uid}");
    for mount in local_trash_mounts(mounts.unwrap_or_default()) {
        // An unsearchable mount is not evidence of a broken Trash. Report
        // failures once an actual per-user entry has been discovered.
        let Ok(top) = open_directory_from_path(&mount) else {
            continue;
        };
        if open_entry(&top, &private).is_ok() {
            add(&mount.join(&private), Some(&mount));
        }
        if let Ok(shared) = open_directory(&top, Path::new(".Trash"), true) {
            if shared.metadata().is_ok_and(|m| m.mode() & 0o1000 != 0)
                && open_entry(&shared, &uid).is_ok()
            {
                add(&mount.join(".Trash").join(&uid), Some(&mount));
            }
        }
    }
    listing.entries.sort_by(|a, b| {
        (a.deletion_date == "Unknown")
            .cmp(&(b.deletion_date == "Unknown"))
            .then_with(|| b.deletion_date.cmp(&a.deletion_date))
            .then_with(|| a.entry_name.cmp(&b.entry_name))
            .then_with(|| a.trash_root.cmp(&b.trash_root))
    });
    listing
}

/// Count disk blocks once per inode. A failed walk leaves the entry
/// selectable with an unknown size rather than a misleading subtotal.
fn payload_size(payload: &File) -> io::Result<u64> {
    let mut size = 0u64;
    let mut links = HashSet::new();
    delete::visit_tree(payload, &mut |meta| {
        if meta.is_dir() || meta.nlink() <= 1 || links.insert((meta.dev(), meta.ino())) {
            size = size.saturating_add(meta.blocks().saturating_mul(512));
        }
    })?;
    Ok(size)
}

/// Read only regular metadata through the pinned inode. Never open a FIFO or device for I/O.
fn read_entry(
    root: &Path,
    top: Option<&Path>,
    info: &File,
    files: &File,
    name: &str,
) -> io::Result<TrashEntry> {
    validate_entry_name(name)?;
    let handle = open_entry(info, &format!("{name}.trashinfo"))?;
    let meta = handle.metadata()?;
    if !meta.is_file() || meta.len() > MAX_TRASHINFO_BYTES {
        return Err(io::Error::other("Invalid Trash metadata file"));
    }
    let mut buf = Vec::new();
    File::open(format!("/proc/self/fd/{}", handle.as_raw_fd()))?
        .take(MAX_TRASHINFO_BYTES + 1)
        .read_to_end(&mut buf)?;
    let (original_path, deletion_date) = parse_trashinfo(&buf, top).map_err(io::Error::other)?;
    let file = payload_at(files, name)?;
    let payload = file.as_ref().map(stamp).transpose()?;
    let size = file.as_ref().map_or(Some(0), |f| payload_size(f).ok());
    Ok(TrashEntry {
        trash_root: root.to_path_buf(),
        entry_name: name.to_string(),
        exists_at_dest: fs::symlink_metadata(&original_path).is_ok(),
        original_path,
        deletion_date,
        size,
        orphaned: payload.is_none(),
        payload,
        sidecar: FileStamp::from_meta(&meta),
    })
}

/// Returns true if at least one entry could not be inspected.
pub fn collect_trash_entries_in(
    root: &Path,
    top: Option<&Path>,
    out: &mut Vec<TrashEntry>,
) -> io::Result<bool> {
    let (_, files, info) = open_trash_dirs(root)?;
    let mut skipped = false;
    for dent in fs::read_dir(format!("/proc/self/fd/{}", info.as_raw_fd()))? {
        let filename = dent?.file_name();
        let Some(name) = filename.to_str().and_then(|s| s.strip_suffix(".trashinfo")) else {
            continue;
        };
        match read_entry(root, top, &info, &files, name) {
            Ok(entry) => {
                skipped |= entry.size.is_none();
                out.push(entry);
            }
            Err(_) => skipped = true,
        }
    }
    Ok(skipped)
}

fn check_entry(condition: bool) -> io::Result<()> {
    condition.then_some(()).ok_or(io::Error::other(
        "Trash entry changed. Refresh and select again",
    ))
}

/// Keep both selected inodes pinned through mutation. An orphan permits metadata removal only.
fn act(
    entry: &TrashEntry,
    dest: Option<(&File, &std::ffi::OsStr)>,
    after_pin: &dyn Fn(),
) -> io::Result<Option<io::Error>> {
    validate_entry_name(&entry.entry_name)?;
    let (_, files, info) = open_trash_dirs(&entry.trash_root)?;
    let name = entry.entry_name.as_str();
    let info_name = format!("{name}.trashinfo");
    let metadata = open_entry(&info, &info_name)?;
    let payload = payload_at(&files, name)?;
    check_entry(
        stamp(&metadata)? == entry.sidecar
            && payload.as_ref().map(stamp).transpose()? == entry.payload,
    )?;
    after_pin();
    let sidecar = CString::new(info_name.as_bytes())?;
    if let Some((parent, target)) = dest {
        let file = payload
            .as_ref()
            .ok_or(io::Error::other("Trash payload is missing"))?;
        // Pinning keeps the inode alive, not its name. Recheck both names
        // immediately before the move. As in the Trash writer, the kernel
        // cannot combine the final identity check and rename into one call.
        delete::verify_identity(&info, &sidecar, &metadata)?;
        delete::verify_identity(&files, &CString::new(name)?, file)?;
        renameat_with(&files, name, parent, target, RenameFlags::NOREPLACE)?;
    } else if let Some(file) = &payload {
        let path = entry.trash_root.join("files").join(name);
        let (parent, basename, target) = delete::prepare_target_strict_with_mount_roots(
            &path,
            &delete::read_mount_roots()?,
            &delete::protected_dir_identities(),
        )?;
        check_entry(stamp(&parent)? == stamp(&files)? && stamp(&target)? == stamp(file)?)?;
        delete::inspect_tree(file)?;
        delete::verify_identity(&info, &sidecar, &metadata)?;
        delete::remove_at(&files, &basename, file)?;
    }
    // A new payload must keep its sidecar, even when the selected entry was an orphan.
    let cleanup = (|| -> io::Result<()> {
        // Preserve the sidecar if a concurrent writer won the final race.
        if let (Some((parent, target)), Some(file)) = (dest, &payload) {
            delete::verify_identity(parent, &CString::new(target.as_bytes())?, file)?;
        }
        check_entry(
            payload_at(&files, name)?.is_none()
                && stamp(&open_entry(&info, &info_name)?)? == entry.sidecar,
        )?;
        unlinkat(&info, info_name.as_str(), AtFlags::empty())?;
        Ok(())
    })();
    if payload.is_none() {
        cleanup?;
        return Ok(sync_directory(&info).err());
    }
    // The payload move/delete already committed. Report cleanup failures as warnings.
    Ok(cleanup
        .and(sync_directory(&files))
        .and(sync_directory(&info))
        .and(dest.map_or(Ok(()), |(parent, _)| sync_directory(parent)))
        .err())
}

pub fn restore_trash_entry(entry: &TrashEntry) -> io::Result<Option<io::Error>> {
    let parent = open_directory_from_path(
        entry
            .original_path
            .parent()
            .ok_or(io::Error::other("Missing parent"))?,
    )?;
    let name = entry
        .original_path
        .file_name()
        .ok_or(io::Error::other("Missing name"))?;
    act(entry, Some((&parent, name)), &|| {})
}

pub fn delete_trash_entry_permanently(entry: &TrashEntry) -> io::Result<Option<io::Error>> {
    act(entry, None, &|| {})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn make_private_trash(base: &Path) -> PathBuf {
        let root = base.join("Trash");
        for sub in [root.clone(), root.join("files"), root.join("info")] {
            fs::create_dir_all(&sub).unwrap();
            fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();
        }
        root
    }

    #[test]
    fn percent_decode_and_trashinfo_validation() {
        assert_eq!(
            decode_trash_path("/home/ron/my%20file.txt").unwrap(),
            PathBuf::from("/home/ron/my file.txt")
        );
        assert!(decode_trash_path("/home/ron/bad%ff").is_ok());
        for bad in ["", "/a%2", "/a%zz", "/a%00b", "/a/../b", "/a/./b"] {
            assert!(decode_trash_path(bad).is_err(), "expected err for {bad}");
        }

        assert!(parse_trashinfo(b"no header\nPath=/a/b\n", None).is_err());
        assert!(parse_trashinfo(b"[Trash Info]\n", None).is_err());
        assert!(parse_trashinfo(b"[Trash Info]\nPath=rel/file\n", None).is_err());
        assert!(parse_trashinfo(b"[Trash Info]\nPath=/\n", None).is_err());
        assert!(parse_trashinfo(&[0xffu8; 4], None).is_err());
        assert!(parse_trashinfo(&vec![b'a'; (MAX_TRASHINFO_BYTES + 1) as usize], None).is_err());

        let (abs, date) = parse_trashinfo(b"[Trash Info]\nPath=/tmp/f.txt\r\n", None).unwrap();
        assert_eq!(abs, PathBuf::from("/tmp/f.txt"));
        assert_eq!(date, "Unknown");

        let (rel, date) = parse_trashinfo(
            b"[Trash Info]\nPath=sub/item.txt\nDeletionDate=2026-12-26T00:00:00\n",
            Some(Path::new("/mnt/data")),
        )
        .unwrap();
        assert_eq!(rel, PathBuf::from("/mnt/data/sub/item.txt"));
        assert_eq!(date, "2026-12-26T00:00:00");
    }

    #[test]
    fn mount_trash_requires_relative_paths_after_decoding() {
        let top = Some(Path::new("/mnt/media"));
        for path in [
            "/tmp/data",
            "%2Ftmp/data",
            "/mnt/media/a",
            "sub/%2e%2e/data",
        ] {
            let info = format!("[Trash Info]\nPath={path}\n");
            assert!(parse_trashinfo(info.as_bytes(), top).is_err(), "{path}");
        }
    }

    #[test]
    fn directory_usage_counts_nested_data_once_and_does_not_follow_links() {
        let temp = tempfile::tempdir().unwrap();
        let root = make_private_trash(temp.path());
        let folder = root.join("files/pkg");
        let sub = folder.join("src");
        fs::create_dir_all(&sub).unwrap();
        let file = sub.join("data");
        fs::write(&file, vec![1; 256 * 1024]).unwrap();
        fs::hard_link(&file, folder.join("alias")).unwrap();
        let link = sub.join("parent");
        std::os::unix::fs::symlink(&folder, &link).unwrap();
        fs::write(
            root.join("info/pkg.trashinfo"),
            "[Trash Info]\nPath=/project\n",
        )
        .unwrap();
        let listing = list_trash_entries_from(Some(temp.path()), Some(b""));
        assert!(!listing.incomplete);
        let expected = [&folder, &sub, &file, &link]
            .into_iter()
            .map(|path| fs::symlink_metadata(path).unwrap().blocks() * 512)
            .sum::<u64>();
        assert_eq!(listing.entries[0].size, Some(expected));

        // An over-depth walk must not pass off the bytes seen so far as a total.
        fs::create_dir_all(folder.join("d/".repeat(513))).unwrap();
        let partial = list_trash_entries_from(Some(temp.path()), Some(b""));
        assert!(partial.incomplete);
        assert_eq!(partial.entries[0].size, None);
        assert!(!partial.entries[0].orphaned);
    }

    #[test]
    fn undated_trash_entries_follow_recent_entries() {
        let temp = tempfile::tempdir().unwrap();
        let root = make_private_trash(temp.path());
        for (name, date) in [
            ("a", ""),
            ("b", "2021-04-13T15:10:25"),
            ("c", "2026-10-01T08:00:00"),
        ] {
            fs::write(
                root.join(format!("info/{name}.trashinfo")),
                format!("[Trash Info]\nPath=/tmp/{name}\nDeletionDate={date}\n"),
            )
            .unwrap();
        }
        let listing = list_trash_entries_from(Some(temp.path()), Some(b""));
        assert_eq!(
            listing
                .entries
                .iter()
                .map(|row| row.entry_name.as_str())
                .collect::<Vec<_>>(),
            ["c", "b", "a"]
        );
        assert_eq!(listing.entries[2].deletion_date, "Unknown");
    }

    #[test]
    fn mount_probes_distinguish_unrelated_paths_from_broken_trash() {
        let temp = tempfile::tempdir().unwrap();
        let mount = temp.path().join("media");
        fs::create_dir(&mount).unwrap();
        let alias = temp.path().join("alias");
        std::os::unix::fs::symlink(&mount, &alias).unwrap();
        let probe = |path: &Path, kind: &str| {
            let data = format!("1 0 8:1 / {} rw - {kind} test rw\n", path.display());
            list_trash_entries_from(Some(temp.path()), Some(data.as_bytes()))
        };
        assert!(!probe(&alias, "ext4").incomplete);
        let trash = make_private_trash(&mount);
        fs::write(trash.join("info/bad.trashinfo"), "bad").unwrap();
        fs::rename(
            trash,
            mount.join(format!(".Trash-{}", unsafe { libc::geteuid() })),
        )
        .unwrap();
        for kind in SKIP_TRASH_FS {
            let kind = std::str::from_utf8(kind).unwrap();
            assert!(!probe(&mount, kind).incomplete, "{kind}");
        }
        for kind in ["ext4", "btrfs", "exfat", "fuseblk"] {
            assert!(probe(&mount, kind).incomplete, "{kind}");
        }
        let private = mount.join(format!(".Trash-{}", unsafe { libc::geteuid() }));
        fs::remove_file(private.join("info/bad.trashinfo")).unwrap();
        assert!(!probe(&mount, "ext4").incomplete);
        fs::remove_dir(private.join("files")).unwrap();
        assert!(probe(&mount, "ext4").incomplete);
    }

    #[test]
    fn restore_rechecks_names_after_pinning_both_files() {
        for replace_payload in [true, false] {
            let temp = tempfile::tempdir().unwrap();
            let root = make_private_trash(temp.path());
            let payload = root.join("files/x");
            let info = root.join("info/x.trashinfo");
            let dest = temp.path().join("restored");
            fs::write(&payload, "selected").unwrap();
            fs::write(&info, format!("[Trash Info]\nPath={}\n", dest.display())).unwrap();
            let listing = list_trash_entries_from(Some(temp.path()), Some(b""));
            let parent = File::open(temp.path()).unwrap();
            let replaced = if replace_payload { &payload } else { &info };
            let result = act(
                &listing.entries[0],
                Some((&parent, dest.file_name().unwrap())),
                &|| {
                    fs::rename(replaced, temp.path().join("saved")).unwrap();
                    fs::write(replaced, "replacement").unwrap();
                },
            );
            assert!(result.is_err());
            assert!(!dest.exists());
            assert!(info.exists() && payload.exists());
            assert_eq!(fs::read_to_string(replaced).unwrap(), "replacement");
        }
    }

    #[test]
    fn listing_does_not_authorize_a_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let root = make_private_trash(temp.path());
        let payload = root.join("files/x");
        let sidecar = root.join("info/x.trashinfo");
        let dest = temp.path().join("dest");
        let listing = || {
            let mut items = vec![];
            collect_trash_entries_in(&root, None, &mut items).unwrap();
            items.pop().unwrap()
        };
        let data = format!("[Trash Info]\nPath={}\n", dest.display());
        fs::write(&sidecar, &data).unwrap();
        let orphan = listing();
        let (_, files, _) = open_trash_dirs(&root).unwrap();
        assert!(payload_at(&files, &"x".repeat(300)).is_err());
        fs::write(&payload, "first").unwrap();
        assert!(delete_trash_entry_permanently(&orphan).is_err());
        let first = listing();
        fs::rename(&payload, temp.path().join("saved")).unwrap();
        fs::write(&payload, "second").unwrap();
        assert!(restore_trash_entry(&first).is_err());
        assert!(delete_trash_entry_permanently(&first).is_err());
        let second = listing();
        fs::rename(&sidecar, temp.path().join("old")).unwrap();
        fs::write(&sidecar, &data).unwrap();
        assert!(delete_trash_entry_permanently(&second).is_err());
        assert_eq!(fs::read_to_string(&payload).unwrap(), "second");
        assert!(!dest.exists());
    }

    #[test]
    fn round_trip_restore_collision_orphan_and_permanent_delete() {
        let dir = tempfile::tempdir().unwrap();
        let trash = make_private_trash(dir.path());
        let dest_dir = dir.path().join("dest");
        fs::create_dir_all(&dest_dir).unwrap();
        let orig = dest_dir.join("hello.txt");

        // Normal entry.
        fs::write(trash.join("files/hello.txt"), "restored").unwrap();
        fs::write(
            trash.join("info/hello.txt.trashinfo"),
            format!(
                "[Trash Info]\nPath={}\nDeletionDate=2026-12-26T00:00:00\n",
                orig.display()
            ),
        )
        .unwrap();
        // Orphaned entry.
        fs::write(
            trash.join("info/ghost.trashinfo"),
            format!(
                "[Trash Info]\nPath={}\nDeletionDate=2026-12-25T00:00:00\n",
                dest_dir.join("ghost").display()
            ),
        )
        .unwrap();
        // Malformed + ignored non-trashinfo files.
        fs::write(trash.join("info/broken.trashinfo"), "nope").unwrap();
        fs::write(trash.join("info/ignore.txt"), "nope").unwrap();

        let mut entries = Vec::new();
        assert!(collect_trash_entries_in(&trash, None, &mut entries).unwrap());
        assert_eq!(entries.len(), 2);
        let hello = entries
            .iter()
            .find(|e| e.entry_name == "hello.txt")
            .unwrap()
            .clone();
        let ghost = entries
            .iter()
            .find(|e| e.entry_name == "ghost")
            .unwrap()
            .clone();
        assert!(!hello.orphaned && !hello.exists_at_dest);
        assert!(ghost.orphaned);

        // Collision fails closed without overwriting.
        fs::write(&orig, "existing").unwrap();
        assert!(restore_trash_entry(&hello).is_err());
        assert_eq!(fs::read_to_string(&orig).unwrap(), "existing");
        fs::remove_file(&orig).unwrap();

        // Successful restore preserves content and cleans .trashinfo.
        assert!(restore_trash_entry(&hello).unwrap().is_none());
        assert_eq!(fs::read_to_string(&orig).unwrap(), "restored");
        assert!(!trash.join("info/hello.txt.trashinfo").exists());

        // Orphan refuses restore, succeeds permanent delete cleanup.
        assert!(restore_trash_entry(&ghost).is_err());
        delete_trash_entry_permanently(&ghost).unwrap();
        assert!(!trash.join("info/ghost.trashinfo").exists());

        // Permanent delete removes payload + metadata.
        fs::write(trash.join("files/bye.txt"), "bye").unwrap();
        fs::write(
            trash.join("info/bye.txt.trashinfo"),
            format!(
                "[Trash Info]\nPath={}\n",
                dest_dir.join("bye.txt").display()
            ),
        )
        .unwrap();
        let mut bye_list = Vec::new();
        collect_trash_entries_in(&trash, None, &mut bye_list).unwrap();
        assert_eq!(bye_list.len(), 1);
        delete_trash_entry_permanently(&bye_list[0]).unwrap();
        assert!(!trash.join("files/bye.txt").exists());
        assert!(!trash.join("info/bye.txt.trashinfo").exists());

        // Missing payload after listing triggers permanent delete error path.
        assert!(delete_trash_entry_permanently(&bye_list[0]).is_err());

        // Discover a sticky shared mount-local Trash without following metadata symlinks.
        let shared = dir.path().join(".Trash");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
        let user = shared.join(unsafe { libc::geteuid() }.to_string());
        fs::rename(&trash, &user).unwrap();
        std::os::unix::fs::symlink(&orig, user.join("info/link.trashinfo")).unwrap();
        fs::write(
            user.join("info/item.trashinfo"),
            "[Trash Info]\nPath=local\n",
        )
        .unwrap();
        let mounts = format!(
            "1 0 8:1 / {} rw - ext4 /dev/test rw\n",
            dir.path().display()
        );
        let file_mount = format!("1 0 8:1 / {} rw - ext4 /dev/test rw\n", orig.display());
        assert!(!list_trash_entries_from(Some(dir.path()), Some(file_mount.as_bytes())).incomplete);
        let listed = list_trash_entries_from(Some(dir.path()), Some(mounts.as_bytes()));
        assert!(listed.incomplete);
        assert_eq!(listed.entries.len(), 1);
        assert_eq!(listed.entries[0].original_path, dir.path().join("local"));

        // Validation guards.
        assert!(validate_entry_name("../x").is_err());
        assert!(open_directory_from_path(Path::new("relative")).is_err());
        let mut bad_dir = Vec::new();
        assert!(collect_trash_entries_in(&dir.path().join("nope"), None, &mut bad_dir).is_err());
        assert!(bad_dir.is_empty());

        let _xdg = crate::XdgGuard::set(dir.path());
        assert!(list_trash_entries().entries.is_empty());
        assert!(list_trash_entries_from(None, Some(b"")).incomplete);
    }
}

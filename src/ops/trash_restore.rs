use super::trash::{data_home_path, open_directory, sync_directory, validate_private};
use super::{delete, FileStamp};
use crate::fs::scanner::parse_mount_points;
use rustix::fs::{renameat_with, unlinkat, AtFlags, RenameFlags};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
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
    pub size: u64,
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
/// `.Trash-<uid>` (`topdir = Some(root)`) accepts relative paths resolved under `root`.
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
        Some(root) if !decoded.is_absolute() => root.join(decoded),
        None if !decoded.is_absolute() => {
            return Err("Home Trash Path must be absolute".to_string());
        }
        _ => decoded,
    };
    if original_path.file_name().is_none() || original_path.parent().is_none() {
        return Err("Invalid restore target path".to_string());
    }
    let date = deletion_date
        .filter(|s| !s.is_empty())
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
    let home = data_home_path().ok();
    let mounts = fs::read("/proc/self/mountinfo").ok();
    #[cfg(test)]
    let mounts = mounts.map(|mut data| {
        if super::trash::has_test_data_home_override() {
            data.clear();
        }
        data
    });
    list_trash_entries_from(home.as_deref(), mounts.as_deref())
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
        Err(e) => listing.incomplete |= e.kind() != io::ErrorKind::NotFound,
    };
    if let Some(home) = home {
        add(&home.join("Trash"), None);
    }
    let uid = unsafe { libc::geteuid() };
    for mount in parse_mount_points(mounts.unwrap_or_default()) {
        if mount.symlink_metadata().is_ok_and(|m| !m.is_dir()) {
            continue;
        }
        add(&mount.join(format!(".Trash-{uid}")), Some(&mount));
        let shared = mount.join(".Trash");
        if open_directory_from_path(&shared)
            .and_then(|d| d.metadata())
            .is_ok_and(|m| m.mode() & 0o1000 != 0)
        {
            add(&shared.join(uid.to_string()), Some(&mount));
        }
    }
    listing.entries.sort_by(|a, b| {
        b.deletion_date
            .cmp(&a.deletion_date)
            .then_with(|| a.entry_name.cmp(&b.entry_name))
    });
    listing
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
    let payload = payload_at(files, name)?.map(|f| f.metadata()).transpose()?;
    Ok(TrashEntry {
        trash_root: root.to_path_buf(),
        entry_name: name.to_string(),
        exists_at_dest: fs::symlink_metadata(&original_path).is_ok(),
        original_path,
        deletion_date,
        size: payload
            .as_ref()
            .map_or(0, |m| m.blocks().saturating_mul(512)),
        orphaned: payload.is_none(),
        payload: payload.as_ref().map(FileStamp::from_meta),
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
            Ok(entry) => out.push(entry),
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
    if let Some((parent, target)) = dest {
        check_entry(payload.is_some())?;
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
        delete::verify_identity(
            &info,
            &std::ffi::CString::new(info_name.as_bytes())?,
            &metadata,
        )?;
        delete::remove_at(&files, &basename, file)?;
    }
    // A new payload must keep its sidecar, even when the selected entry was an orphan.
    let cleanup = (|| -> io::Result<()> {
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
    act(entry, Some((&parent, name)))
}

pub fn delete_trash_entry_permanently(entry: &TrashEntry) -> io::Result<Option<io::Error>> {
    act(entry, None)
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

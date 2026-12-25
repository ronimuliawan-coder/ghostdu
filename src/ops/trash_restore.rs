use super::delete::permanently_delete;
use super::trash::{data_home_path, open_directory, sync_directory, validate_private};
use crate::fs::scanner::parse_mount_points;
use rustix::fs::{renameat_with, unlinkat, AtFlags, RenameFlags};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read};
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
    pub size: u64,
    pub exists_at_dest: bool,
    pub orphaned: bool,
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
    if !path.is_absolute() {
        return Err(io::Error::other("Path must be absolute"));
    }
    let mut dir = File::from(rustix::fs::openat2(
        rustix::fs::CWD,
        "/",
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS,
    )?);
    for comp in path.components() {
        if let Component::Normal(name) = comp {
            dir = open_directory(&dir, Path::new(name), false)?;
        }
    }
    Ok(dir)
}

/// Discovers readable private Trash entries under `$XDG_DATA_HOME/Trash` and
/// same-mount `.Trash-<uid>` directories from `/proc/self/mountinfo`.
pub fn list_trash_entries() -> Vec<TrashEntry> {
    let data_home = data_home_path().ok();
    #[cfg(test)]
    if super::trash::has_test_data_home_override() {
        return list_trash_entries_from(data_home.as_deref(), None);
    }
    let mountinfo = fs::read("/proc/self/mountinfo").ok();
    list_trash_entries_from(data_home.as_deref(), mountinfo.as_deref())
}

fn list_trash_entries_from(data_home: Option<&Path>, mountinfo: Option<&[u8]>) -> Vec<TrashEntry> {
    let mut entries = Vec::new();
    if let Some(home) = data_home {
        collect_trash_entries_in(&home.join("Trash"), None, &mut entries);
    }
    let uid = unsafe { libc::geteuid() };
    if let Some(bytes) = mountinfo {
        let mut seen = std::collections::HashSet::new();
        for mount in parse_mount_points(bytes) {
            if seen.insert(mount.clone()) {
                let candidate = mount.join(format!(".Trash-{uid}"));
                collect_trash_entries_in(&candidate, Some(&mount), &mut entries);
            }
        }
    }
    entries.sort_by(|a, b| {
        b.deletion_date
            .cmp(&a.deletion_date)
            .then_with(|| a.entry_name.cmp(&b.entry_name))
    });
    entries
}

/// Collects valid entries from a single Trash directory (`info/` + `files/`).
/// Skips non-private directories, malformed `.trashinfo` files, and surfaces
/// missing payloads as `orphaned: true`.
pub fn collect_trash_entries_in(
    trash_root: &Path,
    topdir: Option<&Path>,
    out: &mut Vec<TrashEntry>,
) {
    if open_trash_dirs(trash_root).is_err() {
        return;
    }
    let info_dir = trash_root.join("info");
    let files_dir = trash_root.join("files");
    let Ok(rd) = fs::read_dir(&info_dir) else {
        return;
    };
    for dent in rd.flatten() {
        let file_name = dent.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let Some(entry_name) = name_str.strip_suffix(".trashinfo") else {
            continue;
        };
        if validate_entry_name(entry_name).is_err() {
            continue;
        }
        let info_path = dent.path();
        let Ok(file) = File::open(&info_path) else {
            continue;
        };
        let mut buf = Vec::new();
        if file
            .take(MAX_TRASHINFO_BYTES + 1)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        let Ok((original_path, deletion_date)) = parse_trashinfo(&buf, topdir) else {
            continue;
        };
        let payload_path = files_dir.join(entry_name);
        let (orphaned, size) = match fs::symlink_metadata(&payload_path) {
            Ok(meta) => (false, meta.blocks() * 512),
            Err(_) => (true, 0),
        };
        let exists_at_dest = fs::symlink_metadata(&original_path).is_ok();
        out.push(TrashEntry {
            trash_root: trash_root.to_path_buf(),
            entry_name: entry_name.to_string(),
            original_path,
            deletion_date,
            size,
            exists_at_dest,
            orphaned,
        });
    }
}

/// Restores `entry` atomically back to `entry.original_path` using
/// `openat2(..., NO_SYMLINKS)` and `RenameFlags::NOREPLACE` (refuses to
/// overwrite existing files, directories, or symlinks).
pub fn restore_trash_entry(entry: &TrashEntry) -> io::Result<PathBuf> {
    if entry.orphaned {
        return Err(io::Error::other(
            "Trashed payload is missing (orphaned .trashinfo)",
        ));
    }
    validate_entry_name(&entry.entry_name)?;
    let dest_parent_path = entry
        .original_path
        .parent()
        .ok_or_else(|| io::Error::other("Restore destination has no parent directory"))?;
    let dest_name = entry
        .original_path
        .file_name()
        .ok_or_else(|| io::Error::other("Restore destination has no file name"))?;
    let (_root, files_dir, info_dir) = open_trash_dirs(&entry.trash_root)?;
    let dest_parent = open_directory_from_path(dest_parent_path)?;

    renameat_with(
        &files_dir,
        OsStr::from_bytes(entry.entry_name.as_bytes()),
        &dest_parent,
        dest_name,
        RenameFlags::NOREPLACE,
    )?;

    let info_name = format!("{}.trashinfo", entry.entry_name);
    let _ = unlinkat(
        &info_dir,
        OsStr::from_bytes(info_name.as_bytes()),
        AtFlags::empty(),
    );
    let _ = sync_directory(&dest_parent);
    let _ = sync_directory(&files_dir);
    let _ = sync_directory(&info_dir);
    Ok(entry.original_path.clone())
}

/// Permanently removes a trashed payload (if present) and its `.trashinfo` file.
pub fn delete_trash_entry_permanently(entry: &TrashEntry) -> io::Result<()> {
    validate_entry_name(&entry.entry_name)?;
    let (_root, _files_dir, info_dir) = open_trash_dirs(&entry.trash_root)?;
    if !entry.orphaned {
        let payload = entry.trash_root.join("files").join(&entry.entry_name);
        let result = permanently_delete(&[payload]);
        if let Some((_, err)) = result.failed.into_iter().next() {
            return Err(io::Error::other(err));
        }
    }
    let info_name = format!("{}.trashinfo", entry.entry_name);
    unlinkat(
        &info_dir,
        OsStr::from_bytes(info_name.as_bytes()),
        AtFlags::empty(),
    )?;
    let _ = sync_directory(&info_dir);
    Ok(())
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
        collect_trash_entries_in(&trash, None, &mut entries);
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
        assert_eq!(restore_trash_entry(&hello).unwrap(), orig);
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
        collect_trash_entries_in(&trash, None, &mut bye_list);
        assert_eq!(bye_list.len(), 1);
        delete_trash_entry_permanently(&bye_list[0]).unwrap();
        assert!(!trash.join("files/bye.txt").exists());
        assert!(!trash.join("info/bye.txt.trashinfo").exists());

        // Missing payload after listing triggers permanent delete error path.
        let missing_payload = TrashEntry {
            trash_root: trash.clone(),
            entry_name: "gone.txt".to_string(),
            original_path: dest_dir.join("gone.txt"),
            deletion_date: "Unknown".to_string(),
            size: 0,
            exists_at_dest: false,
            orphaned: false,
        };
        assert!(delete_trash_entry_permanently(&missing_payload).is_err());

        // Validation guards.
        assert!(validate_entry_name("../x").is_err());
        assert!(open_directory_from_path(Path::new("relative")).is_err());
        let mut bad_dir = Vec::new();
        collect_trash_entries_in(&dir.path().join("nope"), None, &mut bad_dir);
        assert!(bad_dir.is_empty());

        // Cover both override and live read-only mountinfo path.
        let _ = list_trash_entries();
        let _xdg = crate::XdgGuard::set(dir.path());
        assert!(list_trash_entries().is_empty());
        assert!(
            list_trash_entries_from(None, Some(b"1 0 0:1 / / rw - tmpfs tmpfs rw\n")).is_empty()
        );
    }
}

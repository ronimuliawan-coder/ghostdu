//! Snapshot diffing: compare two exported trees path by path.
//!
//! Sizes are on-disk bytes (`disk_usage`), so directory rollups reflect real
//! block consumption. All lists sort by delta magnitude, then path, so output
//! is deterministic across runs.

use crate::fs::entry::{
    check_child_path, mark_field, path_mismatch_error, require_fields, validate_child_name,
    DeleteSafety, EntryName, EnvelopeField, FileEntry, GhostKind, NodeField, PathCursor,
    ENV_FORMAT_VERSION, ENV_ROOT, ENV_TOOL_VERSION, EXPORT_FORMAT_VERSION, NODE_CHILDREN,
    NODE_DELETE_SAFETY, NODE_DEV, NODE_DISK_USAGE, NODE_GHOST_KIND, NODE_HAS_ERR, NODE_INO,
    NODE_IS_COMPLETE, NODE_IS_DIR, NODE_IS_REGULAR, NODE_IS_SYMLINK, NODE_ITEMS_COUNT,
    NODE_MTIME_SECS, NODE_NAME, NODE_OWN_MTIME_SECS, NODE_PATH, NODE_RECLAIMABLE, NODE_SAFE_ITEMS,
    NODE_SAFE_RECLAIMABLE, NODE_SIZE, REQUIRED_ENV_FIELDS, REQUIRED_NODE_FIELDS,
};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::collections::HashMap;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

/// One path whose on-disk size changed between snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delta {
    pub path: PathBuf,
    pub before_bytes: u64,
    pub after_bytes: u64,
}

impl Delta {
    fn between(path: PathBuf, before_bytes: u64, after_bytes: u64) -> Self {
        Self {
            path,
            before_bytes,
            after_bytes,
        }
    }

    pub fn change(&self) -> i128 {
        self.after_bytes as i128 - self.before_bytes as i128
    }
}

/// Categorized path-by-path comparison of two snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiffReport {
    /// Largest added paths (up to 10).
    pub added: Vec<Delta>,
    /// Largest removed paths (up to 10).
    pub removed: Vec<Delta>,
    /// Paths in both that grew, largest growth first (up to 10).
    pub grown: Vec<Delta>,
    /// Paths in both that shrank, largest shrinkage first (up to 10).
    pub shrunk: Vec<Delta>,
    /// Every added path and their bytes: the lists above keep only the top
    /// 10, but the header reports the full totals.
    pub added_count: usize,
    pub added_bytes: u64,
    pub removed_count: usize,
    pub removed_bytes: u64,
    /// True when the `before` snapshot or tree contains truncated subtrees
    /// (permission error, mount boundary, depth cap, etc.).
    pub before_incomplete: bool,
    /// True when the `after` snapshot or tree contains truncated subtrees.
    pub after_incomplete: bool,
}

#[derive(Clone, Copy)]
enum DiffSlot {
    Before(u64),
    After(u64),
    Both(u64, u64),
}

fn collect_before(
    root_path: &Path,
    root: &FileEntry,
    map: &mut HashMap<PathBuf, DiffSlot>,
) -> bool {
    fn walk(
        entry: &FileEntry,
        cursor: &mut PathCursor,
        map: &mut HashMap<PathBuf, DiffSlot>,
        incomplete: &mut bool,
    ) {
        *incomplete |= !entry.is_complete;
        map.insert(
            cursor.as_path().to_path_buf(),
            DiffSlot::Before(entry.disk_usage),
        );
        for child in &entry.children {
            let saved = cursor.push_entry_name(&child.name);
            walk(child, cursor, map, incomplete);
            cursor.pop_to(saved);
        }
    }
    let mut incomplete = false;
    let mut cursor = PathCursor::new(root_path);
    walk(root, &mut cursor, map, &mut incomplete);
    incomplete
}

fn merge_after_slot(slot: &mut DiffSlot, after_bytes: u64) {
    *slot = match *slot {
        DiffSlot::Before(before) | DiffSlot::Both(before, _) => DiffSlot::Both(before, after_bytes),
        DiffSlot::After(_) => DiffSlot::After(after_bytes),
    };
}

fn insert_after<K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, DiffSlot>,
    path: K,
    after_bytes: u64,
) {
    map.entry(path)
        .and_modify(|slot| merge_after_slot(slot, after_bytes))
        .or_insert(DiffSlot::After(after_bytes));
}

fn walk_after(root_path: &Path, root: &FileEntry, map: &mut HashMap<PathBuf, DiffSlot>) -> bool {
    fn walk(
        entry: &FileEntry,
        cursor: &mut PathCursor,
        map: &mut HashMap<PathBuf, DiffSlot>,
        incomplete: &mut bool,
    ) {
        *incomplete |= !entry.is_complete;
        if let Some(slot) = map.get_mut(cursor.as_path()) {
            merge_after_slot(slot, entry.disk_usage);
        } else {
            map.insert(
                cursor.as_path().to_path_buf(),
                DiffSlot::After(entry.disk_usage),
            );
        }
        for child in &entry.children {
            let saved = cursor.push_entry_name(&child.name);
            walk(child, cursor, map, incomplete);
            cursor.pop_to(saved);
        }
    }
    let mut incomplete = false;
    let mut cursor = PathCursor::new(root_path);
    walk(root, &mut cursor, map, &mut incomplete);
    incomplete
}

fn finalize_report<K: Into<PathBuf>>(
    map: HashMap<K, DiffSlot>,
    before_incomplete: bool,
    after_incomplete: bool,
) -> DiffReport {
    let mut report = DiffReport {
        before_incomplete,
        after_incomplete,
        ..Default::default()
    };
    for (path, slot) in map {
        match slot {
            DiffSlot::After(after_bytes) => {
                report.added_count += 1;
                report.added_bytes = report.added_bytes.saturating_add(after_bytes);
                let delta = Delta::between(path.into(), 0, after_bytes);
                insert_top10(&mut report.added, delta, |a, b| {
                    b.after_bytes
                        .cmp(&a.after_bytes)
                        .then_with(|| a.path.cmp(&b.path))
                });
            }
            DiffSlot::Before(before_bytes) => {
                report.removed_count += 1;
                report.removed_bytes = report.removed_bytes.saturating_add(before_bytes);
                let delta = Delta::between(path.into(), before_bytes, 0);
                insert_top10(&mut report.removed, delta, |a, b| {
                    b.before_bytes
                        .cmp(&a.before_bytes)
                        .then_with(|| a.path.cmp(&b.path))
                });
            }
            DiffSlot::Both(before_bytes, after_bytes) => {
                if after_bytes > before_bytes {
                    let delta = Delta::between(path.into(), before_bytes, after_bytes);
                    insert_top10(&mut report.grown, delta, |a, b| {
                        b.change()
                            .cmp(&a.change())
                            .then_with(|| a.path.cmp(&b.path))
                    });
                } else if after_bytes < before_bytes {
                    let delta = Delta::between(path.into(), before_bytes, after_bytes);
                    insert_top10(&mut report.shrunk, delta, |a, b| {
                        a.change()
                            .cmp(&b.change())
                            .then_with(|| a.path.cmp(&b.path))
                    });
                }
            }
        }
    }
    report
}

/// Compare two scanned trees using one shared `HashMap<PathBuf, DiffSlot>`,
/// reconstructing descendant paths from `before_root_path` / `after_root_path`
/// and preserving last-wins semantics for duplicate paths without allocating a
/// `PathBuf` for existing entries in `after`.
pub fn diff_trees(
    before_root_path: &Path,
    before: &FileEntry,
    after_root_path: &Path,
    after: &FileEntry,
) -> DiffReport {
    let mut map = HashMap::new();
    let before_incomplete = collect_before(before_root_path, before, &mut map);
    let after_incomplete = walk_after(after_root_path, after, &mut map);
    finalize_report(map, before_incomplete, after_incomplete)
}

fn validate_format_version<E: de::Error>(version: u32) -> Result<(), E> {
    if version != EXPORT_FORMAT_VERSION {
        let msg = format!(
            "Unsupported export format version {version} (this tool reads {EXPORT_FORMAT_VERSION})"
        );
        return Err(E::custom(msg));
    }
    Ok(())
}

struct PendingChildren {
    sample_name: EntryName,
    sample_path: Box<str>,
    derived_parent: Box<[u8]>,
}

fn derive_parent_prefix<'a, E: de::Error>(segment: &[u8], actual: &'a [u8]) -> Result<&'a [u8], E> {
    let Some(prefix) = actual.strip_suffix(segment) else {
        return Err(path_mismatch_error());
    };
    match prefix.strip_suffix(b"/") {
        Some(b"") => Ok(b"/"),
        Some(parent) => Ok(parent),
        None if prefix.is_empty() => Ok(b""),
        None => Err(path_mismatch_error()),
    }
}

fn record_pending_child<E: de::Error>(
    pending: &mut Option<PendingChildren>,
    name: EntryName,
    actual: &str,
) -> Result<(), E> {
    match pending {
        Some(first) => {
            check_child_path(&first.derived_parent, name.as_os_bytes(), actual.as_bytes())
        }
        None => {
            let parent = derive_parent_prefix(name.as_os_bytes(), actual.as_bytes())?;
            *pending = Some(PendingChildren {
                sample_name: name,
                sample_path: Box::from(actual),
                derived_parent: Box::from(parent),
            });
            Ok(())
        }
    }
}

struct ChildrenSeed<'a, F>(
    &'a mut F,
    &'a mut PathCursor,
    Option<&'a mut Option<PendingChildren>>,
);

impl<'de, 'a, F: FnMut(PathBuf, u64, bool)> DeserializeSeed<'de> for ChildrenSeed<'a, F> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de, 'a, F: FnMut(PathBuf, u64, bool)> Visitor<'de> for ChildrenSeed<'a, F> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a sequence of FileEntry objects")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let ChildrenSeed(on_node, cursor, mut deferred) = self;
        while seq
            .next_element_seed(NodeSeed(on_node, cursor, false, deferred.as_deref_mut()))?
            .is_some()
        {}
        Ok(())
    }
}

struct NodeSeed<'a, F>(
    &'a mut F,
    &'a mut PathCursor,
    bool,
    Option<&'a mut Option<PendingChildren>>,
);

impl<'de, 'a, F: FnMut(PathBuf, u64, bool)> DeserializeSeed<'de> for NodeSeed<'a, F> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de, 'a, F: FnMut(PathBuf, u64, bool)> Visitor<'de> for NodeSeed<'a, F> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a FileEntry object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let NodeSeed(on_node, cursor, is_root, deferred_out) = self;
        let mut seen = 0u32;
        let mut name: Option<EntryName> = None;
        let mut path: Option<String> = None;
        let mut disk_usage: Option<u64> = None;
        let mut is_complete: Option<bool> = None;
        let mut own_pending: Option<PendingChildren> = None;
        while let Some(key) = map.next_key::<NodeField>()? {
            match key {
                NodeField::Name => {
                    mark_field(&mut seen, NODE_NAME, "name")?;
                    let raw: String = map.next_value()?;
                    if !is_root {
                        validate_child_name(&raw)?;
                    }
                    let parsed = EntryName::from(raw);
                    if !is_root && deferred_out.is_none() {
                        if let Some(ref actual) = path {
                            check_child_path(
                                cursor.as_bytes(),
                                parsed.as_os_bytes(),
                                actual.as_bytes(),
                            )?;
                        }
                    }
                    name = Some(parsed);
                }
                NodeField::Path => {
                    mark_field(&mut seen, NODE_PATH, "path")?;
                    let actual: String = map.next_value()?;
                    if !is_root && deferred_out.is_none() {
                        if let Some(ref parsed) = name {
                            check_child_path(
                                cursor.as_bytes(),
                                parsed.as_os_bytes(),
                                actual.as_bytes(),
                            )?;
                        }
                    }
                    path = Some(actual);
                }
                NodeField::Size => {
                    mark_field(&mut seen, NODE_SIZE, "size")?;
                    let _: u64 = map.next_value()?;
                }
                NodeField::DiskUsage => {
                    mark_field(&mut seen, NODE_DISK_USAGE, "disk_usage")?;
                    disk_usage = Some(map.next_value()?);
                }
                NodeField::Reclaimable => {
                    mark_field(&mut seen, NODE_RECLAIMABLE, "reclaimable")?;
                    let _: u64 = map.next_value()?;
                }
                NodeField::ItemsCount => {
                    mark_field(&mut seen, NODE_ITEMS_COUNT, "items_count")?;
                    let _: usize = map.next_value()?;
                }
                NodeField::SafeReclaimable => {
                    mark_field(&mut seen, NODE_SAFE_RECLAIMABLE, "safe_reclaimable")?;
                    let _: u64 = map.next_value()?;
                }
                NodeField::SafeItems => {
                    mark_field(&mut seen, NODE_SAFE_ITEMS, "safe_items")?;
                    let _: usize = map.next_value()?;
                }
                NodeField::IsDir => {
                    mark_field(&mut seen, NODE_IS_DIR, "is_dir")?;
                    let _: bool = map.next_value()?;
                }
                NodeField::IsSymlink => {
                    mark_field(&mut seen, NODE_IS_SYMLINK, "is_symlink")?;
                    let _: bool = map.next_value()?;
                }
                NodeField::IsRegular => {
                    mark_field(&mut seen, NODE_IS_REGULAR, "is_regular")?;
                    let _: bool = map.next_value()?;
                }
                NodeField::Dev => {
                    mark_field(&mut seen, NODE_DEV, "dev")?;
                    let _: u64 = map.next_value()?;
                }
                NodeField::Ino => {
                    mark_field(&mut seen, NODE_INO, "ino")?;
                    let _: u64 = map.next_value()?;
                }
                NodeField::GhostKind => {
                    mark_field(&mut seen, NODE_GHOST_KIND, "ghost_kind")?;
                    let _: GhostKind = map.next_value()?;
                }
                NodeField::DeleteSafety => {
                    mark_field(&mut seen, NODE_DELETE_SAFETY, "delete_safety")?;
                    let _: DeleteSafety = map.next_value()?;
                }
                NodeField::HasErr => {
                    mark_field(&mut seen, NODE_HAS_ERR, "has_err")?;
                    let _: bool = map.next_value()?;
                }
                NodeField::IsComplete => {
                    mark_field(&mut seen, NODE_IS_COMPLETE, "is_complete")?;
                    is_complete = Some(map.next_value()?);
                }
                NodeField::MtimeSecs => {
                    mark_field(&mut seen, NODE_MTIME_SECS, "mtime_secs")?;
                    let _: i64 = map.next_value()?;
                }
                NodeField::OwnMtimeSecs => {
                    mark_field(&mut seen, NODE_OWN_MTIME_SECS, "own_mtime_secs")?;
                    let _: i64 = map.next_value()?;
                }
                NodeField::Children => {
                    mark_field(&mut seen, NODE_CHILDREN, "children")?;
                    let saved = deferred_out
                        .is_none()
                        .then(|| {
                            if is_root {
                                path.as_ref().map(|rp| cursor.push_bytes(rp.as_bytes()))
                            } else {
                                name.as_ref().map(|n| cursor.push_entry_name(n))
                            }
                        })
                        .flatten();
                    if let Some(mark) = saved {
                        let seed = ChildrenSeed(&mut *on_node, cursor, None);
                        let res = map.next_value_seed(seed);
                        cursor.pop_to(mark);
                        res?;
                    } else {
                        let seed = ChildrenSeed(&mut *on_node, cursor, Some(&mut own_pending));
                        map.next_value_seed(seed)?;
                    }
                }
                NodeField::Other => {
                    let _: IgnoredAny = map.next_value()?;
                }
            }
        }
        require_fields(seen, REQUIRED_NODE_FIELDS)?;
        let parsed_name = name.unwrap();
        let actual_path = path.unwrap();
        if let Some(pending) = own_pending {
            check_child_path(
                actual_path.as_bytes(),
                pending.sample_name.as_os_bytes(),
                pending.sample_path.as_bytes(),
            )?;
        }
        if let Some(out) = deferred_out {
            record_pending_child(out, parsed_name, &actual_path)?;
        }
        (on_node)(
            PathBuf::from(actual_path),
            disk_usage.unwrap(),
            is_complete.unwrap_or(false),
        );
        Ok(())
    }
}

struct EnvelopeSeed<'a, F>(&'a mut F, &'a mut PathCursor);

impl<'de, 'a, F: FnMut(PathBuf, u64, bool)> DeserializeSeed<'de> for EnvelopeSeed<'a, F> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de, 'a, F: FnMut(PathBuf, u64, bool)> Visitor<'de> for EnvelopeSeed<'a, F> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an ExportEnvelope object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = 0u32;
        while let Some(key) = map.next_key::<EnvelopeField>()? {
            match key {
                EnvelopeField::FormatVersion => {
                    mark_field(&mut seen, ENV_FORMAT_VERSION, "format_version")?;
                    let version: u32 = map.next_value()?;
                    validate_format_version(version)?;
                }
                EnvelopeField::ToolVersion => {
                    mark_field(&mut seen, ENV_TOOL_VERSION, "tool_version")?;
                    let _: String = map.next_value()?;
                }
                EnvelopeField::Root => {
                    mark_field(&mut seen, ENV_ROOT, "root")?;
                    map.next_value_seed(NodeSeed(&mut *self.0, self.1, true, None))?;
                }
                EnvelopeField::Other => {
                    let _: IgnoredAny = map.next_value()?;
                }
            }
        }
        require_fields(seen, REQUIRED_ENV_FIELDS)?;
        Ok(())
    }
}

fn stream_envelope<R: Read>(
    reader: R,
    mut on_node: impl FnMut(PathBuf, u64),
) -> Result<bool, serde_json::Error> {
    let mut incomplete = false;
    let mut callback = |path: PathBuf, disk_usage: u64, is_complete: bool| {
        incomplete |= !is_complete;
        on_node(path, disk_usage);
    };
    let mut cursor = PathCursor::new(Path::new(""));
    let mut de = serde_json::Deserializer::from_reader(reader);
    EnvelopeSeed(&mut callback, &mut cursor).deserialize(&mut de)?;
    de.end()?;
    Ok(incomplete)
}

/// Compare two exported JSON snapshots without materializing `FileEntry` trees.
/// Holds one combined `(path -> before/after bytes)` map while validating every
/// required `ExportEnvelope` and `FileEntry` field, name, path ancestry, and
/// `is_complete` flag during streaming (audit M15).
pub fn diff_snapshot_readers<R1: Read, R2: Read>(
    before_reader: R1,
    after_reader: R2,
) -> Result<DiffReport, Box<dyn std::error::Error>> {
    let mut map = HashMap::new();
    let before_incomplete = stream_envelope(before_reader, |path, disk_usage| {
        map.insert(path, DiffSlot::Before(disk_usage));
    })?;

    let after_incomplete = stream_envelope(after_reader, |path, after_bytes| {
        insert_after(&mut map, path, after_bytes);
    })?;

    Ok(finalize_report(map, before_incomplete, after_incomplete))
}

/// Insert keeping `v` ordered by `rank` (larger first), capped at 10.
/// Constant memory per category: entries past the top 10 are dropped on
/// arrival instead of accumulated and truncated afterwards.
fn insert_top10(
    v: &mut Vec<Delta>,
    delta: Delta,
    rank: impl Fn(&Delta, &Delta) -> std::cmp::Ordering,
) {
    let pos = v.partition_point(|d| rank(d, &delta).is_lt());
    if pos < 10 {
        v.insert(pos, delta);
        v.truncate(10);
    }
}

fn format_delta_list(title: &str, deltas: &[Delta], out: &mut String) {
    use std::fmt::Write;
    out.push_str(title);
    for delta in deltas {
        let sign = if delta.change() >= 0 { "+" } else { "-" };
        let magnitude = delta.change().unsigned_abs() as u64;
        let path_lossy = delta.path.to_string_lossy();
        let _ = writeln!(
            out,
            "\n  {}{} in {}",
            sign,
            crate::fs::entry::format_size(magnitude),
            crate::fs::entry::sanitize_control_chars(&path_lossy)
        );
    }
    out.push('\n');
}

impl std::fmt::Display for DiffReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut out = String::new();
        out.push_str(&format!(
            "Added {} paths (+{}), removed {} paths (-{})\n",
            self.added_count,
            crate::fs::entry::format_size(self.added_bytes),
            self.removed_count,
            crate::fs::entry::format_size(self.removed_bytes)
        ));
        if let Some(which) = match (self.before_incomplete, self.after_incomplete) {
            (true, true) => Some("both snapshots are partial scans"),
            (true, false) => Some("the before snapshot is a partial scan"),
            (false, true) => Some("the after snapshot is a partial scan"),
            (false, false) => None,
        } {
            out.push_str(&format!(
                "Warning: {which}; added, removed, grew, or shrunk entries may reflect unscanned subtrees.\n"
            ));
        }
        format_delta_list("Added:", &self.added, &mut out);
        format_delta_list("Removed:", &self.removed, &mut out);
        format_delta_list("Grew:", &self.grown, &mut out);
        format_delta_list("Shrank:", &self.shrunk, &mut out);
        write!(f, "{out}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::entry::{DeleteSafety, GhostKind};

    fn file(name: &str, disk_usage: u64) -> FileEntry {
        FileEntry::new_file(
            name.to_string(),
            disk_usage,
            disk_usage,
            false,
            1,
            100,
            GhostKind::None,
            DeleteSafety::UserData,
        )
    }

    fn tree(children: Vec<FileEntry>) -> FileEntry {
        let mut root = FileEntry::new_dir(
            "root".to_string(),
            1,
            1,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        root.children = children;
        root.disk_usage = root
            .children
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.disk_usage));
        root
    }

    #[test]
    fn diff_categorizes_every_change_kind() {
        let before_children = vec![
            file("gone.txt", 100),
            file("gone2.txt", 200),
            file("grow.txt", 100),
            file("same.txt", 100),
            file("shrink2.txt", 200),
            file("steady.txt", 100),
        ];
        let before = tree(before_children);
        let after = tree(vec![
            file("grow.txt", 300),
            file("new.txt", 50),
            file("new2.txt", 60),
            file("same.txt", 50),
            file("shrink2.txt", 80),
            file("steady.txt", 100),
        ]);
        let root_path = Path::new("/root");
        let report = diff_trees(root_path, &before, root_path, &after);
        assert_eq!(report.added.len(), 2);
        assert_eq!(report.added[0].path, PathBuf::from("/root/new2.txt"));
        assert_eq!(report.removed.len(), 2);
        assert_eq!(report.removed[0].path, PathBuf::from("/root/gone2.txt"));
        assert_eq!(report.grown.len(), 1);
        assert_eq!(report.grown[0].path, PathBuf::from("/root/grow.txt"));
        assert_eq!(report.grown[0].change(), 200);
        assert_eq!(report.shrunk.len(), 3);
        assert_eq!(report.shrunk[0].path, PathBuf::from("/root"));
        assert_eq!(report.shrunk[1].path, PathBuf::from("/root/shrink2.txt"));
        assert_eq!(report.shrunk[2].path, PathBuf::from("/root/same.txt"));
        let text = report.to_string();
        assert!(text.contains("Added 2 paths"));
        assert!(text.contains("removed 2 paths"));
        assert!(text.contains("/root/grow.txt"));
        assert!(text.contains("Added:"), "added paths are listed");
        assert!(text.contains("/root/new2.txt"), "largest added path shown");
        assert!(text.contains("Removed:"), "removed paths are listed");
        assert!(text.contains("/root/gone2.txt"), "largest removed shown");
    }

    /// Audit M1: the diff report is a terminal render boundary; crafted paths
    /// must not reach it as raw escape sequences.
    #[test]
    fn report_sanitizes_control_characters_in_paths() {
        let before = tree(vec![]);
        let after = tree(vec![file("evil\u{1b}]0;pwned\u{7}.txt", 10)]);
        let root_path = Path::new("/root");
        let report = diff_trees(root_path, &before, root_path, &after).to_string();
        assert!(!report.contains('\u{1b}'));
        assert!(!report.contains('\u{7}'));
        assert!(report.contains("evil\u{241b}]0;pwned\u{2407}.txt"));
    }

    #[test]
    fn header_totals_cover_unlisted_paths() {
        let before = tree(vec![]);
        let after = tree(
            (0..12u64)
                .map(|i| file(&format!("f{i:02}.txt"), 100 + i))
                .collect(),
        );
        let root_path = Path::new("/root");
        let report = diff_trees(root_path, &before, root_path, &after);
        assert_eq!(report.added.len(), 10);
        assert_eq!(report.added_count, 12);
        assert_eq!(report.added_bytes, (0..12u64).map(|i| 100 + i).sum::<u64>());
        assert_eq!(report.added[0].after_bytes, 111);
        let text = report.to_string();
        assert!(text.contains("Added 12 paths"));
    }

    #[test]
    fn large_u64_deltas_and_totals_do_not_wrap_or_overflow() {
        let before = tree(vec![
            file("shrank_huge.bin", u64::MAX),
            file("removed_a.bin", u64::MAX - 10),
            file("removed_b.bin", 100),
        ]);
        let after = tree(vec![
            file("shrank_huge.bin", 1),
            file("grew_huge.bin", u64::MAX),
            file("added_b.bin", 100),
        ]);
        let root_path = Path::new("/root");
        let report = diff_trees(root_path, &before, root_path, &after);
        assert_eq!(report.added_bytes, u64::MAX);
        assert_eq!(report.removed_bytes, u64::MAX);
        assert_eq!(report.shrunk[0].change(), -(u64::MAX as i128 - 1));
        let rendered = report.to_string();
        assert!(rendered.contains(&crate::fs::entry::format_size(u64::MAX)));
        assert!(rendered.contains(&crate::fs::entry::format_size(u64::MAX - 1)));
    }

    #[test]
    fn streaming_snapshot_readers_match_tree_diff_and_reject_bad_inputs() {
        use crate::fs::entry::ExportEnvelope;

        let before = tree(vec![
            file("gone.txt", 200),
            file("grow.txt", 100),
            file("shrink.txt", 300),
            file("same.txt", 50),
        ]);
        let after = tree(vec![
            file("new.txt", 90),
            file("grow.txt", 400),
            file("shrink.txt", 120),
            file("same.txt", 50),
        ]);
        let root_path = Path::new("/root");

        let before_json =
            serde_json::to_vec(&ExportEnvelope::wrap(root_path, before.clone())).unwrap();
        let after_json =
            serde_json::to_vec(&ExportEnvelope::wrap(root_path, after.clone())).unwrap();
        let streamed =
            diff_snapshot_readers(before_json.as_slice(), after_json.as_slice()).unwrap();
        assert_eq!(streamed, diff_trees(root_path, &before, root_path, &after));

        // Unsupported format_version and malformed structures fail cleanly.
        let v1 = br#"{"format_version":1,"tool_version":"0.1.0","root":{"path":"/r","disk_usage":0,"children":[]}}"#;
        let err = diff_snapshot_readers(v1.as_slice(), after_json.as_slice()).unwrap_err();
        assert!(err
            .to_string()
            .contains("Unsupported export format version 1"));

        for bad in [
            br#"[]"# as &[u8],
            br#"{"tool_version":"0.1.1","root":{"path":"/r","disk_usage":0,"children":[]}}"#,
            br#"{"format_version":2,"tool_version":"0.1.1"}"#,
            br#"{"format_version":2,"root":{"path":"/r","disk_usage":0,"children":[]}}"#,
            br#"{"format_version":2,"format_version":2,"tool_version":"0.1.1","root":{}}"#,
            br#"{"format_version":2,"tool_version":"0.1.1","root":[]}"#,
            br#"{"format_version":2,"tool_version":"0.1.1","root":{"path":"/r","disk_usage":0,"children":[]}}"#,
            br#"{"format_version":2,"tool_version":"0.1.1","root":{"name":"r","path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"children":{}}}"#,
            br#"{"format_version":2,"tool_version":"0.1.1","root":{"name":"r","path":"/r","path":"/r2","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"children":[]}}"#,
        ] {
            assert!(
                diff_snapshot_readers(bad, after_json.as_slice()).is_err(),
                "expected error for {}",
                String::from_utf8_lossy(bad)
            );
            // Match ExportEnvelope::Deserialize rejection parity.
            assert!(serde_json::from_slice::<ExportEnvelope>(bad).is_err());
        }

        // Unknown fields stay ignored, matching derived Deserialize.
        let extra_json = br#"{"format_version":2,"tool_version":"0.1.1","extra_env":1,"root":{"name":"r","path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"extra_node":true,"children":[]}}"#;
        let _ = diff_snapshot_readers(extra_json.as_slice(), extra_json.as_slice()).unwrap();
    }

    #[test]
    fn duplicate_paths_preserve_last_wins_without_inflating_totals() {
        use crate::fs::entry::ExportEnvelope;

        let before = tree(vec![file("dup.txt", 10), file("dup.txt", 20)]);
        let after = tree(vec![
            file("dup.txt", 30),
            file("dup.txt", 50),
            file("new_dup.txt", 5),
            file("new_dup.txt", 15),
        ]);
        let root_path = Path::new("/root");
        let report = diff_trees(root_path, &before, root_path, &after);
        assert_eq!(report.added_count, 1);
        assert_eq!(report.added_bytes, 15);
        assert_eq!(report.grown.len(), 2);
        let dup = report
            .grown
            .iter()
            .find(|d| d.path == Path::new("/root/dup.txt"))
            .expect("/root/dup.txt growth entry");
        assert_eq!(dup.before_bytes, 20);
        assert_eq!(dup.after_bytes, 50);

        let before_json = serde_json::to_vec(&ExportEnvelope::wrap(root_path, before)).unwrap();
        let after_json = serde_json::to_vec(&ExportEnvelope::wrap(root_path, after)).unwrap();
        let streamed =
            diff_snapshot_readers(before_json.as_slice(), after_json.as_slice()).unwrap();
        assert_eq!(streamed, report);
    }

    #[test]
    fn partial_snapshots_flag_and_warn_across_tree_and_stream_diffs() {
        use crate::fs::entry::ExportEnvelope;

        let root_path = Path::new("/root");
        let full = tree(vec![file("keep.txt", 100), file("sub.txt", 200)]);
        let mut partial = tree(vec![file("keep.txt", 100)]);
        partial.is_complete = false;

        for (before, after, expect_before, expect_after, expected_phrase) in [
            (
                &partial,
                &full,
                true,
                false,
                "before snapshot is a partial scan",
            ),
            (
                &full,
                &partial,
                false,
                true,
                "after snapshot is a partial scan",
            ),
            (
                &partial,
                &partial,
                true,
                true,
                "both snapshots are partial scans",
            ),
        ] {
            let tree_report = diff_trees(root_path, before, root_path, after);
            assert_eq!(tree_report.before_incomplete, expect_before);
            assert_eq!(tree_report.after_incomplete, expect_after);
            let rendered = tree_report.to_string();
            assert!(rendered.contains("Warning:"));
            assert!(rendered.contains(expected_phrase));

            let before_json =
                serde_json::to_vec(&ExportEnvelope::wrap(root_path, before.clone())).unwrap();
            let after_json =
                serde_json::to_vec(&ExportEnvelope::wrap(root_path, after.clone())).unwrap();
            let streamed =
                diff_snapshot_readers(before_json.as_slice(), after_json.as_slice()).unwrap();
            assert_eq!(streamed, tree_report);
        }

        let complete = diff_trees(root_path, &full, root_path, &full);
        assert!(!complete.to_string().contains("Warning:"));

        // Partial baseline with an expanded subtree warns about growth as well.
        let mut partial_dir = FileEntry::new_dir(
            "dir".to_string(),
            1,
            10,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        partial_dir.is_complete = false;
        partial_dir.disk_usage = 40;
        let partial_parent = tree(vec![partial_dir]);
        let mut full_dir = FileEntry::new_dir(
            "dir".to_string(),
            1,
            10,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        full_dir.children = vec![file("inner.bin", 500)];
        full_dir.disk_usage = 540;
        let full_parent = tree(vec![full_dir]);
        let growth_report = diff_trees(root_path, &partial_parent, root_path, &full_parent);
        assert!(growth_report
            .grown
            .iter()
            .any(|d| d.path == Path::new("/root/dir")));
        let rendered_growth = growth_report.to_string();
        assert!(rendered_growth.contains("grew"));
        assert!(rendered_growth.contains("partial scan"));
    }

    #[test]
    fn streaming_diff_validates_child_names_and_ancestry_in_any_key_order() {
        use crate::fs::entry::ExportEnvelope;

        let child_node = |name: &str, path: &str| {
            format!(
                r#"{{"name":"{name}","path":"{path}","size":1,"disk_usage":1,"reclaimable":1,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":false,"is_symlink":false,"dev":1,"ino":2,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true,"children":[]}}"#
            )
        };
        let path_first_node = |path: &str, name: &str| {
            format!(
                r#"{{"path":"{path}","name":"{name}","size":1,"disk_usage":1,"reclaimable":1,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":false,"is_symlink":false,"dev":1,"ino":2,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true,"children":[]}}"#
            )
        };
        let baseline = br#"{"format_version":2,"tool_version":"0.2.0","root":{"name":"r","path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true,"children":[]}}"#;

        // Valid key-reordered shapes: path-first child, children-first sub, children-first root,
        // plus children-first under root "/", and empty relative root "".
        let valid_reordered = format!(
            r#"{{"format_version":2,"tool_version":"0.2.0","root":{{"name":"r","children":[{{"children":[{}],"name":"sub","path":"/r/sub","size":1,"disk_usage":1,"reclaimable":0,"items_count":2,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":3,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true}},{}],"path":"/r","size":2,"disk_usage":2,"reclaimable":0,"items_count":3,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true}}}}"#,
            path_first_node("/r/sub/leaf", "leaf"),
            child_node("peer", "/r/peer"),
        );
        let report =
            diff_snapshot_readers(baseline.as_slice(), valid_reordered.as_bytes()).unwrap();
        assert_eq!(report.added_count, 3);
        assert!(serde_json::from_str::<ExportEnvelope>(&valid_reordered).is_ok());

        for (root_name, root_path_str, child_p) in [("/", "/", "/top"), ("", "", "rel")] {
            let reordered_special = format!(
                r#"{{"format_version":2,"tool_version":"0.2.0","root":{{"name":"{root_name}","children":[{}],"path":"{root_path_str}","size":1,"disk_usage":1,"reclaimable":0,"items_count":2,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true}}}}"#,
                child_node(child_p.trim_start_matches('/'), child_p),
            );
            assert!(
                diff_snapshot_readers(baseline.as_slice(), reordered_special.as_bytes()).is_ok()
            );
        }

        for bad_json in [
            format!(
                r#"{{"format_version":2,"tool_version":"0.2.0","root":{{"name":"r","path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true,"children":[{}]}}}}"#,
                child_node("../escape", "/r/../escape")
            ),
            format!(
                r#"{{"format_version":2,"tool_version":"0.2.0","root":{{"name":"r","path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true,"children":[{}]}}}}"#,
                child_node("f", "/wrong/f")
            ),
            format!(
                r#"{{"format_version":2,"tool_version":"0.2.0","root":{{"name":"r","path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true,"children":[{}]}}}}"#,
                path_first_node("/wrong/f", "f")
            ),
            format!(
                r#"{{"format_version":2,"tool_version":"0.2.0","root":{{"name":"r","path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true,"children":[{{"children":[{}],"path":"/r/sub","name":"sub","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":3,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true}}]}}}}"#,
                child_node("leaf", "/wrong/leaf")
            ),
            format!(
                r#"{{"format_version":2,"tool_version":"0.2.0","root":{{"name":"r","children":[{}],"path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true}}}}"#,
                child_node("f", "/wrong/f")
            ),
            format!(
                r#"{{"format_version":2,"tool_version":"0.2.0","root":{{"name":"r","children":[{},{}],"path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true}}}}"#,
                child_node("a", "/r/a"),
                child_node("b", "/other/b"),
            ),
            format!(
                r#"{{"format_version":2,"tool_version":"0.2.0","root":{{"name":"r","children":[{}],"path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true}}}}"#,
                child_node("leaf", "/r/unrelated")
            ),
            format!(
                r#"{{"format_version":2,"tool_version":"0.2.0","root":{{"name":"r","children":[{}],"path":"/r","size":0,"disk_usage":0,"reclaimable":0,"items_count":1,"safe_reclaimable":0,"safe_items":0,"is_dir":true,"is_symlink":false,"dev":1,"ino":1,"ghost_kind":"None","delete_safety":"UserData","has_err":false,"is_complete":true}}}}"#,
                child_node("leaf", "/r/xleaf")
            ),
        ] {
            assert!(
                diff_snapshot_readers(bad_json.as_bytes(), baseline.as_slice()).is_err(),
                "expected rejection for {bad_json}"
            );
            assert!(serde_json::from_str::<ExportEnvelope>(&bad_json).is_err());
        }
    }
}

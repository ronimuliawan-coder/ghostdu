//! Snapshot diffing: compare two exported trees path by path.
//!
//! Sizes are on-disk bytes (`disk_usage`), so directory rollups reflect real
//! block consumption. All lists sort by delta magnitude, then path, so output
//! is deterministic across runs.

use crate::fs::entry::{
    mark_field, require_fields, DeleteSafety, EnvelopeField, FileEntry, GhostKind, NodeField,
    PathCursor, ENV_FORMAT_VERSION, ENV_ROOT, ENV_TOOL_VERSION, EXPORT_FORMAT_VERSION,
    NODE_CHILDREN, NODE_DELETE_SAFETY, NODE_DEV, NODE_DISK_USAGE, NODE_GHOST_KIND, NODE_HAS_ERR,
    NODE_INO, NODE_IS_COMPLETE, NODE_IS_DIR, NODE_IS_SYMLINK, NODE_ITEMS_COUNT, NODE_MTIME_SECS,
    NODE_NAME, NODE_OWN_MTIME_SECS, NODE_PATH, NODE_RECLAIMABLE, NODE_SAFE_ITEMS,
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

    fn change(&self) -> i128 {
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
}

#[derive(Clone, Copy)]
enum DiffSlot {
    Before(u64),
    After(u64),
    Both(u64, u64),
}

fn collect_before(root_path: &Path, root: &FileEntry, map: &mut HashMap<PathBuf, DiffSlot>) {
    fn walk(entry: &FileEntry, cursor: &mut PathCursor, map: &mut HashMap<PathBuf, DiffSlot>) {
        map.insert(
            cursor.as_path().to_path_buf(),
            DiffSlot::Before(entry.disk_usage),
        );
        for child in &entry.children {
            let saved = cursor.push_entry_name(&child.name);
            walk(child, cursor, map);
            cursor.pop_to(saved);
        }
    }
    let mut cursor = PathCursor::new(root_path);
    walk(root, &mut cursor, map);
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

fn walk_after(root_path: &Path, root: &FileEntry, map: &mut HashMap<PathBuf, DiffSlot>) {
    fn walk(entry: &FileEntry, cursor: &mut PathCursor, map: &mut HashMap<PathBuf, DiffSlot>) {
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
            walk(child, cursor, map);
            cursor.pop_to(saved);
        }
    }
    let mut cursor = PathCursor::new(root_path);
    walk(root, &mut cursor, map);
}

fn finalize_report<K: Into<PathBuf>>(map: HashMap<K, DiffSlot>) -> DiffReport {
    let mut report = DiffReport::default();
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
    collect_before(before_root_path, before, &mut map);
    walk_after(after_root_path, after, &mut map);
    finalize_report(map)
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

struct ChildrenSeed<'a, F>(&'a mut F);

impl<'de, 'a, F: FnMut(PathBuf, u64)> DeserializeSeed<'de> for ChildrenSeed<'a, F> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de, 'a, F: FnMut(PathBuf, u64)> Visitor<'de> for ChildrenSeed<'a, F> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a sequence of FileEntry objects")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(NodeSeed(&mut *self.0))?.is_some() {}
        Ok(())
    }
}

struct NodeSeed<'a, F>(&'a mut F);

impl<'de, 'a, F: FnMut(PathBuf, u64)> DeserializeSeed<'de> for NodeSeed<'a, F> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de, 'a, F: FnMut(PathBuf, u64)> Visitor<'de> for NodeSeed<'a, F> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a FileEntry object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = 0u32;
        let mut path: Option<PathBuf> = None;
        let mut disk_usage: Option<u64> = None;
        while let Some(key) = map.next_key::<NodeField>()? {
            match key {
                NodeField::Name => {
                    mark_field(&mut seen, NODE_NAME, "name")?;
                    let _: String = map.next_value()?;
                }
                NodeField::Path => {
                    mark_field(&mut seen, NODE_PATH, "path")?;
                    path = Some(map.next_value()?);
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
                    let _: bool = map.next_value()?;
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
                    map.next_value_seed(ChildrenSeed(&mut *self.0))?;
                }
                NodeField::Other => {
                    let _: IgnoredAny = map.next_value()?;
                }
            }
        }
        require_fields(seen, REQUIRED_NODE_FIELDS)?;
        (self.0)(path.unwrap(), disk_usage.unwrap());
        Ok(())
    }
}

struct EnvelopeSeed<'a, F>(&'a mut F);

impl<'de, 'a, F: FnMut(PathBuf, u64)> DeserializeSeed<'de> for EnvelopeSeed<'a, F> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de, 'a, F: FnMut(PathBuf, u64)> Visitor<'de> for EnvelopeSeed<'a, F> {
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
                    map.next_value_seed(NodeSeed(&mut *self.0))?;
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
) -> Result<(), serde_json::Error> {
    let mut de = serde_json::Deserializer::from_reader(reader);
    EnvelopeSeed(&mut on_node).deserialize(&mut de)?;
    de.end()
}

/// Compare two exported JSON snapshots without materializing `FileEntry` trees.
/// Holds one combined `(path -> before/after bytes)` map while validating every
/// required `ExportEnvelope` and `FileEntry` field and type during streaming (audit M15).
pub fn diff_snapshot_readers<R1: Read, R2: Read>(
    before_reader: R1,
    after_reader: R2,
) -> Result<DiffReport, Box<dyn std::error::Error>> {
    let mut map = HashMap::new();
    stream_envelope(before_reader, |path, disk_usage| {
        map.insert(path, DiffSlot::Before(disk_usage));
    })?;

    stream_envelope(after_reader, |path, after_bytes| {
        insert_after(&mut map, path, after_bytes);
    })?;

    Ok(finalize_report(map))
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
}

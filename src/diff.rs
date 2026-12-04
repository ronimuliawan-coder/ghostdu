//! Snapshot diffing: compare two exported trees path by path.
//!
//! Sizes are on-disk bytes (`disk_usage`), so directory rollups reflect real
//! block consumption. All lists sort by delta magnitude, then path, so output
//! is deterministic across runs.

use crate::fs::entry::{DeleteSafety, FileEntry, GhostKind, EXPORT_FORMAT_VERSION};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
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

fn collect_before<'a>(root: &'a FileEntry, map: &mut HashMap<&'a Path, DiffSlot>) {
    map.insert(root.path.as_path(), DiffSlot::Before(root.disk_usage));
    for child in &root.children {
        collect_before(child, map);
    }
}

fn insert_after<K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, DiffSlot>,
    path: K,
    after_bytes: u64,
) {
    map.entry(path)
        .and_modify(|slot| {
            *slot = match *slot {
                DiffSlot::Before(before) | DiffSlot::Both(before, _) => {
                    DiffSlot::Both(before, after_bytes)
                }
                DiffSlot::After(_) => DiffSlot::After(after_bytes),
            };
        })
        .or_insert(DiffSlot::After(after_bytes));
}

fn walk_after<'a>(root: &'a FileEntry, map: &mut HashMap<&'a Path, DiffSlot>) {
    insert_after(map, root.path.as_path(), root.disk_usage);
    for child in &root.children {
        walk_after(child, map);
    }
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

/// Compare two scanned trees using one shared `HashMap<&Path, DiffSlot>`,
/// preserving last-wins semantics for any duplicate paths without cloning
/// `PathBuf` keys for unchanged/non-top-10 entries.
pub fn diff_trees(before: &FileEntry, after: &FileEntry) -> DiffReport {
    let mut map = HashMap::new();
    collect_before(before, &mut map);
    walk_after(after, &mut map);
    finalize_report(map)
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum EnvelopeField {
    FormatVersion,
    ToolVersion,
    Root,
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum NodeField {
    Name,
    Path,
    Size,
    DiskUsage,
    Reclaimable,
    ItemsCount,
    SafeReclaimable,
    SafeItems,
    IsDir,
    IsSymlink,
    Dev,
    Ino,
    GhostKind,
    DeleteSafety,
    HasErr,
    IsComplete,
    MtimeSecs,
    OwnMtimeSecs,
    Children,
    #[serde(other)]
    Other,
}

const ENV_FORMAT_VERSION: u32 = 1 << 0;
const ENV_TOOL_VERSION: u32 = 1 << 1;
const ENV_ROOT: u32 = 1 << 2;

const REQUIRED_ENV_FIELDS: &[(u32, &str)] = &[
    (ENV_FORMAT_VERSION, "format_version"),
    (ENV_TOOL_VERSION, "tool_version"),
    (ENV_ROOT, "root"),
];

const NODE_NAME: u32 = 1 << 0;
const NODE_PATH: u32 = 1 << 1;
const NODE_SIZE: u32 = 1 << 2;
const NODE_DISK_USAGE: u32 = 1 << 3;
const NODE_RECLAIMABLE: u32 = 1 << 4;
const NODE_ITEMS_COUNT: u32 = 1 << 5;
const NODE_SAFE_RECLAIMABLE: u32 = 1 << 6;
const NODE_SAFE_ITEMS: u32 = 1 << 7;
const NODE_IS_DIR: u32 = 1 << 8;
const NODE_IS_SYMLINK: u32 = 1 << 9;
const NODE_DEV: u32 = 1 << 10;
const NODE_INO: u32 = 1 << 11;
const NODE_GHOST_KIND: u32 = 1 << 12;
const NODE_DELETE_SAFETY: u32 = 1 << 13;
const NODE_HAS_ERR: u32 = 1 << 14;
const NODE_CHILDREN: u32 = 1 << 15;
const NODE_IS_COMPLETE: u32 = 1 << 16;
const NODE_MTIME_SECS: u32 = 1 << 17;
const NODE_OWN_MTIME_SECS: u32 = 1 << 18;

const REQUIRED_NODE_FIELDS: &[(u32, &str)] = &[
    (NODE_NAME, "name"),
    (NODE_PATH, "path"),
    (NODE_SIZE, "size"),
    (NODE_DISK_USAGE, "disk_usage"),
    (NODE_RECLAIMABLE, "reclaimable"),
    (NODE_ITEMS_COUNT, "items_count"),
    (NODE_SAFE_RECLAIMABLE, "safe_reclaimable"),
    (NODE_SAFE_ITEMS, "safe_items"),
    (NODE_IS_DIR, "is_dir"),
    (NODE_IS_SYMLINK, "is_symlink"),
    (NODE_DEV, "dev"),
    (NODE_INO, "ino"),
    (NODE_GHOST_KIND, "ghost_kind"),
    (NODE_DELETE_SAFETY, "delete_safety"),
    (NODE_HAS_ERR, "has_err"),
    (NODE_CHILDREN, "children"),
];

fn mark_field<E: de::Error>(seen: &mut u32, bit: u32, name: &'static str) -> Result<(), E> {
    if (*seen & bit) != 0 {
        return Err(E::duplicate_field(name));
    }
    *seen |= bit;
    Ok(())
}

fn require_fields<E: de::Error>(seen: u32, required: &[(u32, &'static str)]) -> Result<(), E> {
    for &(bit, name) in required {
        if (seen & bit) == 0 {
            return Err(E::missing_field(name));
        }
    }
    Ok(())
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

    fn file(path: &str, disk_usage: u64) -> FileEntry {
        FileEntry::new_file(
            path.to_string(),
            PathBuf::from(path),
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
            PathBuf::from("/root"),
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
            file("/root/gone.txt", 100),
            file("/root/gone2.txt", 200),
            file("/root/grow.txt", 100),
            file("/root/same.txt", 100),
            file("/root/shrink2.txt", 200),
            file("/root/steady.txt", 100),
        ];
        let before = tree(before_children);
        let after = tree(vec![
            file("/root/grow.txt", 300),
            file("/root/new.txt", 50),
            file("/root/new2.txt", 60),
            file("/root/same.txt", 50),
            file("/root/shrink2.txt", 80),
            file("/root/steady.txt", 100),
        ]);
        let report = diff_trees(&before, &after);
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
        let after = tree(vec![file("/root/evil\u{1b}]0;pwned\u{7}.txt", 10)]);
        let report = diff_trees(&before, &after).to_string();
        assert!(!report.contains('\u{1b}'));
        assert!(!report.contains('\u{7}'));
        assert!(report.contains("evil\u{241b}]0;pwned\u{2407}.txt"));
    }

    #[test]
    fn header_totals_cover_unlisted_paths() {
        let before = tree(vec![]);
        let after = tree(
            (0..12u64)
                .map(|i| file(&format!("/root/f{i:02}.txt"), 100 + i))
                .collect(),
        );
        let report = diff_trees(&before, &after);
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
            file("/root/shrank_huge.bin", u64::MAX),
            file("/root/removed_a.bin", u64::MAX - 10),
            file("/root/removed_b.bin", 100),
        ]);
        let after = tree(vec![
            file("/root/shrank_huge.bin", 1),
            file("/root/grew_huge.bin", u64::MAX),
            file("/root/added_b.bin", 100),
        ]);
        let report = diff_trees(&before, &after);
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
            file("/root/gone.txt", 200),
            file("/root/grow.txt", 100),
            file("/root/shrink.txt", 300),
            file("/root/same.txt", 50),
        ]);
        let after = tree(vec![
            file("/root/new.txt", 90),
            file("/root/grow.txt", 400),
            file("/root/shrink.txt", 120),
            file("/root/same.txt", 50),
        ]);

        let before_json = serde_json::to_vec(&ExportEnvelope::wrap(before.clone())).unwrap();
        let after_json = serde_json::to_vec(&ExportEnvelope::wrap(after.clone())).unwrap();
        let streamed =
            diff_snapshot_readers(before_json.as_slice(), after_json.as_slice()).unwrap();
        assert_eq!(streamed, diff_trees(&before, &after));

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

        let before = tree(vec![file("/root/dup.txt", 10), file("/root/dup.txt", 20)]);
        let after = tree(vec![
            file("/root/dup.txt", 30),
            file("/root/dup.txt", 50),
            file("/root/new_dup.txt", 5),
            file("/root/new_dup.txt", 15),
        ]);
        let report = diff_trees(&before, &after);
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

        let before_json = serde_json::to_vec(&ExportEnvelope::wrap(before)).unwrap();
        let after_json = serde_json::to_vec(&ExportEnvelope::wrap(after)).unwrap();
        let streamed =
            diff_snapshot_readers(before_json.as_slice(), after_json.as_slice()).unwrap();
        assert_eq!(streamed, report);
    }
}

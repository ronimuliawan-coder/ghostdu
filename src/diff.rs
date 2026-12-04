//! Snapshot diffing: compare two exported trees path by path.
//!
//! Sizes are on-disk bytes (`disk_usage`), so directory rollups reflect real
//! block consumption. All lists sort by delta magnitude, then path, so output
//! is deterministic across runs.

use crate::fs::entry::{FileEntry, EXPORT_FORMAT_VERSION};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt;
use std::hash::BuildHasher;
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

fn collect_before<'a>(root: &'a FileEntry, map: &mut HashMap<&'a Path, u64>) {
    map.insert(root.path.as_path(), root.disk_usage);
    for child in &root.children {
        collect_before(child, map);
    }
}

fn record_after<K, S>(
    before_map: &mut HashMap<K, u64, S>,
    report: &mut DiffReport,
    path: &Path,
    after_bytes: u64,
) where
    K: std::borrow::Borrow<Path> + Eq + std::hash::Hash,
    S: BuildHasher,
{
    match before_map.remove(path) {
        None => {
            report.added_count += 1;
            report.added_bytes = report.added_bytes.saturating_add(after_bytes);
            let delta = Delta::between(path.to_path_buf(), 0, after_bytes);
            insert_top10(&mut report.added, delta, |a, b| {
                b.after_bytes
                    .cmp(&a.after_bytes)
                    .then_with(|| a.path.cmp(&b.path))
            });
        }
        Some(before_bytes) => {
            if after_bytes > before_bytes {
                let delta = Delta::between(path.to_path_buf(), before_bytes, after_bytes);
                insert_top10(&mut report.grown, delta, |a, b| {
                    b.change()
                        .cmp(&a.change())
                        .then_with(|| a.path.cmp(&b.path))
                });
            } else if after_bytes < before_bytes {
                let delta = Delta::between(path.to_path_buf(), before_bytes, after_bytes);
                insert_top10(&mut report.shrunk, delta, |a, b| {
                    a.change()
                        .cmp(&b.change())
                        .then_with(|| a.path.cmp(&b.path))
                });
            }
        }
    }
}

fn finish_removed<K, S>(before_map: HashMap<K, u64, S>, report: &mut DiffReport)
where
    K: Into<PathBuf>,
{
    for (path, before_bytes) in before_map {
        report.removed_count += 1;
        report.removed_bytes = report.removed_bytes.saturating_add(before_bytes);
        let delta = Delta::between(path.into(), before_bytes, 0);
        insert_top10(&mut report.removed, delta, |a, b| {
            b.before_bytes
                .cmp(&a.before_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });
    }
}

fn walk_after<'a, S: BuildHasher>(
    root: &'a FileEntry,
    before_map: &mut HashMap<&'a Path, u64, S>,
    report: &mut DiffReport,
) {
    record_after(before_map, report, root.path.as_path(), root.disk_usage);
    for child in &root.children {
        walk_after(child, before_map, report);
    }
}

/// Compare two scanned trees. Only `before` is indexed (as borrowed `&Path`
/// keys), while `after` walks directly against it and leftover entries become
/// removals — avoiding a second map and per-node `PathBuf` clones.
pub fn diff_trees(before: &FileEntry, after: &FileEntry) -> DiffReport {
    let mut before_map = HashMap::new();
    collect_before(before, &mut before_map);

    let mut report = DiffReport::default();
    walk_after(after, &mut before_map, &mut report);
    finish_removed(before_map, &mut report);
    report
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum EnvelopeField {
    FormatVersion,
    Root,
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum NodeField {
    Path,
    DiskUsage,
    Children,
    #[serde(other)]
    Other,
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
        let mut path: Option<PathBuf> = None;
        let mut disk_usage: Option<u64> = None;
        while let Some(key) = map.next_key::<NodeField>()? {
            match key {
                NodeField::Path => path = Some(map.next_value()?),
                NodeField::DiskUsage => disk_usage = Some(map.next_value()?),
                NodeField::Children => map.next_value_seed(ChildrenSeed(&mut *self.0))?,
                NodeField::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let path = path.ok_or_else(|| de::Error::missing_field("path"))?;
        let disk_usage = disk_usage.ok_or_else(|| de::Error::missing_field("disk_usage"))?;
        (self.0)(path, disk_usage);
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
        let mut format_version: Option<u32> = None;
        let mut saw_root = false;
        while let Some(key) = map.next_key::<EnvelopeField>()? {
            match key {
                EnvelopeField::FormatVersion => {
                    let version: u32 = map.next_value()?;
                    validate_format_version(version)?;
                    format_version = Some(version);
                }
                EnvelopeField::Root => {
                    map.next_value_seed(NodeSeed(&mut *self.0))?;
                    saw_root = true;
                }
                EnvelopeField::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        if format_version.is_none() {
            return Err(de::Error::missing_field("format_version"));
        }
        if !saw_root {
            return Err(de::Error::missing_field("root"));
        }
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
/// Only `before`'s `(path, disk_usage)` map is held in memory while `after`
/// streams directly against it (audit M15).
pub fn diff_snapshot_readers<R1: Read, R2: Read>(
    before_reader: R1,
    after_reader: R2,
) -> Result<DiffReport, Box<dyn std::error::Error>> {
    let mut before_map = HashMap::new();
    stream_envelope(before_reader, |path, disk_usage| {
        before_map.insert(path, disk_usage);
    })?;

    let mut report = DiffReport::default();
    stream_envelope(after_reader, |path, after_bytes| {
        record_after(&mut before_map, &mut report, &path, after_bytes);
    })?;

    finish_removed(before_map, &mut report);
    Ok(report)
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
            br#"{"format_version":2}"#,
            br#"{"format_version":2,"root":[]}"#,
            br#"{"format_version":2,"root":{"disk_usage":0,"children":[]}}"#,
            br#"{"format_version":2,"root":{"path":"/r","children":[]}}"#,
            br#"{"format_version":2,"root":{"path":"/r","disk_usage":0,"children":{}}}"#,
        ] {
            assert!(
                diff_snapshot_readers(bad, after_json.as_slice()).is_err(),
                "expected error for {}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}

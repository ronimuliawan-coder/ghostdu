use crate::fs::entry::{
    format_count_short, format_size, sanitize_control_chars, truncate_end_by_width, EntryName,
    FileEntry,
};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::path::Path;

pub const NO_EXT_LABEL: &str = "<no ext>";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionBucket {
    pub label: String,
    pub bytes: u64,
    pub files: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionBreakdown {
    pub total_bytes: u64,
    pub total_files: usize,
    pub has_unknown_kinds: bool,
    pub rows: Vec<ExtensionBucket>,
    pub other_types: usize,
    pub other_bytes: u64,
    pub other_files: usize,
}

impl ExtensionBreakdown {
    pub(crate) fn count_label(&self) -> &'static str {
        if self.has_unknown_kinds {
            "entries"
        } else {
            "files"
        }
    }
}

/// Normalized, control-char-sanitized extension label (`.rs`, `.iso`, or `<no ext>`).
/// Leading-dot files without another dot (e.g. `.gitignore`) map to `<no ext>`.
pub fn extension_label(name: &EntryName) -> String {
    match Path::new(name.as_os_str()).extension() {
        Some(ext) => {
            let lossy = ext.to_string_lossy();
            let clean = sanitize_control_chars(&lossy);
            format!(".{}", clean.to_ascii_lowercase())
        }
        None => NO_EXT_LABEL.to_string(),
    }
}

/// Pure in-memory aggregation of regular files beneath `root`, grouped by extension
/// and sorted descending by active byte mode. Saturates on large totals and folds
/// rows past `max_rows` into `Other (N types)`.
pub fn collect_extension_breakdown(
    root: &FileEntry,
    apparent_size: bool,
    max_rows: usize,
) -> ExtensionBreakdown {
    let mut totals: HashMap<String, (u64, usize)> = HashMap::new();
    let mut total_bytes = 0u64;
    let mut total_files = 0usize;
    let mut has_unknown_kinds = false;
    let mut stack: Vec<&FileEntry> = vec![root];

    while let Some(node) = stack.pop() {
        if node.is_dir {
            for child in &node.children {
                stack.push(child);
            }
            continue;
        }
        if node.is_symlink || node.has_err || node.is_regular == Some(false) {
            continue;
        }
        has_unknown_kinds |= node.is_regular.is_none();
        let bytes = node.display_size(apparent_size);
        let label = extension_label(&node.name);
        let entry = totals.entry(label).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(bytes);
        entry.1 = entry.1.saturating_add(1);
        total_bytes = total_bytes.saturating_add(bytes);
        total_files = total_files.saturating_add(1);
    }

    let mut all: Vec<ExtensionBucket> = totals
        .into_iter()
        .map(|(label, (bytes, files))| ExtensionBucket {
            label,
            bytes,
            files,
        })
        .collect();
    all.sort_by(|a, b| {
        Reverse(a.bytes)
            .cmp(&Reverse(b.bytes))
            .then_with(|| Reverse(a.files).cmp(&Reverse(b.files)))
            .then_with(|| a.label.cmp(&b.label))
    });

    let split_at = max_rows.min(all.len());
    let remainder = all.split_off(split_at);
    let other_types = remainder.len();
    let mut other_bytes = 0u64;
    let mut other_files = 0usize;
    for bucket in remainder {
        other_bytes = other_bytes.saturating_add(bucket.bytes);
        other_files = other_files.saturating_add(bucket.files);
    }

    ExtensionBreakdown {
        total_bytes,
        total_files,
        has_unknown_kinds,
        rows: all,
        other_types,
        other_bytes,
        other_files,
    }
}

/// Format a plain-text extension breakdown report for `ghostdu --types`.
pub fn format_extension_report(
    root_path: &Path,
    breakdown: &ExtensionBreakdown,
    apparent_size: bool,
) -> String {
    let mode_label = if apparent_size { "apparent" } else { "disk" };
    let root_lossy = root_path.to_string_lossy();
    let clean_root = sanitize_control_chars(&root_lossy);
    let unit = breakdown.count_label();
    let mut out = format!(
        "File types under {clean_root} ({mode_label}, {} {unit}, {})\n",
        format_count_short(breakdown.total_files),
        format_size(breakdown.total_bytes)
    );
    if breakdown.rows.is_empty() {
        out.push_str("  No regular files found.\n");
        return out;
    }
    let denom = breakdown.total_bytes.max(1) as f64;
    for row in &breakdown.rows {
        let pct = ((row.bytes as f64 / denom) * 100.0).clamp(0.0, 100.0);
        let filled = ((pct / 100.0) * 10.0).round() as usize;
        let label = truncate_end_by_width(&row.label, 14);
        out.push_str(&format!(
            "  {label:<14} [{}{}] {:>5.1}%  {:>9}  ({} {unit})\n",
            "█".repeat(filled.min(10)),
            "░".repeat(10usize.saturating_sub(filled)),
            pct,
            format_size(row.bytes),
            format_count_short(row.files),
        ));
    }
    if breakdown.other_types > 0 {
        let pct = ((breakdown.other_bytes as f64 / denom) * 100.0).clamp(0.0, 100.0);
        out.push_str(&format!(
            "  Other ({} types) {:>5.1}%  {:>9}  ({} {unit})\n",
            breakdown.other_types,
            pct,
            format_size(breakdown.other_bytes),
            format_count_short(breakdown.other_files),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::entry::{DeleteSafety, GhostKind};
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn live_and_exported_reports_skip_special_files_and_label_legacy_counts() {
        use crate::fs::{scan_directory, ExportEnvelope};
        use std::sync::{atomic::AtomicBool, Arc};
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("real.txt"), b"data").unwrap();
        let _socket =
            std::os::unix::net::UnixListener::bind(dir.path().join("control.sock")).unwrap();
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            dir.path().join("stream.fifo"),
            rustix::fs::Mode::RWXU,
        )
        .unwrap();
        let tree = scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();
        let check = |root: &FileEntry| {
            let report = collect_extension_breakdown(root, true, 20);
            assert_eq!((report.total_files, report.total_bytes), (1, 4));
            assert_eq!(report.rows[0].label, ".txt");
        };
        check(&tree.root);
        let snapshot = ExportEnvelope::wrap(tree.root_path, tree.root);
        let bytes = serde_json::to_vec(&snapshot).unwrap();
        let read: ExportEnvelope = serde_json::from_slice(&bytes).unwrap();
        check(&read.root);
        crate::diff::diff_snapshot_readers(&bytes[..], &bytes[..]).unwrap();
        let mut old = serde_json::to_value(&snapshot).unwrap();
        for child in old["root"]["children"].as_array_mut().unwrap() {
            child.as_object_mut().unwrap().remove("is_regular");
        }
        let legacy: ExportEnvelope = serde_json::from_value(old).unwrap();
        let report = collect_extension_breakdown(&legacy.root, true, 20);
        assert!(format_extension_report(dir.path(), &report, true).contains("3 entries"));
    }

    #[test]
    fn groups_extensions_handles_dotfiles_symlinks_non_utf8_and_overflow() {
        let mut root = FileEntry::new_dir("root", 0, 0, GhostKind::None, DeleteSafety::UserData);
        let mut sub = FileEntry::new_dir("sub", 0, 0, GhostKind::None, DeleteSafety::UserData);
        sub.children.push(FileEntry::new_file(
            "a.ISO",
            10,
            20,
            false,
            1,
            1,
            GhostKind::VmOrIso,
            DeleteSafety::Recheck,
        ));
        sub.children.push(FileEntry::new_file(
            "b.iso",
            u64::MAX,
            u64::MAX,
            false,
            1,
            2,
            GhostKind::VmOrIso,
            DeleteSafety::Recheck,
        ));
        root.children.push(sub);
        root.children.push(FileEntry::new_file(
            ".gitignore",
            50,
            50,
            false,
            1,
            3,
            GhostKind::None,
            DeleteSafety::UserData,
        ));
        root.children.push(FileEntry::new_file(
            "README",
            30,
            30,
            false,
            1,
            4,
            GhostKind::None,
            DeleteSafety::UserData,
        ));
        root.children.push(FileEntry::new_file(
            "link.iso",
            999,
            999,
            true,
            1,
            5,
            GhostKind::None,
            DeleteSafety::UserData,
        ));
        root.children.push(FileEntry::new_file(
            "bad\x1b.log",
            12,
            12,
            false,
            1,
            6,
            GhostKind::LogFiles,
            DeleteSafety::Recheck,
        ));
        let non_utf8 = EntryName::from(OsString::from_vec(b"file.\xff".to_vec()));
        root.children.push(FileEntry::new_file(
            non_utf8,
            5,
            5,
            false,
            1,
            7,
            GhostKind::None,
            DeleteSafety::UserData,
        ));

        let bd = collect_extension_breakdown(&root, false, 2);
        assert_eq!(bd.total_files, 6);
        assert_eq!(bd.total_bytes, u64::MAX);
        assert_eq!(bd.rows.len(), 2);
        assert_eq!(bd.rows[0].label, ".iso");
        assert_eq!(bd.rows[0].files, 2);
        assert_eq!(bd.rows[1].label, NO_EXT_LABEL);
        assert_eq!(bd.rows[1].files, 2);
        assert_eq!(bd.rows[1].bytes, 80);
        assert_eq!(bd.other_types, 2);
        assert_eq!(bd.other_files, 2);
        assert_eq!(bd.other_bytes, 17);

        let text = format_extension_report(Path::new("/tmp/root"), &bd, true);
        assert!(text.contains("(apparent, 6 files,"));
        assert!(text.contains(".iso"));
        assert!(text.contains("<no ext>"));
        assert!(text.contains("Other (2 types)"));

        let empty = FileEntry::new_dir("empty", 0, 0, GhostKind::None, DeleteSafety::UserData);
        let empty_bd = collect_extension_breakdown(&empty, false, 10);
        let empty_text = format_extension_report(Path::new("/tmp/empty"), &empty_bd, false);
        assert!(empty_text.contains("No regular files found."));
    }
}

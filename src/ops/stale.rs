use crate::fs::entry::{format_size, sanitize_control_chars, DeleteSafety, FileEntry, PathCursor};
use std::path::{Path, PathBuf};

/// Default inactivity threshold (days) for stale dev-artifact detection.
pub const DEFAULT_STALE_DAYS: u64 = 90;

const DAY_SECS: i64 = 86_400;

/// Directory names recognized as regenerable developer build/dependency caches.
pub fn is_dev_artifact_dir(name: &str) -> bool {
    matches!(
        name,
        "target"
            | "node_modules"
            | ".venv"
            | "venv"
            | ".gradle"
            | ".next"
            | ".nuxt"
            | ".svelte-kit"
            | ".turbo"
            | "build"
            | "dist"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleDevArtifact {
    pub path: PathBuf,
    pub project_path: PathBuf,
    pub size: u64,
    pub last_source_mtime: i64,
    pub idle_days: u64,
    pub safety: DeleteSafety,
}

/// Computes the newest `mtime_secs` beneath `project` excluding `.git`,
/// symlinks, and known dev-artifact directories so touched caches do not mask
/// dormant projects and old build dirs inside active projects do not trigger.
fn newest_source_mtime(project: &FileEntry) -> i64 {
    let mut newest = 0i64;
    let mut stack: Vec<&FileEntry> = project.children.iter().collect();
    while let Some(node) = stack.pop() {
        if node.is_symlink {
            continue;
        }
        if node.is_dir {
            let name = node.name.as_os_str().to_string_lossy();
            if name == ".git" || is_dev_artifact_dir(&name) {
                continue;
            }
            newest = newest.max(node.own_mtime_secs);
            for child in &node.children {
                stack.push(child);
            }
        } else if node.mtime_secs > newest {
            newest = node.mtime_secs;
        }
    }
    newest
}

/// Walks the scanned tree in memory to locate dev-artifact directories whose
/// enclosing project has had no source edits for at least `stale_days`.
/// Never follows symlinks, skips `DeleteSafety::System`, preserves each
/// artifact's original `DeleteSafety` tier (never promoting `RECHECK` to `SAFE`),
/// and does not descend inside matched artifact directories.
pub fn collect_stale_dev_artifacts(
    root_path: &Path,
    root: &FileEntry,
    now_secs: i64,
    stale_days: u64,
) -> Vec<StaleDevArtifact> {
    if !root.is_dir || root.is_symlink {
        return Vec::new();
    }
    let mut results = Vec::new();
    let mut cursor = PathCursor::new(root_path);
    walk_projects(root, &mut cursor, now_secs, stale_days, &mut results);
    results.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.path.cmp(&b.path)));
    results
}

fn walk_projects(
    dir: &FileEntry,
    cursor: &mut PathCursor,
    now_secs: i64,
    stale_days: u64,
    out: &mut Vec<StaleDevArtifact>,
) {
    let mut lazy_source_mtime: Option<i64> = None;
    for child in &dir.children {
        if !child.is_dir || child.is_symlink {
            continue;
        }
        let name = child.name.as_os_str().to_string_lossy();
        if name == ".git" {
            continue;
        }
        let saved = cursor.push_entry_name(&child.name);
        if is_dev_artifact_dir(&name) {
            if dir.is_complete
                && !dir.has_err
                && !dir.has_excluded_descendant()
                && child.is_complete
                && !child.has_err
                && !child.has_excluded_descendant()
                && !child.contains_recheck()
                && child.delete_safety != DeleteSafety::System
            {
                let src_mtime = *lazy_source_mtime.get_or_insert_with(|| newest_source_mtime(dir));
                if src_mtime > 0 {
                    let idle_days = (now_secs.saturating_sub(src_mtime) / DAY_SECS).max(0) as u64;
                    if idle_days >= stale_days {
                        let path = cursor.as_path().to_path_buf();
                        let project_path = path
                            .parent()
                            .map(|p| p.to_path_buf())
                            .unwrap_or_else(|| path.clone());
                        out.push(StaleDevArtifact {
                            path,
                            project_path,
                            size: child.disk_usage,
                            last_source_mtime: src_mtime,
                            idle_days,
                            safety: child.delete_safety,
                        });
                    }
                }
            }
        } else if !child.rule_recheck() {
            walk_projects(child, cursor, now_secs, stale_days, out);
        }
        cursor.pop_to(saved);
    }
}

/// Format a plain-text report for `ghostdu --stale-artifacts`.
pub fn format_stale_artifacts_report(
    root_path: &Path,
    artifacts: &[StaleDevArtifact],
    stale_days: u64,
) -> String {
    let root_lossy = root_path.to_string_lossy();
    let clean_root = sanitize_control_chars(&root_lossy);
    let total: u64 = artifacts
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size));
    let mut out = format!(
        "Stale dev artifacts under {clean_root} (project idle ≥ {stale_days}d): {} items, {}\n",
        artifacts.len(),
        format_size(total),
    );
    if artifacts.is_empty() {
        out.push_str("  No stale dev artifacts found.\n");
        return out;
    }
    for item in artifacts {
        let path_lossy = item.path.to_string_lossy();
        let clean_path = sanitize_control_chars(&path_lossy);
        out.push_str(&format!(
            "  [{:<7}] {:>9}  {:>4}d idle  {clean_path}\n",
            item.safety.badge(),
            format_size(item.size),
            item.idle_days,
        ));
    }
    out.push_str("Note: RECHECK entries require explicit selection; --trash/--delete --yes never removes them.\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::entry::GhostKind;

    fn file_with_mtime(name: &str, disk: u64, mtime_secs: i64) -> FileEntry {
        let mut f = FileEntry::new_file(
            name,
            disk,
            disk,
            false,
            1,
            1,
            GhostKind::None,
            DeleteSafety::UserData,
        );
        f.mtime_secs = mtime_secs;
        f
    }

    #[test]
    fn distinguishes_active_vs_stale_projects_and_skips_symlinks_and_nested_artifacts() {
        let now = 2_000_000_000i64;
        let old = now - 140 * DAY_SECS;
        let fresh = now - 2 * DAY_SECS;

        let mut root = FileEntry::new_dir("ws", 0, 0, GhostKind::None, DeleteSafety::UserData);

        // Active repo with old target/ must NOT appear stale.
        let mut active =
            FileEntry::new_dir("active", 0, 0, GhostKind::None, DeleteSafety::UserData);
        let mut active_src =
            FileEntry::new_dir("src", 0, 0, GhostKind::None, DeleteSafety::UserData);
        active_src.mtime_secs = fresh;
        active_src
            .children
            .push(file_with_mtime("main.rs", 100, fresh));
        let mut active_target = FileEntry::new_dir(
            "target",
            4096,
            4096,
            GhostKind::BuildCache,
            DeleteSafety::Safe,
        );
        active_target.mtime_secs = old;
        active.children.push(active_src);
        active.children.push(active_target);
        root.children.push(active);

        // Stale repo with recently touched node_modules/ MUST appear stale (and stay RECHECK).
        let mut stale = FileEntry::new_dir("stale", 0, 0, GhostKind::None, DeleteSafety::UserData);
        stale
            .children
            .push(file_with_mtime("package.json", 50, old));
        let mut nm = FileEntry::new_dir(
            "node_modules",
            8192,
            8192,
            GhostKind::DependencyTree,
            DeleteSafety::Recheck,
        );
        nm.mtime_secs = fresh;
        nm.children.push(FileEntry::new_dir(
            "node_modules",
            1024,
            1024,
            GhostKind::DependencyTree,
            DeleteSafety::Recheck,
        ));
        let mut git_dir = FileEntry::new_dir(".git", 0, 0, GhostKind::None, DeleteSafety::UserData);
        git_dir.mtime_secs = fresh;
        git_dir
            .children
            .push(file_with_mtime("FETCH_HEAD", 1, fresh));
        let mut sym_venv = FileEntry::new_dir(
            ".venv",
            500,
            500,
            GhostKind::DependencyTree,
            DeleteSafety::Recheck,
        );
        sym_venv.is_symlink = true;
        stale.children.push(nm);
        let mut src = FileEntry::new_dir("src", 0, 0, GhostKind::None, DeleteSafety::UserData);
        src.mtime_secs = fresh; // Aggregate includes nested .git, not a source edit.
        src.own_mtime_secs = old;
        src.children.push(git_dir);
        stale.children.push(src);
        stale.children.push(sym_venv);
        root.children.push(stale);

        // System-protected target/ must be skipped.
        let mut sys = FileEntry::new_dir("sys", 0, 0, GhostKind::None, DeleteSafety::UserData);
        sys.children.push(file_with_mtime("Cargo.toml", 10, old));
        sys.children.push(FileEntry::new_dir(
            "target",
            2048,
            2048,
            GhostKind::BuildCache,
            DeleteSafety::System,
        ));
        root.children.push(sys);

        // Project with unknown source mtime (0) must be skipped.
        let mut unknown =
            FileEntry::new_dir("unknown", 0, 0, GhostKind::None, DeleteSafety::UserData);
        unknown.children.push(FileEntry::new_dir(
            "dist",
            2048,
            2048,
            GhostKind::None,
            DeleteSafety::UserData,
        ));
        root.children.push(unknown);

        // Non-dir root returns empty.
        assert!(collect_stale_dev_artifacts(
            Path::new("/f"),
            &file_with_mtime("f", 1, old),
            now,
            90
        )
        .is_empty());

        let found = collect_stale_dev_artifacts(Path::new("/ws"), &root, now, 90);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, PathBuf::from("/ws/stale/node_modules"));
        assert_eq!(found[0].safety, DeleteSafety::Recheck);
        assert_eq!(found[0].idle_days, 140);

        let text = format_stale_artifacts_report(Path::new("/ws"), &found, 90);
        assert!(text.contains("140d idle"));
        assert!(text.contains("RECHECK"));
        assert!(text.contains("/ws/stale/node_modules"));

        let empty_text = format_stale_artifacts_report(Path::new("/ws"), &[], 90);
        assert!(empty_text.contains("No stale dev artifacts found."));
    }

    #[test]
    fn unattended_plan_never_includes_node_modules_from_stale_finder() {
        let now = 2_000_000_000i64;
        let old = now - 200 * DAY_SECS;
        let mut root = FileEntry::new_dir("ws", 0, 0, GhostKind::None, DeleteSafety::UserData);
        root.children.push(file_with_mtime("package.json", 50, old));
        root.children.push(FileEntry::new_dir(
            "node_modules",
            4096,
            4096,
            GhostKind::DependencyTree,
            DeleteSafety::Recheck,
        ));
        assert_eq!(
            collect_stale_dev_artifacts(Path::new("/ws"), &root, now, 90).len(),
            1
        );
        let groups = crate::ops::plan::collect_cleanable_groups(Path::new("/ws"), &root);
        assert!(
            crate::ops::plan::collect_trash_targets(Path::new("/ws"), &root, &groups)
                .0
                .is_empty()
        );
    }
}

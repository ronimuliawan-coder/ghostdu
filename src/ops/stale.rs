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

/// A nested Git checkout has its own activity. Within a workspace, module
/// manifests belong to the enclosing project, even if the module is idle.
pub(crate) fn starts_project(dir: &FileEntry, in_project: bool) -> bool {
    dir.children.iter().any(|child| {
        !child.is_symlink
            && (child.name == ".git"
                || (!in_project
                    && !child.is_dir
                    && matches!(
                        child.name.as_os_str().to_str(),
                        Some(
                            "Cargo.toml"
                                | "go.work"
                                | "go.mod"
                                | "package.json"
                                | "pnpm-workspace.yaml"
                                | "pyproject.toml"
                                | "pom.xml"
                                | "settings.gradle"
                                | "settings.gradle.kts"
                        )
                    )))
    })
}

/// Locate dev-artifact directories whose enclosing project has been idle.
/// Symlinks, Git metadata and artifact contents never count as source edits.
pub fn collect_stale_dev_artifacts(
    root_path: &Path,
    root: &FileEntry,
    now_secs: i64,
    stale_days: u64,
) -> Vec<StaleDevArtifact> {
    if !root.is_dir || root.is_symlink || root.rule_recheck() {
        return Vec::new();
    }
    let mut scan = StaleScan {
        now_secs,
        stale_days,
        pending: Vec::new(),
        results: Vec::new(),
    };
    scan.walk(root, &mut PathCursor::new(root_path), false);
    scan.results
        .sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.path.cmp(&b.path)));
    scan.results
}

struct StaleScan {
    now_secs: i64,
    stale_days: u64,
    pending: Vec<(PathBuf, u64, DeleteSafety)>,
    results: Vec<StaleDevArtifact>,
}

impl StaleScan {
    /// Visit each source subtree once. A project consumes its candidates on
    /// return, when the newest timestamp across all modules is known. Outside
    /// marked projects each directory owns only its immediate artifacts.
    fn walk(&mut self, dir: &FileEntry, cursor: &mut PathCursor, in_project: bool) -> i64 {
        let start = self.pending.len();
        let project = starts_project(dir, in_project);
        let mut newest = 0;
        for child in &dir.children {
            if child.is_symlink || child.name == ".git" {
                continue;
            }
            if !child.is_dir {
                newest = newest.max(child.mtime_secs);
                continue;
            }
            let saved = cursor.push_entry_name(&child.name);
            if is_dev_artifact_dir(&child.name.as_os_str().to_string_lossy()) {
                if child.is_complete
                    && !child.has_err
                    && !child.has_excluded_descendant()
                    && !child.rule_recheck()
                    && !child.contains_recheck()
                    && child.delete_safety != DeleteSafety::System
                {
                    self.pending.push((
                        cursor.as_path().to_owned(),
                        child.disk_usage,
                        child.delete_safety,
                    ));
                }
            } else {
                // Aggregate mtime includes touched caches. Only count the
                // directory's own timestamp and its non-artifact sources.
                let below = self.walk(child, cursor, project || in_project);
                newest = newest.max(child.own_mtime_secs).max(below);
            }
            cursor.pop_to(saved);
        }
        if project || !in_project {
            let idle_days = (self.now_secs.saturating_sub(newest) / DAY_SECS).max(0) as u64;
            if newest > 0
                && idle_days >= self.stale_days
                && dir.is_complete
                && !dir.has_err
                && !dir.has_excluded_descendant()
            {
                for (path, size, safety) in self.pending.drain(start..) {
                    self.results.push(StaleDevArtifact {
                        path,
                        project_path: cursor.as_path().to_owned(),
                        size,
                        last_source_mtime: newest,
                        idle_days,
                        safety,
                    });
                }
            } else {
                self.pending.truncate(start);
            }
        }
        newest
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
    fn workspace_activity_and_recheck_rules_cover_nested_artifacts() {
        let now = 2_000_000_000;
        let old = now - 120 * DAY_SECS;
        let path = Path::new("/ws");
        let mut repo = FileEntry::new_dir("ws", 1, 1, GhostKind::None, DeleteSafety::UserData);
        repo.children.push(file_with_mtime(".git", 1, now));
        let mut module =
            FileEntry::new_dir("module", 1, 2, GhostKind::None, DeleteSafety::UserData);
        module.children.push(file_with_mtime("Cargo.toml", 1, old));
        module.children.push(FileEntry::new_dir(
            "target",
            1,
            3,
            GhostKind::BuildCache,
            DeleteSafety::Safe,
        ));
        repo.children.push(module);
        repo.children.push(file_with_mtime("lib.rs", 1, now));
        assert!(collect_stale_dev_artifacts(path, &repo, now, 90).is_empty());
        repo.children.pop();
        let found = collect_stale_dev_artifacts(path, &repo, now, 90);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].project_path, path);
        assert_eq!(found[0].idle_days, 120);
        for pattern in ["**/target", "**/ws"] {
            let mut tree = repo.clone();
            let cfg = crate::config::parse_config(&format!(
                "[[rules]]\npattern=\"{pattern}\"\nsafety=\"recheck\""
            ))
            .unwrap();
            crate::config::apply_custom_rules_to_tree(path, &mut tree, &cfg.rules);
            assert!(collect_stale_dev_artifacts(path, &tree, now, 90).is_empty());
        }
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

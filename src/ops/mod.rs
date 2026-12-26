pub mod delete;
pub mod dupes;
pub mod plan;
pub mod stale;
pub mod trash;
pub mod trash_restore;

pub use delete::{permanently_delete, permanently_delete_verified};
pub use dupes::{
    find_duplicates, format_duplicates_report, selected_groups_losing_all_copies,
    trash_duplicate_files, DuplicateFile, DuplicateGroup, DuplicateProgress, DuplicateReport,
    Sha256, DEFAULT_MIN_DUPE_BYTES,
};
pub use plan::{
    collect_cleanable_groups, collect_cleanable_groups_with_options, collect_delete_targets,
    collect_trash_targets, unattended_skip_reason, CleanableGroup, CleanableItem, PlanCategory,
    SkippedPlanItem, TrashPlanItem,
};
pub use stale::{
    collect_stale_dev_artifacts, format_stale_artifacts_report, is_dev_artifact_dir,
    StaleDevArtifact, DEFAULT_STALE_DAYS,
};
pub use trash::{move_to_trash, move_verified_to_trash};
pub use trash_restore::{
    collect_trash_entries_in, decode_trash_path, delete_trash_entry_permanently,
    list_trash_entries, parse_trashinfo, restore_trash_entry, TrashEntry, MAX_TRASHINFO_BYTES,
};

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// A bounded listing fingerprint. Reopen and pin before performing an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileStamp {
    dev: u64,
    ino: u64,
    mode: u32,
    len: u64,
    changed: (i64, i64),
}

impl FileStamp {
    fn from_meta(m: &std::fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            len: m.len(),
            changed: (m.ctime(), m.ctime_nsec()),
        }
    }
}

/// Holding the inode open prevents reuse while a selection or confirmation is live.
#[derive(Clone, Debug)]
pub(crate) struct TargetIdentity(Arc<File>);

impl TargetIdentity {
    pub(crate) fn capture(path: &Path) -> io::Result<Self> {
        let file = rustix::fs::openat2(
            rustix::fs::CWD,
            path,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::NO_SYMLINKS,
        )?;
        Ok(Self(Arc::new(File::from(file))))
    }

    fn verify(&self, current: &File) -> io::Result<()> {
        let expected = self.0.metadata()?;
        let actual = current.metadata()?;
        if (expected.dev(), expected.ino(), expected.file_type())
            != (actual.dev(), actual.ino(), actual.file_type())
        {
            return Err(io::Error::other(
                "Target changed; select it again and confirm a new action",
            ));
        }
        Ok(())
    }

    pub(crate) fn matches_path(&self, path: &Path) -> bool {
        Self::capture(path)
            .and_then(|current| self.verify(&current.0))
            .is_ok()
    }

    pub(crate) fn matches_ids(&self, dev: u64, ino: u64, is_dir: bool, is_symlink: bool) -> bool {
        if dev == 0 && ino == 0 {
            return false;
        }
        self.0
            .metadata()
            .map(|meta| {
                meta.dev() == dev
                    && meta.ino() == ino
                    && meta.is_dir() == is_dir
                    && meta.is_symlink() == is_symlink
            })
            .unwrap_or(false)
    }
}

pub(crate) type TargetIdentities = HashMap<PathBuf, TargetIdentity>;

pub(crate) fn verify_confirmed(
    identities: &TargetIdentities,
    path: &Path,
    target: &File,
) -> io::Result<()> {
    identities
        .get(path)
        .ok_or_else(|| {
            io::Error::other("Missing target identity; select it again and confirm a new action")
        })?
        .verify(target)
}

/// Shared bounded batch verifier for unattended CLI actuation (`--trash --yes`
/// and `--delete --yes`). Re-captures each target with `NO_SYMLINKS`, checks
/// its scanned `(dev, ino, is_dir, is_symlink)` before invoking `run_batch`,
/// and returns any pre-batch verification failures.
pub(crate) fn for_each_verified_batch(
    targets: &[TrashPlanItem],
    run_batch: &mut dyn FnMut(&[PathBuf], &TargetIdentities),
) -> Vec<(PathBuf, String)> {
    const MAX_CLI_BATCH: usize = 128;
    let mut failed = Vec::new();
    for chunk in targets.chunks(MAX_CLI_BATCH) {
        let mut paths = Vec::with_capacity(chunk.len());
        let mut identities = TargetIdentities::new();
        for item in chunk {
            let identity = match TargetIdentity::capture(&item.path) {
                Ok(id) => id,
                Err(error) => {
                    failed.push((item.path.clone(), error.to_string()));
                    continue;
                }
            };
            if !identity.matches_ids(item.dev, item.ino, item.is_dir, item.is_symlink) {
                failed.push((
                    item.path.clone(),
                    "Target changed since scan; run --plan again".to_string(),
                ));
                continue;
            }
            identities.insert(item.path.clone(), identity);
            paths.push(item.path.clone());
        }
        if !paths.is_empty() {
            run_batch(&paths, &identities);
        }
    }
    failed
}

#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[test]
    fn identity_guards_reject_zero_ids_and_missing_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.txt");
        std::fs::write(&path, "x").unwrap();
        let identity = TargetIdentity::capture(&path).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert!(identity.matches_ids(meta.dev(), meta.ino(), false, false));
        assert!(!identity.matches_ids(0, 0, false, false));
        assert!(!identity.matches_ids(meta.dev(), meta.ino(), true, false));

        let empty: TargetIdentities = HashMap::new();
        let file = std::fs::File::open(&path).unwrap();
        assert!(verify_confirmed(&empty, &path, &file).is_err());
        let mut full = TargetIdentities::new();
        full.insert(path.clone(), identity);
        assert!(verify_confirmed(&full, &path, &file).is_ok());

        // Final symlink itself is captured with NOFOLLOW, while an intermediate
        // symlinked parent is refused by ResolveFlags::NO_SYMLINKS.
        let real_dir = dir.path().join("real");
        std::fs::create_dir(&real_dir).unwrap();
        let nested = real_dir.join("child.txt");
        std::fs::write(&nested, "y").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real_dir, &link).unwrap();
        let link_id = TargetIdentity::capture(&link).expect("final symlink captures");
        let link_meta = std::fs::symlink_metadata(&link).unwrap();
        assert!(link_id.matches_ids(link_meta.dev(), link_meta.ino(), false, true));
        assert!(
            TargetIdentity::capture(&link.join("child.txt")).is_err(),
            "intermediate symlink ancestor must be rejected"
        );
    }
}

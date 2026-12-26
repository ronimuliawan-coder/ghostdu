use crate::fs::entry::{format_size, sanitize_control_chars, FileEntry};
use crate::ops::plan::TrashPlanItem;
use crate::ops::trash::{move_verified_checked, TrashResult};
use rustix::fs::{openat2, Mode, OFlags, ResolveFlags, CWD};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Default minimum regular file size included in duplicate detection (`1 MiB`).
pub const DEFAULT_MIN_DUPE_BYTES: u64 = 1024 * 1024;
const PARTIAL_CHUNK_BYTES: usize = 64 * 1024;

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Zero-dependency FIPS 180-4 SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: SHA256_H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().expect("slice length checked");
            compress(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateFile {
    pub path: PathBuf,
    pub size: u64,
    /// Allocated bytes attributable to this link at full-file verification.
    pub reclaimable: u64,
    pub dev: u64,
    pub ino: u64,
    pub selected: bool,
    pub(crate) stamp: Option<super::FileStamp>,
}

#[derive(Debug, Clone)]
pub struct DuplicateGroup {
    pub size: u64,
    pub digest: [u8; 32],
    pub files: Vec<DuplicateFile>,
}

impl DuplicateGroup {
    /// Estimate for permanently removing the extras selected by the TUI's `a` shortcut.
    pub fn reclaimable_bytes(&self) -> u64 {
        self.files
            .iter()
            .skip(1)
            .fold(0u64, |total, file| total.saturating_add(file.reclaimable))
    }

    pub fn short_hex(&self) -> String {
        let mut s = String::with_capacity(12);
        for b in &self.digest[..6] {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }
}

#[derive(Debug, Clone, Default)]
pub struct DuplicateReport {
    pub groups: Vec<DuplicateGroup>,
    pub files_considered: usize,
    pub files_hashed: usize,
    pub cancelled: bool,
    pub skipped: usize,
    pub has_btrfs_warning: bool,
}

impl DuplicateReport {
    pub fn total_reclaimable_bytes(&self) -> u64 {
        self.groups
            .iter()
            .fold(0u64, |acc, g| acc.saturating_add(g.reclaimable_bytes()))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DuplicateProgress {
    pub candidates: usize,
    /// Files successfully sampled during the partial-hash pass.
    pub hashed: usize,
    /// Bytes streamed so far during full verification of sample matches.
    pub full_bytes: u64,
    pub full_total: u64,
}

/// Returns how many duplicate groups currently have every copy selected.
pub fn selected_groups_losing_all_copies(groups: &[DuplicateGroup]) -> usize {
    groups
        .iter()
        .filter(|g| !g.files.is_empty() && g.files.iter().all(|f| f.selected))
        .count()
}

/// Keep an unchanged live survivor for each selected file unless the user
/// explicitly confirmed removing every copy in that group.
pub fn trash_duplicate_files(groups: &[DuplicateGroup], confirmed_all: bool) -> TrashResult {
    let mut checks = HashMap::new();
    let mut items = Vec::new();
    for group in groups {
        let survivor = group.files.iter().find(|f| !f.selected);
        for f in group.files.iter().filter(|f| f.selected) {
            checks.insert(f.path.as_path(), (f.stamp, survivor));
            items.push(TrashPlanItem {
                path: f.path.clone(),
                dev: f.dev,
                ino: f.ino,
                is_dir: false,
                is_symlink: false,
            });
        }
    }
    move_verified_checked(&items, |path, target| {
        let (expected, survivor) = checks[path];
        let live = survivor.map_or(confirmed_all, |f| {
            open_regular_nofollow_nonblock(&f.path, f.size, f.dev, f.ino)
                .and_then(|file| file.metadata())
                .is_ok_and(|m| f.stamp == Some(super::FileStamp::from_meta(&m)))
        });
        (live && expected == Some(super::FileStamp::from_meta(&target.metadata()?)))
            .then_some(())
            .ok_or(io::Error::other(
                "Duplicate files changed. Press r to rescan before moving copies",
            ))
    })
}

fn open_regular_nofollow_nonblock(
    path: &Path,
    expected_size: u64,
    dev: u64,
    ino: u64,
) -> io::Result<File> {
    let fd = openat2(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.len() != expected_size {
        return Err(io::Error::other("not a matching regular file"));
    }
    if (dev != 0 || ino != 0) && (meta.dev() != dev || meta.ino() != ino) {
        return Err(io::Error::other("file identity changed"));
    }
    Ok(file)
}

fn hash_range(
    file: &mut File,
    offset: u64,
    len: usize,
    hasher: &mut Sha256,
    buf: &mut [u8],
) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    let mut remaining = len;
    while remaining > 0 {
        let want = remaining.min(buf.len());
        let n = file.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "file truncated",
            ));
        }
        hasher.update(&buf[..n]);
        remaining -= n;
    }
    Ok(())
}

fn partial_hash(file: &mut File, size: u64, buf: &mut [u8]) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let head_len = size.min(PARTIAL_CHUNK_BYTES as u64) as usize;
    hash_range(file, 0, head_len, &mut hasher, buf)?;
    if size > PARTIAL_CHUNK_BYTES as u64 {
        let tail_start = size
            .saturating_sub(PARTIAL_CHUNK_BYTES as u64)
            .max(PARTIAL_CHUNK_BYTES as u64);
        let tail_len = (size - tail_start) as usize;
        hash_range(file, tail_start, tail_len, &mut hasher, buf)?;
    }
    Ok(hasher.finalize())
}

struct VerifiedHash {
    digest: [u8; 32],
    stamp: super::FileStamp,
    reclaimable: u64,
}

fn full_hash(
    file: &mut File,
    expected: u64,
    cancel: &AtomicBool,
    buf: &mut [u8],
    on_chunk: &mut dyn FnMut(u64),
) -> io::Result<Option<VerifiedHash>> {
    let before = super::FileStamp::from_meta(&file.metadata()?);
    let mut remaining = expected;
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    loop {
        if cancel.load(Ordering::Acquire) {
            return Ok(None);
        }
        if remaining == 0 {
            let meta = file.metadata()?;
            if before.len != expected || before != super::FileStamp::from_meta(&meta) {
                return Err(io::Error::other("File changed during hashing"));
            }
            // Any other link, even outside the scan, retains the allocated blocks.
            let reclaimable = if meta.nlink() == 1 {
                meta.blocks().saturating_mul(512)
            } else {
                0
            };
            return Ok(Some(VerifiedHash {
                digest: hasher.finalize(),
                stamp: before,
                reclaimable,
            }));
        }
        let want = remaining.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..want])?;
        remaining -= want as u64;
        hasher.update(&buf[..want]);
        on_chunk(want as u64);
    }
}

/// 3-stage duplicate finder over an already-scanned `FileEntry` tree:
/// 1. Group regular files `>= min_bytes` by size while deduplicating hardlinks `(dev, ino)`.
/// 2. Partial SHA-256 (first + last `64 KiB`) with `NO_SYMLINKS | NOFOLLOW | NONBLOCK`.
/// 3. Full streaming SHA-256 only for partial-hash collisions.
pub fn find_duplicates(
    root_path: &Path,
    root_entry: &FileEntry,
    min_bytes: u64,
    has_btrfs_warning: bool,
    cancel: &AtomicBool,
    progress: Option<&dyn Fn(DuplicateProgress)>,
) -> DuplicateReport {
    let mut report = DuplicateReport {
        has_btrfs_warning,
        ..DuplicateReport::default()
    };
    let mut by_size: HashMap<u64, Vec<DuplicateFile>> = HashMap::new();
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();

    // Stage 1: iterative in-memory collection (skips dirs, symlinks, and hardlink aliases).
    let trash = super::trash::data_home_path().ok().map(|p| p.join("Trash"));
    let mut stack: Vec<(PathBuf, &FileEntry)> = vec![(root_path.to_path_buf(), root_entry)];
    while let Some((dir_path, entry)) = stack.pop() {
        if entry.ghost_kind == crate::fs::entry::GhostKind::Trash
            || trash.as_ref().is_some_and(|p| dir_path.starts_with(p))
        {
            continue;
        }
        for child in &entry.children {
            if cancel.load(Ordering::Acquire) {
                report.cancelled = true;
                return report;
            }
            if child.is_symlink || child.ghost_kind == crate::fs::entry::GhostKind::Trash {
                continue;
            }
            let child_path = dir_path.join(child.name.as_os_str());
            if child.is_dir {
                stack.push((child_path, child));
                continue;
            }
            if child.size < min_bytes {
                continue;
            }
            if (child.dev != 0 || child.ino != 0) && !seen_inodes.insert((child.dev, child.ino)) {
                continue;
            }
            report.files_considered += 1;
            by_size.entry(child.size).or_default().push(DuplicateFile {
                path: child_path,
                size: child.size,
                reclaimable: 0,
                dev: child.dev,
                ino: child.ino,
                selected: false,
                stamp: None,
            });
        }
    }

    let size_buckets: Vec<(u64, Vec<DuplicateFile>)> = by_size
        .into_iter()
        .filter(|(_, files)| files.len() >= 2)
        .collect();
    let mut current = DuplicateProgress {
        candidates: size_buckets.iter().map(|(_, f)| f.len()).sum(),
        ..Default::default()
    };
    let mut buf = vec![0u8; PARTIAL_CHUNK_BYTES];

    // Stage 2: partial hash.
    let mut by_partial: HashMap<(u64, [u8; 32]), Vec<DuplicateFile>> = HashMap::new();
    for (size, files) in size_buckets {
        for file_rec in files {
            if cancel.load(Ordering::Acquire) {
                report.cancelled = true;
                return report;
            }
            let Ok(mut file) =
                open_regular_nofollow_nonblock(&file_rec.path, size, file_rec.dev, file_rec.ino)
            else {
                report.skipped += 1;
                continue;
            };
            let digest = partial_hash(&mut file, size, &mut buf);
            report.skipped += usize::from(digest.is_err());
            if let Ok(digest) = digest {
                report.files_hashed += 1;
                if let Some(cb) = progress {
                    current.hashed = report.files_hashed;
                    cb(current);
                }
                by_partial.entry((size, digest)).or_default().push(file_rec);
            }
        }
    }

    // Stage 3: full streaming hash for partial-hash collisions.
    by_partial.retain(|_, files| files.len() >= 2);
    if let Some(cb) = progress {
        current.full_total = by_partial.iter().fold(0u64, |total, ((size, _), files)| {
            total.saturating_add(size.saturating_mul(files.len() as u64))
        });
        if current.full_total > 0 {
            cb(current);
        }
    }
    let mut by_full: HashMap<(u64, [u8; 32]), Vec<DuplicateFile>> = HashMap::new();
    for ((size, _), files) in by_partial {
        for mut file_rec in files {
            let Ok(mut file) =
                open_regular_nofollow_nonblock(&file_rec.path, size, file_rec.dev, file_rec.ino)
            else {
                report.skipped += 1;
                continue;
            };
            let hash = full_hash(&mut file, size, cancel, &mut buf, &mut |bytes| {
                if let Some(cb) = progress {
                    current.full_bytes = current.full_bytes.saturating_add(bytes);
                    cb(current);
                }
            });
            report.skipped += usize::from(hash.is_err());
            if let Ok(hash) = hash {
                if let Some(verified) = hash {
                    file_rec.stamp = Some(verified.stamp);
                    file_rec.reclaimable = verified.reclaimable;
                    by_full
                        .entry((size, verified.digest))
                        .or_default()
                        .push(file_rec);
                } else {
                    report.cancelled = true;
                    return report;
                }
            }
        }
    }

    let mut groups: Vec<DuplicateGroup> = by_full
        .into_iter()
        .filter(|(_, files)| files.len() >= 2)
        .map(|((size, digest), mut files)| {
            files.sort_by(|a, b| a.path.cmp(&b.path));
            DuplicateGroup {
                size,
                digest,
                files,
            }
        })
        .collect();
    groups.sort_by_cached_key(|g| (std::cmp::Reverse(g.reclaimable_bytes()), g.digest));
    report.groups = groups;
    report
}

/// Formats a sanitized plain-text report for `--dupes`.
pub fn format_duplicates_report(
    root_path: &Path,
    report: &DuplicateReport,
    min_bytes: u64,
) -> String {
    let root_lossy = root_path.to_string_lossy();
    let mut out = format!(
        "Duplicate files under {} (min size: {})\n",
        sanitize_control_chars(&root_lossy),
        format_size(min_bytes)
    );
    if report.skipped > 0 {
        out.push_str(&format!(
            "Partial results: {} files changed or could not be read.\n",
            report.skipped
        ));
    }
    if report.has_btrfs_warning {
        out.push_str(
            "Note: Btrfs reflinks/snapshots may share extents; deleting a copy may free 0 B.\n",
        );
    }
    if report.cancelled {
        out.push_str("Scan cancelled.\n");
        return out;
    }
    if report.groups.is_empty() {
        out.push_str("No duplicate files found.\n");
        return out;
    }
    out.push_str(&format!(
        "{} duplicate group(s), estimated {} reclaimable if the first path in each group is kept and the rest permanently deleted.\n",
        report.groups.len(),
        format_size(report.total_reclaimable_bytes())
    ));
    for group in &report.groups {
        out.push_str(&format!(
            "\n{} each × {} (estimated {} reclaimable, sha256:{}…)\n",
            format_size(group.size),
            group.files.len(),
            format_size(group.reclaimable_bytes()),
            group.short_hex()
        ));
        for file in &group.files {
            let p_lossy = file.path.to_string_lossy();
            out.push_str(&format!("  {}\n", sanitize_control_chars(&p_lossy)));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::entry::{DeleteSafety, GhostKind};
    use crate::fs::scanner::scan_directory;
    use std::sync::Arc;

    fn hex(bytes: &[u8; 32]) -> String {
        let mut s = String::with_capacity(64);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn sha256_matches_fips_180_4_vectors() {
        let empty = Sha256::default();
        assert_eq!(
            hex(&empty.finalize()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let mut abc = Sha256::new();
        abc.update(b"a");
        abc.update(b"bc");
        assert_eq!(
            hex(&abc.finalize()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // Exactly 56 bytes exercises the padding-spill extra compression block.
        let mut spill = Sha256::new();
        spill.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(
            hex(&spill.finalize()),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        // > 64 bytes spanning buffered + unbuffered full-block + trailing paths.
        let mut multi = Sha256::new();
        multi.update(b"0123456789");
        multi.update(&[b'x'; 140]);
        assert_eq!(
            hex(&multi.finalize()),
            "d8a420414bb42af36aa8f03f2a179a4096e10eb06b93902ffd2a9ff76b9611ff"
        );
    }

    #[test]
    fn duplicate_estimate_uses_allocated_blocks_and_live_link_count_of_extras() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("scan");
        std::fs::create_dir(&root).unwrap();
        for name in ["a", "b"] {
            File::create(root.join(name))
                .unwrap()
                .set_len(1 << 20)
                .unwrap();
        }
        for name in ["c", "d"] {
            std::fs::write(root.join(name), vec![1; 8192]).unwrap();
        }
        let scanned = scan_directory(&root, None, Arc::new(AtomicBool::new(false))).unwrap();
        let find = || {
            find_duplicates(
                &root,
                &scanned.root,
                1,
                false,
                &AtomicBool::new(false),
                None,
            )
        };
        let allocated = |name| std::fs::metadata(root.join(name)).unwrap().blocks() * 512;
        let report = find();
        assert_eq!(report.groups.len(), 2);
        assert_eq!(
            report.total_reclaimable_bytes(),
            allocated("b") + allocated("d")
        );

        // A link added outside the tree after enumeration still retains d's blocks.
        std::fs::hard_link(root.join("d"), dir.path().join("alias")).unwrap();
        let linked = find();
        assert_eq!(linked.groups.len(), 2);
        assert_eq!(linked.total_reclaimable_bytes(), allocated("b"));
    }

    #[test]
    fn three_stage_pipeline_skips_hardlinks_symlinks_fifos_and_mismatches() {
        let dir = tempfile::tempdir().unwrap();
        let size = (PARTIAL_CHUNK_BYTES * 2) + 4096;
        let mut base = vec![0x11u8; size];
        base[size / 2] = 0x22;
        std::fs::write(dir.path().join("dup_a.bin"), &base).unwrap();
        std::fs::write(dir.path().join("dup_b.bin"), &base).unwrap();
        // Hardlink to dup_a must NOT be flagged as duplicate.
        std::fs::hard_link(dir.path().join("dup_a.bin"), dir.path().join("hard.bin")).unwrap();
        // Same head/tail, different middle byte → passes partial hash, fails full hash.
        let mut mid_diff = base.clone();
        mid_diff[size / 2] = 0x99;
        std::fs::write(dir.path().join("mid_diff.bin"), &mid_diff).unwrap();
        // Same size, different first byte → rejected by partial hash.
        let mut head_diff = base.clone();
        head_diff[0] = 0xff;
        std::fs::write(dir.path().join("head_diff.bin"), &head_diff).unwrap();
        // Small file below min_bytes and symlink skipped.
        std::fs::write(dir.path().join("tiny.bin"), b"tiny").unwrap();
        std::os::unix::fs::symlink(dir.path().join("dup_a.bin"), dir.path().join("sym.bin"))
            .unwrap();
        // FIFO never blocks stage 2 open (O_NONBLOCK + is_file check).
        let fifo = dir.path().join("pipe.fifo");
        let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        let scanned = scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();
        let ticks = std::cell::RefCell::new(Vec::new());
        let cancel = AtomicBool::new(false);
        let report = find_duplicates(
            &scanned.root_path,
            &scanned.root,
            1024,
            true,
            &cancel,
            Some(&|p| ticks.borrow_mut().push(p)),
        );
        assert!(!report.cancelled);
        // Only three of the four candidates need full verification.
        let ticks = ticks.into_inner();
        let (sampling, full) = ticks.split_at(4);
        assert_eq!(sampling.last().unwrap().hashed, 4);
        assert!(sampling.iter().all(|p| p.full_total == 0));
        let total = 3 * size as u64;
        assert!(full.iter().all(|p| p.full_total == total));
        assert_eq!(full.first().unwrap().full_bytes, 0);
        assert!(full
            .iter()
            .any(|p| p.full_bytes > 0 && p.full_bytes < size as u64));
        assert!(full.windows(2).all(|w| w[0].full_bytes < w[1].full_bytes));
        assert_eq!(full.last().unwrap().full_bytes, total);
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].files.len(), 2);
        let extra = std::fs::metadata(&report.groups[0].files[1].path).unwrap();
        let expected = extra.blocks() * 512 * u64::from(extra.nlink() == 1);
        assert_eq!(report.total_reclaimable_bytes(), expected);

        // Guard detects when all copies are selected.
        let mut groups = report.groups.clone();
        assert_eq!(selected_groups_losing_all_copies(&groups), 0);
        groups[0].files.iter_mut().for_each(|f| f.selected = true);
        assert_eq!(selected_groups_losing_all_copies(&groups), 1);

        let text = format_duplicates_report(dir.path(), &report, 1024);
        assert!(text.contains("Btrfs reflinks/snapshots"));
        assert!(text.contains("dup_a.bin"));
        assert!(text.contains("dup_b.bin"));
        assert!(!text.contains("mid_diff.bin"));
        assert!(!text.contains("head_diff.bin"));
        assert!(!text.contains("sym.bin"));

        // Safe trash helper moves duplicate copy under isolated XDG_DATA_HOME.
        let xdg = tempfile::tempdir().unwrap();
        let _guard = crate::XdgGuard::set(xdg.path());
        assert_eq!(trash_duplicate_files(&groups, false).failed.len(), 2);
        groups[0].files[1].selected = false;
        let res = trash_duplicate_files(&groups, false);
        assert_eq!(res.succeeded.len(), 1);
        assert!(!report.groups[0].files[0].path.exists());
        assert!(report.groups[0].files[1].path.exists());
    }

    #[test]
    fn cancellation_identity_mismatch_and_empty_report() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.bin");
        let b = dir.path().join("b.bin");
        std::fs::write(&a, vec![7u8; 4096]).unwrap();
        std::fs::write(&b, vec![7u8; 4096]).unwrap();
        let scanned = scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();

        let pre_cancel = AtomicBool::new(true);
        let cancelled = find_duplicates(
            &scanned.root_path,
            &scanned.root,
            1,
            false,
            &pre_cancel,
            None,
        );
        assert!(cancelled.cancelled);
        assert!(format_duplicates_report(dir.path(), &cancelled, 1).contains("cancelled"));

        // Empty tree report.
        let empty_root = FileEntry::new_dir("empty", 0, 0, GhostKind::None, DeleteSafety::UserData);
        let empty_rep = find_duplicates(
            dir.path(),
            &empty_root,
            DEFAULT_MIN_DUPE_BYTES,
            false,
            &AtomicBool::new(false),
            None,
        );
        assert!(
            format_duplicates_report(dir.path(), &empty_rep, DEFAULT_MIN_DUPE_BYTES)
                .contains("No duplicate files found.")
        );

        // Mismatched dev/ino, size change, and missing file are safely skipped.
        let mut fake_root =
            FileEntry::new_dir("root", 0, 0, GhostKind::None, DeleteSafety::UserData);
        fake_root.children.push(FileEntry::new_file(
            "a.bin",
            4096,
            4096,
            false,
            1,
            999,
            GhostKind::None,
            DeleteSafety::UserData,
        ));
        fake_root.children.push(FileEntry::new_file(
            "missing.bin",
            4096,
            4096,
            false,
            1,
            1000,
            GhostKind::None,
            DeleteSafety::UserData,
        ));
        let skipped = find_duplicates(
            dir.path(),
            &fake_root,
            1,
            false,
            &AtomicBool::new(false),
            None,
        );
        assert!(skipped.groups.is_empty());
        assert_eq!(skipped.skipped, 2);
        assert!(format_duplicates_report(dir.path(), &skipped, 1).contains("Partial"));
        let mut changed = find_duplicates(
            dir.path(),
            &scanned.root,
            1,
            false,
            &AtomicBool::new(false),
            None,
        );
        changed.groups[0].files[1].selected = true;
        std::fs::write(&a, vec![8; 4096]).unwrap();
        let xdg = tempfile::tempdir().unwrap();
        let _guard = crate::XdgGuard::set(xdg.path());
        assert_eq!(
            trash_duplicate_files(&changed.groups, false).failed.len(),
            1
        );
        assert!(b.is_file());
        changed.groups[0].files[0].selected = true;
        changed.groups[0].files[1].selected = false;
        assert_eq!(
            trash_duplicate_files(&changed.groups, false).failed.len(),
            1
        );
        assert!(a.is_file());
        std::fs::write(&a, vec![7; 4096]).unwrap();

        // Mid-stage full_hash cancellation & truncation check.
        let mut f = open_regular_nofollow_nonblock(&a, 4096, 0, 0).unwrap();
        let mut buf = [0u8; 1024];
        assert!(open_regular_nofollow_nonblock(&a, 10, 0, 0).is_err());
        assert!(hash_range(&mut f, 4096, 16, &mut Sha256::new(), &mut buf).is_err());
        assert!(
            full_hash(&mut f, 4096, &AtomicBool::new(true), &mut buf, &mut |_| {})
                .unwrap()
                .is_none()
        );

        // Trigger stage-3 cancel immediately after stage 2 via callback.
        let stage3_cancel = AtomicBool::new(false);
        let stage3 = find_duplicates(
            &scanned.root_path,
            &scanned.root,
            1,
            false,
            &stage3_cancel,
            Some(&|p| {
                if p.hashed >= 2 {
                    stage3_cancel.store(true, Ordering::Release);
                }
            }),
        );
        assert!(stage3.cancelled);

        let stop = AtomicBool::new(false);
        let partial = find_duplicates(
            dir.path(),
            &scanned.root,
            1,
            false,
            &stop,
            Some(&|_| stop.store(true, Ordering::Release)),
        );
        assert!(partial.cancelled);
        let changed = find_duplicates(
            dir.path(),
            &scanned.root,
            1,
            false,
            &AtomicBool::new(false),
            Some(&|p| {
                if p.hashed == 2 {
                    std::fs::write(&a, "changed").unwrap();
                }
            }),
        );
        assert_eq!(changed.skipped, 1);
        std::fs::write(&a, vec![7; 4096]).unwrap();

        // Second distinct pair exercises group sorting.
        let mut two_valid =
            FileEntry::new_dir("root", 0, 0, GhostKind::None, DeleteSafety::UserData);
        two_valid.children.push(FileEntry::new_file(
            "a.bin",
            4096,
            4096,
            false,
            0,
            0,
            GhostKind::None,
            DeleteSafety::UserData,
        ));
        two_valid.children.push(FileEntry::new_file(
            "b.bin",
            4096,
            4096,
            false,
            0,
            0,
            GhostKind::None,
            DeleteSafety::UserData,
        ));
        // Second distinct duplicate pair exercises group sort comparator.
        std::fs::write(dir.path().join("c.bin"), vec![9u8; 2048]).unwrap();
        std::fs::write(dir.path().join("d.bin"), vec![9u8; 2048]).unwrap();
        for name in ["c.bin", "d.bin"] {
            two_valid.children.push(FileEntry::new_file(
                name,
                2048,
                2048,
                false,
                0,
                0,
                GhostKind::None,
                DeleteSafety::UserData,
            ));
        }
        let ok_rep = find_duplicates(
            dir.path(),
            &two_valid,
            1,
            false,
            &AtomicBool::new(false),
            None,
        );
        assert_eq!(ok_rep.groups.len(), 2);
        let _xdg = crate::XdgGuard::set(dir.path());
        assert!(
            find_duplicates(
                &dir.path().join("Trash/files"),
                &two_valid,
                1,
                false,
                &AtomicBool::new(false),
                None
            )
            .files_considered
                == 0
        );
        assert!(full_hash(&mut f, 2048, &AtomicBool::new(false), &mut buf, &mut |_| {}).is_err());
    }
}

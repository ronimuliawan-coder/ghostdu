//! Btrfs CoW extent insight (Feature 4b):
//! - Per-file extent sharing via `FS_IOC_FIEMAP` (unprivileged, `--cow`).
//! - Subvolume-level exclusive vs shared space accounting via
//!   `BTRFS_IOC_GET_SUBVOL_INFO` and `BTRFS_IOC_TREE_SEARCH` on the quota tree
//!   (`CAP_SYS_ADMIN`-gated, `--btrfs-qgroups`).
//! - Filesystem-wide extent-tree accounting without qgroups via
//!   `BTRFS_IOC_FS_INFO`, `BTRFS_IOC_GET_FEATURES`, and `BTRFS_IOC_TREE_SEARCH_V2`
//!   on `BTRFS_EXTENT_TREE_OBJECTID` (`CAP_SYS_ADMIN`-gated, `--btrfs-extents`).

use std::fmt;
use std::io;
use std::path::Path;

/// `BTRFS_SUPER_MAGIC` from `linux/magic.h`, reported in statfs `f_type`.
pub const BTRFS_SUPER_MAGIC: u32 = 0x9123_683E;

/// `FS_IOC_FIEMAP`: `_IOWR('f', 11, struct fiemap)` with the 32-byte header.
const FS_IOC_FIEMAP: libc::c_ulong = 0xC020_660B;
/// `FIEMAP_EXTENT_LAST` from `linux/fiemap.h`: final extent of the file.
const FIEMAP_EXTENT_LAST: u32 = 0x1;
/// `FIEMAP_EXTENT_SHARED`: the extent's blocks are referenced by other files.
const FIEMAP_EXTENT_SHARED: u32 = 0x2000;

/// `struct fiemap` header from `linux/fiemap.h` (32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FiemapHead {
    fm_start: u64,
    fm_length: u64,
    fm_flags: u32,
    fm_mapped_extents: u32,
    fm_extent_count: u32,
    fm_reserved: u32,
}

/// `struct fiemap_extent` from `linux/fiemap.h` (56 bytes — note the two
/// reserved words before the flags).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FiemapExtent {
    fe_logical: u64,
    fe_physical: u64,
    fe_length: u64,
    fe_reserved64: [u64; 2],
    fe_flags: u32,
    fe_reserved: [u32; 3],
}

/// One ioctl buffer: header with the extent array inline. `repr(C)` keeps the
/// array immediately after the header, which is what the kernel expects.
#[repr(C)]
struct FiemapBuf<const N: usize> {
    head: FiemapHead,
    extents: [FiemapExtent; N],
}

const _: () = assert!(std::mem::size_of::<FiemapHead>() == 32);
const _: () = assert!(std::mem::size_of::<FiemapExtent>() == 56);

/// True when `path` lives on a Btrfs filesystem. Unprivileged: a single
/// statfs call. Missing files and NUL bytes report false, never an error.
pub fn is_btrfs(path: &Path) -> bool {
    let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    statfs_is_btrfs(&cpath, std::mem::MaybeUninit::uninit())
}

/// Checks `statfs` with a caller-passed stack slot so no standalone
/// uninitialized binding sits between `CString` setup and the syscall.
fn statfs_is_btrfs(cpath: &std::ffi::CStr, mut stat: std::mem::MaybeUninit<libc::statfs>) -> bool {
    if unsafe { libc::statfs(cpath.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: `libc::statfs` populates `stat` when returning 0.
    unsafe { stat.assume_init_ref() }.f_type as u32 == BTRFS_SUPER_MAGIC
}

/// `(shared_bytes, exclusive_bytes)` as logical extent lengths (not a reclaim
/// promise: compressed, delayed, and unwritten extents report lengths without
/// matching physical allocation). Walks FIEMAP batches of `N` extents until
/// the kernel marks an extent LAST (or a short batch ends the file). Works on
/// any FIEMAP-capable filesystem, not just Btrfs.
fn extent_sharing_batched<const N: usize>(path: &Path) -> io::Result<(u64, u64)> {
    let file = open_regular_nonblocking(path)?;
    let mut shared = 0u64;
    let mut exclusive = 0u64;
    let mut batches = 0usize;
    let mut pending = Some(0u64);
    while let Some(start) = pending {
        let ((batch_shared, batch_exclusive), next) = walk_batch::<N>(&file, start)?;
        batches += 1;
        // This runs synchronously when the item panel opens: bound the ioctl
        // count so a pathologically fragmented file costs milliseconds, not
        // a hung UI. Over budget the whole query fails (line omitted) rather
        // than reporting partial sums that understate sharing.
        if batches > MAX_BATCHES {
            return Err(io::Error::other("extent budget exceeded"));
        }
        shared = shared.saturating_add(batch_shared);
        exclusive = exclusive.saturating_add(batch_exclusive);
        pending = next;
    }
    Ok((shared, exclusive))
}

/// Upper bound on FIEMAP ioctls per query: milliseconds of UI time, then give
/// up instead of hanging.
const MAX_BATCHES: usize = 64;

/// Open for FIEMAP without ever blocking or following symlinks: FIFOs open
/// fine with `O_NONBLOCK` but then fail the regular-file check, while a
/// blocking open on a writer-less FIFO would hang the UI thread that opened
/// the item panel. Symlinks are rejected outright (`O_NOFOLLOW`).
fn open_regular_nonblocking(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL"))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // Own the fd immediately so every path below closes it via Drop.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    // fstat on our own open fd cannot fail in practice; a false reading
    // fails closed (rejected) rather than misclassified.
    if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

/// Run `op` until it succeeds or fails with anything but `Interrupted`:
/// a signal arriving mid-syscall must not turn into a spurious CoW omission.
fn retry_on_interrupted(mut op: impl FnMut() -> io::Result<i32>) -> io::Result<i32> {
    loop {
        match op() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// One FIEMAP batch at `start`: the batch sums plus the next start, or `None`
/// when the file is fully walked (empty batch, LAST extent, or short batch).
fn walk_batch<const N: usize>(
    file: &std::fs::File,
    start: u64,
) -> io::Result<((u64, u64), Option<u64>)> {
    use std::os::unix::io::AsRawFd;
    let mut buf = FiemapBuf {
        head: FiemapHead {
            fm_start: start,
            fm_length: u64::MAX,
            fm_extent_count: N as u32,
            ..Default::default()
        },
        extents: [FiemapExtent::default(); N],
    };
    let fd = file.as_raw_fd();
    let ptr = &mut buf as *mut FiemapBuf<N>;
    retry_on_interrupted(|| {
        let ret = unsafe { libc::ioctl(fd, FS_IOC_FIEMAP, ptr) };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret)
        }
    })?;
    let n = (buf.head.fm_mapped_extents as usize).min(N);
    let (batch_shared, batch_exclusive) = sum_extents(&buf.extents[..n]);
    let last = buf.extents[..n]
        .iter()
        .any(|e| e.fe_flags & FIEMAP_EXTENT_LAST != 0);
    let next = if n == 0 || last || (buf.head.fm_mapped_extents as usize) < N {
        None
    } else {
        let tail = buf.extents[n - 1];
        advance_cursor(start, tail.fe_logical, tail.fe_length)
    };
    Ok(((batch_shared, batch_exclusive), next))
}

/// Next FIEMAP cursor after one extent, or `None` when the extent does not
/// advance past `start`. Zero-length or backwards extents would otherwise
/// loop the walker forever on a stuck cursor (blocking the UI thread that
/// opened the item panel).
fn advance_cursor(start: u64, logical: u64, length: u64) -> Option<u64> {
    let next = logical.saturating_add(length);
    (next > start).then_some(next)
}

/// `(shared_bytes, exclusive_bytes)` for one file. Directories, missing
/// files, and filesystems without FIEMAP report an error; callers omit the
/// CoW line in those cases.
pub fn extent_sharing(path: &Path) -> io::Result<(u64, u64)> {
    extent_sharing_batched::<64>(path)
}

/// Add up one batch: extents flagged SHARED count toward shared, the rest
/// (including unknown/delalloc, which conservatively read as reclaimable)
/// toward exclusive.
fn sum_extents(extents: &[FiemapExtent]) -> (u64, u64) {
    let mut shared = 0u64;
    let mut exclusive = 0u64;
    for extent in extents {
        if extent.fe_flags & FIEMAP_EXTENT_SHARED != 0 {
            shared = shared.saturating_add(extent.fe_length);
        } else {
            exclusive = exclusive.saturating_add(extent.fe_length);
        }
    }
    (shared, exclusive)
}

/// `BTRFS_IOC_TREE_SEARCH`: `_IOWR('B', 17, struct btrfs_ioctl_search_args)`.
const BTRFS_IOC_TREE_SEARCH: libc::c_ulong = 0xD000_9411;
/// `BTRFS_IOC_GET_SUBVOL_INFO`: `_IOR('B', 60, struct btrfs_ioctl_get_subvol_info_args)`.
const BTRFS_IOC_GET_SUBVOL_INFO: libc::c_ulong = 0x81F8_943C;
/// `BTRFS_QUOTA_TREE_OBJECTID` from `linux/btrfs_tree.h`.
const BTRFS_QUOTA_TREE_OBJECTID: u64 = 8;
/// `BTRFS_QGROUP_STATUS_KEY` from `linux/btrfs_tree.h`.
const BTRFS_QGROUP_STATUS_KEY: u32 = 240;
/// `BTRFS_QGROUP_INFO_KEY` from `linux/btrfs_tree.h`.
const BTRFS_QGROUP_INFO_KEY: u32 = 242;
/// `BTRFS_SEARCH_ARGS_BUFSIZE` (`4096 - sizeof(btrfs_ioctl_search_key)`).
const BTRFS_SEARCH_ARGS_BUFSIZE: usize = 3992;
/// `BTRFS_VOL_NAME_MAX` from `linux/btrfs.h`.
const BTRFS_VOL_NAME_MAX: usize = 255;
/// `BTRFS_UUID_SIZE` from `linux/btrfs.h`.
const BTRFS_UUID_SIZE: usize = 16;
/// `BTRFS_QGROUP_STATUS_FLAG_ON` from `linux/btrfs_tree.h`.
const BTRFS_QGROUP_STATUS_FLAG_ON: u64 = 1;
/// `BTRFS_QGROUP_STATUS_FLAG_INCONSISTENT` from `linux/btrfs_tree.h`.
const BTRFS_QGROUP_STATUS_FLAG_INCONSISTENT: u64 = 4;
/// `BTRFS_QGROUP_STATUS_FLAG_SIMPLE_MODE` from `linux/btrfs_tree.h`.
const BTRFS_QGROUP_STATUS_FLAG_SIMPLE_MODE: u64 = 8;
/// Upper bound on `BTRFS_IOC_TREE_SEARCH` iterations per qgroup query.
const MAX_QGROUP_SEARCH_BATCHES: usize = 256;

/// `struct btrfs_ioctl_search_key` from `linux/btrfs.h` (104 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct BtrfsSearchKey {
    tree_id: u64,
    min_objectid: u64,
    max_objectid: u64,
    min_offset: u64,
    max_offset: u64,
    min_transid: u64,
    max_transid: u64,
    min_type: u32,
    max_type: u32,
    nr_items: u32,
    unused: u32,
    unused1: u64,
    unused2: u64,
    unused3: u64,
    unused4: u64,
}

/// `struct btrfs_ioctl_search_args` from `linux/btrfs.h` (4096 bytes).
#[repr(C)]
struct BtrfsSearchArgs {
    key: BtrfsSearchKey,
    buf: [u8; BTRFS_SEARCH_ARGS_BUFSIZE],
}

/// `struct btrfs_ioctl_timespec` from `linux/btrfs.h` (16 bytes with padding).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct BtrfsIoctlTimespec {
    sec: u64,
    nsec: u32,
}

/// `struct btrfs_ioctl_get_subvol_info_args` from `linux/btrfs.h` (504 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct BtrfsSubvolInfoArgs {
    treeid: u64,
    name: [u8; BTRFS_VOL_NAME_MAX + 1],
    parent_id: u64,
    dirid: u64,
    generation: u64,
    flags: u64,
    uuid: [u8; BTRFS_UUID_SIZE],
    parent_uuid: [u8; BTRFS_UUID_SIZE],
    received_uuid: [u8; BTRFS_UUID_SIZE],
    ctransid: u64,
    otransid: u64,
    stransid: u64,
    rtransid: u64,
    ctime: BtrfsIoctlTimespec,
    otime: BtrfsIoctlTimespec,
    stime: BtrfsIoctlTimespec,
    rtime: BtrfsIoctlTimespec,
    reserved: [u64; 8],
}

const _: () = assert!(std::mem::size_of::<BtrfsSearchKey>() == 104);
const _: () = assert!(std::mem::size_of::<BtrfsSearchArgs>() == 4096);
const _: () = assert!(std::mem::offset_of!(BtrfsSearchArgs, buf) == 104);
const _: () = assert!(std::mem::size_of::<BtrfsIoctlTimespec>() == 16);
const _: () = assert!(std::mem::size_of::<BtrfsSubvolInfoArgs>() == 504);
const _: () = assert!(std::mem::offset_of!(BtrfsSubvolInfoArgs, name) == 8);
const _: () = assert!(std::mem::offset_of!(BtrfsSubvolInfoArgs, parent_id) == 264);
const _: () = assert!(std::mem::offset_of!(BtrfsSubvolInfoArgs, uuid) == 296);
const _: () = assert!(std::mem::offset_of!(BtrfsSubvolInfoArgs, ctransid) == 344);
const _: () = assert!(std::mem::offset_of!(BtrfsSubvolInfoArgs, ctime) == 376);
const _: () = assert!(std::mem::offset_of!(BtrfsSubvolInfoArgs, reserved) == 440);

/// Decoded header from `btrfs_ioctl_search_args::buf` (32 bytes, unaligned-safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SearchHeader {
    transid: u64,
    objectid: u64,
    offset: u64,
    item_type: u32,
    len: u32,
}

/// Decoded `btrfs_qgroup_status_item` flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QgroupStatus {
    pub is_enabled: bool,
    pub is_inconsistent: bool,
    pub is_simple_mode: bool,
}

/// Subvolume metadata from `BTRFS_IOC_GET_SUBVOL_INFO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubvolInfo {
    pub treeid: u64,
    pub name: String,
    pub parent_id: u64,
    pub generation: u64,
}

/// One qgroup accounting row from `BTRFS_QGROUP_INFO_KEY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QgroupEntry {
    pub qgroupid: u64,
    pub level: u16,
    /// Subvolume ID encoded in the low 48 bits for level-0 qgroups; `None` for
    /// parent qgroups (`level > 0`), whose low bits identify a group, not a subvolume.
    pub subvol_id: Option<u64>,
    pub referenced_bytes: u64,
    pub exclusive_bytes: u64,
    /// `None` in simple-quota (`squota`) mode, where Btrfs attributes extents
    /// to the allocating subvolume and does not track shared vs exclusive use.
    pub shared_bytes: Option<u64>,
}

/// Combined Btrfs subvolume and qgroup accounting report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QgroupReport {
    pub subvol: SubvolInfo,
    pub status: QgroupStatus,
    pub entries: Vec<QgroupEntry>,
}

/// Failure modes for privileged Btrfs qgroup queries.
#[derive(Debug)]
pub enum BtrfsQgroupError {
    NotBtrfs,
    PermissionDenied,
    QuotasDisabled,
    QuotaTreeTooLarge,
    Io(io::Error),
}

impl fmt::Display for BtrfsQgroupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotBtrfs => write!(f, "Path is not on a Btrfs filesystem"),
            Self::PermissionDenied => write!(
                f,
                "Root or CAP_SYS_ADMIN privilege is required to query Btrfs qgroups"
            ),
            Self::QuotasDisabled => {
                write!(f, "Btrfs quotas (qgroups) are disabled on this filesystem")
            }
            Self::QuotaTreeTooLarge => write!(
                f,
                "Btrfs quota tree exceeded {MAX_QGROUP_SEARCH_BATCHES} search batches; run 'btrfs qgroup show' for the full listing"
            ),
            Self::Io(err) => write!(f, "Btrfs qgroup query failed: {err}"),
        }
    }
}

impl std::error::Error for BtrfsQgroupError {}

/// Formats a packed Btrfs qgroupid as `<level>/<id>`.
pub fn format_qgroup_id(qgroupid: u64) -> String {
    let level = qgroupid >> 48;
    let id = qgroupid & ((1u64 << 48) - 1);
    format!("{level}/{id}")
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn decode_search_header(bytes: &[u8]) -> Option<SearchHeader> {
    Some(SearchHeader {
        transid: read_u64_le(bytes, 0)?,
        objectid: read_u64_le(bytes, 8)?,
        offset: read_u64_le(bytes, 16)?,
        item_type: read_u32_le(bytes, 24)?,
        len: read_u32_le(bytes, 28)?,
    })
}

/// Decodes `btrfs_qgroup_status_item` (accepts both legacy 32-byte and modern
/// 40-byte items containing `enable_gen`).
fn decode_qgroup_status(payload: &[u8]) -> Option<QgroupStatus> {
    if payload.len() < 32 {
        return None;
    }
    let flags = read_u64_le(payload, 16)?;
    Some(QgroupStatus {
        is_enabled: flags & BTRFS_QGROUP_STATUS_FLAG_ON != 0,
        is_inconsistent: flags & BTRFS_QGROUP_STATUS_FLAG_INCONSISTENT != 0,
        is_simple_mode: flags & BTRFS_QGROUP_STATUS_FLAG_SIMPLE_MODE != 0,
    })
}

/// Decodes `btrfs_qgroup_info_item` (40 bytes: generation, rfer, rfer_cmpr,
/// excl, excl_cmpr) for one qgroupid key offset. Under simple quotas (`squota`),
/// Btrfs does not track dynamic sharing, so `shared_bytes` is `None`.
fn decode_qgroup_info(qgroupid: u64, payload: &[u8], is_simple_mode: bool) -> Option<QgroupEntry> {
    if payload.len() < 40 {
        return None;
    }
    let referenced_bytes = read_u64_le(payload, 8)?;
    let exclusive_bytes = read_u64_le(payload, 24)?;
    let level = (qgroupid >> 48) as u16;
    let subvol_id = (level == 0).then_some(qgroupid & ((1u64 << 48) - 1));
    let shared_bytes = if is_simple_mode {
        None
    } else {
        Some(referenced_bytes.saturating_sub(exclusive_bytes))
    };
    Some(QgroupEntry {
        qgroupid,
        level,
        subvol_id,
        referenced_bytes,
        exclusive_bytes,
        shared_bytes,
    })
}

/// Decodes a NUL-terminated Btrfs subvolume name buffer lossily.
fn decode_subvol_name(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

/// Parses `nr_items` packed `(btrfs_ioctl_search_header, payload)` entries from
/// a `BTRFS_IOC_TREE_SEARCH` buffer without assuming alignment.
fn parse_qgroup_search_buffer(
    buf: &[u8],
    nr_items: u32,
) -> (Vec<(SearchHeader, &[u8])>, Option<SearchHeader>) {
    let mut items = Vec::with_capacity(nr_items as usize);
    let mut cursor = 0usize;
    let mut last_header = None;
    for _ in 0..nr_items {
        let Some(header_bytes) = buf.get(cursor..cursor + 32) else {
            break;
        };
        let Some(header) = decode_search_header(header_bytes) else {
            break;
        };
        cursor += 32;
        let Some(end) = cursor.checked_add(header.len as usize) else {
            break;
        };
        let Some(payload) = buf.get(cursor..end) else {
            break;
        };
        cursor = end;
        last_header = Some(header);
        items.push((header, payload));
    }
    (items, last_header)
}

/// Advances a `BTRFS_IOC_TREE_SEARCH` key strictly past `last` to paginate
/// through the quota tree without repeating keys.
fn advance_search_key(key: &mut BtrfsSearchKey, last: SearchHeader) -> bool {
    if last.offset < u64::MAX {
        key.min_objectid = last.objectid;
        key.min_type = last.item_type;
        key.min_offset = last.offset + 1;
        true
    } else if last.item_type < u32::MAX {
        key.min_objectid = last.objectid;
        key.min_type = last.item_type + 1;
        key.min_offset = 0;
        true
    } else if last.objectid < u64::MAX {
        key.min_objectid = last.objectid + 1;
        key.min_type = 0;
        key.min_offset = 0;
        true
    } else {
        false
    }
}

/// Maps filesystem path errors (before quota-tree ioctls) so `ENOENT` reports
/// a missing path rather than disabled Btrfs quotas.
fn map_path_error(err: io::Error) -> BtrfsQgroupError {
    match err.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => BtrfsQgroupError::PermissionDenied,
        _ => BtrfsQgroupError::Io(err),
    }
}

/// Maps kernel errnos from Btrfs quota-tree ioctls to clear operator errors.
fn map_qgroup_error(err: io::Error) -> BtrfsQgroupError {
    match err.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => BtrfsQgroupError::PermissionDenied,
        Some(libc::ENOENT | libc::ENODATA) => BtrfsQgroupError::QuotasDisabled,
        Some(libc::ENOTTY | libc::EOPNOTSUPP) => BtrfsQgroupError::NotBtrfs,
        _ => BtrfsQgroupError::Io(err),
    }
}

#[cfg(not(tarpaulin_include))]
fn open_btrfs_dir(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL"))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

#[cfg(not(tarpaulin_include))]
fn query_subvol_info_fd(file: &std::fs::File) -> Result<SubvolInfo, BtrfsQgroupError> {
    use std::os::unix::io::AsRawFd;
    let mut args = std::mem::MaybeUninit::<BtrfsSubvolInfoArgs>::zeroed();
    let ret = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            BTRFS_IOC_GET_SUBVOL_INFO,
            args.as_mut_ptr(),
        )
    };
    if ret < 0 {
        return Err(map_qgroup_error(io::Error::last_os_error()));
    }
    // SAFETY: `BTRFS_IOC_GET_SUBVOL_INFO` initializes all fields on success.
    let info = unsafe { args.assume_init() };
    Ok(SubvolInfo {
        treeid: info.treeid,
        name: decode_subvol_name(&info.name),
        parent_id: info.parent_id,
        generation: info.generation,
    })
}

type SearchBatch = (Vec<(SearchHeader, Vec<u8>)>, Option<SearchHeader>);

/// Walks `BTRFS_QGROUP_INFO_KEY` pages up to `MAX_QGROUP_SEARCH_BATCHES`,
/// failing closed with `QuotaTreeTooLarge` if entries remain after the final
/// batch instead of silently returning a truncated table.
fn collect_qgroup_entries(
    is_simple_mode: bool,
    mut fetch_batch: impl FnMut(&mut BtrfsSearchKey) -> Result<SearchBatch, BtrfsQgroupError>,
) -> Result<Vec<QgroupEntry>, BtrfsQgroupError> {
    let mut info_key = BtrfsSearchKey {
        tree_id: BTRFS_QUOTA_TREE_OBJECTID,
        min_objectid: 0,
        max_objectid: 0,
        min_type: BTRFS_QGROUP_INFO_KEY,
        max_type: BTRFS_QGROUP_INFO_KEY,
        min_offset: 0,
        max_offset: u64::MAX,
        min_transid: 0,
        max_transid: u64::MAX,
        nr_items: 128,
        ..Default::default()
    };
    let mut entries = Vec::new();
    let mut batch = 0;
    loop {
        let (items, last) = fetch_batch(&mut info_key)?;
        if batch == MAX_QGROUP_SEARCH_BATCHES && !items.is_empty() {
            return Err(BtrfsQgroupError::QuotaTreeTooLarge);
        }
        let exhausted = items.is_empty()
            || !last.is_some_and(|header| advance_search_key(&mut info_key, header));
        for (header, payload) in items {
            if let Some(entry) = decode_qgroup_info(header.offset, &payload, is_simple_mode) {
                entries.push(entry);
            }
        }
        if exhausted {
            entries.sort_by_key(|entry| (entry.level, entry.qgroupid));
            return Ok(entries);
        }
        batch += 1;
    }
}

#[cfg(not(tarpaulin_include))]
fn tree_search_quota_fd(
    file: &std::fs::File,
    key: &mut BtrfsSearchKey,
) -> Result<SearchBatch, BtrfsQgroupError> {
    use std::os::unix::io::AsRawFd;
    let mut args = BtrfsSearchArgs {
        key: *key,
        buf: [0u8; BTRFS_SEARCH_ARGS_BUFSIZE],
    };
    let fd = file.as_raw_fd();
    let ptr = &mut args as *mut BtrfsSearchArgs;
    retry_on_interrupted(|| {
        let ret = unsafe { libc::ioctl(fd, BTRFS_IOC_TREE_SEARCH, ptr) };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret)
        }
    })
    .map_err(map_qgroup_error)?;
    let (items, last) = parse_qgroup_search_buffer(&args.buf, args.key.nr_items);
    let owned = items
        .into_iter()
        .map(|(header, payload)| (header, payload.to_vec()))
        .collect();
    Ok((owned, last))
}

/// Query Btrfs subvolume metadata and qgroup (`rfer` / `excl` / `shared`)
/// accounting for `path`. Requires `CAP_SYS_ADMIN` (typically root) and
/// enabled Btrfs quotas (`btrfs quota enable`).
#[cfg(not(tarpaulin_include))]
pub fn query_btrfs_qgroups(path: &Path) -> Result<QgroupReport, BtrfsQgroupError> {
    // Canonicalize once so symlinked subvolume paths resolve consistently for
    // both `is_btrfs` and `open_btrfs_dir` while preserving `O_NOFOLLOW`.
    let canonical = path.canonicalize().map_err(map_path_error)?;
    if !is_btrfs(&canonical) {
        return Err(BtrfsQgroupError::NotBtrfs);
    }
    let dir = open_btrfs_dir(&canonical).map_err(map_path_error)?;
    let subvol = query_subvol_info_fd(&dir)?;

    let mut status_key = BtrfsSearchKey {
        tree_id: BTRFS_QUOTA_TREE_OBJECTID,
        min_objectid: 0,
        max_objectid: 0,
        min_type: BTRFS_QGROUP_STATUS_KEY,
        max_type: BTRFS_QGROUP_STATUS_KEY,
        min_offset: 0,
        max_offset: 0,
        min_transid: 0,
        max_transid: u64::MAX,
        nr_items: 1,
        ..Default::default()
    };
    let (status_items, _) = tree_search_quota_fd(&dir, &mut status_key)?;
    let status = status_items
        .into_iter()
        .find_map(|(_, payload)| decode_qgroup_status(&payload))
        .ok_or(BtrfsQgroupError::QuotasDisabled)?;
    if !status.is_enabled {
        return Err(BtrfsQgroupError::QuotasDisabled);
    }

    let entries =
        collect_qgroup_entries(status.is_simple_mode, |key| tree_search_quota_fd(&dir, key))?;
    Ok(QgroupReport {
        subvol,
        status,
        entries,
    })
}

/// `BTRFS_IOC_TREE_SEARCH_V2`: `_IOWR('B', 17, struct btrfs_ioctl_search_args_v2)`.
const BTRFS_IOC_TREE_SEARCH_V2: libc::c_ulong = 0xC070_9411;
/// `BTRFS_IOC_FS_INFO`: `_IOR('B', 31, struct btrfs_ioctl_fs_info_args)`.
const BTRFS_IOC_FS_INFO: libc::c_ulong = 0x8400_941F;
/// `BTRFS_IOC_GET_FEATURES`: `_IOR('B', 57, struct btrfs_ioctl_feature_flags)`.
const BTRFS_IOC_GET_FEATURES: libc::c_ulong = 0x8018_9439;
/// `BTRFS_EXTENT_TREE_OBJECTID` from `linux/btrfs_tree.h`.
const BTRFS_EXTENT_TREE_OBJECTID: u64 = 2;
/// `BTRFS_EXTENT_ITEM_KEY` from `linux/btrfs_tree.h`.
const BTRFS_EXTENT_ITEM_KEY: u32 = 168;
/// `BTRFS_METADATA_ITEM_KEY` from `linux/btrfs_tree.h` (skinny metadata).
const BTRFS_METADATA_ITEM_KEY: u32 = 169;
/// `BTRFS_EXTENT_FLAG_DATA` from `linux/btrfs_tree.h`.
const BTRFS_EXTENT_FLAG_DATA: u64 = 1;
/// `BTRFS_EXTENT_FLAG_TREE_BLOCK` from `linux/btrfs_tree.h`.
const BTRFS_EXTENT_FLAG_TREE_BLOCK: u64 = 2;
/// `BTRFS_FEATURE_INCOMPAT_EXTENT_TREE_V2` from `linux/btrfs.h`.
const BTRFS_FEATURE_INCOMPAT_EXTENT_TREE_V2: u64 = 1 << 13;
/// Initial buffer size for `BTRFS_IOC_TREE_SEARCH_V2` extent-tree pages.
const EXTENT_SEARCH_INITIAL_BUF: usize = 64 * 1024;
/// Maximum grown buffer size for a single oversized extent-tree item.
const EXTENT_SEARCH_MAX_BUF: usize = 1024 * 1024;
/// Upper bound on `BTRFS_IOC_TREE_SEARCH_V2` iterations per extent-tree walk.
const MAX_EXTENT_SEARCH_BATCHES: usize = 8192;
/// Size of `struct btrfs_ioctl_search_args_v2` header before `buf[]`.
const SEARCH_ARGS_V2_HEADER_SIZE: usize = 112;

/// Header matching `struct btrfs_ioctl_search_args_v2` (112 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct BtrfsSearchArgsV2Header {
    key: BtrfsSearchKey,
    buf_size: u64,
}

/// `struct btrfs_ioctl_fs_info_args` from `linux/btrfs.h` (1024 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct BtrfsFsInfoArgs {
    max_id: u64,
    num_devices: u64,
    fsid: [u8; BTRFS_UUID_SIZE],
    nodesize: u32,
    sectorsize: u32,
    clone_alignment: u32,
    csum_type: u16,
    csum_size: u16,
    flags: u64,
    generation: u64,
    metadata_uuid: [u8; BTRFS_UUID_SIZE],
    reserved: [u8; 944],
}

/// `struct btrfs_ioctl_feature_flags` from `linux/btrfs.h` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct BtrfsFeatureFlags {
    compat_flags: u64,
    compat_ro_flags: u64,
    incompat_flags: u64,
}

const _: () = assert!(std::mem::size_of::<BtrfsSearchArgsV2Header>() == 112);
const _: () = assert!(std::mem::offset_of!(BtrfsSearchArgsV2Header, buf_size) == 104);
const _: () = assert!(std::mem::size_of::<BtrfsFsInfoArgs>() == 1024);
const _: () = assert!(std::mem::offset_of!(BtrfsFsInfoArgs, nodesize) == 32);
const _: () = assert!(std::mem::size_of::<BtrfsFeatureFlags>() == 24);
const _: () = assert!(std::mem::offset_of!(BtrfsFeatureFlags, incompat_flags) == 16);

/// Aggregated filesystem-wide CoW extent accounting from `BTRFS_EXTENT_TREE_OBJECTID`.
/// `refs > 1` counts shared extents (including both cross-snapshot sharing and
/// intra-subvolume reflinks), while `refs <= 1` counts exclusive extents.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExtentReport {
    pub fs_nodesize: u32,
    pub data_extents: u64,
    pub data_total_bytes: u64,
    pub data_exclusive_bytes: u64,
    pub data_shared_bytes: u64,
    pub metadata_extents: u64,
    pub metadata_total_bytes: u64,
    pub metadata_exclusive_bytes: u64,
    pub metadata_shared_bytes: u64,
    pub max_refs: u64,
}

/// Failure modes for privileged Btrfs extent-tree walks.
#[derive(Debug)]
pub enum BtrfsExtentError {
    NotBtrfs,
    PermissionDenied,
    UnsupportedExtentTreeV2,
    ExtentTreeTooLarge,
    Io(io::Error),
}

impl fmt::Display for BtrfsExtentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotBtrfs => write!(f, "Path is not on a Btrfs filesystem"),
            Self::PermissionDenied => write!(
                f,
                "Root or CAP_SYS_ADMIN privilege is required to walk the Btrfs extent tree"
            ),
            Self::UnsupportedExtentTreeV2 => write!(
                f,
                "Btrfs extent-tree v2 format is not supported by this walker"
            ),
            Self::ExtentTreeTooLarge => write!(
                f,
                "Btrfs extent tree exceeded {MAX_EXTENT_SEARCH_BATCHES} search batches or {EXTENT_SEARCH_MAX_BUF}-byte item buffer"
            ),
            Self::Io(err) => write!(f, "Btrfs extent-tree walk failed: {err}"),
        }
    }
}

impl std::error::Error for BtrfsExtentError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtentKind {
    Data,
    Metadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExtentRecord {
    kind: ExtentKind,
    length: u64,
    refs: u64,
}

/// Decodes one `BTRFS_EXTENT_ITEM_KEY` or `BTRFS_METADATA_ITEM_KEY` record.
/// Skinny metadata stores tree level in `header.offset`, so `nodesize`
/// supplies the actual byte length.
fn decode_extent_item(header: SearchHeader, payload: &[u8], nodesize: u32) -> Option<ExtentRecord> {
    if payload.len() < 24 {
        return None;
    }
    let length = match header.item_type {
        BTRFS_EXTENT_ITEM_KEY => header.offset,
        BTRFS_METADATA_ITEM_KEY => u64::from(nodesize),
        _ => return None,
    };
    let refs = read_u64_le(payload, 0)?;
    let flags = read_u64_le(payload, 16)?;
    let kind = if flags & BTRFS_EXTENT_FLAG_DATA != 0 {
        ExtentKind::Data
    } else if flags & BTRFS_EXTENT_FLAG_TREE_BLOCK != 0 {
        ExtentKind::Metadata
    } else {
        return None;
    };
    Some(ExtentRecord { kind, length, refs })
}

/// Advances an extent-tree search key strictly past `last.objectid` while
/// resetting `min_type`/`max_type` and `min_offset`/`max_offset`. Component-wise
/// filtering in `BTRFS_IOC_TREE_SEARCH*` would otherwise skip subsequent
/// extents whose length or skinny-metadata level is below `last.offset`.
fn advance_extent_search_key(key: &mut BtrfsSearchKey, last: SearchHeader) -> bool {
    if last.objectid == u64::MAX {
        return false;
    }
    key.min_objectid = last.objectid + 1;
    key.min_type = BTRFS_EXTENT_ITEM_KEY;
    key.max_type = BTRFS_METADATA_ITEM_KEY;
    key.min_offset = 0;
    key.max_offset = u64::MAX;
    key.nr_items = u32::MAX;
    true
}

fn next_search_v2_buf_size(current: usize, needed: u64) -> Result<usize, BtrfsExtentError> {
    let needed = usize::try_from(needed).map_err(|_| BtrfsExtentError::ExtentTreeTooLarge)?;
    if needed <= current || needed > EXTENT_SEARCH_MAX_BUF {
        return Err(BtrfsExtentError::ExtentTreeTooLarge);
    }
    Ok(needed)
}

fn map_extent_path_error(err: io::Error) -> BtrfsExtentError {
    match err.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => BtrfsExtentError::PermissionDenied,
        _ => BtrfsExtentError::Io(err),
    }
}

fn map_extent_ioctl_error(err: io::Error) -> BtrfsExtentError {
    match err.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => BtrfsExtentError::PermissionDenied,
        Some(libc::ENOTTY | libc::EOPNOTSUPP) => BtrfsExtentError::NotBtrfs,
        Some(libc::EOVERFLOW) => BtrfsExtentError::ExtentTreeTooLarge,
        _ => BtrfsExtentError::Io(err),
    }
}

/// Walks `BTRFS_EXTENT_ITEM_KEY` and `BTRFS_METADATA_ITEM_KEY` pages up to
/// `MAX_EXTENT_SEARCH_BATCHES`, failing closed with `ExtentTreeTooLarge` if
/// items remain on the exhaustion probe batch.
fn collect_extent_report(
    nodesize: u32,
    mut fetch_batch: impl FnMut(&mut BtrfsSearchKey) -> Result<SearchBatch, BtrfsExtentError>,
) -> Result<ExtentReport, BtrfsExtentError> {
    let mut key = BtrfsSearchKey {
        tree_id: BTRFS_EXTENT_TREE_OBJECTID,
        min_objectid: 0,
        max_objectid: u64::MAX,
        min_type: BTRFS_EXTENT_ITEM_KEY,
        max_type: BTRFS_METADATA_ITEM_KEY,
        min_offset: 0,
        max_offset: u64::MAX,
        min_transid: 0,
        max_transid: u64::MAX,
        nr_items: u32::MAX,
        ..Default::default()
    };
    let mut report = ExtentReport {
        fs_nodesize: nodesize,
        ..Default::default()
    };
    let mut batch = 0usize;
    loop {
        let (items, last) = fetch_batch(&mut key)?;
        if batch == MAX_EXTENT_SEARCH_BATCHES && !items.is_empty() {
            return Err(BtrfsExtentError::ExtentTreeTooLarge);
        }
        let exhausted = items.is_empty()
            || !last.is_some_and(|header| advance_extent_search_key(&mut key, header));
        for (header, payload) in items {
            if let Some(record) = decode_extent_item(header, &payload, nodesize) {
                report.max_refs = report.max_refs.max(record.refs);
                match record.kind {
                    ExtentKind::Data => {
                        report.data_extents = report.data_extents.saturating_add(1);
                        report.data_total_bytes =
                            report.data_total_bytes.saturating_add(record.length);
                        let bucket = if record.refs > 1 {
                            &mut report.data_shared_bytes
                        } else {
                            &mut report.data_exclusive_bytes
                        };
                        *bucket = bucket.saturating_add(record.length);
                    }
                    ExtentKind::Metadata => {
                        report.metadata_extents = report.metadata_extents.saturating_add(1);
                        report.metadata_total_bytes =
                            report.metadata_total_bytes.saturating_add(record.length);
                        let bucket = if record.refs > 1 {
                            &mut report.metadata_shared_bytes
                        } else {
                            &mut report.metadata_exclusive_bytes
                        };
                        *bucket = bucket.saturating_add(record.length);
                    }
                }
            }
        }
        if exhausted {
            return Ok(report);
        }
        batch += 1;
    }
}

#[cfg(not(tarpaulin_include))]
fn query_fs_nodesize_fd(file: &std::fs::File) -> Result<u32, BtrfsExtentError> {
    use std::os::unix::io::AsRawFd;
    let mut info = std::mem::MaybeUninit::<BtrfsFsInfoArgs>::zeroed();
    let ret = unsafe { libc::ioctl(file.as_raw_fd(), BTRFS_IOC_FS_INFO, info.as_mut_ptr()) };
    if ret < 0 {
        return Err(map_extent_ioctl_error(io::Error::last_os_error()));
    }
    // SAFETY: `BTRFS_IOC_FS_INFO` initializes all fields on success.
    Ok(unsafe { info.assume_init() }.nodesize)
}

#[cfg(not(tarpaulin_include))]
fn check_extent_tree_supported_fd(file: &std::fs::File) -> Result<(), BtrfsExtentError> {
    use std::os::unix::io::AsRawFd;
    let mut features = BtrfsFeatureFlags::default();
    let ret = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            BTRFS_IOC_GET_FEATURES,
            &mut features as *mut BtrfsFeatureFlags,
        )
    };
    if ret < 0 {
        return Err(map_extent_ioctl_error(io::Error::last_os_error()));
    }
    if features.incompat_flags & BTRFS_FEATURE_INCOMPAT_EXTENT_TREE_V2 != 0 {
        return Err(BtrfsExtentError::UnsupportedExtentTreeV2);
    }
    Ok(())
}

#[cfg(not(tarpaulin_include))]
fn tree_search_v2_extent_fd(
    file: &std::fs::File,
    key: &mut BtrfsSearchKey,
) -> Result<SearchBatch, BtrfsExtentError> {
    use std::os::unix::io::AsRawFd;
    let mut buf_size = EXTENT_SEARCH_INITIAL_BUF;
    let mut retried = false;
    loop {
        let total_bytes = SEARCH_ARGS_V2_HEADER_SIZE + buf_size;
        let mut backing = vec![0u64; total_bytes.div_ceil(8)];
        let header = BtrfsSearchArgsV2Header {
            key: *key,
            buf_size: buf_size as u64,
        };
        let raw =
            unsafe { std::slice::from_raw_parts_mut(backing.as_mut_ptr() as *mut u8, total_bytes) };
        unsafe {
            std::ptr::copy_nonoverlapping(
                &header as *const BtrfsSearchArgsV2Header as *const u8,
                raw.as_mut_ptr(),
                SEARCH_ARGS_V2_HEADER_SIZE,
            );
        }
        let fd = file.as_raw_fd();
        let ptr = backing.as_mut_ptr() as *mut libc::c_void;
        let res = retry_on_interrupted(|| {
            let ret = unsafe { libc::ioctl(fd, BTRFS_IOC_TREE_SEARCH_V2, ptr) };
            if ret < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(ret)
            }
        });
        let out_raw =
            unsafe { std::slice::from_raw_parts(backing.as_ptr() as *const u8, total_bytes) };
        let out_header =
            unsafe { std::ptr::read_unaligned(out_raw.as_ptr() as *const BtrfsSearchArgsV2Header) };
        match res {
            Ok(_) => {
                // Do not overwrite `key` with `out_header.key`: the kernel replaces
                // `nr_items` with the count returned in this batch, which would
                // silently cap all later searches to that smaller item count.
                let (items, last) = parse_qgroup_search_buffer(
                    &out_raw[SEARCH_ARGS_V2_HEADER_SIZE..],
                    out_header.key.nr_items,
                );
                let owned = items
                    .into_iter()
                    .map(|(header, payload)| (header, payload.to_vec()))
                    .collect();
                return Ok((owned, last));
            }
            Err(err) if err.raw_os_error() == Some(libc::EOVERFLOW) && !retried => {
                buf_size = next_search_v2_buf_size(buf_size, out_header.buf_size)?;
                retried = true;
            }
            Err(err) => return Err(map_extent_ioctl_error(err)),
        }
    }
}

/// Walk the Btrfs extent tree (`BTRFS_EXTENT_TREE_OBJECTID`) to report
/// filesystem-wide exclusive (`refs <= 1`) vs shared (`refs > 1`) data and
/// metadata extents without requiring Btrfs quotas (qgroups). Requires
/// `CAP_SYS_ADMIN` (typically root).
#[cfg(not(tarpaulin_include))]
pub fn query_btrfs_extents(path: &Path) -> Result<ExtentReport, BtrfsExtentError> {
    let canonical = path.canonicalize().map_err(map_extent_path_error)?;
    if !is_btrfs(&canonical) {
        return Err(BtrfsExtentError::NotBtrfs);
    }
    let dir = open_btrfs_dir(&canonical).map_err(map_extent_path_error)?;
    check_extent_tree_supported_fd(&dir)?;
    let nodesize = query_fs_nodesize_fd(&dir)?;
    collect_extent_report(nodesize, |key| tree_search_v2_extent_fd(&dir, key))
}

/// Read-only summary of a mounted Btrfs subvolume / snapshot space-holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtrfsSnapshotHolder {
    pub mount_path: std::path::PathBuf,
    pub subvol_name: String,
    pub is_snapshot_like: bool,
    pub exclusive_bytes: Option<u64>,
    pub shared_bytes: Option<u64>,
}

impl BtrfsSnapshotHolder {
    pub fn is_store(&self) -> bool {
        is_snapshot_store(&self.subvol_name)
    }

    pub fn space_summary(&self) -> String {
        use crate::fs::entry::format_size;
        if self.is_store() {
            return "store, nested sizes unknown".into();
        }
        let size = |bytes: Option<u64>| bytes.map(format_size).unwrap_or_else(|| "n/a".into());
        format!(
            "excl {}, shared {}",
            size(self.exclusive_bytes),
            size(self.shared_bytes)
        )
    }
}

fn is_snapshot_store(name: &str) -> bool {
    Path::new(name)
        .file_name()
        .is_some_and(crate::fs::scanner::is_snapshot_store_component)
}

/// Read fresh mount information for the target and attach only level-zero qgroup IDs.
pub fn snapshot_holders(
    target: &Path,
    qgroups: Option<&QgroupReport>,
) -> io::Result<Vec<BtrfsSnapshotHolder>> {
    let mounts = std::fs::read("/proc/self/mountinfo")?;
    Ok(collect_btrfs_snapshot_holders(
        &mounts,
        &target.canonicalize()?,
        qgroups,
    ))
}

pub fn collect_btrfs_snapshot_holders(
    mounts: &[u8],
    target: &Path,
    qgroups: Option<&QgroupReport>,
) -> Vec<BtrfsSnapshotHolder> {
    let by_id: std::collections::HashMap<_, _> = qgroups
        .into_iter()
        .filter(|report| report.status.is_enabled && !report.status.is_inconsistent)
        .flat_map(|report| &report.entries)
        .filter(|e| e.level == 0)
        .filter_map(|e| e.subvol_id.map(|id| (id, e)))
        .collect();
    let mut holders: Vec<BtrfsSnapshotHolder> =
        crate::fs::scanner::btrfs_mounts(mounts, Some(target))
            .into_iter()
            .map(|(mount_path, (subvol_name, id))| {
                // A store's level-zero qgroup describes only the container.
                // Its nested snapshots have independent subvolume IDs.
                let store = is_snapshot_store(&subvol_name);
                let is_snapshot_like =
                    !store && crate::fs::scanner::is_snapshot_subvol_name(&subvol_name);
                let row = id.filter(|_| !store).and_then(|id| by_id.get(&id));
                let exclusive_bytes = row.map(|e| e.exclusive_bytes);
                let shared_bytes = row.and_then(|e| e.shared_bytes);
                BtrfsSnapshotHolder {
                    mount_path,
                    subvol_name,
                    is_snapshot_like,
                    exclusive_bytes,
                    shared_bytes,
                }
            })
            .collect();
    holders.sort_by_key(|h| {
        (
            std::cmp::Reverse(h.is_snapshot_like),
            std::cmp::Reverse(h.is_store()),
            std::cmp::Reverse(h.exclusive_bytes.unwrap_or(0)),
            h.mount_path.clone(),
        )
    });
    holders
}

/// Formats a sanitized read-only report for `--btrfs-snapshots`.
pub fn format_btrfs_snapshots_report(
    target: &Path,
    holders: &[BtrfsSnapshotHolder],
    qgroup_note: Option<&str>,
) -> String {
    use crate::fs::entry::sanitize_control_chars;
    let target_lossy = target.to_string_lossy();
    let mut out = format!(
        "Btrfs snapshot space-holders for {} (read-only)\n",
        sanitize_control_chars(&target_lossy)
    );
    let incomplete = holders
        .iter()
        .any(|h| !h.is_store() && h.exclusive_bytes.is_none());
    if let Some(note) = qgroup_note.or(incomplete
        .then_some("Missing or inconsistent qgroup accounting. Unavailable sizes shown as n/a."))
    {
        out.push_str(&format!("Note: {}\n", sanitize_control_chars(note)));
    }
    if holders.is_empty() {
        out.push_str("No mounted Btrfs subvolumes detected.\n");
        return out;
    }
    for h in holders {
        let tag = if h.is_store() {
            "[STORE] "
        } else if h.is_snapshot_like {
            "[SNAPSHOT] "
        } else {
            ""
        };
        let mount_lossy = h.mount_path.to_string_lossy();
        out.push_str(&format!(
            "  {tag}{} ({}) — {}\n",
            sanitize_control_chars(&mount_lossy),
            sanitize_control_chars(&h.subvol_name),
            h.space_summary(),
        ));
    }
    out
}

#[cfg(test)]
mod snapshot_holder_tests {
    use super::*;

    #[test]
    fn snapshot_holders_sort_attach_qgroups_and_sanitize() {
        let mounts = b"1 0 0:1 / / rw - btrfs /dev/a rw,subvolid=5,subvol=/@\n\
        2 0 0:2 / /.snapshots rw - btrfs /dev/a rw,subvolid=256,subvol=/@snapshots\n\
        3 0 0:3 / /timeshift rw - btrfs /dev/a rw,subvolid=257,subvol=/timeshift-btrfs/evil\x1b[31m\n\
        4 0 0:4 / /other rw - btrfs /dev/b rw,subvolid=256,subvol=/@snapshots\n\
        5 0 0:5 / /proc rw - proc proc rw\n";
        assert!(collect_btrfs_snapshot_holders(mounts, Path::new("/proc"), None).is_empty());
        let qg = QgroupReport {
            subvol: SubvolInfo {
                treeid: 256,
                name: "@snapshots".to_string(),
                parent_id: 5,
                generation: 9,
            },
            status: QgroupStatus {
                is_enabled: true,
                is_inconsistent: false,
                is_simple_mode: false,
            },
            entries: vec![QgroupEntry {
                qgroupid: 256,
                level: 0,
                subvol_id: Some(256),
                referenced_bytes: 8192,
                exclusive_bytes: 4096,
                shared_bytes: Some(4096),
            }],
        };
        let holders = collect_btrfs_snapshot_holders(mounts, Path::new("/home"), Some(&qg));
        assert_eq!(holders.len(), 3);
        assert!(holders[0].is_snapshot_like);
        assert!(holders[1].is_store());
        assert!(!holders[1].is_snapshot_like);
        assert_eq!(holders[1].exclusive_bytes, None);
        assert_eq!(holders[1].shared_bytes, None);
        assert_eq!(holders[2].subvol_name, "/@");
        assert!(
            format_btrfs_snapshots_report(Path::new("/home"), &holders, None)
                .contains("Missing or inconsistent")
        );

        let text =
            format_btrfs_snapshots_report(Path::new("/home"), &holders, Some("Quotas unavailable"));
        assert!(text.contains("[SNAPSHOT]"));
        assert!(text.contains("[STORE] /.snapshots"));
        assert!(!text.contains("4.0 KiB"));
        assert!(text.contains("nested sizes unknown"));
        let nested =
            b"1 0 0:1 / / rw - btrfs /dev/a rw,subvolid=256,subvol=/@snapshots/3/snapshot\n";
        let rows = collect_btrfs_snapshot_holders(nested, Path::new("/"), Some(&qg));
        assert_eq!(rows[0].space_summary(), "excl 4.0 KiB, shared 4.0 KiB");
        assert!(text.contains("Quotas unavailable"));
        assert!(!text.contains('\u{1b}'));

        let empty = format_btrfs_snapshots_report(Path::new("/tmp"), &[], None);
        assert!(empty.contains("No mounted Btrfs subvolumes detected."));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extent(length: u64, flags: u32) -> FiemapExtent {
        FiemapExtent {
            fe_length: length,
            fe_flags: flags,
            ..Default::default()
        }
    }

    #[test]
    fn interrupted_retries_then_returns() {
        let mut calls = 0;
        let ret = retry_on_interrupted(|| {
            calls += 1;
            if calls < 3 {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                Ok(7)
            }
        })
        .unwrap();
        assert_eq!((ret, calls), (7, 3));
        // Non-interrupted errors pass straight through.
        let err = retry_on_interrupted(|| -> io::Result<i32> {
            Err(io::Error::from(io::ErrorKind::Other))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[test]
    fn stuck_cursor_ends_the_walk() {
        assert_eq!(advance_cursor(10, 10, 5), Some(15));
        assert_eq!(advance_cursor(10, 10, 0), None);
        assert_eq!(advance_cursor(10, 5, 3), None);
    }

    #[test]
    fn sharing_sums_shared_and_exclusive() {
        let extents = [
            extent(100, FIEMAP_EXTENT_SHARED),
            extent(200, 0),
            extent(50, FIEMAP_EXTENT_SHARED | FIEMAP_EXTENT_LAST),
        ];
        assert_eq!(sum_extents(&extents), (150, 200));
        assert_eq!(sum_extents(&[]), (0, 0));
    }

    #[test]
    fn non_btrfs_paths_report_false() {
        // /proc is never Btrfs on any Linux host; interior NUL and missing
        // paths report false instead of erroring.
        assert!(!is_btrfs(Path::new("/proc")));
        assert!(!is_btrfs(Path::new("/definitely/not/here-12345")));
        assert!(!is_btrfs(Path::new("/a\0b")));
    }

    /// Scratch files for FIEMAP tests. `tempfile` lands on tmpfs here (and
    /// tmpfs answers FIEMAP with EOPNOTSUPP), so these tests use a scratch
    /// directory under `target/` instead: btrfs on this host, ext4/overlay
    /// on CI runners, all FIEMAP-capable. Unique per test for parallelism.
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/btrfs-test-scratch")
            .join(format!("{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn empty_file_shares_nothing() {
        let dir = scratch("empty");
        let empty = dir.join("empty.txt");
        std::fs::write(&empty, []).unwrap();
        assert_eq!(extent_sharing(&empty).unwrap(), (0, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn small_file_reports_its_bytes() {
        let dir = scratch("small");
        let file = dir.join("f.txt");
        std::fs::write(&file, vec![7u8; 4096]).unwrap();
        let (shared, exclusive) = extent_sharing(&file).unwrap();
        assert!(shared + exclusive > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_file_errors() {
        assert!(extent_sharing(Path::new("/definitely/not/here-12345")).is_err());
    }

    #[test]
    fn ioctl_failure_errors() {
        // Character devices answer FIEMAP with ENOTTY on every Linux host.
        assert!(extent_sharing(Path::new("/dev/null")).is_err());
        // Direct batch probe: opening /dev/null as a File always succeeds,
        // so the ioctl error return is exercised deterministically.
        let devnull = std::fs::File::open("/dev/null").unwrap();
        assert!(walk_batch::<1>(&devnull, 0).is_err());
    }

    #[test]
    fn over_budget_walk_fails_instead_of_partial() {
        // 5000 scattered blocks exceed 64 batches at any batch size: the
        // query must fail (line omitted) rather than report partial sums.
        let dir = scratch("fragmented");
        let file = dir.join("frag.bin");
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = std::fs::File::create(&file).unwrap();
            for i in 0..5000u64 {
                f.seek(SeekFrom::Start(i * (1 << 20))).unwrap();
                f.write_all(&[9u8; 4096]).unwrap();
            }
        }
        assert!(extent_sharing(&file).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fifo_and_symlink_are_rejected() {
        let dir = scratch("special");
        let fifo = dir.join("pipe");
        assert_eq!(
            unsafe {
                libc::mkfifo(
                    std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes())
                        .unwrap()
                        .as_ptr(),
                    0o600,
                )
            },
            0
        );
        // O_NONBLOCK opens the writer-less FIFO fine; the regular-file check
        // rejects it instead of hanging or walking it.
        assert!(extent_sharing(&fifo).is_err());
        let link = dir.join("link");
        std::os::unix::fs::symlink(&fifo, &link).unwrap();
        assert!(extent_sharing(&link).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batches_chain_across_many_extents() {
        // A sparse file has one extent per written block, so a batch of 1
        // forces the ioctl loop to chain through every batch.
        let dir = scratch("sparse");
        let file = dir.join("sparse.bin");
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = std::fs::File::create(&file).unwrap();
            for i in 0..4u64 {
                f.seek(SeekFrom::Start(i * (1 << 20))).unwrap();
                f.write_all(&[9u8; 4096]).unwrap();
            }
        }
        let (shared, exclusive) = extent_sharing_batched::<1>(&file).unwrap();
        // Holes report as unwritten extents on top of the written blocks.
        assert!(shared + exclusive >= 4 * 4096);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Live proof against a real shared extent. Excluded from tarpaulin:
    /// reflinks need Btrfs, which CI runners don't have, so this runs in
    /// plain `cargo test` (skipping gracefully elsewhere) instead.
    /// Incompressible input matters: runs of identical bytes compress into
    /// extents the kernel does not flag shared.
    #[cfg(not(tarpaulin_include))]
    #[test]
    fn reflinked_extents_report_shared() {
        // Scratch lives on the crate's own filesystem (btrfs here); /tmp is
        // tmpfs and would skip the proof entirely.
        let dir = scratch("reflink");
        if !is_btrfs(&dir) {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let a = dir.join("a.bin");
        // Pseudorandom bytes: incompressible, so the reflinked extent is
        // reported shared (runs of identical bytes compress into extents
        // the kernel does not flag). Bounded and deterministic, unlike
        // reading /dev/urandom to EOF (which never comes).
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let noise: Vec<u8> = (0..1 << 20)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 11) as u8
            })
            .collect();
        std::fs::write(&a, &noise).unwrap();
        let b = dir.join("b.bin");
        let linked = std::process::Command::new("cp")
            .arg("--reflink=always")
            .arg(&a)
            .arg(&b)
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        if !linked {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let (shared, _) = extent_sharing(&a).unwrap();
        assert!(shared > 0, "reflinked extent must report shared");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn push_le64(out: &mut Vec<u8>, v: u64) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn push_le32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn qgroup_decoders_handle_headers_status_info_names_and_truncation() {
        assert_eq!(format_qgroup_id(256), "0/256");
        assert_eq!(format_qgroup_id((1u64 << 48) | 5), "1/5");
        assert_eq!(decode_subvol_name(b"@home\0ignored"), "@home");
        assert_eq!(decode_subvol_name(b"no-nul"), "no-nul");

        // Legacy 32-byte status item (pre-simple-quota kernels) and modern 40-byte item.
        let mut status = Vec::new();
        push_le64(&mut status, 1); // version
        push_le64(&mut status, 99); // generation
        push_le64(
            &mut status,
            BTRFS_QGROUP_STATUS_FLAG_ON
                | BTRFS_QGROUP_STATUS_FLAG_INCONSISTENT
                | BTRFS_QGROUP_STATUS_FLAG_SIMPLE_MODE,
        );
        push_le64(&mut status, 0); // rescan
        assert_eq!(
            decode_qgroup_status(&status),
            Some(QgroupStatus {
                is_enabled: true,
                is_inconsistent: true,
                is_simple_mode: true,
            })
        );
        assert_eq!(decode_qgroup_status(&status[..16]), None);

        // qgroup info item: rfer=1000, excl=600 => shared=400; excl>rfer saturates shared to 0.
        let mut info = Vec::new();
        push_le64(&mut info, 42); // generation
        push_le64(&mut info, 1000); // rfer
        push_le64(&mut info, 800); // rfer_cmpr
        push_le64(&mut info, 600); // excl
        push_le64(&mut info, 500); // excl_cmpr
        assert_eq!(
            decode_qgroup_info((1u64 << 48) | 256, &info, false),
            Some(QgroupEntry {
                qgroupid: (1u64 << 48) | 256,
                level: 1,
                subvol_id: None,
                referenced_bytes: 1000,
                exclusive_bytes: 600,
                shared_bytes: Some(400),
            })
        );
        assert_eq!(
            decode_qgroup_info(256, &info, false).unwrap().subvol_id,
            Some(256)
        );
        // Simple-quota mode does not track shared vs exclusive extents.
        assert_eq!(
            decode_qgroup_info(256, &info, true).unwrap().shared_bytes,
            None
        );
        assert_eq!(decode_qgroup_info(256, &info[..39], false), None);

        // Packed search buffer with two items and truncated trailing header/payload.
        let mut buf = Vec::new();
        // Item 1
        push_le64(&mut buf, 10);
        push_le64(&mut buf, 0);
        push_le64(&mut buf, 256);
        push_le32(&mut buf, BTRFS_QGROUP_INFO_KEY);
        push_le32(&mut buf, info.len() as u32);
        buf.extend_from_slice(&info);
        // Item 2 (truncated payload stops safely)
        push_le64(&mut buf, 11);
        push_le64(&mut buf, 0);
        push_le64(&mut buf, 257);
        push_le32(&mut buf, BTRFS_QGROUP_INFO_KEY);
        push_le32(&mut buf, 40);
        buf.extend_from_slice(&info[..4]);
        let (parsed, last) = parse_qgroup_search_buffer(&buf, 3);
        assert_eq!(parsed.len(), 1);
        assert_eq!(last.unwrap().offset, 256);
        assert_eq!(parse_qgroup_search_buffer(&buf[..10], 1).0.len(), 0);
        // Overflowing header len terminates safely.
        let mut overflow = Vec::new();
        push_le64(&mut overflow, 1);
        push_le64(&mut overflow, 0);
        push_le64(&mut overflow, 256);
        push_le32(&mut overflow, BTRFS_QGROUP_INFO_KEY);
        push_le32(&mut overflow, u32::MAX);
        assert!(parse_qgroup_search_buffer(&overflow, 1).0.is_empty());
        assert_eq!(decode_search_header(&[0u8; 4]), None);
    }

    #[test]
    fn search_key_pagination_and_error_mapping() {
        let mut key = BtrfsSearchKey::default();
        assert!(advance_search_key(
            &mut key,
            SearchHeader {
                transid: 0,
                objectid: 0,
                offset: 256,
                item_type: BTRFS_QGROUP_INFO_KEY,
                len: 40,
            }
        ));
        assert_eq!(
            (key.min_objectid, key.min_type, key.min_offset),
            (0, 242, 257)
        );
        assert!(advance_search_key(
            &mut key,
            SearchHeader {
                transid: 0,
                objectid: 0,
                offset: u64::MAX,
                item_type: BTRFS_QGROUP_INFO_KEY,
                len: 40,
            }
        ));
        assert_eq!(
            (key.min_objectid, key.min_type, key.min_offset),
            (0, 243, 0)
        );
        assert!(advance_search_key(
            &mut key,
            SearchHeader {
                transid: 0,
                objectid: 0,
                offset: u64::MAX,
                item_type: u32::MAX,
                len: 40,
            }
        ));
        assert_eq!((key.min_objectid, key.min_type, key.min_offset), (1, 0, 0));
        assert!(!advance_search_key(
            &mut key,
            SearchHeader {
                transid: 0,
                objectid: u64::MAX,
                offset: u64::MAX,
                item_type: u32::MAX,
                len: 40,
            }
        ));

        for (errno, expected_substr) in [
            (libc::EPERM, "CAP_SYS_ADMIN"),
            (libc::EACCES, "CAP_SYS_ADMIN"),
            (libc::ENOENT, "disabled"),
            (libc::ENODATA, "disabled"),
            (libc::ENOTTY, "not on a Btrfs"),
            (libc::EOPNOTSUPP, "not on a Btrfs"),
            (libc::EIO, "query failed"),
        ] {
            let err = map_qgroup_error(io::Error::from_raw_os_error(errno));
            assert!(err.to_string().contains(expected_substr), "{err}");
        }
        assert!(matches!(
            map_path_error(io::Error::from_raw_os_error(libc::EACCES)),
            BtrfsQgroupError::PermissionDenied
        ));
        assert!(matches!(
            map_path_error(io::Error::from_raw_os_error(libc::ENOENT)),
            BtrfsQgroupError::Io(_)
        ));
        assert!(matches!(
            query_btrfs_qgroups(Path::new("/nonexistent-ghostdu-btrfs")),
            Err(BtrfsQgroupError::Io(_))
        ));
        assert!(BtrfsQgroupError::QuotaTreeTooLarge
            .to_string()
            .contains("search batches"));

        // Exact MAX_QGROUP_SEARCH_BATCHES nonempty batches succeed when the probe batch is empty.
        let mut item = Vec::new();
        push_le64(&mut item, 1);
        push_le64(&mut item, 200);
        push_le64(&mut item, 0);
        push_le64(&mut item, 100);
        push_le64(&mut item, 0);
        let mut exact_calls = 0usize;
        let exact = collect_qgroup_entries(false, |_| {
            let idx = exact_calls;
            exact_calls += 1;
            if idx == MAX_QGROUP_SEARCH_BATCHES {
                return Ok((Vec::new(), None));
            }
            let header = SearchHeader {
                transid: 0,
                objectid: 0,
                offset: idx as u64,
                item_type: BTRFS_QGROUP_INFO_KEY,
                len: item.len() as u32,
            };
            Ok((vec![(header, item.clone())], Some(header)))
        })
        .expect("exact batch limit with empty probe must succeed");
        assert_eq!(exact.len(), MAX_QGROUP_SEARCH_BATCHES);
        assert_eq!(exact_calls, MAX_QGROUP_SEARCH_BATCHES + 1);

        // Exceeding MAX_QGROUP_SEARCH_BATCHES (probe batch nonempty) fails closed.
        let mut calls = 0u64;
        let overflow = collect_qgroup_entries(false, |_| {
            let offset = calls;
            calls += 1;
            let header = SearchHeader {
                transid: 0,
                objectid: 0,
                offset,
                item_type: BTRFS_QGROUP_INFO_KEY,
                len: item.len() as u32,
            };
            Ok((vec![(header, item.clone())], Some(header)))
        });
        assert!(matches!(overflow, Err(BtrfsQgroupError::QuotaTreeTooLarge)));

        // Pagination completes cleanly on an empty batch and sorts by (level, qgroupid).
        let mut step = 0;
        let entries = collect_qgroup_entries(false, |_| {
            step += 1;
            match step {
                1 => {
                    let h = SearchHeader {
                        transid: 0,
                        objectid: 0,
                        offset: (1u64 << 48) | 5,
                        item_type: BTRFS_QGROUP_INFO_KEY,
                        len: item.len() as u32,
                    };
                    Ok((vec![(h, item.clone())], Some(h)))
                }
                2 => {
                    let h = SearchHeader {
                        transid: 0,
                        objectid: 0,
                        offset: 256,
                        item_type: BTRFS_QGROUP_INFO_KEY,
                        len: item.len() as u32,
                    };
                    Ok((vec![(h, item.clone())], Some(h)))
                }
                _ => Ok((Vec::new(), None)),
            }
        })
        .unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!((entries[0].level, entries[0].subvol_id), (0, Some(256)));
        assert_eq!((entries[1].level, entries[1].subvol_id), (1, None));

        // Reaching the end of the keyspace completes without another batch.
        let end_entries = collect_qgroup_entries(true, |_| {
            let h = SearchHeader {
                transid: 0,
                objectid: u64::MAX,
                offset: u64::MAX,
                item_type: u32::MAX,
                len: item.len() as u32,
            };
            Ok((vec![(h, item.clone())], Some(h)))
        })
        .unwrap();
        assert_eq!(end_entries.len(), 1);
        assert_eq!(end_entries[0].shared_bytes, None);
    }

    #[cfg(not(tarpaulin_include))]
    #[test]
    fn query_btrfs_qgroups_rejects_non_btrfs_and_handles_unprivileged_btrfs() {
        assert!(matches!(
            query_btrfs_qgroups(Path::new("/proc")),
            Err(BtrfsQgroupError::NotBtrfs)
        ));
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        if is_btrfs(dir) {
            let scratch = scratch("qgroup-symlink");
            let link = scratch.join("subvol-link");
            std::os::unix::fs::symlink(dir, &link).unwrap();
            // Unprivileged callers must get PermissionDenied (not ELOOP on symlinks);
            // root callers get QuotasDisabled or a valid report without panicking.
            for target in [dir, link.as_path()] {
                let res = query_btrfs_qgroups(target);
                if unsafe { libc::geteuid() } != 0 {
                    assert!(
                        matches!(res, Err(BtrfsQgroupError::PermissionDenied)),
                        "target={target:?} res={res:?}"
                    );
                } else {
                    assert!(matches!(res, Ok(_) | Err(BtrfsQgroupError::QuotasDisabled)));
                }
            }
            let _ = std::fs::remove_dir_all(&scratch);
        }
    }

    #[test]
    fn extent_decoders_key_advance_errors_and_collection() {
        let make_extent = |refs: u64, flags: u64| {
            let mut out = Vec::new();
            push_le64(&mut out, refs);
            push_le64(&mut out, 7); // generation
            push_le64(&mut out, flags);
            out
        };
        let data_excl = SearchHeader {
            transid: 1,
            objectid: 1000,
            offset: 4096,
            item_type: BTRFS_EXTENT_ITEM_KEY,
            len: 24,
        };
        let data_shared = SearchHeader {
            objectid: 6000,
            offset: 8192,
            ..data_excl
        };
        let skinny_meta = SearchHeader {
            objectid: 16000,
            offset: 0, // tree level, not byte length
            item_type: BTRFS_METADATA_ITEM_KEY,
            ..data_excl
        };
        let meta_shared = SearchHeader {
            objectid: 32000,
            offset: 1,
            item_type: BTRFS_METADATA_ITEM_KEY,
            ..data_excl
        };
        assert_eq!(
            decode_extent_item(data_excl, &make_extent(1, BTRFS_EXTENT_FLAG_DATA), 16384),
            Some(ExtentRecord {
                kind: ExtentKind::Data,
                length: 4096,
                refs: 1,
            })
        );
        assert_eq!(
            decode_extent_item(
                skinny_meta,
                &make_extent(1, BTRFS_EXTENT_FLAG_TREE_BLOCK),
                16384
            ),
            Some(ExtentRecord {
                kind: ExtentKind::Metadata,
                length: 16384,
                refs: 1,
            })
        );
        // Short payload, unknown item type, and unflagged payload return None.
        assert_eq!(decode_extent_item(data_excl, &[0u8; 8], 16384), None);
        assert_eq!(
            decode_extent_item(
                SearchHeader {
                    item_type: 999,
                    ..data_excl
                },
                &make_extent(1, BTRFS_EXTENT_FLAG_DATA),
                16384
            ),
            None
        );
        assert_eq!(
            decode_extent_item(data_excl, &make_extent(1, 0), 16384),
            None
        );

        // Key advancement always resets type/offset bounds for component-wise kernel search.
        let mut key = BtrfsSearchKey {
            min_offset: 99999,
            max_offset: 100,
            nr_items: 1,
            ..Default::default()
        };
        assert!(advance_extent_search_key(&mut key, skinny_meta));
        assert_eq!(
            (
                key.min_objectid,
                key.min_type,
                key.max_type,
                key.min_offset,
                key.max_offset,
                key.nr_items
            ),
            (
                16001,
                BTRFS_EXTENT_ITEM_KEY,
                BTRFS_METADATA_ITEM_KEY,
                0,
                u64::MAX,
                u32::MAX
            )
        );
        assert!(!advance_extent_search_key(
            &mut key,
            SearchHeader {
                objectid: u64::MAX,
                ..skinny_meta
            }
        ));

        // EOVERFLOW buffer growth helper bounds.
        assert_eq!(next_search_v2_buf_size(64, 128).unwrap(), 128);
        assert!(matches!(
            next_search_v2_buf_size(128, 64),
            Err(BtrfsExtentError::ExtentTreeTooLarge)
        ));
        assert!(matches!(
            next_search_v2_buf_size(64, (EXTENT_SEARCH_MAX_BUF as u64) + 1),
            Err(BtrfsExtentError::ExtentTreeTooLarge)
        ));

        // Error mappings and Display output.
        for (errno, expected) in [
            (libc::EPERM, "CAP_SYS_ADMIN"),
            (libc::EACCES, "CAP_SYS_ADMIN"),
            (libc::ENOTTY, "not on a Btrfs"),
            (libc::EOPNOTSUPP, "not on a Btrfs"),
            (libc::EOVERFLOW, "exceeded"),
            (libc::EIO, "walk failed"),
        ] {
            let err = map_extent_ioctl_error(io::Error::from_raw_os_error(errno));
            assert!(err.to_string().contains(expected), "{err}");
        }
        assert!(matches!(
            map_extent_path_error(io::Error::from_raw_os_error(libc::EACCES)),
            BtrfsExtentError::PermissionDenied
        ));
        assert!(matches!(
            map_extent_path_error(io::Error::from_raw_os_error(libc::ENOENT)),
            BtrfsExtentError::Io(_)
        ));
        assert!(BtrfsExtentError::UnsupportedExtentTreeV2
            .to_string()
            .contains("v2"));
        assert!(BtrfsExtentError::NotBtrfs.to_string().contains("Btrfs"));

        // Multi-batch collection aggregates data/metadata exclusive vs shared and ignores unknown items.
        let mut step = 0;
        let report = collect_extent_report(16384, |_| {
            step += 1;
            match step {
                1 => Ok((
                    vec![
                        (data_excl, make_extent(1, BTRFS_EXTENT_FLAG_DATA)),
                        (data_shared, make_extent(3, BTRFS_EXTENT_FLAG_DATA)),
                        (
                            SearchHeader {
                                item_type: 999,
                                ..data_excl
                            },
                            make_extent(9, BTRFS_EXTENT_FLAG_DATA),
                        ),
                    ],
                    Some(data_shared),
                )),
                2 => Ok((
                    vec![
                        (skinny_meta, make_extent(1, BTRFS_EXTENT_FLAG_TREE_BLOCK)),
                        (meta_shared, make_extent(2, BTRFS_EXTENT_FLAG_TREE_BLOCK)),
                    ],
                    Some(meta_shared),
                )),
                _ => Ok((Vec::new(), None)),
            }
        })
        .unwrap();
        assert_eq!(
            report,
            ExtentReport {
                fs_nodesize: 16384,
                data_extents: 2,
                data_total_bytes: 12288,
                data_exclusive_bytes: 4096,
                data_shared_bytes: 8192,
                metadata_extents: 2,
                metadata_total_bytes: 32768,
                metadata_exclusive_bytes: 16384,
                metadata_shared_bytes: 16384,
                max_refs: 3,
            }
        );

        // Exact batch limit succeeds when probe batch is empty; nonempty probe fails closed.
        let mut exact_calls = 0usize;
        let exact = collect_extent_report(16384, |_| {
            let idx = exact_calls;
            exact_calls += 1;
            if idx == MAX_EXTENT_SEARCH_BATCHES {
                return Ok((Vec::new(), None));
            }
            let h = SearchHeader {
                objectid: idx as u64,
                ..data_excl
            };
            Ok((vec![(h, make_extent(1, BTRFS_EXTENT_FLAG_DATA))], Some(h)))
        })
        .unwrap();
        assert_eq!(exact.data_extents, MAX_EXTENT_SEARCH_BATCHES as u64);

        let mut overflow_calls = 0u64;
        let overflow = collect_extent_report(16384, |_| {
            let idx = overflow_calls;
            overflow_calls += 1;
            let h = SearchHeader {
                objectid: idx,
                ..data_excl
            };
            Ok((vec![(h, make_extent(1, BTRFS_EXTENT_FLAG_DATA))], Some(h)))
        });
        assert!(matches!(
            overflow,
            Err(BtrfsExtentError::ExtentTreeTooLarge)
        ));
    }

    #[cfg(not(tarpaulin_include))]
    #[test]
    fn query_btrfs_extents_rejects_non_btrfs_and_handles_unprivileged_btrfs() {
        assert!(matches!(
            query_btrfs_extents(Path::new("/nonexistent-ghostdu-btrfs-extents")),
            Err(BtrfsExtentError::Io(_))
        ));
        assert!(matches!(
            query_btrfs_extents(Path::new("/proc")),
            Err(BtrfsExtentError::NotBtrfs)
        ));
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        if is_btrfs(dir) {
            let res = query_btrfs_extents(dir);
            if unsafe { libc::geteuid() } != 0 {
                assert!(matches!(res, Err(BtrfsExtentError::PermissionDenied)));
            } else {
                assert!(matches!(
                    res,
                    Ok(_) | Err(BtrfsExtentError::UnsupportedExtentTreeV2)
                ));
            }
        }
    }
}

# Safety Model & Technical Guarantees

This document records what `ghostdu` enforces, what it requires from Linux, and the limitations
it explicitly does **not** solve. For an overview of how to use `ghostdu`, see [README.md](README.md).
To report a security issue, see [SECURITY.md](SECURITY.md).

---

## Safety model

### Classification rules

Every scanned entry is assigned one of four tiers (`SAFE`, `RECHECK`, `USER`, `SYSTEM`):

- **Protected system roots (`SYSTEM`):** Critical Linux OS roots (`/`, `/bin`, `/boot`, `/etc`,
  `/lib`, `/usr`, `/tmp` mount) actively disarm the confirmation key `y`.
- **Verified build & log locations (`SAFE`):**
  - Directories named `target` are marked `SAFE` only when they are real directories (never
    symlinks or regular files) containing `CACHEDIR.TAG` or sitting beside `Cargo.toml`, `pom.xml`,
    `build.sbt`, or `CACHEDIR.TAG`. Bare `target/` folders stay visible as `RECHECK`.
  - Log entries are marked `SAFE` only inside `/var/log`, consecutive `.local/state/log(s)`, or
    consecutive `.npm/_logs`. `/var/log` itself and name-only `*.log` files elsewhere stay `RECHECK`.
  - `~/.cache` itself (the home cache root) is `RECHECK`; cleanable caches inside it are `SAFE`.
  - Steam `shadercache` is `SAFE`; `compatdata` and Wine prefixes are `RECHECK`.
- **Reclaimable-space estimates:** Files with multiple hard links are conservatively excluded from
  reclaimable estimates even if every link appears in the scan. Disk-usage totals still count their
  blocks once.

### Kernel & mount-boundary guardrails

Permanent deletion and trash moves use Linux directory handles and refuse to cross mount points,
including bind mounts. They require **Linux 5.6+ (`openat2`)** and fail closed if the kernel or
sandbox cannot provide these safeguards.

Trash mount topology additionally requires **Linux 5.8+ (`STATX_MNT_ID`)**. On older kernels, trash
moves fail closed with a clear error instead of guessing the filesystem by device ID, which cannot
distinguish bind mounts.

- Existing mounted descendants are checked before removal.
- Trash preflight checks mount topology for nested mounts without opening ordinary descendants; like
  the identity checks, this is a point-in-time check and does not serialize concurrent mount changes.
- Home and per-volume trash locations must be private and owned by the current user.
- Unsupported cross-filesystem moves fail without copying or removing the source.
- Batch trash moves retain validated destination handles per source mount; private ownership and
  permissions are rechecked for every target. Kernels without mount IDs fail trash moves closed
  rather than sharing a destination by device ID alone.
- Filesystem changes or I/O errors can still cause partial deletion. Failed permanent deletions
  rescan only the affected targets (using indexed root lookups and an ancestor-pruned tree walk),
  update ancestor totals, and report an error; unrelated subtrees stay cached until refreshed.
  Reconciliation runs synchronously per affected subtree, so a very large failed target can take
  time. This is **not** a rollback mechanism.

### Identity verification & concurrent-writer boundary

Selections and confirmation dialogs hold open handles to the selected objects. Selections are
capped at **256** and further limited by the live file-descriptor budget, reserving headroom for
operations. Select-all reports how many items were selected when it reaches that limit.

Before either destructive operation, the backend compares the prepared target with the confirmed
object. A replacement observed by these checks requires a new selection and confirmation;
refreshing discards changed selections. Failure to capture or verify an identity blocks that
target. This binds the selected **object**, not a snapshot of its contents: files can still be
edited and directory children can change while the dialog is open.

**Known TOCTOU boundary:** The identity guarantee applies at verification time. Linux name-based
`unlinkat` and `renameat` are separate from the final identity check: a concurrent writer can
replace the final entry in that interval, and the replacement may be removed or trashed. Pinned
parents prevent ancestor redirection and final symlinks are not followed, but these controls do
not serialize other writers. Deterministic tests replace the final entry after verification to
record this boundary. Stronger guarantees require control of the directory namespace (exclusive
write authority or coordination honored by every writer); another metadata check alone cannot
provide them. Deployments needing that stronger guarantee must limit destructive actions to
namespaces without untrusted writers.

### Interactive handoffs

Shell (`!`), desktop-open (`o`), and clipboard (`y`) handoffs run with the invoking user's own
authority and environment — nothing is interpolated into a shell string, and nothing is sandboxed
or dropped. They are conveniences of an interactive local tool, not privilege boundaries: do not
run `ghostdu` with authority you would not grant to your own shell.

---

## Docker authority

Reporting and pruning use only `/var/run/docker.sock` under the invoking user's existing socket
permissions. Pruning affects eligible resources across that daemon. `ghostdu` does not change
socket permissions, elevate privileges, or switch to the Docker CLI's configured context.

---

## Trash interruption and recovery

The **`U`** browser requires an absolute restore path in home Trash and a relative path
in mount-local Trash. It rejects decoded traversal components and opens the destination
parent without following symlinks. Restore rechecks both the payload and metadata names
against pinned handles immediately before the no-overwrite rename. The concurrent-writer
limit described above still applies. If the destination identity no longer matches after
the move, ghostdu preserves the metadata and reports a cleanup warning.

Restore metadata (`.trashinfo`) is written and synced before the source is renamed into
`Trash/files` using an atomic rename between pinned directories. For process termination (with the
filesystem still running), the recoverable states are:

| Interruption point | Source | Trash state / recovery |
| --- | --- | --- |
| Before metadata is complete | Still at its original path | An empty or partial orphan `.trashinfo` may remain. |
| After metadata sync, before rename | Still at its original path | Complete orphan metadata may remain, with no matching payload. |
| After successful rename | In `Trash/files` | Complete `.trashinfo` and payload share the same stored name; restore with a FreeDesktop consumer such as `trash-restore`. |

On a reported failure before rename, `ghostdu` attempts to remove the reserved metadata. If cleanup
also fails, the error includes the original failure and the orphan metadata location. Inspect an
orphan and confirm there is no matching `Trash/files` payload before removing it manually. `ghostdu`
does not automatically sweep orphans or overwrite an existing restore destination. A successful
rename retains its metadata, even if the process exits before the UI reports success.

This contract covers process interruption, **not** power loss or storage failure: the operation
does not sync directory entries or the source contents and cannot promise crash-durable
transactions across a reboot. Regression tests exit subprocesses at each boundary and check
recovery states. External restoration of files, directories, symlinks, and escaped names is
verified with `trash-cli` 0.24.5.26:

```sh
GHOSTDU_TRASH_RESTORE=/path/to/trash-restore cargo test --lib external_consumer_restores -- --ignored
```

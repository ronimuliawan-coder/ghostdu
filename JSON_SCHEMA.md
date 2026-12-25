# CLI JSON Schema (`schema_version: 1`)

This document freezes the stdout JSON contract for `ghostdu`'s `--json` CLI modes at
`schema_version: 1`. Snapshot export files (`--export` / `--import` / `diff`) are governed
separately by `EXPORT_FORMAT_VERSION` (`2`).

## Compatibility & Versioning Guarantee

- **Frozen fields:** Existing fields in `schema_version: 1` will not be renamed, removed, or change
  JSON type without bumping `schema_version` to `2`.
- **Additive evolution:** New optional fields may be added under `schema_version: 1`. Consumers
  should ignore unknown fields.
- **Formatting:** Every `--json` invocation prints one compact, untruncated JSON object to stdout.
  Human-readable error lines go to stderr while runtime/refused failures (including unreadable or
  malformed `--import FILE --json` snapshots) and `diff` conflicts under `--json` also emit an
  `error` JSON object on stdout. Argument-parse errors rejected by clap before dispatch (exit `2`,
  such as `--json --export FILE`) write to stderr only.
- **Non-UTF-8 Linux paths:** String path fields use lossy UTF-8 conversion (`U+FFFD`). Whenever
  scanned, planned, actuation, or filesystem mount-point path fields contain non-UTF-8 bytes, a
  sibling `*_bytes` field is emitted with the exact raw OS byte arrays (`number[]` or `number[][]`)
  so consumers can distinguish invalid UTF-8 from literal `U+FFFD`. When valid UTF-8, `*_bytes`
  fields are omitted. Note: `deleted_open.files[].original_path` is decoded lossily from
  `/proc/<pid>/fd` `readlink` and has no raw-byte companion.

## Common Header

Every payload contains:

| Field | Type | Notes |
| --- | --- | --- |
| `schema_version` | `integer` | Always `1` for this contract |
| `tool_version` | `string` | `ghostdu` crate version (`CARGO_PKG_VERSION`) |
| `mode` | `string` | One of `summary`, `plan`, `trash`, `delete`, `btrfs_qgroups`, `btrfs_extents`, or `diff` (error payloads only) |

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (including empty plans and unattended skips of Trash-only or non-`SAFE` entries) |
| `1` | Fatal runtime/scan error, missing path, kernel/privilege failure, or `--trash`/`--delete` refused without `--yes` |
| `2` | CLI argument conflict or invalid usage (emitted by clap, or JSON `error` on `diff` combinations) |
| `3` | Partial completion (`--trash --yes` or `--delete --yes` had at least one failed target, skipped a partially scanned subtree, or scanned an incomplete root such as `--depth 0`) |

---

## Mode Payloads

### 1. `summary` (`ghostdu --json [PATH]` / `ghostdu --import FILE --json`)

| Field | Type | Notes |
| --- | --- | --- |
| `live` | `boolean` | `true` for live scans, `false` for `--import` |
| `root_path` | `string` | Lossy UTF-8 root path |
| `root_path_bytes` | `number[]` (optional) | Raw bytes when `root_path` is not valid UTF-8 |
| `is_complete` | `boolean` | `false` if depth, mount, alias, or I/O truncation occurred |
| `disk_usage` | `integer` | Allocated bytes across scanned tree |
| `apparent_size` | `integer` | Logical bytes across scanned tree |
| `reclaimable` | `integer` | Conservative reclaimable bytes (excludes multi-hardlink files) |
| `safe_reclaimable` | `integer` | Reclaimable bytes in `SAFE` items |
| `items_count` | `integer` | Total scanned entries |
| `safe_items` | `integer` | Count of `SAFE` entries |
| `filesystem` | `object` (optional) | Omitted when `live` is `false` or query unavailable |
| `children` | `SummaryChild[]` | Untruncated direct children |
| `docker` | `object` (optional) | Omitted when `live` is `false` |
| `deleted_open` | `object` (optional) | Omitted when `live` is `false` |

`SummaryChild` fields: `name` (`string`), `name_bytes?` (`number[]`), `path` (`string`),
`path_bytes?` (`number[]`), `is_dir` (`boolean`), `is_symlink` (`boolean`), `disk_usage`
(`integer`), `apparent_size` (`integer`), `reclaimable` (`integer`), `safe_reclaimable`
(`integer`), `items_count` (`integer`), `safe_items` (`integer`), `is_complete` (`boolean`),
`mtime_secs` (`integer`), `ghost_kind` (`string`), `delete_safety` (`string`).

`filesystem` fields: `device`, `mount_point`, `mount_point_bytes?` (`number[]`), `fs_type` (`string`); `total_bytes`, `used_bytes`,
`free_bytes`, `avail_bytes` (`integer`); `use_percent` (`number`).

`docker` fields: `is_available` (`boolean`), `error_message?` (`string`), `total_size`,
`total_reclaimable_size`, `images_reclaimable_size`, `containers_reclaimable_size`,
`volumes_reclaimable_size`, `build_cache_reclaimable_size`, `images_count`, `containers_count`,
`volumes_count` (`integer`).

`deleted_open` fields: `total_held_bytes` (`integer`), `count` (`integer`), `files` (array of
`{ pid, process_name, size, original_path, fd }`; `original_path` is lossy UTF-8 without `*_bytes`).

### 2. `plan` (`ghostdu --plan --json [PATH]`)

| Field | Type | Notes |
| --- | --- | --- |
| `dry_run` | `boolean` | Always `true` |
| `root_path` | `string` | Lossy UTF-8 root path |
| `root_path_bytes` | `number[]` (optional) | Raw bytes when `root_path` is not valid UTF-8 |
| `is_complete` | `boolean` | Root completeness flag |
| `total_items` | `integer` | Count of cleanable units |
| `total_targets` | `integer` | Count of concrete filesystem target paths |
| `total_bytes` | `integer` | Saturating sum of all planned unit sizes |
| `trashable_bytes` | `integer` | Non-`trash_only_delete` bytes (`auto + manual + partial`) |
| `auto_trashable_bytes` | `integer` | Bytes eligible for unattended `--trash --yes` / `--delete --yes` |
| `manual_only_bytes` | `integer` | Complete non-trash-only bytes skipped by unattended CLI |
| `partial_bytes` | `integer` | Non-trash-only bytes skipped due to `!is_complete` |
| `trash_only_bytes` | `integer` | FreeDesktop Trash bytes (excluded from unattended Trash/delete) |
| `categories` | `PlanCategory[]` | Always ordered: `browser_cache`, `package_and_build_cache`, `trash`, `logs_and_crash_dumps` |

`PlanCategory` fields: `id` (`string`), `title` (`string`), `total_size` (`integer`), `items`
(`PlanItem[]`).

`PlanItem` fields: `display` (`string`), `targets` (`string[]`), `targets_bytes?` (`number[][]`),
`size` (`integer`), `trash_only_delete` (`boolean`), `is_complete` (`boolean`),
`unattended_skip_reason?` (`string`).

### 3. `trash` (`ghostdu --trash --yes --json [PATH]`)

| Field | Type | Notes |
| --- | --- | --- |
| `dry_run` | `boolean` | Always `false` |
| `root_path` | `string` | Lossy UTF-8 root path |
| `root_path_bytes` | `number[]` (optional) | Raw bytes when non-UTF-8 |
| `is_complete` | `boolean` | Root completeness flag |
| `exit_code` | `integer` | `0` or `3` |
| `succeeded` | `string[]` | Moved paths |
| `succeeded_bytes` | `number[][]` (optional) | Raw bytes when any succeeded path is non-UTF-8 |
| `failed` | `ActionIssue[]` | `{ path, path_bytes?, reason }` |
| `warnings` | `ActionIssue[]` | Non-fatal durability/fallback notes for succeeded moves |
| `skipped` | `ActionSkipped[]` | `{ display, targets, targets_bytes?, size, reason }` |

### 4. `delete` (`ghostdu --delete --yes --json [PATH]`)

Identical to `trash`, omitting `warnings`: `dry_run` (`false`), `root_path`, `root_path_bytes?`,
`is_complete`, `exit_code` (`0` or `3`), `succeeded`, `succeeded_bytes?`, `failed`
(`ActionIssue[]`), `skipped` (`ActionSkipped[]`). FreeDesktop Trash contents are skipped by default
with an explicit reason.

### 5. `btrfs_qgroups` (`ghostdu --btrfs-qgroups --json [PATH]`)

| Field | Type | Notes |
| --- | --- | --- |
| `path` | `string` | Requested path (lossy UTF-8) |
| `path_bytes` | `number[]` (optional) | Raw bytes when non-UTF-8 |
| `subvolume` | `object` | `{ treeid, name, parent_id, generation }` |
| `status` | `object` | `{ is_enabled, is_inconsistent, is_simple_mode }` |
| `entries` | `object[]` | Array of `{ qgroupid, id, level, subvol_id, referenced_bytes, exclusive_bytes, shared_bytes }` (`subvol_id` is `integer \| null`, `null` for `level > 0`; `shared_bytes` is `integer \| null`, `null` in `squota` mode) |

### 6. `btrfs_extents` (`ghostdu --btrfs-extents --json [PATH]`)

| Field | Type | Notes |
| --- | --- | --- |
| `scope` | `string` | Always `"filesystem"` (`refs > 1` includes snapshots and intra-subvolume reflinks) |
| `path` | `string` | Requested path (lossy UTF-8) |
| `path_bytes` | `number[]` (optional) | Raw bytes when non-UTF-8 |
| `fs_nodesize` | `integer` | Btrfs metadata node size in bytes |
| `data` | `ExtentTotals` | `{ extents, total_bytes, exclusive_bytes, shared_bytes }` |
| `metadata` | `ExtentTotals` | `{ extents, total_bytes, exclusive_bytes, shared_bytes }` |
| `max_refs` | `integer` | Maximum observed backref count |

### 7. Error Payload (`--json` fatal / refused / `diff` conflict)

| Field | Type | Notes |
| --- | --- | --- |
| `schema_version` | `integer` | Always `1` |
| `tool_version` | `string` | Crate version |
| `mode` | `string` | Mode in which the error occurred (including `"diff"`) |
| `exit_code` | `integer` | `1` or `2` |
| `error` | `string` | Human-readable failure message |

`error` payloads intentionally omit `dry_run`. Consumers should branch on the presence of `error`
(or the process exit code) rather than assuming success fields exist.

pub mod deleted_open;
pub mod detector;
pub mod docker;
pub mod hogs;

pub(crate) use deleted_open::{describe_pid_ghost, proc_start_time};
pub use deleted_open::{scan_deleted_open_files, total_held_bytes, DeletedOpenFile};
pub use detector::{
    classify_path, classify_safety, classify_safety_with_reason, has_target_build_marker,
    is_known_log_path, is_virtual_fs_path, SafetyReason,
};
/// Live-daemon prune entry point; excluded from coverage builds (needs a
/// real daemon), so the re-export is gated with the definition.
#[cfg(not(tarpaulin_include))]
pub use docker::prune_docker_categories;
pub use docker::{fetch_docker_disk_info, parse_docker_df_json, prune_categories, DockerDiskInfo};
pub use hogs::{
    inspect_flatpak, inspect_pacman_and_aur, inspect_podman, inspect_systemd_journal,
    parse_journal_disk_usage, parse_pacman_pkg_stem, run_command_bounded, scan_linux_hidden_hogs,
    HiddenHogEntry,
};

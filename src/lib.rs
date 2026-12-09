pub mod diff;
pub mod fs;
pub mod ghost;
pub mod ops;
pub mod ui;

/// Scopes a per-thread `XDG_DATA_HOME` override in `ops::trash` and restores
/// the previous thread-local value on drop, avoiding process-global `set_var`
/// races across concurrent test threads.
#[cfg(test)]
pub(crate) struct XdgGuard {
    prev: Option<std::path::PathBuf>,
}

#[cfg(test)]
impl XdgGuard {
    pub(crate) fn set(path: &std::path::Path) -> Self {
        let prev = crate::ops::trash::swap_test_data_home_override(Some(path.to_path_buf()));
        Self { prev }
    }
}

#[cfg(test)]
impl Drop for XdgGuard {
    fn drop(&mut self) {
        let _ = crate::ops::trash::swap_test_data_home_override(self.prev.take());
    }
}

/// Spawns `sleep <secs>` with inherited file descriptors above stderr marked
/// `FD_CLOEXEC` (or closed pre-exec on older kernels), isolating test children
/// from leaked host `(deleted)` descriptors such as Electron/IDE runtime FDs.
#[cfg(test)]
#[cfg(not(tarpaulin_include))]
pub(crate) fn spawn_clean_sleep(secs: &str) -> std::process::Child {
    use std::os::unix::process::CommandExt;
    let fallback_fds: Vec<libc::c_int> = std::fs::read_dir("/proc/self/fd")
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse::<libc::c_int>().ok())
        .filter(|&fd| fd > 2)
        .collect();
    let mut cmd = std::process::Command::new("sleep");
    cmd.arg(secs)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: pre_exec runs in the forked child before exec and calls only
    // async-signal-safe syscalls (`close_range` / `close`).
    unsafe {
        cmd.pre_exec(move || {
            let rc = libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            );
            if rc != 0 {
                for &fd in &fallback_fds {
                    let _ = libc::close(fd);
                }
            }
            Ok(())
        });
    }
    cmd.spawn().expect("sleep must spawn")
}

pub mod config;
pub mod diff;
pub mod fs;
pub mod ghost;
pub mod ops;
pub mod snapshots;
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

/// Marks every inherited descriptor above stderr with `FD_CLOEXEC` inside the
/// forked child using only async-signal-safe syscalls on `/proc/self/fd`.
#[cfg(test)]
#[cfg(not(tarpaulin_include))]
unsafe fn mark_inherited_fds_cloexec_via_proc() -> std::io::Result<()> {
    let dir_fd = libc::open(
        c"/proc/self/fd".as_ptr(),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
    );
    if dir_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut buf = [0u8; 4096];
    loop {
        let nread = libc::syscall(libc::SYS_getdents64, dir_fd, buf.as_mut_ptr(), buf.len());
        if nread < 0 {
            let err = std::io::Error::last_os_error();
            let _ = libc::close(dir_fd);
            return Err(err);
        }
        if nread == 0 {
            break;
        }
        let mut offset = 0usize;
        let limit = nread as usize;
        while offset + 19 <= limit {
            let reclen = u16::from_ne_bytes([buf[offset + 16], buf[offset + 17]]) as usize;
            if reclen < 19 || offset + reclen > limit {
                break;
            }
            let name_bytes = &buf[offset + 19..offset + reclen];
            let end = name_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_bytes.len());
            if let Ok(name) = std::str::from_utf8(&name_bytes[..end]) {
                if let Ok(fd) = name.parse::<libc::c_int>() {
                    if fd > 2 && fd != dir_fd {
                        let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                    }
                }
            }
            offset += reclen;
        }
    }
    let _ = libc::close(dir_fd);
    Ok(())
}

/// Spawns `cmd` with inherited descriptors above stderr marked `FD_CLOEXEC`
/// inside the forked child (leaving Rust's internal exec-error socket intact
/// and never snapshotting FD numbers pre-fork).
#[cfg(test)]
#[cfg(not(tarpaulin_include))]
pub(crate) fn spawn_clean_command(
    cmd: &mut std::process::Command,
    force_proc_fallback: bool,
) -> std::io::Result<std::process::Child> {
    use std::os::unix::process::CommandExt;
    // SAFETY: pre_exec runs in the forked child before exec and calls only
    // async-signal-safe syscalls (`close_range` / `open` / `getdents64` / `fcntl` / `close`).
    unsafe {
        cmd.pre_exec(move || {
            if !force_proc_fallback {
                let rc = libc::syscall(
                    libc::SYS_close_range,
                    3 as libc::c_uint,
                    libc::c_uint::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                );
                if rc == 0 {
                    return Ok(());
                }
            }
            mark_inherited_fds_cloexec_via_proc()
        });
    }
    cmd.spawn()
}

/// Spawns `sleep <secs>` with inherited file descriptors above stderr marked
/// `FD_CLOEXEC`, isolating test children from leaked host `(deleted)`
/// descriptors such as Electron/IDE runtime FDs.
#[cfg(test)]
#[cfg(not(tarpaulin_include))]
pub(crate) fn spawn_clean_sleep(secs: &str) -> std::process::Child {
    let mut cmd = std::process::Command::new("sleep");
    cmd.arg(secs)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    spawn_clean_command(&mut cmd, false).expect("sleep must spawn")
}

#[cfg(test)]
#[cfg(not(tarpaulin_include))]
unsafe fn install_non_cloexec_fd_in_child(cmd: &mut std::process::Command, raw_fd: libc::c_int) {
    use std::os::unix::process::CommandExt;
    cmd.pre_exec(move || {
        if libc::fcntl(raw_fd, libc::F_SETFD, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    });
}

#[cfg(test)]
mod fd_cleanup_tests {
    use super::{install_non_cloexec_fd_in_child, spawn_clean_command};
    use std::os::fd::AsRawFd;

    #[test]
    fn clean_spawn_hides_non_cloexec_deleted_fds_and_preserves_exec_errors() {
        for force_fallback in [false, true] {
            let held = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(held.path(), vec![0u8; 64]).unwrap();
            std::fs::remove_file(held.path()).unwrap();
            let raw_fd = held.as_file().as_raw_fd();

            // Clear FD_CLOEXEC strictly inside the forked child (registered in
            // FIFO order before `spawn_clean_command` sets FD_CLOEXEC back), so
            // sibling test threads' spawns never inherit this deleted FD.
            let mut sleep_cmd = std::process::Command::new("sleep");
            sleep_cmd.arg("30");
            unsafe {
                install_non_cloexec_fd_in_child(&mut sleep_cmd, raw_fd);
            }
            let mut child = spawn_clean_command(&mut sleep_cmd, force_fallback).unwrap();
            assert!(
                crate::ghost::describe_pid_ghost(child.id()).is_none(),
                "leaked deleted FD survived exec (fallback={force_fallback})"
            );
            child.kill().unwrap();
            child.wait().unwrap();

            let mut missing_cmd =
                std::process::Command::new("/nonexistent-ghostdu-clean-exec-test");
            let err = spawn_clean_command(&mut missing_cmd, force_fallback).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        }
    }
}

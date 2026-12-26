use crate::ui::app::{
    ActiveClipboardAttempt, ActiveView, App, ClipboardGateState, ClipboardJobHandle, ConfirmAction,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

#[cfg(test)]
thread_local! {
    static TEST_DESKTOP_TOOLS_DIR: std::cell::RefCell<Option<Arc<tempfile::TempDir>>> =
        const { std::cell::RefCell::new(None) };
}

fn desktop_tool_command_in(dir: Option<&std::path::Path>, tool: &str) -> std::ffi::OsString {
    match dir {
        Some(dir) => dir.join(tool).into_os_string(),
        None => std::ffi::OsString::from(tool),
    }
}

fn desktop_tool_command(tool: &str) -> std::ffi::OsString {
    #[cfg(test)]
    if let Some(dir) = TEST_DESKTOP_TOOLS_DIR.with(|cell| cell.borrow().clone()) {
        return desktop_tool_command_in(Some(dir.path()), tool);
    }
    desktop_tool_command_in(None, tool)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClipboardOutcome {
    Copied,
    Pending,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildWait {
    Exited(bool),
    TimedOut,
}

enum SpawnOutcome {
    Running(crossbeam_channel::Receiver<bool>),
    Missing,
    Cancelled,
}

fn stop_attempt(attempt: ActiveClipboardAttempt, blocking: bool) {
    attempt.stop_writer.store(true, Ordering::Release);
    if let Some(child) = attempt.child {
        terminate_and_reap(child, blocking);
    }
}

fn reap_slot_child(gate: &std::sync::Mutex<ClipboardGateState>, seq: u64, blocking: bool) {
    let stale = {
        let mut guard = gate.lock().expect("clipboard gate poisoned");
        (guard.seq == seq).then(|| guard.active.take()).flatten()
    };
    if let Some(attempt) = stale {
        stop_attempt(attempt, blocking);
    }
}

fn poll_child_slot(
    gate: &std::sync::Mutex<ClipboardGateState>,
    seq: u64,
    write_rx: &crossbeam_channel::Receiver<bool>,
    timeout: std::time::Duration,
    cancel: &AtomicBool,
    blocking_reap: bool,
) -> ChildWait {
    let deadline = std::time::Instant::now() + timeout;
    let mut write_ok = false;
    loop {
        if !write_ok {
            if let Ok(ok) = write_rx.try_recv() {
                if !ok {
                    reap_slot_child(gate, seq, blocking_reap);
                    return ChildWait::Exited(false);
                }
                write_ok = true;
            }
        }
        {
            let mut guard = gate.lock().expect("clipboard gate poisoned");
            if cancel.load(Ordering::Acquire) || guard.seq != seq {
                let stale = (guard.seq == seq).then(|| guard.active.take()).flatten();
                drop(guard);
                if let Some(attempt) = stale {
                    stop_attempt(attempt, blocking_reap);
                }
                return ChildWait::TimedOut;
            }
            let mut finished_ok = false;
            if let Some(ref mut attempt) = guard.active {
                attempt.write_ok |= write_ok;
                if let Some(ref mut child) = attempt.child {
                    if let Ok(Some(status)) = child.try_wait() {
                        attempt.child = None;
                        if !status.success() {
                            let failed = guard.active.take().unwrap();
                            drop(guard);
                            stop_attempt(failed, blocking_reap);
                            return ChildWait::Exited(false);
                        }
                    }
                }
                finished_ok = attempt.child.is_none() && attempt.write_ok;
            }
            if finished_ok {
                guard.active = None;
                return ChildWait::Exited(true);
            }
        }
        if std::time::Instant::now() >= deadline {
            return ChildWait::TimedOut;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn terminate_and_reap(mut child: std::process::Child, blocking: bool) {
    let _ = child.kill();
    if blocking {
        let _ = child.wait();
    } else {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

fn await_or_reap_slot(
    gate: &std::sync::Mutex<ClipboardGateState>,
    seq: u64,
    write_rx: &crossbeam_channel::Receiver<bool>,
    timeout: std::time::Duration,
    cancel: &AtomicBool,
) -> bool {
    match poll_child_slot(gate, seq, write_rx, timeout, cancel, true) {
        ChildWait::Exited(ok) => ok,
        ChildWait::TimedOut => {
            reap_slot_child(gate, seq, true);
            false
        }
    }
}

/// Atomically verifies that `seq` is still the active job and spawns `tool`
/// under `gate`, driving `stdin` via non-blocking writes bounded by
/// `stop_writer` so neither full pipes nor descendant readers wedge the UI or
/// worker thread.
fn spawn_with_gate(
    gate: &std::sync::Mutex<ClipboardGateState>,
    seq: u64,
    cancel: &AtomicBool,
    tool: &std::ffi::OsStr,
    args: &[&str],
    payload: &Arc<[u8]>,
) -> SpawnOutcome {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::process::{Command, Stdio};

    let mut guard = gate.lock().expect("clipboard gate poisoned");
    if cancel.load(Ordering::Acquire) || guard.seq != seq {
        return SpawnOutcome::Cancelled;
    }
    let Ok(mut child) = Command::new(tool)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return SpawnOutcome::Missing;
    };
    let (write_tx, write_rx) = crossbeam_channel::bounded(1);
    let mut stdin = child.stdin.take().expect("piped stdin present");
    let bytes = Arc::clone(payload);
    let stop_writer = Arc::new(AtomicBool::new(false));
    let writer_stop = Arc::clone(&stop_writer);
    std::thread::spawn(move || {
        let fd = stdin.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags.max(0) | libc::O_NONBLOCK) };
        let mut written = 0usize;
        while written < bytes.len() && !writer_stop.load(Ordering::Acquire) {
            match stdin.write(&bytes[written..]) {
                Ok(n) => written += n,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let _ = unsafe { libc::poll(&mut pfd, 1, 20) };
                }
                Err(_) => break,
            }
        }
        let ok = written == bytes.len();
        drop(stdin);
        let _ = write_tx.send(ok);
    });
    guard.active = Some(ActiveClipboardAttempt {
        child: Some(child),
        stop_writer,
        write_ok: false,
    });
    SpawnOutcome::Running(write_rx)
}

struct PendingClipboardJob {
    target: PathBuf,
    payload: std::sync::Arc<[u8]>,
    remaining: Vec<(std::ffi::OsString, Vec<String>)>,
    bg_timeout: std::time::Duration,
    seq: u64,
    tx: crossbeam_channel::Sender<(u64, String)>,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    gate: std::sync::Arc<std::sync::Mutex<ClipboardGateState>>,
    #[cfg(test)]
    _tools_keepalive: Option<Arc<tempfile::TempDir>>,
}

fn finish_clipboard_in_background(
    write_rx: crossbeam_channel::Receiver<bool>,
    job: PendingClipboardJob,
) {
    let mut copied = await_or_reap_slot(&job.gate, job.seq, &write_rx, job.bg_timeout, &job.cancel);
    if !copied && !job.cancel.load(std::sync::atomic::Ordering::Acquire) {
        for (tool, args) in &job.remaining {
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            match spawn_with_gate(
                &job.gate,
                job.seq,
                &job.cancel,
                tool.as_os_str(),
                &arg_refs,
                &job.payload,
            ) {
                SpawnOutcome::Missing => continue,
                SpawnOutcome::Cancelled => break,
                SpawnOutcome::Running(next_rx) => {
                    copied = await_or_reap_slot(
                        &job.gate,
                        job.seq,
                        &next_rx,
                        job.bg_timeout,
                        &job.cancel,
                    );
                    if copied || job.cancel.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                }
            }
        }
    }
    let status = if copied {
        format!("Copied: {}", job.target.display())
    } else {
        format!("Clipboard copy failed: {}", job.target.display())
    };
    let _ = job.tx.send((job.seq, status));
}

/// Wait briefly for a clipboard helper to exit (catching immediate
/// missing-compositor errors synchronously without blocking). If a helper exceeds
/// `ui_timeout`, return `Pending` and finish with a bounded background wait +
/// fallback chain that reports its final status back to `App`.
fn copy_to_clipboard_with(
    target: &std::path::Path,
    text: &str,
    attempts: &[(&str, &[&str])],
    ui_timeout: std::time::Duration,
    bg_timeout: std::time::Duration,
    job_handle: ClipboardJobHandle,
) -> std::io::Result<ClipboardOutcome> {
    copy_to_clipboard_with_budgets(
        target,
        text,
        attempts,
        ui_timeout,
        bg_timeout,
        job_handle,
        &mut std::time::Instant::now,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn copy_to_clipboard_with_budgets(
    target: &std::path::Path,
    text: &str,
    attempts: &[(&str, &[&str])],
    ui_timeout: std::time::Duration,
    bg_timeout: std::time::Duration,
    job_handle: ClipboardJobHandle,
    now: &mut dyn FnMut() -> std::time::Instant,
    mut observed_ui_budgets: Option<&mut Vec<std::time::Duration>>,
) -> std::io::Result<ClipboardOutcome> {
    let ClipboardJobHandle {
        seq,
        tx,
        cancel,
        gate,
    } = job_handle;
    #[cfg(test)]
    let tools_keepalive = TEST_DESKTOP_TOOLS_DIR.with(|cell| cell.borrow().clone());
    let payload: std::sync::Arc<[u8]> = std::sync::Arc::from(text.as_bytes());
    let ui_deadline = now() + ui_timeout;
    for (idx, &(tool, args)) in attempts.iter().enumerate() {
        let resolved_tool = desktop_tool_command(tool);
        let write_rx = match spawn_with_gate(
            &gate,
            seq,
            &cancel,
            resolved_tool.as_os_str(),
            args,
            &payload,
        ) {
            SpawnOutcome::Missing => continue,
            SpawnOutcome::Cancelled => return Ok(ClipboardOutcome::Pending),
            SpawnOutcome::Running(rx) => rx,
        };
        let remaining_ui = ui_deadline.saturating_duration_since(now());
        if let Some(budgets) = observed_ui_budgets.as_deref_mut() {
            budgets.push(remaining_ui);
        }
        match poll_child_slot(&gate, seq, &write_rx, remaining_ui, &cancel, false) {
            ChildWait::Exited(true) => return Ok(ClipboardOutcome::Copied),
            ChildWait::Exited(false) => continue,
            ChildWait::TimedOut => {
                let remaining = attempts[idx + 1..]
                    .iter()
                    .map(|(t, a)| {
                        (
                            desktop_tool_command(t),
                            a.iter().map(|s| (*s).to_string()).collect(),
                        )
                    })
                    .collect();
                let job = PendingClipboardJob {
                    target: target.to_path_buf(),
                    payload,
                    remaining,
                    bg_timeout,
                    seq,
                    tx,
                    cancel,
                    gate,
                    #[cfg(test)]
                    _tools_keepalive: tools_keepalive,
                };
                std::thread::spawn(move || finish_clipboard_in_background(write_rx, job));
                return Ok(ClipboardOutcome::Pending);
            }
        }
    }
    Err(std::io::Error::other("no clipboard tool available"))
}

fn clipboard_status(target: &std::path::Path, result: std::io::Result<ClipboardOutcome>) -> String {
    match result {
        Ok(ClipboardOutcome::Copied) => format!("Copied: {}", target.display()),
        Ok(ClipboardOutcome::Pending) => format!("Copying {}...", target.display()),
        Err(_) => "No clipboard tool (wl-copy/xclip/xsel)".to_string(),
    }
}

/// Copy text via Wayland then X11 clipboard tools without stalling the UI thread.
fn copy_to_clipboard(app: &mut App, target: &std::path::Path) -> String {
    const ATTEMPTS: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];
    let text = target.to_string_lossy().into_owned();
    let handle = app.begin_clipboard_job();
    let result = copy_to_clipboard_with(
        target,
        &text,
        ATTEMPTS,
        std::time::Duration::from_millis(150),
        std::time::Duration::from_millis(1500),
        handle,
    );
    clipboard_status(target, result)
}

pub enum EventResult {
    Continue,
    Exit,
    RescanRequested,
    RescanPath(PathBuf),
    /// Refresh in place, preserving navigation, filters, and selection scope.
    /// Unlike `RescanRequested` the tree is not re-rooted, so the scan caller
    /// must apply the result with `App::apply_refresh`.
    RefreshRequested,
    Subshell(PathBuf),
}

pub const DOUBLE_CLICK_WINDOW: std::time::Duration = std::time::Duration::from_millis(400);

/// Maps terminal cell `(col, row)` inside `rect` (the rendered data-row area,
/// excluding borders and header) to a visible row index, or `None` outside bounds.
pub fn hit_test_table_row(
    rect: ratatui::layout::Rect,
    scroll_offset: usize,
    total_items: usize,
    col: u16,
    row: u16,
) -> Option<usize> {
    if col < rect.x
        || col >= rect.x.saturating_add(rect.width)
        || row < rect.y
        || row >= rect.y.saturating_add(rect.height)
    {
        return None;
    }
    let idx = scroll_offset.saturating_add((row - rect.y) as usize);
    (idx < total_items).then_some(idx)
}

/// Safe opt-in mouse handler: wheel scrolls cursor, single left-click selects a
/// row, and double left-click on a directory enters it. Destructive actions are
/// never triggered by mouse clicks. Returns `true` when state changed.
pub fn handle_mouse_event(app: &mut App, mouse: crossterm::event::MouseEvent) -> bool {
    use crossterm::event::{MouseButton, MouseEventKind};
    if app.active_view != ActiveView::Filesystem {
        return false;
    }
    if !matches!(
        mouse.kind,
        MouseEventKind::Down(MouseButton::Left)
            | MouseEventKind::Up(MouseButton::Left)
            | MouseEventKind::Moved
    ) {
        app.last_click = None;
    }
    match mouse.kind {
        MouseEventKind::ScrollDown => {
            app.cursor_down();
            true
        }
        MouseEventKind::ScrollUp => {
            app.cursor_up();
            true
        }
        MouseEventKind::Down(MouseButton::Left) => {
            let total = app.visible_children().len();
            let Some(idx) = hit_test_table_row(
                app.last_table_rect.get(),
                app.scroll_offset.get(),
                total,
                mouse.column,
                mouse.row,
            ) else {
                app.last_click = None;
                return false;
            };
            let is_double = app
                .last_click
                .is_some_and(|(prev, at)| prev == idx && at.elapsed() <= DOUBLE_CLICK_WINDOW);
            if is_double {
                app.last_click = None;
                app.cursor_index = idx;
                app.enter_selected();
            } else {
                app.cursor_index = idx;
                app.last_click = Some((idx, std::time::Instant::now()));
            }
            true
        }
        _ => false,
    }
}

pub fn handle_key_event(app: &mut App, key: KeyEvent) -> EventResult {
    app.last_click = None;
    // Global interrupt: Ctrl+C always quits
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return EventResult::Exit;
    }

    match app.active_view {
        ActiveView::ConfirmModal => handle_confirm_keys(app, key),
        ActiveView::HelpModal => handle_help_keys(app, key),
        ActiveView::ItemInfoModal => handle_item_info_keys(app, key),
        ActiveView::BtrfsModal => handle_btrfs_keys(app, key),
        ActiveView::TypesModal => handle_types_keys(app, key),
        ActiveView::TrashModal => handle_trash_keys(app, key),
        ActiveView::DupesModal => handle_dupes_keys(app, key),
        ActiveView::GhostInspector => handle_ghost_keys(app, key),
        ActiveView::TopFiles => handle_top_files_keys(app, key),
        ActiveView::Janitor => handle_janitor_keys(app, key),
        ActiveView::Filesystem => handle_filesystem_keys(app, key),
    }
}

/// Confirm handler for the itemized Docker prune modal (audit H4): an empty
/// selection refuses in place with a status hint and the modal stays open; a
/// non-empty selection executes the prunes for the selected categories only.
/// The execution arm is excluded like the other live-daemon paths — no test
/// may reach a real daemon through this seam, so tests press 'y' only with an
/// empty selection.
fn confirm_docker_prune(app: &mut App) -> EventResult {
    if app.docker_prune_selection.iter().any(|on| *on) {
        #[cfg(not(tarpaulin_include))]
        app.execute_pending_action();
    } else {
        app.set_status("Select at least one category to prune (Space toggles)");
    }
    EventResult::Continue
}

fn handle_confirm_keys(app: &mut App, key: KeyEvent) -> EventResult {
    // Scroll the frozen multi-target list without touching the confirmation.
    if app.action_targets.len() > 1 {
        match key.code {
            KeyCode::Up => {
                app.confirm_list_offset = app.confirm_list_offset.saturating_sub(1);
                return EventResult::Continue;
            }
            KeyCode::Down => {
                let max = app.action_targets.len().saturating_sub(1);
                if app.confirm_list_offset < max {
                    app.confirm_list_offset += 1;
                }
                return EventResult::Continue;
            }
            _ => {}
        }
    }
    // Process termination answers 1/2 instead of y/n. Execution consumes the
    // stored confirmation, so no fresh PID crosses this boundary.
    let killing = matches!(&app.pending_action, Some(ConfirmAction::KillProcess { .. }));
    if killing {
        match key.code {
            KeyCode::Char('1') => app.execute_kill(true),
            KeyCode::Char('2') => app.execute_kill(false),
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => app.cancel_modal(),
            _ => {}
        }
        return EventResult::Continue;
    }
    // The itemized Docker prune modal navigates and toggles categories before
    // the generic y/n handling; confirming prunes only what is selected
    // (audit H4). Empty selection stays in the modal instead of no-oping.
    if matches!(app.pending_action, Some(ConfirmAction::DockerPrune)) {
        match key.code {
            KeyCode::Up => {
                app.docker_prune_cursor = app.docker_prune_cursor.saturating_sub(1);
            }
            KeyCode::Down => {
                if app.docker_prune_cursor < 3 {
                    app.docker_prune_cursor += 1;
                }
            }
            KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right => {
                let cursor = app.docker_prune_cursor;
                app.docker_prune_selection[cursor] = !app.docker_prune_selection[cursor];
            }
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                return confirm_docker_prune(app);
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => app.cancel_modal(),
            _ => {}
        }
        return EventResult::Continue;
    }
    match key.code {
        KeyCode::Char('y') | KeyCode::Char('Y') => {
            if app.action_safety_blocked {
                app.set_status("⛔ Deletion blocked: Cannot delete critical system files!");
            } else {
                app.execute_pending_action();
            }
        }
        KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
            app.cancel_modal();
        }
        _ => {}
    }
    EventResult::Continue
}

fn handle_help_keys(app: &mut App, key: KeyEvent) -> EventResult {
    match key.code {
        KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Esc => {
            app.active_view = app.previous_view;
        }
        _ => {}
    }
    EventResult::Continue
}

fn handle_item_info_keys(app: &mut App, key: KeyEvent) -> EventResult {
    match key.code {
        KeyCode::Char('r') | KeyCode::Char('R') => {
            let previous_view = app.previous_view;
            app.open_item_info();
            app.previous_view = previous_view;
            app.set_status("Item details refreshed");
        }
        KeyCode::Char('i')
        | KeyCode::Char('I')
        | KeyCode::Char('q')
        | KeyCode::Esc
        | KeyCode::Enter => {
            app.active_view = app.previous_view;
        }
        _ => {}
    }
    EventResult::Continue
}

fn handle_btrfs_keys(app: &mut App, key: KeyEvent) -> EventResult {
    match key.code {
        KeyCode::Char('r') | KeyCode::Char('R') => {
            app.refresh_btrfs_summary();
            app.set_status("Refreshing Btrfs summary");
        }
        KeyCode::Char('b')
        | KeyCode::Char('B')
        | KeyCode::Char('q')
        | KeyCode::Esc
        | KeyCode::Enter => {
            app.active_view = app.previous_view;
        }
        _ => {}
    }
    EventResult::Continue
}

fn handle_types_keys(app: &mut App, key: KeyEvent) -> EventResult {
    match key.code {
        KeyCode::Tab => {
            app.types_scope_global = !app.types_scope_global;
        }
        KeyCode::Char('a') | KeyCode::Char('A') => {
            app.apparent_size = !app.apparent_size;
        }
        KeyCode::Char('e')
        | KeyCode::Char('E')
        | KeyCode::Char('q')
        | KeyCode::Esc
        | KeyCode::Enter => {
            app.close_types_modal();
        }
        _ => {}
    }
    EventResult::Continue
}

fn handle_dupes_keys(app: &mut App, key: KeyEvent) -> EventResult {
    if app.dupes_loading && !matches!(key.code, KeyCode::Char('f' | 'q') | KeyCode::Esc) {
        return EventResult::Continue;
    }
    if app.dupes_confirm_all {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => app.dupes_trash_selected(true),
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                app.dupes_confirm_all = false;
            }
            _ => {}
        }
        return EventResult::Continue;
    }
    match key.code {
        KeyCode::Down | KeyCode::Char('j') => {
            let len = app.dupes_flat_rows().len();
            if app.dupes_cursor + 1 < len {
                app.dupes_cursor += 1;
            }
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.dupes_cursor = app.dupes_cursor.saturating_sub(1);
        }
        KeyCode::Char(' ') => app.dupes_toggle_current(),
        KeyCode::Char('a') => app.dupes_select_extras(),
        KeyCode::Char('t') | KeyCode::Char('w') | KeyCode::Enter => {
            app.dupes_trash_selected(false);
        }
        KeyCode::Char('r') | KeyCode::Char('R') => app.start_dupes_scan(),
        KeyCode::Char('f') | KeyCode::Char('q') | KeyCode::Esc => {
            app.cancel_dupes_scan();
            app.active_view = app.previous_view;
        }
        _ => {}
    }
    EventResult::Continue
}

fn handle_trash_keys(app: &mut App, key: KeyEvent) -> EventResult {
    if app.trash_confirm_delete {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => app.purge_selected_trash(),
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                app.trash_confirm_delete = false;
            }
            _ => {}
        }
        return EventResult::Continue;
    }
    match key.code {
        KeyCode::Down | KeyCode::Char('j') => {
            if app.trash_cursor + 1 < app.trash_entries.len() {
                app.trash_cursor += 1;
            }
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.trash_cursor = app.trash_cursor.saturating_sub(1);
        }
        KeyCode::Enter | KeyCode::Char('r') => app.restore_selected_trash(),
        KeyCode::Char('d') | KeyCode::Char('D') if !app.trash_entries.is_empty() => {
            app.trash_confirm_delete = true;
        }
        KeyCode::Char('R') => app.refresh_trash_entries(),
        KeyCode::Char('U') | KeyCode::Char('q') | KeyCode::Esc => {
            app.active_view = app.previous_view;
        }
        _ => {}
    }
    EventResult::Continue
}

fn handle_ghost_keys(app: &mut App, key: KeyEvent) -> EventResult {
    match key.code {
        KeyCode::Tab | KeyCode::Char('g') | KeyCode::Esc => {
            app.active_view = ActiveView::Filesystem;
        }
        KeyCode::Char('1') => {
            app.ghost_tab_index = 0;
            app.ghost_cursor_index = 0;
        }
        KeyCode::Char('2') => {
            app.ghost_tab_index = 1;
            app.ghost_cursor_index = 0;
        }
        KeyCode::Char('3') => {
            app.ghost_tab_index = 2;
            app.ghost_cursor_index = 0;
        }
        KeyCode::Left => {
            app.ghost_tab_index = app.ghost_tab_index.saturating_sub(1);
            app.ghost_cursor_index = 0;
        }
        KeyCode::Right => {
            app.ghost_tab_index = (app.ghost_tab_index + 1).min(2);
            app.ghost_cursor_index = 0;
        }
        KeyCode::Char('j') | KeyCode::Down => {
            app.cursor_down();
        }
        KeyCode::Char('k') | KeyCode::Up => {
            app.cursor_up();
        }
        KeyCode::PageDown => {
            app.page_down(10);
        }
        KeyCode::PageUp => {
            app.page_up(10);
        }
        KeyCode::Home => {
            app.cursor_to_start();
        }
        KeyCode::End => {
            app.cursor_to_end();
        }
        KeyCode::Char('p') | KeyCode::Char('P') => {
            if app.ghost_tab_index == 0 && app.docker_info.is_available {
                // Requires a live Docker daemon; excluded from line coverage.
                #[cfg(not(tarpaulin_include))]
                app.prompt_docker_prune();
            }
        }
        // Terminate the highlighted ghost-table process (table PIDs only).
        KeyCode::Char('K') => {
            if app.ghost_tab_index == 1 {
                let target = app
                    .deleted_open_files
                    .get(app.ghost_cursor_index)
                    .map(|entry| entry.pid);
                if let Some(pid) = target {
                    app.prompt_kill_process(pid);
                }
            }
        }
        KeyCode::Char('r') | KeyCode::F(5) if app.ghost_tab_index == 2 => app.start_hog_scan(),
        KeyCode::Char('r') | KeyCode::F(5) => return EventResult::RefreshRequested,
        KeyCode::Char('q') => {
            app.active_view = ActiveView::Filesystem;
        }
        KeyCode::Char('?') => {
            app.previous_view = app.active_view;
            app.active_view = ActiveView::HelpModal;
        }
        _ => {}
    }
    if app.ghost_tab_index == 2
        && app.hidden_hogs.is_empty()
        && matches!(key.code, KeyCode::Char('3') | KeyCode::Right)
    {
        app.start_hog_scan();
    }
    EventResult::Continue
}

fn handle_top_files_keys(app: &mut App, key: KeyEvent) -> EventResult {
    match key.code {
        KeyCode::Char('j') | KeyCode::Down => {
            if !app.top_files.is_empty() {
                app.top_cursor = (app.top_cursor + 1).min(app.top_files.len() - 1);
            }
        }
        KeyCode::Char('k') | KeyCode::Up => {
            app.top_cursor = app.top_cursor.saturating_sub(1);
        }
        KeyCode::Home => app.top_cursor = 0,
        KeyCode::End => {
            app.top_cursor = app.top_files.len().saturating_sub(1);
        }
        KeyCode::Enter => {
            if !app.jump_to_top_file() {
                app.set_status("Cannot jump: file no longer in tree");
            }
        }
        KeyCode::Char('t') => app.top_file_action(true),
        KeyCode::Char('d') | KeyCode::Char('D') => app.top_file_action(false),
        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Tab | KeyCode::Char('g') => {
            app.active_view = ActiveView::Filesystem;
        }
        _ => {}
    }
    EventResult::Continue
}

fn handle_janitor_keys(app: &mut App, key: KeyEvent) -> EventResult {
    match key.code {
        KeyCode::Char('j') | KeyCode::Down => {
            let rows = app.janitor_row_count();
            if rows > 0 {
                app.janitor_cursor = (app.janitor_cursor + 1).min(rows - 1);
            }
        }
        KeyCode::Char('k') | KeyCode::Up => {
            app.janitor_cursor = app.janitor_cursor.saturating_sub(1);
        }
        KeyCode::Home => app.janitor_cursor = 0,
        KeyCode::End => {
            app.janitor_cursor = app.janitor_row_count().saturating_sub(1);
        }
        KeyCode::Right => {
            if let Some((cat_idx, item_idx)) = app.janitor_row_at(app.janitor_cursor) {
                if item_idx.is_none() {
                    app.janitor_cats[cat_idx].expanded = true;
                }
            }
        }
        KeyCode::Left => {
            if let Some((cat_idx, item_idx)) = app.janitor_row_at(app.janitor_cursor) {
                if item_idx.is_none() {
                    app.janitor_cats[cat_idx].expanded = false;
                }
            }
        }
        KeyCode::Char(' ') => app.toggle_janitor_row(),
        KeyCode::Char('a') => app.toggle_janitor_all(),
        KeyCode::Tab => app.toggle_janitor_scope(),
        KeyCode::Enter => app.janitor_action(true),
        KeyCode::Char('d') | KeyCode::Char('D') => app.janitor_action(false),
        KeyCode::Esc | KeyCode::Char('q') => {
            app.active_view = ActiveView::Filesystem;
        }
        _ => {}
    }
    EventResult::Continue
}

fn handle_filesystem_keys(app: &mut App, key: KeyEvent) -> EventResult {
    // 1. Text filter search mode
    if app.is_searching {
        match key.code {
            KeyCode::Enter => {
                app.is_searching = false;
            }
            KeyCode::Esc => {
                app.is_searching = false;
                app.search_query.clear();
            }
            KeyCode::Backspace => {
                app.search_query.pop();
            }
            KeyCode::Char(c) => {
                app.search_query.push(c);
            }
            _ => {}
        }
        return EventResult::Continue;
    }

    // Ctrl shortcuts
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        match key.code {
            KeyCode::Char('d') => {
                app.page_down(15);
                return EventResult::Continue;
            }
            KeyCode::Char('u') => {
                app.page_up(15);
                return EventResult::Continue;
            }
            _ => {}
        }
    }

    // 2. Normal filesystem navigation
    match key.code {
        KeyCode::Char('q') => EventResult::Exit,

        // Navigation
        KeyCode::Char('j') | KeyCode::Down => {
            app.cursor_down();
            EventResult::Continue
        }
        KeyCode::Char('k') | KeyCode::Up => {
            app.cursor_up();
            EventResult::Continue
        }
        KeyCode::PageDown => {
            app.page_down(15);
            EventResult::Continue
        }
        KeyCode::PageUp => {
            app.page_up(15);
            EventResult::Continue
        }
        KeyCode::Enter | KeyCode::Char('l') | KeyCode::Right => {
            app.enter_selected();
            EventResult::Continue
        }
        KeyCode::Backspace | KeyCode::Char('h') | KeyCode::Left => {
            if let Some(parent) = app.go_up() {
                EventResult::RescanPath(parent)
            } else {
                EventResult::Continue
            }
        }
        KeyCode::Home => {
            app.cursor_to_start();
            EventResult::Continue
        }
        KeyCode::End => {
            app.cursor_to_end();
            EventResult::Continue
        }
        KeyCode::Char('\\') => EventResult::RescanPath(PathBuf::from("/")),
        KeyCode::Char('~') => {
            // Without HOME (minimal containers), stay where we are instead
            // of a dead key: fall back to the current view directory, which
            // unlike the process working directory is always the scanned tree.
            let home = std::env::var("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|_| app.current_path());
            EventResult::RescanPath(home)
        }

        // Selection
        KeyCode::Char(' ') => {
            app.toggle_selection();
            EventResult::Continue
        }
        KeyCode::Char('a') => {
            app.select_all_visible();
            EventResult::Continue
        }
        KeyCode::Char('A') => {
            app.apparent_size = !app.apparent_size;
            EventResult::Continue
        }

        // Wastebin & Permanent Deletion
        KeyCode::Char('t') | KeyCode::Char('w') => {
            app.prompt_move_to_trash();
            EventResult::Continue
        }
        KeyCode::Char('d') | KeyCode::Char('D') => {
            app.prompt_permanent_delete();
            EventResult::Continue
        }

        // Ghost & Docker
        KeyCode::Tab | KeyCode::Char('g') => {
            // First open pays for the Docker and /proc queries; startup did not.
            app.ensure_ghost_loaded();
            app.active_view = ActiveView::GhostInspector;
            EventResult::Continue
        }
        KeyCode::Char('G') => {
            app.ghost_filter = app.ghost_filter.next();
            app.set_status(format!("Filter: {}", app.ghost_filter.label()));
            EventResult::Continue
        }
        KeyCode::Char('c') | KeyCode::Char('C') => {
            app.toggle_safe_filter();
            EventResult::Continue
        }
        KeyCode::Char('m') | KeyCode::Char('M') => {
            app.toggle_stale_filter();
            EventResult::Continue
        }

        // Sorting & Searching
        KeyCode::Char('s') => {
            app.sort_mode = app.sort_mode.next();
            app.set_status(format!("Sorting by {}", app.sort_mode.label()));
            EventResult::Continue
        }
        KeyCode::Char('/') => {
            app.is_searching = true;
            app.search_query.clear();
            EventResult::Continue
        }
        KeyCode::Esc => {
            if !app.search_query.is_empty() {
                app.search_query.clear();
            }
            EventResult::Continue
        }

        // Utilities
        KeyCode::Char('i') | KeyCode::Char('I') => {
            app.open_item_info();
            EventResult::Continue
        }
        KeyCode::Char('b') | KeyCode::Char('B') => {
            app.open_btrfs_summary();
            EventResult::Continue
        }
        KeyCode::Char('v') | KeyCode::Char('V') => {
            app.toggle_preview();
            EventResult::Continue
        }
        KeyCode::Char('e') | KeyCode::Char('E') => {
            app.open_types_modal();
            EventResult::Continue
        }
        KeyCode::Char('U') => {
            app.open_trash_modal();
            EventResult::Continue
        }
        KeyCode::Char('f') => {
            app.open_dupes_modal();
            EventResult::Continue
        }
        KeyCode::Char('T') => {
            app.open_top_files();
            EventResult::Continue
        }
        KeyCode::Char('J') => {
            app.open_janitor();
            EventResult::Continue
        }
        // Shell & desktop integration: suspend for a subshell, or fire-and-forget.
        KeyCode::Char('!') => {
            let cur_dir = app.current_path();
            let dir = app
                .visible_children()
                .get(app.cursor_index)
                .map(|e| {
                    if e.is_dir && !e.is_symlink {
                        cur_dir.join(e.name.as_os_str())
                    } else {
                        cur_dir.clone()
                    }
                })
                .unwrap_or(cur_dir);
            EventResult::Subshell(dir)
        }
        KeyCode::Char('o') | KeyCode::Char('O') => {
            if let Some(name) = app
                .visible_children()
                .get(app.cursor_index)
                .map(|e| e.name.clone())
            {
                let target = app.current_path().join(name.as_os_str());
                use std::process::Stdio;
                match std::process::Command::new(desktop_tool_command("xdg-open"))
                    .arg(&target)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    // Detach output so child warnings cannot corrupt the TUI;
                    // reap on a thread so no zombie is left behind.
                    Ok(mut child) => {
                        std::thread::spawn(move || {
                            let _ = child.wait();
                        });
                        app.set_status(format!("Opened {}", target.display()))
                    }
                    Err(error) => app.set_status(format!("Cannot open: {error}")),
                }
            }
            EventResult::Continue
        }
        KeyCode::Char('y') | KeyCode::Char('Y') => {
            if let Some(name) = app
                .visible_children()
                .get(app.cursor_index)
                .map(|e| e.name.clone())
            {
                let target = app.current_path().join(name.as_os_str());
                let status = copy_to_clipboard(app, &target);
                app.apply_clipboard_start(status);
            }
            EventResult::Continue
        }
        KeyCode::Char('r') => EventResult::RefreshRequested,
        KeyCode::Char('R') | KeyCode::F(5) => EventResult::RescanRequested,
        KeyCode::Char('?') => {
            app.previous_view = app.active_view;
            app.active_view = ActiveView::HelpModal;
            EventResult::Continue
        }

        _ => EventResult::Continue,
    }
}

#[cfg(test)]
mod key_matrix_tests {
    use super::*;
    use crate::fs::scanner::scan_directory;
    use std::sync::{atomic::AtomicBool, Arc};

    pub(crate) struct Fixture {
        _dir: tempfile::TempDir,
        pub(crate) app: App,
    }

    pub(crate) fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(dir.path().join("a.txt"), "aaaaaaaaaa").unwrap();
        std::fs::write(sub.join("b.txt"), "b").unwrap();
        let scanned = scan_directory(dir.path(), None, Arc::new(AtomicBool::new(false))).unwrap();
        Fixture {
            app: App::new(scanned.root_path, scanned.root),
            _dir: dir,
        }
    }

    pub(crate) fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    pub(crate) fn ctrl(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::CONTROL)
    }

    /// Audit H4: the itemized prune modal navigates, toggles, and refuses to
    /// execute with an empty selection — the only confirm test allowed here,
    /// because a selected confirm reaches a real daemon through the hardcoded
    /// live socket.
    #[test]
    fn docker_prune_modal_navigates_and_refuses_empty_selection() {
        let mut fx = fixture();
        fx.app.prompt_docker_prune();
        assert_eq!(fx.app.docker_prune_selection, [true, false, false, false]);
        handle_confirm_keys(&mut fx.app, key(KeyCode::Down));
        handle_confirm_keys(&mut fx.app, key(KeyCode::Down));
        handle_confirm_keys(&mut fx.app, key(KeyCode::Char(' ')));
        assert_eq!(fx.app.docker_prune_selection, [true, false, true, false]);
        handle_confirm_keys(&mut fx.app, key(KeyCode::Up));
        handle_confirm_keys(&mut fx.app, key(KeyCode::Char(' ')));
        // Cursor is on containers here, so volumes stay selected.
        assert_eq!(fx.app.docker_prune_selection, [true, true, true, false]);
        // De-select everything: 'y' refuses in place and keeps the modal.
        fx.app.docker_prune_selection = [false, false, false, false];
        handle_confirm_keys(&mut fx.app, key(KeyCode::Char('y')));
        assert!(matches!(
            fx.app.pending_action,
            Some(ConfirmAction::DockerPrune)
        ));
        assert!(fx
            .app
            .current_status()
            .unwrap()
            .contains("Select at least one category"));
        // Cancel closes without executing.
        handle_confirm_keys(&mut fx.app, key(KeyCode::Esc));
        assert!(fx.app.pending_action.is_none());
        assert_eq!(fx.app.active_view, fx.app.previous_view);
    }

    pub(crate) struct FakeDesktopToolsGuard {
        _dir: Arc<tempfile::TempDir>,
        prev: Option<Arc<tempfile::TempDir>>,
    }

    impl FakeDesktopToolsGuard {
        pub(crate) fn path(&self) -> &std::path::Path {
            self._dir.path()
        }
    }

    impl Drop for FakeDesktopToolsGuard {
        fn drop(&mut self) {
            let _ = TEST_DESKTOP_TOOLS_DIR.with(|cell| cell.replace(self.prev.take()));
        }
    }

    /// Shadow `xdg-open` and the clipboard tools on the current test thread
    /// with fakes that consume stdin and exit 0, without mutating process-wide
    /// `PATH` or leaking the temporary directory. Resolved paths and shared
    /// directory ownership travel with any background clipboard fallback job.
    pub(crate) fn fake_desktop_tools() -> FakeDesktopToolsGuard {
        fake_desktop_tools_with(&["xdg-open", "wl-copy", "xclip", "xsel"])
    }

    pub(crate) fn fake_desktop_tools_with(tools: &[&str]) -> FakeDesktopToolsGuard {
        use std::os::unix::fs::PermissionsExt;
        let dir = Arc::new(tempfile::tempdir().unwrap());
        for tool in tools {
            let path = dir.path().join(tool);
            std::fs::write(&path, "#!/bin/sh\ncat > /dev/null\nexit 0\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let prev = TEST_DESKTOP_TOOLS_DIR.with(|cell| cell.replace(Some(Arc::clone(&dir))));
        FakeDesktopToolsGuard { _dir: dir, prev }
    }

    #[test]
    fn filesystem_navigation_keys() {
        let mut fx = fixture();
        let app = &mut fx.app;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('j'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Down)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('k'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Up)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::PageDown)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::PageUp)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Home)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::End)),
            EventResult::Continue
        ));
        // Enter the subdirectory, then go back up.
        app.cursor_index = app
            .visible_children()
            .iter()
            .position(|e| e.name == "sub")
            .unwrap();
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Enter)),
            EventResult::Continue
        ));
        assert!(!app.path_stack.is_empty());
        app.cursor_index = 0;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('l'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Right)),
            EventResult::Continue
        ));
        // Leaving the subdirectory pops it internally (Continue); at the scan
        // root the parent path is returned for a rescan.
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Backspace)),
            EventResult::Continue
        ));
        assert!(app.path_stack.is_empty());
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Backspace)),
            EventResult::RescanPath(_)
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('h'))),
            EventResult::Continue | EventResult::RescanPath(_)
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Left)),
            EventResult::Continue | EventResult::RescanPath(_)
        ));
        // Root and home shortcuts return rescan paths.
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('\\'))),
            EventResult::RescanPath(_)
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('~'))),
            EventResult::RescanPath(_) | EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, ctrl(KeyCode::Char('d'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, ctrl(KeyCode::Char('u'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, ctrl(KeyCode::Char('x'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('q'))),
            EventResult::Exit
        ));
        assert!(matches!(
            handle_key_event(app, ctrl(KeyCode::Char('c'))),
            EventResult::Exit
        ));
    }

    #[test]
    fn stale_filter_key_toggles() {
        let mut fx = fixture();
        let app = &mut fx.app;
        assert!(!app.stale_only_filter);
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('m'))),
            EventResult::Continue
        ));
        assert!(app.stale_only_filter);
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('M'))),
            EventResult::Continue
        ));
        assert!(!app.stale_only_filter);
    }
}

#[cfg(test)]
mod key_action_tests {
    use super::key_matrix_tests::{fake_desktop_tools, fixture, key};
    use super::*;

    #[test]
    fn filesystem_selection_and_filters() {
        let mut fx = fixture();
        let app = &mut fx.app;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char(' '))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('a'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('A'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Tab)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('g'))),
            EventResult::Continue
        ));
        app.active_view = ActiveView::Filesystem;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('G'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('c'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('C'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('s'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('T'))),
            EventResult::Continue
        ));
        assert_eq!(app.active_view, ActiveView::TopFiles);
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Esc)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('J'))),
            EventResult::Continue
        ));
        assert_eq!(app.active_view, ActiveView::Janitor);
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Esc)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('?'))),
            EventResult::Continue
        ));
        assert_eq!(app.active_view, ActiveView::HelpModal);
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Esc)),
            EventResult::Continue
        ));
    }

    #[test]
    fn filesystem_prompts_and_search() {
        let _desktop = fake_desktop_tools();
        let mut fx = fixture();
        let app = &mut fx.app;
        // Trash + delete prompts open confirm modals without executing.
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('t'))),
            EventResult::Continue
        ));
        assert_eq!(app.active_view, ActiveView::ConfirmModal);
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Esc)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('w'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Esc)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('d'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Esc)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('D'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Esc)),
            EventResult::Continue
        ));
        // Item info modal and its keys. Both close keys are exercised while
        // the modal is open: Enter on the filesystem view opens the selected
        // directory, so closing with 'I' first would navigate whenever the
        // size ordering puts a directory first (ext4, where directories claim
        // inode blocks) and later assertions would inspect its children.
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('i'))),
            EventResult::Continue
        ));
        assert_eq!(app.active_view, ActiveView::ItemInfoModal);
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('r'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Enter)),
            EventResult::Continue
        ));
        assert_eq!(app.active_view, ActiveView::Filesystem);
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('i'))),
            EventResult::Continue
        ));
        assert_eq!(app.active_view, ActiveView::ItemInfoModal);
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('I'))),
            EventResult::Continue
        ));
        assert_eq!(app.active_view, ActiveView::Filesystem);
        assert!(app.path_stack.is_empty());
        // Search mode captures typing, Enter/Escape leave it.
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('/'))),
            EventResult::Continue
        ));
        assert!(app.is_searching);
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('x'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Backspace)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Enter)),
            EventResult::Continue
        ));
        assert!(!app.is_searching);
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('/'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('q'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Esc)),
            EventResult::Continue
        ));
        assert!(!app.is_searching);
        // Escape with a live query keeps the query but leaves search mode.
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('/'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('z'))),
            EventResult::Continue
        ));
        assert!(!app.search_query.is_empty());
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Esc)),
            EventResult::Continue
        ));
        assert!(!app.is_searching);
        // Leaving search keeps the query as a filter; Esc in the filesystem
        // view then clears that lingering query.
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('/'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('z'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Enter)),
            EventResult::Continue
        ));
        assert!(!app.search_query.is_empty());
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Esc)),
            EventResult::Continue
        ));
        assert!(app.search_query.is_empty());
        // Empty view: subshell and actions fall back without a highlighted row.
        app.search_query.clear();
        app.is_searching = false;
        app.cursor_index = app
            .visible_children()
            .iter()
            .position(|e| e.is_dir)
            .unwrap();
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('!'))),
            EventResult::Subshell(_)
        ));
        app.cursor_index = app
            .visible_children()
            .iter()
            .position(|e| !e.is_dir)
            .unwrap();
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('!'))),
            EventResult::Subshell(_)
        ));
        app.search_query = "zzz-no-match".to_string();
        app.is_searching = false;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('!'))),
            EventResult::Subshell(_)
        ));
        // Refresh paths: in-place refresh keeps the tree, full rescan re-roots.
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('r'))),
            EventResult::RefreshRequested
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('R'))),
            EventResult::RescanRequested
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::F(5))),
            EventResult::RescanRequested
        ));
        // Subshell + open + copy return without side effects here: fake
        // desktop tools shadow the real ones (see fake_desktop_tools).
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('!'))),
            EventResult::Subshell(_)
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('o'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('O'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('y'))),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('Y'))),
            EventResult::Continue
        ));
    }
}

#[cfg(test)]
mod key_view_tests {
    use super::key_matrix_tests::{fixture, key};
    use super::*;

    #[test]
    fn ghost_inspector_keys() {
        let mut fx = fixture();
        let app = &mut fx.app;
        app.active_view = ActiveView::GhostInspector;
        // Deterministic kill target: the live table depends on whatever
        // /proc holds mid-run, so pin a fabricated row at index zero.
        app.deleted_open_files.clear();
        app.deleted_open_files.push(crate::ghost::DeletedOpenFile {
            pid: 424242,
            process_name: "testproc".to_string(),
            original_path: "/tmp/gone".to_string(),
            size: 4096,
            fd: "3".to_string(),
            start_time: Some(999),
        });
        app.ghost_cursor_index = 0;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Tab)),
            EventResult::Continue
        ));
        assert_eq!(app.active_view, ActiveView::Filesystem);
        app.active_view = ActiveView::GhostInspector;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('g'))),
            EventResult::Continue
        ));
        app.active_view = ActiveView::GhostInspector;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Esc)),
            EventResult::Continue
        ));
        app.active_view = ActiveView::GhostInspector;
        for code in [
            KeyCode::Char('1'),
            KeyCode::Char('2'),
            KeyCode::Char('3'),
            KeyCode::Char('1'),
            KeyCode::Char('2'),
            KeyCode::Left,
            KeyCode::Right,
            KeyCode::Char('j'),
            KeyCode::Down,
            KeyCode::Char('k'),
            KeyCode::Up,
            KeyCode::PageDown,
            KeyCode::PageUp,
            KeyCode::Home,
            KeyCode::End,
            KeyCode::Char('p'),
            KeyCode::Char('P'),
            KeyCode::Char('K'),
            KeyCode::Char('q'),
            KeyCode::Char('?'),
        ] {
            app.active_view = ActiveView::GhostInspector;
            assert!(
                matches!(handle_key_event(app, key(code)), EventResult::Continue),
                "ghost key {code:?}"
            );
        }
        // Refresh keys leave the view to the event loop rather than querying
        // Docker and /proc inline, so those reads run after the tree swap
        // instead of interleaving with the frame that returned them.
        for code in [KeyCode::Char('r'), KeyCode::F(5)] {
            app.active_view = ActiveView::GhostInspector;
            assert!(
                matches!(
                    handle_key_event(app, key(code)),
                    EventResult::RefreshRequested
                ),
                "ghost refresh key {code:?}"
            );
        }
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('q'))),
            EventResult::Continue
        ));
    }

    #[test]
    fn top_files_and_janitor_keys() {
        let mut fx = fixture();
        let app = &mut fx.app;
        app.open_top_files();
        for code in [
            KeyCode::Char('j'),
            KeyCode::Down,
            KeyCode::Char('k'),
            KeyCode::Up,
            KeyCode::Home,
            KeyCode::End,
            KeyCode::Char('t'),
            KeyCode::Char('d'),
            KeyCode::Esc,
        ] {
            app.active_view = ActiveView::TopFiles;
            assert!(
                matches!(handle_key_event(app, key(code)), EventResult::Continue),
                "top key {code:?}"
            );
        }
        // Enter jumps back to the explorer; q exits from there.
        app.active_view = ActiveView::TopFiles;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Enter)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Tab)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('g'))),
            EventResult::Continue
        ));

        app.open_janitor();
        for code in [
            KeyCode::Char('j'),
            KeyCode::Down,
            KeyCode::Char('k'),
            KeyCode::Up,
            KeyCode::Home,
            KeyCode::End,
            KeyCode::Right,
            KeyCode::Left,
            KeyCode::Char(' '),
            KeyCode::Char('a'),
            KeyCode::Tab,
            KeyCode::Enter,
            KeyCode::Char('d'),
            KeyCode::Char('D'),
            KeyCode::Esc,
        ] {
            app.active_view = ActiveView::Janitor;
            assert!(
                matches!(handle_key_event(app, key(code)), EventResult::Continue),
                "janitor key {code:?}"
            );
        }
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('q'))),
            EventResult::Exit
        ));
        app.active_view = ActiveView::Janitor;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('q'))),
            EventResult::Continue
        ));
        assert_eq!(app.active_view, ActiveView::Filesystem);
    }

    #[test]
    fn confirm_and_help_keys() {
        let mut fx = fixture();
        let app = &mut fx.app;
        // Scope trash into the fixture: y on a trash prompt executes for
        // real, and must never reach the developer's wastebin.
        let _xdg = crate::XdgGuard::set(&app.root_path.join("xdg"));
        // Plain y confirm round-trip on a trash prompt (executes for real).
        app.prompt_move_to_trash();
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('y'))),
            EventResult::Continue
        ));
        app.prompt_move_to_trash();
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('n'))),
            EventResult::Continue
        ));
        app.prompt_move_to_trash();
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('N'))),
            EventResult::Continue
        ));
        // Blocked-system path: y reports instead of executing.
        app.action_safety_blocked = true;
        app.pending_action = Some(ConfirmAction::MoveToTrash);
        app.active_view = ActiveView::ConfirmModal;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('y'))),
            EventResult::Continue
        ));
        app.cancel_modal();
        // Up/Down scroll a multi-target list; other keys fall through.
        app.prompt_move_to_trash();
        app.action_targets.extend([
            std::path::PathBuf::from("/x"),
            std::path::PathBuf::from("/y"),
        ]);
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Down)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Up)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Up)),
            EventResult::Continue
        ));
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('z'))),
            EventResult::Continue
        ));
        app.cancel_modal();
        // Kill confirmation answers 1/2; unknown PIDs refuse safely.
        app.pending_action = Some(ConfirmAction::KillProcess {
            pid: 2_147_000_000,
            name: "x".to_string(),
            start_time: 0,
            pidfd: None,
        });
        app.active_view = ActiveView::ConfirmModal;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('1'))),
            EventResult::Continue
        ));
        app.pending_action = Some(ConfirmAction::KillProcess {
            pid: 2_147_000_000,
            name: "x".to_string(),
            start_time: 0,
            pidfd: None,
        });
        app.active_view = ActiveView::ConfirmModal;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('2'))),
            EventResult::Continue
        ));
        // Kill-modal cancel paths dismiss without signalling.
        app.pending_action = Some(ConfirmAction::KillProcess {
            pid: 2_147_000_000,
            name: "x".to_string(),
            start_time: 0,
            pidfd: None,
        });
        app.active_view = ActiveView::ConfirmModal;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('n'))),
            EventResult::Continue
        ));
        assert!(app.pending_action.is_none());
        // Help modal closes on ?/q/Esc.
        app.active_view = ActiveView::HelpModal;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('?'))),
            EventResult::Continue
        ));
        app.active_view = ActiveView::HelpModal;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('q'))),
            EventResult::Continue
        ));
        // Item info modal close paths.
        app.open_item_info();
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Char('q'))),
            EventResult::Continue
        ));
        app.open_item_info();
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Esc)),
            EventResult::Continue
        ));
        app.open_item_info();
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Enter)),
            EventResult::Continue
        ));
        // The y-confirmed trash above landed inside the fixture-scoped XDG
        // home, never the developer's wastebin.
        assert!(app.root_path.join("xdg").exists());
    }
}

#[cfg(test)]
mod key_jump_tests {
    use super::key_matrix_tests::{fixture, key};
    use super::*;

    #[test]
    fn jump_to_vanished_parent_reports_status() {
        let mut fx = fixture();
        let app = &mut fx.app;
        app.open_top_files();
        // A row no live tree path can resolve: navigation fails cleanly.
        app.top_files.push(crate::ui::app::TopFile {
            path: std::path::PathBuf::from("/nonexistent-xyz/deep/file.txt"),
            name: "file.txt".to_string(),
            size: 1,
            disk_usage: 1,
            safety: crate::fs::entry::DeleteSafety::UserData,
        });
        app.top_cursor = app.top_files.len() - 1;
        app.active_view = ActiveView::TopFiles;
        assert!(matches!(
            handle_key_event(app, key(KeyCode::Enter)),
            EventResult::Continue
        ));
        assert!(app
            .current_status()
            .unwrap_or("")
            .contains("no longer in tree"));
    }

    #[test]
    fn clipboard_copy_bounds_waits_runs_fallbacks_and_reports_outcomes() {
        use std::sync::{atomic::AtomicBool, Arc, Mutex};
        use std::time::{Duration, Instant};

        let mut fx = fixture();
        let target = std::path::PathBuf::from("/tmp/test-item");

        // 1. Fast success & immediate failure fallback.
        let handle = fx.app.begin_clipboard_job();
        assert_eq!(
            copy_to_clipboard_with(
                &target,
                "hi",
                &[
                    ("definitely-missing-clipboard-tool", &[]),
                    ("sh", &["-c", "false"]),
                    ("sh", &["-c", "cat > /dev/null; true"]),
                ],
                Duration::from_millis(150),
                Duration::from_millis(150),
                handle,
            )
            .unwrap(),
            ClipboardOutcome::Copied
        );

        // 2. Broken pipe against a non-exiting child does not block the UI thread.
        let handle = fx.app.begin_clipboard_job();
        let large_payload = "x".repeat(256 * 1024);
        let start = Instant::now();
        assert_eq!(
            copy_to_clipboard_with(
                &target,
                &large_payload,
                &[
                    ("sh", &["-c", "exec 0<&-; sleep 30"]),
                    ("sh", &["-c", "cat > /dev/null; true"]),
                ],
                Duration::from_millis(150),
                Duration::from_millis(150),
                handle,
            )
            .unwrap(),
            ClipboardOutcome::Copied
        );
        assert!(start.elapsed() < Duration::from_millis(500));

        // 2b. Oversized (> pipe buffer) payload against a child that closes stdin
        // and exits 0 does not report Copied prematurely; the fallback gets the full payload.
        let early_dir = tempfile::tempdir().unwrap();
        let early_marker = early_dir.path().join("early-exit.txt");
        let early_cmd = format!("cat > \"{}\"", early_marker.display());
        let early_handle = fx.app.begin_clipboard_job();
        let early_outcome = copy_to_clipboard_with(
            &target,
            &large_payload,
            &[
                ("sh", &["-c", "exec 0<&-; exit 0"]),
                ("sh", &["-c", &early_cmd]),
            ],
            Duration::from_millis(250),
            Duration::from_millis(250),
            early_handle,
        )
        .unwrap();
        assert_eq!(early_outcome, ClipboardOutcome::Copied);
        assert_eq!(
            std::fs::read_to_string(&early_marker).unwrap().len(),
            large_payload.len()
        );

        // 2c. Descendant retaining stdin after direct child exits stops the
        // non-blocking writer promptly on supersession or timeout instead of wedging.
        let desc_handle = fx.app.begin_clipboard_job();
        let desc_payload: Arc<[u8]> = Arc::from(large_payload.as_bytes());
        let desc_rx = match spawn_with_gate(
            &desc_handle.gate,
            desc_handle.seq,
            &desc_handle.cancel,
            std::ffi::OsStr::new("sh"),
            &["-c", "exec 3<&0; sleep 1 <&3 >/dev/null 2>&1 & exit 0"],
            &desc_payload,
        ) {
            SpawnOutcome::Running(rx) => rx,
            _ => panic!("expected Running for descendant pipe test"),
        };
        assert_eq!(
            poll_child_slot(
                &desc_handle.gate,
                desc_handle.seq,
                &desc_rx,
                Duration::from_millis(30),
                &desc_handle.cancel,
                false,
            ),
            ChildWait::TimedOut
        );
        // Superseding stops the stuck writer immediately even while descendant keeps pipe open.
        let _next_job = fx.app.begin_clipboard_job();
        assert_eq!(desc_rx.recv_timeout(Duration::from_millis(250)), Ok(false));

        // 2d. Oversized (> pipe buffer) payload against a child that leaves
        // stdin open without reading returns Pending without freezing the UI
        // thread, kills the stalled child on background timeout, and recovers.
        let stall_dir = tempfile::tempdir().unwrap();
        let stall_marker = stall_dir.path().join("large.txt");
        let stall_cmd = format!("cat > \"{}\"", stall_marker.display());
        let stall_handle = fx.app.begin_clipboard_job();
        let stall_start = Instant::now();
        let stall_outcome = copy_to_clipboard_with(
            &target,
            &large_payload,
            &[("sh", &["-c", "sleep 30"]), ("sh", &["-c", &stall_cmd])],
            Duration::from_millis(20),
            Duration::from_millis(500),
            stall_handle,
        )
        .unwrap();
        assert_eq!(stall_outcome, ClipboardOutcome::Pending);
        assert!(stall_start.elapsed() < Duration::from_millis(250));
        fx.app
            .apply_clipboard_start(format!("Copying {}...", target.display()));
        let stall_deadline = Instant::now() + Duration::from_secs(5);
        while !fx.app.current_status().unwrap_or("").starts_with("Copied:")
            && Instant::now() < stall_deadline
        {
            fx.app.poll_clipboard();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(fx.app.current_status().unwrap_or("").starts_with("Copied:"));
        assert_eq!(
            std::fs::read_to_string(&stall_marker).unwrap().len(),
            large_payload.len()
        );

        // 3. Hung first helper times out on UI and background, is killed/reaped,
        // falls back, and reports Copied back through App::poll_clipboard.
        let dir = tempfile::tempdir().unwrap();
        let fallback_marker = dir.path().join("fallback.txt");
        let fallback_cmd = format!("cat > \"{}\"", fallback_marker.display());
        let handle = fx.app.begin_clipboard_job();
        let start = Instant::now();
        let outcome = copy_to_clipboard_with(
            &target,
            "copied-payload",
            &[
                ("sh", &["-c", "cat > /dev/null; sleep 30"]),
                ("definitely-missing-fallback", &[]),
                ("sh", &["-c", "cat > /dev/null; sleep 30"]),
                ("sh", &["-c", &fallback_cmd]),
            ],
            Duration::from_millis(15),
            Duration::from_millis(500),
            handle,
        )
        .unwrap();
        assert_eq!(outcome, ClipboardOutcome::Pending);
        assert!(start.elapsed() < Duration::from_millis(250));
        fx.app
            .apply_clipboard_start(format!("Copying {}...", target.display()));

        let wait_deadline = Instant::now() + Duration::from_secs(5);
        while !fx.app.current_status().unwrap_or("").starts_with("Copied:")
            && Instant::now() < wait_deadline
        {
            fx.app.poll_clipboard();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(fx.app.current_status().unwrap_or("").starts_with("Copied:"));
        assert_eq!(
            std::fs::read_to_string(&fallback_marker).unwrap(),
            "copied-payload"
        );

        // 4. Slow + fallback all failing updates App with failure status.
        let handle = fx.app.begin_clipboard_job();
        assert_eq!(
            copy_to_clipboard_with(
                &target,
                "payload",
                &[
                    ("sh", &["-c", "sleep 0.04; exit 1"]),
                    ("sh", &["-c", "false"]),
                ],
                Duration::from_millis(15),
                Duration::from_millis(80),
                handle,
            )
            .unwrap(),
            ClipboardOutcome::Pending
        );
        fx.app
            .apply_clipboard_start(format!("Copying {}...", target.display()));
        let fail_deadline = Instant::now() + Duration::from_secs(3);
        while !fx
            .app
            .current_status()
            .unwrap_or("")
            .contains("Clipboard copy failed:")
            && Instant::now() < fail_deadline
        {
            fx.app.poll_clipboard();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(fx
            .app
            .current_status()
            .unwrap_or("")
            .contains("Clipboard copy failed:"));

        // 5. Stale job sequences, superseded begin_clipboard_job child kills, and
        // intervening status messages cannot overwrite newer clipboard state.
        let stale = fx.app.begin_clipboard_job();
        let stale_seq = stale.seq;
        let stale_tx = stale.tx.clone();
        let stale_cancel = Arc::clone(&stale.cancel);
        let stale_gate = Arc::clone(&stale.gate);
        assert_eq!(
            copy_to_clipboard_with(
                &target,
                "stale",
                &[("sh", &["-c", "sleep 30"])],
                Duration::from_millis(15),
                Duration::from_millis(500),
                stale,
            )
            .unwrap(),
            ClipboardOutcome::Pending
        );
        let live = fx.app.begin_clipboard_job();
        fx.app
            .apply_clipboard_start(format!("Copying {}...", target.display()));
        assert!(stale_cancel.load(std::sync::atomic::Ordering::Relaxed));

        // Stale worker racing after begin_clipboard_job refuses to spawn fallbacks.
        let race_dir = tempfile::tempdir().unwrap();
        let race_marker = race_dir.path().join("clipboard-marker");
        let stale_race_cmd = format!("cat > \"{}\"", race_marker.display());
        assert_eq!(
            copy_to_clipboard_with(
                &target,
                "stale-race",
                &[("sh", &["-c", &stale_race_cmd])],
                Duration::from_millis(15),
                Duration::from_millis(50),
                ClipboardJobHandle {
                    seq: stale_seq,
                    tx: stale_tx.clone(),
                    cancel: Arc::clone(&stale_cancel),
                    gate: Arc::clone(&stale_gate),
                },
            )
            .unwrap(),
            ClipboardOutcome::Pending
        );
        assert!(!race_marker.exists());

        // Even after a prior worker exits its initial child, advancing gate.seq
        // prevents fallback execution cleanly under the lock.
        let (_seq_stale_tx, seq_stale_rx) = crossbeam_channel::bounded::<bool>(1);
        let stale_child = std::process::Command::new("sh")
            .args(["-c", "false"])
            .spawn()
            .unwrap();
        let fallback_gate = Arc::new(Mutex::new(ClipboardGateState {
            seq: 1,
            active: Some(ActiveClipboardAttempt {
                child: Some(stale_child),
                stop_writer: Arc::new(AtomicBool::new(false)),
                write_ok: false,
            }),
        }));
        {
            fallback_gate.lock().unwrap().seq = 2;
        }
        finish_clipboard_in_background(
            seq_stale_rx,
            PendingClipboardJob {
                target: target.clone(),
                payload: Arc::from(&b"stale-fallback"[..]),
                remaining: vec![(
                    std::ffi::OsString::from("sh"),
                    vec!["-c".to_string(), stale_race_cmd],
                )],
                bg_timeout: Duration::from_millis(50),
                seq: 1,
                tx: stale_tx.clone(),
                cancel: Arc::new(AtomicBool::new(false)),
                gate: fallback_gate,
                _tools_keepalive: None,
            },
        );
        assert!(!race_marker.exists());

        let _ = stale_tx.send((stale_seq, "Stale result".to_string()));
        fx.app.poll_clipboard();
        assert!(fx
            .app
            .current_status()
            .unwrap_or("")
            .starts_with("Copying "));

        fx.app
            .set_status("Permanent delete failed: permission denied");
        let _ = live
            .tx
            .send((live.seq, "Copied: /tmp/test-item".to_string()));
        fx.app.poll_clipboard();
        assert_eq!(
            fx.app.current_status(),
            Some("Permanent delete failed: permission denied")
        );

        // 6. Multiple slow-failing helpers share one cumulative UI timeout budget.
        // Inject a monotonic clock (called once for `ui_deadline`, then once per
        // attempt before `poll_child_slot`) with generous 5 s real headroom on
        // the fast `exit 1` helper and a 200 ms timeout on `sleep 5` so the
        // budget decrement is asserted exactly without wall-clock sleep jitter.
        let budget_handle = fx.app.begin_clipboard_job();
        let mut observed_budgets = Vec::new();
        let base_instant = Instant::now();
        let mut clock_calls = 0usize;
        let mut fake_now = || {
            let offset_ms = match clock_calls {
                0 | 1 => 0,
                _ => 4800,
            };
            clock_calls += 1;
            base_instant + Duration::from_millis(offset_ms)
        };
        let budget_outcome = copy_to_clipboard_with_budgets(
            &target,
            "budget",
            &[
                ("sh", &["-c", "exit 1"]),
                ("sh", &["-c", "sleep 5; exit 1"]),
                ("sh", &["-c", "cat > /dev/null; exit 0"]),
            ],
            Duration::from_secs(5),
            Duration::from_secs(2),
            budget_handle,
            &mut fake_now,
            Some(&mut observed_budgets),
        )
        .unwrap();
        assert_eq!(budget_outcome, ClipboardOutcome::Pending);
        assert_eq!(
            observed_budgets,
            vec![Duration::from_secs(5), Duration::from_millis(200)]
        );
        fx.app
            .apply_clipboard_start(format!("Copying {}...", target.display()));
        let budget_deadline = Instant::now() + Duration::from_secs(5);
        while !fx.app.current_status().unwrap_or("").starts_with("Copied:")
            && Instant::now() < budget_deadline
        {
            fx.app.poll_clipboard();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(fx.app.current_status().unwrap_or("").starts_with("Copied:"));

        // Direct cancellation during wait and pending status formatting.
        let immediate_cancel = Arc::new(AtomicBool::new(true));
        let cancel_job = fx.app.begin_clipboard_job();
        let child = std::process::Command::new("sh")
            .args(["-c", "sleep 5"])
            .spawn()
            .unwrap();
        let cancel_gate = Arc::new(Mutex::new(ClipboardGateState {
            seq: cancel_job.seq,
            active: Some(ActiveClipboardAttempt {
                child: Some(child),
                stop_writer: Arc::new(AtomicBool::new(false)),
                write_ok: false,
            }),
        }));
        let (_wtx1, wrx1) = crossbeam_channel::bounded(1);
        finish_clipboard_in_background(
            wrx1,
            PendingClipboardJob {
                target: target.clone(),
                payload: Arc::from(&b"x"[..]),
                remaining: vec![(
                    std::ffi::OsString::from("sh"),
                    vec!["-c".to_string(), "true".to_string()],
                )],
                bg_timeout: Duration::from_millis(50),
                seq: cancel_job.seq,
                tx: cancel_job.tx,
                cancel: Arc::clone(&immediate_cancel),
                gate: cancel_gate,
                _tools_keepalive: None,
            },
        );
        fx.app.poll_clipboard();

        // Cancel during fallback loop after initial helper fails without cancellation.
        let dir2 = tempfile::tempdir().unwrap();
        let (tx2, rx2) = crossbeam_channel::unbounded();
        let cancel2 = Arc::new(AtomicBool::new(false));
        let cancel2_clone = Arc::clone(&cancel2);
        let child2 = std::process::Command::new("sh")
            .args(["-c", "false"])
            .spawn()
            .unwrap();
        let gate2 = Arc::new(Mutex::new(ClipboardGateState {
            seq: 1,
            active: Some(ActiveClipboardAttempt {
                child: Some(child2),
                stop_writer: Arc::new(AtomicBool::new(false)),
                write_ok: false,
            }),
        }));
        let (_wtx2, wrx2) = crossbeam_channel::bounded(1);
        let trigger_file = dir2.path().join("cancel-now");
        let cmd2 = format!("touch \"{}\"; sleep 5", trigger_file.display());
        let handle = std::thread::spawn(move || {
            finish_clipboard_in_background(
                wrx2,
                PendingClipboardJob {
                    target: std::path::PathBuf::from("/tmp/t"),
                    payload: Arc::from(&b"x"[..]),
                    remaining: vec![
                        (std::ffi::OsString::from("sh"), vec!["-c".to_string(), cmd2]),
                        (
                            std::ffi::OsString::from("sh"),
                            vec!["-c".to_string(), "true".to_string()],
                        ),
                    ],
                    bg_timeout: Duration::from_millis(100),
                    seq: 1,
                    tx: tx2,
                    cancel: cancel2_clone,
                    gate: gate2,
                    _tools_keepalive: None,
                },
            );
        });
        while !trigger_file.exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
        cancel2.store(true, std::sync::atomic::Ordering::Release);
        handle.join().unwrap();
        let _ = rx2.try_recv();

        assert!(clipboard_status(&target, Ok(ClipboardOutcome::Pending)).starts_with("Copying "));
    }

    fn shell_single_quote_bytes(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len() + 2);
        out.push(b'\'');
        for &b in bytes {
            if b == b'\'' {
                out.extend_from_slice(b"'\\''");
            } else {
                out.push(b);
            }
        }
        out.push(b'\'');
        out
    }

    #[test]
    fn desktop_open_and_copy_cover_present_and_missing_tools() {
        use super::key_matrix_tests::{fake_desktop_tools, fake_desktop_tools_with};
        use std::os::unix::ffi::OsStrExt;
        use std::time::{Duration, Instant};

        {
            let _present = fake_desktop_tools();
            let mut fx = fixture();
            let app = &mut fx.app;
            assert!(matches!(
                handle_key_event(app, key(KeyCode::Char('o'))),
                EventResult::Continue
            ));
            assert!(app.current_status().unwrap_or("").contains("Opened "));
            assert!(matches!(
                handle_key_event(app, key(KeyCode::Char('y'))),
                EventResult::Continue
            ));
            let deadline = Instant::now() + Duration::from_secs(2);
            while app.current_status().unwrap_or("").starts_with("Copying ")
                && Instant::now() < deadline
            {
                app.poll_clipboard();
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(app.current_status().unwrap_or("").contains("Copied:"));
        }

        {
            let _missing = fake_desktop_tools_with(&[]);
            let mut fx = fixture();
            let app = &mut fx.app;
            assert!(matches!(
                handle_key_event(app, key(KeyCode::Char('o'))),
                EventResult::Continue
            ));
            assert!(app.current_status().unwrap_or("").contains("Cannot open:"));
            assert!(matches!(
                handle_key_event(app, key(KeyCode::Char('y'))),
                EventResult::Continue
            ));
            assert!(app
                .current_status()
                .unwrap_or("")
                .contains("No clipboard tool"));
        }

        // Background fallback helper uses the resolved fake tool directory even
        // after the guard drops on the test thread. The gate file prevents
        // `wl-copy` from failing until after `FakeDesktopToolsGuard` drops,
        // and the `'` / `$` / `` ` `` prefix verifies shell-safe path quoting.
        let marker_dir = tempfile::Builder::new()
            .prefix("q'u$o`te-")
            .tempdir()
            .unwrap();
        let gate_file = marker_dir.path().join("release.gate");
        let fallback_marker = marker_dir.path().join("xclip-ran");
        let quoted_gate = shell_single_quote_bytes(gate_file.as_os_str().as_bytes());
        let quoted_marker = shell_single_quote_bytes(fallback_marker.as_os_str().as_bytes());
        let mut fx = fixture();
        let tools_dir_path;
        {
            use std::os::unix::fs::PermissionsExt;
            let tools = fake_desktop_tools_with(&[]);
            tools_dir_path = tools.path().to_path_buf();
            let mut wl_script = Vec::from(b"#!/bin/sh\ncat > /dev/null\nwhile [ ! -f ");
            wl_script.extend_from_slice(&quoted_gate);
            wl_script.extend_from_slice(b" ]; do sleep 0.01; done\nexit 1\n");
            std::fs::write(tools.path().join("wl-copy"), wl_script).unwrap();
            std::fs::set_permissions(
                tools.path().join("wl-copy"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            let mut xclip_script = Vec::from(b"#!/bin/sh\ncat > /dev/null\ntouch ");
            xclip_script.extend_from_slice(&quoted_marker);
            xclip_script.extend_from_slice(b"\nexit 0\n");
            std::fs::write(tools.path().join("xclip"), xclip_script).unwrap();
            std::fs::set_permissions(
                tools.path().join("xclip"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            assert!(matches!(
                handle_key_event(&mut fx.app, key(KeyCode::Char('y'))),
                EventResult::Continue
            ));
            assert!(fx
                .app
                .current_status()
                .unwrap_or("")
                .starts_with("Copying "));
            assert!(!fallback_marker.exists());
        }
        // Guard has dropped on the test thread, yet the background job's keepalive
        // still preserves the fake tool directory until the gate releases `wl-copy`.
        assert!(tools_dir_path.join("xclip").exists());
        assert!(!fallback_marker.exists());
        std::fs::write(&gate_file, b"go").unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !fx.app.current_status().unwrap_or("").starts_with("Copied:")
            && Instant::now() < deadline
        {
            fx.app.poll_clipboard();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(fx.app.current_status().unwrap_or("").starts_with("Copied:"));
        assert!(fallback_marker.exists());
    }

    #[test]
    fn btrfs_modal_key_flow() {
        use crate::fs::entry::{DeleteSafety, FileEntry, GhostKind};
        let dir = tempfile::tempdir().unwrap();
        let root = FileEntry::new_dir("root", 1, 1, GhostKind::None, DeleteSafety::UserData);
        let mut app = App::new(dir.path().to_path_buf(), root);
        app.imported = true;

        handle_key_event(&mut app, key(KeyCode::Char('b')));
        assert_eq!(app.active_view, ActiveView::BtrfsModal);
        handle_key_event(&mut app, key(KeyCode::Char('r')));
        assert_eq!(app.current_status(), Some("Refreshing Btrfs summary"));
        handle_key_event(&mut app, key(KeyCode::Char('x')));
        assert_eq!(app.active_view, ActiveView::BtrfsModal);
        handle_key_event(&mut app, key(KeyCode::Esc));
        assert_eq!(app.active_view, ActiveView::Filesystem);

        handle_key_event(&mut app, key(KeyCode::Char('B')));
        assert_eq!(app.active_view, ActiveView::BtrfsModal);
        handle_key_event(&mut app, key(KeyCode::Char('q')));
        assert_eq!(app.active_view, ActiveView::Filesystem);
    }
}

use crate::diff::{Delta, DiffReport};
use crate::fs::entry::{format_size, sanitize_control_chars, truncate_start_by_width};
use crate::fs::{ExportEnvelope, ScannedTree, ScannerOptions};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Paragraph, Row, Table},
    Frame,
};
use serde::{de, Deserialize, Deserializer, Serialize};
use std::path::{Path, PathBuf};

/// Maximum number of saved snapshots retained under `$XDG_STATE_HOME/ghostdu/snapshots/`.
pub const MAX_SAVED_SNAPSHOTS: usize = 10;

/// Saved files are still v2 exports. Put the lookup key first so that a
/// different root or scan policy never requires reading the recursive tree.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrowthHeader {
    root_path: PathBuf,
    options: ScannerOptions,
    excluded_store: Option<PathBuf>,
}

#[derive(Serialize)]
struct SavedSnapshot<'a> {
    growth: GrowthHeader,
    #[serde(flatten)]
    export: &'a ExportEnvelope,
}

fn excluded_store<'a>(root: &Path, store: &'a Path) -> Option<&'a Path> {
    store.starts_with(root).then_some(store)
}

pub fn write_saved_snapshot(
    writer: impl std::io::Write,
    export: &ExportEnvelope,
    options: &ScannerOptions,
    store: &Path,
) -> serde_json::Result<()> {
    let growth = GrowthHeader {
        root_path: export.root_path.clone(),
        options: options.clone(),
        excluded_store: excluded_store(&export.root_path, store).map(Path::to_owned),
    };
    serde_json::to_writer(writer, &SavedSnapshot { growth, export })
}

struct Lookup<'a> {
    target: &'a Path,
    options: &'a ScannerOptions,
    store: &'a Path,
    other_root: bool,
}

impl<'de> de::Visitor<'de> for &mut Lookup<'_> {
    type Value = ExportEnvelope;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a saved snapshot with growth metadata")
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        if map.next_key::<String>()?.as_deref() != Some("growth") {
            return Err(de::Error::custom("missing growth metadata"));
        }
        let header: GrowthHeader = map.next_value()?;
        if header.root_path != self.target {
            self.other_root = true;
            return Err(de::Error::custom("different scan root"));
        }
        let excluded = excluded_store(self.target, self.store);
        if header.options != *self.options || header.excluded_store.as_deref() != excluded {
            return Err(de::Error::custom("different scan settings or store"));
        }
        // Reuse the normal v2 tree and ancestry validation on the same open file.
        let export = ExportEnvelope::deserialize(de::value::MapAccessDeserializer::new(map))?;
        if export.root_path != self.target {
            return Err(de::Error::custom("header disagrees with tree root"));
        }
        Ok(export)
    }
}

pub fn read_baseline(
    reader: impl std::io::Read,
    target: &Path,
    options: &ScannerOptions,
    store: &Path,
) -> std::io::Result<Option<ScannedTree>> {
    let mut lookup = Lookup {
        target,
        options,
        store,
        other_root: false,
    };
    let mut de = serde_json::Deserializer::from_reader(reader);
    let result = de.deserialize_map(&mut lookup);
    // A successful map visit must consume the entire object. Only a known
    // unrelated root may short-circuit silently before reading the tree.
    if lookup.other_root {
        return Ok(None);
    }
    let export = result?;
    de.end()?;
    export.check_format_version()?;
    Ok(Some(ScannedTree {
        root_path: export.root_path,
        root: export.root,
    }))
}

/// Resolves the saved-snapshot directory from explicit `XDG_STATE_HOME` / `HOME` values.
pub fn snapshots_dir(state_home: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = state_home {
        if !dir.as_os_str().is_empty() {
            return Some(dir.join("ghostdu/snapshots"));
        }
    }
    home.filter(|h| !h.as_os_str().is_empty())
        .map(|h| h.join(".local/state/ghostdu/snapshots"))
}

pub fn default_snapshots_dir() -> Option<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    snapshots_dir(state.as_deref(), home.as_deref())
}

/// Parses a relative duration such as `30m`, `24h`, `7d`, or `4w` into seconds.
pub fn parse_duration_secs(spec: &str) -> Result<u64, String> {
    let trimmed = spec.trim();
    if !trimmed.is_ascii() || trimmed.len() < 2 {
        return Err(format!(
            "Invalid duration '{trimmed}' (expected e.g. 24h, 7d, 4w)"
        ));
    }
    let split = trimmed.len() - 1;
    let num: u64 = trimmed[..split]
        .parse()
        .map_err(|_| format!("Invalid duration number in '{trimmed}'"))?;
    if num == 0 {
        return Err("Duration must be greater than zero".to_string());
    }
    let mult = match &trimmed[split..] {
        "m" | "M" => 60u64,
        "h" | "H" => 3600u64,
        "d" | "D" => 86_400u64,
        "w" | "W" => 604_800u64,
        unit => {
            return Err(format!(
                "Unknown duration unit '{unit}' in '{trimmed}' (use m, h, d, or w)"
            ));
        }
    };
    num.checked_mul(mult)
        .ok_or_else(|| format!("Duration overflow in '{trimmed}'"))
}

pub fn snapshot_filename(epoch_secs: u64) -> String {
    format!("snapshot-{epoch_secs:012}.json")
}

pub fn parse_snapshot_epoch(file_name: &str) -> Option<u64> {
    let stem = file_name.strip_prefix("snapshot-")?.strip_suffix(".json")?;
    stem.parse().ok()
}

/// Pin the store across staging, publication, listing and retention.
pub fn open_store(dir: &Path, create: bool) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::MetadataExt;
    if !dir.is_absolute()
        || dir
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(std::io::Error::other("Invalid snapshot store path"));
    }
    let handle = crate::ops::trash::open_data_directory(dir, create)?;
    let m = handle.metadata()?;
    if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
        return Err(std::io::Error::other(
            "Unsafe snapshot store ownership or permissions",
        ));
    }
    Ok(handle)
}

// A concurrent save can prune a listed entry before its stat or unlink.
// Only disappearance is benign. Other errors must still reach the caller.
fn if_present<T>(result: std::io::Result<T>) -> std::io::Result<Option<T>> {
    match result {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        other => other.map(Some),
    }
}

/// Ignore unrelated names and special files. Enumeration failures invalidate retention.
pub fn list_snapshots_sorted(dir: &Path) -> std::io::Result<Vec<(u64, PathBuf)>> {
    let mut items = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(epoch) = name.to_str().and_then(parse_snapshot_epoch) {
            if name == std::ffi::OsStr::new(&snapshot_filename(epoch))
                && if_present(entry.file_type())?.is_some_and(|kind| kind.is_file())
            {
                items.push((epoch, entry.path()));
            }
        }
    }
    items.sort_by_key(|(epoch, _)| *epoch);
    Ok(items)
}

pub fn prune_old_snapshots(dir: &Path, keep: usize) -> std::io::Result<usize> {
    prune_listed_snapshots(list_snapshots_sorted(dir)?, keep)
}

fn prune_listed_snapshots(items: Vec<(u64, PathBuf)>, keep: usize) -> std::io::Result<usize> {
    let excess = items.len().saturating_sub(keep);
    if excess == 0 {
        return Ok(0);
    }
    // Keep the first save of this UTC week and the five preceding weeks.
    // Stable week boundaries prevent a daily timer from aging out its 4w
    // baseline. Fill the rest with the newest saves, reserving four slots.
    let week = |epoch: u64| (epoch / 86_400 + 3) / 7;
    let newest = week(items.last().unwrap().0);
    let weeks = keep.saturating_sub(4).min(6) as u64;
    let mut retained = std::collections::HashSet::new();
    let mut previous = None;
    for &(epoch, _) in &items {
        let bucket = week(epoch);
        if newest - bucket < weeks && previous != Some(bucket) {
            retained.insert(epoch);
            previous = Some(bucket);
        }
    }
    for &(epoch, _) in items.iter().rev() {
        if retained.len() == keep {
            break;
        }
        retained.insert(epoch);
    }
    let mut removed = 0;
    for (epoch, path) in items {
        if !retained.contains(&epoch) && if_present(std::fs::remove_file(path))?.is_some() {
            removed += 1;
        }
    }
    Ok(removed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    Added,
    Removed,
    Grew,
    Shrunk,
}

impl DiffKind {
    pub fn label(self) -> &'static str {
        match self {
            DiffKind::Added => "ADDED",
            DiffKind::Removed => "REMOVED",
            DiffKind::Grew => "GREW",
            DiffKind::Shrunk => "SHRUNK",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffFilter {
    All,
    Added,
    Removed,
    Grew,
    Shrunk,
}

impl DiffFilter {
    pub fn next(self) -> Self {
        match self {
            DiffFilter::All => DiffFilter::Added,
            DiffFilter::Added => DiffFilter::Removed,
            DiffFilter::Removed => DiffFilter::Grew,
            DiffFilter::Grew => DiffFilter::Shrunk,
            DiffFilter::Shrunk => DiffFilter::All,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DiffFilter::All => "All",
            DiffFilter::Added => "Added",
            DiffFilter::Removed => "Removed",
            DiffFilter::Grew => "Grew",
            DiffFilter::Shrunk => "Shrunk",
        }
    }

    fn matches(self, kind: DiffKind) -> bool {
        match self {
            DiffFilter::All => true,
            DiffFilter::Added => kind == DiffKind::Added,
            DiffFilter::Removed => kind == DiffKind::Removed,
            DiffFilter::Grew => kind == DiffKind::Grew,
            DiffFilter::Shrunk => kind == DiffKind::Shrunk,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffSort {
    AbsDeltaDesc,
    GrowthDesc,
    ShrinkDesc,
}

impl DiffSort {
    pub fn next(self) -> Self {
        match self {
            DiffSort::AbsDeltaDesc => DiffSort::GrowthDesc,
            DiffSort::GrowthDesc => DiffSort::ShrinkDesc,
            DiffSort::ShrinkDesc => DiffSort::AbsDeltaDesc,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DiffSort::AbsDeltaDesc => "|Delta| desc",
            DiffSort::GrowthDesc => "Growth desc",
            DiffSort::ShrinkDesc => "Shrink desc",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiffRow {
    pub kind: DiffKind,
    pub path: PathBuf,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub change: i128,
}

impl DiffRow {
    fn from_delta(kind: DiffKind, delta: &Delta) -> Self {
        Self {
            kind,
            path: delta.path.clone(),
            before_bytes: delta.before_bytes,
            after_bytes: delta.after_bytes,
            change: delta.change(),
        }
    }
}

/// Interactive state for `--diff-tui`.
#[derive(Debug, Clone)]
pub struct DiffTuiState {
    pub title: String,
    pub rows: Vec<DiffRow>,
    pub filter: DiffFilter,
    pub sort: DiffSort,
    pub cursor: usize,
    pub partial_warning: bool,
}

impl DiffTuiState {
    pub fn from_report(report: &DiffReport, title: String) -> Self {
        let mut rows = Vec::new();
        for d in &report.added {
            rows.push(DiffRow::from_delta(DiffKind::Added, d));
        }
        for d in &report.removed {
            rows.push(DiffRow::from_delta(DiffKind::Removed, d));
        }
        for d in &report.grown {
            rows.push(DiffRow::from_delta(DiffKind::Grew, d));
        }
        for d in &report.shrunk {
            rows.push(DiffRow::from_delta(DiffKind::Shrunk, d));
        }
        Self {
            title,
            rows,
            filter: DiffFilter::All,
            sort: DiffSort::AbsDeltaDesc,
            cursor: 0,
            partial_warning: report.before_incomplete || report.after_incomplete,
        }
    }

    pub fn visible_rows(&self) -> Vec<&DiffRow> {
        let mut out: Vec<&DiffRow> = self
            .rows
            .iter()
            .filter(|r| self.filter.matches(r.kind))
            .collect();
        match self.sort {
            DiffSort::AbsDeltaDesc => {
                out.sort_by_key(|r| (std::cmp::Reverse(r.change.unsigned_abs()), &r.path));
            }
            DiffSort::GrowthDesc => {
                out.sort_by_key(|r| (std::cmp::Reverse(r.change), &r.path));
            }
            DiffSort::ShrinkDesc => {
                out.sort_by_key(|r| (r.change, &r.path));
            }
        }
        out
    }

    /// Returns `true` when the caller should exit the diff TUI.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        let len = self.visible_rows().len();
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return true,
            KeyCode::Char('j') | KeyCode::Down => {
                if self.cursor + 1 < len {
                    self.cursor += 1;
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.cursor = self.cursor.saturating_sub(1);
            }
            KeyCode::Tab | KeyCode::Char('f') => {
                self.filter = self.filter.next();
                self.cursor = 0;
            }
            KeyCode::Char('s') => {
                self.sort = self.sort.next();
                self.cursor = 0;
            }
            _ => {}
        }
        false
    }
}

/// Renders the interactive `--diff-tui` view with `+`/`-` bars and partial warnings.
pub fn render_diff_tui(f: &mut Frame, state: &DiffTuiState) {
    let area = f.area();
    let header_len = if state.partial_warning { 4 } else { 3 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(header_len),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .split(area);

    let filter_label = format!("Filter: {}", state.filter.label());
    let sort_label = format!("Sort: {}", state.sort.label());
    let title_budget = (area.width as usize)
        .saturating_sub(filter_label.len() + sort_label.len() + 9)
        .max(8);
    let sanitized_title = sanitize_control_chars(&state.title);
    let title_display = truncate_start_by_width(&sanitized_title, title_budget);
    let mut header_lines = vec![Line::from(vec![
        Span::styled(
            format!(" {title_display} "),
            Style::default()
                .fg(Color::LightCyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("│ "),
        Span::styled(filter_label, Style::default().fg(Color::Yellow)),
        Span::raw(" │ "),
        Span::styled(sort_label, Style::default().fg(Color::Green)),
    ])];
    if state.partial_warning {
        header_lines.push(Line::from(Span::styled(
            " ⚠ Warning: at least one snapshot is partial (incomplete subtree).",
            Style::default()
                .fg(Color::LightYellow)
                .add_modifier(Modifier::BOLD),
        )));
    }
    f.render_widget(
        Paragraph::new(header_lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .title(" ghostdu Diff Viewer "),
        ),
        chunks[0],
    );

    let visible = state.visible_rows();
    if visible.is_empty() {
        f.render_widget(
            Paragraph::new("No matching changes for the current filter.").block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded),
            ),
            chunks[1],
        );
    } else {
        let max_abs = visible
            .iter()
            .map(|r| r.change.unsigned_abs())
            .max()
            .unwrap_or(1)
            .max(1);
        let max_path = (area.width as usize).saturating_sub(42).max(12);
        let page = (chunks[1].height as usize).saturating_sub(3).max(1);
        let rows: Vec<Row> = visible
            .iter()
            .enumerate()
            .skip((state.cursor + 1).saturating_sub(page))
            .take(page)
            .map(|(idx, row)| {
                let sign = if row.change >= 0 { '+' } else { '-' };
                let bar_ch = if row.change >= 0 { '█' } else { '▓' };
                let color = if row.change >= 0 {
                    Color::LightRed
                } else {
                    Color::LightGreen
                };
                let bar_len = ((row.change.unsigned_abs() * 10) / max_abs).clamp(1, 10) as usize;
                let bar = bar_ch.to_string().repeat(bar_len);
                let delta_str = format!("{sign}{}", format_size(row.change.unsigned_abs() as u64));
                let path_lossy = row.path.to_string_lossy();
                let sanitized = sanitize_control_chars(&path_lossy);
                let marker = if idx == state.cursor { "▶" } else { " " };
                let style = if idx == state.cursor {
                    Style::default()
                        .bg(Color::DarkGray)
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                Row::new(vec![
                    Line::from(format!("{marker} {}", row.kind.label())),
                    Line::from(Span::styled(delta_str, Style::default().fg(color))),
                    Line::from(Span::styled(bar, Style::default().fg(color))),
                    Line::from(truncate_start_by_width(&sanitized, max_path)),
                ])
                .style(style)
            })
            .collect();
        let table = Table::new(
            rows,
            [
                Constraint::Length(10),
                Constraint::Length(11),
                Constraint::Length(11),
                Constraint::Min(12),
            ],
        )
        .header(
            Row::new(vec!["Kind", "Delta", "Bar", "Path"]).style(
                Style::default()
                    .fg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded),
        );
        f.render_widget(table, chunks[1]);
    }

    f.render_widget(
        Paragraph::new(" Top 10 per category │ j/k: move │ Tab/f: filter │ s: sort │ q/Esc: quit")
            .style(Style::default().fg(Color::DarkGray)),
        chunks[2],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;
    use ratatui::{backend::TestBackend, Terminal};

    fn draw(state: &DiffTuiState, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| render_diff_tui(f, state)).unwrap();
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..height {
            for x in 0..width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn durations_paths_retention_and_baseline_lookup() {
        assert_eq!(parse_duration_secs("30m").unwrap(), 1800);
        assert_eq!(parse_duration_secs("24h").unwrap(), 86_400);
        assert_eq!(parse_duration_secs("7d").unwrap(), 7 * 86_400);
        assert_eq!(parse_duration_secs("2w").unwrap(), 14 * 86_400);
        for bad in ["7日", "", "7", "0d", "xd", "7y", "999999999999999999w"] {
            assert!(parse_duration_secs(bad).is_err(), "expected err for {bad}");
        }

        assert_eq!(
            snapshots_dir(Some(Path::new("/state")), Some(Path::new("/home"))),
            Some(PathBuf::from("/state/ghostdu/snapshots"))
        );
        assert_eq!(
            snapshots_dir(None, Some(Path::new("/home/u"))),
            Some(PathBuf::from("/home/u/.local/state/ghostdu/snapshots"))
        );
        assert_eq!(snapshots_dir(Some(Path::new("")), None), None);
        let _ = default_snapshots_dir();

        let dir = tempfile::tempdir().unwrap();
        assert!(open_store(Path::new("relative"), false).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        assert!(open_store(&link, false).is_err());
        let unsafe_dir = dir.path().join("unsafe");
        std::fs::create_dir(&unsafe_dir).unwrap();
        std::fs::set_permissions(
            &unsafe_dir,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o777),
        )
        .unwrap();
        assert!(open_store(&unsafe_dir, false).is_err());
        std::os::unix::fs::symlink(&link, dir.path().join(snapshot_filename(500))).unwrap();
        assert!(list_snapshots_sorted(&dir.path().join("missing")).is_err());

        for t in [100u64, 200, 300, 400] {
            std::fs::write(dir.path().join(snapshot_filename(t)), "{}").unwrap();
        }
        std::fs::write(dir.path().join("unrelated.json"), "{}").unwrap();
        assert_eq!(prune_old_snapshots(dir.path(), 2).unwrap(), 2);
        let remaining = list_snapshots_sorted(dir.path()).unwrap();
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0].0, 300);
        assert_eq!(remaining[1].0, 400);
    }

    #[test]
    fn overlapping_retention_counts_only_own_removals_and_preserves_real_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = |time| dir.path().join(snapshot_filename(time));
        for time in [100, 200, 300] {
            std::fs::write(path(time), "{}").unwrap();
        }
        // Both saves listed the files before either started pruning.
        let listed = list_snapshots_sorted(dir.path()).unwrap();
        assert_eq!(prune_listed_snapshots(listed.clone(), 2).unwrap(), 1);
        assert_eq!(prune_listed_snapshots(listed.clone(), 1).unwrap(), 1);
        assert_eq!(prune_listed_snapshots(listed.clone(), 1).unwrap(), 0);
        assert!(path(300).is_file());
        std::fs::create_dir(path(100)).unwrap();
        assert!(prune_listed_snapshots(listed, 1).is_err());
        assert!(path(100).is_dir());
    }

    #[test]
    fn growth_retention_preserves_recent_and_weekly_history_under_one_cap() {
        let dir = tempfile::tempdir().unwrap();
        let day = 86_400;
        for n in 0..70 {
            let now = n * day;
            std::fs::write(dir.path().join(snapshot_filename(now)), "{}").unwrap();
            prune_old_snapshots(dir.path(), MAX_SAVED_SNAPSHOTS).unwrap();
            let rows = list_snapshots_sorted(dir.path()).unwrap();
            assert_eq!(rows.len(), (n as usize + 1).min(MAX_SAVED_SNAPSHOTS));
            assert_eq!(rows.last().unwrap().0, now);
            for days in [1, 7, 14, 28] {
                if n >= days {
                    assert!(
                        rows.iter()
                            .any(|(epoch, _)| (days * day..(days + 7) * day)
                                .contains(&(now - epoch))),
                        "day {n}, duration {days}d"
                    );
                }
            }
        }
    }

    #[test]
    fn diff_tui_filters_sorts_renders_and_handles_keys() {
        let report = DiffReport {
            added: vec![Delta {
                path: PathBuf::from("/tmp/add\u{1b}[31m.bin"),
                before_bytes: 0,
                after_bytes: 4096,
            }],
            removed: vec![Delta {
                path: PathBuf::from("/tmp/rm.bin"),
                before_bytes: 8192,
                after_bytes: 0,
            }],
            grown: vec![Delta {
                path: PathBuf::from("/tmp/grow.bin"),
                before_bytes: 1024,
                after_bytes: 3072,
            }],
            shrunk: vec![Delta {
                path: PathBuf::from("/tmp/shrink.bin"),
                before_bytes: 4096,
                after_bytes: 2048,
            }],
            before_incomplete: true,
            after_incomplete: false,
            ..Default::default()
        };
        let mut state = DiffTuiState::from_report(&report, "before vs after".to_string());
        let out = draw(&state, 80, 20);
        assert!(out.contains("ghostdu Diff Viewer"));
        assert!(out.contains("partial"));
        assert!(out.contains("REMOVED"));
        assert!(!out.contains('\u{1b}'));

        assert!(!state.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE)));
        assert_eq!(state.cursor, 1);
        assert!(!state.handle_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE)));
        assert_eq!(state.cursor, 0);

        // Cycle through all filters and sorts.
        for expected in [
            DiffFilter::Added,
            DiffFilter::Removed,
            DiffFilter::Grew,
            DiffFilter::Shrunk,
            DiffFilter::All,
        ] {
            state.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
            assert_eq!(state.filter, expected);
            assert!(!draw(&state, 80, 20).contains("No matching"));
        }
        for expected in [
            DiffSort::GrowthDesc,
            DiffSort::ShrinkDesc,
            DiffSort::AbsDeltaDesc,
        ] {
            state.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE));
            assert_eq!(state.sort, expected);
            assert!(!state.sort.label().is_empty());
            let _ = state.visible_rows();
        }
        assert!(state.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)));

        // Empty filter view with long title keeps Filter/Sort visible at 80 cols.
        let empty = DiffTuiState::from_report(
            &DiffReport::default(),
            "/very/long/path/before-snapshot.json -> /very/long/path/after-snapshot.json"
                .to_string(),
        );
        let empty_out = draw(&empty, 80, 12);
        assert!(empty_out.contains("No matching changes"));
        assert!(empty_out.contains("Filter: All"));
        assert!(empty_out.contains("Sort: |Delta| desc"));
    }
}

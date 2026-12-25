use crate::diff::{Delta, DiffReport};
use crate::fs::entry::{format_size, sanitize_control_chars, truncate_start_by_width};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Paragraph, Row, Table},
    Frame,
};
use std::path::{Path, PathBuf};

/// Maximum number of saved snapshots retained under `$XDG_STATE_HOME/ghostdu/snapshots/`.
pub const MAX_SAVED_SNAPSHOTS: usize = 10;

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
    if trimmed.len() < 2 {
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

/// Lists saved `snapshot-<epoch>.json` files sorted oldest-first.
pub fn list_snapshots_sorted(dir: &Path) -> Vec<(u64, PathBuf)> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut items: Vec<(u64, PathBuf)> = rd
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let epoch = parse_snapshot_epoch(name.to_str()?)?;
            Some((epoch, entry.path()))
        })
        .collect();
    items.sort_by_key(|(epoch, _)| *epoch);
    items
}

/// Removes oldest saved snapshots so at most `keep` remain. Returns removed count.
pub fn prune_old_snapshots(dir: &Path, keep: usize) -> usize {
    let items = list_snapshots_sorted(dir);
    let excess = items.len().saturating_sub(keep);
    let mut removed = 0usize;
    for (_, path) in items.into_iter().take(excess) {
        if std::fs::remove_file(path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Finds the newest saved snapshot at least `min_age_secs` old relative to `now_secs`.
pub fn find_baseline_snapshot(
    dir: &Path,
    now_secs: u64,
    min_age_secs: u64,
) -> Result<(u64, PathBuf), String> {
    let items = list_snapshots_sorted(dir);
    if items.is_empty() {
        return Err(format!(
            "No saved snapshots found in {} (run --snapshot-save first)",
            dir.display()
        ));
    }
    let cutoff = now_secs.saturating_sub(min_age_secs);
    items
        .into_iter()
        .rev()
        .find(|(epoch, _)| *epoch <= cutoff)
        .ok_or_else(|| {
            format!(
                "No saved snapshot old enough in {} (need age >= {min_age_secs}s)",
                dir.display()
            )
        })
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
        let rows: Vec<Row> = visible
            .iter()
            .enumerate()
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
        Paragraph::new(" j/k: move │ Tab/f: filter │ s: sort │ q/Esc: quit")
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
        for bad in ["", "7", "0d", "xd", "7y", "999999999999999999w"] {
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
        assert!(find_baseline_snapshot(dir.path(), 1000, 100).is_err());
        assert!(list_snapshots_sorted(&dir.path().join("missing")).is_empty());

        for t in [100u64, 200, 300, 400] {
            std::fs::write(dir.path().join(snapshot_filename(t)), "{}").unwrap();
        }
        std::fs::write(dir.path().join("unrelated.json"), "{}").unwrap();
        assert_eq!(prune_old_snapshots(dir.path(), 2), 2);
        let remaining = list_snapshots_sorted(dir.path());
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0].0, 300);
        assert_eq!(remaining[1].0, 400);

        let (picked, _) = find_baseline_snapshot(dir.path(), 500, 150).unwrap();
        assert_eq!(picked, 300);
        assert!(find_baseline_snapshot(dir.path(), 350, 200).is_err());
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

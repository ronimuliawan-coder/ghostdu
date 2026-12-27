use crate::fs::entry::{format_count, format_size, sanitize_control_chars};
use crate::ui::app::{ActiveView, App};
use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Paragraph},
    Frame,
};

mod chrome;
mod filesystem;
mod ghost;
mod lists;
mod modals;

#[cfg(test)]
mod render_sweep_tests;
fn truncate_path(path: &str, max_len: usize) -> String {
    crate::fs::entry::truncate_start_by_width(path, max_len)
}

fn append_if_fits<'a>(
    line_spans: &mut Vec<Span<'a>>,
    new_spans: Vec<Span<'a>>,
    max_width: usize,
) -> bool {
    let mut candidate = line_spans.clone();
    candidate.extend(new_spans.clone());
    if Line::from(candidate).width() <= max_width {
        line_spans.extend(new_spans);
        true
    } else {
        false
    }
}

pub fn centered_rect(width: u16, height: u16, r: Rect) -> Rect {
    let popup_width = width.min(r.width.saturating_sub(2));
    let popup_height = height.min(r.height.saturating_sub(2));

    Rect {
        x: r.x + (r.width.saturating_sub(popup_width)) / 2,
        y: r.y + (r.height.saturating_sub(popup_height)) / 2,
        width: popup_width,
        height: popup_height,
    }
}

/// Live scan-progress screen, drawn every poll tick while the scan thread
/// runs. A named function (rather than an inline draw closure) so every line
/// maps normally under line coverage.
pub fn render_scan_progress(
    f: &mut Frame,
    spinner: &str,
    progress: &crate::fs::scanner::ScanProgress,
    elapsed_secs: f32,
) {
    let size = f.area();
    let area = centered_rect(60, 10, size);
    // Path budget follows the actual panel: a fixed 44 overflows narrow
    // terminals. The files line wraps harmlessly, so it stays as is.
    let path_budget = (area.width as usize).saturating_sub(16).max(10);

    let files_str = format_count(progress.files_scanned as usize);
    let bytes_str = format_size(progress.bytes_scanned);
    let path_lossy = progress.current_path.to_string_lossy();
    let path_str = sanitize_control_chars(&path_lossy);

    let lines = vec![
        Line::from(vec![
            Span::styled(
                format!("{spinner} "),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                if progress.is_retrying {
                    "Retrying canonical scan (alias detected)..."
                } else {
                    "Analyzing disk usage & ghost files..."
                },
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("Files Scanned: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                files_str,
                Style::default()
                    .fg(Color::LightGreen)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled("Total Size: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                bytes_str,
                Style::default()
                    .fg(Color::LightCyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("   "),
            Span::styled(
                format!("({elapsed_secs:.1}s)"),
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("Scanning: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                truncate_path(&path_str, path_budget),
                Style::default().fg(Color::Yellow),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Press 'q' or Ctrl+C to cancel",
            Style::default().fg(Color::DarkGray),
        )),
    ];

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::LightCyan))
        .title(" 👻 ghostdu Scanner ");

    f.render_widget(
        Paragraph::new(lines)
            .block(block)
            .alignment(Alignment::Left),
        area,
    );
}

pub fn render_ui(f: &mut Frame, app: &App) {
    // Never reuse hit targets from a previous frame after a resize or view change.
    app.last_table_rect.set(Rect::default());
    let size = f.area();
    if size.width < 10 || size.height < 3 {
        f.render_widget(Paragraph::new("Terminal too small"), size);
        return;
    }

    let footer_len = if size.height >= 5 { 1 } else { 0 };
    // Snapshot warning takes its own header line when present.
    let snapshot_extra: u16 = u16::from(app.has_snapshot_volumes());
    let header_len = if size.height >= 22 {
        5 + snapshot_extra // 3 lines of content + 2 border rows
    } else if size.height >= 16 {
        4 // 2 lines of content + 2 border rows
    } else if size.height >= 10 {
        3 // 1 line of content + 2 border rows
    } else if size.height >= 5 {
        1 // 1 line raw text, no border
    } else {
        0
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(header_len),
            Constraint::Min(2),
            Constraint::Length(footer_len),
        ])
        .split(size);

    if header_len > 0 {
        chrome::render_header(f, app, chunks[0], header_len);
    }

    match app.active_view {
        ActiveView::Filesystem => filesystem::render_filesystem_view(f, app, chunks[1]),
        ActiveView::GhostInspector => ghost::render_ghost_inspector(f, app, chunks[1]),
        ActiveView::TopFiles => lists::render_top_files(f, app, chunks[1]),
        ActiveView::Janitor => lists::render_janitor(f, app, chunks[1]),
        ActiveView::ConfirmModal => {
            // Render underlying view then overlay modal
            if app.previous_view == ActiveView::GhostInspector {
                ghost::render_ghost_inspector(f, app, chunks[1]);
            } else if app.previous_view == ActiveView::TopFiles {
                lists::render_top_files(f, app, chunks[1]);
            } else if app.previous_view == ActiveView::Janitor {
                lists::render_janitor(f, app, chunks[1]);
            } else {
                filesystem::render_filesystem_view(f, app, chunks[1]);
            }
            modals::render_confirm_modal(f, app, size);
        }
        ActiveView::HelpModal => {
            filesystem::render_filesystem_view(f, app, chunks[1]);
            modals::render_help_modal(f, size);
        }
        ActiveView::ItemInfoModal => {
            filesystem::render_filesystem_view(f, app, chunks[1]);
            modals::render_item_info_modal(f, app, size);
        }
        ActiveView::BtrfsModal => {
            filesystem::render_filesystem_view(f, app, chunks[1]);
            modals::render_btrfs_modal(f, app, size);
        }
        ActiveView::TypesModal => {
            filesystem::render_filesystem_view(f, app, chunks[1]);
            modals::render_types_modal(f, app, size);
        }
        ActiveView::TrashModal => {
            filesystem::render_filesystem_view(f, app, chunks[1]);
            modals::render_trash_modal(f, app, size);
        }
        ActiveView::DupesModal => {
            filesystem::render_filesystem_view(f, app, chunks[1]);
            modals::render_dupes_modal(f, app, size);
        }
    }

    if footer_len > 0 {
        chrome::render_footer(f, app, chunks[2]);
    }
}

fn compute_scroll_window(
    cursor: usize,
    current_offset: usize,
    viewport_height: usize,
    total_items: usize,
) -> usize {
    if total_items == 0 || viewport_height == 0 {
        return 0;
    }
    let mut offset = current_offset;
    if cursor < offset {
        offset = cursor;
    } else if cursor >= offset + viewport_height {
        offset = cursor + 1 - viewport_height;
    }
    if offset > total_items.saturating_sub(viewport_height) {
        offset = total_items.saturating_sub(viewport_height);
    }
    offset
}

use crate::fs::entry::{format_size, sanitize_control_chars};
use crate::ui::app::App;
use ratatui::{
    layout::{Constraint, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, BorderType, Borders, Row, Table},
    Frame,
};

use super::{compute_scroll_window, truncate_path};
pub(super) fn render_top_files(f: &mut Frame, app: &App, area: Rect) {
    let header = Row::new(vec!["Rank", "Size", "Safety", "Path"]);
    let path_budget = area.width.saturating_sub(28) as usize;
    let rows: Vec<Row> = app
        .top_files
        .iter()
        .enumerate()
        .map(|(index, top)| {
            let size = if app.apparent_size {
                format_size(top.size)
            } else {
                format_size(top.disk_usage)
            };
            Row::new(vec![
                format!("{:>4}", index + 1),
                size,
                top.safety.badge().to_string(),
                truncate_path(
                    &sanitize_control_chars(&top.path.to_string_lossy()),
                    path_budget.max(8),
                ),
            ])
        })
        .collect();
    let widths = [
        Constraint::Length(6),
        Constraint::Length(12),
        Constraint::Length(9),
        Constraint::Min(10),
    ];
    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::LightCyan))
                .title(
                    " 🏆 Top 50 Largest Files (Enter: jump │ t: trash │ d: delete │ Esc: back) ",
                ),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");
    let mut state = ratatui::widgets::TableState::default();
    state.select(Some(app.top_cursor));
    f.render_stateful_widget(table, area, &mut state);
}

pub(super) fn render_janitor(f: &mut Frame, app: &App, area: Rect) {
    let scope_label = match app.janitor_scope {
        crate::ui::app::JanitorScope::Current => "current folder",
        crate::ui::app::JanitorScope::Global => "whole scan",
    };
    let title = format!(
        " 🧹 System Janitor — {} (Tab: scope │ Space: toggle │ Enter: trash │ d: delete) — selected {} ",
        scope_label,
        format_size(app.janitor_selected_bytes),
    );
    // Viewport window around the cursor; only visible rows are constructed,
    // so large scans cost O(page) per redraw instead of O(tree).
    let page = area.height.saturating_sub(5).max(1) as usize;
    let total = app.janitor_row_count();
    let start = compute_scroll_window(app.janitor_cursor, app.janitor_offset.get(), page, total);
    app.janitor_offset.set(start);
    let mut rows: Vec<Row> = Vec::new();
    // Start at the indexed category containing the window; stop once filled.
    let offsets = app.janitor_offsets();
    let first_cat = offsets
        .partition_point(|&index| index <= start)
        .saturating_sub(1);
    // Rows before the window are skipped by index, never constructed. `flat`
    // resumes at `start` so the push macro stays correct.
    let mut flat = start;
    let mut skip_items = start - offsets.get(first_cat).copied().unwrap_or(0);
    let show_first_header = skip_items == 0;
    skip_items = skip_items.saturating_sub(1); // The hidden header row.
                                               // Windowed push: only visible rows are constructed (O(page) per redraw).
    macro_rules! push_row {
        ($row:expr) => {
            if flat >= start && rows.len() < page {
                rows.push($row);
            }
            flat += 1;
        };
    }
    for (cat_idx, cat) in app.janitor_cats.iter().enumerate().skip(first_cat) {
        if rows.len() >= page {
            break;
        }
        let marker = if cat.items.is_empty() {
            "  "
        } else if cat.expanded {
            "▾ "
        } else {
            "▸ "
        };
        // The first category may start mid-items; its header is already above.
        let header_visible = cat_idx > first_cat || show_first_header;
        if header_visible {
            push_row!(Row::new(vec![
                "".to_string(),
                format!("{marker}{}", cat.title),
                if cat.items.is_empty() {
                    "—".to_string()
                } else {
                    format_size(cat.total)
                },
            ]));
        }
        if cat.expanded {
            let skip = if cat_idx == first_cat { skip_items } else { 0 };
            for item in cat.items.iter().skip(skip) {
                if rows.len() >= page {
                    break;
                }
                let checkbox = if item.selected { "[x]" } else { "[ ]" };
                push_row!(Row::new(vec![
                    checkbox.to_string(),
                    format!("    {}", sanitize_control_chars(&item.display)),
                    format_size(item.size),
                ]));
            }
        }
    }
    if total == 0 {
        rows.push(Row::new(vec![
            "".to_string(),
            "No cleanable items in scope".to_string(),
            "".to_string(),
        ]));
    }
    let widths = [
        Constraint::Length(5),
        Constraint::Min(10),
        Constraint::Length(12),
    ];
    let table = Table::new(rows, widths)
        .header(Row::new(vec!["Sel", "Category / Folder", "Size"]))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::LightCyan))
                .title(title),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");
    let mut state = ratatui::widgets::TableState::default();
    state.select(Some(app.janitor_cursor.saturating_sub(start)));
    f.render_stateful_widget(table, area, &mut state);
}

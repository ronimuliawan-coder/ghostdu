use crate::fs::entry::{format_size, sanitize_control_chars};
use crate::ui::app::App;
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, BorderType, Borders, Paragraph, Row, Scrollbar, ScrollbarOrientation,
        ScrollbarState, Table, Tabs,
    },
    Frame,
};

use super::compute_scroll_window;
pub(super) fn render_ghost_inspector(f: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Sub tabs
            Constraint::Min(5),    // Table / list
            Constraint::Length(3), // Summary bar
        ])
        .split(area);

    let tab_titles = vec![
        Line::from(vec![
            Span::raw("1. "),
            Span::styled("Docker", Style::default().add_modifier(Modifier::BOLD)),
        ]),
        Line::from(vec![
            Span::raw("2. "),
            Span::styled(
                "Deleted-Open",
                Style::default().add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::raw("3. "),
            Span::styled("System Hogs", Style::default().add_modifier(Modifier::BOLD)),
        ]),
    ];

    let tabs = Tabs::new(tab_titles)
        .select(app.ghost_tab_index)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::DarkGray))
                .title(" Ghost & System Storage Inspector (Tab / 1 / 2 / 3) "),
        )
        .highlight_style(
            Style::default()
                .fg(Color::LightCyan)
                .add_modifier(Modifier::BOLD),
        );

    f.render_widget(tabs, chunks[0]);

    if app.ghost_tab_index == 0 {
        // Tab 1: Docker Storage
        render_docker_tab(f, app, chunks[1]);
        render_docker_summary(f, app, chunks[2]);
    } else if app.ghost_tab_index == 1 {
        // Tab 2: Deleted Open Files
        render_deleted_open_tab(f, app, chunks[1]);
        render_deleted_open_summary(f, app, chunks[2]);
    } else {
        // Tab 3: Linux-native hidden hogs (read-only)
        render_hogs_tab(f, app, chunks[1]);
        render_hogs_summary(f, app, chunks[2]);
    }
}

fn render_docker_tab(f: &mut Frame, app: &App, area: Rect) {
    if !app.docker_info.is_available {
        let err_msg = sanitize_control_chars(
            app.docker_info
                .error_message
                .as_deref()
                .unwrap_or("Docker daemon is not reachable at /var/run/docker.sock"),
        );
        let p = Paragraph::new(vec![
            Line::from(Span::styled(
                "Docker Daemon Unavailable",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(err_msg, Style::default().fg(Color::DarkGray))),
            Line::from(""),
            Line::from(Span::styled(
                "Make sure Docker service is started: `systemctl start docker`",
                Style::default().fg(Color::Gray),
            )),
        ])
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded),
        );
        f.render_widget(p, area);
        return;
    }

    let total_items = app.docker_info.items.len();
    let viewport_height = area.height.saturating_sub(3).max(1) as usize;
    let scroll_offset = compute_scroll_window(
        app.ghost_cursor_index,
        app.ghost_docker_scroll_offset.get(),
        viewport_height,
        total_items,
    );
    app.ghost_docker_scroll_offset.set(scroll_offset);

    let rows: Vec<Row> = app
        .docker_info
        .items
        .iter()
        .enumerate()
        .skip(scroll_offset)
        .take(viewport_height)
        .map(|(idx, item)| {
            let is_cursor = idx == app.ghost_cursor_index;
            let cursor = if is_cursor { "▶ " } else { "  " };

            let cat_style = match item.category {
                "Image" => Style::default().fg(Color::LightCyan),
                "Container" => Style::default().fg(Color::LightGreen),
                "Volume" => Style::default().fg(Color::LightYellow),
                "BuildCache" => Style::default().fg(Color::LightMagenta),
                _ => Style::default().fg(Color::White),
            };

            let recl_span = if item.is_reclaimable {
                Span::styled(
                    "✔ RECLAIMABLE",
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled("IN USE", Style::default().fg(Color::DarkGray))
            };

            let row_style = if is_cursor {
                Style::default().bg(Color::Rgb(30, 35, 45))
            } else {
                Style::default()
            };

            Row::new(vec![
                Line::from(vec![
                    Span::raw(cursor),
                    Span::styled(item.category, cat_style),
                ]),
                Line::from(Span::styled(
                    sanitize_control_chars(&item.id_or_name),
                    Style::default().fg(Color::White),
                )),
                Line::from(Span::styled(
                    format_size(item.size),
                    Style::default().fg(Color::Cyan),
                )),
                Line::from(recl_span),
                Line::from(Span::styled(
                    sanitize_control_chars(&item.details),
                    Style::default().fg(Color::Gray),
                )),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(16),
        Constraint::Percentage(30),
        Constraint::Length(14),
        Constraint::Length(16),
        Constraint::Percentage(40),
    ];

    let header = Row::new(vec!["Category", "ID / Name", "Size", "Status", "Details"]).style(
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );

    let scroll_indicator = if total_items > viewport_height {
        format!(" [{}/{}] ↕ ", app.ghost_cursor_index + 1, total_items)
    } else if total_items > 0 {
        format!(" [{}/{}] ", app.ghost_cursor_index + 1, total_items)
    } else {
        String::new()
    };

    let table = Table::new(rows, widths).header(header).block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .title(Line::from(vec![
                Span::styled(
                    " Docker Artifacts & Volumes",
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(scroll_indicator, Style::default().fg(Color::LightYellow)),
            ])),
    );

    f.render_widget(table, area);

    if total_items > viewport_height {
        let mut scrollbar_state = ScrollbarState::new(total_items).position(app.ghost_cursor_index);
        f.render_stateful_widget(
            Scrollbar::default()
                .orientation(ScrollbarOrientation::VerticalRight)
                .begin_symbol(Some("▲"))
                .end_symbol(Some("▼")),
            area,
            &mut scrollbar_state,
        );
    }
}

fn render_docker_summary(f: &mut Frame, app: &App, area: Rect) {
    let total_reclaimable = app.docker_info.total_reclaimable_size();
    let total_docker = app.docker_info.total_size();

    let line = Line::from(vec![
        Span::styled(
            format!(" Total Docker: {}", format_size(total_docker)),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" │ "),
        Span::styled(
            format!(
                "Reclaimable Ghost Space: {}",
                format_size(total_reclaimable)
            ),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" │ "),
        Span::styled(
            "[p] Prune Docker Ghosts",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" │ "),
        Span::styled("[r] Refresh Docker Data", Style::default().fg(Color::Cyan)),
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray));

    f.render_widget(Paragraph::new(line).block(block), area);
}

fn render_hogs_tab(f: &mut Frame, app: &App, area: Rect) {
    if app.hidden_hogs.is_empty() {
        let p = Paragraph::new(vec![
            Line::from(Span::styled(
                if app.hogs_rx.is_some() {
                    "Inspecting system hogs…"
                } else {
                    "No Linux hidden-hog data loaded yet."
                },
                Style::default().fg(Color::DarkGray),
            )),
            Line::from(Span::styled(
                "Press 'r' to inspect Podman, Pacman/AUR, systemd journal, and Flatpak.",
                Style::default().fg(Color::Gray),
            )),
        ])
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .title(" Linux Hidden Hogs (Read-Only) "),
        );
        f.render_widget(p, area);
        return;
    }

    let total_items = app.hidden_hogs.len();
    let viewport_height = area.height.saturating_sub(3).max(1) as usize;
    let scroll_offset = compute_scroll_window(
        app.ghost_cursor_index,
        app.ghost_hogs_scroll_offset.get(),
        viewport_height,
        total_items,
    );
    app.ghost_hogs_scroll_offset.set(scroll_offset);

    let rows: Vec<Row> = app
        .hidden_hogs
        .iter()
        .enumerate()
        .skip(scroll_offset)
        .take(viewport_height)
        .map(|(idx, item)| {
            let is_cursor = idx == app.ghost_cursor_index;
            let cursor = if is_cursor { "▶ " } else { "  " };
            let size_label = item
                .size_bytes
                .map(format_size)
                .unwrap_or_else(|| "—".to_string());
            let recl_label = item
                .reclaimable_bytes
                .map(format_size)
                .unwrap_or_else(|| "—".to_string());
            let row_style = if is_cursor {
                Style::default().bg(Color::Rgb(30, 35, 45))
            } else {
                Style::default()
            };
            Row::new(vec![
                Line::from(format!("{cursor}{}", item.source)),
                Line::from(Span::styled(
                    sanitize_control_chars(&item.status),
                    Style::default().fg(Color::Yellow),
                )),
                Line::from(Span::styled(size_label, Style::default().fg(Color::Cyan))),
                Line::from(Span::styled(recl_label, Style::default().fg(Color::Green))),
                Line::from(Span::styled(
                    sanitize_control_chars(&item.details),
                    Style::default().fg(Color::Gray),
                )),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(16),
        Constraint::Length(14),
        Constraint::Length(12),
        Constraint::Length(12),
        Constraint::Percentage(45),
    ];
    let header = Row::new(vec!["Source", "Status", "Size", "Reclaimable", "Details"]).style(
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );
    let table = Table::new(rows, widths).header(header).block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .title(" Linux Hidden Hogs (Read-Only) "),
    );
    f.render_widget(table, area);
}

fn render_hogs_summary(f: &mut Frame, app: &App, area: Rect) {
    let total_size = app
        .hidden_hogs
        .iter()
        .filter_map(|e| e.size_bytes)
        .fold(0u64, u64::saturating_add);
    let total_recl = app
        .hidden_hogs
        .iter()
        .filter_map(|e| e.reclaimable_bytes)
        .fold(0u64, u64::saturating_add);
    let line = Line::from(vec![
        Span::styled(
            format!(" Total: {}", format_size(total_size)),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" │ "),
        Span::styled(
            format!("Est. Reclaimable: {}", format_size(total_recl)),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" │ "),
        Span::styled(
            "Read-only — no sudo / no auto-prune",
            Style::default().fg(Color::DarkGray),
        ),
    ]);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray));
    f.render_widget(Paragraph::new(line).block(block), area);
}

fn render_deleted_open_tab(f: &mut Frame, app: &App, area: Rect) {
    if app.deleted_open_files.is_empty() {
        let p = Paragraph::new(vec![
            Line::from(Span::styled("No unlinked open files detected holding significant disk space.", Style::default().fg(Color::Green))),
            Line::from(""),
            Line::from(Span::styled("When processes delete open files on disk, they stay in /proc/*/fd holding disk space invisibly.", Style::default().fg(Color::DarkGray))),
            Line::from(Span::styled("Any such hidden ghost files will be displayed right here with their PID and process name.", Style::default().fg(Color::DarkGray))),
        ])
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded).title(" Open Unlinked Files "));
        f.render_widget(p, area);
        return;
    }

    let total_items = app.deleted_open_files.len();
    let viewport_height = area.height.saturating_sub(3).max(1) as usize;
    let scroll_offset = compute_scroll_window(
        app.ghost_cursor_index,
        app.ghost_deleted_scroll_offset.get(),
        viewport_height,
        total_items,
    );
    app.ghost_deleted_scroll_offset.set(scroll_offset);

    let rows: Vec<Row> = app
        .deleted_open_files
        .iter()
        .enumerate()
        .skip(scroll_offset)
        .take(viewport_height)
        .map(|(idx, item)| {
            let is_cursor = idx == app.ghost_cursor_index;
            let cursor = if is_cursor { "▶ " } else { "  " };

            let row_style = if is_cursor {
                Style::default().bg(Color::Rgb(30, 35, 45))
            } else {
                Style::default()
            };

            Row::new(vec![
                Line::from(format!("{}{}", cursor, item.pid)),
                Line::from(Span::styled(
                    sanitize_control_chars(&item.process_name),
                    Style::default().fg(Color::LightYellow),
                )),
                Line::from(Span::styled(
                    format_size(item.size),
                    Style::default()
                        .fg(Color::LightRed)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(
                    sanitize_control_chars(&item.original_path),
                    Style::default().fg(Color::White),
                )),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(10),
        Constraint::Length(20),
        Constraint::Length(14),
        Constraint::Percentage(60),
    ];

    let header = Row::new(vec![
        "PID",
        "Process",
        "Held Size",
        "Original File Path (deleted)",
    ])
    .style(
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );

    // The empty table returns early above, so at least one row always exists.
    let scroll_indicator = if total_items > viewport_height {
        format!(" [{}/{}] ↕ ", app.ghost_cursor_index + 1, total_items)
    } else {
        format!(" [{}/{}] ", app.ghost_cursor_index + 1, total_items)
    };

    let table = Table::new(rows, widths).header(header).block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .title(Line::from(vec![
                Span::styled(
                    " Open Unlinked Files Holding Space",
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(scroll_indicator, Style::default().fg(Color::LightYellow)),
            ])),
    );

    f.render_widget(table, area);

    if total_items > viewport_height {
        let mut scrollbar_state = ScrollbarState::new(total_items).position(app.ghost_cursor_index);
        f.render_stateful_widget(
            Scrollbar::default()
                .orientation(ScrollbarOrientation::VerticalRight)
                .begin_symbol(Some("▲"))
                .end_symbol(Some("▼")),
            area,
            &mut scrollbar_state,
        );
    }
}

fn render_deleted_open_summary(f: &mut Frame, app: &App, area: Rect) {
    let total_held = crate::ghost::total_held_bytes(&app.deleted_open_files);

    let line = Line::from(vec![
        Span::styled(
            format!(" Total Ghost Space Held: {}", format_size(total_held)),
            Style::default()
                .fg(Color::LightRed)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" │ "),
        Span::styled(
            format!("Ghost Files: {}", app.deleted_open_files.len()),
            Style::default().fg(Color::White),
        ),
        Span::raw(" │ "),
        Span::styled(
            "To reclaim: restart or stop the corresponding process",
            Style::default().fg(Color::DarkGray),
        ),
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray));

    f.render_widget(Paragraph::new(line).block(block), area);
}

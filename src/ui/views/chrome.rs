use crate::fs::entry::{format_count, format_size, sanitize_control_chars};
use crate::ui::app::{ActiveView, App, ConfirmAction, GhostFilterMode};
use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Paragraph},
    Frame,
};

use super::{append_if_fits, truncate_path};
pub(super) fn render_header(f: &mut Frame, app: &App, area: Rect, header_len: u16) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let current_dir = app.current_dir_entry();
    let current_path_buf = app.current_path();
    let current_path_lossy = current_path_buf.to_string_lossy();
    let current_path = sanitize_control_chars(&current_path_lossy);
    let count_str = format_count(current_dir.items_count);

    let (sel_count, sel_size) = app.selection_summary();
    let selection_span = if sel_count > 0 {
        Span::styled(
            format!(" [★ {} sel: {}]", sel_count, format_size(sel_size)),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::raw("")
    };

    let filter_span = match app.ghost_filter {
        GhostFilterMode::ShowAll => {
            Span::styled(" [Ghost: All]", Style::default().fg(Color::DarkGray))
        }
        GhostFilterMode::HideGhost => {
            Span::styled(" [Ghost: Hidden]", Style::default().fg(Color::Green))
        }
        GhostFilterMode::GhostOnly => Span::styled(
            " [Ghost: ONLY]",
            Style::default()
                .fg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
        ),
    };

    let size_mode_span = if app.apparent_size {
        Span::styled(" [Apparent]", Style::default().fg(Color::Cyan))
    } else {
        Span::styled(" [Disk Block]", Style::default().fg(Color::Blue))
    };

    let view_tab_span = if app.active_view == ActiveView::GhostInspector {
        Span::styled(
            " [👻 GHOST]",
            Style::default()
                .fg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " [📂 EXPLORER]",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
    };

    let safe_reclaimable = current_dir.safe_reclaimable_bytes();
    let safe_stat_span = if safe_reclaimable > 0 {
        Span::styled(
            format!(" │ 🟢 Safe: {}", format_size(safe_reclaimable)),
            Style::default()
                .fg(Color::LightGreen)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::raw("")
    };

    let safe_filter_span = if app.safe_only_filter {
        Span::styled(
            " [🟢 SAFE ONLY]",
            Style::default()
                .fg(Color::LightGreen)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::raw("")
    };

    let content_width = if header_len >= 3 {
        (area.width as usize).saturating_sub(2)
    } else {
        area.width as usize
    };

    // Mode 1: Minimal single-line header (header_len == 1, no border)
    if header_len == 1 {
        let mut line_spans = vec![Span::styled("📁 ", Style::default().fg(Color::Cyan))];
        let free_str = if let Some(ref fs) = app.fs_info {
            format!(" │ Free: {}", format_size(fs.avail_bytes))
        } else {
            String::new()
        };

        let fixed_right_len = 3
            + format_size(current_dir.disk_usage).len()
            + free_str.len()
            + (if safe_reclaimable > 0 { 16 } else { 0 })
            + (if app.safe_only_filter { 16 } else { 0 })
            + (if sel_count > 0 { 18 } else { 0 });
        let max_path = content_width.saturating_sub(fixed_right_len).max(8);
        let trunc_p = truncate_path(&current_path, max_path);

        line_spans.push(Span::styled(
            trunc_p,
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ));
        if safe_reclaimable > 0 {
            append_if_fits(&mut line_spans, vec![safe_stat_span], content_width);
        }
        // Snapshot-store warning in the compact header too: deletions may
        // free 0 bytes while snapshots reference the extents.
        if app.has_snapshot_volumes() {
            append_if_fits(
                &mut line_spans,
                vec![Span::styled(" ⚠snap", Style::default().fg(Color::Yellow))],
                content_width,
            );
        }
        append_if_fits(
            &mut line_spans,
            vec![
                Span::raw(" │ "),
                Span::styled(
                    format_size(current_dir.disk_usage),
                    Style::default().fg(Color::Green),
                ),
            ],
            content_width,
        );
        if !free_str.is_empty() {
            append_if_fits(
                &mut line_spans,
                vec![Span::styled(
                    free_str,
                    Style::default().fg(Color::LightGreen),
                )],
                content_width,
            );
        }
        if app.safe_only_filter {
            append_if_fits(&mut line_spans, vec![safe_filter_span], content_width);
        }
        if sel_count > 0 {
            append_if_fits(&mut line_spans, vec![selection_span], content_width);
        }

        f.render_widget(Paragraph::new(Line::from(line_spans)), area);
        return;
    }

    // Mode 2: Compact 1 content line inside border (header_len == 3)
    if header_len == 3 {
        let mut line_spans = vec![Span::styled("📁 ", Style::default().fg(Color::Cyan))];
        let free_str = if let Some(ref fs) = app.fs_info {
            format!(
                " │ 💾 Free: {} ({:.0}%)",
                format_size(fs.avail_bytes),
                fs.use_percent
            )
        } else {
            String::new()
        };

        let fixed_right_len = 5
            + format_size(current_dir.disk_usage).len()
            + free_str.len()
            + (if safe_reclaimable > 0 { 16 } else { 0 })
            + (if app.safe_only_filter { 16 } else { 0 })
            + (if sel_count > 0 { 18 } else { 0 });
        let max_path = content_width.saturating_sub(fixed_right_len).max(8);
        let trunc_p = truncate_path(&current_path, max_path);

        line_spans.push(Span::styled(
            trunc_p,
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ));
        if safe_reclaimable > 0 {
            append_if_fits(&mut line_spans, vec![safe_stat_span], content_width);
        }
        append_if_fits(
            &mut line_spans,
            vec![
                Span::raw(" │ "),
                Span::styled(
                    format!("📊 {}", format_size(current_dir.disk_usage)),
                    Style::default().fg(Color::Green),
                ),
            ],
            content_width,
        );
        if !free_str.is_empty() {
            append_if_fits(
                &mut line_spans,
                vec![Span::styled(
                    free_str,
                    Style::default().fg(Color::LightGreen),
                )],
                content_width,
            );
        }
        if app.safe_only_filter {
            append_if_fits(&mut line_spans, vec![safe_filter_span], content_width);
        }
        if sel_count > 0 {
            append_if_fits(&mut line_spans, vec![selection_span], content_width);
        }

        let widget = Paragraph::new(Line::from(line_spans)).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
        f.render_widget(widget, area);
        return;
    }

    // Mode 3: Medium 2 content lines inside border (header_len == 4)
    if header_len == 4 {
        let max_path = content_width.saturating_sub(25).max(10);
        let trunc_p = truncate_path(&current_path, max_path);
        let mut line1_spans = vec![
            Span::styled(
                "👻 ghostdu ",
                Style::default()
                    .fg(Color::LightCyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("📁 {}", trunc_p),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ];
        if app.safe_only_filter {
            append_if_fits(&mut line1_spans, vec![safe_filter_span], content_width);
        }
        if sel_count > 0 {
            append_if_fits(
                &mut line1_spans,
                vec![selection_span.clone()],
                content_width,
            );
        }

        let free_str = if let Some(ref fs) = app.fs_info {
            format!(
                " │ 💾 Free: {} / {} ({:.0}%)",
                format_size(fs.avail_bytes),
                format_size(fs.total_bytes),
                fs.use_percent
            )
        } else {
            String::new()
        };

        let mut line2_spans = vec![
            Span::styled(
                format!("📊 {}", format_size(current_dir.disk_usage)),
                Style::default().fg(Color::Green),
            ),
            Span::styled(
                format!(" ({})", count_str),
                Style::default().fg(Color::White),
            ),
        ];
        if safe_reclaimable > 0 {
            append_if_fits(
                &mut line2_spans,
                vec![safe_stat_span.clone()],
                content_width,
            );
        }
        if !free_str.is_empty() {
            append_if_fits(
                &mut line2_spans,
                vec![Span::styled(
                    free_str,
                    Style::default().fg(Color::LightGreen),
                )],
                content_width,
            );
        }
        append_if_fits(
            &mut line2_spans,
            vec![
                Span::raw(" │ "),
                Span::styled(
                    format!("Sort: {}", app.sort_mode.label()),
                    Style::default().fg(Color::LightYellow),
                ),
            ],
            content_width,
        );

        let widget = Paragraph::new(vec![Line::from(line1_spans), Line::from(line2_spans)]).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
        f.render_widget(widget, area);
        return;
    }

    // Mode 4: Full 3 content lines inside border (header_len >= 5)
    // Line 1: Title & Current Path
    let show_hints = current_path != "/" && content_width >= 85;
    let hints_span = Span::styled(
        " (Bksp: up, \\: root)",
        Style::default().fg(Color::DarkGray),
    );
    let fixed_title_line = Line::from(vec![
        Span::styled(
            "👻 ghostdu ",
            Style::default()
                .fg(Color::LightCyan)
                .add_modifier(Modifier::BOLD),
        ),
        view_tab_span.clone(),
        safe_filter_span.clone(),
        Span::raw(" │ 📁 "),
        if show_hints {
            hints_span.clone()
        } else {
            Span::raw("")
        },
    ]);
    let fixed_title_w = fixed_title_line.width();
    let max_path = content_width.saturating_sub(fixed_title_w).max(8);
    let trunc_p = truncate_path(&current_path, max_path);

    let mut title_spans = vec![
        Span::styled(
            "👻 ghostdu ",
            Style::default()
                .fg(Color::LightCyan)
                .add_modifier(Modifier::BOLD),
        ),
        view_tab_span,
        safe_filter_span,
        Span::raw(" │ "),
        Span::styled(
            format!("📁 {}", trunc_p),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
    ];
    if show_hints {
        title_spans.push(hints_span);
    }
    let title_line = Line::from(title_spans);

    // Line 2: Folder statistics
    let mut folder_spans = vec![
        Span::styled(
            if content_width >= 40 {
                "📊 Folder: "
            } else {
                "📊 "
            },
            Style::default().fg(Color::DarkGray),
        ),
        Span::styled(
            if content_width >= 90 {
                format!("{} (disk)", format_size(current_dir.disk_usage))
            } else {
                format_size(current_dir.disk_usage)
            },
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
    ];

    if safe_reclaimable > 0 {
        append_if_fits(
            &mut folder_spans,
            vec![
                Span::raw(" │ "),
                Span::styled(
                    format!("🟢 Safe: {}", format_size(safe_reclaimable)),
                    Style::default()
                        .fg(Color::LightGreen)
                        .add_modifier(Modifier::BOLD),
                ),
            ],
            content_width,
        );
    }

    if content_width >= 115 {
        append_if_fits(
            &mut folder_spans,
            vec![
                Span::raw(" │ "),
                Span::styled(
                    format!("{} (apparent)", format_size(current_dir.size)),
                    Style::default().fg(Color::Cyan),
                ),
            ],
            content_width,
        );
    }

    append_if_fits(
        &mut folder_spans,
        vec![
            Span::raw(" │ "),
            Span::styled(count_str.clone(), Style::default().fg(Color::White)),
        ],
        content_width,
    );

    append_if_fits(
        &mut folder_spans,
        vec![
            Span::raw(" │ "),
            Span::styled(
                format!("Sort: {}", app.sort_mode.label()),
                Style::default().fg(Color::LightYellow),
            ),
        ],
        content_width,
    );

    if app.ghost_filter != GhostFilterMode::ShowAll {
        append_if_fits(&mut folder_spans, vec![filter_span], content_width);
    }
    if content_width >= 120 {
        append_if_fits(&mut folder_spans, vec![size_mode_span], content_width);
    }
    if sel_count > 0 {
        append_if_fits(
            &mut folder_spans,
            vec![selection_span.clone()],
            content_width,
        );
    }

    let folder_stat_line = Line::from(folder_spans);

    // Line 3: Global filesystem statistics
    let fs_line = if let Some(ref fs) = app.fs_info {
        let bar_len = 10;
        let filled_len = ((fs.use_percent / 100.0) * bar_len as f64).round() as usize;
        let bar_filled = "█".repeat(filled_len.min(bar_len));
        let bar_empty = "░".repeat(bar_len.saturating_sub(filled_len));
        let bar_color = if fs.use_percent >= 90.0 {
            Color::Red
        } else if fs.use_percent >= 75.0 {
            Color::Yellow
        } else {
            Color::Green
        };

        // Option A: Full detail
        let opt_a = Line::from(vec![
            Span::styled("💾 Global Disk: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                format!("{} ({})", fs.device, fs.fs_type),
                Style::default().fg(Color::White),
            ),
            Span::styled(
                format!(" on {}", fs.mount_point.display()),
                Style::default().fg(Color::DarkGray),
            ),
            Span::raw(" │ "),
            Span::styled(
                format!("Total: {}", format_size(fs.total_bytes)),
                Style::default().fg(Color::White),
            ),
            Span::raw(" │ "),
            Span::styled(
                format!("Used: {}", format_size(fs.used_bytes)),
                Style::default().fg(Color::LightRed),
            ),
            Span::raw(" "),
            Span::styled(
                format!("[{}{}] {:.1}%", bar_filled, bar_empty, fs.use_percent),
                Style::default().fg(bar_color).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" │ "),
            Span::styled(
                format!("Free: {}", format_size(fs.avail_bytes)),
                Style::default()
                    .fg(Color::LightGreen)
                    .add_modifier(Modifier::BOLD),
            ),
        ]);

        // Option B: Medium detail (device omitted, mount + fs type shown)
        let compact_len = 8;
        let c_fill = ((fs.use_percent / 100.0) * compact_len as f64).round() as usize;
        let c_bar = format!(
            "{}{}",
            "█".repeat(c_fill.min(compact_len)),
            "░".repeat(compact_len.saturating_sub(c_fill))
        );
        let opt_b = Line::from(vec![
            Span::styled("💾 Disk: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                format!("{} on {}", fs.fs_type, fs.mount_point.display()),
                Style::default().fg(Color::White),
            ),
            Span::raw(" │ "),
            Span::styled(
                format!("Total: {}", format_size(fs.total_bytes)),
                Style::default().fg(Color::White),
            ),
            Span::raw(" │ "),
            Span::styled(
                format!("Used: {}", format_size(fs.used_bytes)),
                Style::default().fg(Color::LightRed),
            ),
            Span::raw(" "),
            Span::styled(
                format!("[{}] {:.1}%", c_bar, fs.use_percent),
                Style::default().fg(bar_color).add_modifier(Modifier::BOLD),
            ),
            Span::raw(" │ "),
            Span::styled(
                format!("Free: {}", format_size(fs.avail_bytes)),
                Style::default()
                    .fg(Color::LightGreen)
                    .add_modifier(Modifier::BOLD),
            ),
        ]);

        // Option C: Compact
        let opt_c = Line::from(vec![
            Span::styled("💾 Disk: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                format!("{} ({})", fs.mount_point.display(), fs.fs_type),
                Style::default().fg(Color::White),
            ),
            Span::raw(" │ "),
            Span::styled(
                format!(
                    "{}/{}",
                    format_size(fs.used_bytes),
                    format_size(fs.total_bytes)
                ),
                Style::default().fg(Color::LightRed),
            ),
            Span::styled(
                format!(" ({:.0}%)", fs.use_percent),
                Style::default().fg(bar_color),
            ),
            Span::raw(" │ "),
            Span::styled(
                format!("Free: {}", format_size(fs.avail_bytes)),
                Style::default()
                    .fg(Color::LightGreen)
                    .add_modifier(Modifier::BOLD),
            ),
        ]);

        // Option D: Mini
        let opt_d = Line::from(vec![
            Span::styled(
                format!("💾 {}: ", fs.mount_point.display()),
                Style::default().fg(Color::DarkGray),
            ),
            Span::styled(
                format!(
                    "{}/{} ({:.0}%)",
                    format_size(fs.used_bytes),
                    format_size(fs.total_bytes),
                    fs.use_percent
                ),
                Style::default().fg(Color::LightRed),
            ),
            Span::raw(" │ "),
            Span::styled(
                format!("Free: {}", format_size(fs.avail_bytes)),
                Style::default()
                    .fg(Color::LightGreen)
                    .add_modifier(Modifier::BOLD),
            ),
        ]);

        // Option E: Minimal fallback
        let opt_e = Line::from(vec![
            Span::styled("💾 Free: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                format_size(fs.avail_bytes),
                Style::default()
                    .fg(Color::LightGreen)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" ({:.0}% used)", fs.use_percent),
                Style::default().fg(Color::DarkGray),
            ),
        ]);

        if opt_a.width() <= content_width {
            opt_a
        } else if opt_b.width() <= content_width {
            opt_b
        } else if opt_c.width() <= content_width {
            opt_c
        } else if opt_d.width() <= content_width {
            opt_d
        } else {
            opt_e
        }
    } else {
        Line::from(vec![
            Span::styled("💾 Disk: ", Style::default().fg(Color::DarkGray)),
            Span::styled("Unavailable", Style::default().fg(Color::DarkGray)),
        ])
    };

    let mut header_lines = vec![title_line, folder_stat_line, fs_line];
    if app.has_snapshot_volumes() {
        header_lines.push(Line::from(Span::styled(
            "⚠ snapshots present — deletion may free 0 bytes",
            Style::default().fg(Color::Yellow),
        )));
    }
    let header_widget = Paragraph::new(header_lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Color::DarkGray)),
    );

    f.render_widget(header_widget, area);
}

pub(super) fn render_footer(f: &mut Frame, app: &App, area: Rect) {
    if area.height == 0 || area.width == 0 {
        return;
    }

    if let Some(status) = app.current_status() {
        // " 📢 " occupies 4 terminal cells (1 space + 2-wide emoji + 1 space)
        let max_status_len = (area.width as usize).saturating_sub(4);
        let sanitized_status = sanitize_control_chars(status);
        let display_status =
            crate::fs::entry::truncate_end_by_width(&sanitized_status, max_status_len);
        let status_line = Line::from(vec![
            Span::styled(" 📢 ", Style::default().fg(Color::Yellow)),
            Span::styled(
                display_status,
                Style::default()
                    .fg(Color::LightGreen)
                    .add_modifier(Modifier::BOLD),
            ),
        ]);
        f.render_widget(Paragraph::new(status_line), area);
        return;
    }

    let footer_spans: Vec<Span> = match app.active_view {
        ActiveView::Filesystem => {
            // Thresholds match each tier's exact rendered chip width (including padding and gaps).
            let candidate_keys: Vec<(&str, Color, Color)> = if area.width >= 156 {
                vec![
                    ("[?] Help", Color::White, Color::DarkGray),
                    ("[i] Info", Color::Black, Color::Cyan),
                    ("[r] Refresh", Color::Black, Color::Green),
                    ("[R] Rescan", Color::White, Color::Rgb(70, 70, 90)),
                    ("[Bksp] Up", Color::White, Color::Rgb(60, 60, 75)),
                    ("[\\] Root", Color::White, Color::Rgb(75, 60, 60)),
                    ("[Tab] Ghost", Color::Black, Color::Magenta),
                    ("[G] Filter", Color::Black, Color::LightCyan),
                    ("[Space] Sel", Color::White, Color::Blue),
                    ("[t] Trash", Color::Black, Color::Green),
                    ("[d] Del", Color::White, Color::Red),
                    ("[s] Sort", Color::White, Color::DarkGray),
                    ("[q] Quit", Color::White, Color::DarkGray),
                ]
            } else if area.width >= 108 {
                vec![
                    ("[?] Help", Color::White, Color::DarkGray),
                    ("[i] Info", Color::Black, Color::Cyan),
                    ("[r] Refresh", Color::Black, Color::Green),
                    ("[Bksp] Up", Color::White, Color::Rgb(60, 60, 75)),
                    ("[Space] Sel", Color::White, Color::Blue),
                    ("[t] Trash", Color::Black, Color::Green),
                    ("[d] Del", Color::White, Color::Red),
                    ("[Tab] Ghost", Color::Black, Color::Magenta),
                    ("[q] Quit", Color::White, Color::DarkGray),
                ]
            } else if area.width >= 69 {
                vec![
                    ("[?] Help", Color::White, Color::DarkGray),
                    ("[r] Refresh", Color::Black, Color::Green),
                    ("[Bksp] Up", Color::White, Color::Rgb(60, 60, 75)),
                    ("[t] Trash", Color::Black, Color::Green),
                    ("[d] Del", Color::White, Color::Red),
                    ("[q] Quit", Color::White, Color::DarkGray),
                ]
            } else {
                vec![
                    ("[?] Help", Color::White, Color::DarkGray),
                    ("[r] Ref", Color::Black, Color::Green),
                    ("[t] Trash", Color::Black, Color::Green),
                    ("[q] Quit", Color::White, Color::DarkGray),
                ]
            };

            let mut spans = Vec::new();
            for (idx, (label, fg, bg)) in candidate_keys.into_iter().enumerate() {
                if idx > 0 {
                    spans.push(Span::raw(" "));
                }
                spans.push(Span::styled(
                    format!(" {} ", label),
                    Style::default().fg(fg).bg(bg),
                ));
            }
            spans
        }
        ActiveView::GhostInspector => {
            let candidate_keys: Vec<(&str, Color, Color)> = if area.width >= 88 {
                vec![
                    ("[Tab] Explorer", Color::Black, Color::LightCyan),
                    ("[1/2] Tab", Color::White, Color::DarkGray),
                    ("[p] Prune Docker", Color::Black, Color::Yellow),
                    ("[K] Kill proc", Color::Black, Color::Red),
                    ("[r] Refresh", Color::Black, Color::Green),
                    ("[q] Back", Color::White, Color::DarkGray),
                ]
            } else {
                vec![
                    ("[Tab] Explorer", Color::Black, Color::LightCyan),
                    ("[p] Prune", Color::Black, Color::Yellow),
                    ("[K] Kill", Color::Black, Color::Red),
                    ("[r] Ref", Color::Black, Color::Green),
                    ("[q] Back", Color::White, Color::DarkGray),
                ]
            };
            let mut spans = Vec::new();
            for (idx, (label, fg, bg)) in candidate_keys.into_iter().enumerate() {
                if idx > 0 {
                    spans.push(Span::raw(" "));
                }
                spans.push(Span::styled(
                    format!(" {} ", label),
                    Style::default().fg(fg).bg(bg),
                ));
            }
            spans
        }
        ActiveView::TopFiles => {
            let candidate_keys: Vec<(&str, Color, Color)> = if area.width >= 80 {
                vec![
                    ("[Enter] Jump to file", Color::Black, Color::LightCyan),
                    ("[t] Trash", Color::Black, Color::Yellow),
                    ("[d] Delete", Color::Black, Color::Red),
                    ("[Esc] Back", Color::White, Color::DarkGray),
                ]
            } else {
                vec![
                    ("[Enter] Jump", Color::Black, Color::LightCyan),
                    ("[t/d] Act", Color::Black, Color::Yellow),
                    ("[Esc] Back", Color::White, Color::DarkGray),
                ]
            };
            let mut spans = Vec::new();
            for (idx, (label, fg, bg)) in candidate_keys.into_iter().enumerate() {
                if idx > 0 {
                    spans.push(Span::raw(" "));
                }
                spans.push(Span::styled(
                    format!(" {} ", label),
                    Style::default().fg(fg).bg(bg),
                ));
            }
            spans
        }
        ActiveView::Janitor => {
            let candidate_keys: Vec<(&str, Color, Color)> = if area.width >= 90 {
                vec![
                    ("[Space] Toggle", Color::Black, Color::LightCyan),
                    ("[Tab] Scope", Color::White, Color::DarkGray),
                    ("[Enter] Trash", Color::Black, Color::Yellow),
                    ("[d] Delete", Color::Black, Color::Red),
                    ("[Esc] Back", Color::White, Color::DarkGray),
                ]
            } else {
                vec![
                    ("[Spc] Tog", Color::Black, Color::LightCyan),
                    ("[Tab] Scope", Color::White, Color::DarkGray),
                    ("[Enter] Trash", Color::Black, Color::Yellow),
                    ("[Esc] Back", Color::White, Color::DarkGray),
                ]
            };
            let mut spans = Vec::new();
            for (idx, (label, fg, bg)) in candidate_keys.into_iter().enumerate() {
                if idx > 0 {
                    spans.push(Span::raw(" "));
                }
                spans.push(Span::styled(
                    format!(" {} ", label),
                    Style::default().fg(fg).bg(bg),
                ));
            }
            spans
        }
        ActiveView::ConfirmModal => {
            // The kill confirmation answers 1/2, not y.
            if matches!(&app.pending_action, Some(ConfirmAction::KillProcess { .. })) {
                if area.width >= 80 {
                    vec![
                        Span::styled(
                            " [1] SIGTERM ",
                            Style::default().fg(Color::Black).bg(Color::Yellow),
                        ),
                        Span::raw(" "),
                        Span::styled(
                            " [2] SIGKILL ",
                            Style::default().fg(Color::White).bg(Color::Red),
                        ),
                        Span::raw(" "),
                        Span::styled(
                            " [n / Esc] Cancel ",
                            Style::default().fg(Color::White).bg(Color::DarkGray),
                        ),
                    ]
                } else {
                    vec![
                        Span::styled(
                            " [1] TERM ",
                            Style::default().fg(Color::Black).bg(Color::Yellow),
                        ),
                        Span::raw(" "),
                        Span::styled(
                            " [2] KILL ",
                            Style::default().fg(Color::White).bg(Color::Red),
                        ),
                        Span::raw(" "),
                        Span::styled(
                            " [Esc] ",
                            Style::default().fg(Color::White).bg(Color::DarkGray),
                        ),
                    ]
                }
            } else {
                vec![
                    Span::styled(
                        " [y] Confirm Action ",
                        Style::default().fg(Color::Black).bg(Color::Yellow),
                    ),
                    Span::raw(" "),
                    Span::styled(
                        " [n / Esc] Cancel ",
                        Style::default().fg(Color::White).bg(Color::DarkGray),
                    ),
                ]
            }
        }
        ActiveView::HelpModal => vec![Span::styled(
            " [? / Esc] Close Help ",
            Style::default().fg(Color::White).bg(Color::DarkGray),
        )],
        ActiveView::ItemInfoModal => vec![
            Span::styled(
                " [i / q / Esc] Close Info ",
                Style::default().fg(Color::White).bg(Color::DarkGray),
            ),
            Span::raw(" "),
            Span::styled(
                " [r] Refresh ",
                Style::default().fg(Color::Black).bg(Color::Green),
            ),
        ],
        ActiveView::BtrfsModal => vec![
            Span::styled(
                " [b / q / Esc] Close Btrfs ",
                Style::default().fg(Color::White).bg(Color::DarkGray),
            ),
            Span::raw(" "),
            Span::styled(
                " [r] Refresh ",
                Style::default().fg(Color::Black).bg(Color::Green),
            ),
        ],
        ActiveView::TypesModal => vec![
            Span::styled(
                " [e / q / Esc] Close Types ",
                Style::default().fg(Color::White).bg(Color::DarkGray),
            ),
            Span::raw(" "),
            Span::styled(
                " [Tab] Scope ",
                Style::default().fg(Color::Black).bg(Color::Cyan),
            ),
            Span::raw(" "),
            Span::styled(
                " [A] Size Mode ",
                Style::default().fg(Color::Black).bg(Color::Yellow),
            ),
        ],
        ActiveView::TrashModal => vec![
            Span::styled(
                " [Enter/r] Restore ",
                Style::default().fg(Color::Black).bg(Color::Green),
            ),
            Span::raw(" "),
            Span::styled(
                " [d] Delete ",
                Style::default().fg(Color::White).bg(Color::Red),
            ),
            Span::raw(" "),
            Span::styled(
                " [R] Reload ",
                Style::default().fg(Color::Black).bg(Color::Cyan),
            ),
            Span::raw(" "),
            Span::styled(
                " [U/q/Esc] Close ",
                Style::default().fg(Color::White).bg(Color::DarkGray),
            ),
        ],
        ActiveView::DupesModal => vec![
            Span::styled(
                " [Space] Toggle ",
                Style::default().fg(Color::Black).bg(Color::Cyan),
            ),
            Span::raw(" "),
            Span::styled(
                " [a] Extras ",
                Style::default().fg(Color::Black).bg(Color::Yellow),
            ),
            Span::raw(" "),
            Span::styled(
                " [t/Enter] Trash ",
                Style::default().fg(Color::Black).bg(Color::Green),
            ),
            Span::raw(" "),
            Span::styled(
                " [f/q/Esc] Close ",
                Style::default().fg(Color::White).bg(Color::DarkGray),
            ),
        ],
    };

    f.render_widget(Paragraph::new(Line::from(footer_spans)), area);
}

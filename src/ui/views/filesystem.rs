use crate::fs::entry::{
    age_glyph, age_tier, format_count_short, format_size, sanitize_control_chars,
    truncate_end_by_width, DeleteSafety, FileEntry, GhostKind, PathCursor,
};
use crate::ghost::detector::file_safety_reason;
use crate::ui::app::App;
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, BorderType, Borders, Paragraph, Row, Scrollbar, ScrollbarOrientation,
        ScrollbarState, Table, Wrap,
    },
    Frame,
};
use std::path::Path;

use super::compute_scroll_window;

const PREVIEW_MIN_WIDTH: u16 = 110;
const PREVIEW_MAX_ENTRIES: usize = 8;
pub(super) fn render_filesystem_view(f: &mut Frame, app: &App, area: Rect) {
    if area.width < 10 || area.height == 0 {
        return;
    }

    let visible = app.visible_children();
    let current_dir = app.current_dir_entry();
    let parent_size = current_dir.display_size(app.apparent_size).max(1);

    let (main_area, preview_area) =
        if app.show_preview && area.width >= PREVIEW_MIN_WIDTH && area.height >= 6 {
            let preview_w = (area.width * 34 / 100).clamp(36, 48);
            let split = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Min(68), Constraint::Length(preview_w)])
                .split(area);
            (split[0], Some(split[1]))
        } else {
            (area, None)
        };

    // If searching, reserve 1 line at the bottom for search bar
    let (table_area, search_area) =
        if (app.is_searching || !app.search_query.is_empty()) && main_area.height >= 4 {
            let split = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(2), Constraint::Length(1)])
                .split(main_area);
            (split[0], Some(split[1]))
        } else {
            (main_area, None)
        };

    let has_border = table_area.height >= 5;
    let border_padding = if has_border { 2 } else { 0 };
    let viewport_height = (table_area.height as usize)
        .saturating_sub(border_padding + 1)
        .max(1);

    let total_items = visible.len();
    let scroll_offset = compute_scroll_window(
        app.cursor_index,
        app.scroll_offset.get(),
        viewport_height,
        total_items,
    );
    app.scroll_offset.set(scroll_offset);

    // Dynamic column layout based on available width
    let col_mode = if table_area.width >= 100 {
        0 // Wide: 6 full columns
    } else if table_area.width >= 75 {
        1 // Standard: 6 compact columns
    } else if table_area.width >= 50 {
        2 // Narrow: 4 columns (embed badge into name)
    } else {
        3 // Ultra narrow: 3 columns
    };

    // Age-heatmap clock, read once per render for stable glyphs.
    let now_secs = crate::fs::unix_now_secs();
    let current_dir_path = app.current_path();
    let mut row_cursor = PathCursor::new(&current_dir_path);

    let rows: Vec<Row> = visible
        .iter()
        .enumerate()
        .skip(scroll_offset)
        .take(viewport_height)
        .map(|(idx, entry)| {
            let saved_cursor = row_cursor.push_entry_name(&entry.name);
            let is_cursor = idx == app.cursor_index;
            let is_selected = app.selected_paths.contains(row_cursor.as_path());

            let cursor_str = if is_cursor { "▶" } else { " " };
            let sel_str = if is_selected {
                if col_mode == 3 {
                    "*"
                } else {
                    " [*]"
                }
            } else if col_mode == 3 {
                " "
            } else {
                " [ ]"
            };

            let marker_span = Span::styled(
                format!("{}{}", cursor_str, sel_str),
                if is_selected {
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD)
                } else if is_cursor {
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::DarkGray)
                },
            );

            // Icon + Name
            let icon = if entry.is_symlink {
                "🔗 "
            } else if entry.is_dir {
                "📁 "
            } else {
                "📄 "
            };

            let name_style = if entry.has_err {
                Style::default().fg(Color::Red)
            } else if entry.is_dir {
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Gray)
            };

            // Btrfs subvolume boundaries get a marker in every row mode.
            // Imported snapshots carry no live topology, so no badges there.
            let subvol_suffix = app
                .btrfs_subvols
                .get(row_cursor.as_path())
                .filter(|_| !app.imported)
                .map(|name| format!(" ⛁{}", sanitize_control_chars(name)))
                .unwrap_or_default();
            row_cursor.pop_to(saved_cursor);

            // In narrow modes (2 & 3), embed ghost badge & safety directly into name column
            // Names are untrusted (audit M1): control characters render as
            // pictures so they cannot inject terminal escapes here.
            let entry_name = sanitize_control_chars(&entry.name);
            let display_name = if col_mode >= 2 {
                if entry.ghost_kind.is_ghost() {
                    format!(
                        "{}{} {} {}{}",
                        icon,
                        entry.delete_safety.glyph(),
                        entry.ghost_kind.narrow_badge(),
                        entry_name,
                        subvol_suffix,
                    )
                } else if entry.delete_safety == DeleteSafety::System {
                    format!(
                        "{}{} SYSTEM {}{}",
                        icon,
                        entry.delete_safety.glyph(),
                        entry_name,
                        subvol_suffix,
                    )
                } else {
                    format!("{}{}{}", icon, entry_name, subvol_suffix)
                }
            } else {
                format!("{}{}{}", icon, entry_name, subvol_suffix)
            };

            let display_name = format!(
                "{display_name}{}",
                crate::fs::entry::age_glyph(crate::fs::entry::age_tier(entry.mtime_secs, now_secs))
            );

            let name_span = Span::styled(display_name, name_style);

            // Ghost/Docker/Category/Safety Badge for wide/standard modes
            let badge_span = match entry.ghost_kind {
                GhostKind::DockerOverlay
                | GhostKind::DockerVolume
                | GhostKind::DockerContainer
                | GhostKind::DockerBuildkit
                | GhostKind::DockerUser => Span::styled(
                    format!(
                        "{} {}",
                        entry.delete_safety.glyph(),
                        entry.ghost_kind.badge()
                    ),
                    Style::default()
                        .fg(Color::LightBlue)
                        .add_modifier(Modifier::BOLD),
                ),
                GhostKind::PodmanUser => Span::styled(
                    format!("{} 🦭 PODMAN", entry.delete_safety.glyph()),
                    Style::default().fg(Color::Magenta),
                ),
                GhostKind::DeletedOpen => Span::styled(
                    format!("{} 👻 GHOST", entry.delete_safety.glyph()),
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                ),
                GhostKind::Trash => Span::styled(
                    format!("{} 🗑️ TRASH", entry.delete_safety.glyph()),
                    Style::default().fg(Color::LightRed),
                ),
                GhostKind::LogFiles => Span::styled(
                    format!("{} 📜 LOGS", entry.delete_safety.glyph()),
                    Style::default().fg(Color::Yellow),
                ),
                GhostKind::Flatpak => Span::styled(
                    format!("{} 📦 FLATPAK", entry.delete_safety.glyph()),
                    Style::default().fg(Color::LightCyan),
                ),
                GhostKind::SnapPackage => Span::styled(
                    format!("{} 📦 SNAP", entry.delete_safety.glyph()),
                    Style::default().fg(Color::LightCyan),
                ),
                GhostKind::DependencyTree => Span::styled(
                    format!("{} 📦 DEPS", entry.delete_safety.glyph()),
                    Style::default().fg(Color::Cyan),
                ),
                GhostKind::GamingCompat => Span::styled(
                    format!("{} 🎮 GAME", entry.delete_safety.glyph()),
                    Style::default().fg(Color::LightGreen),
                ),
                GhostKind::AiModel => Span::styled(
                    format!("{} 🤖 AI", entry.delete_safety.glyph()),
                    Style::default()
                        .fg(Color::LightMagenta)
                        .add_modifier(Modifier::BOLD),
                ),
                GhostKind::VmOrIso => Span::styled(
                    format!("{} 💿 VM/ISO", entry.delete_safety.glyph()),
                    Style::default().fg(Color::LightBlue),
                ),
                GhostKind::BrowserCache => Span::styled(
                    format!("{} 🌐 BROWSER", entry.delete_safety.glyph()),
                    Style::default().fg(Color::LightYellow),
                ),
                GhostKind::CoreDump => Span::styled(
                    format!("{} 💥 CRASH", entry.delete_safety.glyph()),
                    Style::default()
                        .fg(Color::LightRed)
                        .add_modifier(Modifier::BOLD),
                ),
                GhostKind::SystemSnapshot => Span::styled(
                    format!(
                        "{} {}",
                        entry.delete_safety.glyph(),
                        entry.ghost_kind.badge()
                    ),
                    Style::default().fg(Color::LightRed),
                ),
                GhostKind::PackageCache => Span::styled(
                    format!("{} 📦 PKG", entry.delete_safety.glyph()),
                    Style::default().fg(Color::LightYellow),
                ),
                GhostKind::BuildCache => Span::styled(
                    format!("{} 👻 CACHE", entry.delete_safety.glyph()),
                    Style::default().fg(Color::DarkGray),
                ),
                GhostKind::None => {
                    if entry.has_err {
                        Span::styled("[!] LOCKED", Style::default().fg(Color::Red))
                    } else if entry.delete_safety == DeleteSafety::System {
                        let system_style =
                            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD);
                        Span::styled("🔴 SYSTEM", system_style)
                    } else {
                        Span::raw("")
                    }
                }
            };

            // Size with color gradient
            let entry_size = entry.display_size(app.apparent_size);
            let size_style = if entry_size >= 10 * 1024 * 1024 * 1024 {
                Style::default()
                    .fg(Color::LightRed)
                    .add_modifier(Modifier::BOLD)
            } else if entry_size >= 1024 * 1024 * 1024 {
                Style::default().fg(Color::LightYellow)
            } else if entry_size >= 100 * 1024 * 1024 {
                Style::default().fg(Color::LightGreen)
            } else {
                Style::default().fg(Color::Cyan)
            };

            let size_str = format_size(entry_size);
            let size_span = Span::styled(size_str, size_style);

            // Proportional Bar Graph
            let percent = ((entry_size as f64 / parent_size as f64) * 100.0).clamp(0.0, 100.0);
            let bar_text = if col_mode == 0 {
                let bl = 8;
                let fl = ((percent / 100.0) * bl as f64).round() as usize;
                format!(
                    "[{}{}] {:>5.1}%",
                    "█".repeat(fl.min(bl)),
                    "░".repeat(bl.saturating_sub(fl)),
                    percent
                )
            } else if col_mode == 1 {
                let bl = 6;
                let fl = ((percent / 100.0) * bl as f64).round() as usize;
                format!(
                    "[{}{}] {:>3.0}%",
                    "█".repeat(fl.min(bl)),
                    "░".repeat(bl.saturating_sub(fl)),
                    percent
                )
            } else {
                let bl = 5;
                let fl = ((percent / 100.0) * bl as f64).round() as usize;
                format!(
                    "[{}{}] {:>3.0}%",
                    "█".repeat(fl.min(bl)),
                    "░".repeat(bl.saturating_sub(fl)),
                    percent
                )
            };

            let bar_style = if percent > 50.0 {
                Style::default().fg(Color::Red)
            } else if percent > 20.0 {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default().fg(Color::Green)
            };
            let bar_span = Span::styled(bar_text, bar_style);

            // Item count
            let items_str = if entry.is_dir {
                format_count_short(entry.items_count)
            } else {
                String::new()
            };
            let items_span = Span::styled(items_str, Style::default().fg(Color::DarkGray));

            let row_style = if is_cursor {
                Style::default().bg(Color::Rgb(30, 35, 45))
            } else {
                Style::default()
            };

            match col_mode {
                0 => Row::new(vec![
                    Line::from(marker_span),
                    Line::from(name_span),
                    Line::from(badge_span),
                    Line::from(size_span),
                    Line::from(bar_span),
                    Line::from(items_span),
                ])
                .style(row_style),
                1 => Row::new(vec![
                    Line::from(marker_span),
                    Line::from(name_span),
                    Line::from(badge_span),
                    Line::from(size_span),
                    Line::from(bar_span),
                    Line::from(items_span),
                ])
                .style(row_style),
                2 => Row::new(vec![
                    Line::from(marker_span),
                    Line::from(name_span),
                    Line::from(size_span),
                    Line::from(bar_span),
                ])
                .style(row_style),
                _ => Row::new(vec![
                    Line::from(marker_span),
                    Line::from(name_span),
                    Line::from(size_span),
                ])
                .style(row_style),
            }
        })
        .collect();

    let (widths, header_row) = match col_mode {
        0 => (
            vec![
                Constraint::Length(5),  // Marker & Sel
                Constraint::Min(20),    // Name (absorbs remaining space)
                Constraint::Length(14), // Category & Safety
                Constraint::Length(11), // Size
                Constraint::Length(18), // Usage Bar
                Constraint::Length(8),  // Items
            ],
            Row::new(vec![
                "Sel",
                "Name",
                "Category",
                "Size",
                "Usage Bar",
                "Items",
            ]),
        ),
        1 => (
            vec![
                Constraint::Length(5),  // Marker & Sel
                Constraint::Min(15),    // Name
                Constraint::Length(14), // Category & Safety
                Constraint::Length(10), // Size
                Constraint::Length(14), // Bar
                Constraint::Length(7),  // Items
            ],
            Row::new(vec!["Sel", "Name", "Category", "Size", "Bar", "Items"]),
        ),
        2 => (
            vec![
                Constraint::Length(5),  // Marker & Sel
                Constraint::Min(14),    // Name
                Constraint::Length(10), // Size
                Constraint::Length(13), // Bar
            ],
            Row::new(vec!["Sel", "Name", "Size", "Bar"]),
        ),
        _ => (
            vec![
                Constraint::Length(3), // Marker
                Constraint::Min(10),   // Name
                Constraint::Length(9), // Size
            ],
            Row::new(vec!["", "Name", "Size"]),
        ),
    };

    let header_row = header_row.style(
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );

    let scroll_indicator = if total_items > viewport_height {
        if scroll_offset > 0 && scroll_offset + viewport_height < total_items {
            format!(" [{}/{} ↕] ", app.cursor_index + 1, total_items)
        } else if scroll_offset > 0 {
            format!(" [{}/{} ▲] ", app.cursor_index + 1, total_items)
        } else {
            format!(" [{}/{} ▼] ", app.cursor_index + 1, total_items)
        }
    } else if total_items > 0 {
        format!(" [{}/{}] ", app.cursor_index + 1, total_items)
    } else {
        " [0 items] ".to_string()
    };

    let table_block = if has_border {
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Line::from(vec![
                Span::styled(
                    " Directory Contents",
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(scroll_indicator, Style::default().fg(Color::LightYellow)),
            ]))
    } else {
        Block::default()
    };

    // The scrollbar overlays the right border. Exclude it, the other
    // borders and the single header row from the mouse target.
    let mut data = table_block.inner(table_area);
    data.y = data.y.saturating_add(1);
    data.height = data.height.saturating_sub(1);
    app.last_table_rect.set(data);
    let table = Table::new(rows, widths)
        .header(header_row)
        .block(table_block);

    f.render_widget(table, table_area);

    if total_items > viewport_height && table_area.width >= 45 && has_border {
        let mut scrollbar_state = ScrollbarState::new(total_items).position(app.cursor_index);
        f.render_stateful_widget(
            Scrollbar::default()
                .orientation(ScrollbarOrientation::VerticalRight)
                .begin_symbol(Some("▲"))
                .end_symbol(Some("▼")),
            table_area,
            &mut scrollbar_state,
        );
    }

    // Render search prompt if active
    if let Some(s_area) = search_area {
        let search_line = Line::from(vec![
            Span::styled(
                " Search: ",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(&app.search_query, Style::default().fg(Color::White)),
            if app.is_searching {
                Span::styled("▋", Style::default().fg(Color::Yellow))
            } else {
                Span::styled(" [Esc to clear]", Style::default().fg(Color::DarkGray))
            },
        ]);
        f.render_widget(Paragraph::new(search_line), s_area);
    }

    if let Some(p_area) = preview_area {
        let selected = visible.get(app.cursor_index).copied();
        render_preview_pane(f, app, p_area, selected, &current_dir_path, now_secs);
    }
}

pub(super) fn format_preview_age(mtime_secs: i64, now_secs: i64) -> String {
    if mtime_secs <= 0 {
        return "Unknown".to_string();
    }
    let days = now_secs.saturating_sub(mtime_secs) / 86_400;
    let label = match days {
        0 => "today".to_string(),
        1 => "1d ago".to_string(),
        n => format!("{n}d ago"),
    };
    format!("{label} {}", age_glyph(age_tier(mtime_secs, now_secs)))
}

fn render_preview_pane(
    f: &mut Frame,
    app: &App,
    area: Rect,
    selected: Option<&FileEntry>,
    current_dir: &Path,
    now_secs: i64,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(Span::styled(
            " Preview ",
            Style::default()
                .fg(Color::LightCyan)
                .add_modifier(Modifier::BOLD),
        ));

    let inner_w = area.width.saturating_sub(2) as usize;
    let Some(entry) = selected else {
        let empty = Paragraph::new(Line::from(Span::styled(
            "(empty directory)",
            Style::default().fg(Color::DarkGray),
        )))
        .block(block);
        f.render_widget(empty, area);
        return;
    };

    let icon = if entry.is_symlink {
        "🔗 "
    } else if entry.is_dir {
        "📁 "
    } else {
        "📄 "
    };
    let title_name = truncate_end_by_width(
        &sanitize_control_chars(&entry.name),
        inner_w.saturating_sub(3).max(6),
    );
    let safety_color = match entry.delete_safety {
        DeleteSafety::Safe => Color::LightGreen,
        DeleteSafety::Recheck => Color::LightYellow,
        DeleteSafety::System => Color::LightRed,
        DeleteSafety::UserData => Color::White,
    };

    let mut lines = vec![
        Line::from(Span::styled(
            format!("{icon}{title_name}"),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(vec![
            Span::styled(
                format!(
                    "{} {}",
                    entry.delete_safety.glyph(),
                    entry.delete_safety.label()
                ),
                Style::default()
                    .fg(safety_color)
                    .add_modifier(Modifier::BOLD),
            ),
            if entry.ghost_kind.is_ghost() {
                Span::styled(
                    format!("  [{}]", entry.ghost_kind.narrow_badge()),
                    Style::default().fg(Color::LightCyan),
                )
            } else {
                Span::raw("")
            },
        ]),
    ];

    if entry.is_dir {
        let dir_size = entry.display_size(app.apparent_size);
        lines.push(Line::from(Span::styled(
            format!(
                "{} │ {} items",
                format_size(dir_size),
                format_count_short(entry.items_count)
            ),
            Style::default().fg(Color::Yellow),
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Top entries:",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        if !entry.is_complete || entry.has_excluded_descendant() {
            lines.push(Line::from("  Partial directory listing"));
        }
        if entry.children.is_empty() && entry.is_complete && !entry.has_excluded_descendant() {
            lines.push(Line::from(Span::styled(
                "  (empty directory)",
                Style::default().fg(Color::DarkGray),
            )));
        } else {
            let mut sorted: Vec<&FileEntry> = Vec::with_capacity(PREVIEW_MAX_ENTRIES + 1);
            for child in &entry.children {
                let size = child.display_size(app.apparent_size);
                let idx = sorted.partition_point(|c| c.display_size(app.apparent_size) >= size);
                if idx < PREVIEW_MAX_ENTRIES {
                    sorted.insert(idx, child);
                    sorted.truncate(PREVIEW_MAX_ENTRIES);
                }
            }
            let denom = dir_size.max(1) as f64;
            let name_budget = inner_w.saturating_sub(15).max(6);
            for child in sorted.iter().take(PREVIEW_MAX_ENTRIES) {
                let csize = child.display_size(app.apparent_size);
                let pct = ((csize as f64 / denom) * 100.0).clamp(0.0, 100.0);
                let filled = ((pct / 100.0) * 4.0).round() as usize;
                let cname =
                    truncate_end_by_width(&sanitize_control_chars(&child.name), name_budget);
                lines.push(Line::from(format!(
                    "{} {} [{}{}] {:>3.0}%",
                    child.delete_safety.glyph(),
                    cname,
                    "█".repeat(filled.min(4)),
                    "░".repeat(4usize.saturating_sub(filled)),
                    pct
                )));
            }
            if entry.children.len() > PREVIEW_MAX_ENTRIES {
                lines.push(Line::from(Span::styled(
                    format!("  … (+{} more)", entry.children.len() - PREVIEW_MAX_ENTRIES),
                    Style::default().fg(Color::DarkGray),
                )));
            }
        }
    } else {
        let entry_path = current_dir.join(entry.name.as_os_str());
        let file_info = app.preview_file_info(&entry_path);
        lines.push(Line::from(vec![
            Span::styled("Disk:     ", Style::default().fg(Color::Yellow)),
            Span::styled(
                format_size(entry.disk_usage),
                Style::default().fg(Color::White),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Apparent: ", Style::default().fg(Color::Yellow)),
            Span::styled(format_size(entry.size), Style::default().fg(Color::White)),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Age:      ", Style::default().fg(Color::Green)),
            Span::styled(
                format_preview_age(entry.mtime_secs, now_secs),
                Style::default().fg(Color::White),
            ),
        ]));
        match file_info {
            Ok(info) => {
                lines.push(Line::from(vec![
                    Span::styled("Mode:     ", Style::default().fg(Color::Green)),
                    Span::styled(
                        format!("{} ({:04o})", info.mode_str, info.mode_octal),
                        Style::default().fg(Color::White),
                    ),
                ]));
                lines.push(Line::from(vec![
                    Span::styled("Owner:    ", Style::default().fg(Color::Green)),
                    Span::styled(
                        format!("UID {}/GID {}", info.uid, info.gid),
                        Style::default().fg(Color::White),
                    ),
                ]));
                if let Some((shared, exclusive)) = info.cow_sharing {
                    lines.push(Line::from(vec![
                        Span::styled("CoW:      ", Style::default().fg(Color::Green)),
                        Span::styled(
                            format!(
                                "{} shared / {} excl.",
                                format_size(shared),
                                format_size(exclusive)
                            ),
                            Style::default().fg(Color::White),
                        ),
                    ]));
                }
            }
            Err(status_note) => lines.push(Line::from(Span::styled(
                status_note,
                Style::default().fg(Color::DarkGray),
            ))),
        }
        let reason_text =
            crate::config::match_custom_rule(&entry_path, entry.delete_safety, &app.config_rules)
                .map(|rule| rule.display_reason())
                .unwrap_or_else(|| {
                    file_safety_reason(&entry_path, entry.ghost_kind)
                        .summary()
                        .to_owned()
                });
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled(
                "Reason: ",
                Style::default()
                    .fg(safety_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(reason_text, Style::default().fg(Color::White)),
        ]));
    }

    let widget = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false });
    f.render_widget(widget, area);
}

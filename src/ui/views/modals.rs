use crate::fs::entry::{
    format_count, format_count_short, format_size, sanitize_control_chars, DeleteSafety,
};
use crate::ghost::prune_categories;
use crate::ui::app::{ActiveView, App, ConfirmAction};
use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, Paragraph, Wrap},
    Frame,
};

use super::truncate_path;
pub(super) fn render_confirm_modal(f: &mut Frame, app: &App, screen: Rect) {
    let action = match &app.pending_action {
        Some(a) => a,
        None => return,
    };

    // Multi-target batches get an inspectable frozen target list; the window
    // shows a page with scroll hints instead of rebuilding per frame.
    let show_targets = !app.action_safety_blocked && app.action_targets.len() > 1;
    let popup_width = 65.min(screen.width.saturating_sub(4));
    // The itemized Docker modal carries eleven information lines (four
    // categories plus copy) against ten rows in the 14-row non-target layout;
    // it gets two extra rows so the last warning is not clipped (Qodo round 1
    // on PR #12).
    let popup_height = if show_targets {
        21
    } else if matches!(action, ConfirmAction::DockerPrune) {
        16
    } else {
        14
    }
    .min(screen.height.saturating_sub(4));

    let area = Rect {
        x: (screen.width.saturating_sub(popup_width)) / 2,
        y: (screen.height.saturating_sub(popup_height)) / 2,
        width: popup_width,
        height: popup_height,
    };

    f.render_widget(Clear, area);

    let (title, border_color, prompt_line, mut info_lines) = if app.action_safety_blocked {
        let title = " ⛔  DELETION BLOCKED — SYSTEM PROTECTION ";
        let border_color = Color::Red;

        let prompt = Line::from(vec![Span::styled(
            " [Esc / n] Dismiss & Cancel ",
            Style::default()
                .bg(Color::Red)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )]);

        let mut infos = vec![
            Line::from(vec![Span::styled(
                "CRITICAL SYSTEM SAFETY GUARD ACTIVATED",
                Style::default()
                    .fg(Color::LightRed)
                    .add_modifier(Modifier::BOLD),
            )]),
            Line::from(""),
            Line::from(Span::styled(
                "⛔ Selected target is a critical system directory or file.",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                "   Deleting core system paths (/usr, /etc, /boot, /bin, etc.)",
                Style::default().fg(Color::Yellow),
            )),
            Line::from(Span::styled(
                "   will severely damage or brick your operating system.",
                Style::default().fg(Color::Yellow),
            )),
            Line::from(Span::styled(
                "⛔ ghostdu actively blocks deletion of protected system files.",
                Style::default().fg(Color::White),
            )),
            Line::from(""),
        ];

        if let Some(first) = app.action_targets.first() {
            infos.push(Line::from(Span::styled(
                format!(
                    "Protected Path: {}",
                    sanitize_control_chars(&first.to_string_lossy())
                ),
                Style::default().fg(Color::LightYellow),
            )));
        }

        (title, border_color, prompt, infos)
    } else {
        match action {
            ConfirmAction::MoveToTrash => {
                let count = app.action_targets.len();
                let sz = format_size(app.action_total_size);
                let title = " 🗑️  MOVE TO WASTEBIN (TRASH) ";
                let border_color = Color::Green;

                let prompt = Line::from(vec![
                    Span::styled(
                        " [y] Move to Wastebin ",
                        Style::default()
                            .bg(Color::Green)
                            .fg(Color::Black)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw("    "),
                    Span::styled(
                        " [n / Esc] Cancel ",
                        Style::default().bg(Color::DarkGray).fg(Color::White),
                    ),
                ]);

                let mut infos = vec![
                    Line::from(vec![Span::styled(
                        format!("Move {} item(s) (total {}) to Wastebin?", count, sz),
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    )]),
                    Line::from(""),
                ];

                if app.action_has_recheck {
                    infos.push(Line::from(Span::styled(
                        "🟡 CAUTION: Selection includes user data or items requiring review.",
                        Style::default()
                            .fg(Color::LightYellow)
                            .add_modifier(Modifier::BOLD),
                    )));
                    infos.push(Line::from(Span::styled(
                        "   Check each target before moving it to Trash.",
                        Style::default().fg(Color::DarkGray),
                    )));
                } else {
                    infos.push(Line::from(Span::styled(
                        "🟢 SAFE: Selected items are temporary caches or trash.",
                        Style::default().fg(Color::LightGreen),
                    )));
                    infos.push(Line::from(Span::styled(
                        "✔ Restore anytime using Dolphin, Nautilus, or trash-restore",
                        Style::default().fg(Color::DarkGray),
                    )));
                }
                infos.push(Line::from(""));

                if let Some(first) = app.action_targets.first() {
                    infos.push(Line::from(Span::styled(
                        format!(
                            "Target: {}",
                            sanitize_control_chars(&first.to_string_lossy())
                        ),
                        Style::default().fg(Color::Yellow),
                    )));
                }

                (title, border_color, prompt, infos)
            }
            ConfirmAction::PermanentDelete => {
                let count = app.action_targets.len();
                let sz = format_size(app.action_total_size);
                let title = " ⚠️  PERMANENT DESTRUCTION (CANNOT BE UNDONE) ";
                let border_color = Color::Red;

                let prompt = Line::from(vec![
                    Span::styled(
                        " [y] PERMANENTLY REMOVE ",
                        Style::default()
                            .bg(Color::Red)
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw("    "),
                    Span::styled(
                        " [n / Esc] Cancel ",
                        Style::default().bg(Color::DarkGray).fg(Color::White),
                    ),
                ]);

                let mut infos = vec![
                    Line::from(vec![Span::styled(
                        format!("PERMANENTLY ERASE {} item(s) (total {})?", count, sz),
                        Style::default()
                            .fg(Color::LightRed)
                            .add_modifier(Modifier::BOLD),
                    )]),
                    Line::from(""),
                    Line::from(Span::styled(
                        "❌ WARNING: This bypasses Wastebin and deletes data FOREVER!",
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    )),
                ];

                if app.action_has_recheck {
                    infos.push(Line::from(Span::styled(
                        "🟡 CAUTION: Selection includes user data or items requiring review.",
                        Style::default()
                            .fg(Color::LightYellow)
                            .add_modifier(Modifier::BOLD),
                    )));
                    infos.push(Line::from(Span::styled(
                        "   Check each target. Some data may be irreplaceable.",
                        Style::default().fg(Color::DarkGray),
                    )));
                } else {
                    infos.push(Line::from(Span::styled(
                        "🟢 SAFE: Selected items are temporary caches or crash files.",
                        Style::default().fg(Color::LightGreen),
                    )));
                }
                infos.push(Line::from(""));

                if let Some(first) = app.action_targets.first() {
                    infos.push(Line::from(Span::styled(
                        format!(
                            "Target: {}",
                            sanitize_control_chars(&first.to_string_lossy())
                        ),
                        Style::default().fg(Color::Yellow),
                    )));
                }

                (title, border_color, prompt, infos)
            }
            ConfirmAction::DockerPrune => {
                let title = " 🐳  DOCKER SYSTEM PRUNE ";
                let border_color = Color::Yellow;

                let prompt = Line::from(vec![
                    Span::styled(
                        " [y] Prune Selected ",
                        Style::default()
                            .bg(Color::Yellow)
                            .fg(Color::Black)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw("    "),
                    Span::styled(
                        " [n / Esc] Cancel ",
                        Style::default().bg(Color::DarkGray).fg(Color::White),
                    ),
                ]);

                // Itemized confirmation (audit H4): each category carries its
                // own reclaimable size and selection state; the three
                // unfiltered destructive categories default off so a
                // kept-for-logs container never dies behind one generic y.
                let sizes = [
                    app.docker_info.images_reclaimable_size,
                    app.docker_info.containers_reclaimable_size,
                    app.docker_info.volumes_reclaimable_size,
                    app.docker_info.build_cache_reclaimable_size,
                ];
                let mut infos = vec![
                    Line::from(Span::styled(
                        "Select what to prune:  ↑/↓ move · Space toggles",
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    )),
                    Line::from(""),
                ];
                for (index, category) in prune_categories().iter().enumerate() {
                    let marker = if app.docker_prune_selection[index] {
                        "[x]"
                    } else {
                        "[ ]"
                    };
                    // The category owns whether its total is an upper bound:
                    // the volume total counts named volumes that a default
                    // prune keeps on modern daemons (Qodo rounds 1–2).
                    let size = if category.size_is_upper_bound {
                        format!("≤{}", format_size(sizes[index]))
                    } else {
                        format_size(sizes[index])
                    };
                    let line = format!(" {} {:<12} {:>10}", marker, category.label, size);
                    let style = if index == app.docker_prune_cursor {
                        Style::default().fg(Color::Black).bg(Color::Yellow)
                    } else {
                        Style::default().fg(Color::White)
                    };
                    infos.push(Line::from(Span::styled(line, style)));
                }
                infos.push(Line::from(""));
                infos.push(Line::from(Span::styled(
                    "Images: dangling only. Build cache: unused only.",
                    Style::default().fg(Color::LightGreen),
                )));
                infos.push(Line::from(Span::styled(
                    "Containers: stopped ones (incl. kept-for-logs) removed;",
                    Style::default().fg(Color::DarkGray),
                )));
                infos.push(Line::from(Span::styled(
                    "running containers survive.",
                    Style::default().fg(Color::DarkGray),
                )));
                infos.push(Line::from(Span::styled(
                    "Volumes: unused anonymous; Docker <23 removes named too.",
                    Style::default().fg(Color::DarkGray),
                )));

                (title, border_color, prompt, infos)
            }
            ConfirmAction::KillProcess { pid, name, .. } => {
                let title = " ☠️  TERMINATE PROCESS (GHOST FILE) ";
                let border_color = Color::Red;

                let prompt = Line::from(vec![
                    Span::styled(
                        " [1] SIGTERM ",
                        Style::default()
                            .bg(Color::Yellow)
                            .fg(Color::Black)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw("    "),
                    Span::styled(
                        " [2] SIGKILL ",
                        Style::default()
                            .bg(Color::Red)
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw("    "),
                    Span::styled(
                        " [n / Esc] Cancel ",
                        Style::default().bg(Color::DarkGray).fg(Color::White),
                    ),
                ]);

                let infos = vec![
                    Line::from(Span::styled(
                        format!("Terminate '{}' (PID {pid})?", sanitize_control_chars(name)),
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    )),
                    Line::from(""),
                    Line::from(Span::styled(
                        "Freed ghost space returns to disk once it exits.",
                        Style::default().fg(Color::LightGreen),
                    )),
                    Line::from(Span::styled(
                        "Prefer SIGTERM: SIGKILL on databases risks corruption.",
                        Style::default().fg(Color::Yellow),
                    )),
                    Line::from(""),
                ];

                (title, border_color, prompt, infos)
            }
        }
    };

    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(2)])
        .margin(1)
        .split(area);

    if show_targets {
        const PAGE: usize = 6;
        let total = app.action_targets.len();
        let offset = app.confirm_list_offset.min(total.saturating_sub(1));
        let scope = if app.previous_view == ActiveView::Janitor {
            match app.janitor_scope {
                crate::ui::app::JanitorScope::Current => " — scope: current folder",
                crate::ui::app::JanitorScope::Global => " — scope: whole scan",
            }
        } else {
            ""
        };
        info_lines.push(Line::from(Span::styled(
            format!("Targets ({total}){scope} — ↑↓ to inspect:"),
            Style::default()
                .fg(Color::LightCyan)
                .add_modifier(Modifier::BOLD),
        )));
        if offset > 0 {
            info_lines.push(Line::from(Span::styled(
                format!("  … {} more above", offset),
                Style::default().fg(Color::DarkGray),
            )));
        }
        let budget = (popup_width as usize).saturating_sub(10).max(8);
        for target in app.action_targets.iter().skip(offset).take(PAGE) {
            info_lines.push(Line::from(format!(
                "  • {}",
                truncate_path(&sanitize_control_chars(&target.to_string_lossy()), budget)
            )));
        }
        let shown = offset + PAGE.min(total.saturating_sub(offset));
        if shown < total {
            info_lines.push(Line::from(Span::styled(
                format!("  … {} more below", total - shown),
                Style::default().fg(Color::DarkGray),
            )));
        }
    }

    let modal_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(border_color))
        .title(title);

    f.render_widget(modal_block, area);
    f.render_widget(Paragraph::new(info_lines), layout[0]);
    f.render_widget(
        Paragraph::new(prompt_line).alignment(Alignment::Center),
        layout[1],
    );
}

pub(super) fn render_help_modal(f: &mut Frame, screen: Rect) {
    let is_wide = screen.width >= 72;
    let popup_width = if is_wide {
        78.min(screen.width.saturating_sub(2))
    } else {
        screen.width.saturating_sub(2)
    };
    let popup_height = if is_wide {
        20.min(screen.height.saturating_sub(2))
    } else {
        22.min(screen.height.saturating_sub(2))
    };

    let area = Rect {
        x: (screen.width.saturating_sub(popup_width)) / 2,
        y: (screen.height.saturating_sub(popup_height)) / 2,
        width: popup_width,
        height: popup_height,
    };

    f.render_widget(Clear, area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::LightCyan))
        .title(" 👻 ghostdu Keyboard Shortcuts (? or Esc to close) ");

    if is_wide && area.height >= 14 {
        let inner = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .margin(1)
            .split(area);

        let left_col = vec![
            Line::from(Span::styled(
                "NAVIGATION & BROWSING",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(" j / Down    Cursor down"),
            Line::from(" k / Up      Cursor up"),
            Line::from(" PgDn/PgUp   Page down / up"),
            Line::from(" Enter / l   Enter folder"),
            Line::from(" Bksp / h    Parent folder"),
            Line::from(" \\  /  ~     Root / Home"),
            Line::from(" Home / End  Top / Bottom"),
            Line::from(""),
            Line::from(" i / b       Item info / Btrfs"),
            Line::from(" T / J       Top 50 / Janitor"),
            Line::from(" ! / o / y   Shell / Open / Copy"),
            Line::from(" s           Cycle sort order"),
            Line::from(" A           Apparent size"),
            Line::from(" c           Safe-only (🟢)"),
            Line::from(" m           Stale-only (🧊≥180d)"),
            Line::from(" /           Live search / filter"),
            Line::from(" q / Ctrl+C  Quit ghostdu"),
        ];

        let right_col = vec![
            Line::from(Span::styled(
                "SELECTION & REMOVAL",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(" Space       Select / deselect"),
            Line::from(" a           Select all visible"),
            Line::from(" t / w       Move to Wastebin"),
            Line::from(" d / D       Permanent delete"),
            Line::from(""),
            Line::from(Span::styled(
                "SAFETY TIERS & GHOST",
                Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(" 🟢 Safe     Caches, Trash, Dumps"),
            Line::from(" 🟡 Recheck  Deps, AI, ISOs"),
            Line::from(" ⚪ User     Code, personal"),
            Line::from(" 🔴 System   Protected (locked)"),
            Line::from(" Tab / g     Ghost / Docker"),
            Line::from(" v           Preview pane (wide)"),
            Line::from(" e           File types modal"),
            Line::from(" U           Trash restore"),
            Line::from(" f           Duplicate finder"),
            Line::from(" ?           Toggle this help"),
        ];

        f.render_widget(block, area);
        f.render_widget(Paragraph::new(left_col), inner[0]);
        f.render_widget(Paragraph::new(right_col), inner[1]);
    } else {
        let help_text = vec![
            Line::from(Span::styled(
                "NAV: ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from("  j/k: Down/Up │ Enter: Enter │ Bksp: Up │ \\: Root"),
            Line::from("  r: Refresh folder │ R / F5: Full rescan"),
            Line::from(""),
            Line::from(Span::styled(
                "ACTIONS: ",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from("  Space: Sel │ t/w: Trash │ d/D: Delete │ i: Info"),
            Line::from("  !: Shell │ o: Open │ y: Copy │ K: Kill (ghost)"),
            Line::from(""),
            Line::from(Span::styled(
                "SAFETY & MODES: ",
                Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from("  🟢 Safe │ 🟡 Recheck │ ⚪ User │ 🔴 System"),
            Line::from("  c: Safe-Only │ s: Sort │ A: Apparent │ q: Quit"),
        ];
        let widget = Paragraph::new(help_text)
            .block(block)
            .wrap(Wrap { trim: false });
        f.render_widget(widget, area);
    }
}

pub(super) fn render_item_info_modal(f: &mut Frame, app: &App, screen: Rect) {
    let popup_width = 76.min(screen.width.saturating_sub(2));
    let popup_height = 22.min(screen.height.saturating_sub(2));

    let area = Rect {
        x: (screen.width.saturating_sub(popup_width)) / 2,
        y: (screen.height.saturating_sub(popup_height)) / 2,
        width: popup_width,
        height: popup_height,
    };

    f.render_widget(Clear, area);

    let info = match &app.item_info {
        Some(i) => i,
        None => return,
    };

    let is_compact = popup_height < 19;
    let mut lines = Vec::new();

    // Section 1: Item Identification
    let type_badge = if info.is_symlink {
        Span::styled(
            " SYMLINK ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
    } else if info.is_dir {
        Span::styled(
            " DIRECTORY ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Blue)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " FILE ",
            Style::default().fg(Color::White).bg(Color::DarkGray),
        )
    };

    let max_p = (popup_width as usize).saturating_sub(10);
    let trunc_p = truncate_path(
        &sanitize_control_chars(&info.full_path.to_string_lossy()),
        max_p,
    );

    lines.push(Line::from(vec![
        Span::styled(
            "Name: ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            sanitize_control_chars(&info.name),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        type_badge,
    ]));

    lines.push(Line::from(vec![
        Span::styled(
            "Path: ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(trunc_p, Style::default().fg(Color::White)),
    ]));

    if info.ghost_kind.is_ghost() {
        lines.push(Line::from(vec![
            Span::styled(
                "Category: ",
                Style::default()
                    .fg(Color::LightMagenta)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                info.ghost_kind.label(),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("  ["),
            Span::styled(
                info.ghost_kind.badge(),
                Style::default().fg(Color::LightCyan),
            ),
            Span::raw("]"),
        ]));
    }

    let safety_color = match info.delete_safety {
        DeleteSafety::Safe => Color::LightGreen,
        DeleteSafety::Recheck => Color::LightYellow,
        DeleteSafety::System => Color::LightRed,
        DeleteSafety::UserData => Color::White,
    };

    lines.push(Line::from(vec![
        Span::styled(
            "Safety:   ",
            Style::default()
                .fg(safety_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "{} {}",
                info.delete_safety.glyph(),
                info.delete_safety.label()
            ),
            Style::default()
                .fg(safety_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" — {}", info.delete_safety.description()),
            Style::default().fg(Color::DarkGray),
        ),
    ]));

    lines.push(Line::from(vec![
        Span::styled(
            "Reason:   ",
            Style::default()
                .fg(safety_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            info.custom_safety_reason
                .as_deref()
                .unwrap_or_else(|| info.safety_reason.summary()),
            Style::default().fg(Color::White),
        ),
    ]));

    if !is_compact {
        lines.push(Line::from(""));
    }

    // Section 2: Size & Items
    lines.push(Line::from(vec![
        Span::styled(
            "Disk Usage:    ",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "{} ({} B, {} blks)",
                format_size(info.disk_usage),
                info.disk_usage,
                info.blocks_512
            ),
            Style::default().fg(Color::White),
        ),
        // A sparse or inline-extent file really does occupy no blocks, so the
        // zero is honest; without this it reads as a broken figure.
        Span::styled(
            if info.is_zero_block {
                "  (sparse or inline)"
            } else {
                ""
            },
            Style::default().fg(Color::DarkGray),
        ),
        // A truncated scan counted only the visible entries, so the total is
        // a lower bound and must not read as a complete figure.
        Span::styled(
            if info.is_complete {
                ""
            } else {
                "  ⚠ partial scan"
            },
            Style::default().fg(Color::LightYellow),
        ),
    ]));

    lines.push(Line::from(vec![
        Span::styled(
            "Apparent Size: ",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "{} ({} B)",
                format_size(info.apparent_size),
                info.apparent_size
            ),
            Style::default().fg(Color::White),
        ),
    ]));

    if info.is_dir {
        lines.push(Line::from(vec![
            Span::styled(
                "Items Inside:  ",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format_count(info.items_count),
                Style::default().fg(Color::White),
            ),
        ]));
        if let Some(reclaim) = info.safe_reclaimable_bytes {
            lines.push(Line::from(vec![
                Span::styled(
                    "Safe Reclaim:  ",
                    Style::default()
                        .fg(Color::LightGreen)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        "{} (unique 🟢 Safe bytes; no dir blocks/hardlinks)",
                        format_size(reclaim)
                    ),
                    Style::default().fg(Color::White),
                ),
            ]));
        }
    } else if info.nlink > 1 {
        lines.push(Line::from(vec![
            Span::styled(
                "Safe Reclaim:  ",
                Style::default()
                    .fg(Color::LightYellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "0 B (hardlinked ×{}; excluded from 🟢 Safe total)",
                    info.nlink
                ),
                Style::default().fg(Color::White),
            ),
        ]));
    }

    if !is_compact {
        lines.push(Line::from(""));
    }

    // Section 3: Metadata & Permissions
    lines.push(Line::from(vec![
        Span::styled("Mode: ", Style::default().fg(Color::Green)),
        Span::styled(
            format!("{} ({:04o})", info.mode_str, info.mode_octal),
            Style::default().fg(Color::White),
        ),
        Span::raw(" │ "),
        Span::styled(
            format!("UID {}/GID {}", info.uid, info.gid),
            Style::default().fg(Color::White),
        ),
        Span::raw(" │ "),
        Span::styled(
            format!("Ino {}", info.ino),
            Style::default().fg(Color::White),
        ),
    ]));

    if !is_compact {
        lines.push(Line::from(vec![
            Span::styled("Modified: ", Style::default().fg(Color::Green)),
            Span::styled(&info.modified_str, Style::default().fg(Color::White)),
        ]));
    }

    // CoW sharing (Btrfs, --cow flag): logical extent lengths, not a reclaim
    // promise — shared extents stay allocated while snapshots or reflinks
    // reference them, and compressed/delayed extents report lengths without
    // matching physical allocation.
    if let Some((shared, exclusive)) = info.cow_sharing {
        lines.push(Line::from(vec![
            Span::styled("CoW: ", Style::default().fg(Color::Green)),
            Span::styled(
                format!(
                    "{} shared / {} exclusive (logical sizes)",
                    crate::fs::entry::format_size(shared),
                    crate::fs::entry::format_size(exclusive)
                ),
                Style::default().fg(Color::White),
            ),
        ]));
    }

    // Section 4: Filesystem Details
    if let Some(ref fs) = info.fs_info {
        if !is_compact {
            lines.push(Line::from(""));
        }
        let mount_point = fs.mount_point.to_string_lossy();
        lines.push(Line::from(vec![
            Span::styled(
                "FS: ",
                Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                sanitize_control_chars(&fs.device),
                Style::default().fg(Color::White),
            ),
            Span::styled(
                format!(
                    " ({}) on {}",
                    sanitize_control_chars(&fs.fs_type),
                    sanitize_control_chars(&mount_point)
                ),
                Style::default().fg(Color::DarkGray),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("FS Cap: ", Style::default().fg(Color::Magenta)),
            Span::styled(
                format_size(fs.total_bytes),
                Style::default().fg(Color::White),
            ),
            Span::raw(" │ "),
            Span::styled(
                format!(
                    "Used: {} ({:.0}%)",
                    format_size(fs.used_bytes),
                    fs.use_percent
                ),
                Style::default().fg(Color::White),
            ),
            Span::raw(" │ "),
            Span::styled("Free: ", Style::default().fg(Color::Magenta)),
            Span::styled(
                format_size(fs.avail_bytes),
                Style::default()
                    .fg(Color::LightGreen)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
    }

    if !is_compact {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        "Press 'i', 'q', 'r', Enter, or Esc to close / refresh",
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::ITALIC),
    )));

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Cyan))
        .title(" ℹ Item & Filesystem Information ");

    let widget = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false });
    f.render_widget(widget, area);
}

fn select_qgroup_rows(
    entries: &[crate::fs::btrfs::QgroupEntry],
    treeid: u64,
    max_rows: usize,
) -> Vec<&crate::fs::btrfs::QgroupEntry> {
    if entries.len() <= max_rows {
        return entries.iter().collect();
    }
    let selected_pos = entries
        .iter()
        .position(|e| e.level == 0 && e.subvol_id == Some(treeid));
    match selected_pos {
        Some(idx) if idx >= max_rows => {
            let mut rows: Vec<_> = entries.iter().take(max_rows.saturating_sub(1)).collect();
            rows.push(&entries[idx]);
            rows
        }
        _ => entries.iter().take(max_rows).collect(),
    }
}

pub(super) fn render_btrfs_modal(f: &mut Frame, app: &App, screen: Rect) {
    let popup_width = 78.min(screen.width.saturating_sub(2));
    let popup_height = 22.min(screen.height.saturating_sub(2));
    let area = Rect {
        x: (screen.width.saturating_sub(popup_width)) / 2,
        y: (screen.height.saturating_sub(popup_height)) / 2,
        width: popup_width,
        height: popup_height,
    };
    f.render_widget(Clear, area);

    let summary = match &app.btrfs_summary {
        Some(s) => s,
        None => return,
    };

    let inner_rows = popup_height.saturating_sub(2) as usize;
    let is_compact = inner_rows < 19;
    let max_line = (popup_width as usize).saturating_sub(4);
    let max_p = (popup_width as usize).saturating_sub(12);
    let max_qgroup_rows = inner_rows.saturating_sub(11).clamp(1, 4);
    let target_display = truncate_path(
        &sanitize_control_chars(&summary.target.to_string_lossy()),
        max_p,
    );
    let mut lines = vec![Line::from(vec![
        Span::styled(
            "Path: ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(target_display, Style::default().fg(Color::White)),
    ])];

    if let Some(ref note) = summary.note {
        if !is_compact {
            lines.push(Line::from(""));
        }
        lines.push(Line::from(Span::styled(
            crate::fs::entry::truncate_end_by_width(&sanitize_control_chars(note), max_line),
            Style::default().fg(Color::LightYellow),
        )));
    } else if summary.loading {
        if !is_compact {
            lines.push(Line::from(""));
        }
        lines.push(Line::from(Span::styled(
            crate::fs::entry::truncate_end_by_width(
                "Querying Btrfs qgroups and extent tree… (requires CAP_SYS_ADMIN)",
                max_line,
            ),
            Style::default().fg(Color::LightYellow),
        )));
    } else {
        if !is_compact {
            lines.push(Line::from(""));
        }
        lines.push(Line::from(Span::styled(
            "Qgroups (subvolume quota accounting):",
            Style::default()
                .fg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
        )));
        if let Some(qgroups) = &summary.qgroups {
            match qgroups {
                Ok(report) => {
                    let mut status_parts = Vec::new();
                    if report.status.is_inconsistent {
                        status_parts.push("inconsistent");
                    }
                    if report.status.is_simple_mode {
                        status_parts.push("squota");
                    }
                    let status_suffix = if status_parts.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", status_parts.join(", "))
                    };
                    let subvol_line = format!(
                        "  Subvol: {} (treeid={}){}",
                        sanitize_control_chars(&report.subvol.name),
                        report.subvol.treeid,
                        status_suffix
                    );
                    lines.push(Line::from(Span::styled(
                        crate::fs::entry::truncate_end_by_width(&subvol_line, max_line),
                        Style::default().fg(Color::White),
                    )));
                    if report.entries.is_empty() {
                        lines.push(Line::from(Span::styled(
                            "  No qgroup entries reported.",
                            Style::default().fg(Color::DarkGray),
                        )));
                    } else {
                        let rows = select_qgroup_rows(
                            &report.entries,
                            report.subvol.treeid,
                            max_qgroup_rows,
                        );
                        for entry in &rows {
                            let marker = if entry.level == 0
                                && entry.subvol_id == Some(report.subvol.treeid)
                            {
                                " *"
                            } else {
                                ""
                            };
                            let shared = entry
                                .shared_bytes
                                .map(format_size)
                                .unwrap_or_else(|| "n/a".to_string());
                            let row = format!(
                                "  {:<8} rfer {:>9} │ excl {:>9} │ shared {:>9}{}",
                                crate::fs::btrfs::format_qgroup_id(entry.qgroupid),
                                format_size(entry.referenced_bytes),
                                format_size(entry.exclusive_bytes),
                                shared,
                                marker
                            );
                            lines.push(Line::from(Span::styled(
                                crate::fs::entry::truncate_end_by_width(&row, max_line),
                                Style::default().fg(Color::White),
                            )));
                        }
                        if report.entries.len() > rows.len() {
                            lines.push(Line::from(Span::styled(
                                format!(
                                    "  … (+{} more qgroups)",
                                    report.entries.len() - rows.len()
                                ),
                                Style::default().fg(Color::DarkGray),
                            )));
                        }
                    }
                }
                Err(err) => {
                    let msg = format!("  Unavailable: {}", sanitize_control_chars(err));
                    lines.push(Line::from(Span::styled(
                        crate::fs::entry::truncate_end_by_width(&msg, max_line),
                        Style::default().fg(Color::Yellow),
                    )));
                }
            }
        }

        if !is_compact {
            lines.push(Line::from(""));
        }
        lines.push(Line::from(Span::styled(
            "Extents (filesystem-wide CoW accounting):",
            Style::default()
                .fg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
        )));
        if let Some(extents) = &summary.extents {
            match extents {
                Ok(report) => {
                    let data_line = format!(
                        "  Data: {} extents │ {} total ({} excl, {} shared)",
                        report.data_extents,
                        format_size(report.data_total_bytes),
                        format_size(report.data_exclusive_bytes),
                        format_size(report.data_shared_bytes)
                    );
                    let meta_line = format!(
                        "  Meta: {} extents │ {} total ({} excl, {} shared)",
                        report.metadata_extents,
                        format_size(report.metadata_total_bytes),
                        format_size(report.metadata_exclusive_bytes),
                        format_size(report.metadata_shared_bytes)
                    );
                    lines.push(Line::from(Span::styled(
                        crate::fs::entry::truncate_end_by_width(&data_line, max_line),
                        Style::default().fg(Color::White),
                    )));
                    lines.push(Line::from(Span::styled(
                        crate::fs::entry::truncate_end_by_width(&meta_line, max_line),
                        Style::default().fg(Color::White),
                    )));
                    lines.push(Line::from(Span::styled(
                        format!(
                            "  Nodesize: {} │ Max refs: {}",
                            format_size(u64::from(report.fs_nodesize)),
                            report.max_refs
                        ),
                        Style::default().fg(Color::DarkGray),
                    )));
                }
                Err(err) => {
                    let msg = format!("  Unavailable: {}", sanitize_control_chars(err));
                    lines.push(Line::from(Span::styled(
                        crate::fs::entry::truncate_end_by_width(&msg, max_line),
                        Style::default().fg(Color::Yellow),
                    )));
                }
            }
        }

        if let Err(e) = &summary.holders {
            lines.push(Line::from(format!(
                "Snapshot mounts unavailable: {}",
                sanitize_control_chars(e)
            )));
        }
        let snap_holders: Vec<_> = summary
            .holders
            .iter()
            .flatten()
            .filter(|h| h.is_snapshot_like)
            .collect();
        if !snap_holders.is_empty() {
            lines.push(Line::from(Span::styled(
                "Snapshots (read-only):",
                Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD),
            )));
            for h in snap_holders.iter().take(2) {
                let excl = h
                    .exclusive_bytes
                    .map(format_size)
                    .unwrap_or_else(|| "n/a".to_string());
                let sline = format!(
                    "  {} ({}) excl {excl}",
                    sanitize_control_chars(&h.mount_path.to_string_lossy()),
                    sanitize_control_chars(&h.subvol_name),
                );
                lines.push(Line::from(Span::styled(
                    crate::fs::entry::truncate_end_by_width(&sline, max_line),
                    Style::default().fg(Color::White),
                )));
            }
            if snap_holders.len() > 2 {
                lines.push(Line::from(Span::styled(
                    format!("  … (+{} more snapshots)", snap_holders.len() - 2),
                    Style::default().fg(Color::DarkGray),
                )));
            }
        }
    }

    if !is_compact {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        crate::fs::entry::truncate_end_by_width(
            "Press 'b', 'q', Enter, or Esc to close; 'r' to refresh",
            max_line,
        ),
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::ITALIC),
    )));

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Cyan))
        .title(" Btrfs Qgroups & Extents ");
    f.render_widget(Paragraph::new(lines).block(block), area);
}

pub(super) fn render_types_modal(f: &mut Frame, app: &App, screen: Rect) {
    let popup_width = 76.min(screen.width.saturating_sub(2));
    let popup_height = 22.min(screen.height.saturating_sub(2));
    let area = Rect {
        x: (screen.width.saturating_sub(popup_width)) / 2,
        y: (screen.height.saturating_sub(popup_height)) / 2,
        width: popup_width,
        height: popup_height,
    };
    f.render_widget(Clear, area);

    let inner_rows = popup_height.saturating_sub(2) as usize;
    let is_compact = inner_rows < 12;
    let max_rows = inner_rows
        .saturating_sub(if is_compact { 3 } else { 5 })
        .clamp(1, 14);
    let max_line = (popup_width as usize).saturating_sub(4);

    let (scope_label, scope_entry, scope_path) = if app.types_scope_global {
        ("Whole scan", &*app.root_entry, app.root_path.clone())
    } else {
        (
            "Current folder",
            app.current_dir_entry(),
            app.current_path(),
        )
    };
    let mode_label = if app.apparent_size {
        "apparent"
    } else {
        "disk"
    };
    let breakdown = app.types_breakdown(max_rows);
    let unit = breakdown.count_label();

    let header = format!(
        "Scope: {scope_label} ({}) │ {mode_label} │ {} {unit}, {}",
        truncate_path(&sanitize_control_chars(&scope_path.to_string_lossy()), 26),
        format_count_short(breakdown.total_files),
        format_size(breakdown.total_bytes),
    );
    let mut lines = vec![Line::from(Span::styled(
        crate::fs::entry::truncate_end_by_width(&header, max_line),
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    ))];
    if !is_compact {
        lines.push(Line::from(""));
    }

    if breakdown.rows.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No regular files found.",
            Style::default().fg(Color::DarkGray),
        )));
    } else {
        let denom = breakdown.total_bytes.max(1) as f64;
        for row in &breakdown.rows {
            let pct = ((row.bytes as f64 / denom) * 100.0).clamp(0.0, 100.0);
            let filled = ((pct / 100.0) * 10.0).round() as usize;
            let label = crate::fs::entry::truncate_end_by_width(&row.label, 14);
            let text = format!(
                "  {label:<14} [{}{}] {:>5.1}%  {:>9}  ({} {unit})",
                "█".repeat(filled.min(10)),
                "░".repeat(10usize.saturating_sub(filled)),
                pct,
                format_size(row.bytes),
                format_count_short(row.files),
            );
            lines.push(Line::from(Span::styled(
                crate::fs::entry::truncate_end_by_width(&text, max_line),
                Style::default().fg(Color::White),
            )));
        }
        if breakdown.other_types > 0 {
            let pct = ((breakdown.other_bytes as f64 / denom) * 100.0).clamp(0.0, 100.0);
            let text = format!(
                "  Other ({} types) {:>5.1}%  {:>9}  ({} {unit})",
                breakdown.other_types,
                pct,
                format_size(breakdown.other_bytes),
                format_count_short(breakdown.other_files),
            );
            lines.push(Line::from(Span::styled(
                crate::fs::entry::truncate_end_by_width(&text, max_line),
                Style::default().fg(Color::DarkGray),
            )));
        }
    }

    if !is_compact {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        crate::fs::entry::truncate_end_by_width(
            "Tab: scope │ A: disk/apparent │ e, q, Enter, or Esc: close",
            max_line,
        ),
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::ITALIC),
    )));

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Cyan))
        .title(if !scope_entry.is_complete || scope_entry.has_err {
            " Partial scan │ File Types / Extensions "
        } else {
            " File Types / Extensions "
        });
    f.render_widget(Paragraph::new(lines).block(block), area);
}

pub(super) fn render_trash_modal(f: &mut Frame, app: &App, screen: Rect) {
    let popup_width = 78.min(screen.width.saturating_sub(2));
    let popup_height = 22.min(screen.height.saturating_sub(2));
    let area = Rect {
        x: (screen.width.saturating_sub(popup_width)) / 2,
        y: (screen.height.saturating_sub(popup_height)) / 2,
        width: popup_width,
        height: popup_height,
    };
    f.render_widget(Clear, area);

    let inner_rows = popup_height.saturating_sub(2) as usize;
    let max_line = (popup_width as usize).saturating_sub(4);
    let page = inner_rows.saturating_sub(4).max(1);
    let total = app.trash_entries.len();
    let start = super::compute_scroll_window(app.trash_cursor, app.trash_scroll.get(), page, total);
    app.trash_scroll.set(start);

    let mut lines = vec![Line::from(Span::styled(
        format!("Trash entries ({total}) — Enter/r restores without overwrite"),
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    ))];
    lines.push(Line::from(if app.trash_loading() {
        "  Loading Trash… Esc closes the browser."
    } else if app.trash_incomplete {
        "  Partial listing — some entries or sizes are unavailable."
    } else {
        ""
    }));
    if app.trash_entries.is_empty() && !app.trash_incomplete && !app.trash_loading() {
        lines.push(Line::from(Span::styled(
            "  Trash is empty.",
            Style::default().fg(Color::DarkGray),
        )));
    } else {
        for (idx, entry) in app.trash_entries.iter().enumerate().skip(start).take(page) {
            let marker = if idx == app.trash_cursor {
                "▶ "
            } else {
                "  "
            };
            let tag = if entry.orphaned {
                "[ORPHAN]"
            } else if entry.exists_at_dest {
                "[EXISTS]"
            } else {
                ""
            };
            let orig = sanitize_control_chars(&entry.original_path.to_string_lossy()).into_owned();
            let row = format!(
                "{marker}{:>8}  {}  {} {}",
                entry
                    .size
                    .map_or_else(|| "Unknown".to_string(), format_size),
                sanitize_control_chars(&entry.deletion_date)
                    .chars()
                    .take(10)
                    .collect::<String>(),
                truncate_path(&orig, max_line.saturating_sub(34).max(10)),
                tag,
            );
            let style = if idx == app.trash_cursor {
                Style::default()
                    .bg(Color::DarkGray)
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD)
            } else if entry.orphaned || entry.exists_at_dest {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default().fg(Color::White)
            };
            lines.push(Line::from(Span::styled(
                crate::fs::entry::truncate_end_by_width(&row, max_line),
                style,
            )));
        }
    }

    lines.push(Line::from(""));
    let footer = if app.trash_confirm_delete {
        Line::from(Span::styled(
            "Permanently delete selected Trash entry? [y] Yes │ [n / Esc] Cancel",
            Style::default()
                .fg(Color::LightRed)
                .add_modifier(Modifier::BOLD),
        ))
    } else {
        Line::from(Span::styled(
            "j/k: move │ Enter/r: restore │ d: delete │ R: reload │ U/q/Esc: close",
            Style::default()
                .fg(Color::DarkGray)
                .add_modifier(Modifier::ITALIC),
        ))
    };
    lines.push(footer);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Cyan))
        .title(" Trash Restore / Browser ");
    f.render_widget(Paragraph::new(lines).block(block), area);
}

pub(super) fn render_dupes_modal(f: &mut Frame, app: &App, screen: Rect) {
    let popup_width = 78.min(screen.width.saturating_sub(2));
    let popup_height = 22.min(screen.height.saturating_sub(2));
    let area = Rect {
        x: (screen.width.saturating_sub(popup_width)) / 2,
        y: (screen.height.saturating_sub(popup_height)) / 2,
        width: popup_width,
        height: popup_height,
    };
    f.render_widget(Clear, area);

    let inner_rows = popup_height.saturating_sub(2) as usize;
    let max_line = (popup_width as usize).saturating_sub(4);
    let mut lines = Vec::new();

    if app.dupes_loading {
        let progress = app.dupes_progress;
        let phase = if progress.full_total > 0 {
            format!(
                "Verifying full files — {} / {}",
                format_size(progress.full_bytes),
                format_size(progress.full_total)
            )
        } else {
            format!(
                "Sampling files — {} / {}",
                progress.hashed, progress.candidates
            )
        };
        lines.push(Line::from(Span::styled(
            format!("{phase} (min {})", format_size(app.dupes_min_bytes)),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
    } else if let Some(ref report) = app.dupes_report {
        lines.push(Line::from(Span::styled(
            format!(
                "{} duplicate group(s) — est. {} reclaimable (min {})",
                report.groups.len(),
                format_size(report.total_reclaimable_bytes()),
                format_size(app.dupes_min_bytes)
            ),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )));
        if !report.groups.is_empty() {
            lines.push(Line::from(
                "Estimate assumes keeping the first copy and purging the extras.",
            ));
        }
        if !app.root_entry.is_complete {
            lines.push(Line::from("Partial scan — directory scan was incomplete"));
        }
        if report.skipped > 0 {
            lines.push(Line::from(format!(
                "Partial scan — {} skipped during hashing",
                report.skipped
            )));
        }
        if report.has_btrfs_warning {
            lines.push(Line::from(Span::styled(
                "Note: Btrfs reflinks/snapshots may share extents (deleting may free 0 B).",
                Style::default().fg(Color::Yellow),
            )));
        }
        if report.groups.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "  No duplicate files found.",
                Style::default().fg(Color::DarkGray),
            )));
        } else {
            let mut rows = Vec::new();
            for group in &report.groups {
                for file in &group.files {
                    rows.push((group.size, group.short_hex(), file));
                }
            }
            let header_used = lines.len() + 2;
            let page = inner_rows.saturating_sub(header_used).max(1);
            let start = super::compute_scroll_window(
                app.dupes_cursor,
                app.dupes_scroll.get(),
                page,
                rows.len(),
            );
            app.dupes_scroll.set(start);
            for (idx, (size, digest_hex, file)) in rows.iter().enumerate().skip(start).take(page) {
                let marker = if idx == app.dupes_cursor { "▶" } else { " " };
                let box_ch = if file.selected { "[x]" } else { "[ ]" };
                let p = sanitize_control_chars(&file.path.to_string_lossy()).into_owned();
                let prefix = format!(
                    "{marker} {box_ch} {:>8}  {digest_hex}  ",
                    format_size(*size)
                );
                let remaining =
                    max_line.saturating_sub(unicode_width::UnicodeWidthStr::width(prefix.as_str()));
                let line = format!("{prefix}{}", truncate_path(&p, remaining));
                let style = if idx == app.dupes_cursor {
                    Style::default()
                        .bg(Color::DarkGray)
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD)
                } else if file.selected {
                    Style::default().fg(Color::LightYellow)
                } else {
                    Style::default().fg(Color::White)
                };
                lines.push(Line::from(Span::styled(
                    crate::fs::entry::truncate_end_by_width(&line, max_line),
                    style,
                )));
            }
        }
    }

    lines.push(Line::from(""));
    let footer = if app.dupes_confirm_all {
        Line::from(Span::styled(
            "Delete ALL copies in a group? [y] Confirm │ [n / Esc] Cancel",
            Style::default()
                .fg(Color::LightRed)
                .add_modifier(Modifier::BOLD),
        ))
    } else {
        Line::from(Span::styled(
            "j/k: move │ Space: select │ a: extras │ t/Enter: trash │ f/q/Esc: close",
            Style::default()
                .fg(Color::DarkGray)
                .add_modifier(Modifier::ITALIC),
        ))
    };
    lines.push(footer);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Cyan))
        .title(" Duplicate File Finder ");
    f.render_widget(Paragraph::new(lines).block(block), area);
}

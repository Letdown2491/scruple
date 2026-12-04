//! Modern reusable UI primitives built on `egui::Painter` and `Palette`.

use eframe::egui::{
    self, Align2, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Margin, Pos2, Rect,
    Response, RichText, Sense, Shadow, Stroke, Ui, Vec2,
};

use crate::icons::{paint_icon, Icon};
use crate::theme::{font_bold, font_semibold, Palette};

/// Elevated surface card with 12px corner radius and subtle 1px hairline border.
pub fn card<R>(ui: &mut Ui, p: &Palette, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(p.bg_card)
        .stroke(Stroke::new(1.0, p.border_subtle))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        })
        .inner
}

/// Slightly more compact card (14px padding) for dense tables or inner blocks.
pub fn compact_card<R>(ui: &mut Ui, p: &Palette, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(p.bg_card)
        .stroke(Stroke::new(1.0, p.border_subtle))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        })
        .inner
}

/// Recessed sub-surface well for code/addresses/receipts inside a card.
pub fn inset_well<R>(ui: &mut Ui, p: &Palette, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(p.bg_inset)
        .stroke(Stroke::new(1.0, p.border_subtle))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        })
        .inner
}

/// Tracked uppercase micro-heading for card sections.
pub fn card_eyebrow(ui: &mut Ui, p: &Palette, text: &str) {
    ui.label(
        RichText::new(text.to_uppercase())
            .font(FontId::new(10.5, font_semibold()))
            .color(p.text_muted),
    );
}

/// Section divider heading inside forms/dialogs.
pub fn section_heading(ui: &mut Ui, p: &Palette, text: &str) {
    ui.add_space(10.0);
    card_eyebrow(ui, p, text);
    ui.add_space(4.0);
    hairline(ui, p);
    ui.add_space(6.0);
}

/// Clean 1px hairline horizontal divider.
pub fn hairline(ui: &mut Ui, p: &Palette) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().line_segment(
        [
            Pos2::new(rect.min.x, rect.center().y),
            Pos2::new(rect.max.x, rect.center().y),
        ],
        Stroke::new(1.0, p.border_subtle),
    );
}

/// Sleek rounded pill badge with soft tinted fill & subtle colored border.
pub fn pill_badge(ui: &mut Ui, p: &Palette, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(p.tint(color))
        .stroke(Stroke::new(1.0, p.tint_border(color)))
        .corner_radius(CornerRadius::same(100))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .font(FontId::new(11.0, font_semibold()))
                    .color(color),
            );
        });
}

/// Compact pill tag with dot indicator (e.g. Live, Syncing, Mining).
pub fn status_pill(ui: &mut Ui, p: &Palette, text: &str, color: Color32, pulse: bool) {
    egui::Frame::new()
        .fill(p.tint(color))
        .stroke(Stroke::new(1.0, p.tint_border(color)))
        .corner_radius(CornerRadius::same(100))
        .inner_margin(Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                status_dot(ui, color, pulse);
                ui.label(
                    RichText::new(text)
                        .font(FontId::new(11.5, font_semibold()))
                        .color(color),
                );
            });
        });
}

/// Crisp status indicator dot with optional breathing pulse halo.
pub fn status_dot(ui: &mut Ui, color: Color32, pulse: bool) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    let c = rect.center();
    if pulse {
        let t = ui.ctx().input(|i| i.time) as f32;
        let phase = (t * 2.4).sin() * 0.5 + 0.5;
        let halo_r = 3.5 + phase * 3.0;
        let alpha = ((1.0 - phase) * 90.0) as u8;
        ui.painter().circle_filled(
            c,
            halo_r,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha),
        );
    }
    ui.painter().circle_filled(c, 3.2, color);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonTone {
    Primary,
    Secondary,
    Danger,
    Subtle,
}

/// Modern styled button with optional leading vector icon and consistent height/padding.
pub fn action_button(
    ui: &mut Ui,
    p: &Palette,
    label: &str,
    icon: Option<Icon>,
    tone: ButtonTone,
    enabled: bool,
    full_width: bool,
) -> Response {
    let height = 34.0;
    let font_id = FontId::new(13.0, font_semibold());
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font_id.clone(), Color32::WHITE);
    let icon_w = if icon.is_some() { 15.0 + 7.0 } else { 0.0 };
    let desired_w = if full_width {
        ui.available_width()
    } else {
        (galley.size().x + icon_w + 26.0).max(74.0)
    };
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(desired_w, height),
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    let resp = if enabled {
        resp.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        resp
    };

    let hovered = enabled && resp.hovered();
    let active = enabled && resp.is_pointer_button_down_on();

    let (fill, stroke, fg) = match tone {
        ButtonTone::Primary => {
            if !enabled {
                (
                    p.bg_elevated,
                    Stroke::new(1.0, p.border_subtle),
                    p.text_muted,
                )
            } else if active {
                (p.accent_active, Stroke::NONE, p.text_on_accent)
            } else if hovered {
                (p.accent_hover, Stroke::NONE, p.text_on_accent)
            } else {
                (p.accent, Stroke::NONE, p.text_on_accent)
            }
        }
        ButtonTone::Secondary => {
            if !enabled {
                (p.bg_inset, Stroke::new(1.0, p.border_subtle), p.text_muted)
            } else if active {
                (
                    p.bg_active,
                    Stroke::new(1.0, p.border_strong),
                    p.text_primary,
                )
            } else if hovered {
                (
                    p.bg_hover,
                    Stroke::new(1.0, p.border_strong),
                    p.text_primary,
                )
            } else {
                (
                    p.bg_elevated,
                    Stroke::new(1.0, p.border_default),
                    p.text_primary,
                )
            }
        }
        ButtonTone::Danger => {
            if !enabled {
                (p.bg_inset, Stroke::new(1.0, p.border_subtle), p.text_muted)
            } else if active {
                (
                    Color32::from_rgba_unmultiplied(p.danger.r(), p.danger.g(), p.danger.b(), 64),
                    Stroke::new(1.0, p.danger),
                    p.danger,
                )
            } else if hovered {
                (
                    Color32::from_rgba_unmultiplied(p.danger.r(), p.danger.g(), p.danger.b(), 48),
                    Stroke::new(1.0, p.danger),
                    p.danger,
                )
            } else {
                (
                    p.tint(p.danger),
                    Stroke::new(1.0, p.tint_border(p.danger)),
                    p.danger,
                )
            }
        }
        ButtonTone::Subtle => {
            if !enabled {
                (Color32::TRANSPARENT, Stroke::NONE, p.text_muted)
            } else if active {
                (p.bg_active, Stroke::NONE, p.text_primary)
            } else if hovered {
                (p.bg_hover, Stroke::NONE, p.text_primary)
            } else {
                (Color32::TRANSPARENT, Stroke::NONE, p.text_secondary)
            }
        }
    };

    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(8),
        fill,
        stroke,
        egui::StrokeKind::Inside,
    );

    let total_content_w = galley.size().x + icon_w;
    let mut x = rect.center().x - total_content_w * 0.5;
    if let Some(ic) = icon {
        let ic_rect =
            Rect::from_center_size(Pos2::new(x + 7.5, rect.center().y), Vec2::splat(14.5));
        paint_icon(painter, ic_rect, ic, fg);
        x += icon_w;
    }
    painter.text(
        Pos2::new(x, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font_id,
        fg,
    );

    resp
}

/// Compact small pill button (26px height) for inline table / toolbar actions.
pub fn small_pill_button(
    ui: &mut Ui,
    p: &Palette,
    label: &str,
    icon: Option<Icon>,
    accent: Option<Color32>,
) -> Response {
    let height = 25.0;
    let font_id = FontId::new(11.5, font_semibold());
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font_id.clone(), Color32::WHITE);
    let icon_w = if icon.is_some() { 12.0 + 5.0 } else { 0.0 };
    let desired_w = galley.size().x + icon_w + 16.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(desired_w, height), Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);

    let hovered = resp.hovered();
    let (fill, stroke, fg) = if let Some(col) = accent {
        (
            if hovered {
                Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 46)
            } else {
                p.tint(col)
            },
            Stroke::new(1.0, p.tint_border(col)),
            col,
        )
    } else {
        (
            if hovered { p.bg_hover } else { p.bg_elevated },
            Stroke::new(
                1.0,
                if hovered {
                    p.border_strong
                } else {
                    p.border_default
                },
            ),
            if hovered {
                p.text_primary
            } else {
                p.text_secondary
            },
        )
    };

    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(6),
        fill,
        stroke,
        egui::StrokeKind::Inside,
    );

    let total_w = galley.size().x + icon_w;
    let mut x = rect.center().x - total_w * 0.5;
    if let Some(ic) = icon {
        let ic_rect =
            Rect::from_center_size(Pos2::new(x + 6.0, rect.center().y), Vec2::splat(12.0));
        paint_icon(painter, ic_rect, ic, fg);
        x += icon_w;
    }
    painter.text(
        Pos2::new(x, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font_id,
        fg,
    );

    resp
}

/// Square icon-only ghost button with tooltip.
pub fn icon_button(ui: &mut Ui, p: &Palette, icon: Icon, size: f32, tooltip: &str) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let resp = resp
        .on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text(tooltip);

    let hovered = resp.hovered();
    let fill = if resp.is_pointer_button_down_on() {
        p.bg_active
    } else if hovered {
        p.bg_hover
    } else {
        Color32::TRANSPARENT
    };
    let stroke = if hovered {
        Stroke::new(1.0, p.border_subtle)
    } else {
        Stroke::NONE
    };
    let fg = if hovered {
        p.text_primary
    } else {
        p.text_secondary
    };

    ui.painter().rect(
        rect,
        CornerRadius::same(7),
        fill,
        stroke,
        egui::StrokeKind::Inside,
    );
    let ic_rect = Rect::from_center_size(rect.center(), Vec2::splat(size * 0.54));
    paint_icon(ui.painter(), ic_rect, icon, fg);
    resp
}

/// Sidebar navigation row with active sage pill highlight and left accent indicator.
pub fn nav_item(
    ui: &mut Ui,
    p: &Palette,
    selected: bool,
    icon: Icon,
    label: &str,
    badge_text: Option<&str>,
    live_dot: Option<Color32>,
) -> Response {
    let width = ui.available_width();
    let height = 32.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);

    let hovered = resp.hovered();
    let fill = if selected {
        p.accent_tint
    } else if hovered {
        p.bg_hover
    } else {
        Color32::TRANSPARENT
    };
    let stroke = if selected {
        Stroke::new(1.0, p.accent_border)
    } else {
        Stroke::NONE
    };
    let fg = if selected {
        if p.dark {
            p.text_primary
        } else {
            p.accent_active
        }
    } else if hovered {
        p.text_primary
    } else {
        p.text_secondary
    };
    let icon_col = if selected { p.accent } else { fg };

    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(8),
        fill,
        stroke,
        egui::StrokeKind::Inside,
    );

    if selected {
        let bar = Rect::from_min_size(
            Pos2::new(rect.min.x + 1.0, rect.min.y + 7.0),
            Vec2::new(3.0, rect.height() - 14.0),
        );
        painter.rect_filled(bar, CornerRadius::same(2), p.accent);
    }

    let ic_rect = Rect::from_center_size(
        Pos2::new(rect.min.x + 20.0, rect.center().y),
        Vec2::splat(15.5),
    );
    paint_icon(painter, ic_rect, icon, icon_col);

    painter.text(
        Pos2::new(rect.min.x + 36.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::new(
            13.0,
            if selected {
                font_semibold()
            } else {
                FontFamily::Proportional
            },
        ),
        fg,
    );

    let mut right_x = rect.max.x - 10.0;
    if let Some(dot_col) = live_dot {
        painter.circle_filled(Pos2::new(right_x - 3.0, rect.center().y), 3.5, dot_col);
        right_x -= 14.0;
    }
    if let Some(bt) = badge_text {
        let font = FontId::new(10.5, font_semibold());
        let g = painter.layout_no_wrap(bt.to_owned(), font.clone(), p.text_secondary);
        let bw = g.size().x + 12.0;
        let bh = 18.0;
        let b_rect = Rect::from_min_size(
            Pos2::new(right_x - bw, rect.center().y - bh * 0.5),
            Vec2::new(bw, bh),
        );
        painter.rect(
            b_rect,
            CornerRadius::same(9),
            if selected {
                p.tint(p.accent)
            } else {
                p.bg_elevated
            },
            Stroke::new(
                1.0,
                if selected {
                    p.accent_border
                } else {
                    p.border_subtle
                },
            ),
            egui::StrokeKind::Inside,
        );
        painter.text(
            b_rect.center(),
            Align2::CENTER_CENTER,
            bt,
            font,
            if selected { p.accent } else { p.text_secondary },
        );
    }

    resp
}

/// Modern segmented pill control (replaces clunky combo boxes & plain selectable labels).
pub fn segmented_control<T: Copy + PartialEq>(
    ui: &mut Ui,
    p: &Palette,
    current: &mut T,
    options: &[(T, &str)],
) -> bool {
    let mut changed = false;
    egui::Frame::new()
        .fill(p.bg_inset)
        .stroke(Stroke::new(1.0, p.border_subtle))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for (val, text) in options {
                    let selected = *current == *val;
                    let font = FontId::new(
                        12.0,
                        if selected {
                            font_semibold()
                        } else {
                            FontFamily::Proportional
                        },
                    );
                    let galley = ui.painter().layout_no_wrap(
                        (*text).to_owned(),
                        font.clone(),
                        Color32::WHITE,
                    );
                    let w = galley.size().x + 18.0;
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 24.0), Sense::click());
                    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);

                    let fill = if selected {
                        p.bg_elevated
                    } else if resp.hovered() {
                        p.bg_hover
                    } else {
                        Color32::TRANSPARENT
                    };
                    let stroke = if selected {
                        Stroke::new(1.0, p.border_default)
                    } else {
                        Stroke::NONE
                    };
                    let fg = if selected || resp.hovered() {
                        p.text_primary
                    } else {
                        p.text_secondary
                    };

                    ui.painter().rect(
                        rect,
                        CornerRadius::same(6),
                        fill,
                        stroke,
                        egui::StrokeKind::Inside,
                    );
                    ui.painter()
                        .text(rect.center(), Align2::CENTER_CENTER, *text, font, fg);

                    if resp.clicked() && !selected {
                        *current = *val;
                        changed = true;
                    }
                }
            });
        });
    changed
}

/// Clean KPI metric tile with subtle accent indicator dot, tracked title, bold value, and subtext.
pub fn metric_tile(
    ui: &mut Ui,
    p: &Palette,
    title: &str,
    value: &str,
    subtitle: Option<&str>,
    accent: Color32,
    width: f32,
) {
    egui::Frame::new()
        .fill(p.bg_inset)
        .stroke(Stroke::new(1.0, p.border_subtle))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 11))
        .show(ui, |ui| {
            ui.set_width((width - 30.0).max(100.0));
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                ui.painter().circle_filled(dot_r.center(), 3.0, accent);
                ui.label(
                    RichText::new(title.to_uppercase())
                        .font(FontId::new(10.5, font_semibold()))
                        .color(p.text_muted),
                );
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(value)
                    .font(FontId::new(16.5, font_bold()))
                    .color(p.text_primary),
            );
            if let Some(sub) = subtitle {
                ui.add_space(1.0);
                ui.label(
                    RichText::new(sub)
                        .font(FontId::new(11.0, FontFamily::Monospace))
                        .color(p.text_muted),
                );
            }
        });
}

/// Circular directional icon badge for transactions (Received, Sent, Mined, Self).
pub fn tx_direction_icon(ui: &mut Ui, p: &Palette, icon: Icon, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::hover());
    ui.painter()
        .circle_filled(rect.center(), 13.5, p.tint(color));
    ui.painter()
        .circle_stroke(rect.center(), 13.5, Stroke::new(1.0, p.tint_border(color)));
    let ic = Rect::from_center_size(rect.center(), Vec2::splat(13.5));
    paint_icon(ui.painter(), ic, icon, color);
}

/// Real-time filled sparkline graph rendered natively via `egui::Painter`.
pub fn sparkline_chart(ui: &mut Ui, p: &Palette, samples: &[u64], color: Color32, height: f32) {
    let width = ui.available_width().max(100.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();

    painter.rect(
        rect,
        CornerRadius::same(8),
        p.bg_inset,
        Stroke::new(1.0, p.border_subtle),
        egui::StrokeKind::Inside,
    );

    let pad_x = 8.0;
    let pad_y = 8.0;
    let inner = rect.shrink2(Vec2::new(pad_x, pad_y));

    // Subtle horizontal guide lines
    for frac in [0.25_f32, 0.5, 0.75] {
        let y = inner.min.y + inner.height() * frac;
        painter.line_segment(
            [Pos2::new(inner.min.x, y), Pos2::new(inner.max.x, y)],
            Stroke::new(
                1.0,
                Color32::from_rgba_unmultiplied(
                    p.border_subtle.r(),
                    p.border_subtle.g(),
                    p.border_subtle.b(),
                    140,
                ),
            ),
        );
    }

    if samples.len() < 2 || samples.iter().all(|&v| v == 0) {
        painter.text(
            inner.center(),
            Align2::CENTER_CENTER,
            "Hashrate telemetry will chart here while mining",
            FontId::new(11.0, FontFamily::Proportional),
            p.text_muted,
        );
        return;
    }

    let max_val = samples.iter().copied().max().unwrap_or(1).max(1) as f32;
    let n = samples.len();
    let mut pts = Vec::with_capacity(n);
    for (i, &val) in samples.iter().enumerate() {
        let t = i as f32 / (n - 1) as f32;
        let x = inner.min.x + t * inner.width();
        let norm = (val as f32 / (max_val * 1.12)).clamp(0.0, 1.0);
        let y = inner.max.y - norm * inner.height();
        pts.push(Pos2::new(x, y));
    }

    // Soft tinted area polygon under the sparkline
    let area_fill = Color32::from_rgba_unmultiplied(
        color.r(),
        color.g(),
        color.b(),
        if p.dark { 28 } else { 32 },
    );
    let mut mesh = egui::Mesh::default();
    for i in 0..pts.len() - 1 {
        let a = pts[i];
        let b = pts[i + 1];
        let base_a = Pos2::new(a.x, inner.max.y);
        let base_b = Pos2::new(b.x, inner.max.y);
        let idx = mesh.vertices.len() as u32;
        mesh.colored_vertex(a, area_fill);
        mesh.colored_vertex(b, area_fill);
        mesh.colored_vertex(base_b, Color32::TRANSPARENT);
        mesh.colored_vertex(base_a, Color32::TRANSPARENT);
        mesh.add_triangle(idx, idx + 1, idx + 2);
        mesh.add_triangle(idx, idx + 2, idx + 3);
    }
    painter.add(egui::Shape::mesh(mesh));

    // Crisp stroke line
    painter.add(egui::Shape::line(pts.clone(), Stroke::new(1.8, color)));

    // Live terminal dot
    if let Some(&last) = pts.last() {
        painter.circle_filled(
            last,
            5.0,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 65),
        );
        painter.circle_filled(last, 2.8, color);
    }

    // Peak label in top-right
    painter.text(
        Pos2::new(inner.max.x - 2.0, inner.min.y),
        Align2::RIGHT_TOP,
        format!("peak {} H/s", max_val as u64),
        FontId::new(10.5, FontFamily::Monospace),
        p.text_muted,
    );
}

/// Rounded, shadowed white QR card with crisp module rendering.
pub fn qr_card(ui: &mut Ui, p: &Palette, text: &str, size: f32) {
    match qrcode::QrCode::new(text.as_bytes()) {
        Ok(code) => {
            let colors = code.to_colors();
            let w = code.width();
            let quiet = 3usize;
            let n = w + quiet * 2;
            let cell = size / n as f32;
            let outer_pad = 10.0;
            let (outer_rect, _) =
                ui.allocate_exact_size(Vec2::splat(size + outer_pad * 2.0), Sense::hover());
            let painter = ui.painter();
            painter.rect(
                outer_rect,
                CornerRadius::same(14),
                Color32::WHITE,
                Stroke::new(1.0, p.border_default),
                egui::StrokeKind::Outside,
            );
            let inner_min = outer_rect.min + Vec2::splat(outer_pad);
            let origin = inner_min + Vec2::splat(quiet as f32 * cell);
            let dark_col = Color32::from_rgb(16, 22, 18);
            for y in 0..w {
                for x in 0..w {
                    if colors[y * w + x] == qrcode::Color::Dark {
                        let min = origin + Vec2::new(x as f32 * cell, y as f32 * cell);
                        painter.rect_filled(
                            Rect::from_min_size(min, Vec2::splat(cell + 0.35)),
                            0.5,
                            dark_col,
                        );
                    }
                }
            }
        }
        Err(e) => {
            ui.label(RichText::new(format!("QR error: {e}")).color(p.danger));
        }
    }
}

/// Thin horizontal progress bar with rounded ends and smooth accent fill.
pub fn progress_bar(ui: &mut Ui, p: &Palette, frac: f32, fill_color: Color32, height: f32) {
    let width = ui.available_width().max(40.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let radius = CornerRadius::same((height * 0.5).ceil() as u8);
    ui.painter().rect(
        rect,
        radius,
        p.bg_inset,
        Stroke::new(1.0, p.border_subtle),
        egui::StrokeKind::Inside,
    );
    let clamped = frac.clamp(0.0, 1.0);
    if clamped > 0.0 {
        let fill_w = (rect.width() * clamped).max(height);
        let fill_rect =
            Rect::from_min_size(rect.min, Vec2::new(fill_w.min(rect.width()), rect.height()));
        ui.painter().rect_filled(fill_rect, radius, fill_color);
    }
}

/// Styled search input box with leading magnifying glass icon.
pub fn search_input(ui: &mut Ui, p: &Palette, query: &mut String, hint: &str, width: f32) {
    egui::Frame::new()
        .fill(p.bg_inset)
        .stroke(Stroke::new(1.0, p.border_default))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(9, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let (ic_r, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                paint_icon(ui.painter(), ic_r, Icon::Search, p.text_muted);
                ui.add(
                    egui::TextEdit::singleline(query)
                        .frame(egui::Frame::NONE)
                        .hint_text(RichText::new(hint).color(p.text_muted))
                        .desired_width((width - 28.0).max(80.0)),
                );
            });
        });
}

/// Render a full-viewport translucent scrim + centered elevated modern modal dialog.
/// Returns `true` if the user dismissed the modal via the close button or Escape key.
pub fn show_modal(
    ctx: &egui::Context,
    p: &Palette,
    id: &str,
    title: &str,
    subtitle: Option<&str>,
    width: f32,
    add_body: impl FnOnce(&mut Ui),
) -> bool {
    let screen = ctx.content_rect();
    let mut dismissed = false;

    // 1. Backdrop scrim
    egui::Area::new(egui::Id::unique((id, "scrim")))
        .order(egui::Order::Middle)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, _resp) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter().rect_filled(rect, 0.0, p.scrim);
        });

    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        dismissed = true;
    }

    // 2. Centered elevated modal surface
    egui::Area::new(egui::Id::unique((id, "surface")))
        .order(egui::Order::Foreground)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(p.bg_card)
                .stroke(Stroke::new(1.0, p.border_default))
                .corner_radius(CornerRadius::same(16))
                .shadow(Shadow {
                    offset: [0, 18],
                    blur: 42,
                    spread: 0,
                    color: p.shadow_color,
                })
                .inner_margin(Margin::same(22))
                .show(ui, |ui| {
                    ui.set_width(width.min(screen.width() - 48.0));

                    // Modal header
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            ui.label(
                                RichText::new(title)
                                    .font(FontId::new(17.0, font_bold()))
                                    .color(p.text_primary),
                            );
                            if let Some(sub) = subtitle {
                                ui.label(
                                    RichText::new(sub)
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(p.text_secondary),
                                );
                            }
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                            if icon_button(ui, p, Icon::Close, 28.0, "Close (Esc)").clicked() {
                                dismissed = true;
                            }
                        });
                    });

                    ui.add_space(12.0);
                    hairline(ui, p);
                    ui.add_space(14.0);

                    add_body(ui);
                });
        });

    dismissed
}

/// Floating toast notification anchored at the bottom-right of the viewport.
/// Returns `true` if the user clicked dismiss.
pub fn show_toast(ctx: &egui::Context, p: &Palette, is_err: bool, msg: &str) -> bool {
    let mut dismiss = false;
    let accent = if is_err { p.danger } else { p.success };
    let icon = if is_err { Icon::Alert } else { Icon::Check };

    egui::Area::new(egui::Id::unique("scruple_toast"))
        .order(egui::Order::Tooltip)
        .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-18.0, -18.0))
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(p.bg_elevated)
                .stroke(Stroke::new(1.0, p.tint_border(accent)))
                .corner_radius(CornerRadius::same(11))
                .shadow(Shadow {
                    offset: [0, 8],
                    blur: 24,
                    spread: 0,
                    color: p.shadow_color,
                })
                .inner_margin(Margin::symmetric(13, 10))
                .show(ui, |ui| {
                    ui.set_max_width(520.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 9.0;
                        let (badge_r, _) =
                            ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
                        ui.painter()
                            .circle_filled(badge_r.center(), 10.5, p.tint(accent));
                        paint_icon(
                            ui.painter(),
                            Rect::from_center_size(badge_r.center(), Vec2::splat(12.0)),
                            icon,
                            accent,
                        );
                        ui.label(
                            RichText::new(msg)
                                .font(FontId::new(12.5, font_semibold()))
                                .color(p.text_primary),
                        );
                        if icon_button(ui, p, Icon::Close, 22.0, "Dismiss").clicked() {
                            dismiss = true;
                        }
                    });
                });
        });
    dismiss
}

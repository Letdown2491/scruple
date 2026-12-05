//! Procedural Lucide-style vector icons and Scruple `℈` brand mark rendered directly
//! via `egui::Painter` — 100% pure Rust, crisp at every DPI.

use std::f32::consts::PI;

use eframe::egui::{self, Color32, FontFamily, FontId, Painter, Pos2, Rect, Stroke, Vec2};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Overview,
    Send,
    Receive,
    Activity,
    Coins,
    Addresses,
    Multisig,
    Node,
    Cpu,
    Wallet,
    Lock,
    Unlock,
    Plus,
    Import,
    Refresh,
    Copy,
    Check,
    Qr,
    Search,
    Trash,
    Sun,
    Moon,
    ArrowUpRight,
    ArrowDownLeft,
    Repeat,
    Close,
    Alert,
    Snowflake,
    Key,
    ExternalLink,
}

/// Paint a crisp 1.5px-stroke vector icon centered inside `rect`.
pub fn paint_icon(painter: &Painter, rect: Rect, icon: Icon, color: Color32) {
    let s = rect.width().min(rect.height());
    let c = rect.center();
    let sw = (s * 0.095).clamp(1.25, 2.0);
    let stroke = Stroke::new(sw, color);
    let p = |nx: f32, ny: f32| Pos2::new(c.x + (nx - 0.5) * s, c.y + (ny - 0.5) * s);

    match icon {
        Icon::Overview => {
            // 2x2 rounded grid
            let gap = s * 0.10;
            let cell = (s * 0.72 - gap) * 0.5;
            let start = c - Vec2::splat(cell + gap * 0.5);
            let r = (s * 0.10).max(1.5);
            for row in 0..2 {
                for col in 0..2 {
                    let min =
                        start + Vec2::new(col as f32 * (cell + gap), row as f32 * (cell + gap));
                    painter.rect_stroke(
                        Rect::from_min_size(min, Vec2::splat(cell)),
                        r,
                        stroke,
                        egui::StrokeKind::Middle,
                    );
                }
            }
        }
        Icon::Send | Icon::ArrowUpRight => {
            let a = p(0.24, 0.76);
            let b = p(0.76, 0.24);
            painter.line_segment([a, b], stroke);
            painter.line_segment([p(0.36, 0.24), b], stroke);
            painter.line_segment([p(0.76, 0.64), b], stroke);
        }
        Icon::Receive | Icon::ArrowDownLeft => {
            let a = p(0.76, 0.24);
            let b = p(0.24, 0.76);
            painter.line_segment([a, b], stroke);
            painter.line_segment([p(0.64, 0.76), b], stroke);
            painter.line_segment([p(0.24, 0.36), b], stroke);
        }
        Icon::Activity => {
            // ECG / pulse line
            let pts = vec![
                p(0.10, 0.52),
                p(0.28, 0.52),
                p(0.40, 0.22),
                p(0.58, 0.78),
                p(0.70, 0.52),
                p(0.90, 0.52),
            ];
            painter.add(egui::Shape::line(pts, stroke));
        }
        Icon::Coins => {
            // Layered coin disc / cylinder
            let r_x = s * 0.32;
            let r_y = s * 0.12;
            paint_ellipse(painter, Pos2::new(c.x, c.y - s * 0.18), r_x, r_y, stroke);
            paint_arc_bottom(painter, Pos2::new(c.x, c.y + s * 0.02), r_x, r_y, stroke);
            paint_arc_bottom(painter, Pos2::new(c.x, c.y + s * 0.22), r_x, r_y, stroke);
            painter.line_segment(
                [
                    Pos2::new(c.x - r_x, c.y - s * 0.18),
                    Pos2::new(c.x - r_x, c.y + s * 0.22),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x + r_x, c.y - s * 0.18),
                    Pos2::new(c.x + r_x, c.y + s * 0.22),
                ],
                stroke,
            );
        }
        Icon::Addresses => {
            // Address book / key lines
            let book = Rect::from_min_max(p(0.18, 0.14), p(0.84, 0.86));
            painter.rect_stroke(book, s * 0.10, stroke, egui::StrokeKind::Middle);
            painter.line_segment([p(0.32, 0.14), p(0.32, 0.86)], stroke);
            painter.line_segment([p(0.45, 0.38), p(0.72, 0.38)], stroke);
            painter.line_segment([p(0.45, 0.54), p(0.72, 0.54)], stroke);
            painter.line_segment([p(0.45, 0.70), p(0.62, 0.70)], stroke);
        }
        Icon::Multisig => {
            let pts = vec![
                p(0.50, 0.12),
                p(0.82, 0.24),
                p(0.80, 0.54),
                p(0.66, 0.76),
                p(0.50, 0.88),
                p(0.34, 0.76),
                p(0.20, 0.54),
                p(0.18, 0.24),
                p(0.50, 0.12),
            ];
            painter.add(egui::Shape::line(pts, stroke));
            painter.line_segment([p(0.37, 0.50), p(0.46, 0.60)], stroke);
            painter.line_segment([p(0.46, 0.60), p(0.65, 0.40)], stroke);
        }
        Icon::Node => {
            // 3 connected network nodes
            let top = p(0.50, 0.22);
            let bl = p(0.22, 0.74);
            let br = p(0.78, 0.74);
            let nr = s * 0.11;
            painter.line_segment(
                [
                    top + Vec2::new(-nr * 0.5, nr * 0.8),
                    bl + Vec2::new(nr * 0.5, -nr * 0.8),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    top + Vec2::new(nr * 0.5, nr * 0.8),
                    br + Vec2::new(-nr * 0.5, -nr * 0.8),
                ],
                stroke,
            );
            painter.line_segment([bl + Vec2::new(nr, 0.0), br + Vec2::new(-nr, 0.0)], stroke);
            painter.circle_stroke(top, nr, stroke);
            painter.circle_stroke(bl, nr, stroke);
            painter.circle_stroke(br, nr, stroke);
        }
        Icon::Cpu => {
            let body = Rect::from_min_max(p(0.26, 0.26), p(0.74, 0.74));
            painter.rect_stroke(body, s * 0.08, stroke, egui::StrokeKind::Middle);
            let core = Rect::from_min_max(p(0.40, 0.40), p(0.60, 0.60));
            painter.rect_filled(core, s * 0.04, color);
            for t in [0.38, 0.62] {
                painter.line_segment([p(t, 0.12), p(t, 0.26)], stroke);
                painter.line_segment([p(t, 0.74), p(t, 0.88)], stroke);
                painter.line_segment([p(0.12, t), p(0.26, t)], stroke);
                painter.line_segment([p(0.74, t), p(0.88, t)], stroke);
            }
        }
        Icon::Wallet => {
            let body = Rect::from_min_max(p(0.14, 0.24), p(0.86, 0.80));
            painter.rect_stroke(body, s * 0.12, stroke, egui::StrokeKind::Middle);
            let clasp = Rect::from_min_max(p(0.60, 0.44), p(0.86, 0.62));
            painter.rect_stroke(clasp, s * 0.06, stroke, egui::StrokeKind::Middle);
            painter.circle_filled(p(0.70, 0.53), (s * 0.045).max(1.2), color);
        }
        Icon::Lock | Icon::Unlock => {
            let body = Rect::from_min_max(p(0.22, 0.46), p(0.78, 0.86));
            painter.rect_stroke(body, s * 0.09, stroke, egui::StrokeKind::Middle);
            let arch_c = p(0.50, 0.36);
            let r = s * 0.16;
            if matches!(icon, Icon::Lock) {
                paint_arc_top(painter, arch_c, r, r, stroke);
                painter.line_segment([Pos2::new(arch_c.x - r, arch_c.y), p(0.34, 0.46)], stroke);
                painter.line_segment([Pos2::new(arch_c.x + r, arch_c.y), p(0.66, 0.46)], stroke);
            } else {
                paint_arc_top(painter, arch_c, r, r, stroke);
                painter.line_segment([Pos2::new(arch_c.x - r, arch_c.y), p(0.34, 0.46)], stroke);
            }
            painter.circle_filled(p(0.50, 0.66), (s * 0.055).max(1.3), color);
        }
        Icon::Plus => {
            painter.line_segment([p(0.50, 0.20), p(0.50, 0.80)], stroke);
            painter.line_segment([p(0.20, 0.50), p(0.80, 0.50)], stroke);
        }
        Icon::Import => {
            painter.line_segment([p(0.50, 0.18), p(0.50, 0.66)], stroke);
            painter.line_segment([p(0.32, 0.48), p(0.50, 0.66)], stroke);
            painter.line_segment([p(0.68, 0.48), p(0.50, 0.66)], stroke);
            let tray = vec![p(0.18, 0.64), p(0.18, 0.82), p(0.82, 0.82), p(0.82, 0.64)];
            painter.add(egui::Shape::line(tray, stroke));
        }
        Icon::Refresh => {
            let r = s * 0.30;
            paint_arc(painter, c, r, -PI * 0.82, PI * 0.62, stroke);
            painter.line_segment([p(0.74, 0.22), p(0.80, 0.40)], stroke);
            painter.line_segment([p(0.60, 0.38), p(0.80, 0.40)], stroke);
        }
        Icon::Copy => {
            let back = Rect::from_min_max(p(0.34, 0.16), p(0.84, 0.68));
            painter.rect_stroke(back, s * 0.08, stroke, egui::StrokeKind::Middle);
            let front = Rect::from_min_max(p(0.16, 0.34), p(0.66, 0.84));
            painter.rect_stroke(front, s * 0.08, stroke, egui::StrokeKind::Middle);
        }
        Icon::Check => {
            let pts = vec![p(0.20, 0.52), p(0.42, 0.74), p(0.82, 0.28)];
            painter.add(egui::Shape::line(pts, stroke));
        }
        Icon::Qr => {
            let tl = Rect::from_min_max(p(0.16, 0.16), p(0.44, 0.44));
            let tr = Rect::from_min_max(p(0.56, 0.16), p(0.84, 0.44));
            let bl = Rect::from_min_max(p(0.16, 0.56), p(0.44, 0.84));
            painter.rect_stroke(tl, s * 0.04, stroke, egui::StrokeKind::Middle);
            painter.rect_stroke(tr, s * 0.04, stroke, egui::StrokeKind::Middle);
            painter.rect_stroke(bl, s * 0.04, stroke, egui::StrokeKind::Middle);
            painter.rect_filled(Rect::from_min_max(p(0.58, 0.58), p(0.70, 0.70)), 1.0, color);
            painter.rect_filled(Rect::from_min_max(p(0.72, 0.72), p(0.84, 0.84)), 1.0, color);
        }
        Icon::Search => {
            let glass_c = p(0.44, 0.44);
            painter.circle_stroke(glass_c, s * 0.25, stroke);
            painter.line_segment([p(0.63, 0.63), p(0.84, 0.84)], stroke);
        }
        Icon::Trash => {
            painter.line_segment([p(0.18, 0.26), p(0.82, 0.26)], stroke);
            painter.line_segment([p(0.38, 0.16), p(0.62, 0.16)], stroke);
            let can = vec![p(0.26, 0.26), p(0.30, 0.84), p(0.70, 0.84), p(0.74, 0.26)];
            painter.add(egui::Shape::line(can, stroke));
            painter.line_segment([p(0.42, 0.40), p(0.42, 0.72)], stroke);
            painter.line_segment([p(0.58, 0.40), p(0.58, 0.72)], stroke);
        }
        Icon::Sun => {
            painter.circle_stroke(c, s * 0.18, stroke);
            for i in 0..8 {
                let a = i as f32 * PI * 0.25;
                let dir = Vec2::new(a.cos(), a.sin());
                painter.line_segment([c + dir * (s * 0.28), c + dir * (s * 0.40)], stroke);
            }
        }
        Icon::Moon => {
            // Crescent moon
            let r = s * 0.30;
            paint_arc(painter, c, r, 0.35, 4.95, stroke);
            let inner_c = c + Vec2::new(s * 0.12, -s * 0.10);
            paint_arc(painter, inner_c, r * 0.82, 1.35, 3.85, stroke);
        }
        Icon::Repeat => {
            painter.line_segment([p(0.20, 0.36), p(0.78, 0.36)], stroke);
            painter.line_segment([p(0.64, 0.22), p(0.78, 0.36)], stroke);
            painter.line_segment([p(0.64, 0.50), p(0.78, 0.36)], stroke);
            painter.line_segment([p(0.80, 0.64), p(0.22, 0.64)], stroke);
            painter.line_segment([p(0.36, 0.50), p(0.22, 0.64)], stroke);
            painter.line_segment([p(0.36, 0.78), p(0.22, 0.64)], stroke);
        }
        Icon::Close => {
            painter.line_segment([p(0.24, 0.24), p(0.76, 0.76)], stroke);
            painter.line_segment([p(0.76, 0.24), p(0.24, 0.76)], stroke);
        }
        Icon::Alert => {
            painter.circle_stroke(c, s * 0.36, stroke);
            painter.line_segment([p(0.50, 0.30), p(0.50, 0.56)], stroke);
            painter.circle_filled(p(0.50, 0.70), (s * 0.055).max(1.3), color);
        }
        Icon::Snowflake => {
            for i in 0..3 {
                let a = i as f32 * PI / 3.0;
                let d = Vec2::new(a.cos(), a.sin()) * (s * 0.36);
                painter.line_segment([c - d, c + d], stroke);
            }
            painter.circle_filled(c, s * 0.08, color);
        }
        Icon::Key => {
            // Classic key: circular bow on left + shaft + two teeth on right
            let bow = p(0.32, 0.50);
            painter.circle_stroke(bow, s * 0.17, stroke);
            painter.line_segment([p(0.49, 0.50), p(0.86, 0.50)], stroke);
            painter.line_segment([p(0.70, 0.50), p(0.70, 0.68)], stroke);
            painter.line_segment([p(0.84, 0.50), p(0.84, 0.65)], stroke);
        }
        Icon::ExternalLink => {
            // Open box with diagonal arrow pointing top-right
            let box_pts = vec![
                p(0.48, 0.22),
                p(0.20, 0.22),
                p(0.20, 0.80),
                p(0.78, 0.80),
                p(0.78, 0.52),
            ];
            painter.add(egui::Shape::line(box_pts, stroke));
            let tip = p(0.84, 0.16);
            painter.line_segment([p(0.48, 0.52), tip], stroke);
            painter.line_segment([p(0.58, 0.16), tip], stroke);
            painter.line_segment([p(0.84, 0.42), tip], stroke);
        }
    }
}

/// Draw the official Scruple (`℈`) sage-green circular emblem.
pub fn paint_scruple_emblem(painter: &Painter, center: Pos2, radius: f32) {
    let sage = Color32::from_rgb(120, 164, 123);
    let rim = Color32::from_rgba_unmultiplied(255, 255, 255, 36);
    painter.circle_filled(center, radius, sage);
    painter.circle_stroke(center, radius - 0.5, Stroke::new(1.0, rim));
    painter.text(
        center + Vec2::new(0.0, radius * 0.04),
        egui::Align2::CENTER_CENTER,
        "℈",
        FontId::new(radius * 1.32, FontFamily::Proportional),
        Color32::WHITE,
    );
}

/// Generate a crisp 64×64 RGBA window icon matching `assets/scruple-icon.svg`.
pub fn build_window_icon() -> egui::IconData {
    let size = 64usize;
    let mut rgba = vec![0u8; size * size * 4];
    let cx = (size as f32 - 1.0) * 0.5;
    let cy = (size as f32 - 1.0) * 0.5;
    let radius = size as f32 * 0.47;

    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let alpha = (radius - dist + 0.6).clamp(0.0, 1.0);
            if alpha <= 0.0 {
                continue;
            }
            // Sage green circle (#78A47B) with subtle top-left sheen
            let sheen = ((1.0 - (dx + dy) / (size as f32 * 1.2)).clamp(0.0, 1.0)) * 12.0;
            let mut r = (120.0 + sheen).min(255.0);
            let mut g = (164.0 + sheen).min(255.0);
            let mut b = (123.0 + sheen).min(255.0);

            // Stylized white apothecary scruple mark (curved ℈ stem + crossbar)
            let nx = dx / radius;
            let ny = dy / radius;
            let ring_dist = ((nx - 0.02).hypot(ny * 0.85) - 0.44).abs();
            let in_c_arc = nx > -0.34 || ny.abs() > 0.34;
            let on_curve = ring_dist < 0.095 && in_c_arc && nx < 0.48;
            let on_bar = ny.abs() < 0.075 && nx > -0.22 && nx < 0.42;
            if on_curve || on_bar {
                r = 255.0;
                g = 255.0;
                b = 255.0;
            }

            let i = (y * size + x) * 4;
            rgba[i] = r as u8;
            rgba[i + 1] = g as u8;
            rgba[i + 2] = b as u8;
            rgba[i + 3] = (alpha * 255.0) as u8;
        }
    }
    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

fn paint_ellipse(painter: &Painter, center: Pos2, rx: f32, ry: f32, stroke: Stroke) {
    let n = 24;
    let pts: Vec<Pos2> = (0..=n)
        .map(|i| {
            let a = (i as f32 / n as f32) * 2.0 * PI;
            Pos2::new(center.x + a.cos() * rx, center.y + a.sin() * ry)
        })
        .collect();
    painter.add(egui::Shape::line(pts, stroke));
}

fn paint_arc_bottom(painter: &Painter, center: Pos2, rx: f32, ry: f32, stroke: Stroke) {
    let n = 14;
    let pts: Vec<Pos2> = (0..=n)
        .map(|i| {
            let a = (i as f32 / n as f32) * PI;
            Pos2::new(center.x + a.cos() * rx, center.y + a.sin() * ry)
        })
        .collect();
    painter.add(egui::Shape::line(pts, stroke));
}

fn paint_arc_top(painter: &Painter, center: Pos2, rx: f32, ry: f32, stroke: Stroke) {
    let n = 14;
    let pts: Vec<Pos2> = (0..=n)
        .map(|i| {
            let a = PI + (i as f32 / n as f32) * PI;
            Pos2::new(center.x + a.cos() * rx, center.y + a.sin() * ry)
        })
        .collect();
    painter.add(egui::Shape::line(pts, stroke));
}

fn paint_arc(painter: &Painter, center: Pos2, r: f32, start: f32, end: f32, stroke: Stroke) {
    let n = 20;
    let pts: Vec<Pos2> = (0..=n)
        .map(|i| {
            let a = start + (i as f32 / n as f32) * (end - start);
            Pos2::new(center.x + a.cos() * r, center.y + a.sin() * r)
        })
        .collect();
    painter.add(egui::Shape::line(pts, stroke));
}

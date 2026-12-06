//! Live mining & blockchain visualizer tab for `scruple-gui`:
//! - Solo Miner Poisson Odds Radar & Live Hashrate Telemetry
//! - Network Hashrate & LWMA Block Cadence charts (60-block window)
//! - On-Chain Rich List, Supply Concentration bar & 100-Block Miner Dominance
//! - Live Block Pulse, Peer Activity & Coinbase Maturity countdowns

use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Layout, Pos2, Rect,
    RichText, Sense, Stroke, Ui, Vec2,
};

use scruple::params::{NetworkParams, TICKER};
use scruple::rpc::SpendableUtxo;

use crate::snapshot::{
    target_expected_hashes, BlockAnalyticsPoint, ChainAnalytics, RichListEntry, UiSnapshot,
};
use crate::theme::{font_bold, font_semibold, Palette};
use crate::ui_kit::{
    card, card_eyebrow, hairline, inset_well, metric_tile_grid, pill_badge, progress_bar,
    sparkline_chart, status_dot, status_pill, MetricTile,
};
use crate::{fmt_xsl, short, ScrupleApp};

fn fmt_compact_num(n: f64) -> String {
    if n >= 1_000_000_000.0 {
        format!("{:.2}B", n / 1_000_000_000.0)
    } else if n >= 1_000_000.0 {
        format!("{:.2}M", n / 1_000_000.0)
    } else if n >= 1_000.0 {
        format!("{:.1}k", n / 1_000.0)
    } else {
        format!("{:.0}", n)
    }
}

fn fmt_hashrate(hps: f64) -> String {
    if hps >= 1_000_000.0 {
        format!("{:.2} MH/s", hps / 1_000_000.0)
    } else if hps >= 1_000.0 {
        format!("{:.1} kH/s", hps / 1_000.0)
    } else {
        format!("{:.0} H/s", hps)
    }
}

fn fmt_duration_short(secs: u64) -> String {
    if secs >= 86_400 {
        format!("{:.1}d", secs as f64 / 86_400.0)
    } else if secs >= 3_600 {
        format!("{:.1}h", secs as f64 / 3_600.0)
    } else if secs >= 60 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{}s", secs)
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn fmt_target_compact(secs: u64) -> String {
    if secs >= 60 && secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        fmt_duration_short(secs)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SupplyColorSlot {
    TopRank(usize),
    Other,
    Solo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SupplySegment {
    pub label: String,
    pub grains: u64,
    pub color_slot: SupplyColorSlot,
}

/// Partition `a.total_supply_grains` cleanly across Top-5 holders, non-Top-5 single-block solo
/// coinbases, and all remaining addresses so segments never overlap or exceed 100%.
pub(crate) fn compute_supply_segments(a: &ChainAnalytics) -> Vec<SupplySegment> {
    let top5_sum: u64 = a.rich_list.iter().take(5).map(|r| r.balance).sum();
    let solo_sum: u64 = a.non_top5_solo_grains;
    let other_sum: u64 = a
        .total_supply_grains
        .saturating_sub(top5_sum.saturating_add(solo_sum));

    let mut segments = Vec::new();
    for (i, r) in a.rich_list.iter().take(5).enumerate() {
        segments.push(SupplySegment {
            label: format!("#{} ({})", i + 1, short(&r.address, 8)),
            grains: r.balance,
            color_slot: SupplyColorSlot::TopRank(i),
        });
    }
    if other_sum > 0 {
        segments.push(SupplySegment {
            label: "Other addresses".into(),
            grains: other_sum,
            color_slot: SupplyColorSlot::Other,
        });
    }
    if solo_sum > 0 {
        segments.push(SupplySegment {
            label: format!("1-block solo ({})", a.non_top5_solo_addresses),
            grains: solo_sum,
            color_slot: SupplyColorSlot::Solo,
        });
    }
    segments
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RichPattern {
    SoloBlock,
    StaticMiner,
    MinerAndWallet,
    Active,
}

pub(crate) fn classify_rich_pattern(r: &RichListEntry) -> RichPattern {
    if r.utxo_count == 1 && r.coinbase_utxo_count == 1 {
        RichPattern::SoloBlock
    } else if r.utxo_count >= 2 && r.coinbase_utxo_count == r.utxo_count {
        RichPattern::StaticMiner
    } else if r.coinbase_utxo_count > 0 {
        RichPattern::MinerAndWallet
    } else {
        RichPattern::Active
    }
}

/// Collect immature coinbase UTXOs sorted deterministically from soonest-to-mature (lowest height)
/// to newest.
pub(crate) fn collect_immature_coinbases(
    utxos: &[SpendableUtxo],
    tip_height: u64,
    maturity: u64,
) -> Vec<(u64, u64, u64)> {
    let next_h = tip_height.saturating_add(1);
    let mut immature: Vec<_> = utxos
        .iter()
        .filter(|u| !u.mature && u.utxo.is_coinbase)
        .collect();
    immature.sort_by(|a, b| {
        a.outpoint
            .height
            .cmp(&b.outpoint.height)
            .then_with(|| a.outpoint.tx_index.cmp(&b.outpoint.tx_index))
            .then_with(|| a.outpoint.out_index.cmp(&b.outpoint.out_index))
    });
    immature
        .into_iter()
        .map(|u| {
            let confs = next_h.saturating_sub(u.outpoint.height);
            (u.outpoint.height, confs.min(maturity), u.utxo.output.amount)
        })
        .collect()
}

fn segment_color(idx: usize, p: &Palette) -> Color32 {
    match idx % 6 {
        0 => p.accent,
        1 => p.info,
        2 => p.warning,
        3 => p.success,
        4 => Color32::from_rgb(176, 130, 245),
        _ => Color32::from_rgb(236, 124, 168),
    }
}

impl ScrupleApp {
    pub(crate) fn tab_visualizer(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let is_mining = self.miner.running.load(Ordering::Relaxed)
            || self.miner.single_running.load(Ordering::Relaxed);
        let hps = self.miner.hashrate.load(Ordering::Relaxed);
        let total_hashes = self.miner.total_hashes.load(Ordering::Relaxed);

        let expected_hashes = target_expected_hashes(snap.target_bits).max(1.0);
        let net_hps = snap.analytics.current_implied_hashrate;
        let expected_secs = if hps > 0 {
            Some(expected_hashes / (hps as f64))
        } else {
            None
        };
        let avg_cadence = snap.analytics.avg_block_interval_secs.round() as u64;

        egui::ScrollArea::vertical()
            .id_salt("visualizer_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;
                // Reserve a small right margin so the vertical scrollbar never clips cards.
                let avail_w = (ui.available_width() - 6.0).max(320.0);
                ui.set_max_width(avail_w);

                // -------------------------------------------------------- TOP KPI STRIP
                let miner_val = if is_mining {
                    fmt_hashrate(hps as f64)
                } else {
                    "Idle".to_string()
                };
                let miner_sub = format!(
                    "{} · {}t",
                    if self.miner_full_mem {
                        "Full-Mem"
                    } else {
                        "Light"
                    },
                    self.miner_threads,
                );
                let net_val = fmt_hashrate(net_hps);
                let net_sub = format!("~{} hashes / block", fmt_compact_num(expected_hashes));
                let eta_val = expected_secs
                    .map(|s| fmt_duration_short(s as u64))
                    .unwrap_or_else(|| "—".into());
                let share_pct = if net_hps > 0.0 && hps > 0 {
                    format!("{:.2}% of network", (hps as f64 / net_hps) * 100.0)
                } else {
                    "Start miner on Overview".into()
                };
                let target_block_time =
                    NetworkParams::for_network(self.network).target_block_time_secs;
                let cad_val = fmt_duration_short(avg_cadence);
                let cad_sub = format!(
                    "Target {} · {} blocks",
                    fmt_duration_short(target_block_time),
                    snap.analytics.block_series.len()
                );
                let cad_col = if avg_cadence <= target_block_time + 30 {
                    p.success
                } else {
                    p.warning
                };

                metric_tile_grid(
                    ui,
                    p,
                    &[
                        MetricTile {
                            title: "Your Hashrate",
                            value: &miner_val,
                            subtitle: Some(&miner_sub),
                            accent: if is_mining { p.success } else { p.text_muted },
                        },
                        MetricTile {
                            title: "Network Hashrate",
                            value: &net_val,
                            subtitle: Some(&net_sub),
                            accent: p.accent,
                        },
                        MetricTile {
                            title: "Expected Time / Block",
                            value: &eta_val,
                            subtitle: Some(&share_pct),
                            accent: p.info,
                        },
                        MetricTile {
                            title: "Avg Block Cadence",
                            value: &cad_val,
                            subtitle: Some(&cad_sub),
                            accent: cad_col,
                        },
                    ],
                    175.0,
                );

                // -------------------------------------------------------- #5 BLOCK PULSE & MATURITY
                self.render_block_pulse_card(ui, snap, p);

                // -------------------------------------------------------- #2 SOLO MINER ODDS RADAR
                self.render_odds_radar_card(ui, p, is_mining, hps, total_hashes, expected_hashes);

                // -------------------------------------------------------- #3 HASHRATE & CADENCE CHARTS
                if avail_w >= 820.0 {
                    ui.columns(2, |cols| {
                        self.render_network_hashrate_card(
                            &mut cols[0],
                            &snap.analytics.block_series,
                            p,
                        );
                        self.render_block_cadence_card(
                            &mut cols[1],
                            &snap.analytics.block_series,
                            p,
                        );
                    });
                } else {
                    self.render_network_hashrate_card(ui, &snap.analytics.block_series, p);
                    self.render_block_cadence_card(ui, &snap.analytics.block_series, p);
                }

                // -------------------------------------------------------- #4 RICH LIST & MINER DOMINANCE
                self.render_rich_list_and_dominance(ui, snap, p);

                ui.add_space(8.0);
            });
    }

    // ---------------------------------------------------------------- #5 Block Pulse & Maturity

    fn render_block_pulse_card(&self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let now = now_unix_secs();
        let last_block = snap.analytics.block_series.last();
        let age_secs = last_block
            .map(|b| now.saturating_sub(b.timestamp))
            .unwrap_or(0);
        let pulse_fresh = age_secs <= 60;
        let net_params = NetworkParams::for_network(self.network);
        let target_block_time = net_params.target_block_time_secs;
        let pulse_col = if pulse_fresh {
            p.success
        } else if age_secs <= target_block_time {
            p.accent
        } else {
            p.warning
        };

        let maturity = net_params.coinbase_maturity;
        let immature_coins = collect_immature_coinbases(&snap.utxos, snap.height, maturity);

        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                status_dot(ui, pulse_col, true);
                card_eyebrow(ui, p, "Live Block Pulse & Network Health");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    pill_badge(
                        ui,
                        p,
                        &format!("{} peers", snap.peer_infos.len()),
                        if snap.peer_infos.is_empty() {
                            p.warning
                        } else {
                            p.success
                        },
                    );
                    pill_badge(
                        ui,
                        p,
                        &format!("{} mempool tx", snap.mempool_len),
                        if snap.mempool_len > 0 {
                            p.info
                        } else {
                            p.text_muted
                        },
                    );
                    status_pill(
                        ui,
                        p,
                        &format!("Height #{}", snap.height),
                        pulse_col,
                        pulse_fresh,
                    );
                });
            });

            ui.add_space(10.0);

            if let Some(b) = last_block {
                inset_well(ui, p, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 14.0;
                        ui.label(
                            RichText::new(format!("Last block #{}", b.height))
                                .font(FontId::new(13.0, font_bold()))
                                .color(p.text_primary),
                        );
                        ui.label(
                            RichText::new(format!("{} ago", fmt_duration_short(age_secs)))
                                .font(FontId::new(12.5, font_semibold()))
                                .color(pulse_col),
                        );
                        ui.label(
                            RichText::new(format!("{} tx · {} B", b.tx_count, b.bytes))
                                .font(FontId::new(12.0, FontFamily::Proportional))
                                .color(p.text_secondary),
                        );
                        ui.label(
                            RichText::new(format!("Winner: {}", short(&b.miner_address, 12)))
                                .font(FontId::new(11.5, FontFamily::Monospace))
                                .color(p.text_muted),
                        );
                    });
                    ui.add_space(6.0);
                    let target_frac = (age_secs as f32 / target_block_time.max(1) as f32).min(1.0);
                    progress_bar(ui, p, target_frac, pulse_col, 6.0);
                });
            }

            if !immature_coins.is_empty() {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!(
                        "Coinbase Maturity Countdowns ({} immature mined reward{})",
                        immature_coins.len(),
                        if immature_coins.len() == 1 { "" } else { "s" }
                    ))
                    .font(FontId::new(12.0, font_semibold()))
                    .color(p.warning),
                );
                ui.add_space(4.0);
                for (h, confs, amt) in immature_coins.iter().take(4) {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("Block #{h}"))
                                .font(FontId::new(11.5, FontFamily::Monospace))
                                .color(p.text_secondary),
                        );
                        ui.label(
                            RichText::new(format!("{} {TICKER}", fmt_xsl(*amt)))
                                .font(FontId::new(11.5, font_semibold()))
                                .color(p.text_primary),
                        );
                        ui.label(
                            RichText::new(format!("{confs} / {maturity} conf"))
                                .font(FontId::new(11.5, FontFamily::Monospace))
                                .color(p.warning),
                        );
                        let frac = (*confs as f32 / maturity.max(1) as f32).clamp(0.0, 1.0);
                        progress_bar(ui, p, frac, p.warning, 6.0);
                    });
                }
                if immature_coins.len() > 4 {
                    let remaining = immature_coins.len() - 4;
                    let rem_grains: u64 = immature_coins[4..]
                        .iter()
                        .map(|(_, _, amt)| *amt)
                        .fold(0u64, u64::saturating_add);
                    ui.label(
                        RichText::new(format!(
                            "+{remaining} more immature reward{} ({} {TICKER})",
                            if remaining == 1 { "" } else { "s" },
                            fmt_xsl(rem_grains)
                        ))
                        .font(FontId::new(11.0, FontFamily::Proportional))
                        .color(p.text_muted),
                    );
                }
            }
        });
    }

    // ---------------------------------------------------------------- #2 Solo Miner Odds Radar

    #[allow(clippy::too_many_arguments)]
    fn render_odds_radar_card(
        &self,
        ui: &mut Ui,
        p: &Palette,
        is_mining: bool,
        hps: u64,
        total_hashes: u64,
        expected_hashes: f64,
    ) {
        let session_prob = if total_hashes > 0 {
            (1.0 - (-(total_hashes as f64) / expected_hashes).exp()).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let session_pct = session_prob * 100.0;

        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                card_eyebrow(ui, p, "Solo Miner Poisson Odds Radar");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    pill_badge(
                        ui,
                        p,
                        if self.miner_full_mem {
                            "Full-Mem 2 GB"
                        } else {
                            "Light 256 MB"
                        },
                        if is_mining { p.success } else { p.text_muted },
                    );
                    pill_badge(
                        ui,
                        p,
                        &format!("Session: {} hashes", fmt_compact_num(total_hashes as f64)),
                        p.info,
                    );
                });
            });

            ui.add_space(10.0);

            // Cumulative Session Odds Meter
            inset_well(ui, p, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Cumulative Session Block Odds:")
                            .font(FontId::new(12.5, font_semibold()))
                            .color(p.text_secondary),
                    );
                    let session_txt = if total_hashes > 0 {
                        format!(
                            "{:.2}% across {} hashes ({:.1}% of 1 expected block)",
                            session_pct,
                            fmt_compact_num(total_hashes as f64),
                            (total_hashes as f64 / expected_hashes) * 100.0
                        )
                    } else {
                        "No hashes yet — start mining on Overview".into()
                    };
                    ui.label(
                        RichText::new(session_txt)
                            .font(FontId::new(12.5, font_bold()))
                            .color(if session_pct >= 50.0 {
                                p.success
                            } else if total_hashes > 0 {
                                p.accent
                            } else {
                                p.text_muted
                            }),
                    );
                });
                ui.add_space(6.0);
                progress_bar(
                    ui,
                    p,
                    session_prob as f32,
                    if session_pct >= 50.0 {
                        p.success
                    } else {
                        p.accent
                    },
                    10.0,
                );
            });

            ui.add_space(10.0);

            // Poisson Win Probabilities + Live H/s Sparkline (responsive 2-col or stacked)
            let render_odds = |ui: &mut Ui| {
                ui.label(
                    RichText::new("Chance of Finding >= 1 Block")
                        .font(FontId::new(12.0, font_semibold()))
                        .color(p.text_secondary),
                );
                ui.add_space(6.0);

                let windows = [
                    ("1 Hour", 3_600.0_f64),
                    ("6 Hours", 21_600.0_f64),
                    ("24 Hours", 86_400.0_f64),
                    ("7 Days", 604_800.0_f64),
                ];
                for (label, secs) in windows {
                    let prob = if hps > 0 {
                        let lambda = (hps as f64 * secs) / expected_hashes;
                        (1.0 - (-lambda).exp()).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let bar_col = if prob >= 0.75 {
                        p.success
                    } else if prob >= 0.30 {
                        p.accent
                    } else {
                        p.info
                    };
                    ui.horizontal(|ui| {
                        ui.allocate_ui_with_layout(
                            Vec2::new(62.0, 16.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.label(
                                    RichText::new(label)
                                        .font(FontId::new(11.5, FontFamily::Proportional))
                                        .color(p.text_secondary),
                                );
                            },
                        );
                        ui.allocate_ui_with_layout(
                            Vec2::new(50.0, 16.0),
                            Layout::right_to_left(Align::Center),
                            |ui| {
                                ui.label(
                                    RichText::new(format!("{:.1}%", prob * 100.0))
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(p.text_primary),
                                );
                            },
                        );
                        progress_bar(ui, p, prob as f32, bar_col, 7.0);
                    });
                    ui.add_space(4.0);
                }
            };

            let render_spark = |ui: &mut Ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Live Hashrate Telemetry")
                            .font(FontId::new(12.0, font_semibold()))
                            .color(p.text_secondary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(if is_mining {
                                fmt_hashrate(hps as f64)
                            } else {
                                "0 H/s".into()
                            })
                            .font(FontId::new(12.0, FontFamily::Monospace))
                            .color(if is_mining {
                                p.success
                            } else {
                                p.text_muted
                            }),
                        );
                    });
                });
                ui.add_space(6.0);
                let samples: Vec<u64> = self.hashrate_history.iter().copied().collect();
                sparkline_chart(
                    ui,
                    p,
                    &samples,
                    if is_mining { p.success } else { p.accent },
                    86.0,
                );
            };

            if ui.available_width() >= 640.0 {
                ui.columns(2, |cols| {
                    render_odds(&mut cols[0]);
                    render_spark(&mut cols[1]);
                });
            } else {
                render_odds(ui);
                ui.add_space(10.0);
                render_spark(ui);
            }
        });
    }

    // ---------------------------------------------------------------- #3 Network Hashrate Chart

    fn render_network_hashrate_card(
        &self,
        ui: &mut Ui,
        series: &[BlockAnalyticsPoint],
        p: &Palette,
    ) {
        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                card_eyebrow(ui, p, "Implied Network Hashrate (60-Block LWMA)");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(last) = series.last() {
                        pill_badge(ui, p, &fmt_hashrate(last.implied_hashrate), p.accent);
                    }
                });
            });
            ui.add_space(10.0);

            let width = ui.available_width().max(200.0);
            let height = 160.0;
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
            let painter = ui.painter();

            painter.rect(
                rect,
                CornerRadius::same(8),
                p.bg_inset,
                Stroke::new(1.0, p.border_subtle),
                egui::StrokeKind::Inside,
            );

            if series.len() < 2 {
                painter.text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "Waiting for chain blocks…",
                    FontId::new(12.0, FontFamily::Proportional),
                    p.text_muted,
                );
                return;
            }

            let pad = Vec2::new(10.0, 14.0);
            let inner = rect.shrink2(pad);
            let mut min_v = f64::MAX;
            let mut max_v = 0.0_f64;
            for pt in series {
                min_v = min_v.min(pt.implied_hashrate);
                max_v = max_v.max(pt.implied_hashrate);
            }
            let lo = (min_v * 0.90).max(0.0);
            let hi = (max_v * 1.08).max(lo + 1.0);
            let span = hi - lo;

            // Horizontal reference lines
            for frac in [0.25_f32, 0.5, 0.75] {
                let y = inner.max.y - inner.height() * frac;
                painter.line_segment(
                    [Pos2::new(inner.min.x, y), Pos2::new(inner.max.x, y)],
                    Stroke::new(1.0, p.border_subtle),
                );
            }

            let step_x = inner.width() / (series.len() - 1) as f32;
            let mut pts: Vec<Pos2> = Vec::with_capacity(series.len());
            for (i, b) in series.iter().enumerate() {
                let x = inner.min.x + i as f32 * step_x;
                let norm = ((b.implied_hashrate - lo) / span).clamp(0.0, 1.0) as f32;
                let y = inner.max.y - norm * inner.height();
                pts.push(Pos2::new(x, y));
            }

            // Subtle area fill under curve
            let fill_col =
                Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 36);
            for w in pts.windows(2) {
                let quad = vec![
                    w[0],
                    w[1],
                    Pos2::new(w[1].x, inner.max.y),
                    Pos2::new(w[0].x, inner.max.y),
                ];
                painter.add(egui::Shape::convex_polygon(quad, fill_col, Stroke::NONE));
            }
            painter.add(egui::Shape::line(pts.clone(), Stroke::new(2.0, p.accent)));

            // Min / Max corner labels
            painter.text(
                Pos2::new(inner.min.x + 2.0, inner.min.y - 2.0),
                egui::Align2::LEFT_TOP,
                format!("Peak {}", fmt_hashrate(max_v)),
                FontId::new(10.0, FontFamily::Monospace),
                p.text_muted,
            );
            painter.text(
                Pos2::new(inner.min.x + 2.0, inner.max.y + 1.0),
                egui::Align2::LEFT_BOTTOM,
                format!("Low {}", fmt_hashrate(min_v)),
                FontId::new(10.0, FontFamily::Monospace),
                p.text_muted,
            );

            // Hover crosshair & tooltip
            if let Some(pos) = resp.hover_pos() {
                let rel = ((pos.x - inner.min.x) / step_x).round() as isize;
                if rel >= 0 && (rel as usize) < series.len() {
                    let idx = rel as usize;
                    let b = &series[idx];
                    let pt = pts[idx];
                    painter.line_segment(
                        [Pos2::new(pt.x, inner.min.y), Pos2::new(pt.x, inner.max.y)],
                        Stroke::new(1.0, p.border_default),
                    );
                    painter.circle_filled(pt, 4.0, p.accent);
                    resp.on_hover_text(format!(
                        "Block #{}\nImplied Hashrate: {}\nDifficulty: ~{} hashes\nTarget Bits: 0x{:08x}",
                        b.height,
                        fmt_hashrate(b.implied_hashrate),
                        fmt_compact_num(b.expected_hashes),
                        b.target_bits
                    ));
                }
            }
        });
    }

    // ---------------------------------------------------------------- #3 Block Interval Cadence

    fn render_block_cadence_card(&self, ui: &mut Ui, series: &[BlockAnalyticsPoint], p: &Palette) {
        let target_secs = NetworkParams::for_network(self.network)
            .target_block_time_secs
            .max(1);
        let target_compact = fmt_target_compact(target_secs);
        let target_short = fmt_duration_short(target_secs);

        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                card_eyebrow(
                    ui,
                    p,
                    &format!("Block Interval Cadence vs {target_compact} Target"),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    pill_badge(ui, p, &format!("Target {target_short}"), p.success);
                });
            });
            ui.add_space(10.0);

            let width = ui.available_width().max(200.0);
            let height = 160.0;
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
            let painter = ui.painter();

            painter.rect(
                rect,
                CornerRadius::same(8),
                p.bg_inset,
                Stroke::new(1.0, p.border_subtle),
                egui::StrokeKind::Inside,
            );

            let bars: Vec<(&BlockAnalyticsPoint, u64)> = series
                .iter()
                .filter_map(|b| b.interval_secs.map(|iv| (b, iv)))
                .collect();
            if bars.is_empty() {
                painter.text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "Need >= 2 blocks for cadence…",
                    FontId::new(12.0, FontFamily::Proportional),
                    p.text_muted,
                );
                return;
            }

            let inner = rect.shrink2(Vec2::new(10.0, 14.0));
            let max_cap = target_secs.saturating_mul(6).max(60);
            let max_secs = bars
                .iter()
                .map(|(_, iv)| *iv)
                .max()
                .unwrap_or(target_secs)
                .max(target_secs.saturating_mul(2))
                .min(max_cap) as f32;

            let n = bars.len() as f32;
            let slot_w = inner.width() / n;
            let bar_w = (slot_w - 2.0).max(2.0);

            for (i, (_, iv)) in bars.iter().enumerate() {
                let clamped = (*iv as f32).min(max_secs);
                let h = ((clamped / max_secs) * inner.height()).max(2.0);
                let x = inner.min.x + i as f32 * slot_w + (slot_w - bar_w) * 0.5;
                let bar_rect = Rect::from_min_max(
                    Pos2::new(x, inner.max.y - h),
                    Pos2::new(x + bar_w, inner.max.y),
                );
                let col = if *iv <= target_secs {
                    p.success
                } else if *iv <= target_secs.saturating_mul(2) {
                    p.warning
                } else {
                    p.danger
                };
                painter.rect_filled(bar_rect, CornerRadius::same(2), col);
            }

            // Network target reference line
            let target_y = inner.max.y - (target_secs as f32 / max_secs) * inner.height();
            painter.line_segment(
                [
                    Pos2::new(inner.min.x, target_y),
                    Pos2::new(inner.max.x, target_y),
                ],
                Stroke::new(1.2, p.text_primary),
            );
            painter.text(
                Pos2::new(inner.max.x - 2.0, target_y - 3.0),
                egui::Align2::RIGHT_BOTTOM,
                format!("{target_compact} target"),
                FontId::new(9.5, FontFamily::Monospace),
                p.text_secondary,
            );

            if let Some(pos) = resp.hover_pos() {
                let idx = ((pos.x - inner.min.x) / slot_w).floor() as isize;
                if idx >= 0 && (idx as usize) < bars.len() {
                    let (b, iv) = bars[idx as usize];
                    resp.on_hover_text(format!(
                        "Block #{}\nInterval: {}\nTxs: {} ({} B)\nMiner: {}",
                        b.height,
                        fmt_duration_short(iv),
                        b.tx_count,
                        b.bytes,
                        short(&b.miner_address, 12)
                    ));
                }
            }
        });
    }

    // ---------------------------------------------------------------- #4 Rich List & Dominance

    fn render_rich_list_and_dominance(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let a = &snap.analytics;
        let total = a.total_supply_grains.max(1) as f64;

        // 1. Supply Concentration Stacked Bar + Recent Dominance
        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                card_eyebrow(ui, p, "Supply Concentration & Recent Miner Dominance");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    pill_badge(
                        ui,
                        p,
                        &format!("{} funded addrs", a.unique_funded_addresses),
                        p.info,
                    );
                    pill_badge(
                        ui,
                        p,
                        &format!("{} solo-block addrs", a.single_coin_addresses),
                        p.success,
                    );
                });
            });

            ui.add_space(10.0);

            // Stacked horizontal concentration bar (Top 5 + Other + non-Top-5 1-block Solo)
            let segments = compute_supply_segments(a);
            let seg_color = |slot: SupplyColorSlot| -> Color32 {
                match slot {
                    SupplyColorSlot::TopRank(i) => segment_color(i, p),
                    SupplyColorSlot::Other => p.text_muted,
                    SupplyColorSlot::Solo => p.success,
                }
            };

            let bar_w = ui.available_width().max(160.0);
            let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, 18.0), Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(bar_rect, CornerRadius::same(6), p.bg_inset);
            let mut cursor_x = bar_rect.min.x;
            for seg in &segments {
                let frac = (seg.grains as f64 / total).clamp(0.0, 1.0) as f32;
                let w = (bar_rect.width() * frac).max(if seg.grains > 0 { 2.0 } else { 0.0 });
                let x1 = (cursor_x + w).min(bar_rect.max.x);
                if x1 > cursor_x {
                    let seg_r = Rect::from_min_max(
                        Pos2::new(cursor_x, bar_rect.min.y),
                        Pos2::new(x1, bar_rect.max.y),
                    );
                    painter.rect_filled(seg_r, CornerRadius::same(2), seg_color(seg.color_slot));
                }
                cursor_x = x1;
            }

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(12.0, 4.0);
                for seg in &segments {
                    let pct = (seg.grains as f64 / total) * 100.0;
                    let mut job = egui::text::LayoutJob::default();
                    job.append(
                        "● ",
                        0.0,
                        egui::TextFormat {
                            font_id: FontId::new(11.0, FontFamily::Proportional),
                            color: seg_color(seg.color_slot),
                            ..Default::default()
                        },
                    );
                    job.append(
                        &format!("{}: {pct:.1}%", seg.label),
                        0.0,
                        egui::TextFormat {
                            font_id: FontId::new(11.0, FontFamily::Proportional),
                            color: p.text_secondary,
                            ..Default::default()
                        },
                    );
                    ui.label(job);
                }
            });

            if !a.recent_dominance.is_empty() && a.dominance_window > 0 {
                ui.add_space(12.0);
                hairline(ui, p);
                ui.add_space(10.0);
                ui.label(
                    RichText::new(format!(
                        "Recent Block Winners (Last {} Blocks · {} Unique Addresses)",
                        a.dominance_window, a.unique_recent_miners
                    ))
                    .font(FontId::new(12.0, font_semibold()))
                    .color(p.text_secondary),
                );
                ui.add_space(6.0);
                let dom_w = ui.available_width().max(260.0);
                let addr_col_w = (dom_w * 0.30).clamp(115.0, 175.0);
                let addr_keep = if addr_col_w >= 160.0 { 10 } else { 7 };
                let stat_col_w = 88.0_f32;
                for (i, d) in a.recent_dominance.iter().take(6).enumerate() {
                    let frac = d.blocks_won as f32 / a.dominance_window as f32;
                    let col = segment_color(i, p);
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [addr_col_w, 16.0],
                            egui::Label::new(
                                RichText::new(short(&d.address, addr_keep))
                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                    .color(p.text_primary),
                            )
                            .truncate(),
                        );
                        ui.add_sized(
                            [stat_col_w, 16.0],
                            egui::Label::new(
                                RichText::new(format!(
                                    "{} blk ({:.0}%)",
                                    d.blocks_won,
                                    frac * 100.0
                                ))
                                .font(FontId::new(11.5, FontFamily::Monospace))
                                .color(p.text_secondary),
                            )
                            .truncate(),
                        );
                        progress_bar(ui, p, frac, col, 7.0);
                    });
                    ui.add_space(3.0);
                }
            }
        });

        // 2. Top 15 Address Rich List Table
        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                card_eyebrow(ui, p, "On-Chain Address Rich List (Top 15)");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new("Click any address to copy")
                            .font(FontId::new(11.0, FontFamily::Proportional))
                            .color(p.text_muted),
                    );
                });
            });
            ui.add_space(8.0);

            if a.rich_list.is_empty() {
                let msg = if a.utxo_scan_deferred {
                    "Syncing blocks — rich list populates once Initial Block Download completes."
                } else {
                    "No UTXOs indexed yet."
                };
                ui.label(
                    RichText::new(msg)
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(p.text_muted),
                );
                return;
            }

            let mut copy_addr: Option<String> = None;
            let table_w = ui.available_width().max(320.0);
            let show_utxos = table_w >= 540.0;
            let show_pattern = table_w >= 460.0;

            let col_gap = 6.0_f32;
            let c_rank = 36.0_f32;
            let c_bal = (table_w * 0.20).clamp(96.0, 130.0);
            let c_share = 58.0_f32;
            let c_utxo = if show_utxos { 46.0_f32 } else { 0.0 };
            let c_pat = if show_pattern { 88.0_f32 } else { 0.0 };
            let active_cols = 4 + usize::from(show_utxos) + usize::from(show_pattern);
            let fixed = c_rank
                + c_bal
                + c_share
                + c_utxo
                + c_pat
                + col_gap * (active_cols as f32 - 1.0)
                + 12.0;
            let c_addr = (table_w - fixed).max(96.0);
            let addr_keep = if c_addr >= 240.0 {
                13
            } else if c_addr >= 170.0 {
                9
            } else {
                6
            };

            // Full-width table header (strict fixed cell widths)
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(6, 2))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = col_gap;
                        let mut hdr_cell = |lbl: &str, w: f32| {
                            ui.add_sized(
                                [w, 18.0],
                                egui::Label::new(
                                    RichText::new(lbl)
                                        .font(FontId::new(11.0, font_semibold()))
                                        .color(p.text_muted),
                                )
                                .truncate(),
                            );
                        };
                        hdr_cell("Rank", c_rank);
                        hdr_cell("Address", c_addr);
                        hdr_cell("Balance", c_bal);
                        hdr_cell("Share", c_share);
                        if show_utxos {
                            hdr_cell("UTXOs", c_utxo);
                        }
                        if show_pattern {
                            hdr_cell("Pattern", c_pat);
                        }
                    });
                });
            ui.add_space(3.0);
            hairline(ui, p);
            ui.add_space(4.0);

            for (idx, r) in a.rich_list.iter().take(15).enumerate() {
                let pct = (r.balance as f64 / total) * 100.0;
                let row_bg = if idx % 2 == 1 {
                    p.bg_inset
                } else {
                    Color32::TRANSPARENT
                };
                egui::Frame::new()
                    .fill(row_bg)
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(egui::Margin::symmetric(6, 5))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = col_gap;

                            ui.add_sized(
                                [c_rank, 20.0],
                                egui::Label::new(
                                    RichText::new(format!("#{}", idx + 1))
                                        .font(FontId::new(12.0, font_bold()))
                                        .color(if idx < 3 { p.accent } else { p.text_secondary }),
                                )
                                .truncate(),
                            );

                            let addr_resp = ui
                                .add_sized(
                                    [c_addr, 20.0],
                                    egui::Label::new(
                                        RichText::new(short(&r.address, addr_keep))
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(p.text_primary),
                                    )
                                    .truncate()
                                    .sense(Sense::click()),
                                )
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .on_hover_text(&r.address);
                            if addr_resp.clicked() {
                                copy_addr = Some(r.address.clone());
                            }

                            ui.add_sized(
                                [c_bal, 20.0],
                                egui::Label::new(
                                    RichText::new(format!("{} {TICKER}", fmt_xsl(r.balance)))
                                        .font(FontId::new(11.5, font_semibold()))
                                        .color(p.text_primary),
                                )
                                .truncate(),
                            );

                            ui.add_sized(
                                [c_share, 20.0],
                                egui::Label::new(
                                    RichText::new(format!("{pct:.2}%"))
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(p.text_secondary),
                                )
                                .truncate(),
                            );

                            if show_utxos {
                                ui.add_sized(
                                    [c_utxo, 20.0],
                                    egui::Label::new(
                                        RichText::new(r.utxo_count.to_string())
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(p.text_secondary),
                                    )
                                    .truncate(),
                                );
                            }

                            if show_pattern {
                                ui.allocate_ui_with_layout(
                                    Vec2::new(c_pat, 20.0),
                                    Layout::left_to_right(Align::Center),
                                    |ui| {
                                        let (tag, col) = match classify_rich_pattern(r) {
                                            RichPattern::SoloBlock => ("Solo Block", p.success),
                                            RichPattern::StaticMiner => ("Static Miner", p.warning),
                                            RichPattern::MinerAndWallet => ("Miner + Tx", p.accent),
                                            RichPattern::Active => ("Active", p.info),
                                        };
                                        pill_badge(ui, p, tag, col);
                                    },
                                );
                            }
                        });
                    });
            }

            if let Some(addr) = copy_addr {
                ui.ctx().copy_text(addr.clone());
                self.set_ok(format!("Copied address {}", short(&addr, 12)));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::crypto::format_address;
    use scruple::params::BLOCK_REWARD;
    use scruple::types::{OutPoint, Output, Utxo};

    use crate::snapshot::compute_utxo_analytics;

    #[test]
    fn supply_segments_never_double_count_top5_solo_miners() {
        // 5 solo-mined 1-XSL addresses all in Top 5: must sum to 100%, never 200%.
        let five_solo: Vec<Utxo> = (1u8..=5)
            .map(|i| Utxo {
                txid: [i; 32],
                output: Output::new_v1([i; 32], BLOCK_REWARD),
                is_coinbase: true,
            })
            .collect();
        let summary = compute_utxo_analytics(five_solo);
        let analytics = ChainAnalytics {
            total_supply_grains: summary.total_supply_grains,
            unique_funded_addresses: summary.unique_funded_addresses,
            single_coin_addresses: summary.single_coin_addresses,
            non_top5_solo_addresses: summary.non_top5_solo_addresses,
            non_top5_solo_grains: summary.non_top5_solo_grains,
            rich_list: summary.rich_list,
            ..Default::default()
        };
        let segs = compute_supply_segments(&analytics);
        let seg_total: u64 = segs.iter().map(|s| s.grains).sum();
        assert_eq!(seg_total, analytics.total_supply_grains);
        assert_eq!(segs.len(), 5);

        // Mixed 20 addresses: whales, fee-bearing solo miners outside Top 5, non-coinbase 1 XSL.
        let mut mixed = vec![
            Utxo {
                txid: [0xAA; 32],
                output: Output::new_v1([0xAA; 32], 50 * BLOCK_REWARD),
                is_coinbase: false,
            },
            Utxo {
                txid: [0xBB; 32],
                output: Output::new_v1([0xBB; 32], BLOCK_REWARD),
                is_coinbase: false,
            },
        ];
        for i in 1u8..=18 {
            mixed.push(Utxo {
                txid: [i; 32],
                output: Output::new_v1([i; 32], BLOCK_REWARD + (i as u64) * 1_000),
                is_coinbase: true,
            });
        }
        let s2 = compute_utxo_analytics(mixed);
        let a2 = ChainAnalytics {
            total_supply_grains: s2.total_supply_grains,
            unique_funded_addresses: s2.unique_funded_addresses,
            single_coin_addresses: s2.single_coin_addresses,
            non_top5_solo_addresses: s2.non_top5_solo_addresses,
            non_top5_solo_grains: s2.non_top5_solo_grains,
            rich_list: s2.rich_list,
            ..Default::default()
        };
        let segs2 = compute_supply_segments(&a2);
        let seg2_total: u64 = segs2.iter().map(|s| s.grains).sum();
        assert_eq!(seg2_total, a2.total_supply_grains);
        assert!(segs2.iter().any(|s| s.color_slot == SupplyColorSlot::Solo));
        assert!(segs2.iter().any(|s| s.color_slot == SupplyColorSlot::Other));
    }

    #[test]
    fn classify_rich_pattern_uses_coinbase_count_not_amount_heuristic() {
        let addr = format_address(1, &[0x42; 32]);
        assert_eq!(
            classify_rich_pattern(&RichListEntry {
                address: addr.clone(),
                balance: BLOCK_REWARD,
                utxo_count: 1,
                coinbase_utxo_count: 0,
            }),
            RichPattern::Active
        );
        assert_eq!(
            classify_rich_pattern(&RichListEntry {
                address: addr.clone(),
                balance: BLOCK_REWARD + 25_000_000,
                utxo_count: 1,
                coinbase_utxo_count: 1,
            }),
            RichPattern::SoloBlock
        );
        assert_eq!(
            classify_rich_pattern(&RichListEntry {
                address: addr.clone(),
                balance: 3 * BLOCK_REWARD,
                utxo_count: 3,
                coinbase_utxo_count: 3,
            }),
            RichPattern::StaticMiner
        );
        assert_eq!(
            classify_rich_pattern(&RichListEntry {
                address: addr,
                balance: 5 * BLOCK_REWARD,
                utxo_count: 3,
                coinbase_utxo_count: 2,
            }),
            RichPattern::MinerAndWallet
        );
    }

    #[test]
    fn immature_coinbases_sorted_soonest_first_and_fmt_target_compact() {
        let mk = |h: u64, coinbase: bool, mature: bool, amt: u64| SpendableUtxo {
            outpoint: OutPoint {
                height: h,
                tx_index: 0,
                out_index: 0,
            },
            utxo: Utxo {
                txid: [h as u8; 32],
                output: Output::new_v1([0x11; 32], amt),
                is_coinbase: coinbase,
            },
            mature,
        };
        let utxos = vec![
            mk(95, true, false, BLOCK_REWARD),
            mk(92, true, false, BLOCK_REWARD + 500),
            mk(94, false, false, 10_000),     // non-coinbase ignored
            mk(10, true, true, BLOCK_REWARD), // mature ignored
        ];
        let collected = collect_immature_coinbases(&utxos, 96, 20);
        assert_eq!(
            collected,
            vec![(92, 5, BLOCK_REWARD + 500), (95, 2, BLOCK_REWARD)]
        );
        assert_eq!(fmt_target_compact(300), "5m");
        assert_eq!(fmt_target_compact(90), "1m 30s");
        assert_eq!(fmt_target_compact(45), "45s");
    }
}

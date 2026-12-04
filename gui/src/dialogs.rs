//! Elevated modal dialogs with dimmed backdrop scrims for `scruple-gui`.

use std::collections::HashSet;

use eframe::egui::{
    self, Align, CornerRadius, FontFamily, FontId, Layout, Margin, RichText, Stroke,
};
use zeroize::Zeroizing;

use scruple::crypto::Hash32;
use scruple::params::{ADDR_VERSION_MULTISIG_SQISIGN_L1, DUST_FLOOR, TICKER};
use scruple::wallet::DEFAULT_GAP_LIMIT;

use crate::byoe::{EntropySource, TARGET_ENTROPY_BITS};
use crate::icons::Icon;
use crate::snapshot::HistoryKind;
use crate::theme::{font_bold, font_semibold, Palette};
use crate::ui_kit::{
    action_button, card_eyebrow, hairline, inset_well, pill_badge, progress_bar, qr_card,
    section_heading, segmented_control, show_modal, small_pill_button, ButtonTone,
};
use crate::wallet_store::{self, ActiveWallet};
use crate::{fmt_time, fmt_xsl_signed, fmt_xsl_sym, outpoint_key, short, Dialog, ScrupleApp, Tab};

impl ScrupleApp {
    pub(crate) fn render_dialogs(
        &mut self,
        ctx: &egui::Context,
        known_used: &HashSet<Hash32>,
        p: &Palette,
    ) {
        if self.dialog.is_none() {
            return;
        }
        let mut dialog = self.dialog.take().unwrap();
        let mut next: Option<Dialog> = None;
        let mut close = false;

        let (id, title, subtitle, width): (&str, &str, Option<&str>, f32) = match &dialog {
            Dialog::Create { .. } => (
                "modal_create",
                "Create New Wallet",
                Some("Generate a 24-word SQIsign-L1 HD wallet using OS CSPRNG or Bring Your Own Entropy."),
                560.0,
            ),
            Dialog::Backup { name, .. } => (
                "modal_backup",
                "Backup Recovery Phrase",
                Some(if name.is_empty() {
                    "Write down all 24 words on paper in exact order. Shown once."
                } else {
                    "Write down all 24 words on paper in exact order. Shown once and zeroized on close."
                }),
                540.0,
            ),
            Dialog::Import { .. } => (
                "modal_import",
                "Recover Wallet from 24 Words",
                Some("Restore a BIP-39 SQIsign HD wallet and rescan live UTXOs on the embedded node."),
                500.0,
            ),
            Dialog::Unlock { .. } => (
                "modal_unlock",
                "Unlock Encrypted Wallet",
                Some("Decrypt with Argon2id + ChaCha20-Poly1305 and acquire exclusive file lock."),
                420.0,
            ),
            Dialog::Encrypt { .. } => (
                "modal_encrypt",
                "Encrypt Wallet at Rest",
                Some("Protect the open wallet file with Argon2id key derivation + ChaCha20-Poly1305."),
                440.0,
            ),
            Dialog::ConfirmSend { .. } => (
                "modal_confirm_send",
                "Confirm & Sign Transaction",
                Some("2-step verification before signing with SQIsign-L1 and broadcasting via Dandelion++."),
                510.0,
            ),
            Dialog::DeleteWallet { .. } => (
                "modal_delete",
                "Delete Wallet File?",
                Some("This permanently removes the wallet file from disk."),
                440.0,
            ),
            Dialog::Qr { .. } => (
                "modal_qr",
                "Receive Address QR",
                Some("Scan to copy this Scruple address."),
                380.0,
            ),
            Dialog::TxDetail { .. } => (
                "modal_tx_detail",
                "Transaction Details",
                Some("Complete inputs, outputs, confirmations, and raw hex."),
                560.0,
            ),
        };

        let dismissed = show_modal(ctx, p, id, title, subtitle, width, |ui| match &mut dialog {
            Dialog::Create {
                name,
                target_path,
                passphrase,
                confirm,
                byoe,
                error,
            } => {
                egui::Grid::new("create_wallet_grid")
                    .num_columns(2)
                    .spacing([14.0, 10.0])
                    .show(ui, |ui| {
                        if let Some(path) = target_path {
                            ui.label(RichText::new("Wallet Path").color(p.text_secondary));
                            ui.label(
                                RichText::new(path.display().to_string())
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(p.text_primary),
                            );
                            ui.end_row();
                        } else {
                            ui.label(RichText::new("Wallet Name").color(p.text_secondary));
                            ui.add(
                                egui::TextEdit::singleline(name)
                                    .hint_text("e.g. main-vault")
                                    .desired_width(310.0),
                            );
                            ui.end_row();
                        }
                        ui.label(RichText::new("Passphrase").color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(passphrase)
                                .password(true)
                                .hint_text("Optional Argon2id encryption")
                                .desired_width(310.0),
                        );
                        ui.end_row();
                        ui.label(RichText::new("Confirm").color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(confirm)
                                .password(true)
                                .hint_text("Re-enter passphrase")
                                .desired_width(310.0),
                        );
                        ui.end_row();
                    });

                section_heading(ui, p, "Entropy Source (BYOE · 24-Word BIP-39)");
                let mut src = byoe.source;
                if segmented_control(
                    ui,
                    p,
                    &mut src,
                    &[
                        (EntropySource::OsRandom, "OS Random"),
                        (EntropySource::DiceRolls, "Dice"),
                        (EntropySource::CoinFlips, "Coins"),
                        (EntropySource::RawHex, "Hex"),
                        (EntropySource::FreeformText, "Text"),
                    ],
                ) {
                    byoe.switch_source(src);
                    *error = None;
                }
                ui.add_space(10.0);

                match byoe.source {
                    EntropySource::OsRandom => {
                        inset_well(ui, p, |ui| {
                            ui.label(
                                RichText::new(
                                    "Generates 256 bits of cryptographic entropy directly from the OS CSPRNG.",
                                )
                                .color(p.text_secondary),
                            );
                        });
                    }
                    EntropySource::DiceRolls => {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            ui.label(RichText::new("Tap roll:").color(p.text_muted));
                            for face in '1'..='6' {
                                if small_pill_button(
                                    ui,
                                    p,
                                    &face.to_string(),
                                    None,
                                    Some(p.accent),
                                )
                                .clicked()
                                {
                                    byoe.input.push(face);
                                }
                            }
                            if small_pill_button(ui, p, "Undo", None, None).clicked() {
                                byoe.input.pop();
                            }
                            if small_pill_button(ui, p, "Clear", None, Some(p.danger)).clicked() {
                                byoe.clear_input();
                            }
                        });
                        ui.add_space(6.0);
                        ui.add(
                            egui::TextEdit::multiline(&mut byoe.input)
                                .desired_width(f32::INFINITY)
                                .desired_rows(3)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("Enter dice rolls 1–6 (spaces allowed, e.g. 426153…)"),
                        );
                    }
                    EntropySource::CoinFlips => {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            ui.label(RichText::new("Tap flip:").color(p.text_muted));
                            if small_pill_button(ui, p, "Heads (H)", None, Some(p.accent)).clicked()
                            {
                                byoe.input.push('H');
                            }
                            if small_pill_button(ui, p, "Tails (T)", None, Some(p.info)).clicked() {
                                byoe.input.push('T');
                            }
                            if small_pill_button(ui, p, "Undo", None, None).clicked() {
                                byoe.input.pop();
                            }
                            if small_pill_button(ui, p, "Clear", None, Some(p.danger)).clicked() {
                                byoe.clear_input();
                            }
                        });
                        ui.add_space(6.0);
                        ui.add(
                            egui::TextEdit::multiline(&mut byoe.input)
                                .desired_width(f32::INFINITY)
                                .desired_rows(3)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("Enter coin flips H/T or 0/1 (spaces allowed)"),
                        );
                    }
                    EntropySource::RawHex => {
                        ui.add(
                            egui::TextEdit::singleline(&mut byoe.input)
                                .desired_width(f32::INFINITY)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("64 hexadecimal characters (32 bytes / 256 bits)"),
                        );
                    }
                    EntropySource::FreeformText => {
                        ui.add(
                            egui::TextEdit::multiline(&mut byoe.input)
                                .desired_width(f32::INFINITY)
                                .desired_rows(3)
                                .hint_text(
                                    "Enter high-entropy text (at least 32 bytes if OS RNG mixing is off)",
                                ),
                        );
                    }
                }

                if byoe.source != EntropySource::OsRandom {
                    ui.add_space(6.0);
                    ui.checkbox(&mut byoe.mix_os_rng, "Mix with OS Random (Recommended)");
                    if !byoe.mix_os_rng {
                        ui.label(
                            RichText::new(
                                "Pure user-entropy mode: deterministic BIP-39 output (requires full 256-bit user entropy).",
                            )
                            .font(FontId::new(11.5, FontFamily::Proportional))
                            .color(p.warning),
                        );
                    }
                }

                let status = byoe.status();
                ui.add_space(10.0);
                let prog = (status.bits / TARGET_ENTROPY_BITS).clamp(0.0, 1.0) as f32;
                let bar_col = if !status.valid {
                    p.danger
                } else if status.ready {
                    p.success
                } else {
                    p.info
                };
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{:.1} / 256 bits", status.bits))
                            .font(FontId::new(11.5, FontFamily::Monospace))
                            .color(bar_col),
                    );
                    ui.label(
                        RichText::new(status.message)
                            .font(FontId::new(11.5, FontFamily::Proportional))
                            .color(p.text_secondary),
                    );
                });
                progress_bar(ui, p, prog, bar_col, 7.0);

                if let Some(e) = error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(e.as_str()).color(p.danger));
                }

                ui.add_space(16.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if action_button(
                        ui,
                        p,
                        "Create Wallet",
                        Some(Icon::Plus),
                        ButtonTone::Primary,
                        status.ready,
                        false,
                    )
                    .clicked()
                    {
                        if passphrase != confirm {
                            *error = Some("Passphrases do not match.".into());
                        } else {
                            let pass = if passphrase.is_empty() {
                                None
                            } else {
                                Some(passphrase.as_str())
                            };
                            match byoe.derive_entropy() {
                                Ok(maybe_ent) => {
                                    let created = match (target_path.as_deref(), maybe_ent) {
                                        (Some(path), None) => {
                                            wallet_store::create_wallet_at_path_locked(path, pass)
                                        }
                                        (Some(path), Some(ent)) => {
                                            wallet_store::create_wallet_from_entropy_at_path_locked(
                                                path, ent, pass,
                                            )
                                        }
                                        (None, None) => wallet_store::create_wallet_locked(
                                            &self.wallets_dir,
                                            name,
                                            pass,
                                        ),
                                        (None, Some(ent)) => {
                                            wallet_store::create_wallet_from_entropy_locked(
                                                &self.wallets_dir,
                                                name,
                                                ent,
                                                pass,
                                            )
                                        }
                                    };
                                    match created {
                                        Ok((wallet, mnemonic, path, lock)) => {
                                            let final_name =
                                                wallet_store::wallet_name_from_path(&path);
                                            let saved_pass = if pass.is_some() {
                                                Some(Zeroizing::new(passphrase.clone()))
                                            } else {
                                                None
                                            };
                                            self.set_active_wallet(ActiveWallet {
                                                name: final_name.clone(),
                                                path,
                                                encrypted: pass.is_some(),
                                                passphrase: saved_pass,
                                                wallet,
                                                _lock: lock,
                                            });
                                            self.refresh_wallet_list();
                                            self.tab = Tab::Overview;
                                            self.set_ok(format!(
                                                "Created SQIsign HD wallet '{final_name}' — write down your 24-word recovery phrase!"
                                            ));
                                            next = Some(Dialog::Backup {
                                                name: final_name,
                                                mnemonic,
                                            });
                                        }
                                        Err(e) => *error = Some(e),
                                    }
                                }
                                Err(e) => *error = Some(e),
                            }
                        }
                    }
                    if action_button(ui, p, "Cancel", None, ButtonTone::Secondary, true, false)
                        .clicked()
                    {
                        close = true;
                    }
                });
            }

            Dialog::Backup { name, mnemonic } => {
                // Security callout banner
                egui::Frame::new()
                    .fill(p.tint(p.warning))
                    .stroke(Stroke::new(1.0, p.tint_border(p.warning)))
                    .corner_radius(CornerRadius::same(9))
                    .inner_margin(Margin::symmetric(12, 9))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(format!(
                                "Recovery phrase for '{name}' — clipboard copy is disabled for security. Zeroized permanently when closed."
                            ))
                            .font(FontId::new(12.0, font_semibold()))
                            .color(p.warning),
                        );
                    });

                ui.add_space(12.0);
                let words: Vec<&str> = mnemonic.split_whitespace().collect();
                egui::Grid::new("backup_words_grid")
                    .num_columns(4)
                    .spacing([8.0, 8.0])
                    .show(ui, |ui| {
                        let chip_w = ((ui.available_width() - 24.0) / 4.0).max(105.0);
                        for row in 0..6 {
                            for col in 0..4 {
                                let idx = col * 6 + row;
                                if let Some(word) = words.get(idx) {
                                    egui::Frame::new()
                                        .fill(p.bg_inset)
                                        .stroke(Stroke::new(1.0, p.border_subtle))
                                        .corner_radius(CornerRadius::same(8))
                                        .inner_margin(Margin::symmetric(9, 7))
                                        .show(ui, |ui| {
                                            ui.set_width((chip_w - 20.0).max(80.0));
                                            ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 6.0;
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(format!("{:02}", idx + 1))
                                                            .font(FontId::new(
                                                                11.0,
                                                                FontFamily::Monospace,
                                                            ))
                                                            .color(p.text_muted),
                                                    )
                                                    .selectable(false),
                                                );
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(*word)
                                                            .font(FontId::new(
                                                                13.5,
                                                                FontFamily::Monospace,
                                                            ))
                                                            .color(p.text_primary),
                                                    )
                                                    .selectable(false),
                                                );
                                            });
                                        });
                                }
                            }
                            ui.end_row();
                        }
                    });

                ui.add_space(16.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if action_button(
                        ui,
                        p,
                        "I Have Written It Down Safely",
                        Some(Icon::Check),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        close = true;
                    }
                });
            }

            Dialog::Import {
                name,
                target_path,
                mnemonic,
                passphrase,
                confirm,
                error,
            } => {
                egui::Grid::new("import_wallet_grid")
                    .num_columns(2)
                    .spacing([14.0, 10.0])
                    .show(ui, |ui| {
                        if let Some(path) = target_path {
                            ui.label(RichText::new("Wallet Path").color(p.text_secondary));
                            ui.monospace(path.display().to_string());
                            ui.end_row();
                        } else {
                            ui.label(RichText::new("Wallet Name").color(p.text_secondary));
                            ui.add(
                                egui::TextEdit::singleline(name)
                                    .hint_text("restored")
                                    .desired_width(290.0),
                            );
                            ui.end_row();
                        }
                        ui.label(RichText::new("Passphrase").color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(passphrase)
                                .password(true)
                                .hint_text("Optional Argon2id encryption")
                                .desired_width(290.0),
                        );
                        ui.end_row();
                        ui.label(RichText::new("Confirm").color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(confirm)
                                .password(true)
                                .desired_width(290.0),
                        );
                        ui.end_row();
                    });

                ui.add_space(10.0);
                card_eyebrow(ui, p, "24-Word BIP-39 Recovery Phrase");
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::multiline(mnemonic)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("Enter all 24 space-separated recovery words…")
                        .desired_width(f32::INFINITY)
                        .desired_rows(3),
                );
                if let Some(e) = error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(e.as_str()).color(p.danger));
                }

                ui.add_space(16.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if action_button(
                        ui,
                        p,
                        "Recover & Rescan UTXOs",
                        Some(Icon::Import),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        if passphrase != confirm {
                            *error = Some("Passphrases do not match.".into());
                        } else {
                            let pass = if passphrase.is_empty() {
                                None
                            } else {
                                Some(passphrase.as_str())
                            };
                            let imported = match target_path.as_deref() {
                                Some(path) => wallet_store::import_wallet_at_path_locked(
                                    path,
                                    mnemonic,
                                    pass,
                                    DEFAULT_GAP_LIMIT,
                                ),
                                None => wallet_store::import_wallet_locked(
                                    &self.wallets_dir,
                                    name,
                                    mnemonic,
                                    pass,
                                    DEFAULT_GAP_LIMIT,
                                ),
                            };
                            match imported {
                                Ok((mut wallet, path, lock)) => {
                                    let scan_summary = wallet_store::rescan_wallet_local(
                                        &self.ctx,
                                        &mut wallet,
                                        DEFAULT_GAP_LIMIT,
                                    );
                                    let _ = wallet_store::save_wallet(&wallet, &path, pass);
                                    let final_name = wallet_store::wallet_name_from_path(&path);
                                    let saved_pass = if pass.is_some() {
                                        Some(Zeroizing::new(passphrase.clone()))
                                    } else {
                                        None
                                    };
                                    self.set_active_wallet(ActiveWallet {
                                        name: final_name.clone(),
                                        path,
                                        encrypted: pass.is_some(),
                                        passphrase: saved_pass,
                                        wallet,
                                        _lock: lock,
                                    });
                                    self.refresh_wallet_list();
                                    self.tab = Tab::Overview;
                                    match scan_summary {
                                        Ok(sum) => self.set_ok(format!(
                                            "Recovered '{final_name}' ({} UTXOs, {}).",
                                            sum.matched_utxos,
                                            fmt_xsl_sym(sum.total_balance)
                                        )),
                                        Err(_) => self.set_ok(format!(
                                            "Recovered wallet '{final_name}' (node busy validating; click Rescan in a moment)."
                                        )),
                                    }
                                    close = true;
                                }
                                Err(e) => *error = Some(e),
                            }
                        }
                    }
                    if action_button(ui, p, "Cancel", None, ButtonTone::Secondary, true, false)
                        .clicked()
                    {
                        close = true;
                    }
                });
            }

            Dialog::Unlock {
                name,
                path,
                passphrase,
                error,
            } => {
                ui.label(
                    RichText::new(format!("Passphrase for '{name}':"))
                        .font(FontId::new(13.0, font_semibold()))
                        .color(p.text_primary),
                );
                ui.add_space(6.0);
                let resp = ui.add(
                    egui::TextEdit::singleline(passphrase)
                        .password(true)
                        .hint_text("Enter wallet passphrase…")
                        .margin(Margin::symmetric(12, 9))
                        .desired_width(f32::INFINITY),
                );
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if let Some(e) = error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(e.as_str()).color(p.danger));
                }

                ui.add_space(16.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if action_button(
                        ui,
                        p,
                        "Unlock Wallet",
                        Some(Icon::Unlock),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                        || enter
                    {
                        let pass_z = Zeroizing::new(passphrase.clone());
                        match wallet_store::open_wallet_locked(path, Some(pass_z.as_str())) {
                            Ok((wallet, encrypted, lock)) => {
                                self.set_active_wallet(ActiveWallet {
                                    name: name.clone(),
                                    path: path.clone(),
                                    encrypted,
                                    passphrase: Some(pass_z),
                                    wallet,
                                    _lock: lock,
                                });
                                self.set_ok(format!(
                                    "Unlocked wallet '{name}' (exclusive lock held)."
                                ));
                                close = true;
                            }
                            Err(e) => *error = Some(e),
                        }
                    }
                    if action_button(ui, p, "Cancel", None, ButtonTone::Secondary, true, false)
                        .clicked()
                    {
                        close = true;
                    }
                });
            }

            Dialog::Encrypt {
                passphrase,
                confirm,
                error,
            } => {
                egui::Grid::new("encrypt_wallet_grid")
                    .num_columns(2)
                    .spacing([14.0, 10.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Passphrase").color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(passphrase)
                                .password(true)
                                .desired_width(240.0),
                        );
                        ui.end_row();
                        ui.label(RichText::new("Confirm").color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(confirm)
                                .password(true)
                                .desired_width(240.0),
                        );
                        ui.end_row();
                    });
                if let Some(e) = error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(e.as_str()).color(p.danger));
                }

                ui.add_space(16.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if action_button(
                        ui,
                        p,
                        "Encrypt Wallet",
                        Some(Icon::Lock),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        if passphrase.is_empty() {
                            *error = Some("Passphrase cannot be empty.".into());
                        } else if passphrase != confirm {
                            *error = Some("Passphrases do not match.".into());
                        } else {
                            let pass_z = Zeroizing::new(passphrase.clone());
                            let res = {
                                let mut guard = self.active_wallet.lock().unwrap();
                                match guard.as_mut() {
                                    Some(aw) => aw
                                        .wallet
                                        .save_encrypted(&aw.path, &pass_z)
                                        .map(|()| {
                                            aw.encrypted = true;
                                            aw.passphrase = Some(pass_z);
                                        })
                                        .map_err(|e| e.to_string()),
                                    None => Err("Open a wallet first.".into()),
                                }
                            };
                            match res {
                                Ok(()) => {
                                    self.refresh_wallet_list();
                                    self.set_ok(
                                        "Wallet encrypted with Argon2id + ChaCha20-Poly1305.",
                                    );
                                    close = true;
                                }
                                Err(e) => *error = Some(e),
                            }
                        }
                    }
                    if action_button(ui, p, "Cancel", None, ButtonTone::Secondary, true, false)
                        .clicked()
                    {
                        close = true;
                    }
                });
            }

            Dialog::ConfirmSend {
                to,
                recipient_version,
                recipient_hash,
                selected_utxos,
                preview,
                send_max,
                fee_rate,
                coin_control,
                verified_step,
            } => {
                let addr_kind = if *recipient_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                    "xsl2: M-of-N Multisig"
                } else {
                    "xsl1: SQIsign Single-Sig"
                };
                let change_desc = if preview.change_amount > 0 {
                    fmt_xsl_sym(preview.change_amount)
                } else if preview.change_absorbed_as_fee > 0 {
                    format!(
                        "0 (sub-dust {} gr < {DUST_FLOOR} gr → fee)",
                        preview.change_absorbed_as_fee
                    )
                } else {
                    "0 (zero-change sweep)".into()
                };
                let mode_desc = match (*coin_control, *send_max) {
                    (true, true) => "Coin Control + Send Max",
                    (true, false) => "Coin Control (selected UTXOs)",
                    (false, true) => "Auto-select + Send Max",
                    (false, false) => "Auto-select (largest-first)",
                };

                let rows = [
                    ("Pay To", short(to, 18)),
                    ("Address Type", addr_kind.into()),
                    ("Send Amount", fmt_xsl_sym(preview.send_amount)),
                    (
                        "Total Fee",
                        format!("{} gr ({})", preview.fee, fmt_xsl_sym(preview.fee)),
                    ),
                    (
                        "Effective Rate",
                        format!(
                            "{:.2} gr/B (target {fee_rate} gr/B)",
                            preview.effective_fee_rate
                        ),
                    ),
                    (
                        "Tx Size",
                        format!(
                            "{} bytes ({} in → {} out)",
                            preview.exact_bytes, preview.input_count, preview.output_count
                        ),
                    ),
                    ("Change", change_desc),
                    ("Selection Mode", mode_desc.into()),
                    (
                        "Total Debited",
                        fmt_xsl_sym(preview.send_amount.saturating_add(preview.fee)),
                    ),
                ];

                inset_well(ui, p, |ui| {
                    ui.spacing_mut().item_spacing.y = 7.0;
                    for (i, (k, v)) in rows.iter().enumerate() {
                        let is_total = i + 1 == rows.len();
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(*k)
                                    .font(FontId::new(12.5, FontFamily::Proportional))
                                    .color(p.text_secondary),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(v)
                                        .font(FontId::new(
                                            if is_total { 13.5 } else { 12.0 },
                                            if is_total {
                                                font_bold()
                                            } else {
                                                FontFamily::Monospace
                                            },
                                        ))
                                        .color(if i == 2 { p.success } else { p.text_primary }),
                                );
                            });
                        });
                        if i + 1 < rows.len() {
                            hairline(ui, p);
                        }
                    }
                });

                ui.add_space(12.0);
                ui.checkbox(
                    verified_step,
                    "Step 2: I have verified the recipient address, amount, and network fee",
                );

                ui.add_space(16.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if action_button(
                        ui,
                        p,
                        "Sign & Broadcast",
                        Some(Icon::Send),
                        ButtonTone::Primary,
                        *verified_step,
                        false,
                    )
                    .clicked()
                    {
                        let ver = *recipient_version;
                        let hash = *recipient_hash;
                        let utxos = selected_utxos.clone();
                        let amt_opt = if *send_max {
                            None
                        } else {
                            Some(preview.send_amount)
                        };
                        let rate = *fee_rate;
                        self.do_send_coin_control(ver, hash, utxos, amt_opt, rate, known_used);
                        close = true;
                    }
                    if action_button(ui, p, "Cancel", None, ButtonTone::Secondary, true, false)
                        .clicked()
                    {
                        close = true;
                    }
                });
            }

            Dialog::DeleteWallet { name, path } => {
                ui.label(
                    RichText::new(format!(
                        "Are you sure you want to permanently delete '{name}'?\n\
                         Make sure your 24-word recovery phrase is safely backed up first."
                    ))
                    .color(p.text_primary),
                );
                ui.add_space(8.0);
                inset_well(ui, p, |ui| {
                    ui.label(
                        RichText::new(path.display().to_string())
                            .font(FontId::new(11.5, FontFamily::Monospace))
                            .color(p.text_muted),
                    );
                });

                ui.add_space(16.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if action_button(
                        ui,
                        p,
                        "Delete Permanently",
                        Some(Icon::Trash),
                        ButtonTone::Danger,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        let is_open = self
                            .active_wallet
                            .lock()
                            .unwrap()
                            .as_ref()
                            .is_some_and(|aw| aw.path == *path);
                        if is_open {
                            self.close_active_wallet(false);
                        }
                        match wallet_store::delete_wallet_files(path) {
                            Ok(()) => self.set_ok(format!("Deleted wallet '{name}'.")),
                            Err(e) => self.set_err(format!("Delete failed: {e}")),
                        }
                        self.refresh_wallet_list();
                        close = true;
                    }
                    if action_button(ui, p, "Cancel", None, ButtonTone::Secondary, true, false)
                        .clicked()
                    {
                        close = true;
                    }
                });
            }

            Dialog::Qr { address } => {
                ui.vertical_centered(|ui| {
                    qr_card(ui, p, address, 230.0);
                    ui.add_space(12.0);
                    inset_well(ui, p, |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(address.as_str())
                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                    .color(p.text_primary),
                            )
                            .wrap(),
                        );
                    });
                    ui.add_space(12.0);
                    if action_button(
                        ui,
                        p,
                        "Copy Address",
                        Some(Icon::Copy),
                        ButtonTone::Primary,
                        true,
                        true,
                    )
                    .clicked()
                    {
                        ui.ctx().copy_text(address.clone());
                        self.mark_copied(address);
                        self.set_ok("Address copied to clipboard.");
                    }
                });
            }

            Dialog::TxDetail { entry } => {
                let kind_col = match entry.kind {
                    HistoryKind::Mined => p.warning,
                    HistoryKind::Received => p.success,
                    HistoryKind::Sent => p.danger,
                    HistoryKind::SelfTransfer => p.info,
                };
                egui::ScrollArea::vertical()
                    .id_salt("tx_detail_scroll")
                    .max_height(460.0)
                    .show(ui, |ui| {
                        inset_well(ui, p, |ui| {
                            egui::Grid::new("tx_detail_grid")
                                .num_columns(2)
                                .spacing([14.0, 8.0])
                                .show(ui, |ui| {
                                    ui.label(RichText::new("TxID").color(p.text_muted));
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(short(&entry.txid_hex, 18))
                                                .font(FontId::new(11.5, FontFamily::Monospace)),
                                        );
                                        if small_pill_button(ui, p, "Copy", Some(Icon::Copy), None)
                                            .clicked()
                                        {
                                            ui.ctx().copy_text(entry.txid_hex.clone());
                                            self.set_ok("TxID copied.");
                                        }
                                    });
                                    ui.end_row();

                                    if !entry.wtxid_hex.is_empty() {
                                        ui.label(RichText::new("WtxID").color(p.text_muted));
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(short(&entry.wtxid_hex, 18))
                                                    .font(FontId::new(11.5, FontFamily::Monospace)),
                                            );
                                            if small_pill_button(
                                                ui,
                                                p,
                                                "Copy",
                                                Some(Icon::Copy),
                                                None,
                                            )
                                            .clicked()
                                            {
                                                ui.ctx().copy_text(entry.wtxid_hex.clone());
                                                self.set_ok("WtxID copied.");
                                            }
                                        });
                                        ui.end_row();
                                    }

                                    ui.label(RichText::new("Type").color(p.text_muted));
                                    pill_badge(ui, p, entry.kind.label(), kind_col);
                                    ui.end_row();

                                    ui.label(RichText::new("Amount").color(p.text_muted));
                                    ui.monospace(fmt_xsl_sym(entry.amount));
                                    ui.end_row();

                                    ui.label(RichText::new("Net Movement").color(p.text_muted));
                                    ui.label(
                                        RichText::new(format!(
                                            "{} {TICKER}",
                                            fmt_xsl_signed(entry.net_amount)
                                        ))
                                        .font(FontId::new(12.5, FontFamily::Monospace))
                                        .color(kind_col),
                                    );
                                    ui.end_row();

                                    ui.label(RichText::new("Fee").color(p.text_muted));
                                    ui.monospace(format!(
                                        "{} grains ({})",
                                        entry.fee,
                                        fmt_xsl_sym(entry.fee)
                                    ));
                                    ui.end_row();

                                    if entry.bytes > 0 {
                                        ui.label(RichText::new("Size").color(p.text_muted));
                                        ui.monospace(format!("{} bytes", entry.bytes));
                                        ui.end_row();
                                    }

                                    ui.label(RichText::new("Block").color(p.text_muted));
                                    ui.label(match entry.height {
                                        Some(h) => format!(
                                            "#{h} · {} confs · {}",
                                            entry.confirmations,
                                            fmt_time(entry.timestamp)
                                        ),
                                        None if entry.confirmed => "Confirmed (pruned)".into(),
                                        None => "Unconfirmed (mempool)".into(),
                                    });
                                    ui.end_row();

                                    ui.label(RichText::new("Coinbase").color(p.text_muted));
                                    ui.label(if entry.coinbase { "Yes" } else { "No" });
                                    ui.end_row();
                                });
                        });

                        if !entry.wallet_inputs.is_empty() {
                            section_heading(ui, p, "Your Inputs");
                            for inp in &entry.wallet_inputs {
                                ui.label(
                                    RichText::new(format!(
                                        "{}   {}",
                                        outpoint_key(&inp.outpoint),
                                        fmt_xsl_sym(inp.amount),
                                    ))
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(p.text_secondary),
                                );
                            }
                        }
                        if !entry.wallet_outputs.is_empty() {
                            section_heading(ui, p, "Wallet Outputs");
                            for o in &entry.wallet_outputs {
                                ui.label(
                                    RichText::new(format!(
                                        "#{}   {}   {}",
                                        o.out_index,
                                        short(&o.addr_hash, 12),
                                        fmt_xsl_sym(o.amount),
                                    ))
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(p.success),
                                );
                            }
                        }
                        if !entry.external_outputs.is_empty() {
                            section_heading(ui, p, "External Outputs");
                            for o in &entry.external_outputs {
                                ui.label(
                                    RichText::new(format!(
                                        "#{}   {}   {}",
                                        o.out_index,
                                        short(&o.addr_hash, 12),
                                        fmt_xsl_sym(o.amount),
                                    ))
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(p.text_secondary),
                                );
                            }
                        }
                        if !entry.raw_hex.is_empty() {
                            ui.add_space(12.0);
                            if action_button(
                                ui,
                                p,
                                "Copy Raw Tx Hex",
                                Some(Icon::Copy),
                                ButtonTone::Secondary,
                                true,
                                false,
                            )
                            .clicked()
                            {
                                ui.ctx().copy_text(entry.raw_hex.clone());
                                self.set_ok("Raw transaction hex copied.");
                            }
                        }
                    });
            }
        });

        if next.is_some() || close || dismissed {
            dialog.zeroize_secrets();
        }
        self.dialog = if let Some(d) = next {
            Some(d)
        } else if close || dismissed {
            None
        } else {
            Some(dialog)
        };
    }
}

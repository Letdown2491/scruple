use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use clap::Parser;
use eframe::egui;

use scruple::chain::ChainState;
use scruple::crypto::{parse_address, Hash32};
use scruple::p2p::{start_p2p, NodeContext, PeerDirection};
use scruple::params::{
    Network, NetworkParams, BLOCK_REWARD, DUST_FLOOR, GRAINS_PER_SCRUPLE, MAX_BLOCK_SIZE,
    MAX_MEMPOOL_BYTES, SYMBOL, TICKER,
};
use scruple::pow::{genesis_randomx_seed, RandomXEngine, RandomXMiner, RandomXMode};
use scruple::rpc::start_rpc;
use scruple::wallet::{Wallet, WalletBalance, DEFAULT_GAP_LIMIT};

#[derive(Parser)]
#[command(
    name = "scruple-gui",
    version = "1.0.0",
    about = "Scruple (XSL / ℈) — minimalist pure-Rust desktop node & wallet"
)]
struct Args {
    #[arg(long, default_value = "devnet")]
    network: Network,
    #[arg(long, default_value = "./data")]
    data_dir: PathBuf,
    #[arg(long, default_value = "./wallet.json")]
    wallet: PathBuf,
    #[arg(long, default_value = "127.0.0.1:18333")]
    p2p: String,
    #[arg(long, default_value = "127.0.0.1:18332")]
    rpc: String,
    /// Initial peer addresses (repeatable)
    #[arg(long = "peer")]
    peers: Vec<String>,
    /// Seed peer addresses for bootstrapping (repeatable)
    #[arg(long = "seed")]
    seeds: Vec<String>,
    /// Optional block pruning: keep only the most recent N full blocks
    #[arg(long)]
    prune: Option<u64>,
    /// Nostr fair-launch 32-byte event ID (64 hex chars) anchoring genesis & RandomX epoch-0 seed
    #[arg(long)]
    nostr_anchor: Option<String>,
    /// Genesis Unix timestamp (typically the Nostr launch announcement `created_at`)
    #[arg(long)]
    genesis_time: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Send,
    Receive,
    Blocks,
    Peers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalletModal {
    None,
    CreateNew,
    RecoverMnemonic,
    EncryptWallet,
}

struct MinerControl {
    running: AtomicBool,
    hashrate: AtomicU64,
    blocks_found: AtomicU64,
    total_hashes: AtomicU64,
    initializing_dataset: AtomicBool,
}

struct ScrupleApp {
    ctx: Arc<NodeContext>,
    wallet: Arc<Mutex<Option<Wallet>>>,
    wallet_path: PathBuf,
    wallet_encrypted_on_disk: bool,
    active_passphrase: Option<String>,
    network: Network,
    rpc_addr: String,
    miner: Arc<MinerControl>,

    // Mining configuration
    max_threads: usize,
    miner_threads: usize,
    miner_full_mem: bool,

    // UI navigation & forms
    tab: Tab,
    send_to: String,
    send_amount: String,
    send_fee: String,
    new_peer: String,
    status_msg: Option<(bool, String)>, // (is_error, message)

    // Wallet unlock / create / recover / backup modal state
    unlock_passphrase: String,
    wallet_modal: WalletModal,
    modal_passphrase: String,
    modal_passphrase_confirm: String,
    recover_mnemonic: String,
    backup_mnemonic: Option<String>,
    last_reconciled_height: u64,
}

impl ScrupleApp {
    fn new(
        ctx: Arc<NodeContext>,
        wallet: Option<Wallet>,
        wallet_path: PathBuf,
        wallet_encrypted_on_disk: bool,
        network: Network,
        rpc_addr: String,
    ) -> Self {
        let max_threads = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 64);
        let default_threads = (max_threads / 2).max(1);
        Self {
            ctx,
            wallet: Arc::new(Mutex::new(wallet)),
            wallet_path,
            wallet_encrypted_on_disk,
            active_passphrase: None,
            network,
            rpc_addr,
            miner: Arc::new(MinerControl {
                running: AtomicBool::new(false),
                hashrate: AtomicU64::new(0),
                blocks_found: AtomicU64::new(0),
                total_hashes: AtomicU64::new(0),
                initializing_dataset: AtomicBool::new(false),
            }),
            max_threads,
            miner_threads: default_threads,
            miner_full_mem: false,
            tab: Tab::Overview,
            send_to: String::new(),
            send_amount: "0.1".to_string(),
            send_fee: "0.001".to_string(),
            new_peer: String::new(),
            status_msg: None,
            unlock_passphrase: String::new(),
            wallet_modal: WalletModal::None,
            modal_passphrase: String::new(),
            modal_passphrase_confirm: String::new(),
            recover_mnemonic: String::new(),
            backup_mnemonic: None,
            last_reconciled_height: u64::MAX,
        }
    }

    fn set_ok(&mut self, msg: impl Into<String>) {
        self.status_msg = Some((false, msg.into()));
    }

    fn set_err(&mut self, msg: impl Into<String>) {
        self.status_msg = Some((true, msg.into()));
    }

    fn is_wallet_unlocked(&self) -> bool {
        self.wallet.lock().unwrap().is_some()
    }

    fn save_wallet_locked(&self, w: &Wallet) -> Result<(), String> {
        w.save_with_passphrase(&self.wallet_path, self.active_passphrase.as_deref())
            .map_err(|e| e.to_string())
    }

    fn maybe_reconcile_wallet(&mut self, current_height: u64) {
        if self.last_reconciled_height == current_height {
            return;
        }
        let mut guard = self.wallet.lock().unwrap();
        let Some(w) = guard.as_mut() else {
            return;
        };
        if !w.pending_spent.is_empty() || w.tx_history.iter().any(|e| !e.confirmed) {
            let utxos = self.ctx.chain.lock().unwrap().utxos();
            let before = w.pending_spent.len();
            w.reconcile_with_utxos(&utxos);
            if w.pending_spent.len() != before {
                let _ = self.save_wallet_locked(w);
            }
        }
        self.last_reconciled_height = current_height;
    }

    fn unlock_wallet(&mut self) {
        let pass = self.unlock_passphrase.clone();
        if pass.is_empty() {
            self.set_err("Enter your wallet passphrase to unlock.");
            return;
        }
        match Wallet::load_encrypted(&self.wallet_path, &pass) {
            Ok(w) => {
                *self.wallet.lock().unwrap() = Some(w);
                self.active_passphrase = Some(pass);
                self.unlock_passphrase.clear();
                self.last_reconciled_height = u64::MAX;
                self.set_ok("Wallet unlocked.");
            }
            Err(e) => {
                self.set_err(e.to_string());
            }
        }
    }

    fn lock_wallet(&mut self) {
        if !self.wallet_encrypted_on_disk {
            self.set_err("Set a passphrase first before locking an unencrypted wallet.");
            return;
        }
        self.stop_background_miner();
        *self.wallet.lock().unwrap() = None;
        self.active_passphrase = None;
        self.backup_mnemonic = None;
        self.set_ok("Wallet locked.");
    }

    fn create_new_hd_wallet(&mut self) {
        if !self.modal_passphrase.is_empty()
            && self.modal_passphrase != self.modal_passphrase_confirm
        {
            self.set_err("Passphrases do not match.");
            return;
        }
        let pass_opt = if self.modal_passphrase.is_empty() {
            None
        } else {
            Some(self.modal_passphrase.clone())
        };
        let (w, mnemonic) = Wallet::create_new();
        if let Err(e) = w.save_with_passphrase(&self.wallet_path, pass_opt.as_deref()) {
            self.set_err(format!("Failed to save new wallet: {e}"));
            return;
        }
        self.wallet_encrypted_on_disk = pass_opt.is_some();
        self.active_passphrase = pass_opt;
        *self.wallet.lock().unwrap() = Some(w);
        self.backup_mnemonic = Some(mnemonic);
        self.modal_passphrase.clear();
        self.modal_passphrase_confirm.clear();
        self.wallet_modal = WalletModal::None;
        self.last_reconciled_height = u64::MAX;
        self.set_ok("Created new SQIsign HD wallet — write down your 24-word recovery phrase!");
    }

    fn recover_hd_wallet(&mut self) {
        if !self.modal_passphrase.is_empty()
            && self.modal_passphrase != self.modal_passphrase_confirm
        {
            self.set_err("Passphrases do not match.");
            return;
        }
        let pass_opt = if self.modal_passphrase.is_empty() {
            None
        } else {
            Some(self.modal_passphrase.clone())
        };
        let mut w = match Wallet::from_mnemonic(&self.recover_mnemonic, DEFAULT_GAP_LIMIT) {
            Ok(w) => w,
            Err(e) => {
                self.set_err(e.to_string());
                return;
            }
        };
        let utxos = self.ctx.chain.lock().unwrap().utxos();
        let summary = match w.rescan_utxos(&utxos, DEFAULT_GAP_LIMIT) {
            Ok(s) => s,
            Err(e) => {
                self.set_err(e.to_string());
                return;
            }
        };
        if let Err(e) = w.save_with_passphrase(&self.wallet_path, pass_opt.as_deref()) {
            self.set_err(format!("Failed to save recovered wallet: {e}"));
            return;
        }
        self.wallet_encrypted_on_disk = pass_opt.is_some();
        self.active_passphrase = pass_opt;
        *self.wallet.lock().unwrap() = Some(w);
        self.recover_mnemonic.clear();
        self.modal_passphrase.clear();
        self.modal_passphrase_confirm.clear();
        self.wallet_modal = WalletModal::None;
        self.last_reconciled_height = u64::MAX;
        self.set_ok(format!(
            "Recovered HD wallet ({} UTXOs found, balance {SYMBOL}{} {TICKER}).",
            summary.matched_utxos,
            format_scruples(summary.total_balance)
        ));
    }

    fn encrypt_current_wallet(&mut self) {
        if self.modal_passphrase.is_empty() {
            self.set_err("Passphrase cannot be empty.");
            return;
        }
        if self.modal_passphrase != self.modal_passphrase_confirm {
            self.set_err("Passphrases do not match.");
            return;
        }
        let pass = self.modal_passphrase.clone();
        let res = {
            let guard = self.wallet.lock().unwrap();
            match guard.as_ref() {
                Some(w) => w.save_encrypted(&self.wallet_path, &pass).map_err(|e| e.to_string()),
                None => Err("Unlock wallet first.".into()),
            }
        };
        match res {
            Ok(()) => {
                self.wallet_encrypted_on_disk = true;
                self.active_passphrase = Some(pass);
                self.modal_passphrase.clear();
                self.modal_passphrase_confirm.clear();
                self.wallet_modal = WalletModal::None;
                self.set_ok("Wallet encrypted at rest with Argon2id + ChaCha20-Poly1305.");
            }
            Err(e) => self.set_err(e),
        }
    }

    fn rescan_wallet(&mut self) {
        let utxos = self.ctx.chain.lock().unwrap().utxos();
        let res = {
            let mut guard = self.wallet.lock().unwrap();
            let Some(w) = guard.as_mut() else {
                return;
            };
            match w.rescan_utxos(&utxos, DEFAULT_GAP_LIMIT) {
                Ok(summary) => self.save_wallet_locked(w).map(|()| summary),
                Err(e) => Err(e.to_string()),
            }
        };
        match res {
            Ok(summary) => {
                self.set_ok(format!(
                    "Rescan done: +{} derived keys, {} UTXOs, {SYMBOL}{} {TICKER} total.",
                    summary.derived_keys,
                    summary.matched_utxos,
                    format_scruples(summary.total_balance)
                ));
            }
            Err(e) => self.set_err(e),
        }
    }

    fn mining_reward_hash(&self) -> Result<Hash32, String> {
        let mut guard = self.wallet.lock().unwrap();
        let w = guard
            .as_mut()
            .ok_or_else(|| "Unlock or create a wallet before mining.".to_string())?;
        if w.keys.is_empty() {
            let rec = w.next_address();
            self.save_wallet_locked(w)?;
            rec.addr_hash().map_err(|e| e.to_string())
        } else {
            w.keys[0].addr_hash().map_err(|e| e.to_string())
        }
    }

    fn start_background_miner(&mut self) {
        if self.miner.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let reward_hash = match self.mining_reward_hash() {
            Ok(h) => h,
            Err(e) => {
                self.miner.running.store(false, Ordering::SeqCst);
                self.set_err(e);
                return;
            }
        };

        let threads = self.miner_threads.clamp(1, self.max_threads);
        let full_mem = self.miner_full_mem;
        let mode = if full_mem {
            RandomXMode::FullMemory
        } else {
            RandomXMode::Light
        };

        let ctx = Arc::clone(&self.ctx);
        let miner_ctrl = Arc::clone(&self.miner);
        miner_ctrl.total_hashes.store(0, Ordering::Relaxed);

        thread::spawn(move || {
            let mut rx_miner = RandomXMiner::new(mode);
            let hash_counter = Arc::new(AtomicU64::new(0));

            // Background hashrate sampler (updates every second while mining).
            {
                let ctrl = Arc::clone(&miner_ctrl);
                let hc = Arc::clone(&hash_counter);
                thread::spawn(move || {
                    let mut last_hashes = 0u64;
                    let mut last_tick = Instant::now();
                    while ctrl.running.load(Ordering::Relaxed) {
                        thread::sleep(Duration::from_millis(500));
                        let elapsed = last_tick.elapsed();
                        if elapsed >= Duration::from_secs(1) {
                            let now_hashes = hc.load(Ordering::Relaxed);
                            let delta = now_hashes.saturating_sub(last_hashes);
                            let hps = (delta as f64 / elapsed.as_secs_f64()) as u64;
                            ctrl.hashrate.store(hps, Ordering::Relaxed);
                            ctrl.total_hashes.store(now_hashes, Ordering::Relaxed);
                            last_hashes = now_hashes;
                            last_tick = Instant::now();
                        }
                    }
                    ctrl.hashrate.store(0, Ordering::Relaxed);
                });
            }

            while miner_ctrl.running.load(Ordering::Relaxed) {
                let (mut block, seed, _h) = {
                    let chain = ctx.chain.lock().unwrap();
                    chain.build_block_template(reward_hash)
                };
                let tip_at_start = block.header.prev_hash;

                if full_mem {
                    miner_ctrl
                        .initializing_dataset
                        .store(true, Ordering::Relaxed);
                }
                if rx_miner.ensure_seed(seed).is_err() {
                    miner_ctrl
                        .initializing_dataset
                        .store(false, Ordering::Relaxed);
                    thread::sleep(Duration::from_secs(1));
                    continue;
                }
                miner_ctrl
                    .initializing_dataset
                    .store(false, Ordering::Relaxed);

                // Per-template cancel flag triggered either by Stop button or when tip changes.
                let template_cancel = Arc::new(AtomicBool::new(false));
                let watcher_done = Arc::new(AtomicBool::new(false));
                {
                    let cancel_w = Arc::clone(&template_cancel);
                    let done_w = Arc::clone(&watcher_done);
                    let ctrl_w = Arc::clone(&miner_ctrl);
                    let ctx_w = Arc::clone(&ctx);
                    thread::spawn(move || {
                        while !done_w.load(Ordering::Relaxed) {
                            if !ctrl_w.running.load(Ordering::Relaxed) {
                                cancel_w.store(true, Ordering::SeqCst);
                                break;
                            }
                            if ctx_w.chain.lock().unwrap().tip_hash() != tip_at_start {
                                cancel_w.store(true, Ordering::SeqCst);
                                break;
                            }
                            thread::sleep(Duration::from_millis(200));
                        }
                    });
                }

                let solved = rx_miner.mine_header(
                    seed,
                    block.header.clone(),
                    threads,
                    Arc::clone(&template_cancel),
                    Arc::clone(&hash_counter),
                );
                watcher_done.store(true, Ordering::SeqCst);

                if let Ok(Some((hdr, _hash))) = solved {
                    block.header = hdr;
                    if let Ok((_h, became_tip)) = ctx.add_block_validated(block.clone()) {
                        miner_ctrl.blocks_found.fetch_add(1, Ordering::Relaxed);
                        if became_tip {
                            ctx.broadcast_block(&block);
                        }
                    }
                }
            }
            miner_ctrl
                .initializing_dataset
                .store(false, Ordering::Relaxed);
            miner_ctrl.hashrate.store(0, Ordering::Relaxed);
        });

        let mode_label = if full_mem {
            "Full-Memory 2 GB"
        } else {
            "Light 256 MB"
        };
        self.set_ok(format!(
            "RandomX solo miner started ({threads} threads, {mode_label})."
        ));
    }

    fn stop_background_miner(&mut self) {
        self.miner.running.store(false, Ordering::SeqCst);
        self.set_ok("RandomX CPU solo miner stopped.");
    }

    fn mine_single_block(&mut self) {
        let reward_hash = match self.mining_reward_hash() {
            Ok(h) => h,
            Err(e) => {
                self.set_err(e);
                return;
            }
        };
        let threads = self.miner_threads.clamp(1, self.max_threads);
        let full_mem = self.miner_full_mem;
        let ctx = Arc::clone(&self.ctx);
        let miner_ctrl = Arc::clone(&self.miner);
        thread::spawn(move || {
            let mode = if full_mem {
                RandomXMode::FullMemory
            } else {
                RandomXMode::Light
            };
            let (mut block, seed, _h) = ctx.chain.lock().unwrap().build_block_template(reward_hash);
            let mut rx = RandomXMiner::new(mode);
            let cancel = Arc::new(AtomicBool::new(false));
            let counter = Arc::new(AtomicU64::new(0));
            if let Ok(Some((hdr, _hash))) =
                rx.mine_header(seed, block.header.clone(), threads, cancel, counter)
            {
                block.header = hdr;
                if let Ok((_h, became_tip)) = ctx.add_block_validated(block.clone()) {
                    miner_ctrl.blocks_found.fetch_add(1, Ordering::Relaxed);
                    if became_tip {
                        ctx.broadcast_block(&block);
                    }
                }
            }
        });
        self.set_ok(format!(
            "Mining 1 RandomX block in background ({threads} threads, {})...",
            if full_mem { "Full-Memory" } else { "Light" }
        ));
    }

    fn submit_send(&mut self) {
        let (_ver, recipient_hash) = match parse_address(self.send_to.trim()) {
            Ok(v) => v,
            Err(e) => {
                self.set_err(e);
                return;
            }
        };
        let amount_f: f64 = match self.send_amount.trim().parse::<f64>() {
            Ok(v) if v.is_finite() && v > 0.0 => v,
            _ => {
                self.set_err("Invalid send amount");
                return;
            }
        };
        let fee_f: f64 = match self.send_fee.trim().parse::<f64>() {
            Ok(v) if v.is_finite() && v >= 0.0 => v,
            _ => {
                self.set_err("Invalid fee amount");
                return;
            }
        };
        let amount = (amount_f * GRAINS_PER_SCRUPLE as f64).round() as u64;
        let fee = (fee_f * GRAINS_PER_SCRUPLE as f64).round() as u64;

        let (utxo_map, mature_utxos) = {
            let chain = self.ctx.chain.lock().unwrap();
            let next_h = chain.height() + 1;
            let maturity = chain.params.coinbase_maturity;
            let map = chain.utxos();
            let mature = map
                .iter()
                .filter(|(op, u)| !u.is_coinbase || next_h >= op.height.saturating_add(maturity))
                .map(|(op, u)| (*op, u.clone()))
                .collect::<Vec<_>>();
            (map, mature)
        };

        let tx_res = {
            let mut guard = self.wallet.lock().unwrap();
            match guard.as_mut() {
                Some(w) => {
                    w.reconcile_with_utxos(&utxo_map);
                    w.build_and_sign_tx(&mature_utxos, recipient_hash, amount, fee)
                        .map_err(|e| e.to_string())
                }
                None => Err("Unlock or create a wallet before sending.".into()),
            }
        };
        let tx = match tx_res {
            Ok(t) => t,
            Err(e) => {
                self.set_err(e);
                return;
            }
        };

        let size = tx.to_bytes().len();
        let res = self.ctx.chain.lock().unwrap().add_to_mempool(tx.clone());
        match res {
            Ok((txid, paid_fee)) => {
                {
                    let mut guard = self.wallet.lock().unwrap();
                    if let Some(w) = guard.as_mut() {
                        w.record_pending_tx(&tx, recipient_hash, amount, paid_fee);
                        let _ = self.save_wallet_locked(w);
                    }
                }
                self.ctx.relay_tx(&tx, true);
                self.set_ok(format!(
                    "Broadcasted SQIsign tx {}.. ({size} B, fee {SYMBOL}{} {TICKER} / {paid_fee} grains)",
                    hex::encode(&txid[..8]),
                    format_scruples(paid_fee)
                ));
                self.send_to.clear();
            }
            Err(e) => self.set_err(e.to_string()),
        }
    }

    fn wallet_balance(&self) -> Option<WalletBalance> {
        let guard = self.wallet.lock().unwrap();
        let w = guard.as_ref()?;
        let (utxos, height, maturity) = {
            let chain = self.ctx.chain.lock().unwrap();
            (chain.utxos(), chain.height(), chain.params.coinbase_maturity)
        };
        w.available_balance(&utxos, height, maturity).ok()
    }

    fn render_wallet_modals(&mut self, ctx: &egui::Context) {
        if let Some(mnemonic) = self.backup_mnemonic.clone() {
            egui::Window::new("24-Word HD Recovery Phrase Backup")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_width(520.0);
                    ui.label(
                        egui::RichText::new(
                            "Write these 24 words down offline. This single phrase recovers ALL receiving and change addresses in your SQIsign HD wallet.",
                        )
                        .color(egui::Color32::from_rgb(240, 200, 110)),
                    );
                    ui.add_space(8.0);
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.monospace(&mnemonic);
                    });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Copy 24 Words").clicked() {
                            ctx.copy_text(mnemonic.clone());
                            self.set_ok("24-word mnemonic copied to clipboard.");
                        }
                        if ui.button("I Have Safely Backed This Up").clicked() {
                            self.backup_mnemonic = None;
                        }
                    });
                });
        }

        match self.wallet_modal {
            WalletModal::None => {}
            WalletModal::CreateNew => {
                egui::Window::new("Create New SQIsign HD Wallet")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .show(ctx, |ui| {
                        ui.set_width(420.0);
                        ui.label(format!(
                            "Wallet file: {}",
                            self.wallet_path.display()
                        ));
                        ui.label(
                            egui::RichText::new(
                                "Optional: set a passphrase to encrypt the wallet at rest (Argon2id + ChaCha20-Poly1305).",
                            )
                            .small()
                            .color(egui::Color32::GRAY),
                        );
                        ui.add_space(6.0);
                        egui::Grid::new("create_wallet_grid")
                            .spacing([10.0, 6.0])
                            .show(ui, |ui| {
                                ui.label("Passphrase (optional):");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.modal_passphrase)
                                        .password(true)
                                        .desired_width(220.0),
                                );
                                ui.end_row();
                                ui.label("Confirm passphrase:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.modal_passphrase_confirm)
                                        .password(true)
                                        .desired_width(220.0),
                                );
                                ui.end_row();
                            });
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui.button("Create HD Wallet").clicked() {
                                self.create_new_hd_wallet();
                            }
                            if ui.button("Cancel").clicked() {
                                self.wallet_modal = WalletModal::None;
                                self.modal_passphrase.clear();
                                self.modal_passphrase_confirm.clear();
                            }
                        });
                    });
            }
            WalletModal::RecoverMnemonic => {
                egui::Window::new("Recover Wallet from 24-Word Mnemonic")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .show(ctx, |ui| {
                        ui.set_width(500.0);
                        ui.label("Enter your 24-word BIP-39 recovery phrase:");
                        ui.add(
                            egui::TextEdit::multiline(&mut self.recover_mnemonic)
                                .desired_rows(3)
                                .desired_width(480.0),
                        );
                        ui.add_space(6.0);
                        egui::Grid::new("recover_wallet_grid")
                            .spacing([10.0, 6.0])
                            .show(ui, |ui| {
                                ui.label("New passphrase (optional):");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.modal_passphrase)
                                        .password(true)
                                        .desired_width(240.0),
                                );
                                ui.end_row();
                                ui.label("Confirm passphrase:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.modal_passphrase_confirm)
                                        .password(true)
                                        .desired_width(240.0),
                                );
                                ui.end_row();
                            });
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui.button("Recover & Rescan UTXOs").clicked() {
                                self.recover_hd_wallet();
                            }
                            if ui.button("Cancel").clicked() {
                                self.wallet_modal = WalletModal::None;
                                self.recover_mnemonic.clear();
                                self.modal_passphrase.clear();
                                self.modal_passphrase_confirm.clear();
                            }
                        });
                    });
            }
            WalletModal::EncryptWallet => {
                egui::Window::new("Encrypt Wallet with Passphrase")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .show(ctx, |ui| {
                        ui.set_width(420.0);
                        ui.label("Protect your wallet file with Argon2id + ChaCha20-Poly1305:");
                        ui.add_space(6.0);
                        egui::Grid::new("encrypt_wallet_grid")
                            .spacing([10.0, 6.0])
                            .show(ui, |ui| {
                                ui.label("Passphrase:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.modal_passphrase)
                                        .password(true)
                                        .desired_width(220.0),
                                );
                                ui.end_row();
                                ui.label("Confirm:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.modal_passphrase_confirm)
                                        .password(true)
                                        .desired_width(220.0),
                                );
                                ui.end_row();
                            });
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui.button("Encrypt Wallet").clicked() {
                                self.encrypt_current_wallet();
                            }
                            if ui.button("Cancel").clicked() {
                                self.wallet_modal = WalletModal::None;
                                self.modal_passphrase.clear();
                                self.modal_passphrase_confirm.clear();
                            }
                        });
                    });
            }
        }
    }
}

impl eframe::App for ScrupleApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Refresh live stats twice per second.
        ui.ctx().request_repaint_after(Duration::from_millis(500));

        let (
            height,
            header_height,
            tip_hash,
            genesis_hash,
            mempool_len,
            mempool_bytes,
            utxo_count,
            target_bits,
            pruned_below,
            prune_keep,
            anchor_hex,
            is_placeholder_anchor,
            genesis_ts,
            epoch0_seed,
        ) = {
            let c = self.ctx.chain.lock().unwrap();
            (
                c.height(),
                c.header_height(),
                hex::encode(c.tip_hash()),
                hex::encode(c.genesis_hash()),
                c.mempool_len(),
                c.mempool_bytes(),
                c.utxo_count(),
                c.next_target_bits(),
                c.pruned_below_height(),
                c.prune_keep_blocks(),
                c.params.genesis_anchor_hex(),
                c.params.is_placeholder_anchor(),
                c.params.genesis_timestamp,
                hex::encode(genesis_randomx_seed(&c.params)),
            )
        };

        self.maybe_reconcile_wallet(height);

        let peer_infos = self.ctx.peer_infos();
        let known_peers = self.ctx.peer_list();
        let ban_list = self.ctx.ban_list();
        let dandelion_stem_len = self.ctx.dandelion_stem_pool_len();
        let is_mining = self.miner.running.load(Ordering::Relaxed);
        let hps = self.miner.hashrate.load(Ordering::Relaxed);
        let found = self.miner.blocks_found.load(Ordering::Relaxed);
        let init_dataset = self.miner.initializing_dataset.load(Ordering::Relaxed);
        let wallet_unlocked = self.is_wallet_unlocked();

        self.render_wallet_modals(ui.ctx());

        egui::Panel::top("top_bar").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading(format!("{SYMBOL} Scruple ({TICKER})"));
                ui.label(
                    egui::RichText::new(format!("{:?}", self.network).to_uppercase())
                        .small()
                        .strong()
                        .color(egui::Color32::from_rgb(130, 220, 170)),
                );
                ui.separator();
                ui.selectable_value(&mut self.tab, Tab::Overview, "Overview & Miner");
                ui.selectable_value(&mut self.tab, Tab::Send, "Send");
                ui.selectable_value(&mut self.tab, Tab::Receive, "Receive & Wallet");
                ui.selectable_value(&mut self.tab, Tab::Blocks, "Blocks");
                ui.selectable_value(
                    &mut self.tab,
                    Tab::Peers,
                    format!("Peers ({}/{})", peer_infos.len(), known_peers.len()),
                );

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let status_text = if init_dataset {
                        "INIT 2GB DATASET...".into()
                    } else if is_mining {
                        format!("MINING · {hps} H/s")
                    } else {
                        "IDLE".into()
                    };
                    let color = if init_dataset {
                        egui::Color32::from_rgb(235, 195, 95)
                    } else if is_mining {
                        egui::Color32::from_rgb(120, 230, 140)
                    } else {
                        egui::Color32::GRAY
                    };
                    ui.label(egui::RichText::new(status_text).strong().color(color));
                    ui.separator();
                    ui.label(format!("Mempool: {mempool_len}"));
                    ui.separator();
                    if header_height > height {
                        ui.label(format!("Syncing: {height}/{header_height}"));
                    } else {
                        ui.label(format!("Height: {height}"));
                    }
                });
            });
            ui.add_space(4.0);
        });

        egui::Panel::bottom("status_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "P2P {}  |  RPC {} (.cookie)  |  SQIsign-L1 + RandomX",
                        self.ctx.effective_listen_addr(),
                        self.rpc_addr
                    ))
                    .small()
                    .color(egui::Color32::GRAY),
                );
                if let Some((is_err, msg)) = &self.status_msg {
                    ui.separator();
                    let col = if *is_err {
                        egui::Color32::from_rgb(240, 110, 110)
                    } else {
                        egui::Color32::from_rgb(130, 220, 170)
                    };
                    ui.label(egui::RichText::new(msg).small().color(col));
                }
            });
        });

        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_space(6.0);
            match self.tab {
                Tab::Overview => {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        // WALLET BALANCE / UNLOCK / SETUP CARD
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("WALLET BALANCE")
                                        .small()
                                        .color(egui::Color32::GRAY),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if wallet_unlocked {
                                            if self.wallet_encrypted_on_disk {
                                                if ui.button("Lock").clicked() {
                                                    self.lock_wallet();
                                                }
                                            } else if ui.button("Encrypt Wallet").clicked() {
                                                self.wallet_modal = WalletModal::EncryptWallet;
                                            }
                                            if ui.button("Rescan UTXOs").clicked() {
                                                self.rescan_wallet();
                                            }
                                        }
                                        if ui.button("Recover Mnemonic").clicked() {
                                            self.wallet_modal = WalletModal::RecoverMnemonic;
                                        }
                                        if ui.button("New HD Wallet").clicked() {
                                            self.wallet_modal = WalletModal::CreateNew;
                                        }
                                    },
                                );
                            });

                            if let Some(bal) = self.wallet_balance() {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "{SYMBOL}{} {TICKER}",
                                        format_scruples(bal.spendable)
                                    ))
                                    .size(30.0)
                                    .strong(),
                                );
                                ui.horizontal(|ui| {
                                    ui.label(format!(
                                        "{} grains  ·  {} UTXOs",
                                        bal.spendable, bal.utxo_count
                                    ));
                                    if bal.immature > 0 {
                                        ui.separator();
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "Immature coinbase: {SYMBOL}{} {TICKER}",
                                                format_scruples(bal.immature)
                                            ))
                                            .color(egui::Color32::from_rgb(230, 190, 100)),
                                        );
                                    }
                                    if bal.pending_outgoing > 0 {
                                        ui.separator();
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "Pending outgoing: {SYMBOL}{} {TICKER}",
                                                format_scruples(bal.pending_outgoing)
                                            ))
                                            .color(egui::Color32::from_rgb(120, 190, 245)),
                                        );
                                        if ui.small_button("Clear Locks").clicked() {
                                            {
                                                let mut guard = self.wallet.lock().unwrap();
                                                if let Some(w) = guard.as_mut() {
                                                    w.clear_pending_spent();
                                                    let _ = self.save_wallet_locked(w);
                                                }
                                            }
                                            self.set_ok("Cleared pending outgoing UTXO locks.");
                                        }
                                    }
                                });
                            } else if self.wallet_encrypted_on_disk {
                                ui.add_space(4.0);
                                ui.horizontal(|ui| {
                                    ui.label("Wallet is encrypted:");
                                    let resp = ui.add(
                                        egui::TextEdit::singleline(&mut self.unlock_passphrase)
                                            .password(true)
                                            .hint_text("Enter passphrase...")
                                            .desired_width(240.0),
                                    );
                                    if ui.button("Unlock").clicked()
                                        || (resp.lost_focus()
                                            && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                                    {
                                        self.unlock_wallet();
                                    }
                                });
                            } else {
                                ui.add_space(4.0);
                                ui.label(
                                    "No wallet loaded yet. Create a new 24-word SQIsign HD wallet or recover an existing mnemonic above.",
                                );
                            }
                        });

                        // MULTI-THREADED + FULL-MEMORY CPU SOLO MINER CARD
                        ui.add_space(10.0);
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                egui::RichText::new("CPU SOLO MINER (RANDOMX)")
                                    .small()
                                    .color(egui::Color32::GRAY),
                            );
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.add_enabled_ui(!is_mining, |ui| {
                                    ui.label("CPU Threads:");
                                    ui.add(
                                        egui::Slider::new(
                                            &mut self.miner_threads,
                                            1..=self.max_threads,
                                        )
                                        .integer(),
                                    );
                                    ui.separator();
                                    ui.checkbox(
                                        &mut self.miner_full_mem,
                                        "Full-Memory Mode (2 GB RAM · 5-10x faster)",
                                    );
                                });
                            });
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                if is_mining {
                                    if ui.button("Stop Mining").clicked() {
                                        self.stop_background_miner();
                                    }
                                } else if ui.button("Start Solo Mining").clicked() {
                                    self.start_background_miner();
                                }
                                if ui.button("Mine 1 Block").clicked() {
                                    self.mine_single_block();
                                }
                                ui.separator();
                                ui.label(format!("Hashrate: {hps} H/s"));
                                ui.separator();
                                ui.label(format!("Blocks found: {found}"));
                                if init_dataset {
                                    ui.separator();
                                    ui.label(
                                        egui::RichText::new("Initializing 2 GB RandomX dataset...")
                                            .color(egui::Color32::from_rgb(235, 195, 95)),
                                    );
                                }
                            });
                        });

                        // NODE, STORAGE, & NOSTR FAIR-LAUNCH GENESIS ANCHOR CARD
                        ui.add_space(10.0);
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                egui::RichText::new("NODE, STORAGE & NOSTR FAIR-LAUNCH GENESIS")
                                    .small()
                                    .color(egui::Color32::GRAY),
                            );
                            egui::Grid::new("chain_stats")
                                .spacing([16.0, 6.0])
                                .show(ui, |ui| {
                                    ui.label("Chain Height:");
                                    ui.label(format!(
                                        "{height} validated  (headers: {header_height})"
                                    ));
                                    ui.end_row();

                                    ui.label("Tip Hash:");
                                    ui.monospace(&tip_hash);
                                    ui.end_row();

                                    ui.label("Genesis Hash:");
                                    ui.horizontal(|ui| {
                                        ui.monospace(&genesis_hash);
                                        if ui.small_button("Copy").clicked() {
                                            ui.ctx().copy_text(genesis_hash.clone());
                                            self.set_ok("Genesis hash copied.");
                                        }
                                    });
                                    ui.end_row();

                                    ui.label("Nostr Anchor:");
                                    ui.horizontal(|ui| {
                                        ui.monospace(&anchor_hex);
                                        if is_placeholder_anchor {
                                            ui.label(
                                                egui::RichText::new("PLACEHOLDER")
                                                    .small()
                                                    .strong()
                                                    .color(egui::Color32::from_rgb(240, 140, 90)),
                                            );
                                        }
                                    });
                                    ui.end_row();

                                    ui.label("Genesis Time:");
                                    ui.monospace(format!("{genesis_ts} (unix)"));
                                    ui.end_row();

                                    ui.label("Epoch-0 RX Seed:");
                                    ui.monospace(&epoch0_seed);
                                    ui.end_row();

                                    ui.label("Next Target:");
                                    ui.monospace(format!("0x{target_bits:08x}"));
                                    ui.end_row();

                                    ui.label("Storage / Pruning:");
                                    let storage_text = match prune_keep {
                                        Some(keep) => format!(
                                            "redb (pruned: keeping last {keep} blocks; pruned below height {pruned_below})"
                                        ),
                                        None => {
                                            "redb (full archive: all blocks, headers & UTXOs persisted)"
                                                .to_string()
                                        }
                                    };
                                    ui.label(storage_text);
                                    ui.end_row();

                                    ui.label("UTXOs / Mempool:");
                                    ui.label(format!(
                                        "{utxo_count} active UTXOs  ·  {mempool_len} mempool txs ({:.1} KB / {} MB)",
                                        mempool_bytes as f64 / 1024.0,
                                        MAX_MEMPOOL_BYTES / 1_000_000
                                    ));
                                    ui.end_row();

                                    ui.label("Monetary Policy:");
                                    ui.label(format!(
                                        "{SYMBOL}{} {TICKER} / block forever (5-min target, {} KB cap, dust floor {SYMBOL}{} {TICKER})",
                                        format_scruples(BLOCK_REWARD),
                                        MAX_BLOCK_SIZE / 1000,
                                        format_scruples(DUST_FLOOR)
                                    ));
                                    ui.end_row();
                                });
                        });
                    });
                }

                Tab::Send => {
                    ui.heading(format!("Send {SYMBOL} Scruple ({TICKER}) · SQIsign Round-3"));
                    ui.add_space(8.0);
                    if !wallet_unlocked {
                        ui.label("Unlock or create a wallet in Overview first to send funds.");
                    } else {
                        egui::Grid::new("send_form")
                            .spacing([12.0, 10.0])
                            .show(ui, |ui| {
                                ui.label("Recipient (xsl1:...):");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.send_to)
                                        .desired_width(540.0),
                                );
                                ui.end_row();

                                ui.label(format!("Amount ({TICKER}):"));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.send_amount)
                                        .desired_width(160.0),
                                );
                                ui.end_row();

                                ui.label(format!("Fee ({TICKER}):"));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.send_fee)
                                        .desired_width(160.0),
                                );
                                ui.end_row();
                            });
                        ui.add_space(10.0);
                        if ui.button("Sign (SQIsign) & Broadcast").clicked() {
                            self.submit_send();
                        }
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "Change >= {SYMBOL}{} {TICKER} ({DUST_FLOOR} grains) routes to the next HD address, inputs lock until confirmed, and relay begins in Dandelion++ stem phase.",
                                format_scruples(DUST_FLOOR)
                            ))
                            .small()
                            .color(egui::Color32::GRAY),
                        );

                        // Local outgoing / tx history table
                        let history = self
                            .wallet
                            .lock()
                            .unwrap()
                            .as_ref()
                            .map(|w| w.tx_history.clone())
                            .unwrap_or_default();
                        if !history.is_empty() {
                            ui.add_space(14.0);
                            ui.separator();
                            ui.strong("Local Transaction History");
                            ui.add_space(4.0);
                            egui::ScrollArea::vertical().show(ui, |ui| {
                                egui::Grid::new("tx_history_tbl")
                                    .striped(true)
                                    .spacing([14.0, 4.0])
                                    .show(ui, |ui| {
                                        ui.strong("Status");
                                        ui.strong("TxID");
                                        ui.strong("Amount");
                                        ui.strong("Fee");
                                        ui.strong("Recipient");
                                        ui.end_row();
                                        for entry in history.iter().rev() {
                                            let (lbl, col) = if entry.confirmed {
                                                (
                                                    "CONFIRMED",
                                                    egui::Color32::from_rgb(120, 220, 140),
                                                )
                                            } else {
                                                ("PENDING", egui::Color32::from_rgb(235, 195, 95))
                                            };
                                            ui.label(egui::RichText::new(lbl).small().color(col));
                                            ui.monospace(
                                                &entry.txid_hex[..entry.txid_hex.len().min(18)],
                                            );
                                            ui.label(format!(
                                                "{SYMBOL}{} {TICKER}",
                                                format_scruples(entry.amount)
                                            ));
                                            ui.label(format!(
                                                "{SYMBOL}{}",
                                                format_scruples(entry.fee)
                                            ));
                                            ui.monospace(
                                                &entry.recipient_address
                                                    [..entry.recipient_address.len().min(28)],
                                            );
                                            ui.end_row();
                                        }
                                    });
                            });
                        }
                    }
                }

                Tab::Receive => {
                    ui.horizontal(|ui| {
                        ui.heading("Wallet Addresses (SQIsign Level 1 HD)");
                        if wallet_unlocked {
                            if ui.button("+ Next HD Address").clicked() {
                                let res = {
                                    let mut guard = self.wallet.lock().unwrap();
                                    match guard.as_mut() {
                                        Some(w) => {
                                            let rec = w.next_address();
                                            let addr = rec.address.clone();
                                            self.save_wallet_locked(w).map(|()| addr)
                                        }
                                        None => Err("Wallet locked.".into()),
                                    }
                                };
                                match res {
                                    Ok(addr) => self.set_ok(format!("Derived {addr}")),
                                    Err(e) => self.set_err(e),
                                }
                            }
                            if ui.button("Rescan UTXOs").clicked() {
                                self.rescan_wallet();
                            }
                        }
                        if ui.button("Recover Mnemonic").clicked() {
                            self.wallet_modal = WalletModal::RecoverMnemonic;
                        }
                    });
                    ui.add_space(8.0);
                    let keys_info = self
                        .wallet
                        .lock()
                        .unwrap()
                        .as_ref()
                        .map(|w| (w.is_hd(), w.keys.clone()));
                    match keys_info {
                        None => {
                            ui.label("Wallet is locked or not created yet. Unlock or create one on the Overview tab.");
                        }
                        Some((is_hd, keys)) => {
                            ui.label(
                                egui::RichText::new(format!(
                                    "Mode: {}  ·  Encryption: {}  ·  {} derived keys",
                                    if is_hd {
                                        "Deterministic BIP-39 HD"
                                    } else {
                                        "Legacy random keyfile"
                                    },
                                    if self.wallet_encrypted_on_disk {
                                        "Argon2id + ChaCha20-Poly1305"
                                    } else {
                                        "Unencrypted"
                                    },
                                    keys.len()
                                ))
                                .small()
                                .color(egui::Color32::GRAY),
                            );
                            ui.add_space(6.0);
                            egui::ScrollArea::vertical().show(ui, |ui| {
                                for (i, k) in keys.iter().enumerate() {
                                    let idx = k
                                        .index
                                        .map(|idx| format!("[{idx}]"))
                                        .unwrap_or_else(|| format!("[legacy-{i}]"));
                                    ui.horizontal(|ui| {
                                        ui.label(idx);
                                        ui.monospace(&k.address);
                                        if ui.button("Copy").clicked() {
                                            ui.ctx().copy_text(k.address.clone());
                                            self.set_ok("Address copied to clipboard.");
                                        }
                                    });
                                }
                            });
                        }
                    }
                }

                Tab::Blocks => {
                    ui.heading("Recent Blocks & Mempool");
                    ui.add_space(6.0);
                    let (recent_blocks, mempool_rows) = {
                        let c = self.ctx.chain.lock().unwrap();
                        let blocks: Vec<_> = c
                            .recent_blocks(30)
                            .into_iter()
                            .map(|(h, b)| {
                                (
                                    h,
                                    hex::encode(b.header.block_hash()),
                                    b.transactions.len(),
                                    b.to_bytes().len(),
                                    b.header.timestamp,
                                )
                            })
                            .collect();
                        let m: Vec<String> = c
                            .mempool_entries()
                            .iter()
                            .map(|e| {
                                format!(
                                    "{}  ({} B, fee {} grains, {:.1} gr/B)",
                                    hex::encode(e.tx.txid()),
                                    e.size,
                                    e.fee,
                                    e.fee as f64 / e.size.max(1) as f64
                                )
                            })
                            .collect();
                        (blocks, m)
                    };

                    egui::ScrollArea::vertical().show(ui, |ui| {
                        egui::Grid::new("blocks_tbl")
                            .striped(true)
                            .spacing([14.0, 4.0])
                            .show(ui, |ui| {
                                ui.strong("Height");
                                ui.strong("Block Hash");
                                ui.strong("Txs");
                                ui.strong("Bytes");
                                ui.strong("Timestamp");
                                ui.end_row();
                                for (h, hash, txs, bytes, ts) in recent_blocks {
                                    ui.label(h.to_string());
                                    ui.monospace(&hash[..24]);
                                    ui.label(txs.to_string());
                                    ui.label(bytes.to_string());
                                    ui.label(ts.to_string());
                                    ui.end_row();
                                }
                            });

                        if !mempool_rows.is_empty() {
                            ui.add_space(12.0);
                            ui.strong("Pending Mempool Transactions:");
                            for line in mempool_rows {
                                ui.monospace(line);
                            }
                        }
                    });
                }

                Tab::Peers => {
                    ui.heading("P2P Network Peers, Health & Ban List");
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label("Add peer (host:port):");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_peer).desired_width(240.0),
                        );
                        if ui.button("Connect & Sync").clicked() {
                            let peer = self.new_peer.trim().to_string();
                            if !peer.is_empty() {
                                match self.ctx.add_peer(&peer) {
                                    Ok(()) => {
                                        self.set_ok(format!("Connecting & syncing with {peer}..."));
                                        self.new_peer.clear();
                                    }
                                    Err(e) => self.set_err(e),
                                }
                            }
                        }
                        ui.separator();
                        ui.label(
                            egui::RichText::new(format!(
                                "Dandelion++ stem pool: {dandelion_stem_len}"
                            ))
                            .small()
                            .color(egui::Color32::GRAY),
                        );
                    });

                    ui.add_space(8.0);
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.strong(format!("Active Peer Sessions ({})", peer_infos.len()));
                        ui.add_space(4.0);
                        if peer_infos.is_empty() {
                            ui.label("No active persistent sessions yet. Add a peer or seed address above.");
                        } else {
                            egui::Grid::new("peers_tbl")
                                .striped(true)
                                .spacing([14.0, 4.0])
                                .show(ui, |ui| {
                                    ui.strong("Peer");
                                    ui.strong("Dir");
                                    ui.strong("Height");
                                    ui.strong("RTT");
                                    ui.strong("Uptime");
                                    ui.strong("Misbehavior");
                                    ui.strong("Action");
                                    ui.end_row();
                                    for p in &peer_infos {
                                        let label = p
                                            .advertised_addr
                                            .as_deref()
                                            .unwrap_or(&p.addr);
                                        ui.monospace(label);
                                        ui.label(match p.direction {
                                            PeerDirection::Outbound => "OUT",
                                            PeerDirection::Inbound => "IN",
                                        });
                                        ui.label(p.best_height.to_string());
                                        let rtt_str = p
                                            .rtt_ms
                                            .map(|ms| format!("{ms} ms"))
                                            .unwrap_or_else(|| "—".into());
                                        ui.label(rtt_str);
                                        ui.label(format!("{}s", p.connected_secs));
                                        let score_col = if p.misbehavior_score >= 50 {
                                            egui::Color32::from_rgb(240, 140, 90)
                                        } else {
                                            egui::Color32::from_rgb(130, 220, 170)
                                        };
                                        ui.label(
                                            egui::RichText::new(format!("{}/100", p.misbehavior_score))
                                                .color(score_col),
                                        );
                                        if ui.small_button("Sync").clicked() {
                                            let ctx = Arc::clone(&self.ctx);
                                            let target = label.to_string();
                                            thread::spawn(move || ctx.sync_from_peer(&target));
                                            self.set_ok(format!("Syncing headers/blocks with {label}..."));
                                        }
                                        ui.end_row();
                                    }
                                });
                        }

                        if !known_peers.is_empty() {
                            ui.add_space(10.0);
                            ui.strong(format!("Known Peer Book ({})", known_peers.len()));
                            for p in &known_peers {
                                ui.monospace(p);
                            }
                        }

                        ui.add_space(12.0);
                        ui.separator();
                        ui.strong(format!("Banned IPs ({})", ban_list.len()));
                        ui.add_space(4.0);
                        if ban_list.is_empty() {
                            ui.label(
                                egui::RichText::new("No banned IPs.")
                                    .small()
                                    .color(egui::Color32::GRAY),
                            );
                        } else {
                            egui::Grid::new("ban_tbl")
                                .striped(true)
                                .spacing([14.0, 4.0])
                                .show(ui, |ui| {
                                    ui.strong("IP");
                                    ui.strong("Score");
                                    ui.strong("Remaining");
                                    ui.strong("Reason");
                                    ui.strong("Action");
                                    ui.end_row();
                                    for b in &ban_list {
                                        ui.monospace(&b.ip);
                                        ui.label(b.score.to_string());
                                        ui.label(format!("{}s", b.remaining_secs));
                                        ui.label(&b.reason);
                                        if ui.small_button("Unban").clicked() {
                                            if let Ok(ip) = b.ip.parse() {
                                                self.ctx.unban_ip(ip);
                                                self.set_ok(format!("Unbanned {}", b.ip));
                                            }
                                        }
                                        ui.end_row();
                                    }
                                });
                        }
                    });
                }
            }
        });
    }
}

fn format_scruples(grains: u64) -> String {
    format!(
        "{}.{:08}",
        grains / GRAINS_PER_SCRUPLE,
        grains % GRAINS_PER_SCRUPLE
    )
}

fn install_unicode_symbol_font(ctx: &egui::Context) {
    // Load a system font that contains U+2108 (℈) as a fallback so the Scruple symbol renders crisply.
    let candidates = [
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert(
                "scruple_unicode".to_owned(),
                Arc::new(egui::FontData::from_owned(bytes)),
            );
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .push("scruple_unicode".to_owned());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("scruple_unicode".to_owned());
            ctx.set_fonts(fonts);
            return;
        }
    }
}

fn build_params(args: &Args) -> NetworkParams {
    let mut params = match &args.nostr_anchor {
        Some(anchor) => {
            let ts = args
                .genesis_time
                .unwrap_or_else(|| NetworkParams::for_network(args.network).genesis_timestamp);
            NetworkParams::with_nostr_anchor(args.network, anchor, ts)
                .expect("invalid --nostr-anchor")
        }
        None => NetworkParams::for_network(args.network),
    };
    if let Some(ts) = args.genesis_time {
        params.genesis_timestamp = ts;
    }
    params
}

fn main() -> eframe::Result {
    let args = Args::parse();
    let params = build_params(&args);
    let mut pow = RandomXEngine::new();
    let chain = ChainState::open_with_options(params, &args.data_dir, args.prune, &mut pow)
        .expect("failed to open chain state");

    // Inspect wallet on disk: unlock automatically if unencrypted, prompt if encrypted, or offer setup if absent.
    let (initial_wallet, encrypted_on_disk) = if args.wallet.exists() {
        let is_enc = Wallet::is_encrypted_file(&args.wallet).unwrap_or(false);
        if is_enc {
            (None, true)
        } else {
            let w = Wallet::load(&args.wallet, None).expect("failed to open unencrypted wallet");
            (Some(w), false)
        }
    } else {
        (None, false)
    };

    let mut initial_peers = Vec::new();
    let mut seen = HashSet::new();
    for p in args.peers.into_iter().chain(args.seeds.into_iter()) {
        let trimmed = p.trim().to_string();
        if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
            initial_peers.push(trimmed);
        }
    }

    let ctx = NodeContext::new(chain, args.p2p, initial_peers);
    start_p2p(ctx.clone()).expect("failed to start P2P listener");
    start_rpc(ctx.clone(), args.rpc.clone(), &args.data_dir).expect("failed to start RPC server");

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("℈ Scruple (XSL) — Post-Quantum Node & Wallet")
            .with_inner_size([980.0, 680.0])
            .with_min_inner_size([760.0, 500.0]),
        ..Default::default()
    };

    eframe::run_native(
        "scruple",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            install_unicode_symbol_font(&cc.egui_ctx);
            Ok(Box::new(ScrupleApp::new(
                ctx,
                initial_wallet,
                args.wallet,
                encrypted_on_disk,
                args.network,
                args.rpc,
            )))
        }),
    )
}

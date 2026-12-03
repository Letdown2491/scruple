use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use clap::Parser;
use eframe::egui;
use zeroize::{Zeroize, Zeroizing};

use scruple::chain::{ChainConfig, ChainState};
use scruple::crypto::{format_address, parse_address, Hash32};
use scruple::p2p::{
    start_p2p, BanInfo, NodeContext, NodeContextConfig, PeerDirection, PeerInfo, PEERS_FILENAME,
};
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_SQISIGN_L1, BLOCK_REWARD, DUST_FLOOR, GRAINS_PER_SCRUPLE,
    MAX_BLOCK_SIZE, MAX_MEMPOOL_BYTES, MIN_RELAY_FEE_PER_BYTE, SYMBOL, TICKER,
};
use scruple::pow::{genesis_randomx_seed, RandomXEngine, RandomXMiner, RandomXMode};
use scruple::rpc::start_rpc;
use scruple::types::{Block, OutPoint, Output, Transaction, Utxo};
use scruple::wallet::{
    estimate_v1_tx_bytes, TxDirection, TxHistoryEntry, Wallet, WalletBalance, WalletFileLock,
    DEFAULT_GAP_LIMIT,
};

const MIN_PRUNE_KEEP: u64 = 288;
const DEFAULT_SEND_AMOUNT: &str = "";
const DEFAULT_SEND_FEE_RATE: &str = "1";
const TYPICAL_1IN_2OUT_BYTES: usize = 341;
const TYPICAL_1IN_1OUT_BYTES: usize = 304;
const HISTORY_SCAN_BATCH_BLOCKS: u64 = 64;
const MAX_UI_HISTORY_ROWS: usize = 500;

#[derive(Parser)]
#[command(
    name = "scruple-gui",
    version,
    about = "Scruple (XSL / ℈) — minimalist pure-Rust desktop node & wallet"
)]
struct Args {
    /// mainnet refuses to start on the all-zero placeholder anchor; use testnet or devnet for testing
    #[arg(long, default_value = "mainnet")]
    network: Network,
    #[arg(long, default_value = "./data")]
    data_dir: PathBuf,
    #[arg(long, default_value = "./wallet.json")]
    wallet: PathBuf,
    /// TCP P2P bind address (defaults to 127.0.0.1:<network default_p2p_port>)
    #[arg(long)]
    p2p: Option<String>,
    /// HTTP JSON-RPC bind address (defaults to 127.0.0.1:<network default_rpc_port>)
    #[arg(long)]
    rpc: Option<String>,
    /// Public reachable numeric IP:port advertised in P2P HELLO instead of --p2p (use numeric <PUBLIC_IP>:<PORT> for peer gossip, e.g. 203.0.113.10:28333)
    #[arg(long)]
    external_addr: Option<String>,
    /// Initial explicit peer addresses (repeatable; bypasses /16 subnet diversity for LAN clusters)
    #[arg(long = "peer")]
    peers: Vec<String>,
    /// Extra DNS/bootstrap seed addresses (repeatable, host:port)
    #[arg(long = "seed")]
    seeds: Vec<String>,
    /// Disable built-in network DNS seed resolution
    #[arg(long, default_value_t = false)]
    no_dns_seeds: bool,
    /// Optional block pruning: keep only the most recent N (>= 288) full blocks
    #[arg(long)]
    prune: Option<u64>,
    /// Maintain a persistent txid -> (height, tx_index) index in redb for `get_tx` RPC queries (mutually exclusive with --prune)
    #[arg(long, default_value_t = false)]
    txindex: bool,
    /// Nostr fair-launch 32-byte event ID (64 hex chars) anchoring genesis & RandomX epoch-0 seed
    #[arg(long)]
    nostr_anchor: Option<String>,
    /// Genesis Unix timestamp (required with --nostr-anchor on mainnet)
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
    single_running: AtomicBool,
    single_cancel: Arc<AtomicBool>,
    hashrate: AtomicU64,
    blocks_found: AtomicU64,
    total_hashes: AtomicU64,
    initializing_dataset: AtomicBool,
}

#[derive(Clone)]
struct StaticChainInfo {
    genesis_hash: String,
    anchor_hex: String,
    is_placeholder_anchor: bool,
    genesis_ts: u64,
    epoch0_seed: String,
    prune_keep: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HistoryKind {
    Mined,
    Received,
    Sent,
    SelfTransfer,
}

impl HistoryKind {
    fn label(self) -> &'static str {
        match self {
            HistoryKind::Mined => "Mined",
            HistoryKind::Received => "Received",
            HistoryKind::Sent => "Sent",
            HistoryKind::SelfTransfer => "Self",
        }
    }

    fn color(self) -> egui::Color32 {
        match self {
            HistoryKind::Mined => egui::Color32::from_rgb(240, 200, 100),
            HistoryKind::Received => egui::Color32::from_rgb(120, 225, 145),
            HistoryKind::Sent => egui::Color32::from_rgb(245, 130, 125),
            HistoryKind::SelfTransfer => egui::Color32::from_rgb(130, 195, 245),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChainTxHistoryRow {
    txid_hex: String,
    kind: HistoryKind,
    amount: u64,
    fee: u64,
    confirmed: bool,
    height: Option<u64>,
    timestamp: u64,
    confirmations: u64,
    counterparty: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingSendConfirm {
    recipient_addr: String,
    recipient_version: u8,
    recipient_hash: Hash32,
    send_max: bool,
    fee_rate: u64,
    amount: u64,
    fee: u64,
    total: u64,
    exact_bytes: usize,
    input_count: usize,
    output_count: usize,
    change_amount: u64,
    change_absorbed_as_fee: u64,
}

#[derive(Clone, Default)]
struct UiSnapshot {
    height: u64,
    header_height: u64,
    tip_hash: String,
    mempool_len: usize,
    mempool_bytes: usize,
    utxo_count: usize,
    target_bits: u32,
    pruned_below: u64,
    chain_busy: bool,
    wallet_balance: Option<WalletBalance>,
    owned_outpoints: Option<(u64, HashSet<OutPoint>)>,
    mature_utxos: Vec<(OutPoint, Utxo)>,
    chain_history: Vec<ChainTxHistoryRow>,
    history_scanning: bool,
    recent_blocks: Vec<(u64, String, usize, usize, u64)>,
    mempool_rows: Vec<String>,
    effective_listen_addr: String,
    peer_infos: Vec<PeerInfo>,
    known_peers: Vec<String>,
    ban_list: Vec<BanInfo>,
    dandelion_stem_len: usize,
}

struct ScrupleApp {
    ctx: Arc<NodeContext>,
    wallet: Arc<Mutex<Option<Wallet>>>,
    wallet_path: PathBuf,
    _wallet_lock: WalletFileLock,
    wallet_encrypted_on_disk: bool,
    active_passphrase: Option<Zeroizing<String>>,
    network: Network,
    rpc_addr: String,
    static_info: StaticChainInfo,
    snapshot: Arc<Mutex<UiSnapshot>>,
    wallet_dirty: Arc<AtomicBool>,
    snapshot_stop: Arc<AtomicBool>,
    snapshot_handle: Option<JoinHandle<()>>,
    miner: Arc<MinerControl>,
    miner_handle: Option<JoinHandle<()>>,
    single_handle: Option<JoinHandle<()>>,

    // Mining configuration
    max_threads: usize,
    miner_threads: usize,
    miner_full_mem: bool,

    // UI navigation & forms
    tab: Tab,
    send_to: String,
    send_amount: String,
    send_max: bool,
    send_fee_rate: String,
    pending_send: Option<PendingSendConfirm>,
    show_change_addresses: bool,
    new_peer: String,
    status_msg: Option<(bool, String)>, // (is_error, message)

    // Wallet unlock / create / recover / backup modal state
    unlock_passphrase: Zeroizing<String>,
    wallet_modal: WalletModal,
    modal_passphrase: Zeroizing<String>,
    modal_passphrase_confirm: Zeroizing<String>,
    recover_mnemonic: Zeroizing<String>,
    backup_mnemonic: Option<Zeroizing<String>>,
    last_reconciled_height: u64,
}

impl ScrupleApp {
    fn new(
        ctx: Arc<NodeContext>,
        wallet: Option<Wallet>,
        wallet_path: PathBuf,
        wallet_lock: WalletFileLock,
        wallet_encrypted_on_disk: bool,
        network: Network,
        rpc_addr: String,
    ) -> Self {
        let static_info = {
            let c = ctx.chain.lock().unwrap();
            StaticChainInfo {
                genesis_hash: hex::encode(c.genesis_hash()),
                anchor_hex: c.params.genesis_anchor_hex(),
                is_placeholder_anchor: c.params.is_placeholder_anchor(),
                genesis_ts: c.params.genesis_timestamp,
                epoch0_seed: hex::encode(genesis_randomx_seed(&c.params)),
                prune_keep: c.prune_keep_blocks(),
            }
        };
        let wallet = Arc::new(Mutex::new(wallet));
        let snapshot = Arc::new(Mutex::new(UiSnapshot {
            effective_listen_addr: ctx.effective_listen_addr(),
            ..UiSnapshot::default()
        }));
        let wallet_dirty = Arc::new(AtomicBool::new(true));
        let snapshot_stop = Arc::new(AtomicBool::new(false));
        let snapshot_handle = spawn_snapshot_worker(
            Arc::clone(&ctx),
            Arc::clone(&wallet),
            Arc::clone(&snapshot),
            Arc::clone(&wallet_dirty),
            Arc::clone(&snapshot_stop),
        );
        let max_threads = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 64);
        let default_threads = (max_threads / 2).max(1);
        Self {
            ctx,
            wallet,
            wallet_path,
            _wallet_lock: wallet_lock,
            wallet_encrypted_on_disk,
            active_passphrase: None,
            network,
            rpc_addr,
            static_info,
            snapshot,
            wallet_dirty,
            snapshot_stop,
            snapshot_handle: Some(snapshot_handle),
            miner: Arc::new(MinerControl {
                running: AtomicBool::new(false),
                single_running: AtomicBool::new(false),
                single_cancel: Arc::new(AtomicBool::new(false)),
                hashrate: AtomicU64::new(0),
                blocks_found: AtomicU64::new(0),
                total_hashes: AtomicU64::new(0),
                initializing_dataset: AtomicBool::new(false),
            }),
            miner_handle: None,
            single_handle: None,
            max_threads,
            miner_threads: default_threads,
            miner_full_mem: false,
            tab: Tab::Overview,
            send_to: String::new(),
            send_amount: DEFAULT_SEND_AMOUNT.to_string(),
            send_max: false,
            send_fee_rate: DEFAULT_SEND_FEE_RATE.to_string(),
            pending_send: None,
            show_change_addresses: false,
            new_peer: String::new(),
            status_msg: None,
            unlock_passphrase: Zeroizing::new(String::new()),
            wallet_modal: WalletModal::None,
            modal_passphrase: Zeroizing::new(String::new()),
            modal_passphrase_confirm: Zeroizing::new(String::new()),
            recover_mnemonic: Zeroizing::new(String::new()),
            backup_mnemonic: None,
            last_reconciled_height: u64::MAX,
        }
    }

    fn clear_modal_secrets(&mut self) {
        self.modal_passphrase.zeroize();
        self.modal_passphrase_confirm.zeroize();
        self.recover_mnemonic.zeroize();
    }

    fn zeroize_all_secrets(&mut self) {
        self.unlock_passphrase.zeroize();
        self.clear_modal_secrets();
        if let Some(mut p) = self.active_passphrase.take() {
            p.zeroize();
        }
        if let Some(mut m) = self.backup_mnemonic.take() {
            m.zeroize();
        }
        *self.wallet.lock().unwrap() = None;
    }

    fn mark_wallet_dirty(&self) {
        self.wallet_dirty.store(true, Ordering::Release);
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
        if self.wallet_encrypted_on_disk && self.active_passphrase.is_none() {
            return Err("Refusing to save encrypted wallet without active passphrase.".into());
        }
        w.save_with_passphrase(
            &self.wallet_path,
            self.active_passphrase.as_ref().map(|s| s.as_str()),
        )
        .map_err(|e| e.to_string())
    }

    fn maybe_reconcile_wallet(&mut self, snap_height: u64, owned: &Option<(u64, HashSet<OutPoint>)>) {
        let Some((owned_height, live_outpoints)) = owned else {
            return;
        };
        if *owned_height != snap_height || self.last_reconciled_height == snap_height {
            return;
        }
        let changed = {
            let mut guard = self.wallet.lock().unwrap();
            let Some(w) = guard.as_mut() else {
                return;
            };
            if !w.pending_spent.is_empty() || w.tx_history.iter().any(|e| !e.confirmed) {
                let before_pending = w.pending_spent.len();
                let before_unconfirmed = w.tx_history.iter().filter(|e| !e.confirmed).count();
                w.reconcile_with_owned_outpoints(live_outpoints);
                let after_unconfirmed = w.tx_history.iter().filter(|e| !e.confirmed).count();
                if w.pending_spent.len() != before_pending
                    || after_unconfirmed != before_unconfirmed
                {
                    let _ = self.save_wallet_locked(w);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        self.last_reconciled_height = snap_height;
        if changed {
            self.mark_wallet_dirty();
        }
    }

    fn unlock_wallet(&mut self) {
        let pass = Zeroizing::new((*self.unlock_passphrase).clone());
        if pass.is_empty() {
            self.set_err("Enter your wallet passphrase to unlock.");
            return;
        }
        match Wallet::load_encrypted(&self.wallet_path, &pass) {
            Ok(w) => {
                *self.wallet.lock().unwrap() = Some(w);
                self.active_passphrase = Some(pass);
                self.unlock_passphrase.zeroize();
                self.last_reconciled_height = u64::MAX;
                self.mark_wallet_dirty();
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
        self.pending_send = None;
        *self.wallet.lock().unwrap() = None;
        if let Some(mut p) = self.active_passphrase.take() {
            p.zeroize();
        }
        if let Some(mut m) = self.backup_mnemonic.take() {
            m.zeroize();
        }
        self.mark_wallet_dirty();
        self.set_ok("Wallet locked.");
    }

    fn create_new_hd_wallet(&mut self) {
        if self.wallet_path.exists() {
            self.set_err(format!(
                "Wallet file {} already exists; move it or choose another --wallet path.",
                self.wallet_path.display()
            ));
            return;
        }
        if *self.modal_passphrase != *self.modal_passphrase_confirm {
            self.set_err("Passphrases do not match.");
            return;
        }
        let pass_opt = if self.modal_passphrase.is_empty() {
            None
        } else {
            Some(Zeroizing::new((*self.modal_passphrase).clone()))
        };
        let (w, mnemonic) = Wallet::create_new();
        let mnemonic = Zeroizing::new(mnemonic);
        if let Err(e) = w.save_with_passphrase(&self.wallet_path, pass_opt.as_ref().map(|s| s.as_str())) {
            self.set_err(format!("Failed to save new wallet: {e}"));
            return;
        }
        self.wallet_encrypted_on_disk = pass_opt.is_some();
        self.active_passphrase = pass_opt;
        *self.wallet.lock().unwrap() = Some(w);
        self.backup_mnemonic = Some(mnemonic);
        self.clear_modal_secrets();
        self.wallet_modal = WalletModal::None;
        self.last_reconciled_height = u64::MAX;
        self.mark_wallet_dirty();
        self.set_ok("Created new SQIsign HD wallet — write down your 24-word recovery phrase!");
    }

    fn recover_hd_wallet(&mut self) {
        if self.wallet_path.exists() {
            self.set_err(format!(
                "Wallet file {} already exists; move it or choose another --wallet path.",
                self.wallet_path.display()
            ));
            return;
        }
        if *self.modal_passphrase != *self.modal_passphrase_confirm {
            self.set_err("Passphrases do not match.");
            return;
        }
        let pass_opt = if self.modal_passphrase.is_empty() {
            None
        } else {
            Some(Zeroizing::new((*self.modal_passphrase).clone()))
        };
        let mut w = match Wallet::from_mnemonic(&self.recover_mnemonic, DEFAULT_GAP_LIMIT) {
            Ok(w) => w,
            Err(e) => {
                self.set_err(e.to_string());
                return;
            }
        };
        let summary = match w.rescan_with_query(DEFAULT_GAP_LIMIT, |hashes| {
            Ok(self.ctx.chain.lock().unwrap().utxos_for_addresses(hashes))
        }) {
            Ok(s) => s,
            Err(e) => {
                self.set_err(e.to_string());
                return;
            }
        };
        if let Err(e) = w.save_with_passphrase(&self.wallet_path, pass_opt.as_ref().map(|s| s.as_str())) {
            self.set_err(format!("Failed to save recovered wallet: {e}"));
            return;
        }
        self.wallet_encrypted_on_disk = pass_opt.is_some();
        self.active_passphrase = pass_opt;
        *self.wallet.lock().unwrap() = Some(w);
        self.clear_modal_secrets();
        self.wallet_modal = WalletModal::None;
        self.last_reconciled_height = u64::MAX;
        self.mark_wallet_dirty();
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
        if *self.modal_passphrase != *self.modal_passphrase_confirm {
            self.set_err("Passphrases do not match.");
            return;
        }
        let pass = Zeroizing::new((*self.modal_passphrase).clone());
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
                self.clear_modal_secrets();
                self.wallet_modal = WalletModal::None;
                self.set_ok("Wallet encrypted at rest with Argon2id + ChaCha20-Poly1305.");
            }
            Err(e) => self.set_err(e),
        }
    }

    fn rescan_wallet(&mut self) {
        let res = {
            let mut guard = self.wallet.lock().unwrap();
            let Some(w) = guard.as_mut() else {
                return;
            };
            match w.rescan_with_query(DEFAULT_GAP_LIMIT, |hashes| {
                Ok(self.ctx.chain.lock().unwrap().utxos_for_addresses(hashes))
            }) {
                Ok(summary) => self.save_wallet_locked(w).map(|()| summary),
                Err(e) => Err(e.to_string()),
            }
        };
        match res {
            Ok(summary) => {
                self.mark_wallet_dirty();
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
            let rec = w.try_next_address().map_err(|e| e.to_string())?;
            self.save_wallet_locked(w)?;
            rec.addr_hash().map_err(|e| e.to_string())
        } else {
            w.keys[0].addr_hash().map_err(|e| e.to_string())
        }
    }

    fn start_background_miner(&mut self) {
        if self.miner.single_running.load(Ordering::SeqCst) {
            self.set_err("A single-block mine is currently running.");
            return;
        }
        if self.miner.running.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(h) = self.miner_handle.take() {
            let _ = h.join();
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
        let wallet_dirty = Arc::clone(&self.wallet_dirty);
        miner_ctrl.total_hashes.store(0, Ordering::Relaxed);

        self.miner_handle = Some(thread::spawn(move || {
            let mut rx_miner = RandomXMiner::new(mode);
            let hash_counter = Arc::new(AtomicU64::new(0));

            // Background hashrate sampler (updates every second while mining).
            let sampler_handle = {
                let ctrl = Arc::clone(&miner_ctrl);
                let hc = Arc::clone(&hash_counter);
                thread::spawn(move || {
                    let mut last_hashes = 0u64;
                    let mut last_tick = Instant::now();
                    while ctrl.running.load(Ordering::Relaxed) {
                        thread::sleep(Duration::from_millis(250));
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
                })
            };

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
                let watcher_handle = {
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
                            if let Ok(c) = ctx_w.chain.try_lock() {
                                if c.tip_hash() != tip_at_start {
                                    cancel_w.store(true, Ordering::SeqCst);
                                    break;
                                }
                            }
                            thread::sleep(Duration::from_millis(200));
                        }
                    })
                };

                let solved = rx_miner.mine_header(
                    seed,
                    block.header.clone(),
                    threads,
                    Arc::clone(&template_cancel),
                    Arc::clone(&hash_counter),
                );
                watcher_done.store(true, Ordering::SeqCst);
                let _ = watcher_handle.join();

                if let Ok(Some((hdr, _hash))) = solved {
                    block.header = hdr;
                    if let Ok((_h, became_tip)) = ctx.add_block_validated(block.clone()) {
                        miner_ctrl.blocks_found.fetch_add(1, Ordering::Relaxed);
                        wallet_dirty.store(true, Ordering::Release);
                        if became_tip {
                            ctx.broadcast_block(&block);
                        }
                    }
                }
            }
            let _ = sampler_handle.join();
            miner_ctrl
                .initializing_dataset
                .store(false, Ordering::Relaxed);
            miner_ctrl.hashrate.store(0, Ordering::Relaxed);
        }));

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
        self.miner.single_cancel.store(true, Ordering::SeqCst);
        self.set_ok("Stopping RandomX CPU solo miner...");
    }

    fn mine_single_block(&mut self) {
        if self.miner.running.load(Ordering::SeqCst)
            || self.miner.single_running.swap(true, Ordering::SeqCst)
        {
            self.set_err("Miner is already running.");
            return;
        }
        if let Some(h) = self.single_handle.take() {
            let _ = h.join();
        }
        let reward_hash = match self.mining_reward_hash() {
            Ok(h) => h,
            Err(e) => {
                self.miner.single_running.store(false, Ordering::SeqCst);
                self.set_err(e);
                return;
            }
        };
        self.miner.single_cancel.store(false, Ordering::SeqCst);
        let threads = self.miner_threads.clamp(1, self.max_threads);
        let full_mem = self.miner_full_mem;
        let ctx = Arc::clone(&self.ctx);
        let miner_ctrl = Arc::clone(&self.miner);
        let wallet_dirty = Arc::clone(&self.wallet_dirty);
        self.single_handle = Some(thread::spawn(move || {
            let mode = if full_mem {
                RandomXMode::FullMemory
            } else {
                RandomXMode::Light
            };
            let (mut block, seed, _h) = ctx.chain.lock().unwrap().build_block_template(reward_hash);
            let mut rx = RandomXMiner::new(mode);
            let counter = Arc::new(AtomicU64::new(0));
            if let Ok(Some((hdr, _hash))) = rx.mine_header(
                seed,
                block.header.clone(),
                threads,
                Arc::clone(&miner_ctrl.single_cancel),
                counter,
            ) {
                block.header = hdr;
                if let Ok((_h, became_tip)) = ctx.add_block_validated(block.clone()) {
                    miner_ctrl.blocks_found.fetch_add(1, Ordering::Relaxed);
                    wallet_dirty.store(true, Ordering::Release);
                    if became_tip {
                        ctx.broadcast_block(&block);
                    }
                }
            }
            miner_ctrl.single_running.store(false, Ordering::SeqCst);
        }));
        self.set_ok(format!(
            "Mining 1 RandomX block in background ({threads} threads, {})...",
            if full_mem { "Full-Memory" } else { "Light" }
        ));
    }

    fn review_send(&mut self) {
        if !self.is_wallet_unlocked() {
            self.pending_send = None;
            self.set_err("Unlock or create a wallet before sending.");
            return;
        }
        let validated = match validate_send_inputs(
            &self.send_to,
            &self.send_amount,
            self.send_max,
            &self.send_fee_rate,
        ) {
            Ok(v) => v,
            Err(e) => {
                self.pending_send = None;
                self.set_err(e);
                return;
            }
        };

        let addr_hashes_res: Result<Vec<Hash32>, String> = {
            let guard = self.wallet.lock().unwrap();
            match guard.as_ref() {
                Some(w) => w.address_hashes().map_err(|e| e.to_string()),
                None => Err("Unlock or create a wallet before sending.".into()),
            }
        };
        let addr_hashes = match addr_hashes_res {
            Ok(h) => h,
            Err(e) => {
                self.pending_send = None;
                self.set_err(e);
                return;
            }
        };

        let (owned_utxos, mature_utxos) = {
            let chain = self.ctx.chain.lock().unwrap();
            let next_h = chain.height() + 1;
            let maturity = chain.params.coinbase_maturity;
            let owned = chain.utxos_for_addresses(&addr_hashes);
            let mature = owned
                .iter()
                .filter(|(op, u)| !u.is_coinbase || next_h >= op.height.saturating_add(maturity))
                .cloned()
                .collect::<Vec<_>>();
            (owned, mature)
        };
        let live_outpoints: HashSet<OutPoint> = owned_utxos.iter().map(|(op, _)| *op).collect();

        let preview_res = {
            let mut guard = self.wallet.lock().unwrap();
            match guard.as_mut() {
                Some(w) => {
                    w.reconcile_with_owned_outpoints(&live_outpoints);
                    w.select_coins_for_fee_rate(
                        &mature_utxos,
                        validated.recipient_version,
                        validated.recipient_hash,
                        validated.amount,
                        validated.fee_rate,
                        None,
                    )
                    .map(|(_, prev)| prev)
                    .map_err(|e| e.to_string())
                }
                None => Err("Unlock or create a wallet before sending.".into()),
            }
        };

        match preview_res {
            Ok(preview) => {
                let total = match preview.send_amount.checked_add(preview.fee) {
                    Some(t) => t,
                    None => {
                        self.pending_send = None;
                        self.set_err("Amount + fee overflow.");
                        return;
                    }
                };
                self.pending_send = Some(PendingSendConfirm {
                    recipient_addr: validated.recipient_addr,
                    recipient_version: validated.recipient_version,
                    recipient_hash: validated.recipient_hash,
                    send_max: validated.amount.is_none(),
                    fee_rate: validated.fee_rate,
                    amount: preview.send_amount,
                    fee: preview.fee,
                    total,
                    exact_bytes: preview.exact_bytes,
                    input_count: preview.input_count,
                    output_count: preview.output_count,
                    change_amount: preview.change_amount,
                    change_absorbed_as_fee: preview.change_absorbed_as_fee,
                });
                self.status_msg = None;
            }
            Err(e) => {
                self.pending_send = None;
                self.set_err(e);
            }
        }
    }

    fn submit_send_confirmed(&mut self, pending: PendingSendConfirm) {
        // Clear pending confirmation immediately to prevent accidental double-clicks.
        self.pending_send = None;

        let addr_hashes_res: Result<Vec<Hash32>, String> = {
            let guard = self.wallet.lock().unwrap();
            match guard.as_ref() {
                Some(w) => w.address_hashes().map_err(|e| e.to_string()),
                None => Err("Unlock or create a wallet before sending.".into()),
            }
        };
        let addr_hashes = match addr_hashes_res {
            Ok(h) => h,
            Err(e) => {
                self.set_err(e);
                return;
            }
        };

        if addr_hashes.is_empty() {
            self.set_err("Wallet has no addresses yet.");
            return;
        }

        let (owned_utxos, mature_utxos, mempool_output_hashes) = {
            let chain = self.ctx.chain.lock().unwrap();
            let next_h = chain.height() + 1;
            let maturity = chain.params.coinbase_maturity;
            let owned = chain.utxos_for_addresses(&addr_hashes);
            let mature = owned
                .iter()
                .filter(|(op, u)| !u.is_coinbase || next_h >= op.height.saturating_add(maturity))
                .cloned()
                .collect::<Vec<_>>();
            let mp_hashes: HashSet<Hash32> = chain
                .mempool_txs()
                .into_iter()
                .flat_map(|tx| tx.outputs.into_iter().map(|o| o.addr_hash))
                .collect();
            (owned, mature, mp_hashes)
        };
        let live_outpoints: HashSet<OutPoint> = owned_utxos.iter().map(|(op, _)| *op).collect();
        let amount_opt = if pending.send_max {
            None
        } else {
            Some(pending.amount)
        };

        let tx_res = {
            let mut guard = self.wallet.lock().unwrap();
            match guard.as_mut() {
                Some(w) => {
                    w.reconcile_with_owned_outpoints(&live_outpoints);
                    w.select_coins_for_fee_rate(
                        &mature_utxos,
                        pending.recipient_version,
                        pending.recipient_hash,
                        amount_opt,
                        pending.fee_rate,
                        None,
                    )
                    .and_then(|(selected, _)| {
                        w.build_and_sign_tx_coin_control(
                            &selected,
                            pending.recipient_version,
                            pending.recipient_hash,
                            amount_opt,
                            pending.fee_rate,
                            None,
                            |hash: &Hash32| {
                                if mempool_output_hashes.contains(hash) {
                                    return true;
                                }
                                !self
                                    .ctx
                                    .chain
                                    .lock()
                                    .unwrap()
                                    .utxos_for_addresses(&[*hash])
                                    .is_empty()
                            },
                        )
                    })
                    .map_err(|e| e.to_string())
                }
                None => Err("Unlock or create a wallet before sending.".into()),
            }
        };
        let (tx, built_preview) = match tx_res {
            Ok(res) => res,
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
                        w.record_pending_tx_to(
                            &tx,
                            pending.recipient_version,
                            pending.recipient_hash,
                            built_preview.send_amount,
                            paid_fee,
                        );
                        let _ = self.save_wallet_locked(w);
                    }
                }
                self.mark_wallet_dirty();
                self.ctx.relay_tx(&tx, true);
                self.set_ok(format!(
                    "Broadcasted SQIsign tx {}.. ({size} B, fee {SYMBOL}{} {TICKER} / {paid_fee} grains, {:.2} gr/B)",
                    hex::encode(&txid[..8]),
                    format_scruples(paid_fee),
                    paid_fee as f64 / size.max(1) as f64
                ));
                self.send_to.clear();
                self.send_amount.clear();
                self.send_max = false;
            }
            Err(e) => self.set_err(e.to_string()),
        }
    }

    fn render_wallet_modals(&mut self, ctx: &egui::Context) {
        let mut dismiss_backup = false;
        if let Some(mnemonic) = self.backup_mnemonic.as_ref() {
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
                        ui.monospace(mnemonic.as_str());
                    });
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new("Clipboard copy is disabled to avoid leaking your seed phrase to clipboard history.")
                            .small()
                            .color(egui::Color32::GRAY),
                    );
                    ui.add_space(6.0);
                    if ui.button("I Have Safely Backed This Up").clicked() {
                        dismiss_backup = true;
                    }
                });
        }
        if dismiss_backup {
            if let Some(mut m) = self.backup_mnemonic.take() {
                m.zeroize();
            }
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
                                    egui::TextEdit::singleline(&mut *self.modal_passphrase)
                                        .password(true)
                                        .desired_width(220.0),
                                );
                                ui.end_row();
                                ui.label("Confirm passphrase:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut *self.modal_passphrase_confirm)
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
                                self.clear_modal_secrets();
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
                            egui::TextEdit::multiline(&mut *self.recover_mnemonic)
                                .desired_rows(3)
                                .desired_width(480.0),
                        );
                        ui.add_space(6.0);
                        egui::Grid::new("recover_wallet_grid")
                            .spacing([10.0, 6.0])
                            .show(ui, |ui| {
                                ui.label("New passphrase (optional):");
                                ui.add(
                                    egui::TextEdit::singleline(&mut *self.modal_passphrase)
                                        .password(true)
                                        .desired_width(240.0),
                                );
                                ui.end_row();
                                ui.label("Confirm passphrase:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut *self.modal_passphrase_confirm)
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
                                self.clear_modal_secrets();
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
                                    egui::TextEdit::singleline(&mut *self.modal_passphrase)
                                        .password(true)
                                        .desired_width(220.0),
                                );
                                ui.end_row();
                                ui.label("Confirm:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut *self.modal_passphrase_confirm)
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
                                self.clear_modal_secrets();
                            }
                        });
                    });
            }
        }
    }
}

impl eframe::App for ScrupleApp {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.miner.running.store(false, Ordering::SeqCst);
        self.miner.single_cancel.store(true, Ordering::SeqCst);
        self.snapshot_stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.snapshot_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.miner_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.single_handle.take() {
            let _ = h.join();
        }
        self.ctx.shutdown();
        self.zeroize_all_secrets();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Refresh live stats twice per second from the lock-free/non-blocking background snapshot.
        ui.ctx().request_repaint_after(Duration::from_millis(500));

        let snap = self.snapshot.lock().unwrap().clone();
        self.maybe_reconcile_wallet(snap.height, &snap.owned_outpoints);

        let height = snap.height;
        let header_height = snap.header_height;
        let tip_hash = snap.tip_hash;
        let mempool_len = snap.mempool_len;
        let mempool_bytes = snap.mempool_bytes;
        let utxo_count = snap.utxo_count;
        let target_bits = snap.target_bits;
        let pruned_below = snap.pruned_below;
        let genesis_hash = self.static_info.genesis_hash.clone();
        let prune_keep = self.static_info.prune_keep;
        let anchor_hex = self.static_info.anchor_hex.clone();
        let is_placeholder_anchor = self.static_info.is_placeholder_anchor;
        let genesis_ts = self.static_info.genesis_ts;
        let epoch0_seed = self.static_info.epoch0_seed.clone();

        let peer_infos = snap.peer_infos;
        let known_peers = snap.known_peers;
        let ban_list = snap.ban_list;
        let dandelion_stem_len = snap.dandelion_stem_len;
        let effective_listen_addr = snap.effective_listen_addr;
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
                    } else if snap.chain_busy {
                        "VALIDATING...".into()
                    } else {
                        "IDLE".into()
                    };
                    let color = if init_dataset || snap.chain_busy {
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
                        "P2P {effective_listen_addr}  |  RPC {} (.cookie)  |  SQIsign-L1 + RandomX",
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

                            if let Some(bal) = snap.wallet_balance {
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
                                            self.mark_wallet_dirty();
                                            self.set_ok("Cleared pending outgoing UTXO locks.");
                                        }
                                    }
                                });
                            } else if self.wallet_encrypted_on_disk {
                                ui.add_space(4.0);
                                ui.horizontal(|ui| {
                                    ui.label("Wallet is encrypted:");
                                    let resp = ui.add(
                                        egui::TextEdit::singleline(&mut *self.unlock_passphrase)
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

                        if wallet_unlocked {
                            let local_hist = self
                                .wallet
                                .lock()
                                .unwrap()
                                .as_ref()
                                .map(|w| w.tx_history.clone())
                                .unwrap_or_default();
                            let merged = merge_history_rows(&snap.chain_history, &local_hist);
                            if !merged.is_empty() || snap.history_scanning {
                                ui.add_space(10.0);
                                egui::Frame::group(ui.style()).show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new("RECENT WALLET TRANSACTIONS")
                                                .small()
                                                .color(egui::Color32::GRAY),
                                        );
                                        if snap.history_scanning {
                                            ui.label(
                                                egui::RichText::new("(syncing chain history...)")
                                                    .small()
                                                    .color(egui::Color32::from_rgb(235, 195, 95)),
                                            );
                                        }
                                    });
                                    ui.add_space(4.0);
                                    render_history_grid(
                                        ui,
                                        "overview_tx_history_tbl",
                                        &merged[..merged.len().min(10)],
                                    );
                                });
                            }
                        }
                    });
                }

                Tab::Send => {
                    ui.heading(format!("Send {SYMBOL} Scruple ({TICKER}) · SQIsign Round-3"));
                    ui.add_space(8.0);
                    if !wallet_unlocked {
                        ui.label("Unlock or create a wallet in Overview first to send funds.");
                    } else {
                        let mut edited = false;
                        egui::Grid::new("send_form")
                            .spacing([12.0, 10.0])
                            .show(ui, |ui| {
                                ui.label("Recipient (xsl1:... / xsl2:...):");
                                if ui
                                    .add(
                                        egui::TextEdit::singleline(&mut self.send_to)
                                            .hint_text("xsl1:... / xsl2:...")
                                            .desired_width(540.0),
                                    )
                                    .changed()
                                {
                                    edited = true;
                                }
                                ui.end_row();

                                ui.label(format!("Amount ({TICKER}):"));
                                ui.horizontal(|ui| {
                                    if ui
                                        .add_enabled(
                                            !self.send_max,
                                            egui::TextEdit::singleline(&mut self.send_amount)
                                                .hint_text(if self.send_max {
                                                    "Sweeping all spendable UTXOs"
                                                } else {
                                                    "e.g. 1.0"
                                                })
                                                .desired_width(160.0),
                                        )
                                        .changed()
                                    {
                                        edited = true;
                                    }
                                    if ui
                                        .checkbox(&mut self.send_max, "Send Max (sweep all)")
                                        .changed()
                                    {
                                        edited = true;
                                    }
                                });
                                ui.end_row();

                                ui.label("Fee Rate (grains/B):");
                                ui.horizontal(|ui| {
                                    if ui
                                        .add(
                                            egui::TextEdit::singleline(&mut self.send_fee_rate)
                                                .hint_text("1")
                                                .desired_width(80.0),
                                        )
                                        .changed()
                                    {
                                        edited = true;
                                    }
                                    for (label, preset) in [
                                        ("1 gr/B (Min)", "1"),
                                        ("2 gr/B", "2"),
                                        ("5 gr/B", "5"),
                                    ] {
                                        let active = self.send_fee_rate.trim() == preset;
                                        if ui.selectable_label(active, label).clicked() {
                                            self.send_fee_rate = preset.to_string();
                                            edited = true;
                                        }
                                    }
                                });
                                ui.end_row();

                                ui.label("Live Fee Estimate:");
                                let live_est = compute_live_send_estimate(
                                    &self.wallet,
                                    &snap.mature_utxos,
                                    &self.send_to,
                                    &self.send_amount,
                                    self.send_max,
                                    &self.send_fee_rate,
                                );
                                match live_est {
                                    Ok(msg) => {
                                        ui.label(
                                            egui::RichText::new(msg)
                                                .small()
                                                .color(egui::Color32::from_rgb(165, 220, 185)),
                                        );
                                    }
                                    Err(err) => {
                                        ui.label(
                                            egui::RichText::new(err)
                                                .small()
                                                .color(egui::Color32::from_rgb(240, 165, 110)),
                                        );
                                    }
                                }
                                ui.end_row();
                            });
                        if edited {
                            self.pending_send = None;
                        }
                        ui.add_space(10.0);
                        if let Some(pending) = self.pending_send.clone() {
                            egui::Frame::group(ui.style()).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    egui::RichText::new("CONFIRM TRANSACTION BEFORE BROADCASTING")
                                        .strong()
                                        .color(egui::Color32::from_rgb(240, 200, 110)),
                                );
                                ui.add_space(6.0);
                                egui::Grid::new("send_confirm_grid")
                                    .spacing([14.0, 4.0])
                                    .show(ui, |ui| {
                                        ui.label("Recipient:");
                                        ui.monospace(&pending.recipient_addr);
                                        ui.end_row();

                                        ui.label("Amount:");
                                        let sweep_note = if pending.send_max {
                                            "  [Send Max sweep]"
                                        } else {
                                            ""
                                        };
                                        ui.label(format!(
                                            "{SYMBOL}{} {TICKER} ({} grains){sweep_note}",
                                            format_scruples(pending.amount),
                                            pending.amount
                                        ));
                                        ui.end_row();

                                        ui.label("Size / I/O:");
                                        ui.label(format!(
                                            "{} bytes ({} in / {} out)",
                                            pending.exact_bytes,
                                            pending.input_count,
                                            pending.output_count
                                        ));
                                        ui.end_row();

                                        ui.label("Fee:");
                                        let eff_rate = pending.fee as f64
                                            / pending.exact_bytes.max(1) as f64;
                                        let absorb_note = if pending.change_absorbed_as_fee > 0 {
                                            format!(
                                                " (includes {} grains sub-dust change)",
                                                pending.change_absorbed_as_fee
                                            )
                                        } else {
                                            String::new()
                                        };
                                        ui.label(format!(
                                            "{SYMBOL}{} {TICKER} ({} grains, {:.2} gr/B){absorb_note}",
                                            format_scruples(pending.fee),
                                            pending.fee,
                                            eff_rate
                                        ));
                                        ui.end_row();

                                        if pending.change_amount > 0 {
                                            ui.label("Change:");
                                            ui.label(format!(
                                                "{SYMBOL}{} {TICKER} ({} grains -> fresh odd HD index)",
                                                format_scruples(pending.change_amount),
                                                pending.change_amount
                                            ));
                                            ui.end_row();
                                        }

                                        ui.strong("Total:");
                                        ui.strong(format!(
                                            "{SYMBOL}{} {TICKER} ({} grains)",
                                            format_scruples(pending.total),
                                            pending.total
                                        ));
                                        ui.end_row();
                                    });
                                ui.add_space(8.0);
                                ui.horizontal(|ui| {
                                    if ui
                                        .button(
                                            egui::RichText::new("Confirm & Broadcast")
                                                .strong()
                                                .color(egui::Color32::from_rgb(130, 230, 150)),
                                        )
                                        .clicked()
                                    {
                                        self.submit_send_confirmed(pending);
                                    }
                                    if ui.button("Cancel").clicked() {
                                        self.pending_send = None;
                                        self.set_ok("Send cancelled.");
                                    }
                                });
                            });
                        } else if ui.button("Review & Send").clicked() {
                            self.review_send();
                        }
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(format!(
                                "Change >= {SYMBOL}{} {TICKER} ({DUST_FLOOR} grains) routes to the next unused odd HD change address, inputs lock until confirmed, and relay begins in Dandelion++ stem phase.",
                                format_scruples(DUST_FLOOR)
                            ))
                            .small()
                            .color(egui::Color32::GRAY),
                        );

                        // Chain-synced + pending local transaction history table
                        let local_history = self
                            .wallet
                            .lock()
                            .unwrap()
                            .as_ref()
                            .map(|w| w.tx_history.clone())
                            .unwrap_or_default();
                        let history = merge_history_rows(&snap.chain_history, &local_history);
                        if !history.is_empty() || snap.history_scanning {
                            ui.add_space(14.0);
                            ui.separator();
                            ui.horizontal(|ui| {
                                ui.strong(format!("Transaction History ({})", history.len()));
                                if snap.history_scanning {
                                    ui.label(
                                        egui::RichText::new("Syncing chain history...")
                                            .small()
                                            .color(egui::Color32::from_rgb(235, 195, 95)),
                                    );
                                }
                            });
                            ui.add_space(4.0);
                            egui::ScrollArea::vertical().show(ui, |ui| {
                                render_history_grid(ui, "tx_history_tbl", &history);
                            });
                        }
                    }
                }

                Tab::Receive => {
                    ui.horizontal(|ui| {
                        ui.heading("Wallet Addresses (SQIsign Level 1 HD)");
                        if wallet_unlocked {
                            if ui.button("+ Next HD Address").clicked() {
                                let mempool_output_hashes: HashSet<Hash32> = {
                                    let chain = self.ctx.chain.lock().unwrap();
                                    chain
                                        .mempool_txs()
                                        .into_iter()
                                        .flat_map(|tx| tx.outputs.into_iter().map(|o| o.addr_hash))
                                        .collect()
                                };
                                let res = {
                                    let mut guard = self.wallet.lock().unwrap();
                                    match guard.as_mut() {
                                        Some(w) => w
                                            .try_next_unused_receive_address(|hash: &Hash32| {
                                                if mempool_output_hashes.contains(hash) {
                                                    return true;
                                                }
                                                !self
                                                    .ctx
                                                    .chain
                                                    .lock()
                                                    .unwrap()
                                                    .utxos_for_addresses(&[*hash])
                                                    .is_empty()
                                            })
                                            .map_err(|e| e.to_string())
                                            .and_then(|rec| {
                                                let addr = rec.address.clone();
                                                self.save_wallet_locked(w).map(|()| addr)
                                            }),
                                        None => Err("Wallet locked.".into()),
                                    }
                                };
                                match res {
                                    Ok(addr) => {
                                        self.mark_wallet_dirty();
                                        self.set_ok(format!("Derived {addr}"));
                                    }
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
                            let receive_count = keys.iter().filter(|k| !k.is_change()).count();
                            let change_count = keys.len().saturating_sub(receive_count);
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Mode: {}  ·  Encryption: {}  ·  {} receive / {} change keys",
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
                                        receive_count,
                                        change_count,
                                    ))
                                    .small()
                                    .color(egui::Color32::GRAY),
                                );
                                if change_count > 0 {
                                    ui.separator();
                                    ui.checkbox(
                                        &mut self.show_change_addresses,
                                        "Show change addresses",
                                    );
                                }
                            });
                            ui.add_space(6.0);
                            egui::ScrollArea::vertical().show(ui, |ui| {
                                for (i, k) in keys.iter().enumerate() {
                                    if !self.show_change_addresses && k.is_change() {
                                        continue;
                                    }
                                    let idx = match k.index {
                                        Some(idx) if k.is_change() => format!("[{idx}] (change)"),
                                        Some(idx) => format!("[{idx}] (receive)"),
                                        None => format!("[legacy-{i}]"),
                                    };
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
                    let recent_blocks = snap.recent_blocks;
                    let mempool_rows = snap.mempool_rows;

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

#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedSendInputs {
    recipient_addr: String,
    recipient_version: u8,
    recipient_hash: Hash32,
    amount: Option<u64>,
    fee_rate: u64,
}

fn parse_fee_rate(input: &str) -> Result<u64, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Enter a fee rate in grains/byte (minimum 1).".into());
    }
    let rate: u64 = trimmed.parse().map_err(|_| {
        format!("Invalid fee rate {input:?}: expected a positive integer in grains/byte (e.g. 1, 2, 5).")
    })?;
    if rate < MIN_RELAY_FEE_PER_BYTE {
        return Err(format!(
            "Fee rate must be at least {MIN_RELAY_FEE_PER_BYTE} grain/byte (MIN_RELAY_FEE_PER_BYTE)."
        ));
    }
    Ok(rate)
}

fn validate_send_inputs(
    send_to: &str,
    send_amount: &str,
    send_max: bool,
    send_fee_rate: &str,
) -> Result<ValidatedSendInputs, String> {
    let trimmed_to = send_to.trim();
    let (recipient_version, recipient_hash) = parse_address(trimmed_to)?;
    let fee_rate = parse_fee_rate(send_fee_rate)?;
    let amount = if send_max {
        None
    } else {
        let amt = parse_scruples(send_amount)?;
        if amt == 0 {
            return Err("Send amount must be greater than zero.".into());
        }
        if amt < DUST_FLOOR {
            return Err(format!(
                "Send amount ({SYMBOL}{} {TICKER}) is below dust floor ({SYMBOL}{} {TICKER} / {DUST_FLOOR} grains).",
                format_scruples(amt),
                format_scruples(DUST_FLOOR)
            ));
        }
        Some(amt)
    };
    Ok(ValidatedSendInputs {
        recipient_addr: trimmed_to.to_string(),
        recipient_version,
        recipient_hash,
        amount,
        fee_rate,
    })
}

fn compute_live_send_estimate(
    wallet: &Arc<Mutex<Option<Wallet>>>,
    mature_utxos: &[(OutPoint, Utxo)],
    send_to: &str,
    send_amount: &str,
    send_max: bool,
    send_fee_rate: &str,
) -> Result<String, String> {
    let fee_rate = parse_fee_rate(send_fee_rate)?;
    let (recip_ver, recip_hash) = parse_address(send_to.trim())
        .unwrap_or((ADDR_VERSION_SQISIGN_L1, [0u8; 32]));
    let amount_opt = if send_max {
        None
    } else if send_amount.trim().is_empty() {
        Some(0)
    } else {
        match parse_scruples(send_amount) {
            Ok(a) if a >= DUST_FLOOR => Some(a),
            Ok(a) => {
                return Err(format!(
                    "Amount ({a} grains) is below dust floor ({DUST_FLOOR} grains / {SYMBOL}{} {TICKER}).",
                    format_scruples(DUST_FLOOR)
                ));
            }
            Err(e) => return Err(e),
        }
    };

    if !mature_utxos.is_empty() && (send_max || amount_opt.is_some_and(|a| a >= DUST_FLOOR)) {
        let guard = wallet.lock().unwrap();
        if let Some(w) = guard.as_ref() {
            let preview_res = w.select_coins_for_fee_rate(
                mature_utxos,
                recip_ver,
                recip_hash,
                if send_max { None } else { amount_opt },
                fee_rate,
                None,
            );
            match preview_res {
                Ok((_, prev)) => {
                    let sweep_suffix = if send_max {
                        format!(
                            "  ·  Sweep: {SYMBOL}{} {TICKER}",
                            format_scruples(prev.send_amount)
                        )
                    } else if prev.change_absorbed_as_fee > 0 {
                        format!("  ·  +{} gr sub-dust absorbed", prev.change_absorbed_as_fee)
                    } else {
                        String::new()
                    };
                    return Ok(format!(
                        "Exact: {} B ({} in / {} out)  ·  Fee: {} grains ({SYMBOL}{} {TICKER}, {:.2} gr/B){sweep_suffix}",
                        prev.exact_bytes,
                        prev.input_count,
                        prev.output_count,
                        prev.fee,
                        format_scruples(prev.fee),
                        prev.effective_fee_rate,
                    ));
                }
                Err(e) => {
                    return Err(e.to_string());
                }
            }
        }
    }

    let est_bytes = if !mature_utxos.is_empty() {
        if send_max {
            estimate_v1_tx_bytes(mature_utxos, recip_ver, false)
        } else {
            estimate_v1_tx_bytes(&mature_utxos[..1], recip_ver, true)
        }
    } else if send_max {
        TYPICAL_1IN_1OUT_BYTES
    } else {
        TYPICAL_1IN_2OUT_BYTES
    };
    let est_fee = (est_bytes as u64).saturating_mul(fee_rate);
    Ok(format!(
        "Est. ~{est_bytes} B  ·  Est. fee: {est_fee} grains ({SYMBOL}{} {TICKER}) @ {fee_rate} gr/B",
        format_scruples(est_fee)
    ))
}

fn render_history_grid(ui: &mut egui::Ui, grid_id: &str, rows: &[ChainTxHistoryRow]) {
    egui::Grid::new(grid_id)
        .striped(true)
        .spacing([12.0, 4.0])
        .show(ui, |ui| {
            ui.strong("Status");
            ui.strong("Type");
            ui.strong("Height");
            ui.strong("TxID");
            ui.strong("Amount");
            ui.strong("Fee");
            ui.strong("Address");
            ui.end_row();
            for row in rows {
                let (status_lbl, status_col) = if row.confirmed {
                    let lbl = if row.confirmations > 0 {
                        format!("CONFIRMED ({})", row.confirmations)
                    } else {
                        "CONFIRMED".to_string()
                    };
                    (lbl, egui::Color32::from_rgb(120, 220, 140))
                } else {
                    ("PENDING".to_string(), egui::Color32::from_rgb(235, 195, 95))
                };
                ui.label(egui::RichText::new(status_lbl).small().color(status_col));
                ui.label(
                    egui::RichText::new(row.kind.label())
                        .small()
                        .strong()
                        .color(row.kind.color()),
                );
                let height_lbl = match row.height {
                    Some(h) => format!("#{h}"),
                    None if row.confirmed => "pruned".to_string(),
                    None => "mempool".to_string(),
                };
                ui.label(egui::RichText::new(height_lbl).small());
                ui.monospace(&row.txid_hex[..row.txid_hex.len().min(18)]);
                let amount_str = match row.kind {
                    HistoryKind::Mined | HistoryKind::Received => {
                        format!("+{SYMBOL}{} {TICKER}", format_scruples(row.amount))
                    }
                    HistoryKind::Sent => {
                        format!("-{SYMBOL}{} {TICKER}", format_scruples(row.amount))
                    }
                    HistoryKind::SelfTransfer => {
                        format!("{SYMBOL}{} {TICKER}", format_scruples(row.amount))
                    }
                };
                ui.label(egui::RichText::new(amount_str).color(row.kind.color()));
                if row.kind == HistoryKind::Mined && row.fee == 0 {
                    ui.label("—");
                } else {
                    ui.label(format!("{SYMBOL}{}", format_scruples(row.fee)));
                }
                ui.monospace(&row.counterparty[..row.counterparty.len().min(28)]);
                ui.end_row();
            }
        });
}

fn classify_tx_for_wallet<F>(
    tx: &Transaction,
    mut prevout_for: F,
    height: Option<u64>,
    timestamp: u64,
    tip_height: u64,
    explicit_fee: Option<u64>,
    owned_hashes: &HashSet<Hash32>,
) -> Option<ChainTxHistoryRow>
where
    F: FnMut(usize, &OutPoint) -> Option<Output>,
{
    if owned_hashes.is_empty() {
        return None;
    }

    let confirmed = height.is_some();
    let confirmations = height
        .map(|h| tip_height.saturating_sub(h).saturating_add(1))
        .unwrap_or(0);

    if tx.is_coinbase() {
        let mut mined_amount: u64 = 0;
        let mut first_addr: Option<String> = None;
        for out in &tx.outputs {
            if owned_hashes.contains(&out.addr_hash) {
                mined_amount = mined_amount.saturating_add(out.amount);
                if first_addr.is_none() {
                    first_addr = Some(format_address(out.addr_version, &out.addr_hash));
                }
            }
        }
        if mined_amount == 0 {
            return None;
        }
        return Some(ChainTxHistoryRow {
            txid_hex: hex::encode(tx.txid()),
            kind: HistoryKind::Mined,
            amount: mined_amount,
            fee: 0,
            confirmed,
            height,
            timestamp,
            confirmations,
            counterparty: first_addr.unwrap_or_default(),
        });
    }

    let mut total_in: u64 = 0;
    let mut any_my_in = false;
    let mut all_inputs_resolved = true;
    for (i, op) in tx.inputs.iter().enumerate() {
        if let Some(prev) = prevout_for(i, op) {
            total_in = total_in.saturating_add(prev.amount);
            if owned_hashes.contains(&prev.addr_hash) {
                any_my_in = true;
            }
        } else {
            all_inputs_resolved = false;
        }
    }

    let mut total_out: u64 = 0;
    let mut my_out: u64 = 0;
    let mut external_out: u64 = 0;
    let mut first_external_addr: Option<String> = None;
    let mut first_my_addr: Option<String> = None;
    for out in &tx.outputs {
        total_out = total_out.saturating_add(out.amount);
        if owned_hashes.contains(&out.addr_hash) {
            my_out = my_out.saturating_add(out.amount);
            if first_my_addr.is_none() {
                first_my_addr = Some(format_address(out.addr_version, &out.addr_hash));
            }
        } else {
            external_out = external_out.saturating_add(out.amount);
            if first_external_addr.is_none() {
                first_external_addr = Some(format_address(out.addr_version, &out.addr_hash));
            }
        }
    }

    if !any_my_in && my_out == 0 {
        return None;
    }

    let fee = explicit_fee.unwrap_or_else(|| {
        if all_inputs_resolved {
            total_in.saturating_sub(total_out)
        } else {
            0
        }
    });

    let (kind, amount, counterparty) = if !any_my_in {
        (
            HistoryKind::Received,
            my_out,
            first_my_addr.unwrap_or_default(),
        )
    } else if external_out > 0 {
        (
            HistoryKind::Sent,
            external_out,
            first_external_addr.unwrap_or_default(),
        )
    } else {
        (
            HistoryKind::SelfTransfer,
            my_out,
            first_my_addr.unwrap_or_default(),
        )
    };

    Some(ChainTxHistoryRow {
        txid_hex: hex::encode(tx.txid()),
        kind,
        amount,
        fee,
        confirmed,
        height,
        timestamp,
        confirmations,
        counterparty,
    })
}

fn scan_block_for_wallet(
    block: &Block,
    height: u64,
    tip_height: u64,
    prevouts: &HashMap<OutPoint, Output>,
    owned_hashes: &HashSet<Hash32>,
) -> Vec<ChainTxHistoryRow> {
    let mut rows = Vec::new();
    for tx in &block.transactions {
        if let Some(row) = classify_tx_for_wallet(
            tx,
            |_idx, op| prevouts.get(op).cloned(),
            Some(height),
            block.header.timestamp,
            tip_height,
            None,
            owned_hashes,
        ) {
            rows.push(row);
        }
    }
    rows
}

fn merge_history_rows(
    chain_rows: &[ChainTxHistoryRow],
    local_history: &[TxHistoryEntry],
) -> Vec<ChainTxHistoryRow> {
    let mut seen: HashSet<String> = HashSet::with_capacity(chain_rows.len() + local_history.len());
    let mut pending_rows: Vec<ChainTxHistoryRow> = Vec::new();
    let mut confirmed_rows: Vec<ChainTxHistoryRow> = Vec::new();

    for row in chain_rows {
        if seen.insert(row.txid_hex.clone()) {
            if row.confirmed {
                confirmed_rows.push(row.clone());
            } else {
                pending_rows.push(row.clone());
            }
        }
    }

    for entry in local_history.iter().rev() {
        if !seen.insert(entry.txid_hex.clone()) {
            continue;
        }
        let kind = match entry.direction {
            TxDirection::Sent => HistoryKind::Sent,
            TxDirection::Received => HistoryKind::Received,
            TxDirection::Mined => HistoryKind::Mined,
        };
        let row = ChainTxHistoryRow {
            txid_hex: entry.txid_hex.clone(),
            kind,
            amount: entry.amount,
            fee: entry.fee,
            confirmed: entry.confirmed,
            height: None,
            timestamp: entry.timestamp,
            confirmations: 0,
            counterparty: entry.recipient_address.clone(),
        };
        if row.confirmed {
            confirmed_rows.push(row);
        } else {
            pending_rows.push(row);
        }
    }

    pending_rows.extend(confirmed_rows);
    pending_rows
}

#[derive(Default)]
struct HistoryScanState {
    addrs_key: Vec<Hash32>,
    scanned_height: Option<u64>,
    scanned_hash: Option<Hash32>,
    last_tip_applied: Option<Hash32>,
    last_mempool_key: Option<(usize, usize, Hash32)>,
    confirmed_rows: Vec<ChainTxHistoryRow>,
    mempool_rows: Vec<ChainTxHistoryRow>,
}

impl HistoryScanState {
    fn clear(&mut self) {
        self.addrs_key.clear();
        self.scanned_height = None;
        self.scanned_hash = None;
        self.last_tip_applied = None;
        self.last_mempool_key = None;
        self.confirmed_rows.clear();
        self.mempool_rows.clear();
    }

    fn reset_chain_scan(&mut self) {
        self.scanned_height = None;
        self.scanned_hash = None;
        self.last_tip_applied = None;
        self.confirmed_rows.clear();
    }

    fn combined_snapshot(&self) -> Vec<ChainTxHistoryRow> {
        let mut out = Vec::with_capacity(self.mempool_rows.len() + self.confirmed_rows.len());
        out.extend(self.mempool_rows.iter().cloned());
        out.extend(self.confirmed_rows.iter().rev().cloned());
        out
    }
}

fn spawn_snapshot_worker(
    ctx: Arc<NodeContext>,
    wallet: Arc<Mutex<Option<Wallet>>>,
    snapshot: Arc<Mutex<UiSnapshot>>,
    wallet_dirty: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut last_tip: Option<Hash32> = None;
        let mut last_mempool_key: Option<(usize, usize, Hash32)> = None;
        let mut last_wallet_tip: Option<Hash32> = None;
        let mut history_state = HistoryScanState::default();

        while !stop.load(Ordering::Relaxed) {
            let effective_listen_addr = ctx.effective_listen_addr();
            let peer_infos = ctx.peer_infos();
            let known_peers = ctx.peer_list();
            let ban_list = ctx.ban_list();
            let dandelion_stem_len = ctx.dandelion_stem_pool_len();

            let wallet_query = {
                let guard = wallet.lock().unwrap();
                guard.as_ref().and_then(|w| {
                    w.address_hashes().ok().map(|hashes| {
                        (hashes, w.pending_spent.clone(), w.frozen_outpoints.clone())
                    })
                })
            };

            let has_wallet = wallet_query.is_some();
            let mut updated_chain = false;
            let mut history_more_batches = false;
            let mut next_snap = snapshot.lock().unwrap().clone();
            next_snap.effective_listen_addr = effective_listen_addr;
            next_snap.peer_infos = peer_infos;
            next_snap.known_peers = known_peers;
            next_snap.ban_list = ban_list;
            next_snap.dandelion_stem_len = dandelion_stem_len;

            match ctx.chain.try_lock() {
                Ok(c) => {
                    updated_chain = true;
                    let tip = c.tip_hash();
                    let height = c.height();
                    let mempool_len = c.mempool_len();
                    let mempool_bytes = c.mempool_bytes();

                    next_snap.chain_busy = false;
                    next_snap.height = height;
                    next_snap.header_height = c.header_height();
                    next_snap.mempool_len = mempool_len;
                    next_snap.mempool_bytes = mempool_bytes;
                    next_snap.utxo_count = c.utxo_count();
                    next_snap.target_bits = c.next_target_bits();
                    next_snap.pruned_below = c.pruned_below_height();

                    if last_tip != Some(tip) {
                        next_snap.tip_hash = hex::encode(tip);
                        next_snap.recent_blocks = c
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
                        last_tip = Some(tip);
                    }

                    let mempool_key = (mempool_len, mempool_bytes, tip);
                    if last_mempool_key != Some(mempool_key) {
                        next_snap.mempool_rows = c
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
                        last_mempool_key = Some(mempool_key);
                    }

                    let dirty = wallet_dirty.swap(false, Ordering::AcqRel);
                    match wallet_query {
                        Some((addrs, pending_spent, frozen_outpoints)) => {
                            let tip_changed = last_wallet_tip != Some(tip);
                            if dirty || tip_changed {
                                let owned = if addrs.is_empty() {
                                    Vec::new()
                                } else {
                                    c.utxos_for_addresses(&addrs)
                                };
                                let next_h = height.saturating_add(1);
                                let maturity = c.params.coinbase_maturity;
                                let mut bal = WalletBalance::default();
                                let mut live_outpoints = HashSet::with_capacity(owned.len());
                                let mut mature_utxos = Vec::new();
                                for (op, u) in &owned {
                                    live_outpoints.insert(*op);
                                    bal.utxo_count += 1;
                                    if pending_spent.contains(op) {
                                        bal.pending_outgoing =
                                            bal.pending_outgoing.saturating_add(u.output.amount);
                                    } else if !u.is_coinbase
                                        || next_h >= op.height.saturating_add(maturity)
                                    {
                                        if !frozen_outpoints.contains(op) {
                                            bal.spendable =
                                                bal.spendable.saturating_add(u.output.amount);
                                            mature_utxos.push((*op, u.clone()));
                                        }
                                    } else {
                                        bal.immature =
                                            bal.immature.saturating_add(u.output.amount);
                                    }
                                }
                                next_snap.wallet_balance = Some(bal);
                                next_snap.owned_outpoints = Some((height, live_outpoints));
                                next_snap.mature_utxos = mature_utxos;
                                last_wallet_tip = Some(tip);
                            }

                            // Incremental batched chain-synced transaction history:
                            // runs ONLY when height/tip, wallet keys/dirty, mempool, or an active
                            // multi-batch catch-up scan needs work; yields the chain lock every
                            // HISTORY_SCAN_BATCH_BLOCKS blocks so the UI thread never blocks.
                            let mut sorted_addrs = addrs;
                            sorted_addrs.sort_unstable();
                            sorted_addrs.dedup();
                            let addrs_changed = history_state.addrs_key != sorted_addrs;
                            let mut history_updated = false;
                            if addrs_changed {
                                history_state.addrs_key = sorted_addrs;
                                history_state.reset_chain_scan();
                                history_state.last_mempool_key = None;
                                history_updated = true;
                            }

                            let scan_incomplete = history_state.scanned_height != Some(height)
                                || history_state.last_tip_applied != Some(tip);
                            let mempool_needs_refresh = dirty
                                || addrs_changed
                                || history_state.last_mempool_key != Some(mempool_key);

                            if dirty || tip_changed || scan_incomplete || mempool_needs_refresh {
                                let owned_set: HashSet<Hash32> =
                                    history_state.addrs_key.iter().copied().collect();

                                if mempool_needs_refresh {
                                    let mut mp_rows = Vec::new();
                                    if !owned_set.is_empty() {
                                        for entry in c.mempool_entries() {
                                            if let Some(row) = classify_tx_for_wallet(
                                                &entry.tx,
                                                |idx, _op| {
                                                    entry
                                                        .spent_utxos
                                                        .get(idx)
                                                        .map(|u| u.output.clone())
                                                },
                                                None,
                                                0,
                                                height,
                                                Some(entry.fee),
                                                &owned_set,
                                            ) {
                                                mp_rows.push(row);
                                            }
                                        }
                                    }
                                    history_state.mempool_rows = mp_rows;
                                    history_state.last_mempool_key = Some(mempool_key);
                                    history_updated = true;
                                }

                                if owned_set.is_empty() || height == 0 {
                                    if !history_state.confirmed_rows.is_empty() {
                                        history_state.confirmed_rows.clear();
                                        history_updated = true;
                                    }
                                    history_state.scanned_height = Some(height);
                                    history_state.scanned_hash = Some(tip);
                                    history_state.last_tip_applied = Some(tip);
                                } else {
                                    // Detect chain reorgs by checking the hash at our last scanned height.
                                    if let Some(prev_h) = history_state.scanned_height {
                                        if prev_h > height
                                            || c.hash_at_height(prev_h) != history_state.scanned_hash
                                        {
                                            history_state.reset_chain_scan();
                                            history_updated = true;
                                        }
                                    }

                                    let start_h = match history_state.scanned_height {
                                        Some(prev_h) => prev_h.saturating_add(1),
                                        None => c.pruned_below_height().max(1),
                                    };

                                    if start_h <= height {
                                        let end_h = start_h
                                            .saturating_add(HISTORY_SCAN_BATCH_BLOCKS - 1)
                                            .min(height);
                                        for h in start_h..=end_h {
                                            if let Some(block) = c.get_block_by_height(h) {
                                                let prevouts = if block.transactions.len() > 1 {
                                                    c.resolve_block_prevouts(&block)
                                                } else {
                                                    HashMap::new()
                                                };
                                                let found = scan_block_for_wallet(
                                                    &block,
                                                    h,
                                                    height,
                                                    &prevouts,
                                                    &owned_set,
                                                );
                                                if !found.is_empty() {
                                                    history_state.confirmed_rows.extend(found);
                                                }
                                            }
                                        }
                                        if history_state.confirmed_rows.len() > MAX_UI_HISTORY_ROWS {
                                            let excess = history_state.confirmed_rows.len()
                                                - MAX_UI_HISTORY_ROWS;
                                            history_state.confirmed_rows.drain(0..excess);
                                        }
                                        history_state.scanned_height = Some(end_h);
                                        history_state.scanned_hash = c.hash_at_height(end_h);
                                        history_updated = true;
                                        if end_h < height {
                                            history_more_batches = true;
                                        } else {
                                            history_state.last_tip_applied = Some(tip);
                                        }
                                    } else {
                                        history_state.last_tip_applied = Some(tip);
                                    }

                                    if tip_changed || history_updated {
                                        for row in &mut history_state.confirmed_rows {
                                            if let Some(h) = row.height {
                                                row.confirmations =
                                                    height.saturating_sub(h).saturating_add(1);
                                            }
                                        }
                                        history_updated = true;
                                    }
                                }

                                if history_updated {
                                    next_snap.chain_history = history_state.combined_snapshot();
                                }
                            }
                            next_snap.history_scanning = history_more_batches;
                        }
                        None => {
                            next_snap.wallet_balance = None;
                            next_snap.owned_outpoints = None;
                            next_snap.mature_utxos.clear();
                            next_snap.chain_history.clear();
                            next_snap.history_scanning = false;
                            last_wallet_tip = None;
                            history_state.clear();
                        }
                    }
                }
                Err(TryLockError::WouldBlock) => {
                    next_snap.chain_busy = true;
                }
                Err(TryLockError::Poisoned(p)) => {
                    drop(p);
                    next_snap.chain_busy = true;
                }
            }

            if !updated_chain && !has_wallet {
                next_snap.wallet_balance = None;
                next_snap.owned_outpoints = None;
                next_snap.chain_history.clear();
                next_snap.history_scanning = false;
                history_state.clear();
            }

            *snapshot.lock().unwrap() = next_snap;

            if history_more_batches {
                // Yield briefly between history batches so UI, P2P, RPC, and miner stay responsive.
                thread::sleep(Duration::from_millis(5));
            } else {
                // Sleep in short slices so window close or wallet mutation reacts promptly.
                for _ in 0..5 {
                    if stop.load(Ordering::Relaxed) || wallet_dirty.load(Ordering::Acquire) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    })
}

fn parse_scruples(input: &str) -> Result<u64, String> {
    let s = input.trim();
    let (int_part, frac_part) = s.split_once('.').unwrap_or((s, ""));
    let all_digits = |p: &str| p.bytes().all(|b| b.is_ascii_digit());
    if (int_part.is_empty() && frac_part.is_empty())
        || !all_digits(int_part)
        || !all_digits(frac_part)
    {
        return Err(format!(
            "invalid amount {input:?}: expected a plain decimal XSL value like 0.5"
        ));
    }
    if frac_part.len() > 8 {
        return Err(format!(
            "invalid amount {input:?}: at most 8 decimal places (1 grain = 0.00000001 XSL)"
        ));
    }
    let too_large = || format!("invalid amount {input:?}: too large");
    let whole: u64 = if int_part.is_empty() {
        0
    } else {
        int_part.parse().map_err(|_| too_large())?
    };
    let mut frac: u64 = 0;
    for i in 0..8 {
        let digit = frac_part.as_bytes().get(i).map_or(0, |b| u64::from(b - b'0'));
        frac = frac * 10 + digit;
    }
    whole
        .checked_mul(GRAINS_PER_SCRUPLE)
        .and_then(|g| g.checked_add(frac))
        .ok_or_else(too_large)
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

fn build_params(args: &Args) -> Result<NetworkParams, String> {
    if args.nostr_anchor.is_none() && args.genesis_time.is_some() {
        return Err(
            "--genesis-time requires --nostr-anchor (refusing to silently override the network genesis timestamp)"
                .into(),
        );
    }
    let params = match &args.nostr_anchor {
        Some(anchor) => {
            if args.network == Network::Mainnet && args.genesis_time.is_none() {
                return Err(
                    "--nostr-anchor on mainnet requires --genesis-time <Nostr created_at unix ts>"
                        .into(),
                );
            }
            let ts = args
                .genesis_time
                .unwrap_or_else(|| NetworkParams::for_network(args.network).genesis_timestamp);
            NetworkParams::with_nostr_anchor(args.network, anchor, ts)?
        }
        None => NetworkParams::for_network(args.network),
    };
    Ok(params)
}

fn ensure_launchable(params: &NetworkParams) -> Result<(), String> {
    if params.is_placeholder_anchor() {
        return Err("refusing to start mainnet on the pre-launch placeholder genesis anchor: pass \
             --nostr-anchor <64-hex event id> --genesis-time <unix ts> from the published Nostr \
             launch note (verify with `scruple genesis` first), or use --network testnet / --network devnet"
            .into());
    }
    Ok(())
}

fn resolve_p2p_addr(arg: Option<String>, params: &NetworkParams) -> String {
    arg.unwrap_or_else(|| format!("127.0.0.1:{}", params.default_p2p_port))
}

fn resolve_rpc_addr(arg: Option<String>, params: &NetworkParams) -> String {
    arg.unwrap_or_else(|| format!("127.0.0.1:{}", params.default_rpc_port))
}

fn collect_dns_seeds(
    cli_seeds: Vec<String>,
    params: &NetworkParams,
    no_dns_seeds: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for s in cli_seeds {
        let trimmed = s.trim().to_string();
        if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
            out.push(trimmed);
        }
    }
    if !no_dns_seeds {
        for &seed in params.default_dns_seeds {
            if seen.insert(seed.to_string()) {
                out.push(seed.to_string());
            }
        }
    }
    out
}

fn check_prune(prune: Option<u64>) -> Result<(), String> {
    match prune {
        Some(n) if n < MIN_PRUNE_KEEP => Err(format!(
            "--prune {n} is too small: must be >= {MIN_PRUNE_KEEP} blocks (deeper reorgs would be impossible)"
        )),
        _ => Ok(()),
    }
}

fn check_storage_flags(prune: Option<u64>, txindex: bool) -> Result<(), String> {
    check_prune(prune)?;
    if txindex && prune.is_some() {
        return Err(
            "--txindex cannot be combined with --prune (pruned nodes discard historical block bodies needed by get_tx)"
                .into(),
        );
    }
    Ok(())
}

fn run_gui() -> Result<(), String> {
    let args = Args::parse();
    let params = build_params(&args)?;
    ensure_launchable(&params)?;
    check_storage_flags(args.prune, args.txindex)?;
    let p2p_addr = resolve_p2p_addr(args.p2p, &params);
    let rpc_addr = resolve_rpc_addr(args.rpc, &params);

    // Acquire exclusive OS-level wallet lock before opening the database or touching the wallet,
    // holding it for the entire lifetime of ScrupleApp.
    let wallet_lock = WalletFileLock::acquire(&args.wallet).map_err(|e| e.to_string())?;

    if let Ok(addr) = rpc_addr.parse::<std::net::SocketAddr>() {
        if !addr.ip().is_loopback() {
            eprintln!(
                "[warn] JSON-RPC is bound to non-loopback address {addr}; RPC traffic is plaintext HTTP"
            );
        }
    }

    let mut pow = RandomXEngine::new();
    let chain = ChainState::open_with_config(
        params,
        &args.data_dir,
        ChainConfig {
            prune_keep_blocks: args.prune,
            txindex: args.txindex,
        },
        &mut pow,
    )
    .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("Database already open") {
                format!(
                    "data directory {} is already locked by another running scruple/scruple-gui process ({msg})",
                    args.data_dir.display()
                )
            } else {
                format!("failed to open chain state in {}: {msg}", args.data_dir.display())
            }
        })?;

    // Inspect wallet on disk: unlock automatically if unencrypted, prompt if encrypted, or offer setup if absent.
    let (initial_wallet, encrypted_on_disk) = if args.wallet.exists() {
        let is_enc = Wallet::is_encrypted_file(&args.wallet)
            .map_err(|e| format!("failed to inspect wallet {}: {e}", args.wallet.display()))?;
        if is_enc {
            (None, true)
        } else {
            let w = Wallet::load(&args.wallet, None)
                .map_err(|e| format!("failed to open unencrypted wallet {}: {e}", args.wallet.display()))?;
            (Some(w), false)
        }
    } else {
        (None, false)
    };

    let mut initial_peers = Vec::new();
    let mut seen_peers = HashSet::new();
    for p in args.peers {
        let trimmed = p.trim().to_string();
        if !trimmed.is_empty() && seen_peers.insert(trimmed.clone()) {
            initial_peers.push(trimmed);
        }
    }
    let dns_seeds = collect_dns_seeds(args.seeds, &params, args.no_dns_seeds);

    let ctx = NodeContext::new_with_config(
        chain,
        NodeContextConfig {
            listen_addr: p2p_addr,
            initial_peers,
            external_addr: args.external_addr,
            dns_seeds,
            peers_file: Some(args.data_dir.join(PEERS_FILENAME)),
        },
    );
    if let Err(e) = start_p2p(ctx.clone()) {
        ctx.shutdown();
        return Err(format!("failed to start P2P listener: {e}"));
    }
    if let Err(e) = start_rpc(ctx.clone(), rpc_addr.clone(), &args.data_dir) {
        ctx.shutdown();
        return Err(format!("failed to start RPC server: {e}"));
    }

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
                wallet_lock,
                encrypted_on_disk,
                args.network,
                rpc_addr,
            )))
        }),
    )
    .map_err(|e| format!("GUI error: {e}"))
}

fn main() {
    if let Err(e) = run_gui() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gui_parse_scruples_and_launch_guards() {
        assert_eq!(parse_scruples("0.1").unwrap(), 10_000_000);
        assert_eq!(parse_scruples("0.00000001").unwrap(), 1);
        assert!(parse_scruples("-1").is_err());
        assert!(parse_scruples("NaN").is_err());
        assert!(parse_scruples("1e20").is_err());
        assert!(parse_scruples("0.000000001").is_err());

        let args = Args::try_parse_from(["scruple-gui"]).unwrap();
        assert_eq!(args.network, Network::Mainnet);
        let params = build_params(&args).unwrap();
        assert!(ensure_launchable(&params).is_err());
        assert_eq!(resolve_p2p_addr(args.p2p, &params), "127.0.0.1:18333");
        assert_eq!(resolve_rpc_addr(args.rpc, &params), "127.0.0.1:18332");
        assert!(check_prune(Some(10)).is_err());
        assert!(check_prune(Some(MIN_PRUNE_KEEP)).is_ok());
        assert!(check_storage_flags(Some(MIN_PRUNE_KEEP), true).is_err());
        assert!(check_storage_flags(None, true).is_ok());

        let args_test = Args::try_parse_from([
            "scruple-gui",
            "--network",
            "testnet",
            "--external-addr",
            "seed1.testnet.scruple.money:28333",
            "--no-dns-seeds",
        ])
        .unwrap();
        assert_eq!(args_test.network, Network::Testnet);
        let test_params = build_params(&args_test).unwrap();
        assert!(ensure_launchable(&test_params).is_ok());
        assert_eq!(resolve_p2p_addr(args_test.p2p, &test_params), "127.0.0.1:28333");
        assert_eq!(resolve_rpc_addr(args_test.rpc, &test_params), "127.0.0.1:28332");
        assert_eq!(
            args_test.external_addr.as_deref(),
            Some("seed1.testnet.scruple.money:28333")
        );
        assert!(args_test.no_dns_seeds);
        assert!(collect_dns_seeds(args_test.seeds.clone(), &test_params, true).is_empty());
        assert_eq!(collect_dns_seeds(args_test.seeds, &test_params, false).len(), 3);

        let args_tx = Args::try_parse_from(["scruple-gui", "--txindex"]).unwrap();
        assert!(args_tx.txindex);
        assert!(args_tx.prune.is_none());

        // M-5: --genesis-time without --nostr-anchor must be rejected.
        let args_bad_ts = Args::try_parse_from([
            "scruple-gui",
            "--network",
            "testnet",
            "--genesis-time",
            "1800000000",
        ])
        .unwrap();
        assert!(build_params(&args_bad_ts).is_err());
    }

    #[test]
    fn gui_send_default_empty_and_two_step_confirmation_flow() {
        assert_eq!(
            DEFAULT_SEND_AMOUNT, "",
            "GUI send_amount must default to empty string to prevent accidental sends"
        );
        assert_eq!(
            DEFAULT_SEND_FEE_RATE, "1",
            "GUI send_fee_rate must default to 1 grain/byte"
        );

        let (wallet, _) = Wallet::create_new();
        let valid_v1 = wallet.keys[0].address.clone();
        let valid_v2 = format!("xsl2:{}", "ab".repeat(32));

        // Empty default amount is rejected before confirmation opens (when Send Max is off).
        assert!(validate_send_inputs(&valid_v1, DEFAULT_SEND_AMOUNT, false, DEFAULT_SEND_FEE_RATE).is_err());
        // Zero and sub-dust (< 5,000 grains) amounts are rejected; exact 5,000 grains (0.00005 XSL) succeeds.
        assert!(validate_send_inputs(&valid_v1, "0", false, DEFAULT_SEND_FEE_RATE).is_err());
        assert!(validate_send_inputs(&valid_v1, "0.00004999", false, DEFAULT_SEND_FEE_RATE).is_err());
        let dust_ok = validate_send_inputs(&valid_v1, "0.00005", false, DEFAULT_SEND_FEE_RATE).unwrap();
        assert_eq!(dust_ok.amount, Some(DUST_FLOOR));
        // Invalid address and invalid fee rates are rejected.
        assert!(validate_send_inputs("not-an-address", "1.0", false, DEFAULT_SEND_FEE_RATE).is_err());
        assert!(validate_send_inputs(&valid_v1, "1.0", false, "0").is_err());
        assert!(validate_send_inputs(&valid_v1, "1.0", false, "-1").is_err());
        assert!(validate_send_inputs(&valid_v1, "1.0", false, "abc").is_err());

        // Valid inputs yield exact ValidatedSendInputs (fixed amount and Send Max).
        let validated_v1 = validate_send_inputs(&valid_v1, "1.25", false, "2").unwrap();
        assert_eq!(validated_v1.recipient_addr, valid_v1);
        assert_eq!(validated_v1.amount, Some(125_000_000));
        assert_eq!(validated_v1.fee_rate, 2);

        let validated_v2 = validate_send_inputs(&valid_v2, "", true, "5").unwrap();
        assert_eq!(validated_v2.recipient_addr, valid_v2);
        assert_eq!(validated_v2.recipient_version, 2);
        assert_eq!(validated_v2.amount, None);
        assert_eq!(validated_v2.fee_rate, 5);

        // Exercise ScrupleApp review -> edit clears pending -> review -> Send Max on a funded devnet chain.
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let addr0 = wallet.keys[0].addr_hash().unwrap();
        // Mine 2 blocks so block 1 coinbase (1 XSL) is mature on devnet (maturity = 2).
        chain.mine_one_block(addr0, &mut pow).unwrap();
        chain.mine_one_block(addr0, &mut pow).unwrap();
        let ctx = NodeContext::new_with_config(
            chain,
            NodeContextConfig {
                listen_addr: "127.0.0.1:0".into(),
                initial_peers: Vec::new(),
                external_addr: None,
                dns_seeds: Vec::new(),
                peers_file: None,
            },
        );
        let tmp_wallet = std::env::temp_dir().join(format!(
            "scruple_gui_test_send_{}.json",
            std::process::id()
        ));
        let lock = WalletFileLock::acquire(&tmp_wallet).expect("acquire test lock");
        let lock_path = lock.lock_path().to_path_buf();

        let mut app = ScrupleApp::new(
            ctx,
            Some(wallet),
            tmp_wallet.clone(),
            lock,
            false,
            Network::Devnet,
            "127.0.0.1:18332".into(),
        );
        assert_eq!(app.send_amount, "");
        assert_eq!(app.send_fee_rate, "1");
        assert!(!app.send_max);
        assert!(app.pending_send.is_none());
        assert!(!app.show_change_addresses);

        // Clicking Review & Send with empty amount fails and leaves pending_send = None.
        app.send_to = valid_v1.clone();
        app.review_send();
        assert!(app.pending_send.is_none());
        assert!(app.status_msg.as_ref().is_some_and(|(is_err, _)| *is_err));

        // Entering a valid amount at 1 gr/B opens pending_send confirmation state with exact bytes & fee.
        app.send_amount = "0.5".into();
        app.review_send();
        let pending = app
            .pending_send
            .clone()
            .expect("valid inputs must open pending confirmation");
        assert_eq!(pending.amount, 50_000_000);
        assert_eq!(pending.fee_rate, 1);
        assert_eq!(pending.exact_bytes, 341);
        assert_eq!(pending.fee, 341);
        assert_eq!(pending.total, 50_000_341);
        assert_eq!(pending.output_count, 2);

        // Toggling Send Max sweeps the entire 1 XSL mature UTXO into 1 output with zero change.
        app.send_max = true;
        app.send_fee_rate = "2".into();
        app.review_send();
        let max_pending = app
            .pending_send
            .clone()
            .expect("send max must open pending confirmation");
        assert!(max_pending.send_max);
        assert_eq!(max_pending.output_count, 1);
        assert_eq!(max_pending.change_amount, 0);
        assert_eq!(max_pending.fee, (max_pending.exact_bytes as u64) * 2);
        assert_eq!(max_pending.amount + max_pending.fee, BLOCK_REWARD);

        // Cleanly shut down background snapshot worker and remove temp lockfile.
        app.snapshot_stop.store(true, Ordering::SeqCst);
        if let Some(h) = app.snapshot_handle.take() {
            let _ = h.join();
        }
        drop(app);
        let _ = std::fs::remove_file(&lock_path);
        let _ = std::fs::remove_file(&tmp_wallet);
    }

    #[test]
    fn gui_chain_history_classifies_mined_received_sent_self_and_merges_pending() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (mut alice, phrase) = Wallet::create_new();
        let (bob, _) = Wallet::create_new();
        let alice_0 = alice.keys[0].addr_hash().unwrap();
        let alice_2 = alice.try_next_receive_address().unwrap().addr_hash().unwrap();
        let bob_0 = bob.keys[0].addr_hash().unwrap();

        // 1. Alice mines block 1 & 2 (matures height 1 on devnet maturity=2).
        let (b1, h1, _) = chain.mine_one_block(alice_0, &mut pow).unwrap();
        let (b2, h2, _) = chain.mine_one_block(alice_0, &mut pow).unwrap();
        let (_b3, _h3, _) = chain.mine_one_block(bob_0, &mut pow).unwrap();

        // 2. Alice sends 0.4 XSL to Bob (confirmed in block 4).
        let alice_utxos_1 = chain.utxos_for_addresses(&[alice_0]);
        let mature_1: Vec<_> = alice_utxos_1
            .into_iter()
            .filter(|(op, _)| op.height == 1)
            .collect();
        let tx_send = alice
            .build_and_sign_tx(&mature_1, bob_0, 40_000_000, 100_000)
            .unwrap();
        chain.add_to_mempool(tx_send.clone()).unwrap();
        let (b4, h4, _) = chain.mine_one_block(bob_0, &mut pow).unwrap();

        // 3. Alice sends 0.3 XSL to her own receive address alice_2 (SelfTransfer, confirmed in block 5).
        let mature_2: Vec<_> = chain
            .utxos_for_addresses(&[alice_0])
            .into_iter()
            .filter(|(op, _)| op.height == 2)
            .collect();
        let tx_self = alice
            .build_and_sign_tx(&mature_2, alice_2, 30_000_000, 100_000)
            .unwrap();
        chain.add_to_mempool(tx_self.clone()).unwrap();
        let (b5, h5, _) = chain.mine_one_block(bob_0, &mut pow).unwrap();

        // Simulate a second device restored from the exact same 24-word mnemonic (zero local tx_history!).
        let mut device2 = Wallet::from_mnemonic(&phrase, 2).unwrap();
        device2.rescan_utxos(&chain.utxos(), 2).unwrap();
        let alice_owned: HashSet<Hash32> = device2.address_hashes().unwrap().into_iter().collect();
        let bob_owned: HashSet<Hash32> = bob.address_hashes().unwrap().into_iter().collect();
        let tip_h = chain.height();

        let r1 = scan_block_for_wallet(&b1, h1, tip_h, &chain.resolve_block_prevouts(&b1), &alice_owned);
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].kind, HistoryKind::Mined);
        assert_eq!(r1[0].amount, BLOCK_REWARD);
        assert_eq!(r1[0].confirmations, tip_h - h1 + 1);

        let r2 = scan_block_for_wallet(&b2, h2, tip_h, &chain.resolve_block_prevouts(&b2), &alice_owned);
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].kind, HistoryKind::Mined);

        // Device 2 sees Alice's Sent tx automatically from chain!
        let r4_alice = scan_block_for_wallet(&b4, h4, tip_h, &chain.resolve_block_prevouts(&b4), &alice_owned);
        assert_eq!(r4_alice.len(), 1);
        assert_eq!(r4_alice[0].kind, HistoryKind::Sent);
        assert_eq!(r4_alice[0].amount, 40_000_000);
        assert_eq!(r4_alice[0].fee, 100_000);
        assert_eq!(r4_alice[0].txid_hex, hex::encode(tx_send.txid()));

        // Bob sees block 4's coinbase (Mined) AND Alice's 0.4 XSL payment (Received)!
        let r4_bob = scan_block_for_wallet(&b4, h4, tip_h, &chain.resolve_block_prevouts(&b4), &bob_owned);
        assert_eq!(r4_bob.len(), 2);
        assert_eq!(r4_bob[0].kind, HistoryKind::Mined);
        assert_eq!(r4_bob[1].kind, HistoryKind::Received);
        assert_eq!(r4_bob[1].amount, 40_000_000);

        // Device 2 sees Alice's self-transfer as HistoryKind::SelfTransfer!
        let r5_alice = scan_block_for_wallet(&b5, h5, tip_h, &chain.resolve_block_prevouts(&b5), &alice_owned);
        assert_eq!(r5_alice.len(), 1);
        assert_eq!(r5_alice[0].kind, HistoryKind::SelfTransfer);
        assert_eq!(r5_alice[0].amount, BLOCK_REWARD - 100_000);
        assert_eq!(r5_alice[0].fee, 100_000);

        // merge_history_rows deduplicates confirmed txid against local_history and preserves unconfirmed pending local sends.
        let local = vec![
            TxHistoryEntry {
                txid_hex: hex::encode(tx_send.txid()),
                direction: TxDirection::Sent,
                recipient_address: bob.keys[0].address.clone(),
                amount: 40_000_000,
                fee: 100_000,
                timestamp: 100,
                confirmed: true,
                spent_outpoints: Vec::new(),
            },
            TxHistoryEntry {
                txid_hex: "ff".repeat(32),
                direction: TxDirection::Sent,
                recipient_address: bob.keys[0].address.clone(),
                amount: 10_000_000,
                fee: 100_000,
                timestamp: 200,
                confirmed: false,
                spent_outpoints: Vec::new(),
            },
        ];
        let merged = merge_history_rows(&r4_alice, &local);
        assert_eq!(merged.len(), 2);
        assert!(!merged[0].confirmed, "pending tx must appear first");
        assert_eq!(merged[0].txid_hex, "ff".repeat(32));
        assert!(merged[1].confirmed);
        assert_eq!(merged[1].txid_hex, hex::encode(tx_send.txid()));
    }
}

//! ℈ Scruple (`scruple-gui`) — Sparrow-grade desktop wallet, embedded full node, and
//! rotating-address RandomX solo miner for the Scruple (`XSL` / `℈`) UTXO chain.

mod byoe;
mod fees;
mod miner;
mod multisig;
mod snapshot;
mod wallet_store;

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use clap::Parser;
use eframe::egui::{self, Align2, Color32, RichText, Ui, Vec2};
use zeroize::{Zeroize, Zeroizing};

use scruple::chain::{ChainConfig, ChainState};
use scruple::crypto::{format_address, parse_address, Hash32};
use scruple::p2p::{start_p2p, NodeContext, NodeContextConfig, PeerDirection, PEERS_FILENAME};
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
    BLOCK_REWARD, DUST_FLOOR, GRAINS_PER_SCRUPLE, MAX_BLOCK_SIZE, MAX_MEMPOOL_BYTES,
    MAX_MULTISIG_KEYS, MIN_RELAY_FEE_PER_BYTE, SYMBOL, TICKER,
};
use scruple::pow::{genesis_randomx_seed, RandomXEngine};
use scruple::rpc::{start_rpc, SpendableUtxo, RPC_COOKIE_FILENAME};
use scruple::types::{OutPoint, Utxo};
use scruple::wallet::{KeyRecord, TxBuildPreview, Wallet, DEFAULT_GAP_LIMIT};

use byoe::{ByoeWizardState, EntropySource, TARGET_ENTROPY_BITS};
use miner::{spawn_continuous_miner, spawn_single_block_miner, MinerControl};
use multisig::{format_output_addr, MultisigState};
use snapshot::{
    merge_history_rows, spawn_snapshot_worker, ChainTxHistoryRow, HistoryKind, UiSnapshot,
};
use wallet_store::{ActiveWallet, WalletFileInfo};

// ---------------------------------------------------------------- constants

const MIN_PRUNE_KEEP: u64 = 288;
const DEFAULT_SEND_AMOUNT: &str = "";

const GREEN: Color32 = Color32::from_rgb(96, 205, 132);
const RED: Color32 = Color32::from_rgb(236, 106, 106);
const YELLOW: Color32 = Color32::from_rgb(232, 193, 90);
const BLUE: Color32 = Color32::from_rgb(110, 150, 255);
const CYAN: Color32 = Color32::from_rgb(96, 198, 224);
const MUTED: Color32 = Color32::from_rgb(150, 150, 158);

// ---------------------------------------------------------------- CLI args

#[derive(Parser, Debug)]
#[command(
    name = "scruple-gui",
    version,
    about = "Scruple (XSL / ℈) — Sparrow-grade desktop wallet, embedded full node, and solo miner"
)]
struct Args {
    /// mainnet refuses to start on the all-zero placeholder anchor; use testnet or devnet for testing
    #[arg(long, default_value = "mainnet")]
    network: Network,
    /// Node data directory (redb chainstate, peers.json, .cookie, and default wallets/ dir)
    #[arg(long, default_value = "./data")]
    data_dir: PathBuf,
    /// Direct wallet file path to open/create (e.g. --wallet ./home1.json)
    #[arg(long)]
    wallet: Option<PathBuf>,
    /// Multi-wallet directory for Sparrow-style wallet management (defaults to <data-dir>/wallets)
    #[arg(long)]
    wallets: Option<PathBuf>,
    /// Open this wallet (by name) from --wallets on startup
    #[arg(long)]
    open: Option<String>,
    /// Initial tab: overview, activity, addresses, coins, send, receive, multisig, node
    #[arg(long, default_value = "overview")]
    tab: String,
    /// TCP P2P bind address (defaults to 127.0.0.1:<network default_p2p_port>)
    #[arg(long)]
    p2p: Option<String>,
    /// HTTP JSON-RPC bind address (defaults to 127.0.0.1:<network default_rpc_port>)
    #[arg(long)]
    rpc: Option<String>,
    /// Public reachable numeric IP:port advertised in P2P HELLO instead of --p2p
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
    /// Optional extra path to mirror the generated RPC .cookie file (mode 0600); <data-dir>/.cookie is always written
    #[arg(long)]
    rpc_cookie: Option<PathBuf>,
}

// ---------------------------------------------------------------- formatting & helpers

fn install_unicode_symbol_font(ctx: &egui::Context) {
    // Load a system font that contains U+2108 (℈) as a fallback so the Scruple symbol renders crisply.
    let candidates = [
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
        "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
        "/Library/Fonts/Arial Unicode.ttf",
    ];
    for path in candidates {
        if let Ok(bytes) = fs::read(path) {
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

fn fmt_xsl(grains: u64) -> String {
    let whole = grains / GRAINS_PER_SCRUPLE;
    let frac = grains % GRAINS_PER_SCRUPLE;
    if frac == 0 {
        format!("{whole}.00")
    } else {
        format!("{whole}.{frac:08}").trim_end_matches('0').to_string()
    }
}

fn fmt_xsl_sym(grains: u64) -> String {
    format!("{SYMBOL}{} {TICKER}", fmt_xsl(grains))
}

fn fmt_xsl_signed(grains: i64) -> String {
    if grains < 0 {
        format!("-{SYMBOL}{}", fmt_xsl(grains.unsigned_abs()))
    } else {
        format!("+{SYMBOL}{}", fmt_xsl(grains as u64))
    }
}

fn parse_scruples(input: &str) -> Result<u64, String> {
    let s = input.trim().trim_start_matches(SYMBOL).trim();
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

fn outpoint_key(op: &OutPoint) -> String {
    format!("{}:{}:{}", op.height, op.tx_index, op.out_index)
}

fn short(s: &str, keep: usize) -> String {
    if s.len() <= keep * 2 + 1 {
        s.to_string()
    } else {
        format!("{}…{}", &s[..keep], &s[s.len() - keep..])
    }
}

fn short_path(p: &Path) -> String {
    let s = p.display().to_string();
    if s.len() > 42 {
        format!("…{}", &s[s.len() - 41..])
    } else {
        s
    }
}

fn fmt_time(secs: u64) -> String {
    if secs == 0 {
        return "—".into();
    }
    use chrono::{Local, TimeZone, Utc};
    Utc.timestamp_opt(secs as i64, 0)
        .single()
        .map(|dt| dt.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "—".into())
}

fn write_cookie_file_0600(path: &Path, cookie: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
    }
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("failed to replace RPC cookie {}: {e}", path.display())),
    }
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("failed to write RPC cookie {}: {e}", path.display()))?;
    f.write_all(cookie.as_bytes())
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("failed to flush RPC cookie {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to chmod RPC cookie {}: {e}", path.display()))?;
    }
    Ok(())
}

// ---------------------------------------------------------------- UI primitives

fn stat_card(ui: &mut Ui, title: &str, value: String, subtitle: Option<String>, color: Color32, width: f32) {
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .corner_radius(8.0)
        .inner_margin(10.0)
        .show(ui, |ui| {
            ui.set_width(width.max(115.0));
            ui.label(RichText::new(title).small().weak());
            ui.label(RichText::new(value).size(18.0).strong().color(color));
            if let Some(sub) = subtitle {
                ui.label(RichText::new(sub).small().weak());
            }
        });
}

fn section_label(ui: &mut Ui, text: &str) {
    ui.add_space(6.0);
    ui.label(RichText::new(text).strong().small());
    ui.separator();
}

fn badge(ui: &mut Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(Color32::from_rgba_unmultiplied(
            color.r(),
            color.g(),
            color.b(),
            36,
        ))
        .corner_radius(4.0)
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).small().strong().color(color));
        });
}

fn qr_ui(ui: &mut Ui, text: &str, size: f32) {
    match qrcode::QrCode::new(text.as_bytes()) {
        Ok(code) => {
            let colors = code.to_colors();
            let w = code.width();
            let quiet = 2usize;
            let n = w + quiet * 2;
            let cell = size / n as f32;
            let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(rect, 0.0, Color32::WHITE);
            let origin = rect.min + Vec2::splat(quiet as f32 * cell);
            for y in 0..w {
                for x in 0..w {
                    if colors[y * w + x] == qrcode::Color::Dark {
                        let min = origin + Vec2::new(x as f32 * cell, y as f32 * cell);
                        painter.rect_filled(
                            egui::Rect::from_min_size(min, Vec2::splat(cell + 0.4)),
                            0.0,
                            Color32::BLACK,
                        );
                    }
                }
            }
        }
        Err(e) => {
            ui.label(RichText::new(format!("QR error: {e}")).color(RED));
        }
    }
}

fn dir_filter_label(dir: usize) -> &'static str {
    match dir {
        1 => "Received",
        2 => "Sent",
        3 => "Mined",
        4 => "Self",
        _ => "All",
    }
}

trait AddrHashLookup {
    fn addr_hash_or_zero(&self) -> Hash32;
}
impl AddrHashLookup for KeyRecord {
    fn addr_hash_or_zero(&self) -> Hash32 {
        self.addr_hash().unwrap_or([0u8; 32])
    }
}

// ---------------------------------------------------------------- types & state

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Activity,
    Addresses,
    Coins,
    Send,
    Receive,
    Multisig,
    Node,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddrFilter {
    All,
    Receive,
    Change,
}

impl AddrFilter {
    fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Receive => "Receive",
            Self::Change => "Change",
        }
    }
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

/// UI-only form & view state tied to the currently opened wallet (reset on wallet switch).
struct WalletViewState {
    selected_coins: HashSet<OutPoint>,
    label_drafts: HashMap<String, String>,
    send_to: String,
    send_amount: String,
    send_max: bool,
    send_fee_rate: u64,
    send_fee_rate_text: String,
    use_selected_coins: bool,
    addr_query: String,
    addr_unused_only: bool,
    addr_filter: AddrFilter,
    recv_show_change: bool,
    hist_query: String,
    hist_dir: usize,
}

impl Default for WalletViewState {
    fn default() -> Self {
        Self {
            selected_coins: HashSet::new(),
            label_drafts: HashMap::new(),
            send_to: String::new(),
            send_amount: DEFAULT_SEND_AMOUNT.to_string(),
            send_max: false,
            send_fee_rate: MIN_RELAY_FEE_PER_BYTE,
            send_fee_rate_text: MIN_RELAY_FEE_PER_BYTE.to_string(),
            use_selected_coins: false,
            addr_query: String::new(),
            addr_unused_only: false,
            addr_filter: AddrFilter::All,
            recv_show_change: false,
            hist_query: String::new(),
            hist_dir: 0,
        }
    }
}

enum Dialog {
    Create {
        name: String,
        target_path: Option<PathBuf>,
        passphrase: String,
        confirm: String,
        byoe: ByoeWizardState,
        error: Option<String>,
    },
    Backup {
        name: String,
        mnemonic: Zeroizing<String>,
    },
    Import {
        name: String,
        target_path: Option<PathBuf>,
        mnemonic: String,
        passphrase: String,
        confirm: String,
        error: Option<String>,
    },
    Unlock {
        name: String,
        path: PathBuf,
        passphrase: String,
        error: Option<String>,
    },
    Encrypt {
        passphrase: String,
        confirm: String,
        error: Option<String>,
    },
    ConfirmSend {
        to: String,
        recipient_version: u8,
        recipient_hash: Hash32,
        selected_utxos: Vec<(OutPoint, Utxo)>,
        preview: TxBuildPreview,
        send_max: bool,
        fee_rate: u64,
        coin_control: bool,
        verified_step: bool,
    },
    DeleteWallet {
        name: String,
        path: PathBuf,
    },
    Qr {
        address: String,
    },
    TxDetail {
        entry: Box<ChainTxHistoryRow>,
    },
}

impl Dialog {
    fn zeroize_secrets(&mut self) {
        match self {
            Dialog::Create {
                passphrase,
                confirm,
                byoe,
                ..
            } => {
                passphrase.zeroize();
                confirm.zeroize();
                byoe.clear_input();
            }
            Dialog::Import {
                mnemonic,
                passphrase,
                confirm,
                ..
            } => {
                mnemonic.zeroize();
                passphrase.zeroize();
                confirm.zeroize();
            }
            Dialog::Unlock { passphrase, .. } => {
                passphrase.zeroize();
            }
            Dialog::Encrypt {
                passphrase,
                confirm,
                ..
            } => {
                passphrase.zeroize();
                confirm.zeroize();
            }
            Dialog::Backup { .. }
            | Dialog::ConfirmSend { .. }
            | Dialog::DeleteWallet { .. }
            | Dialog::Qr { .. }
            | Dialog::TxDetail { .. } => {}
        }
    }
}

struct ScrupleApp {
    // Embedded full node & snapshot worker
    ctx: Arc<NodeContext>,
    network: Network,
    rpc_addr: String,
    static_info: StaticChainInfo,
    snapshot: Arc<Mutex<UiSnapshot>>,
    wallet_dirty: Arc<AtomicBool>,
    snapshot_stop: Arc<AtomicBool>,
    snapshot_handle: Option<JoinHandle<()>>,

    // Multi-wallet management
    wallets_dir: PathBuf,
    explicit_wallet_path: Option<PathBuf>,
    wallets: Vec<WalletFileInfo>,
    active_wallet: Arc<Mutex<Option<ActiveWallet>>>,
    view: WalletViewState,
    last_reconciled_height: u64,

    // Embedded RandomX solo miner
    miner: Arc<MinerControl>,
    miner_handle: Option<JoinHandle<()>>,
    single_handle: Option<JoinHandle<()>>,
    max_threads: usize,
    miner_threads: usize,
    miner_full_mem: bool,

    // Multisig & UI navigation / dialogs
    multisig: MultisigState,
    tab: Tab,
    dialog: Option<Dialog>,
    new_peer: String,
    status_msg: Option<(bool, String)>, // (is_error, message)
}

impl ScrupleApp {
    #[allow(clippy::too_many_arguments)]
    fn new(
        ctx: Arc<NodeContext>,
        wallets_dir: PathBuf,
        explicit_wallet_path: Option<PathBuf>,
        initial_wallet: Option<ActiveWallet>,
        initial_unlock_dialog: Option<(String, PathBuf)>,
        network: Network,
        rpc_addr: String,
        initial_tab: Tab,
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
        let wallets = wallet_store::list_wallets(&wallets_dir, explicit_wallet_path.as_deref());
        let active_wallet = Arc::new(Mutex::new(initial_wallet));
        let snapshot = Arc::new(Mutex::new(UiSnapshot {
            effective_listen_addr: ctx.effective_listen_addr(),
            ..UiSnapshot::default()
        }));
        let wallet_dirty = Arc::new(AtomicBool::new(true));
        let snapshot_stop = Arc::new(AtomicBool::new(false));
        let snapshot_handle = spawn_snapshot_worker(
            Arc::clone(&ctx),
            Arc::clone(&active_wallet),
            Arc::clone(&snapshot),
            Arc::clone(&wallet_dirty),
            Arc::clone(&snapshot_stop),
        );
        let max_threads = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 64);
        let default_threads = (max_threads / 2).max(1);

        let dialog = initial_unlock_dialog.map(|(name, path)| Dialog::Unlock {
            name,
            path,
            passphrase: String::new(),
            error: None,
        });

        Self {
            ctx,
            network,
            rpc_addr,
            static_info,
            snapshot,
            wallet_dirty,
            snapshot_stop,
            snapshot_handle: Some(snapshot_handle),
            wallets_dir,
            explicit_wallet_path,
            wallets,
            active_wallet,
            view: WalletViewState::default(),
            last_reconciled_height: u64::MAX,
            miner: Arc::new(MinerControl::new()),
            miner_handle: None,
            single_handle: None,
            max_threads,
            miner_threads: default_threads,
            miner_full_mem: false,
            multisig: MultisigState::default(),
            tab: initial_tab,
            dialog,
            new_peer: String::new(),
            status_msg: None,
        }
    }

    fn set_ok(&mut self, msg: impl Into<String>) {
        self.status_msg = Some((false, msg.into()));
    }

    fn set_err(&mut self, msg: impl Into<String>) {
        self.status_msg = Some((true, msg.into()));
    }

    fn mark_wallet_dirty(&self) {
        self.wallet_dirty.store(true, Ordering::Release);
    }

    fn refresh_wallet_list(&mut self) {
        self.wallets =
            wallet_store::list_wallets(&self.wallets_dir, self.explicit_wallet_path.as_deref());
    }

    fn is_wallet_open(&self) -> bool {
        self.active_wallet.lock().unwrap().is_some()
    }

    fn stop_and_join_miners(&mut self) {
        self.miner.running.store(false, Ordering::SeqCst);
        self.miner.single_cancel.store(true, Ordering::SeqCst);
        if let Some(h) = self.miner_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.single_handle.take() {
            let _ = h.join();
        }
        self.miner.clear_active_payout();
    }

    fn stop_background_miner(&mut self) {
        self.miner.running.store(false, Ordering::SeqCst);
        self.miner.single_cancel.store(true, Ordering::SeqCst);
        self.set_ok("Stopping RandomX CPU solo miner...");
    }

    fn zeroize_all_secrets(&mut self) {
        if let Some(mut d) = self.dialog.take() {
            d.zeroize_secrets();
        }
        let mut guard = self.active_wallet.lock().unwrap();
        if let Some(mut aw) = guard.take() {
            aw.zeroize_passphrase();
        }
    }

    fn save_active_wallet(&mut self) {
        let res = {
            let guard = self.active_wallet.lock().unwrap();
            match guard.as_ref() {
                Some(aw) => aw.save_locked(),
                None => Ok(()),
            }
        };
        if let Err(e) = res {
            self.set_err(format!("Save failed: {e}"));
        }
    }

    fn set_active_wallet(&mut self, aw: ActiveWallet) {
        self.stop_and_join_miners();
        {
            let mut guard = self.active_wallet.lock().unwrap();
            if let Some(mut prev) = guard.take() {
                let _ = prev.save_locked();
                prev.zeroize_passphrase();
            }
            *guard = Some(aw);
        }
        self.view = WalletViewState::default();
        self.last_reconciled_height = u64::MAX;
        self.mark_wallet_dirty();
    }

    fn open_wallet_file(&mut self, info: &WalletFileInfo, passphrase: Option<Zeroizing<String>>) {
        {
            let guard = self.active_wallet.lock().unwrap();
            if guard.as_ref().is_some_and(|aw| aw.path == info.path) {
                return;
            }
        }
        self.stop_and_join_miners();
        self.save_active_wallet();
        match wallet_store::open_wallet_locked(&info.path, passphrase.as_deref().map(String::as_str))
        {
            Ok((wallet, encrypted, lock)) => {
                self.set_active_wallet(ActiveWallet {
                    name: info.name.clone(),
                    path: info.path.clone(),
                    encrypted,
                    passphrase,
                    wallet,
                    _lock: lock,
                });
                self.set_ok(format!(
                    "Opened wallet '{}' (exclusive file lock held).",
                    info.name
                ));
            }
            Err(e) => self.set_err(format!("Failed to open wallet: {e}")),
        }
    }

    fn close_active_wallet(&mut self, lock_message: bool) {
        self.stop_and_join_miners();
        let closed_name = {
            let mut guard = self.active_wallet.lock().unwrap();
            if let Some(mut aw) = guard.take() {
                let _ = aw.save_locked();
                aw.zeroize_passphrase();
                Some(aw.name.clone())
            } else {
                None
            }
        };
        self.view = WalletViewState::default();
        self.last_reconciled_height = u64::MAX;
        self.mark_wallet_dirty();
        if let Some(name) = closed_name {
            if lock_message {
                self.set_ok(format!("Locked wallet '{name}' (lock released)."));
            } else {
                self.set_ok(format!("Closed wallet '{name}' (lock released)."));
            }
        }
    }

    fn open_create_dialog(&mut self, direct_path: Option<PathBuf>) {
        let default_name = direct_path
            .as_deref()
            .map(wallet_store::wallet_name_from_path)
            .unwrap_or_default();
        self.dialog = Some(Dialog::Create {
            name: default_name,
            target_path: direct_path,
            passphrase: String::new(),
            confirm: String::new(),
            byoe: ByoeWizardState::default(),
            error: None,
        });
    }

    fn open_import_dialog(&mut self, direct_path: Option<PathBuf>) {
        let default_name = direct_path
            .as_deref()
            .map(wallet_store::wallet_name_from_path)
            .unwrap_or_default();
        self.dialog = Some(Dialog::Import {
            name: default_name,
            target_path: direct_path,
            mnemonic: String::new(),
            passphrase: String::new(),
            confirm: String::new(),
            error: None,
        });
    }

    fn maybe_reconcile_wallet(
        &mut self,
        snap_height: u64,
        snap_wallet_path: &Option<PathBuf>,
        owned: &Option<(u64, HashSet<OutPoint>)>,
    ) {
        let Some((owned_height, live_outpoints)) = owned else {
            return;
        };
        if *owned_height != snap_height || self.last_reconciled_height == snap_height {
            return;
        }
        let changed = {
            let mut guard = self.active_wallet.lock().unwrap();
            let Some(aw) = guard.as_mut() else {
                return;
            };
            if snap_wallet_path.as_ref() != Some(&aw.path) {
                return;
            }
            if !aw.wallet.pending_spent.is_empty()
                || aw.wallet.tx_history.iter().any(|e| !e.confirmed)
            {
                let before_pending = aw.wallet.pending_spent.len();
                let before_unconfirmed =
                    aw.wallet.tx_history.iter().filter(|e| !e.confirmed).count();
                aw.wallet.reconcile_with_owned_outpoints(live_outpoints);
                let after_unconfirmed =
                    aw.wallet.tx_history.iter().filter(|e| !e.confirmed).count();
                if aw.wallet.pending_spent.len() != before_pending
                    || after_unconfirmed != before_unconfirmed
                {
                    let _ = aw.save_locked();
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

    fn rescan_active_wallet(&mut self) {
        let res = {
            let mut guard = self.active_wallet.lock().unwrap();
            let Some(aw) = guard.as_mut() else {
                return;
            };
            match wallet_store::rescan_wallet_local(&self.ctx, &mut aw.wallet, DEFAULT_GAP_LIMIT) {
                Ok(summary) => aw.save_locked().map(|()| summary),
                Err(e) => Err(e),
            }
        };
        match res {
            Ok(summary) => {
                self.mark_wallet_dirty();
                self.set_ok(format!(
                    "Rescan done: +{} derived keys, {} UTXOs, {} total.",
                    summary.derived_keys,
                    summary.matched_utxos,
                    fmt_xsl_sym(summary.total_balance)
                ));
            }
            Err(e) => self.set_err(e),
        }
    }

    fn derive_next_receive(&mut self, known_used: &HashSet<Hash32>) {
        let res = {
            let mut guard = self.active_wallet.lock().unwrap();
            match guard.as_mut() {
                Some(aw) => match self.ctx.chain.try_lock() {
                    Ok(chain) => {
                        let mp_hashes: HashSet<Hash32> = chain
                            .mempool_txs()
                            .into_iter()
                            .flat_map(|tx| tx.outputs.into_iter().map(|o| o.addr_hash))
                            .collect();
                        let derived = aw
                            .wallet
                            .try_next_unused_receive_address(|hash: &Hash32| {
                                known_used.contains(hash)
                                    || mp_hashes.contains(hash)
                                    || !chain.utxos_for_addresses(&[*hash]).is_empty()
                            })
                            .map_err(|e| e.to_string());
                        drop(chain);
                        derived.and_then(|rec| aw.save_locked().map(|()| rec))
                    }
                    Err(_) => Err(
                        "Node is busy validating blocks; try deriving a new address again in a moment."
                            .into(),
                    ),
                },
                None => Err("Open or unlock a wallet first.".into()),
            }
        };
        match res {
            Ok(rec) => {
                self.mark_wallet_dirty();
                self.set_ok(format!(
                    "Derived receive address #{} ({})",
                    rec.index.unwrap_or(0),
                    short(&rec.address, 10)
                ));
            }
            Err(e) => self.set_err(e),
        }
    }

    // ------------------------------------------------------------ mining

    fn start_background_miner(&mut self, known_used: &HashSet<Hash32>) {
        if !self.is_wallet_open() {
            self.set_err("Open or unlock a wallet before mining.");
            return;
        }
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

        let threads = self.miner_threads.clamp(1, self.max_threads);
        let full_mem = self.miner_full_mem;

        self.miner_handle = Some(spawn_continuous_miner(
            Arc::clone(&self.ctx),
            Arc::clone(&self.active_wallet),
            Arc::clone(&self.miner),
            Arc::clone(&self.wallet_dirty),
            known_used.clone(),
            threads,
            full_mem,
        ));

        let mode_label = if full_mem {
            "Full-Memory 2 GB"
        } else {
            "Light 256 MB"
        };
        self.set_ok(format!(
            "RandomX solo miner started ({threads} threads, {mode_label}; payout rotates per found block)."
        ));
    }

    fn mine_single_block(&mut self, known_used: &HashSet<Hash32>) {
        if !self.is_wallet_open() {
            self.set_err("Open or unlock a wallet before mining.");
            return;
        }
        if self.miner.running.load(Ordering::SeqCst)
            || self.miner.single_running.swap(true, Ordering::SeqCst)
        {
            self.set_err("Miner is already running.");
            return;
        }
        if let Some(h) = self.single_handle.take() {
            let _ = h.join();
        }

        self.miner.single_cancel.store(false, Ordering::SeqCst);
        let threads = self.miner_threads.clamp(1, self.max_threads);
        let full_mem = self.miner_full_mem;

        self.single_handle = Some(spawn_single_block_miner(
            Arc::clone(&self.ctx),
            Arc::clone(&self.active_wallet),
            Arc::clone(&self.miner),
            Arc::clone(&self.wallet_dirty),
            known_used.clone(),
            threads,
            full_mem,
        ));

        self.set_ok(format!(
            "Mining 1 RandomX block ({threads} threads, {}; payout rotates on accept)...",
            if full_mem { "Full-Memory" } else { "Light" }
        ));
    }

    // ------------------------------------------------------------ sending

    fn build_send_preview(
        &self,
        snap: &UiSnapshot,
        recipient_version: u8,
        recipient_hash: Hash32,
    ) -> Result<(Vec<(OutPoint, Utxo)>, TxBuildPreview), String> {
        let rate = self.view.send_fee_rate.max(MIN_RELAY_FEE_PER_BYTE);
        let amount_opt = if self.view.send_max {
            None
        } else if self.view.send_amount.trim().is_empty() {
            return Err("Enter a send amount or click Send Max".into());
        } else {
            let amt = parse_scruples(&self.view.send_amount)?;
            if amt == 0 {
                return Err("Enter a send amount or click Send Max".into());
            }
            if amt < DUST_FLOOR {
                return Err(format!(
                    "Amount {} is below dust floor ({DUST_FLOOR} grains / {})",
                    fmt_xsl_sym(amt),
                    fmt_xsl_sym(DUST_FLOOR),
                ));
            }
            Some(amt)
        };

        let guard = self.active_wallet.lock().unwrap();
        let aw = guard
            .as_ref()
            .ok_or_else(|| "Open or unlock a wallet before sending.".to_string())?;

        if self.view.use_selected_coins {
            let selected: Vec<(OutPoint, Utxo)> = snap
                .utxos
                .iter()
                .filter(|s| self.view.selected_coins.contains(&s.outpoint) && s.mature)
                .map(|s| (s.outpoint, s.utxo.clone()))
                .collect();
            if selected.is_empty() {
                return Err("No mature coins selected in the Coins tab".into());
            }
            let preview = aw
                .wallet
                .preview_coin_control_tx(
                    &selected,
                    recipient_version,
                    recipient_hash,
                    amount_opt,
                    rate,
                    None,
                )
                .map_err(|e| e.to_string())?;
            Ok((selected, preview))
        } else {
            aw.wallet
                .select_coins_for_fee_rate(
                    &snap.mature_utxos,
                    recipient_version,
                    recipient_hash,
                    amount_opt,
                    rate,
                    None,
                )
                .map_err(|e| e.to_string())
        }
    }

    fn do_send_coin_control(
        &mut self,
        recipient_version: u8,
        recipient_hash: Hash32,
        selected_utxos: Vec<(OutPoint, Utxo)>,
        amount_opt: Option<u64>,
        fee_rate: u64,
        known_used: &HashSet<Hash32>,
    ) {
        let submit_res = {
            let mut guard = self.active_wallet.lock().unwrap();
            match guard.as_mut() {
                Some(aw) => match self.ctx.chain.try_lock() {
                    Ok(mut chain) => {
                        let mp_hashes: HashSet<Hash32> = chain
                            .mempool_txs()
                            .into_iter()
                            .flat_map(|tx| tx.outputs.into_iter().map(|o| o.addr_hash))
                            .collect();
                        let built = aw
                            .wallet
                            .build_and_sign_tx_coin_control(
                                &selected_utxos,
                                recipient_version,
                                recipient_hash,
                                amount_opt,
                                fee_rate.max(MIN_RELAY_FEE_PER_BYTE),
                                None,
                                |hash: &Hash32| {
                                    known_used.contains(hash)
                                        || mp_hashes.contains(hash)
                                        || !chain.utxos_for_addresses(&[*hash]).is_empty()
                                },
                            )
                            .map_err(|e| format!("Build failed: {e}"));
                        match built {
                            Ok((tx, built_preview)) => {
                                let size = tx.to_bytes().len();
                                let add_res = chain.add_to_mempool(tx.clone());
                                drop(chain);
                                match add_res {
                                    Ok((txid, paid_fee)) => {
                                        aw.wallet.record_pending_tx_to(
                                            &tx,
                                            recipient_version,
                                            recipient_hash,
                                            built_preview.send_amount,
                                            paid_fee,
                                        );
                                        let save_res = aw.save_locked();
                                        Ok((tx, txid, paid_fee, size, built_preview, save_res))
                                    }
                                    Err(e) => Err(format!("Broadcast failed: {e}")),
                                }
                            }
                            Err(e) => Err(e),
                        }
                    }
                    Err(_) => Err(
                        "Node is busy validating blocks; try sending again in a moment.".into(),
                    ),
                },
                None => Err("Open or unlock a wallet before sending.".into()),
            }
        };

        match submit_res {
            Ok((tx, txid, paid_fee, size, built_preview, save_res)) => {
                for (op, _) in &selected_utxos {
                    self.view.selected_coins.remove(op);
                }
                self.view.send_to.clear();
                self.view.send_amount.clear();
                self.view.send_max = false;
                self.mark_wallet_dirty();
                self.ctx.relay_tx(&tx, true);
                if let Err(e) = save_res {
                    self.set_err(format!("Broadcasted tx, but wallet save failed: {e}"));
                } else {
                    self.set_ok(format!(
                        "Broadcasted SQIsign tx {} ({size} B, sent {}, fee {paid_fee} gr / {:.2} gr/B)",
                        short(&hex::encode(txid), 10),
                        fmt_xsl_sym(built_preview.send_amount),
                        paid_fee as f64 / size.max(1) as f64
                    ));
                }
                self.tab = Tab::Activity;
            }
            Err(e) => self.set_err(e),
        }
    }

    // ------------------------------------------------------------ wallet helpers

    fn next_unused_receive_preview(
        &self,
        snap: &UiSnapshot,
    ) -> Option<(Option<u32>, String, Option<String>)> {
        let guard = self.active_wallet.lock().unwrap();
        let aw = guard.as_ref()?;
        let mut recv_keys: Vec<&KeyRecord> =
            aw.wallet.keys.iter().filter(|k| !k.is_change()).collect();
        recv_keys.sort_by_key(|k| match k.index {
            Some(i) => (0u8, i),
            None => (1u8, u32::MAX),
        });
        let highest_used = recv_keys
            .iter()
            .filter_map(|k| {
                let h = k.addr_hash_or_zero();
                if snap.used_addr_hashes.contains(&h) {
                    k.index
                } else {
                    None
                }
            })
            .max();
        let picked = recv_keys
            .iter()
            .find(|k| {
                let h = k.addr_hash_or_zero();
                if snap.used_addr_hashes.contains(&h) {
                    return false;
                }
                if let Some(i) = k.index {
                    if highest_used.is_some_and(|hi| i <= hi) {
                        return false;
                    }
                }
                true
            })
            .copied()
            .or_else(|| recv_keys.last().copied())
            .or_else(|| aw.wallet.keys.last())?;
        let lbl = aw.wallet.get_label(&picked.address).map(ToOwned::to_owned);
        Some((picked.index, picked.address.clone(), lbl))
    }

    fn inline_label_cell(&mut self, ui: &mut Ui, key: &str, hint: &str, width: f32) -> bool {
        let existing_in_wallet = {
            let guard = self.active_wallet.lock().unwrap();
            guard
                .as_ref()
                .and_then(|aw| aw.wallet.get_label(key).map(ToOwned::to_owned))
                .unwrap_or_default()
        };
        let id = ui.make_persistent_id(("label_cell", key));
        let had_focus = ui.ctx().memory(|m| m.has_focus(id));
        let draft = self
            .view
            .label_drafts
            .entry(key.to_string())
            .or_insert_with(|| existing_in_wallet.clone());
        // Sync external wallet mutations (e.g. background miner auto-labeling "Mined block #<h>")
        // whenever this cell is not actively being edited so they appear immediately and are never
        // wiped out on focus/blur.
        if !had_focus && *draft != existing_in_wallet {
            *draft = existing_in_wallet.clone();
        }
        let resp = ui.add(
            egui::TextEdit::singleline(draft)
                .id(id)
                .hint_text(hint)
                .desired_width(width),
        );
        let committed = resp.lost_focus()
            || (resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
        if committed {
            let trimmed = draft.trim().to_string();
            if trimmed != existing_in_wallet {
                let mut guard = self.active_wallet.lock().unwrap();
                if let Some(aw) = guard.as_mut() {
                    if trimmed.is_empty() {
                        aw.wallet.remove_label(key);
                    } else {
                        aw.wallet.set_label(key.to_string(), trimmed.clone());
                    }
                }
                *draft = trimmed;
                return true;
            }
        }
        false
    }
}

// ---------------------------------------------------------------- UI layout & tabs

impl ScrupleApp {
    fn top_panel(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        let is_mining = self.miner.running.load(Ordering::Relaxed);
        let is_single = self.miner.single_running.load(Ordering::Relaxed);
        let hps = self.miner.hashrate.load(Ordering::Relaxed);
        let init_dataset = self.miner.initializing_dataset.load(Ordering::Relaxed);

        let header_wallet = {
            let guard = self.active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| (aw.name.clone(), aw.encrypted))
        };

        egui::Panel::top("top_bar").show(ui, |ui| {
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                ui.heading(RichText::new(format!("{SYMBOL} Scruple ({TICKER})")).strong());
                ui.label(
                    RichText::new(format!("{:?}", self.network).to_uppercase())
                        .small()
                        .strong()
                        .color(GREEN),
                );
                if let Some((name, encrypted)) = header_wallet {
                    ui.separator();
                    ui.label(RichText::new(name).strong().color(BLUE));
                    if encrypted {
                        ui.label(RichText::new("(encrypted)").weak().small());
                    }
                    if let Some(bal) = snap.wallet_balance {
                        let total = bal
                            .spendable
                            .saturating_add(snap.frozen_balance)
                            .saturating_add(bal.immature);
                        ui.label(RichText::new(fmt_xsl_sym(total)).weak());
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (status_text, color) = if init_dataset {
                        ("INIT 2GB DATASET...".into(), YELLOW)
                    } else if is_mining {
                        (format!("MINING · {hps} H/s"), GREEN)
                    } else if is_single {
                        ("MINING 1 BLOCK...".into(), GREEN)
                    } else if snap.chain_busy {
                        ("VALIDATING...".into(), YELLOW)
                    } else {
                        ("IDLE".into(), MUTED)
                    };
                    ui.label(RichText::new(status_text).strong().color(color));
                    ui.separator();
                    ui.label(format!("Mempool: {}", snap.mempool_len));
                    ui.separator();
                    if snap.header_height > snap.height {
                        ui.label(format!("Syncing: {}/{}", snap.height, snap.header_height));
                    } else {
                        ui.label(format!("Height: {}", snap.height));
                    }
                });
            });
            ui.add_space(3.0);
        });
    }

    fn bottom_panel(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        egui::Panel::bottom("status_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "P2P {}  |  RPC {} (.cookie)  |  SQIsign-L1 + RandomX",
                        snap.effective_listen_addr, self.rpc_addr
                    ))
                    .small()
                    .color(MUTED),
                );
                if let Some((is_err, msg)) = &self.status_msg {
                    ui.separator();
                    let col = if *is_err { RED } else { GREEN };
                    ui.label(RichText::new(msg).small().color(col));
                }
            });
        });
    }

    fn side_panel(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        let open_meta = {
            let guard = self.active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| {
                let recv = aw.wallet.keys.iter().filter(|k| !k.is_change()).count();
                let chg = aw.wallet.keys.len() - recv;
                (aw.name.clone(), aw.path.clone(), aw.encrypted, recv, chg)
            })
        };

        egui::Panel::left("wallets_sidebar")
            .resizable(true)
            .default_size(240.0)
            .show(ui, |ui| {
                ui.add_space(4.0);
                section_label(ui, "EMBEDDED NODE");
                ui.horizontal(|ui| {
                    ui.colored_label(GREEN, format!("{:?}", self.network).to_lowercase());
                    ui.label(RichText::new(format!("#{}", snap.height)).monospace());
                    ui.label(
                        RichText::new(format!("· {} peers", snap.peer_infos.len()))
                            .weak()
                            .small(),
                    );
                });
                ui.label(
                    RichText::new(format!("tip: {}", short(&snap.tip_hash, 8)))
                        .monospace()
                        .weak()
                        .small(),
                );

                section_label(ui, "WALLETS");
                ui.horizontal(|ui| {
                    if ui.button("New").clicked() {
                        let direct = self
                            .explicit_wallet_path
                            .as_ref()
                            .filter(|p| !p.exists())
                            .cloned();
                        self.open_create_dialog(direct);
                    }
                    if ui.button("Import").clicked() {
                        let direct = self
                            .explicit_wallet_path
                            .as_ref()
                            .filter(|p| !p.exists())
                            .cloned();
                        self.open_import_dialog(direct);
                    }
                    if ui.button("Refresh").clicked() {
                        self.refresh_wallet_list();
                    }
                });

                let mut to_open: Option<usize> = None;
                for (i, w) in self.wallets.iter().enumerate() {
                    let is_open = open_meta.as_ref().is_some_and(|m| m.1 == w.path);
                    let label = if w.encrypted {
                        format!("{}  [encrypted]", w.name)
                    } else {
                        w.name.clone()
                    };
                    if ui.selectable_label(is_open, label).clicked() && !is_open {
                        to_open = Some(i);
                    }
                }
                if let Some(i) = to_open {
                    let w = self.wallets[i].clone();
                    if w.encrypted {
                        self.dialog = Some(Dialog::Unlock {
                            name: w.name.clone(),
                            path: w.path.clone(),
                            passphrase: String::new(),
                            error: None,
                        });
                    } else {
                        self.open_wallet_file(&w, None);
                    }
                }
                if self.wallets.is_empty() {
                    ui.label(
                        RichText::new(format!(
                            "No wallets in {} yet.",
                            short_path(&self.wallets_dir)
                        ))
                        .weak()
                        .small(),
                    );
                }

                if let Some((name, path, encrypted, recv_cnt, chg_cnt)) = open_meta {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Rescan").clicked() {
                            self.rescan_active_wallet();
                        }
                        if encrypted {
                            if ui.button("Lock").clicked() {
                                self.close_active_wallet(true);
                            }
                        } else if ui.button("Encrypt").clicked() {
                            self.dialog = Some(Dialog::Encrypt {
                                passphrase: String::new(),
                                confirm: String::new(),
                                error: None,
                            });
                        }
                        if ui.button("Close").clicked() {
                            self.close_active_wallet(false);
                        }
                        if ui
                            .button("Delete")
                            .on_hover_text("Delete the open wallet file")
                            .clicked()
                        {
                            self.dialog = Some(Dialog::DeleteWallet {
                                name: name.clone(),
                                path: path.clone(),
                            });
                        }
                    });
                    ui.label(
                        RichText::new(format!("file: {}", short_path(&path)))
                            .weak()
                            .small(),
                    );
                    ui.label(
                        RichText::new(format!(
                            "{recv_cnt} recv · {chg_cnt} change · lock held"
                        ))
                        .weak()
                        .small(),
                    );
                }

                if let Some(payout) = self.miner.active_payout() {
                    section_label(ui, "MINER PAYOUT");
                    let idx_lbl = payout
                        .hd_index
                        .map(|i| format!("#{i} (even)"))
                        .unwrap_or_else(|| "legacy".into());
                    ui.label(RichText::new(idx_lbl).small().color(GREEN));
                    ui.label(
                        RichText::new(short(&payout.address, 10))
                            .monospace()
                            .small(),
                    );
                }
            });
    }

    fn tab_bar(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.tab, Tab::Overview, "Overview & Miner");
            ui.selectable_value(&mut self.tab, Tab::Activity, "Activity");
            ui.selectable_value(&mut self.tab, Tab::Addresses, "Addresses");
            ui.selectable_value(&mut self.tab, Tab::Coins, "Coins");
            ui.selectable_value(&mut self.tab, Tab::Send, "Send");
            ui.selectable_value(&mut self.tab, Tab::Receive, "Receive");
            ui.selectable_value(&mut self.tab, Tab::Multisig, "Multisig / Cosign");
            ui.selectable_value(
                &mut self.tab,
                Tab::Node,
                format!("Node & Peers ({})", snap.peer_infos.len()),
            );
        });
    }

    fn tab_overview(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        let is_mining = self.miner.running.load(Ordering::Relaxed);
        let is_single = self.miner.single_running.load(Ordering::Relaxed);
        let hps = self.miner.hashrate.load(Ordering::Relaxed);
        let found = self.miner.blocks_found.load(Ordering::Relaxed);
        let init_dataset = self.miner.initializing_dataset.load(Ordering::Relaxed);
        let wallet_open = self.is_wallet_open();

        egui::ScrollArea::vertical()
            .id_salt("overview_scroll")
            .show(ui, |ui| {
                // 1. WALLET BALANCE / WELCOME
                if !wallet_open {
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical_centered(|ui| {
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new(format!("{SYMBOL} Scruple Desktop Node & Wallet"))
                                    .size(24.0)
                                    .strong(),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!(
                                    "Embedded validating {TICKER} full node, rotating-address RandomX solo miner, and Sparrow-grade SQIsign HD wallet.\n\
                                     Create a new 24-word wallet (OS Random or Bring Your Own Entropy), import an existing phrase, or pick a wallet on the left."
                                ))
                                .weak(),
                            );
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                let direct = self
                                    .explicit_wallet_path
                                    .as_ref()
                                    .filter(|p| !p.exists())
                                    .cloned();
                                if ui.button("New Wallet (with BYOE)").clicked() {
                                    self.open_create_dialog(direct.clone());
                                }
                                if ui.button("Recover / Import 24 Words").clicked() {
                                    self.open_import_dialog(direct);
                                }
                            });
                            ui.add_space(10.0);
                        });
                    });
                } else if let Some(bal) = snap.wallet_balance {
                    ui.horizontal_wrapped(|ui| {
                        let cols = if snap.frozen_count > 0 { 5.0 } else { 4.0 };
                        let w = ((ui.available_width() - 14.0 * cols) / cols).max(120.0);
                        stat_card(
                            ui,
                            "SPENDABLE",
                            fmt_xsl_sym(bal.spendable),
                            Some(format!("{} grains", bal.spendable)),
                            GREEN,
                            w,
                        );
                        if snap.frozen_count > 0 {
                            stat_card(
                                ui,
                                "FROZEN",
                                fmt_xsl_sym(snap.frozen_balance),
                                Some(format!("{} coin(s)", snap.frozen_count)),
                                CYAN,
                                w,
                            );
                        }
                        stat_card(
                            ui,
                            "IMMATURE",
                            fmt_xsl_sym(bal.immature),
                            Some(format!("{} grains", bal.immature)),
                            YELLOW,
                            w,
                        );
                        stat_card(
                            ui,
                            "PENDING OUT",
                            fmt_xsl_sym(bal.pending_outgoing),
                            Some(format!("{} grains", bal.pending_outgoing)),
                            BLUE,
                            w,
                        );
                        stat_card(
                            ui,
                            "COINS (UTXOs)",
                            format!("{}", bal.utxo_count),
                            Some(format!("height #{}", snap.height)),
                            MUTED,
                            w,
                        );
                    });

                    if bal.pending_outgoing > 0 {
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Some UTXOs are locked by unconfirmed outgoing spends.")
                                    .small()
                                    .color(BLUE),
                            );
                            if ui.small_button("Clear Pending Locks").clicked() {
                                {
                                    let mut guard = self.active_wallet.lock().unwrap();
                                    if let Some(aw) = guard.as_mut() {
                                        aw.wallet.clear_pending_spent();
                                        let _ = aw.save_locked();
                                    }
                                }
                                self.mark_wallet_dirty();
                                self.set_ok("Cleared pending outgoing UTXO locks.");
                            }
                        });
                    }
                }

                // 2. EMBEDDED RANDOMX SOLO MINER (PER-BLOCK ROTATING PAYOUT ADDRESS)
                ui.add_space(10.0);
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("CPU SOLO MINER (RANDOMX · ROTATING PAYOUT)")
                                .small()
                                .strong()
                                .color(MUTED),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("Blocks found (session): {found}"))
                                    .small()
                                    .color(if found > 0 { GREEN } else { MUTED }),
                            );
                            ui.separator();
                            ui.label(
                                RichText::new(format!("Hashrate: {hps} H/s"))
                                    .small()
                                    .strong()
                                    .color(if is_mining { GREEN } else { MUTED }),
                            );
                        });
                    });
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.add_enabled_ui(!is_mining && !is_single, |ui| {
                            ui.label("CPU Threads:");
                            ui.add(
                                egui::Slider::new(&mut self.miner_threads, 1..=self.max_threads)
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
                    ui.horizontal_wrapped(|ui| {
                        if is_mining {
                            if ui.button(RichText::new("Stop Mining").strong().color(RED)).clicked()
                            {
                                self.stop_background_miner();
                            }
                        } else if ui
                            .add_enabled(
                                wallet_open && !is_single,
                                egui::Button::new(
                                    RichText::new("Start Solo Mining").strong().color(GREEN),
                                ),
                            )
                            .clicked()
                        {
                            self.start_background_miner(&snap.used_addr_hashes);
                        }
                        if ui
                            .add_enabled(
                                wallet_open && !is_mining && !is_single,
                                egui::Button::new("Mine 1 Block"),
                            )
                            .clicked()
                        {
                            self.mine_single_block(&snap.used_addr_hashes);
                        }
                        if is_single && ui.button("Cancel 1-Block Mine").clicked() {
                            self.stop_background_miner();
                        }
                        if init_dataset {
                            ui.separator();
                            ui.label(
                                RichText::new("Initializing 2 GB RandomX dataset...").color(YELLOW),
                            );
                        }
                    });

                    ui.add_space(6.0);
                    let display_payout = self
                        .miner
                        .active_payout()
                        .map(|p| (p.hd_index, p.address))
                        .or_else(|| {
                            self.next_unused_receive_preview(snap)
                                .map(|(idx, addr, _)| (idx, addr))
                        });
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Active Mining Payout:").weak().small());
                        match display_payout {
                            Some((idx, addr)) => {
                                let idx_str = idx
                                    .map(|i| format!("[#{i}]"))
                                    .unwrap_or_else(|| "[legacy]".into());
                                badge(ui, &idx_str, GREEN);
                                ui.label(RichText::new(&addr).monospace().small());
                                if ui.small_button("Copy").clicked() {
                                    ui.ctx().copy_text(addr);
                                    self.set_ok("Active mining payout address copied.");
                                }
                            }
                            None => {
                                ui.label(
                                    RichText::new("Open or create a wallet to enable solo mining.")
                                        .weak()
                                        .small(),
                                );
                            }
                        }
                    });
                    ui.label(
                        RichText::new(
                            "Every found block automatically labels its coin & rotates to the next unused even HD receive address (no addresses burned on tip refresh or stop).",
                        )
                        .small()
                        .weak(),
                    );
                });

                // 3. COMPACT NODE SUMMARY
                ui.add_space(10.0);
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("EMBEDDED NODE SUMMARY")
                            .small()
                            .strong()
                            .color(MUTED),
                    );
                    ui.add_space(4.0);
                    ui.columns(2, |cols| {
                        let left_rows = [
                            (
                                "Chain Height",
                                format!("{} (headers: {})", snap.height, snap.header_height),
                            ),
                            ("Tip Hash", short(&snap.tip_hash, 12)),
                            (
                                "Mempool",
                                format!(
                                    "{} txs ({:.1} KB)",
                                    snap.mempool_len,
                                    snap.mempool_bytes as f64 / 1024.0
                                ),
                            ),
                            (
                                "Peers",
                                format!(
                                    "{} active / {} known",
                                    snap.peer_infos.len(),
                                    snap.known_peers.len()
                                ),
                            ),
                        ];
                        let right_rows = [
                            ("UTXO Set", format!("{} active UTXOs", snap.utxo_count)),
                            ("Next Target", format!("0x{:08x}", snap.target_bits)),
                            (
                                "Block Reward",
                                format!("{} / block forever", fmt_xsl_sym(BLOCK_REWARD)),
                            ),
                            (
                                "Fee Presets",
                                format!(
                                    "Min {} · Norm {} · Prio {} gr/B",
                                    snap.fee_presets.min,
                                    snap.fee_presets.normal,
                                    snap.fee_presets.priority
                                ),
                            ),
                        ];
                        for (k, v) in left_rows {
                            cols[0].horizontal(|ui| {
                                ui.label(RichText::new(format!("{k}:")).weak().small());
                                ui.label(RichText::new(v).monospace().small());
                            });
                        }
                        for (k, v) in right_rows {
                            cols[1].horizontal(|ui| {
                                ui.label(RichText::new(format!("{k}:")).weak().small());
                                ui.label(RichText::new(v).monospace().small());
                            });
                        }
                    });
                });

                // 4. RECENT ACTIVITY
                if wallet_open {
                    let local_hist = self
                        .active_wallet
                        .lock()
                        .unwrap()
                        .as_ref()
                        .map(|aw| aw.wallet.tx_history.clone())
                        .unwrap_or_default();
                    let merged = merge_history_rows(&snap.chain_history, &local_hist);
                    ui.add_space(10.0);
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("RECENT ACTIVITY")
                                    .small()
                                    .strong()
                                    .color(MUTED),
                            );
                            if snap.history_scanning {
                                ui.label(
                                    RichText::new("(syncing chain history...)")
                                        .small()
                                        .color(YELLOW),
                                );
                            }
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("View All >").clicked() {
                                        self.tab = Tab::Activity;
                                    }
                                },
                            );
                        });
                        if merged.is_empty() {
                            ui.label(RichText::new("No transactions yet.").weak().small());
                        } else {
                            let mut open_tx: Option<ChainTxHistoryRow> = None;
                            for row in merged.iter().take(8) {
                                ui.horizontal(|ui| {
                                    let status = match row.height {
                                        None if !row.confirmed => {
                                            RichText::new("pending").color(YELLOW).small()
                                        }
                                        Some(h) => RichText::new(format!("#{h}")).color(GREEN).small(),
                                        None => RichText::new("confirmed").color(GREEN).small(),
                                    };
                                    ui.label(status);
                                    badge(ui, row.kind.label(), row.kind.color());
                                    ui.label(
                                        RichText::new(format!(
                                            "{} {TICKER}",
                                            fmt_xsl_signed(row.net_amount)
                                        ))
                                        .color(row.kind.color())
                                        .monospace()
                                        .small(),
                                    );
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new(short(&row.txid_hex, 8))
                                                    .monospace()
                                                    .weak()
                                                    .small(),
                                            )
                                            .frame(false),
                                        )
                                        .on_hover_text("Inspect transaction details")
                                        .clicked()
                                    {
                                        open_tx = Some(row.clone());
                                    }
                                });
                            }
                            if let Some(entry) = open_tx {
                                self.dialog = Some(Dialog::TxDetail {
                                    entry: Box::new(entry),
                                });
                            }
                        }
                    });
                }
            });
    }

    fn tab_activity(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        if !self.is_wallet_open() {
            ui.label(RichText::new("Open a wallet to see its activity.").weak());
            return;
        }
        let local_hist = self
            .active_wallet
            .lock()
            .unwrap()
            .as_ref()
            .map(|aw| aw.wallet.tx_history.clone())
            .unwrap_or_default();
        let merged = merge_history_rows(&snap.chain_history, &local_hist);

        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.view.hist_query)
                    .hint_text("filter txid / address")
                    .desired_width(210.0),
            );
            egui::ComboBox::from_id_salt("hist_dir_combo")
                .selected_text(dir_filter_label(self.view.hist_dir))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.view.hist_dir, 0, "All");
                    ui.selectable_value(&mut self.view.hist_dir, 1, "Received");
                    ui.selectable_value(&mut self.view.hist_dir, 2, "Sent");
                    ui.selectable_value(&mut self.view.hist_dir, 3, "Mined");
                    ui.selectable_value(&mut self.view.hist_dir, 4, "Self");
                });
            ui.label(RichText::new(format!("{} txs", merged.len())).weak().small());
            if snap.history_scanning {
                ui.label(RichText::new("syncing chain history...").small().color(YELLOW));
            }
        });

        if merged.is_empty() {
            ui.add_space(10.0);
            ui.label(RichText::new("No transactions found for this wallet's addresses.").weak());
            return;
        }

        let query = self.view.hist_query.trim().to_lowercase();
        let dir_filter = self.view.hist_dir;
        let rows: Vec<&ChainTxHistoryRow> = merged
            .iter()
            .filter(|row| {
                let dir_ok = match dir_filter {
                    1 => row.kind == HistoryKind::Received,
                    2 => row.kind == HistoryKind::Sent,
                    3 => row.kind == HistoryKind::Mined,
                    4 => row.kind == HistoryKind::SelfTransfer,
                    _ => true,
                };
                let q_ok = query.is_empty()
                    || row.txid_hex.to_lowercase().contains(&query)
                    || row.counterparty.to_lowercase().contains(&query)
                    || row
                        .wallet_outputs
                        .iter()
                        .chain(row.external_outputs.iter())
                        .any(|o| o.addr_hash.to_lowercase().contains(&query));
                dir_ok && q_ok
            })
            .collect();

        if rows.is_empty() {
            ui.add_space(10.0);
            ui.label(RichText::new("No transactions match the filter.").weak());
            return;
        }

        let mut open_tx: Option<ChainTxHistoryRow> = None;
        egui::ScrollArea::vertical()
            .id_salt("activity_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                egui::Grid::new("activity_grid")
                    .num_columns(8)
                    .spacing([12.0, 8.0])
                    .striped(true)
                    .show(ui, |ui| {
                        ui.strong("");
                        ui.strong("Status");
                        ui.strong("Date");
                        ui.strong("Type");
                        ui.strong("Net Amount");
                        ui.strong("Fee");
                        ui.strong("TxID");
                        ui.strong("Block");
                        ui.end_row();
                        for row in rows {
                            let (status, status_color) = if row.confirmed {
                                ("confirmed", GREEN)
                            } else {
                                ("pending", YELLOW)
                            };
                            let dot_rect =
                                egui::Rect::from_min_size(ui.cursor().min, egui::vec2(10.0, 12.0));
                            ui.painter()
                                .circle_filled(dot_rect.center(), 3.5, status_color);
                            ui.allocate_rect(dot_rect, egui::Sense::hover());
                            ui.label(RichText::new(status).color(status_color).small());
                            ui.label(RichText::new(fmt_time(row.timestamp)).weak().small());
                            badge(ui, row.kind.label(), row.kind.color());
                            let amt_color = if row.net_amount > 0 {
                                GREEN
                            } else if row.net_amount < 0 {
                                RED
                            } else {
                                MUTED
                            };
                            ui.label(
                                RichText::new(format!(
                                    "{} {TICKER}",
                                    fmt_xsl_signed(row.net_amount)
                                ))
                                .color(amt_color)
                                .monospace()
                                .small(),
                            );
                            if row.coinbase && row.fee == 0 {
                                ui.label(RichText::new("—").weak().small());
                            } else {
                                ui.label(
                                    RichText::new(format!("{} gr", row.fee))
                                        .monospace()
                                        .weak()
                                        .small(),
                                );
                            }
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(short(&row.txid_hex, 10))
                                            .monospace()
                                            .small(),
                                    )
                                    .frame(false),
                                )
                                .on_hover_text("Open transaction details")
                                .clicked()
                            {
                                open_tx = Some(row.clone());
                            }
                            match row.height {
                                Some(h) => ui.label(
                                    RichText::new(format!("#{h} · {} conf", row.confirmations))
                                        .small(),
                                ),
                                None if row.confirmed => {
                                    ui.label(RichText::new("pruned").small().weak())
                                }
                                None => ui.label(RichText::new("— mempool").small().weak()),
                            };
                            ui.end_row();
                        }
                    });
            });

        if let Some(entry) = open_tx {
            self.dialog = Some(Dialog::TxDetail {
                entry: Box::new(entry),
            });
        }
    }

    fn tab_addresses(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        let keys_snapshot = {
            let guard = self.active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| {
                let recv = aw.wallet.keys.iter().filter(|k| !k.is_change()).count();
                let chg = aw.wallet.keys.len() - recv;
                (aw.wallet.keys.clone(), aw.wallet.labels.clone(), recv, chg)
            })
        };
        let Some((keys, labels, recv_count, chg_count)) = keys_snapshot else {
            ui.label(RichText::new("Open a wallet to see its addresses.").weak());
            return;
        };

        let mut addr_stats: HashMap<Hash32, (u64, usize)> = HashMap::new();
        for s in &snap.utxos {
            let e = addr_stats.entry(s.utxo.output.addr_hash).or_insert((0, 0));
            e.0 = e.0.saturating_add(s.utxo.output.amount);
            e.1 += 1;
        }

        let mut derive_requested = false;
        ui.horizontal_wrapped(|ui| {
            if ui.button("+ Next Receive Address").clicked() {
                derive_requested = true;
            }
            egui::ComboBox::from_id_salt("addr_filter_combo")
                .selected_text(self.view.addr_filter.label())
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.view.addr_filter, AddrFilter::All, "All");
                    ui.selectable_value(&mut self.view.addr_filter, AddrFilter::Receive, "Receive");
                    ui.selectable_value(&mut self.view.addr_filter, AddrFilter::Change, "Change");
                });
            ui.checkbox(&mut self.view.addr_unused_only, "unused only");
            ui.add(
                egui::TextEdit::singleline(&mut self.view.addr_query)
                    .hint_text("filter address or label")
                    .desired_width(180.0),
            );
            ui.label(
                RichText::new(format!("{recv_count} receive · {chg_count} change"))
                    .weak()
                    .small(),
            );
        });

        let query = self.view.addr_query.trim().to_lowercase();
        let filter = self.view.addr_filter;
        let unused_only = self.view.addr_unused_only;

        let rows: Vec<(Option<u32>, bool, String, u64, usize, bool)> = keys
            .iter()
            .filter_map(|k| {
                let is_chg = k.is_change();
                match filter {
                    AddrFilter::Receive if is_chg => return None,
                    AddrFilter::Change if !is_chg => return None,
                    _ => {}
                }
                let h = k.addr_hash_or_zero();
                let (bal, count) = addr_stats.get(&h).copied().unwrap_or((0, 0));
                let used = count > 0 || snap.used_addr_hashes.contains(&h);
                if unused_only && used {
                    return None;
                }
                if !query.is_empty() {
                    let lbl = labels.get(&k.address).map(String::as_str).unwrap_or("");
                    if !k.address.to_lowercase().contains(&query)
                        && !lbl.to_lowercase().contains(&query)
                    {
                        return None;
                    }
                }
                Some((k.index, is_chg, k.address.clone(), bal, count, used))
            })
            .collect();

        let mut qr_for: Option<String> = None;
        let mut copied: Option<String> = None;
        let mut labels_changed = false;

        egui::ScrollArea::vertical()
            .id_salt("addresses_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                egui::Grid::new("addr_table_grid")
                    .num_columns(8)
                    .spacing([10.0, 5.0])
                    .striped(true)
                    .show(ui, |ui| {
                        ui.strong("#");
                        ui.strong("Chain");
                        ui.strong("Address");
                        ui.strong("Label");
                        ui.strong("Balance");
                        ui.strong("Coins");
                        ui.strong("");
                        ui.strong("");
                        ui.end_row();
                        for (idx, is_chg, address, bal, count, used) in rows {
                            let idx_str = idx
                                .map(|i| i.to_string())
                                .unwrap_or_else(|| "legacy".into());
                            ui.label(RichText::new(idx_str).small().monospace());
                            if is_chg {
                                badge(ui, "Change", YELLOW);
                            } else {
                                badge(ui, "Receive", GREEN);
                            }
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(short(&address, 11)).monospace().small(),
                                    )
                                    .frame(false),
                                )
                                .on_hover_text("Copy full address")
                                .clicked()
                            {
                                copied = Some(address.clone());
                            }
                            if self.inline_label_cell(ui, &address, "add label…", 160.0) {
                                labels_changed = true;
                            }
                            let bal_color = if bal > 0 { GREEN } else { MUTED };
                            ui.label(
                                RichText::new(format!("{SYMBOL}{}", fmt_xsl(bal)))
                                    .color(bal_color)
                                    .monospace()
                                    .small(),
                            );
                            ui.label(RichText::new(format!("{count}")).small());
                            if ui.small_button("QR").clicked() {
                                qr_for = Some(address.clone());
                            }
                            ui.label(
                                RichText::new(if used { "used" } else { "new" })
                                    .small()
                                    .weak(),
                            );
                            ui.end_row();
                        }
                    });
            });

        if derive_requested {
            self.derive_next_receive(&snap.used_addr_hashes);
        }
        if labels_changed {
            self.save_active_wallet();
            self.set_ok("Saved address label.");
        }
        if let Some(addr) = copied {
            ui.ctx().copy_text(addr.clone());
            self.set_ok(format!("Copied {}", short(&addr, 10)));
        }
        if let Some(addr) = qr_for {
            self.dialog = Some(Dialog::Qr { address: addr });
        }
    }

    fn tab_coins(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        let (pending_spent, frozen_set) = {
            let guard = self.active_wallet.lock().unwrap();
            match guard.as_ref() {
                Some(aw) => (
                    aw.wallet.pending_spent.clone(),
                    aw.wallet.frozen_outpoints.clone(),
                ),
                None => {
                    ui.label(RichText::new("Open a wallet to manage its coins (UTXOs).").weak());
                    return;
                }
            }
        };

        // Prune selected coins that are no longer live or have been frozen.
        let live_selectable: HashSet<OutPoint> = snap
            .utxos
            .iter()
            .filter(|s| !frozen_set.contains(&s.outpoint))
            .map(|s| s.outpoint)
            .collect();
        self.view.selected_coins = self
            .view
            .selected_coins
            .intersection(&live_selectable)
            .copied()
            .collect();

        let selected_total: u64 = snap
            .utxos
            .iter()
            .filter(|s| {
                self.view.selected_coins.contains(&s.outpoint) && !frozen_set.contains(&s.outpoint)
            })
            .map(|s| s.utxo.output.amount)
            .sum();
        let selected_count = self.view.selected_coins.len();

        let mut jump_to_send = false;
        ui.horizontal_wrapped(|ui| {
            if ui.button("Select all spendable").clicked() {
                self.view.selected_coins = snap
                    .utxos
                    .iter()
                    .filter(|s| {
                        s.mature
                            && !pending_spent.contains(&s.outpoint)
                            && !frozen_set.contains(&s.outpoint)
                    })
                    .map(|s| s.outpoint)
                    .collect();
            }
            if ui.button("Clear").clicked() {
                self.view.selected_coins.clear();
            }
            ui.separator();
            ui.label(
                RichText::new(format!(
                    "{selected_count} selected · {}",
                    fmt_xsl_sym(selected_total),
                ))
                .strong()
                .color(if selected_count > 0 { GREEN } else { MUTED }),
            );
            if snap.frozen_count > 0 {
                ui.separator();
                ui.label(
                    RichText::new(format!(
                        "{} frozen · {}",
                        snap.frozen_count,
                        fmt_xsl_sym(snap.frozen_balance)
                    ))
                    .small()
                    .color(CYAN),
                );
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        selected_count > 0,
                        egui::Button::new(RichText::new("Send Selected >").strong()),
                    )
                    .on_hover_text(
                        "Open Send tab in Coin Control mode spending ONLY the checked UTXOs",
                    )
                    .clicked()
                {
                    self.view.use_selected_coins = true;
                    jump_to_send = true;
                }
            });
        });

        if snap.utxos.is_empty() {
            ui.add_space(10.0);
            ui.label(RichText::new("No live coins owned by this wallet.").weak());
            if jump_to_send {
                self.tab = Tab::Send;
            }
            return;
        }

        let mut sorted: Vec<SpendableUtxo> = snap.utxos.clone();
        sorted.sort_by(|a, b| {
            b.outpoint
                .height
                .cmp(&a.outpoint.height)
                .then(b.outpoint.tx_index.cmp(&a.outpoint.tx_index))
                .then(a.outpoint.out_index.cmp(&b.outpoint.out_index))
        });

        let mut wallet_mutated = false;
        let mut status_msg: Option<String> = None;

        egui::ScrollArea::vertical()
            .id_salt("coins_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                egui::Grid::new("coins_grid")
                    .num_columns(7)
                    .spacing([10.0, 5.0])
                    .striped(true)
                    .show(ui, |ui| {
                        ui.strong("");
                        ui.strong("Outpoint");
                        ui.strong("Label");
                        ui.strong("Address");
                        ui.strong("Amount");
                        ui.strong("Status");
                        ui.strong("Freeze");
                        ui.end_row();

                        for s in &sorted {
                            let op = s.outpoint;
                            let key = outpoint_key(&op);
                            let frozen = frozen_set.contains(&op);
                            let pending = pending_spent.contains(&op);
                            let selectable = s.mature && !pending && !frozen;
                            let mut sel = !frozen && self.view.selected_coins.contains(&op);

                            let resp = ui
                                .add_enabled(selectable, egui::Checkbox::without_text(&mut sel))
                                .on_hover_text(if frozen {
                                    "Unfreeze this UTXO before spending"
                                } else if !s.mature {
                                    "Coinbase UTXO is not yet mature"
                                } else if pending {
                                    "UTXO is spent by a pending transaction"
                                } else {
                                    "Include in coin control selection"
                                });
                            if resp.changed() {
                                if sel {
                                    self.view.selected_coins.insert(op);
                                } else {
                                    self.view.selected_coins.remove(&op);
                                }
                            }

                            ui.label(
                                RichText::new(&key)
                                    .monospace()
                                    .small()
                                    .color(if frozen {
                                        MUTED
                                    } else {
                                        ui.visuals().text_color()
                                    }),
                            );

                            if self.inline_label_cell(ui, &key, "label UTXO…", 150.0) {
                                wallet_mutated = true;
                                status_msg = Some(format!("Updated label for {key}"));
                            }

                            let addr_str = format_address(
                                s.utxo.output.addr_version,
                                &s.utxo.output.addr_hash,
                            );
                            ui.label(
                                RichText::new(short(&addr_str, 8))
                                    .monospace()
                                    .small()
                                    .color(if frozen {
                                        MUTED
                                    } else {
                                        ui.visuals().text_color()
                                    }),
                            );

                            let amt_color = if frozen {
                                CYAN
                            } else if !s.mature {
                                YELLOW
                            } else if pending {
                                BLUE
                            } else {
                                GREEN
                            };
                            ui.label(
                                RichText::new(fmt_xsl_sym(s.utxo.output.amount))
                                    .color(amt_color)
                                    .monospace(),
                            );

                            ui.horizontal(|ui| {
                                if frozen {
                                    badge(ui, "FROZEN", CYAN);
                                }
                                if s.utxo.is_coinbase {
                                    badge(ui, "coinbase", MUTED);
                                }
                                if !s.mature {
                                    badge(ui, "immature", YELLOW);
                                }
                                if pending {
                                    badge(ui, "pending", BLUE);
                                }
                                if !frozen && s.mature && !pending && !s.utxo.is_coinbase {
                                    ui.label(RichText::new("spendable").small().weak());
                                }
                            });

                            let freeze_label = if frozen { "Unfreeze" } else { "Freeze" };
                            if ui.small_button(freeze_label).clicked() {
                                {
                                    let mut guard = self.active_wallet.lock().unwrap();
                                    if let Some(aw) = guard.as_mut() {
                                        if frozen {
                                            aw.wallet.unfreeze_outpoint(&op);
                                            status_msg = Some(format!("Unfroze UTXO {key}"));
                                        } else {
                                            aw.wallet.freeze_outpoint(op);
                                            self.view.selected_coins.remove(&op);
                                            status_msg = Some(format!("Froze UTXO {key}"));
                                        }
                                    }
                                }
                                wallet_mutated = true;
                            }
                            ui.end_row();
                        }
                    });
            });

        if wallet_mutated {
            self.save_active_wallet();
            self.mark_wallet_dirty();
            if let Some(msg) = status_msg {
                self.set_ok(msg);
            }
        }
        if jump_to_send {
            self.tab = Tab::Send;
        }
    }

    fn tab_send(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        if !self.is_wallet_open() {
            ui.label(RichText::new("Open a wallet to send funds.").weak());
            return;
        }
        let presets = snap.fee_presets;
        let spendable_unfrozen = snap.wallet_balance.map(|b| b.spendable).unwrap_or(0);

        egui::ScrollArea::vertical()
            .id_salt("send_tab_scroll")
            .show(ui, |ui| {
                let parsed_recipient = parse_address(self.view.send_to.trim());

                egui::Grid::new("send_form_grid")
                    .num_columns(2)
                    .spacing([12.0, 10.0])
                    .show(ui, |ui| {
                        ui.label("Pay to address");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.view.send_to)
                                    .hint_text("xsl1:... or xsl2:...  (Ctrl+V to paste)")
                                    .desired_width(430.0),
                            );
                            match &parsed_recipient {
                                Ok((v, _)) if *v == ADDR_VERSION_SQISIGN_L1 => {
                                    badge(ui, "xsl1: single-sig", GREEN);
                                }
                                Ok((v, _)) if *v == ADDR_VERSION_MULTISIG_SQISIGN_L1 => {
                                    badge(ui, "xsl2: multisig", BLUE);
                                }
                                Ok(_) => {
                                    badge(ui, "valid", GREEN);
                                }
                                Err(_) if !self.view.send_to.trim().is_empty() => {
                                    badge(ui, "invalid address", RED);
                                }
                                Err(_) => {}
                            }
                        });
                        ui.end_row();

                        ui.label(format!("Amount ({SYMBOL} {TICKER})"));
                        ui.horizontal(|ui| {
                            let amt_resp = ui.add(
                                egui::TextEdit::singleline(&mut self.view.send_amount)
                                    .hint_text(if self.view.send_max {
                                        "Sweeping maximum (zero change)"
                                    } else {
                                        "0.00"
                                    })
                                    .desired_width(180.0),
                            );
                            if amt_resp.changed() && self.view.send_max {
                                self.view.send_max = false;
                            }
                            let max_btn = ui
                                .selectable_label(
                                    self.view.send_max,
                                    RichText::new("Send Max").strong(),
                                )
                                .on_hover_text(
                                    "Sweep all selected coins (or all mature unfrozen coins) minus exact fee with zero change",
                                );
                            if max_btn.clicked() {
                                self.view.send_max = !self.view.send_max;
                                if self.view.send_max {
                                    self.view.send_amount.clear();
                                }
                            }
                            ui.label(
                                RichText::new(format!(
                                    "spendable: {}",
                                    fmt_xsl_sym(spendable_unfrozen)
                                ))
                                .weak()
                                .small(),
                            );
                        });
                        ui.end_row();

                        ui.label("Fee rate (grains/B)");
                        ui.vertical(|ui| {
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .selectable_label(
                                        self.view.send_fee_rate == presets.min,
                                        format!("Min ({} gr/B)", presets.min),
                                    )
                                    .clicked()
                                {
                                    self.view.send_fee_rate = presets.min;
                                    self.view.send_fee_rate_text = presets.min.to_string();
                                }
                                if ui
                                    .selectable_label(
                                        self.view.send_fee_rate == presets.normal,
                                        format!("Normal ({} gr/B)", presets.normal),
                                    )
                                    .clicked()
                                {
                                    self.view.send_fee_rate = presets.normal;
                                    self.view.send_fee_rate_text = presets.normal.to_string();
                                }
                                if ui
                                    .selectable_label(
                                        self.view.send_fee_rate == presets.priority,
                                        format!("Priority ({} gr/B)", presets.priority),
                                    )
                                    .clicked()
                                {
                                    self.view.send_fee_rate = presets.priority;
                                    self.view.send_fee_rate_text = presets.priority.to_string();
                                }
                                let mp_note = if presets.mempool_txs > 0 {
                                    format!("live from {} mempool tx(s)", presets.mempool_txs)
                                } else {
                                    "mempool empty (min relay 1 gr/B)".into()
                                };
                                ui.label(RichText::new(mp_note).weak().small());
                            });
                            ui.horizontal(|ui| {
                                let slider_max = 50u64.max(presets.priority.saturating_mul(2));
                                let mut slider_val = self
                                    .view
                                    .send_fee_rate
                                    .clamp(MIN_RELAY_FEE_PER_BYTE, slider_max);
                                if ui
                                    .add(
                                        egui::Slider::new(
                                            &mut slider_val,
                                            MIN_RELAY_FEE_PER_BYTE..=slider_max,
                                        )
                                        .suffix(" gr/B"),
                                    )
                                    .changed()
                                {
                                    self.view.send_fee_rate = slider_val;
                                    self.view.send_fee_rate_text = slider_val.to_string();
                                }
                                ui.label(RichText::new("Exact:").small().weak());
                                let exact_resp = ui.add(
                                    egui::TextEdit::singleline(&mut self.view.send_fee_rate_text)
                                        .desired_width(64.0),
                                );
                                if exact_resp.changed() {
                                    if let Ok(v) = self.view.send_fee_rate_text.trim().parse::<u64>()
                                    {
                                        self.view.send_fee_rate = v.max(MIN_RELAY_FEE_PER_BYTE);
                                    }
                                }
                                if exact_resp.lost_focus() {
                                    let clamped = self
                                        .view
                                        .send_fee_rate_text
                                        .trim()
                                        .parse::<u64>()
                                        .unwrap_or(MIN_RELAY_FEE_PER_BYTE)
                                        .max(MIN_RELAY_FEE_PER_BYTE);
                                    self.view.send_fee_rate = clamped;
                                    self.view.send_fee_rate_text = clamped.to_string();
                                }
                            });
                        });
                        ui.end_row();
                    });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.checkbox(
                        &mut self.view.use_selected_coins,
                        "Coin control: spend ONLY coins checked in the Coins tab",
                    );
                    if self.view.use_selected_coins {
                        let sel_sum: u64 = snap
                            .utxos
                            .iter()
                            .filter(|s| {
                                self.view.selected_coins.contains(&s.outpoint) && s.mature
                            })
                            .map(|s| s.utxo.output.amount)
                            .sum();
                        badge(
                            ui,
                            &format!(
                                "{} coin(s) · {}",
                                self.view.selected_coins.len(),
                                fmt_xsl_sym(sel_sum)
                            ),
                            BLUE,
                        );
                    }
                });

                let (preview_ver, preview_hash) = match &parsed_recipient {
                    Ok((v, h)) => (*v, *h),
                    Err(_) => (ADDR_VERSION_SQISIGN_L1, [0u8; 32]),
                };
                let preview_res = self.build_send_preview(snap, preview_ver, preview_hash);

                ui.add_space(10.0);
                egui::Frame::new()
                    .fill(ui.visuals().faint_bg_color)
                    .corner_radius(8.0)
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        ui.label(RichText::new("LIVE TRANSACTION PREVIEW").strong().small());
                        ui.separator();
                        match &preview_res {
                            Ok((_chosen, preview)) => {
                                egui::Grid::new("tx_preview_grid")
                                    .num_columns(2)
                                    .spacing([18.0, 5.0])
                                    .show(ui, |ui| {
                                        ui.label(RichText::new("Send Amount").weak());
                                        ui.label(
                                            RichText::new(fmt_xsl_sym(preview.send_amount))
                                                .monospace()
                                                .strong()
                                                .color(GREEN),
                                        );
                                        ui.end_row();

                                        ui.label(RichText::new("Tx Size").weak());
                                        ui.label(
                                            RichText::new(format!(
                                                "{} bytes ({} in -> {} out)",
                                                preview.exact_bytes,
                                                preview.input_count,
                                                preview.output_count
                                            ))
                                            .monospace(),
                                        );
                                        ui.end_row();

                                        ui.label(RichText::new("Fee Rate").weak());
                                        ui.label(
                                            RichText::new(format!(
                                                "{:.2} gr/B (target {} gr/B)",
                                                preview.effective_fee_rate,
                                                self.view.send_fee_rate
                                            ))
                                            .monospace(),
                                        );
                                        ui.end_row();

                                        ui.label(RichText::new("Total Fee").weak());
                                        ui.label(
                                            RichText::new(format!(
                                                "{} grains ({})",
                                                preview.fee,
                                                fmt_xsl_sym(preview.fee)
                                            ))
                                            .monospace()
                                            .color(YELLOW),
                                        );
                                        ui.end_row();

                                        ui.label(RichText::new("Change").weak());
                                        if preview.change_amount > 0 {
                                            ui.label(
                                                RichText::new(format!(
                                                    "{} (fresh odd HD change address)",
                                                    fmt_xsl_sym(preview.change_amount)
                                                ))
                                                .monospace(),
                                            );
                                        } else if preview.change_absorbed_as_fee > 0 {
                                            ui.label(
                                                RichText::new(format!(
                                                    "0 (sub-dust remainder of {} gr < {DUST_FLOOR} gr absorbed into fee)",
                                                    preview.change_absorbed_as_fee
                                                ))
                                                .color(YELLOW)
                                                .small(),
                                            );
                                        } else {
                                            ui.label(
                                                RichText::new("0 (exact sweep / zero change)")
                                                    .color(GREEN)
                                                    .small(),
                                            );
                                        }
                                        ui.end_row();

                                        ui.label(RichText::new("Total Out (Amount + Fee)").weak());
                                        ui.label(
                                            RichText::new(fmt_xsl_sym(
                                                preview.send_amount.saturating_add(preview.fee),
                                            ))
                                            .monospace()
                                            .strong(),
                                        );
                                        ui.end_row();
                                    });
                            }
                            Err(e) => {
                                ui.colored_label(
                                    if self.view.send_amount.trim().is_empty()
                                        && !self.view.send_max
                                    {
                                        MUTED
                                    } else {
                                        RED
                                    },
                                    e,
                                );
                            }
                        }
                    });

                ui.add_space(12.0);
                let can_review = parsed_recipient.is_ok() && preview_res.is_ok();
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            can_review,
                            egui::Button::new(
                                RichText::new("  Review & Sign Transaction  ").strong(),
                            ),
                        )
                        .clicked()
                    {
                        if let (Ok((ver, hash)), Ok((chosen, preview))) =
                            (parsed_recipient, preview_res)
                        {
                            self.dialog = Some(Dialog::ConfirmSend {
                                to: self.view.send_to.trim().to_string(),
                                recipient_version: ver,
                                recipient_hash: hash,
                                selected_utxos: chosen,
                                preview,
                                send_max: self.view.send_max,
                                fee_rate: self.view.send_fee_rate.max(MIN_RELAY_FEE_PER_BYTE),
                                coin_control: self.view.use_selected_coins,
                                verified_step: false,
                            });
                        }
                    }
                    ui.label(
                        RichText::new("Relayed in Dandelion++ stem phase over the embedded node.")
                            .small()
                            .weak(),
                    );
                });
            });
    }

    fn tab_receive(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        if !self.is_wallet_open() {
            ui.label(RichText::new("Open a wallet to receive funds.").weak());
            return;
        }
        let preview = self.next_unused_receive_preview(snap);
        let mut derive = false;
        let mut copied: Option<String> = None;
        let mut qr_for: Option<String> = None;

        let keys_and_labels = {
            let guard = self.active_wallet.lock().unwrap();
            guard
                .as_ref()
                .map(|aw| (aw.wallet.keys.clone(), aw.wallet.labels.clone()))
                .unwrap_or_default()
        };
        let mut addr_stats: HashMap<Hash32, (u64, usize)> = HashMap::new();
        for s in &snap.utxos {
            let e = addr_stats.entry(s.utxo.output.addr_hash).or_insert((0, 0));
            e.0 = e.0.saturating_add(s.utxo.output.amount);
            e.1 += 1;
        }

        egui::ScrollArea::vertical()
            .id_salt("receive_tab_scroll")
            .show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Next unused receiving address (even HD index)").strong(),
                    );
                    match &preview {
                        Some((idx, addr, lbl)) => {
                            ui.horizontal(|ui| {
                                let idx_str = idx
                                    .map(|i| format!("#{i}"))
                                    .unwrap_or_else(|| "legacy".into());
                                badge(ui, &idx_str, GREEN);
                                ui.label(RichText::new(addr).monospace().size(15.0));
                            });
                            if let Some(l) = lbl {
                                ui.label(RichText::new(format!("Label: {l}")).color(BLUE).small());
                            }
                            ui.horizontal(|ui| {
                                if ui.button("Copy").clicked() {
                                    copied = Some(addr.clone());
                                }
                                if ui
                                    .button("+ Next Receive Address")
                                    .on_hover_text(
                                        "Derive a fresh even HD receiving address (skips already-used indices)",
                                    )
                                    .clicked()
                                {
                                    derive = true;
                                }
                            });
                            ui.add_space(10.0);
                            qr_ui(ui, addr, 210.0);
                        }
                        None => {
                            ui.label(RichText::new("No addresses yet.").weak());
                            if ui.button("Derive first address").clicked() {
                                derive = true;
                            }
                        }
                    }
                });

                section_label(ui, "RECENT ADDRESSES");
                ui.checkbox(
                    &mut self.view.recv_show_change,
                    "Show change addresses (odd HD indices)",
                );
                egui::Grid::new("recv_recent_grid")
                    .num_columns(6)
                    .spacing([12.0, 4.0])
                    .striped(true)
                    .show(ui, |ui| {
                        ui.strong("#");
                        ui.strong("Chain");
                        ui.strong("Address");
                        ui.strong("Label");
                        ui.strong("Balance");
                        ui.strong("");
                        ui.end_row();
                        for k in keys_and_labels
                            .0
                            .iter()
                            .filter(|k| self.view.recv_show_change || !k.is_change())
                            .rev()
                            .take(15)
                        {
                            let (bal, _) = addr_stats
                                .get(&k.addr_hash_or_zero())
                                .copied()
                                .unwrap_or((0, 0));
                            ui.label(
                                RichText::new(
                                    k.index
                                        .map(|i| i.to_string())
                                        .unwrap_or_else(|| "legacy".into()),
                                )
                                .small()
                                .monospace(),
                            );
                            if k.is_change() {
                                badge(ui, "Change", YELLOW);
                            } else {
                                badge(ui, "Receive", GREEN);
                            }
                            ui.label(RichText::new(&k.address).monospace().small());
                            ui.label(
                                RichText::new(
                                    keys_and_labels
                                        .1
                                        .get(&k.address)
                                        .map(String::as_str)
                                        .unwrap_or("—"),
                                )
                                .small()
                                .weak(),
                            );
                            ui.label(
                                RichText::new(format!("{SYMBOL}{}", fmt_xsl(bal)))
                                    .monospace()
                                    .small(),
                            );
                            if ui.small_button("QR").clicked() {
                                qr_for = Some(k.address.clone());
                            }
                            ui.end_row();
                        }
                    });
            });

        if let Some(addr) = copied {
            ui.ctx().copy_text(addr);
            self.set_ok("Receiving address copied to clipboard.");
        }
        if let Some(addr) = qr_for {
            self.dialog = Some(Dialog::Qr { address: addr });
        }
        if derive {
            self.derive_next_receive(&snap.used_addr_hashes);
        }
    }

    fn tab_multisig(&mut self, ui: &mut Ui) {
        let mut status_update: Option<(bool, String)> = None;
        let mut copy_text_req: Option<String> = None;
        let mut qr_req: Option<String> = None;
        let mut jump_send_to: Option<String> = None;
        let mut refresh_vault = false;
        let mut sign_active = false;
        let mut broadcast_final = false;

        let local_keys: Vec<(Option<u32>, bool, String, String)> = {
            let guard = self.active_wallet.lock().unwrap();
            guard
                .as_ref()
                .map(|aw| {
                    aw.wallet
                        .keys
                        .iter()
                        .map(|k| (k.index, k.is_change(), k.address.clone(), k.pubkey_hex.clone()))
                        .collect()
                })
                .unwrap_or_default()
        };
        let wallet_open = !local_keys.is_empty();

        egui::ScrollArea::vertical()
            .id_salt("multisig_tab_scroll")
            .show(ui, |ui| {
                section_label(ui, "1. DERIVE M-OF-N MULTISIG VAULT (xsl2:)");

                if wallet_open {
                    if self.multisig.local_key_idx >= local_keys.len() {
                        self.multisig.local_key_idx = 0;
                    }
                    let sel = &local_keys[self.multisig.local_key_idx];
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("My cosigner key:").weak());
                        egui::ComboBox::from_id_salt("ms_local_key_combo")
                            .selected_text(format!(
                                "#{} ({})",
                                sel.0
                                    .map(|i| i.to_string())
                                    .unwrap_or_else(|| "legacy".into()),
                                short(&sel.2, 6)
                            ))
                            .show_ui(ui, |ui| {
                                for (idx, k) in local_keys.iter().enumerate() {
                                    let lbl = format!(
                                        "#{} ({}) {}",
                                        k.0.map(|i| i.to_string())
                                            .unwrap_or_else(|| "legacy".into()),
                                        if k.1 { "change" } else { "recv" },
                                        short(&k.2, 6)
                                    );
                                    ui.selectable_value(&mut self.multisig.local_key_idx, idx, lbl);
                                }
                            });
                        let pk_hex = local_keys[self.multisig.local_key_idx].3.clone();
                        ui.label(RichText::new(short(&pk_hex, 12)).monospace().small());
                        if ui.button("Copy my pubkey").clicked() {
                            copy_text_req = Some(pk_hex.clone());
                            status_update =
                                Some((false, "Copied 83-byte SQIsign pubkey hex.".into()));
                        }
                        if ui.button("+ Add to vault").clicked() {
                            if self.multisig.append_pubkey_hex(&pk_hex) {
                                status_update = Some((
                                    false,
                                    "Added active wallet pubkey to vault list.".into(),
                                ));
                            } else {
                                status_update =
                                    Some((false, "Pubkey is already in the list.".into()));
                            }
                        }
                    });
                } else {
                    ui.label(
                        RichText::new(
                            "Open a wallet on the left to export its pubkey or sign PartialTx bundles.",
                        )
                        .weak()
                        .small(),
                    );
                }

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("Threshold (M):");
                    ui.add(
                        egui::DragValue::new(&mut self.multisig.threshold)
                            .range(1..=MAX_MULTISIG_KEYS as u8),
                    );
                    let n_keys = multisig::parse_pubkey_lines(&self.multisig.pubkeys_text).len();
                    ui.label(
                        RichText::new(format!(
                            "of {n_keys} cosigner pubkey(s) (max {MAX_MULTISIG_KEYS})"
                        ))
                        .weak(),
                    );
                });
                ui.label(
                    RichText::new(
                        "Cosigner 83-byte SQIsign public keys (one 166-char hex string per line):",
                    )
                    .small()
                    .weak(),
                );
                ui.add(
                    egui::TextEdit::multiline(&mut self.multisig.pubkeys_text)
                        .desired_width(f32::INFINITY)
                        .desired_rows(4)
                        .font(egui::TextStyle::Monospace)
                        .hint_text(
                            "<166-hex cosigner 1 pubkey>\n<166-hex cosigner 2 pubkey>\n<166-hex cosigner 3 pubkey>",
                        ),
                );
                ui.horizontal(|ui| {
                    if ui
                        .button(RichText::new("Derive xsl2: Vault Address").strong())
                        .clicked()
                    {
                        match self.multisig.derive_vault() {
                            Ok((desc, addr)) => {
                                status_update = Some((
                                    false,
                                    format!(
                                        "Derived {}-of-{} vault {}",
                                        desc.threshold,
                                        desc.pubkeys.len(),
                                        short(&addr, 12)
                                    ),
                                ));
                            }
                            Err(e) => {
                                status_update =
                                    Some((true, format!("Vault derivation error: {e}")));
                            }
                        }
                    }
                    if let Some(e) = &self.multisig.derive_error {
                        ui.colored_label(RED, e);
                    }
                });

                if let Some(vault_addr) = self.multisig.derived_address.clone() {
                    ui.add_space(6.0);
                    egui::Frame::new()
                        .fill(ui.visuals().faint_bg_color)
                        .corner_radius(6.0)
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                badge(ui, "xsl2: VAULT", BLUE);
                                ui.label(RichText::new(&vault_addr).monospace().strong());
                            });
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                if ui.button("Copy Vault Address").clicked() {
                                    copy_text_req = Some(vault_addr.clone());
                                    status_update =
                                        Some((false, "Copied xsl2: vault address.".into()));
                                }
                                if ui.button("QR").clicked() {
                                    qr_req = Some(vault_addr.clone());
                                }
                                if wallet_open && ui.button("Send to Vault >").clicked() {
                                    jump_send_to = Some(vault_addr.clone());
                                }
                                if ui.button("Refresh Vault UTXOs").clicked() {
                                    refresh_vault = true;
                                }
                            });

                            if let Some(e) = &self.multisig.vault_error {
                                ui.colored_label(RED, e);
                            }
                            if !self.multisig.vault_utxos.is_empty() {
                                let mature_sum: u64 = self
                                    .multisig
                                    .vault_utxos
                                    .iter()
                                    .filter(|u| u.mature)
                                    .map(|u| u.utxo.output.amount)
                                    .sum();
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(format!(
                                        "Vault live UTXOs: {} ({} mature)",
                                        self.multisig.vault_utxos.len(),
                                        fmt_xsl_sym(mature_sum)
                                    ))
                                    .color(GREEN)
                                    .small(),
                                );
                                ui.horizontal_wrapped(|ui| {
                                    ui.label("Propose spend to:");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.multisig.propose_to)
                                            .hint_text("xsl1:... or xsl2:...")
                                            .desired_width(240.0),
                                    );
                                    ui.label("Amount:");
                                    ui.add(
                                        egui::TextEdit::singleline(
                                            &mut self.multisig.propose_amount,
                                        )
                                        .hint_text("0.00")
                                        .desired_width(90.0),
                                    );
                                    ui.label("gr/B:");
                                    ui.add(
                                        egui::DragValue::new(&mut self.multisig.propose_fee_rate)
                                            .range(MIN_RELAY_FEE_PER_BYTE..=1000),
                                    );
                                    if ui.button("Propose PartialTx").clicked() {
                                        match parse_scruples(&self.multisig.propose_amount) {
                                            Ok(amt) if amt > 0 => {
                                                let to = self.multisig.propose_to.clone();
                                                let rate = self.multisig.propose_fee_rate;
                                                match self
                                                    .multisig
                                                    .propose_vault_spend(&to, amt, rate)
                                                {
                                                    Ok(fee) => {
                                                        status_update = Some((
                                                            false,
                                                            format!(
                                                                "Proposed PartialTx (fee {fee} grains); ready for cosigners."
                                                            ),
                                                        ));
                                                    }
                                                    Err(e) => {
                                                        status_update = Some((
                                                            true,
                                                            format!("Propose failed: {e}"),
                                                        ));
                                                    }
                                                }
                                            }
                                            _ => {
                                                status_update = Some((
                                                    true,
                                                    "Enter a valid XSL amount to propose.".into(),
                                                ));
                                            }
                                        }
                                    }
                                });
                            }
                        });
                }

                section_label(ui, "2. COSIGN PARTIAL TRANSACTION (PartialTx JSON)");
                ui.horizontal_wrapped(|ui| {
                    ui.label("File:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.multisig.partial_file_path)
                            .hint_text("./partial-tx.json")
                            .desired_width(260.0),
                    );
                    if ui.button("Load File").clicked() {
                        let p = PathBuf::from(self.multisig.partial_file_path.trim());
                        match self.multisig.load_partial_file(&p) {
                            Ok(()) => {
                                status_update = Some((
                                    false,
                                    format!("Loaded PartialTx from {}", p.display()),
                                ));
                            }
                            Err(e) => {
                                self.multisig.partial_error = Some(e.clone());
                                status_update =
                                    Some((true, format!("Load PartialTx failed: {e}")));
                            }
                        }
                    }
                    if ui.button("Parse JSON Below").clicked() {
                        let raw = self.multisig.partial_json_input.clone();
                        match self.multisig.load_partial_json(&raw) {
                            Ok(()) => {
                                status_update =
                                    Some((false, "Loaded & validated PartialTx JSON.".into()));
                            }
                            Err(e) => {
                                self.multisig.partial_error = Some(e.clone());
                                status_update = Some((true, format!("Invalid PartialTx: {e}")));
                            }
                        }
                    }
                });

                ui.add(
                    egui::TextEdit::multiline(&mut self.multisig.partial_json_input)
                        .desired_width(f32::INFINITY)
                        .desired_rows(6)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("Paste PartialTx JSON here or load from file..."),
                );

                if let Some(e) = &self.multisig.partial_error {
                    ui.colored_label(RED, e);
                }

                if let Some(summary_res) = self.multisig.summary() {
                    ui.add_space(6.0);
                    match summary_res {
                        Ok(sum) => {
                            egui::Frame::new()
                                .fill(ui.visuals().faint_bg_color)
                                .corner_radius(6.0)
                                .inner_margin(10.0)
                                .show(ui, |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(RichText::new("TxID:").weak());
                                        ui.label(
                                            RichText::new(short(&sum.txid_hex, 12))
                                                .monospace()
                                                .small(),
                                        );
                                        ui.separator();
                                        ui.label(RichText::new("Sighash:").weak());
                                        ui.label(
                                            RichText::new(short(&sum.sighash_hex, 10))
                                                .monospace()
                                                .small(),
                                        );
                                    });
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(RichText::new("In:").weak());
                                        ui.label(
                                            RichText::new(fmt_xsl_sym(sum.total_in)).monospace(),
                                        );
                                        ui.separator();
                                        ui.label(RichText::new("Out:").weak());
                                        ui.label(
                                            RichText::new(fmt_xsl_sym(sum.total_out)).monospace(),
                                        );
                                        ui.separator();
                                        ui.label(RichText::new("Fee:").weak());
                                        ui.label(
                                            RichText::new(format!(
                                                "{} gr ({})",
                                                sum.fee,
                                                fmt_xsl_sym(sum.fee)
                                            ))
                                            .monospace()
                                            .color(YELLOW),
                                        );
                                    });

                                    if let Some(ptx) = self.multisig.partial_tx.as_ref() {
                                        ui.add_space(4.0);
                                        ui.label(RichText::new("Outputs:").small().strong());
                                        for (i, o) in ptx.outputs.iter().enumerate() {
                                            let a = format_output_addr(o.addr_version, &o.addr_hash);
                                            ui.label(
                                                RichText::new(format!(
                                                    "  #{i}  {}  ->  {}",
                                                    fmt_xsl_sym(o.amount),
                                                    short(&a, 14)
                                                ))
                                                .monospace()
                                                .small(),
                                            );
                                        }
                                    }

                                    ui.add_space(6.0);
                                    ui.label(RichText::new("Signature Progress:").small().strong());
                                    for (addr, valid, needed) in &sum.progress {
                                        ui.horizontal(|ui| {
                                            let ok = *needed > 0 && *valid >= *needed;
                                            badge(
                                                ui,
                                                &format!("{valid}/{needed} sigs"),
                                                if ok { GREEN } else { YELLOW },
                                            );
                                            ui.label(
                                                RichText::new(short(addr, 14)).monospace().small(),
                                            );
                                        });
                                    }

                                    ui.add_space(8.0);
                                    ui.horizontal_wrapped(|ui| {
                                        if ui
                                            .add_enabled(
                                                wallet_open,
                                                egui::Button::new(
                                                    RichText::new("Sign with Active Wallet")
                                                        .strong(),
                                                ),
                                            )
                                            .clicked()
                                        {
                                            sign_active = true;
                                        }
                                        if ui.button("Copy PartialTx JSON").clicked() {
                                            copy_text_req =
                                                Some(self.multisig.partial_json_input.clone());
                                            status_update = Some((
                                                false,
                                                "Copied PartialTx JSON to clipboard.".into(),
                                            ));
                                        }
                                        if ui
                                            .add_enabled(
                                                sum.ready_to_finalize,
                                                egui::Button::new(
                                                    RichText::new("Finalize & Broadcast")
                                                        .strong()
                                                        .color(GREEN),
                                                ),
                                            )
                                            .on_hover_text(if !sum.ready_to_finalize {
                                                "Collect required threshold signatures before finalizing"
                                            } else {
                                                "Finalize canonical TxAuth and broadcast via the embedded node"
                                            })
                                            .clicked()
                                        {
                                            broadcast_final = true;
                                        }
                                    });

                                    ui.add_space(6.0);
                                    ui.horizontal(|ui| {
                                        ui.label("Save JSON to:");
                                        ui.add(
                                            egui::TextEdit::singleline(
                                                &mut self.multisig.save_file_path,
                                            )
                                            .desired_width(220.0),
                                        );
                                        if ui.button("Save File").clicked() {
                                            if let Some(ptx) = self.multisig.partial_tx.as_ref() {
                                                let p =
                                                    PathBuf::from(self.multisig.save_file_path.trim());
                                                match ptx.save(&p) {
                                                    Ok(()) => {
                                                        status_update = Some((
                                                            false,
                                                            format!(
                                                                "Saved PartialTx to {}",
                                                                p.display()
                                                            ),
                                                        ));
                                                    }
                                                    Err(e) => {
                                                        status_update = Some((
                                                            true,
                                                            format!("Save failed: {e}"),
                                                        ));
                                                    }
                                                }
                                            }
                                        }
                                    });

                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new("Merge Cosigner Signatures:").small().strong(),
                                    );
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(
                                                &mut self.multisig.merge_file_path,
                                            )
                                            .hint_text("./cosigner-partial.json")
                                            .desired_width(220.0),
                                        );
                                        if ui.button("Merge File").clicked() {
                                            let p =
                                                PathBuf::from(self.multisig.merge_file_path.trim());
                                            match self.multisig.merge_file(&p) {
                                                Ok(n) => {
                                                    status_update = Some((
                                                        false,
                                                        format!(
                                                            "Merged {n} new signature(s) from {}",
                                                            p.display()
                                                        ),
                                                    ));
                                                }
                                                Err(e) => {
                                                    status_update = Some((
                                                        true,
                                                        format!("Merge failed: {e}"),
                                                    ));
                                                }
                                            }
                                        }
                                    });
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(
                                                &mut self.multisig.merge_json_input,
                                            )
                                            .hint_text("or paste cosigner PartialTx JSON here...")
                                            .desired_width(340.0),
                                        );
                                        if ui.button("Merge JSON").clicked() {
                                            let raw = self.multisig.merge_json_input.clone();
                                            match self.multisig.merge_json(&raw) {
                                                Ok(n) => {
                                                    self.multisig.merge_json_input.clear();
                                                    status_update = Some((
                                                        false,
                                                        format!("Merged {n} new signature(s)."),
                                                    ));
                                                }
                                                Err(e) => {
                                                    status_update = Some((
                                                        true,
                                                        format!("Merge failed: {e}"),
                                                    ));
                                                }
                                            }
                                        }
                                    });
                                });
                        }
                        Err(e) => {
                            ui.colored_label(RED, e);
                        }
                    }
                }
            });

        if let Some(txt) = copy_text_req {
            ui.ctx().copy_text(txt);
        }
        if let Some(addr) = qr_req {
            self.dialog = Some(Dialog::Qr { address: addr });
        }
        if let Some(addr) = jump_send_to {
            self.view.send_to = addr;
            self.tab = Tab::Send;
        }
        if sign_active {
            let guard = self.active_wallet.lock().unwrap();
            if let Some(aw) = guard.as_ref() {
                match self.multisig.sign_loaded(&aw.wallet) {
                    Ok(added) => {
                        status_update = Some((
                            false,
                            format!("Added {added} SQIsign signature(s) from '{}'.", aw.name),
                        ));
                    }
                    Err(e) => status_update = Some((true, format!("Sign failed: {e}"))),
                }
            }
        }
        if refresh_vault {
            if let Some(desc) = self.multisig.derived_descriptor.clone() {
                if let Ok(h) = desc.addr_hash() {
                    match self.ctx.chain.try_lock() {
                        Ok(c) => {
                            let next_h = c.height().saturating_add(1);
                            let maturity = c.params.coinbase_maturity;
                            let utxos: Vec<SpendableUtxo> = c
                                .utxos_for_addresses(&[h])
                                .into_iter()
                                .map(|(op, u)| SpendableUtxo {
                                    mature: !u.is_coinbase
                                        || next_h >= op.height.saturating_add(maturity),
                                    outpoint: op,
                                    utxo: u,
                                })
                                .collect();
                            drop(c);
                            let n = utxos.len();
                            self.multisig.vault_utxos = utxos;
                            self.multisig.vault_error = None;
                            status_update = Some((false, format!("Fetched {n} vault UTXO(s).")));
                        }
                        Err(_) => {
                            let msg =
                                "Node is busy validating blocks; try refreshing vault UTXOs again in a moment."
                                    .to_string();
                            self.multisig.vault_error = Some(msg.clone());
                            status_update = Some((true, msg));
                        }
                    }
                }
            }
        }
        if broadcast_final {
            if let Some(ptx) = self.multisig.partial_tx.as_ref() {
                match ptx.finalize() {
                    Ok(tx) => {
                        let txid = hex::encode(tx.txid());
                        let bytes = tx.to_bytes().len();
                        match self.ctx.chain.try_lock() {
                            Ok(mut c) => {
                                let res = c.add_to_mempool(tx.clone());
                                drop(c);
                                match res {
                                    Ok(_) => {
                                        self.ctx.relay_tx(&tx, true);
                                        self.mark_wallet_dirty();
                                        status_update = Some((
                                            false,
                                            format!(
                                                "Finalized & broadcast multisig tx {} ({bytes} B) via embedded node.",
                                                short(&txid, 10)
                                            ),
                                        ));
                                    }
                                    Err(e) => {
                                        status_update =
                                            Some((true, format!("Broadcast failed: {e}")));
                                    }
                                }
                            }
                            Err(_) => {
                                status_update = Some((
                                    true,
                                    "Node is busy validating blocks; try broadcasting again in a moment."
                                        .into(),
                                ));
                            }
                        }
                    }
                    Err(e) => status_update = Some((true, format!("Finalize failed: {e}"))),
                }
            }
        }
        if let Some((is_err, msg)) = status_update {
            if is_err {
                self.set_err(msg);
            } else {
                self.set_ok(msg);
            }
        }
    }

    fn tab_node(&mut self, ui: &mut Ui, snap: &UiSnapshot) {
        egui::ScrollArea::vertical()
            .id_salt("node_tab_scroll")
            .show(ui, |ui| {
                // 1. NODE, STORAGE & NOSTR GENESIS ANCHOR
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("NODE, STORAGE & NOSTR FAIR-LAUNCH GENESIS")
                            .small()
                            .strong()
                            .color(MUTED),
                    );
                    ui.add_space(4.0);
                    egui::Grid::new("node_chain_stats_grid")
                        .spacing([16.0, 5.0])
                        .show(ui, |ui| {
                            ui.label("Chain Height:");
                            ui.label(format!(
                                "{} validated  (headers: {})",
                                snap.height, snap.header_height
                            ));
                            ui.end_row();

                            ui.label("Tip Hash:");
                            ui.monospace(&snap.tip_hash);
                            ui.end_row();

                            ui.label("Genesis Hash:");
                            ui.horizontal(|ui| {
                                ui.monospace(&self.static_info.genesis_hash);
                                if ui.small_button("Copy").clicked() {
                                    ui.ctx().copy_text(self.static_info.genesis_hash.clone());
                                    self.set_ok("Genesis hash copied.");
                                }
                            });
                            ui.end_row();

                            ui.label("Nostr Anchor:");
                            ui.horizontal(|ui| {
                                ui.monospace(&self.static_info.anchor_hex);
                                if self.static_info.is_placeholder_anchor {
                                    badge(ui, "PLACEHOLDER", YELLOW);
                                }
                            });
                            ui.end_row();

                            ui.label("Genesis Time:");
                            ui.monospace(format!(
                                "{} ({})",
                                self.static_info.genesis_ts,
                                fmt_time(self.static_info.genesis_ts)
                            ));
                            ui.end_row();

                            ui.label("Epoch-0 RX Seed:");
                            ui.monospace(&self.static_info.epoch0_seed);
                            ui.end_row();

                            ui.label("Next Target:");
                            ui.monospace(format!("0x{:08x}", snap.target_bits));
                            ui.end_row();

                            ui.label("Storage / redb:");
                            let storage_text = match self.static_info.prune_keep {
                                Some(keep) => format!(
                                    "redb (pruned: keeping last {keep} blocks; pruned below #{})",
                                    snap.pruned_below
                                ),
                                None => format!(
                                    "redb (full archive · txindex={})",
                                    if snap.txindex { "enabled" } else { "disabled" }
                                ),
                            };
                            ui.label(storage_text);
                            ui.end_row();

                            ui.label("UTXOs / Mempool:");
                            ui.label(format!(
                                "{} active UTXOs  ·  {} mempool txs ({:.1} KB / {} MB)",
                                snap.utxo_count,
                                snap.mempool_len,
                                snap.mempool_bytes as f64 / 1024.0,
                                MAX_MEMPOOL_BYTES / 1_000_000
                            ));
                            ui.end_row();

                            ui.label("Live Fee Presets:");
                            ui.label(format!(
                                "Min {} gr/B  ·  Normal {} gr/B  ·  Priority {} gr/B",
                                snap.fee_presets.min,
                                snap.fee_presets.normal,
                                snap.fee_presets.priority
                            ));
                            ui.end_row();

                            ui.label("Monetary Policy:");
                            ui.label(format!(
                                "{} / block forever (5-min target, {} KB cap, dust floor {})",
                                fmt_xsl_sym(BLOCK_REWARD),
                                MAX_BLOCK_SIZE / 1000,
                                fmt_xsl_sym(DUST_FLOOR)
                            ));
                            ui.end_row();
                        });
                });

                // 2. RECENT BLOCKS & LIVE MEMPOOL
                ui.add_space(10.0);
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("RECENT BLOCKS & LIVE MEMPOOL")
                            .small()
                            .strong()
                            .color(MUTED),
                    );
                    ui.add_space(4.0);
                    egui::Grid::new("recent_blocks_tbl")
                        .striped(true)
                        .spacing([14.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong("Height");
                            ui.strong("Block Hash");
                            ui.strong("Txs");
                            ui.strong("Bytes");
                            ui.strong("Timestamp");
                            ui.end_row();
                            for (h, hash, txs, bytes, ts) in &snap.recent_blocks {
                                ui.label(h.to_string());
                                ui.monospace(&hash[..hash.len().min(28)]);
                                ui.label(txs.to_string());
                                ui.label(bytes.to_string());
                                ui.label(fmt_time(*ts));
                                ui.end_row();
                            }
                        });

                    if !snap.mempool_summary.txs.is_empty() {
                        ui.add_space(10.0);
                        ui.strong(format!(
                            "Pending Mempool Transactions ({} txs, {} B):",
                            snap.mempool_summary.count, snap.mempool_summary.bytes
                        ));
                        egui::Grid::new("mempool_tbl")
                            .striped(true)
                            .spacing([14.0, 4.0])
                            .show(ui, |ui| {
                                ui.strong("TxID");
                                ui.strong("I/O");
                                ui.strong("Bytes");
                                ui.strong("Fee");
                                ui.strong("Rate");
                                ui.end_row();
                                for m in &snap.mempool_summary.txs {
                                    ui.monospace(short(&m.txid, 12));
                                    ui.label(format!("{}/{}", m.inputs, m.outputs));
                                    ui.label(format!("{} B", m.bytes));
                                    ui.label(format!("{} gr", m.fee));
                                    ui.label(format!("{:.2} gr/B", m.fee_per_byte));
                                    ui.end_row();
                                }
                            });
                    }
                });

                // 3. P2P NETWORK PEERS, HEALTH & BAN LIST
                ui.add_space(10.0);
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("P2P NETWORK PEERS, HEALTH & BAN LIST")
                            .small()
                            .strong()
                            .color(MUTED),
                    );
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Add peer (host:port):");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.new_peer)
                                .hint_text("127.0.0.1:28333")
                                .desired_width(220.0),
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
                            RichText::new(format!(
                                "Dandelion++ stem pool: {}",
                                snap.dandelion_stem_len
                            ))
                            .small()
                            .weak(),
                        );
                    });

                    ui.add_space(8.0);
                    ui.strong(format!("Active Peer Sessions ({})", snap.peer_infos.len()));
                    if snap.peer_infos.is_empty() {
                        ui.label(
                            RichText::new(
                                "No active persistent sessions yet. Add a peer or seed address above.",
                            )
                            .weak()
                            .small(),
                        );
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
                                ui.strong("Score");
                                ui.strong("Action");
                                ui.end_row();
                                for p in &snap.peer_infos {
                                    let label = p.advertised_addr.as_deref().unwrap_or(&p.addr);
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
                                        YELLOW
                                    } else {
                                        GREEN
                                    };
                                    ui.label(
                                        RichText::new(format!("{}/100", p.misbehavior_score))
                                            .color(score_col),
                                    );
                                    if ui.small_button("Sync Now").clicked() {
                                        let ctx = Arc::clone(&self.ctx);
                                        let target = label.to_string();
                                        thread::spawn(move || ctx.sync_from_peer(&target));
                                        self.set_ok(format!(
                                            "Syncing headers/blocks with {label}..."
                                        ));
                                    }
                                    ui.end_row();
                                }
                            });
                    }

                    if !snap.known_peers.is_empty() {
                        ui.add_space(8.0);
                        ui.strong(format!("Known Peer Book ({})", snap.known_peers.len()));
                        for p in &snap.known_peers {
                            ui.monospace(p);
                        }
                    }

                    ui.add_space(10.0);
                    ui.separator();
                    ui.strong(format!("Banned IPs ({})", snap.ban_list.len()));
                    if snap.ban_list.is_empty() {
                        ui.label(RichText::new("No banned IPs.").small().weak());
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
                                for b in &snap.ban_list {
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
            });
    }

    // ------------------------------------------------------------ dialogs

    fn render_dialogs(&mut self, ctx: &egui::Context, known_used: &HashSet<Hash32>) {
        if self.dialog.is_none() {
            return;
        }
        let mut dialog = self.dialog.take().unwrap();
        let mut next: Option<Dialog> = None;
        let mut close = false;
        let title = match &dialog {
            Dialog::Create { .. } => "New Wallet — Seed & Entropy Wizard (BYOE)",
            Dialog::Backup { .. } => "Backup Your 24-Word Recovery Phrase",
            Dialog::Import { .. } => "Recover / Import 24-Word HD Wallet",
            Dialog::Unlock { .. } => "Unlock Encrypted Wallet",
            Dialog::Encrypt { .. } => "Encrypt Wallet at Rest (Argon2id)",
            Dialog::ConfirmSend { .. } => "Confirm Transaction (2-Step)",
            Dialog::DeleteWallet { .. } => "Delete Wallet?",
            Dialog::Qr { .. } => "Receive QR",
            Dialog::TxDetail { .. } => "Transaction Details",
        };

        let resp = egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| match &mut dialog {
                Dialog::Create {
                    name,
                    target_path,
                    passphrase,
                    confirm,
                    byoe,
                    error,
                } => {
                    ui.set_min_width(510.0);
                    egui::Grid::new("create_wallet_grid")
                        .num_columns(2)
                        .spacing([10.0, 6.0])
                        .show(ui, |ui| {
                            if let Some(p) = target_path {
                                ui.label("Wallet path");
                                ui.label(RichText::new(p.display().to_string()).monospace().small());
                                ui.end_row();
                            } else {
                                ui.label("Wallet name");
                                ui.add(
                                    egui::TextEdit::singleline(name)
                                        .hint_text("my-wallet")
                                        .desired_width(260.0),
                                );
                                ui.end_row();
                            }
                            ui.label("Passphrase");
                            ui.add(
                                egui::TextEdit::singleline(passphrase)
                                    .password(true)
                                    .hint_text("optional Argon2id encryption")
                                    .desired_width(260.0),
                            );
                            ui.end_row();
                            ui.label("Confirm");
                            ui.add(
                                egui::TextEdit::singleline(confirm)
                                    .password(true)
                                    .desired_width(260.0),
                            );
                            ui.end_row();
                        });

                    section_label(ui, "ENTROPY SOURCE (BYOE 24-WORD BIP-39)");
                    ui.horizontal_wrapped(|ui| {
                        for src in [
                            EntropySource::OsRandom,
                            EntropySource::DiceRolls,
                            EntropySource::CoinFlips,
                            EntropySource::RawHex,
                            EntropySource::FreeformText,
                        ] {
                            if ui
                                .selectable_label(byoe.source == src, src.label())
                                .clicked()
                            {
                                byoe.switch_source(src);
                                *error = None;
                            }
                        }
                    });
                    ui.add_space(6.0);

                    match byoe.source {
                        EntropySource::OsRandom => {
                            ui.label(
                                RichText::new(
                                    "Generates 256 bits of cryptographic entropy from the OS CSPRNG.",
                                )
                                .weak()
                                .small(),
                            );
                        }
                        EntropySource::DiceRolls => {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Roll die:").small().weak());
                                for face in '1'..='6' {
                                    if ui
                                        .add(egui::Button::new(
                                            RichText::new(format!(" {face} ")).strong(),
                                        ))
                                        .clicked()
                                    {
                                        byoe.input.push(face);
                                    }
                                }
                                if ui.small_button("Undo").clicked() {
                                    byoe.input.pop();
                                }
                                if ui.small_button("Clear").clicked() {
                                    byoe.clear_input();
                                }
                            });
                            ui.add(
                                egui::TextEdit::multiline(&mut byoe.input)
                                    .desired_width(f32::INFINITY)
                                    .desired_rows(3)
                                    .font(egui::TextStyle::Monospace)
                                    .hint_text(
                                        "Enter dice rolls 1-6 (spaces allowed, e.g. 426153...)",
                                    ),
                            );
                        }
                        EntropySource::CoinFlips => {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Flip coin:").small().weak());
                                if ui
                                    .add(egui::Button::new(RichText::new(" Heads (H) ").strong()))
                                    .clicked()
                                {
                                    byoe.input.push('H');
                                }
                                if ui
                                    .add(egui::Button::new(RichText::new(" Tails (T) ").strong()))
                                    .clicked()
                                {
                                    byoe.input.push('T');
                                }
                                if ui.small_button("Undo").clicked() {
                                    byoe.input.pop();
                                }
                                if ui.small_button("Clear").clicked() {
                                    byoe.clear_input();
                                }
                            });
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
                        ui.add_space(4.0);
                        ui.checkbox(&mut byoe.mix_os_rng, "Mix with OS Random (Recommended)");
                        if !byoe.mix_os_rng {
                            ui.colored_label(
                                YELLOW,
                                "Pure user-entropy mode: deterministic BIP-39 output (requires full 256-bit user entropy).",
                            );
                        }
                    }

                    let status = byoe.status();
                    ui.add_space(4.0);
                    let progress = (status.bits / TARGET_ENTROPY_BITS).clamp(0.0, 1.0) as f32;
                    let bar_text = format!("{:.1} / 256 bits — {}", status.bits, status.message);
                    ui.add(
                        egui::ProgressBar::new(progress)
                            .text(bar_text)
                            .fill(if !status.valid {
                                RED
                            } else if status.ready {
                                GREEN
                            } else {
                                BLUE
                            }),
                    );

                    if let Some(e) = error {
                        ui.add_space(4.0);
                        ui.colored_label(RED, e);
                    }

                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                        if ui
                            .add_enabled(
                                status.ready,
                                egui::Button::new(RichText::new("Create Wallet").strong()),
                            )
                            .clicked()
                        {
                            if passphrase != confirm {
                                *error = Some("Passphrases do not match".into());
                            } else {
                                let pass = if passphrase.is_empty() {
                                    None
                                } else {
                                    Some(passphrase.as_str())
                                };
                                match byoe.derive_entropy() {
                                    Ok(maybe_ent) => {
                                        let created = match (target_path.as_deref(), maybe_ent) {
                                            (Some(p), None) => {
                                                wallet_store::create_wallet_at_path_locked(p, pass)
                                            }
                                            (Some(p), Some(ent)) => {
                                                wallet_store::create_wallet_from_entropy_at_path_locked(
                                                    p, ent, pass,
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
                    });
                }
                Dialog::Backup { name, mnemonic } => {
                    ui.set_min_width(480.0);
                    ui.label(
                        RichText::new(format!(
                            "Write down all 24 recovery words for '{name}' on paper in exact order."
                        ))
                        .strong(),
                    );
                    ui.colored_label(
                        YELLOW,
                        "Clipboard copy is disabled for security. This phrase is shown once and zeroized when closed.",
                    );
                    ui.add_space(8.0);
                    let words: Vec<&str> = mnemonic.split_whitespace().collect();
                    egui::Frame::new()
                        .fill(ui.visuals().faint_bg_color)
                        .corner_radius(6.0)
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            egui::Grid::new("backup_words_grid")
                                .num_columns(4)
                                .spacing([18.0, 6.0])
                                .show(ui, |ui| {
                                    for row in 0..6 {
                                        for col in 0..4 {
                                            let idx = col * 6 + row;
                                            if let Some(word) = words.get(idx) {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(format!(
                                                            "{:>2}. {word}",
                                                            idx + 1
                                                        ))
                                                        .monospace()
                                                        .size(14.0),
                                                    )
                                                    .selectable(false),
                                                );
                                            }
                                        }
                                        ui.end_row();
                                    }
                                });
                        });
                    ui.add_space(10.0);
                    if ui
                        .button(RichText::new("I have written it down safely").strong())
                        .clicked()
                    {
                        close = true;
                    }
                }
                Dialog::Import {
                    name,
                    target_path,
                    mnemonic,
                    passphrase,
                    confirm,
                    error,
                } => {
                    ui.set_min_width(460.0);
                    egui::Grid::new("import_wallet_grid")
                        .num_columns(2)
                        .spacing([10.0, 6.0])
                        .show(ui, |ui| {
                            if let Some(p) = target_path {
                                ui.label("Wallet path");
                                ui.label(RichText::new(p.display().to_string()).monospace().small());
                                ui.end_row();
                            } else {
                                ui.label("Wallet name");
                                ui.add(
                                    egui::TextEdit::singleline(name)
                                        .hint_text("restored")
                                        .desired_width(260.0),
                                );
                                ui.end_row();
                            }
                            ui.label("Passphrase");
                            ui.add(
                                egui::TextEdit::singleline(passphrase)
                                    .password(true)
                                    .hint_text("optional Argon2id encryption")
                                    .desired_width(260.0),
                            );
                            ui.end_row();
                            ui.label("Confirm");
                            ui.add(
                                egui::TextEdit::singleline(confirm)
                                    .password(true)
                                    .desired_width(260.0),
                            );
                            ui.end_row();
                        });
                    ui.add_space(6.0);
                    ui.label("24-word BIP-39 recovery phrase:");
                    ui.add(
                        egui::TextEdit::multiline(mnemonic)
                            .desired_width(f32::INFINITY)
                            .desired_rows(3),
                    );
                    if let Some(e) = error {
                        ui.colored_label(RED, e);
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                        if ui
                            .button(RichText::new("Recover & Rescan UTXOs").strong())
                            .clicked()
                        {
                            if passphrase != confirm {
                                *error = Some("Passphrases do not match".into());
                            } else {
                                let pass = if passphrase.is_empty() {
                                    None
                                } else {
                                    Some(passphrase.as_str())
                                };
                                let imported = match target_path.as_deref() {
                                    Some(p) => wallet_store::import_wallet_at_path_locked(
                                        p,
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
                    });
                }
                Dialog::Unlock {
                    name,
                    path,
                    passphrase,
                    error,
                } => {
                    ui.label(format!("Enter the passphrase for '{name}':"));
                    let re = ui
                        .add(
                            egui::TextEdit::singleline(passphrase)
                                .password(true)
                                .desired_width(260.0),
                        )
                        .lost_focus();
                    let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if let Some(e) = error {
                        ui.colored_label(RED, e);
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                        if ui.button("Unlock").clicked() || (re && enter) {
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
                    });
                }
                Dialog::Encrypt {
                    passphrase,
                    confirm,
                    error,
                } => {
                    ui.set_min_width(400.0);
                    ui.label("Protect the active wallet at rest with Argon2id + ChaCha20-Poly1305:");
                    ui.add_space(6.0);
                    egui::Grid::new("encrypt_wallet_grid")
                        .spacing([10.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Passphrase:");
                            ui.add(
                                egui::TextEdit::singleline(passphrase)
                                    .password(true)
                                    .desired_width(220.0),
                            );
                            ui.end_row();
                            ui.label("Confirm:");
                            ui.add(
                                egui::TextEdit::singleline(confirm)
                                    .password(true)
                                    .desired_width(220.0),
                            );
                            ui.end_row();
                        });
                    if let Some(e) = error {
                        ui.colored_label(RED, e);
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                        if ui.button(RichText::new("Encrypt Wallet").strong()).clicked() {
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
                    ui.set_min_width(460.0);
                    let addr_kind = if *recipient_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                        "xsl2: M-of-N Multisig"
                    } else {
                        "xsl1: SQIsign Single-Sig"
                    };
                    let change_desc = if preview.change_amount > 0 {
                        fmt_xsl_sym(preview.change_amount)
                    } else if preview.change_absorbed_as_fee > 0 {
                        format!(
                            "0 (sub-dust {} gr < {DUST_FLOOR} gr absorbed into fee)",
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
                        ("Pay to", short(to, 18)),
                        ("Address Type", addr_kind.into()),
                        ("Send Amount", fmt_xsl_sym(preview.send_amount)),
                        (
                            "Total Fee",
                            format!("{} grains ({})", preview.fee, fmt_xsl_sym(preview.fee)),
                        ),
                        (
                            "Effective Fee Rate",
                            format!(
                                "{:.2} gr/B (target {fee_rate} gr/B)",
                                preview.effective_fee_rate
                            ),
                        ),
                        (
                            "Exact Tx Size",
                            format!(
                                "{} bytes ({} in -> {} out)",
                                preview.exact_bytes, preview.input_count, preview.output_count
                            ),
                        ),
                        ("Change", change_desc),
                        ("Mode", mode_desc.into()),
                        (
                            "Total Debited",
                            fmt_xsl_sym(preview.send_amount.saturating_add(preview.fee)),
                        ),
                    ];
                    egui::Grid::new("confirm_send_grid")
                        .num_columns(2)
                        .spacing([14.0, 5.0])
                        .show(ui, |ui| {
                            for (k, v) in rows {
                                ui.label(RichText::new(k).weak());
                                ui.label(RichText::new(v).monospace());
                                ui.end_row();
                            }
                        });
                    ui.add_space(8.0);
                    ui.checkbox(
                        verified_step,
                        "Step 2: I have verified the recipient address, amount, and fee",
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                        if ui
                            .add_enabled(
                                *verified_step,
                                egui::Button::new(
                                    RichText::new("Sign & Broadcast").strong().color(GREEN),
                                ),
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
                    });
                }
                Dialog::DeleteWallet { name, path } => {
                    ui.label(format!(
                        "Permanently delete the wallet file for '{name}'?\n\
                         Make sure you have the 24-word recovery phrase backed up."
                    ));
                    ui.label(RichText::new(path.display().to_string()).monospace().small());
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                        if ui
                            .add(
                                egui::Button::new(RichText::new("Delete").strong().color(RED))
                                    .fill(Color32::from_rgb(70, 30, 30)),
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
                    });
                }
                Dialog::Qr { address } => {
                    ui.vertical_centered(|ui| {
                        qr_ui(ui, address, 240.0);
                        ui.add_space(6.0);
                        ui.label(RichText::new(address.clone()).monospace().small());
                        if ui.button("Copy").clicked() {
                            ui.ctx().copy_text(address.clone());
                            self.set_ok("Address copied to clipboard.");
                        }
                    });
                }
                Dialog::TxDetail { entry } => {
                    egui::ScrollArea::vertical()
                        .id_salt("tx_detail_scroll")
                        .max_height(440.0)
                        .show(ui, |ui| {
                            egui::Grid::new("tx_detail_grid")
                                .num_columns(2)
                                .spacing([12.0, 4.0])
                                .show(ui, |ui| {
                                    ui.label(RichText::new("TxID").weak());
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(&entry.txid_hex).monospace().small());
                                        if ui.small_button("copy").clicked() {
                                            ui.ctx().copy_text(entry.txid_hex.clone());
                                        }
                                    });
                                    ui.end_row();
                                    if !entry.wtxid_hex.is_empty() {
                                        ui.label(RichText::new("WtxID").weak());
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(&entry.wtxid_hex).monospace().small(),
                                            );
                                            if ui.small_button("copy").clicked() {
                                                ui.ctx().copy_text(entry.wtxid_hex.clone());
                                            }
                                        });
                                        ui.end_row();
                                    }
                                    ui.label(RichText::new("Type").weak());
                                    badge(ui, entry.kind.label(), entry.kind.color());
                                    ui.end_row();
                                    ui.label(RichText::new("Amount").weak());
                                    ui.label(
                                        RichText::new(fmt_xsl_sym(entry.amount)).monospace(),
                                    );
                                    ui.end_row();
                                    ui.label(RichText::new("Net Movement").weak());
                                    ui.label(
                                        RichText::new(format!(
                                            "{} {TICKER}",
                                            fmt_xsl_signed(entry.net_amount)
                                        ))
                                        .monospace(),
                                    );
                                    ui.end_row();
                                    ui.label(RichText::new("Fee").weak());
                                    ui.label(format!(
                                        "{} grains ({})",
                                        entry.fee,
                                        fmt_xsl_sym(entry.fee)
                                    ));
                                    ui.end_row();
                                    if entry.bytes > 0 {
                                        ui.label(RichText::new("Size").weak());
                                        ui.label(format!("{} bytes", entry.bytes));
                                        ui.end_row();
                                    }
                                    ui.label(RichText::new("Block").weak());
                                    ui.label(match entry.height {
                                        Some(h) => format!(
                                            "#{h} ({} confs, {})",
                                            entry.confirmations,
                                            fmt_time(entry.timestamp)
                                        ),
                                        None if entry.confirmed => "confirmed (pruned)".into(),
                                        None => "unconfirmed (mempool)".into(),
                                    });
                                    ui.end_row();
                                    ui.label(RichText::new("Coinbase").weak());
                                    ui.label(entry.coinbase.to_string());
                                    ui.end_row();
                                });
                            if !entry.wallet_inputs.is_empty() {
                                section_label(ui, "YOUR INPUTS");
                                for inp in &entry.wallet_inputs {
                                    ui.label(
                                        RichText::new(format!(
                                            "{}  {}",
                                            outpoint_key(&inp.outpoint),
                                            fmt_xsl_sym(inp.amount),
                                        ))
                                        .monospace()
                                        .small(),
                                    );
                                }
                            }
                            if !entry.wallet_outputs.is_empty() {
                                section_label(ui, "WALLET OUTPUTS");
                                for o in &entry.wallet_outputs {
                                    ui.label(
                                        RichText::new(format!(
                                            "#{}  {}  {}",
                                            o.out_index,
                                            short(&o.addr_hash, 10),
                                            fmt_xsl_sym(o.amount),
                                        ))
                                        .monospace()
                                        .small(),
                                    );
                                }
                            }
                            if !entry.external_outputs.is_empty() {
                                section_label(ui, "EXTERNAL OUTPUTS");
                                for o in &entry.external_outputs {
                                    ui.label(
                                        RichText::new(format!(
                                            "#{}  {}  {}",
                                            o.out_index,
                                            short(&o.addr_hash, 10),
                                            fmt_xsl_sym(o.amount),
                                        ))
                                        .monospace()
                                        .small(),
                                    );
                                }
                            }
                            if !entry.raw_hex.is_empty() {
                                ui.add_space(6.0);
                                if ui.button("Copy Raw Tx Hex").clicked() {
                                    ui.ctx().copy_text(entry.raw_hex.clone());
                                    self.set_ok("Raw transaction hex copied.");
                                }
                            }
                        });
                }
            });

        let closed_by_x = resp.is_none_or(|r| r.response.should_close());
        if next.is_some() || close || closed_by_x {
            dialog.zeroize_secrets();
        }
        self.dialog = if let Some(d) = next {
            Some(d)
        } else if close || closed_by_x {
            None
        } else {
            Some(dialog)
        };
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
        ui.ctx().request_repaint_after(Duration::from_millis(500));

        if let Some((is_err, msg)) = self.miner.take_event() {
            if is_err {
                self.set_err(msg);
            } else {
                self.set_ok(msg);
            }
        }

        let snap = self.snapshot.lock().unwrap().clone();
        self.maybe_reconcile_wallet(snap.height, &snap.wallet_path, &snap.owned_outpoints);

        let ctx = ui.ctx().clone();
        self.top_panel(ui, &snap);
        self.bottom_panel(ui, &snap);
        self.side_panel(ui, &snap);

        egui::CentralPanel::default().show(ui, |ui| {
            self.tab_bar(ui, &snap);
            ui.separator();
            match self.tab {
                Tab::Overview => self.tab_overview(ui, &snap),
                Tab::Activity => self.tab_activity(ui, &snap),
                Tab::Addresses => self.tab_addresses(ui, &snap),
                Tab::Coins => self.tab_coins(ui, &snap),
                Tab::Send => self.tab_send(ui, &snap),
                Tab::Receive => self.tab_receive(ui, &snap),
                Tab::Multisig => self.tab_multisig(ui),
                Tab::Node => self.tab_node(ui, &snap),
            }
        });

        self.render_dialogs(&ctx, &snap.used_addr_hashes);
    }
}

// ---------------------------------------------------------------- launch & CLI helpers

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

fn parse_tab(tab_str: &str) -> Tab {
    match tab_str.trim().to_ascii_lowercase().as_str() {
        "activity" => Tab::Activity,
        "addresses" => Tab::Addresses,
        "coins" => Tab::Coins,
        "send" => Tab::Send,
        "receive" => Tab::Receive,
        "multisig" | "cosign" => Tab::Multisig,
        "node" | "blocks" | "peers" => Tab::Node,
        _ => Tab::Overview,
    }
}

fn run_gui() -> Result<(), String> {
    let args = Args::parse();
    let params = build_params(&args)?;
    ensure_launchable(&params)?;
    check_storage_flags(args.prune, args.txindex)?;
    let p2p_addr = resolve_p2p_addr(args.p2p, &params);
    let rpc_addr = resolve_rpc_addr(args.rpc, &params);
    let wallets_dir = args
        .wallets
        .clone()
        .unwrap_or_else(|| args.data_dir.join("wallets"));
    let initial_tab = parse_tab(&args.tab);

    if let Ok(addr) = rpc_addr.parse::<std::net::SocketAddr>() {
        if !addr.ip().is_loopback() {
            eprintln!(
                "[warn] JSON-RPC is bound to non-loopback address {addr}; RPC traffic is plaintext HTTP"
            );
        }
    }

    // Resolve startup wallet (either explicit `--wallet <file>` or `--open <name>` from `--wallets`).
    let mut initial_wallet: Option<ActiveWallet> = None;
    let mut initial_unlock: Option<(String, PathBuf)> = None;
    if let Some(ref wpath) = args.wallet {
        if wpath.exists() {
            let is_enc = Wallet::is_encrypted_file(wpath)
                .map_err(|e| format!("failed to inspect wallet {}: {e}", wpath.display()))?;
            let name = wallet_store::wallet_name_from_path(wpath);
            if is_enc {
                initial_unlock = Some((name, wpath.clone()));
            } else {
                let (wallet, encrypted, lock) = wallet_store::open_wallet_locked(wpath, None)
                    .map_err(|e| format!("failed to open wallet {}: {e}", wpath.display()))?;
                initial_wallet = Some(ActiveWallet {
                    name,
                    path: wpath.clone(),
                    encrypted,
                    passphrase: None,
                    wallet,
                    _lock: lock,
                });
            }
        }
    } else if let Some(ref open_name) = args.open {
        let list = wallet_store::list_wallets(&wallets_dir, None);
        if let Some(info) = list.into_iter().find(|f| f.name == *open_name) {
            if info.encrypted {
                initial_unlock = Some((info.name, info.path));
            } else if let Ok((wallet, encrypted, lock)) =
                wallet_store::open_wallet_locked(&info.path, None)
            {
                initial_wallet = Some(ActiveWallet {
                    name: info.name,
                    path: info.path,
                    encrypted,
                    passphrase: None,
                    wallet,
                    _lock: lock,
                });
            }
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
            format!(
                "failed to open chain state in {}: {msg}",
                args.data_dir.display()
            )
        }
    })?;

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
    let cookie = match start_rpc(ctx.clone(), rpc_addr.clone(), &args.data_dir) {
        Ok(c) => c,
        Err(e) => {
            ctx.shutdown();
            return Err(format!("failed to start RPC server: {e}"));
        }
    };
    if let Some(extra_cookie_path) = args.rpc_cookie {
        let default_cookie_path = args.data_dir.join(RPC_COOKIE_FILENAME);
        if extra_cookie_path != default_cookie_path {
            if let Err(e) = write_cookie_file_0600(&extra_cookie_path, &cookie) {
                ctx.shutdown();
                return Err(e);
            }
        }
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!(
                "{SYMBOL} Scruple ({TICKER}) — Post-Quantum Node & Wallet"
            ))
            .with_inner_size([1240.0, 800.0])
            .with_min_inner_size([920.0, 600.0]),
        ..Default::default()
    };

    let explicit_wallet_path = args.wallet;
    let network = args.network;

    eframe::run_native(
        "scruple-gui",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            install_unicode_symbol_font(&cc.egui_ctx);
            Ok(Box::new(ScrupleApp::new(
                ctx,
                wallets_dir,
                explicit_wallet_path,
                initial_wallet,
                initial_unlock,
                network,
                rpc_addr,
                initial_tab,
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

// ---------------------------------------------------------------- unit tests

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::types::Output;
    use scruple::wallet::WalletFileLock;

    #[test]
    fn gui_parse_scruples_and_launch_guards() {
        assert_eq!(parse_scruples("0.1").unwrap(), 10_000_000);
        assert_eq!(parse_scruples("0.00000001").unwrap(), 1);
        assert_eq!(parse_scruples("℈0.00005").unwrap(), DUST_FLOOR);
        assert!(parse_scruples("-1").is_err());
        assert!(parse_scruples("NaN").is_err());
        assert!(parse_scruples("1e20").is_err());
        assert!(parse_scruples("0.000000001").is_err());
        assert_eq!(fmt_xsl(DUST_FLOOR), "0.00005");
        assert_eq!(fmt_xsl(GRAINS_PER_SCRUPLE), "1.00");

        let args = Args::try_parse_from(["scruple-gui"]).unwrap();
        assert_eq!(args.network, Network::Mainnet);
        assert!(args.wallet.is_none());
        assert!(args.wallets.is_none());
        assert!(args.open.is_none());
        assert!(args.rpc_cookie.is_none());
        let params = build_params(&args).unwrap();
        assert!(ensure_launchable(&params).is_err());
        assert_eq!(resolve_p2p_addr(args.p2p, &params), "127.0.0.1:18333");
        assert_eq!(resolve_rpc_addr(args.rpc, &params), "127.0.0.1:18332");
        assert!(check_prune(Some(10)).is_err());
        assert!(check_prune(Some(MIN_PRUNE_KEEP)).is_ok());
        assert!(check_storage_flags(Some(MIN_PRUNE_KEEP), true).is_err());
        assert!(check_storage_flags(None, true).is_ok());

        let args_multi = Args::try_parse_from([
            "scruple-gui",
            "--network",
            "testnet",
            "--data-dir",
            "./t1",
            "--wallets",
            "./my-wallets",
            "--open",
            "alice",
            "--wallet",
            "./home1.json",
            "--rpc-cookie",
            "./extra.cookie",
            "--external-addr",
            "203.0.113.10:28333",
            "--no-dns-seeds",
            "--txindex",
        ])
        .unwrap();
        assert_eq!(args_multi.network, Network::Testnet);
        assert_eq!(args_multi.wallets, Some(PathBuf::from("./my-wallets")));
        assert_eq!(args_multi.open.as_deref(), Some("alice"));
        assert_eq!(args_multi.wallet, Some(PathBuf::from("./home1.json")));
        assert_eq!(args_multi.rpc_cookie, Some(PathBuf::from("./extra.cookie")));
        assert!(args_multi.txindex);
        assert!(args_multi.no_dns_seeds);
        let test_params = build_params(&args_multi).unwrap();
        assert!(ensure_launchable(&test_params).is_ok());
        assert_eq!(
            resolve_p2p_addr(args_multi.p2p, &test_params),
            "127.0.0.1:28333"
        );
        assert_eq!(
            resolve_rpc_addr(args_multi.rpc, &test_params),
            "127.0.0.1:28332"
        );
        assert!(collect_dns_seeds(args_multi.seeds.clone(), &test_params, true).is_empty());
        assert_eq!(
            collect_dns_seeds(args_multi.seeds, &test_params, false).len(),
            3
        );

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
    fn gui_send_default_empty_coin_control_freeze_and_send_max_invariants() {
        assert_eq!(DEFAULT_SEND_AMOUNT, "");

        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let (mut wallet, _) = Wallet::create_new();
        let addr0 = wallet.keys[0].addr_hash().unwrap();
        let valid_v1 = wallet.keys[0].address.clone();

        // Mine 2 blocks so block 1 coinbase (1 XSL) is mature on devnet (maturity = 2).
        chain.mine_one_block(addr0, &mut pow).unwrap();
        chain.mine_one_block(addr0, &mut pow).unwrap();
        chain.mine_one_block(addr0, &mut pow).unwrap();

        let owned = chain.utxos_for_addresses(&[addr0]);
        let next_h = chain.height() + 1;
        let maturity = chain.params.coinbase_maturity;
        let spendable_list: Vec<SpendableUtxo> = owned
            .iter()
            .map(|(op, u)| SpendableUtxo {
                outpoint: *op,
                utxo: u.clone(),
                mature: !u.is_coinbase || next_h >= op.height.saturating_add(maturity),
            })
            .collect();
        let mature_ops: Vec<(OutPoint, Utxo)> = spendable_list
            .iter()
            .filter(|s| s.mature)
            .map(|s| (s.outpoint, s.utxo.clone()))
            .collect();
        assert!(mature_ops.len() >= 2);

        // Freeze the second mature coin so Send Max only sweeps the first unfrozen coin.
        wallet.freeze_outpoint(mature_ops[1].0);
        let unfrozen_mature = vec![mature_ops[0].clone()];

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
        let tmp_dir = std::env::temp_dir().join(format!(
            "scruple_gui_unified_send_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&tmp_dir);
        let tmp_wallet = tmp_dir.join("test.json");
        let lock = WalletFileLock::acquire(&tmp_wallet).expect("acquire test lock");

        let active = ActiveWallet {
            name: "test".into(),
            path: tmp_wallet.clone(),
            encrypted: false,
            passphrase: None,
            wallet,
            _lock: lock,
        };
        let mut app = ScrupleApp::new(
            ctx,
            tmp_dir.clone(),
            Some(tmp_wallet.clone()),
            Some(active),
            None,
            Network::Devnet,
            "127.0.0.1:18332".into(),
            Tab::Overview,
        );
        assert_eq!(app.view.send_amount, "");
        assert!(!app.view.send_max);
        assert!(!app.view.use_selected_coins);

        let snap = UiSnapshot {
            utxos: spendable_list,
            mature_utxos: unfrozen_mature.clone(),
            ..UiSnapshot::default()
        };

        // Empty default amount is rejected cleanly.
        let (v1, h1) = parse_address(&valid_v1).unwrap();
        assert!(app.build_send_preview(&snap, v1, h1).is_err());

        // Sub-dust amount is rejected cleanly.
        app.view.send_amount = "0.00004999".into();
        assert!(app.build_send_preview(&snap, v1, h1).is_err());

        // Fixed 0.5 XSL at 1 gr/B builds exact 1-in 2-out preview.
        app.view.send_amount = "0.5".into();
        app.view.send_fee_rate = 1;
        let (_, prev) = app.build_send_preview(&snap, v1, h1).unwrap();
        assert_eq!(prev.send_amount, 50_000_000);
        assert_eq!(prev.output_count, 2);
        assert_eq!(prev.fee, prev.exact_bytes as u64);

        // Send Max sweeps only unfrozen coin with zero change (1 output) and also works for xsl2:.
        app.view.send_max = true;
        app.view.send_fee_rate = 2;
        let (chosen, max_prev) = app
            .build_send_preview(&snap, ADDR_VERSION_MULTISIG_SQISIGN_L1, [0x77u8; 32])
            .unwrap();
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].0, unfrozen_mature[0].0);
        assert_eq!(max_prev.output_count, 1);
        assert_eq!(max_prev.change_amount, 0);
        assert_eq!(max_prev.send_amount + max_prev.fee, BLOCK_REWARD);

        // Clean shutdown
        app.snapshot_stop.store(true, Ordering::SeqCst);
        if let Some(h) = app.snapshot_handle.take() {
            let _ = h.join();
        }
        drop(app);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn receive_preview_never_returns_change_address_and_skips_used() {
        let params = NetworkParams::for_network(Network::Devnet);
        let chain = ChainState::new_in_memory(params);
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
        let tmp_dir = std::env::temp_dir().join(format!(
            "scruple_gui_recv_prev_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&tmp_dir);
        let (mut wallet, _, path, lock) =
            wallet_store::create_wallet_locked(&tmp_dir, "hd", None).unwrap();
        let addr0 = wallet.keys[0].address.clone();
        let hash0 = wallet.keys[0].addr_hash().unwrap();
        let chg1 = wallet.try_next_change_address().unwrap();
        assert!(chg1.is_change());
        let addr2 = wallet.try_next_receive_address().unwrap().address.clone();

        let active = ActiveWallet {
            name: "hd".into(),
            path: path.clone(),
            encrypted: false,
            passphrase: None,
            wallet,
            _lock: lock,
        };
        let mut app = ScrupleApp::new(
            ctx,
            tmp_dir.clone(),
            None,
            Some(active),
            None,
            Network::Devnet,
            "127.0.0.1:18332".into(),
            Tab::Receive,
        );

        let mut snap = UiSnapshot::default();
        let p0 = app.next_unused_receive_preview(&snap).unwrap();
        assert_eq!(p0.0, Some(0));
        assert_eq!(p0.1, addr0);

        snap.used_addr_hashes.insert(hash0);
        let p2 = app.next_unused_receive_preview(&snap).unwrap();
        assert_eq!(p2.0, Some(2));
        assert_eq!(p2.1, addr2);

        app.snapshot_stop.store(true, Ordering::SeqCst);
        if let Some(h) = app.snapshot_handle.take() {
            let _ = h.join();
        }
        drop(app);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn gui_output_address_formatting_smoke() {
        let mut dummy = Output::new_v1([0x11u8; 32], 5000);
        assert_eq!(
            format_output_addr(dummy.addr_version, &dummy.addr_hash),
            format!("xsl1:{}", "11".repeat(32))
        );
        dummy.addr_version = ADDR_VERSION_MULTISIG_SQISIGN_L1;
        assert_eq!(
            format_output_addr(dummy.addr_version, &dummy.addr_hash),
            format!("xsl2:{}", "11".repeat(32))
        );
    }
}

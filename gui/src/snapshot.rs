use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use eframe::egui;

use scruple::chain::MempoolEntry;
use scruple::crypto::{format_address, Hash32};
use scruple::p2p::{BanInfo, NodeContext, PeerInfo};
use scruple::rpc::{HistoryInput, HistoryOutput, SpendableUtxo};
use scruple::types::{Block, OutPoint, Output, Transaction, Utxo};
use scruple::wallet::{TxDirection, TxHistoryEntry, WalletBalance};

use crate::fees::{FeeRatePresets, MempoolEntrySummary, MempoolSummary};
use crate::wallet_store::ActiveWallet;

pub const HISTORY_SCAN_BATCH_BLOCKS: u64 = 64;
pub const MAX_UI_HISTORY_ROWS: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryKind {
    Mined,
    Received,
    Sent,
    SelfTransfer,
}

impl HistoryKind {
    pub fn label(self) -> &'static str {
        match self {
            HistoryKind::Mined => "Mined",
            HistoryKind::Received => "Received",
            HistoryKind::Sent => "Sent",
            HistoryKind::SelfTransfer => "Self",
        }
    }

    #[allow(dead_code)]
    pub fn color(self) -> egui::Color32 {
        match self {
            HistoryKind::Mined => egui::Color32::from_rgb(240, 200, 100),
            HistoryKind::Received => egui::Color32::from_rgb(96, 205, 132),
            HistoryKind::Sent => egui::Color32::from_rgb(236, 106, 106),
            HistoryKind::SelfTransfer => egui::Color32::from_rgb(110, 150, 255),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ChainTxHistoryRow {
    pub txid_hex: String,
    pub wtxid_hex: String,
    pub kind: HistoryKind,
    pub amount: u64,
    pub net_amount: i64,
    pub fee: u64,
    pub bytes: usize,
    pub confirmed: bool,
    pub in_mempool: bool,
    pub can_bump_fee: bool,
    pub height: Option<u64>,
    pub timestamp: u64,
    pub confirmations: u64,
    pub coinbase: bool,
    pub counterparty: String,
    pub wallet_inputs: Vec<HistoryInput>,
    pub wallet_outputs: Vec<HistoryOutput>,
    pub external_outputs: Vec<HistoryOutput>,
    /// Formatted `xsl1:` / `xsl2:` addresses keyed by `out_index` for explorer links.
    pub output_addrs: HashMap<u32, String>,
    pub raw_hex: String,
}

#[derive(Clone, Default)]
pub struct UiSnapshot {
    pub height: u64,
    pub header_height: u64,
    pub tip_hash: String,
    pub mempool_len: usize,
    pub mempool_bytes: usize,
    pub utxo_count: usize,
    pub target_bits: u32,
    pub pruned_below: u64,
    pub txindex: bool,
    pub chain_busy: bool,
    pub wallet_path: Option<PathBuf>,
    pub wallet_balance: Option<WalletBalance>,
    pub unconfirmed_in_grains: u64,
    pub unconfirmed_change_grains: u64,
    pub unconfirmed_received_grains: u64,
    pub frozen_balance: u64,
    pub frozen_count: usize,
    pub owned_outpoints: Option<(u64, HashSet<OutPoint>)>,
    pub utxos: Vec<SpendableUtxo>,
    pub mature_utxos: Vec<(OutPoint, Utxo)>,
    pub used_addr_hashes: HashSet<Hash32>,
    pub chain_history: Vec<ChainTxHistoryRow>,
    pub history_scanning: bool,
    pub recent_blocks: Vec<(u64, String, usize, usize, u64)>,
    pub mempool_summary: MempoolSummary,
    pub fee_presets: FeeRatePresets,
    pub effective_listen_addr: String,
    pub peer_infos: Vec<PeerInfo>,
    pub known_peers: Vec<String>,
    pub ban_list: Vec<BanInfo>,
    pub dandelion_stem_len: usize,
}

/// Summary of live mempool transactions touching the active wallet.
#[derive(Debug, Clone, Default)]
pub struct MempoolWalletSummary {
    /// Total grains of all mempool outputs paying any address owned by this wallet (change + incoming).
    pub unconfirmed_in_grains: u64,
    /// Portion of `unconfirmed_in_grains` returning as change / self outputs from our own mempool spends.
    pub unconfirmed_change_grains: u64,
    /// Portion of `unconfirmed_in_grains` arriving from external senders in the mempool.
    pub unconfirmed_received_grains: u64,
    /// Wallet-owned outpoints currently being spent by a mempool transaction.
    pub mempool_spent_outpoints: HashSet<OutPoint>,
    /// Unconfirmed Activity rows for every mempool tx touching our wallet.
    pub rows: Vec<ChainTxHistoryRow>,
}

/// Scan live mempool entries against all owned wallet address hashes (both receive and change),
/// computing unconfirmed incoming/change balances and unconfirmed Activity rows (`0 conf`, exact net delta).
pub fn summarize_mempool_for_wallet(
    entries: &[MempoolEntry],
    tip_height: u64,
    owned_hashes: &HashSet<Hash32>,
) -> MempoolWalletSummary {
    let mut summary = MempoolWalletSummary::default();
    if owned_hashes.is_empty() {
        return summary;
    }

    for entry in entries {
        if let Some(mut row) = classify_tx_for_wallet(
            &entry.tx,
            |idx, _op| entry.spent_utxos.get(idx).map(|u| u.output.clone()),
            None,
            0,
            tip_height,
            Some(entry.fee),
            owned_hashes,
        ) {
            let is_outgoing_ours = !row.wallet_inputs.is_empty();
            row.in_mempool = true;
            row.can_bump_fee = is_outgoing_ours;

            let my_out_sum = row
                .wallet_outputs
                .iter()
                .map(|o| o.amount)
                .fold(0u64, u64::saturating_add);
            summary.unconfirmed_in_grains =
                summary.unconfirmed_in_grains.saturating_add(my_out_sum);
            if is_outgoing_ours {
                summary.unconfirmed_change_grains =
                    summary.unconfirmed_change_grains.saturating_add(my_out_sum);
                for inp in &row.wallet_inputs {
                    summary.mempool_spent_outpoints.insert(inp.outpoint);
                }
            } else {
                summary.unconfirmed_received_grains = summary
                    .unconfirmed_received_grains
                    .saturating_add(my_out_sum);
            }
            summary.rows.push(row);
        }
    }

    summary
}

pub fn classify_tx_for_wallet<F>(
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
        let mut wallet_outputs = Vec::new();
        let mut external_outputs = Vec::new();
        let mut output_addrs = HashMap::new();
        for (idx, out) in tx.outputs.iter().enumerate() {
            let formatted = format_address(out.addr_version, &out.addr_hash);
            output_addrs.insert(idx as u32, formatted.clone());
            let item = HistoryOutput {
                out_index: idx as u32,
                addr_hash: hex::encode(out.addr_hash),
                amount: out.amount,
            };
            if owned_hashes.contains(&out.addr_hash) {
                mined_amount = mined_amount.saturating_add(out.amount);
                if first_addr.is_none() {
                    first_addr = Some(formatted);
                }
                wallet_outputs.push(item);
            } else {
                external_outputs.push(item);
            }
        }
        if mined_amount == 0 {
            return None;
        }
        let raw = tx.to_bytes();
        return Some(ChainTxHistoryRow {
            txid_hex: hex::encode(tx.txid()),
            wtxid_hex: hex::encode(tx.wtxid()),
            kind: HistoryKind::Mined,
            amount: mined_amount,
            net_amount: i64::try_from(mined_amount).unwrap_or(i64::MAX),
            fee: 0,
            bytes: raw.len(),
            confirmed,
            in_mempool: !confirmed,
            can_bump_fee: false,
            height,
            timestamp,
            confirmations,
            coinbase: true,
            counterparty: first_addr.unwrap_or_default(),
            wallet_inputs: Vec::new(),
            wallet_outputs,
            external_outputs,
            output_addrs,
            raw_hex: hex::encode(raw),
        });
    }

    let mut total_in: u64 = 0;
    let mut wallet_in_sum: u64 = 0;
    let mut any_my_in = false;
    let mut all_inputs_resolved = true;
    let mut wallet_inputs = Vec::new();
    for (i, op) in tx.inputs.iter().enumerate() {
        if let Some(prev) = prevout_for(i, op) {
            total_in = total_in.saturating_add(prev.amount);
            if owned_hashes.contains(&prev.addr_hash) {
                any_my_in = true;
                wallet_in_sum = wallet_in_sum.saturating_add(prev.amount);
                wallet_inputs.push(HistoryInput {
                    outpoint: *op,
                    addr_hash: hex::encode(prev.addr_hash),
                    amount: prev.amount,
                });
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
    let mut wallet_outputs = Vec::new();
    let mut external_outputs = Vec::new();
    let mut output_addrs = HashMap::new();
    for (idx, out) in tx.outputs.iter().enumerate() {
        total_out = total_out.saturating_add(out.amount);
        let formatted = format_address(out.addr_version, &out.addr_hash);
        output_addrs.insert(idx as u32, formatted.clone());
        let item = HistoryOutput {
            out_index: idx as u32,
            addr_hash: hex::encode(out.addr_hash),
            amount: out.amount,
        };
        if owned_hashes.contains(&out.addr_hash) {
            my_out = my_out.saturating_add(out.amount);
            if first_my_addr.is_none() {
                first_my_addr = Some(formatted);
            }
            wallet_outputs.push(item);
        } else {
            external_out = external_out.saturating_add(out.amount);
            if first_external_addr.is_none() {
                first_external_addr = Some(formatted);
            }
            external_outputs.push(item);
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

    let (kind, amount, net_amount, counterparty) = if !any_my_in {
        (
            HistoryKind::Received,
            my_out,
            i64::try_from(my_out).unwrap_or(i64::MAX),
            first_my_addr.unwrap_or_default(),
        )
    } else if external_out > 0 {
        let net = (my_out as i128 - wallet_in_sum as i128).clamp(i64::MIN as i128, i64::MAX as i128)
            as i64;
        (
            HistoryKind::Sent,
            external_out,
            net,
            first_external_addr.unwrap_or_default(),
        )
    } else {
        let net = (my_out as i128 - wallet_in_sum as i128).clamp(i64::MIN as i128, i64::MAX as i128)
            as i64;
        (
            HistoryKind::SelfTransfer,
            my_out,
            net,
            first_my_addr.unwrap_or_default(),
        )
    };

    let raw = tx.to_bytes();
    Some(ChainTxHistoryRow {
        txid_hex: hex::encode(tx.txid()),
        wtxid_hex: hex::encode(tx.wtxid()),
        kind,
        amount,
        net_amount,
        fee,
        bytes: raw.len(),
        confirmed,
        in_mempool: !confirmed,
        can_bump_fee: !confirmed && any_my_in,
        height,
        timestamp,
        confirmations,
        coinbase: false,
        counterparty,
        wallet_inputs,
        wallet_outputs,
        external_outputs,
        output_addrs,
        raw_hex: hex::encode(raw),
    })
}

pub fn scan_block_for_wallet(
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

pub fn merge_history_rows(
    chain_rows: &[ChainTxHistoryRow],
    local_history: &[TxHistoryEntry],
) -> Vec<ChainTxHistoryRow> {
    let mut seen: HashSet<String> = HashSet::with_capacity(chain_rows.len() + local_history.len());
    let local_ts_by_txid: HashMap<&str, u64> = local_history
        .iter()
        .filter(|e| e.timestamp > 0)
        .map(|e| (e.txid_hex.as_str(), e.timestamp))
        .collect();
    let mut pending_rows: Vec<ChainTxHistoryRow> = Vec::new();
    let mut confirmed_rows: Vec<ChainTxHistoryRow> = Vec::new();

    for row in chain_rows {
        if seen.insert(row.txid_hex.clone()) {
            let mut cloned = row.clone();
            if cloned.timestamp == 0 {
                if let Some(&ts) = local_ts_by_txid.get(cloned.txid_hex.as_str()) {
                    cloned.timestamp = ts;
                }
            }
            if cloned.confirmed {
                confirmed_rows.push(cloned);
            } else {
                pending_rows.push(cloned);
            }
        }
    }

    for entry in local_history.iter().rev() {
        if !seen.insert(entry.txid_hex.clone()) {
            continue;
        }
        let (kind, net_amount) = match entry.direction {
            TxDirection::Sent => {
                let total_out = entry.amount.saturating_add(entry.fee);
                (
                    HistoryKind::Sent,
                    -(i64::try_from(total_out).unwrap_or(i64::MAX)),
                )
            }
            TxDirection::Received => (
                HistoryKind::Received,
                i64::try_from(entry.amount).unwrap_or(i64::MAX),
            ),
            TxDirection::Mined => (
                HistoryKind::Mined,
                i64::try_from(entry.amount).unwrap_or(i64::MAX),
            ),
        };
        let row = ChainTxHistoryRow {
            txid_hex: entry.txid_hex.clone(),
            wtxid_hex: String::new(),
            kind,
            amount: entry.amount,
            net_amount,
            fee: entry.fee,
            bytes: 0,
            confirmed: entry.confirmed,
            in_mempool: false,
            can_bump_fee: !entry.confirmed && entry.direction == TxDirection::Sent,
            height: None,
            timestamp: entry.timestamp,
            confirmations: 0,
            coinbase: entry.direction == TxDirection::Mined,
            counterparty: entry.recipient_address.clone(),
            wallet_inputs: Vec::new(),
            wallet_outputs: Vec::new(),
            external_outputs: Vec::new(),
            output_addrs: HashMap::new(),
            raw_hex: String::new(),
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
    wallet_path: Option<PathBuf>,
    addrs_key: Vec<Hash32>,
    scanned_height: Option<u64>,
    scanned_hash: Option<Hash32>,
    last_tip_applied: Option<Hash32>,
    last_mempool_key: Option<(usize, usize, u64, Hash32)>,
    confirmed_rows: Vec<ChainTxHistoryRow>,
    mempool_rows: Vec<ChainTxHistoryRow>,
    unconfirmed_in_grains: u64,
    unconfirmed_change_grains: u64,
    unconfirmed_received_grains: u64,
    mempool_spent_outpoints: HashSet<OutPoint>,
    used_in_history: HashSet<Hash32>,
}

impl HistoryScanState {
    fn clear(&mut self) {
        self.wallet_path = None;
        self.addrs_key.clear();
        self.scanned_height = None;
        self.scanned_hash = None;
        self.last_tip_applied = None;
        self.last_mempool_key = None;
        self.confirmed_rows.clear();
        self.mempool_rows.clear();
        self.unconfirmed_in_grains = 0;
        self.unconfirmed_change_grains = 0;
        self.unconfirmed_received_grains = 0;
        self.mempool_spent_outpoints.clear();
        self.used_in_history.clear();
    }

    fn reset_chain_scan(&mut self) {
        self.scanned_height = None;
        self.scanned_hash = None;
        self.last_tip_applied = None;
        self.confirmed_rows.clear();
        self.used_in_history.clear();
    }

    fn record_used_from_row(&mut self, row: &ChainTxHistoryRow) {
        for o in &row.wallet_outputs {
            if let Ok(raw) = hex::decode(&o.addr_hash) {
                if let Ok(h) = raw.try_into() {
                    self.used_in_history.insert(h);
                }
            }
        }
        for i in &row.wallet_inputs {
            if let Ok(raw) = hex::decode(&i.addr_hash) {
                if let Ok(h) = raw.try_into() {
                    self.used_in_history.insert(h);
                }
            }
        }
    }

    fn combined_snapshot(&self) -> Vec<ChainTxHistoryRow> {
        let mut out = Vec::with_capacity(self.mempool_rows.len() + self.confirmed_rows.len());
        out.extend(self.mempool_rows.iter().cloned());
        out.extend(self.confirmed_rows.iter().rev().cloned());
        out
    }
}

pub fn spawn_snapshot_worker(
    ctx: Arc<NodeContext>,
    active_wallet: Arc<Mutex<Option<ActiveWallet>>>,
    snapshot: Arc<Mutex<UiSnapshot>>,
    wallet_dirty: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut last_tip: Option<Hash32> = None;
        let mut last_mempool_key: Option<(usize, usize, u64, Hash32)> = None;
        let mut last_wallet_tip: Option<Hash32> = None;
        let mut last_wallet_mempool_key: Option<(usize, usize, u64, Hash32)> = None;
        let mut last_wallet_path: Option<PathBuf> = None;
        let mut history_state = HistoryScanState::default();

        while !stop.load(Ordering::Relaxed) {
            let effective_listen_addr = ctx.effective_listen_addr();
            let peer_infos = ctx.peer_infos();
            let known_peers = ctx.peer_list();
            let ban_list = ctx.ban_list();
            let dandelion_stem_len = ctx.dandelion_stem_pool_len();

            // Lock ordering: acquire & release `active_wallet` BEFORE touching `ctx.chain` or `snapshot`.
            let wallet_query = {
                let guard = active_wallet.lock().unwrap();
                guard.as_ref().and_then(|aw| {
                    aw.wallet.address_hashes().ok().map(|hashes| {
                        (
                            aw.path.clone(),
                            hashes,
                            aw.wallet.pending_spent.clone(),
                            aw.wallet.frozen_outpoints.clone(),
                        )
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
                    next_snap.txindex = c.txindex_enabled();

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

                    let entries = c.mempool_entries();
                    let mempool_fp = entries.iter().fold(0u64, |acc, e| {
                        let txid = e.tx.txid();
                        let lo = u64::from_le_bytes(txid[0..8].try_into().unwrap_or([0u8; 8]));
                        let hi = u64::from_le_bytes(txid[8..16].try_into().unwrap_or([0u8; 8]));
                        acc ^ lo.rotate_left(7) ^ hi
                    });
                    let mempool_key = (mempool_len, mempool_bytes, mempool_fp, tip);
                    if last_mempool_key != Some(mempool_key) {
                        let txs: Vec<MempoolEntrySummary> = entries
                            .iter()
                            .map(|e| MempoolEntrySummary {
                                txid: hex::encode(e.tx.txid()),
                                fee: e.fee,
                                bytes: e.size,
                                fee_per_byte: (e.fee as f64) / (e.size.max(1) as f64),
                                inputs: e.tx.inputs.len(),
                                outputs: e.tx.outputs.len(),
                            })
                            .collect();
                        let summary = MempoolSummary {
                            count: entries.len(),
                            bytes: mempool_bytes,
                            txs,
                        };
                        next_snap.fee_presets = FeeRatePresets::from_mempool(&summary);
                        next_snap.mempool_summary = summary;
                        last_mempool_key = Some(mempool_key);
                    }

                    let dirty = wallet_dirty.swap(false, Ordering::AcqRel);
                    match wallet_query {
                        Some((w_path, addrs, pending_spent, frozen_outpoints)) => {
                            let mut sorted_addrs = addrs.clone();
                            sorted_addrs.sort_unstable();
                            sorted_addrs.dedup();
                            let addrs_changed = history_state.addrs_key != sorted_addrs
                                || history_state.wallet_path.as_ref() != Some(&w_path);
                            let path_changed = last_wallet_path.as_ref() != Some(&w_path);
                            let tip_changed = last_wallet_tip != Some(tip);
                            let mempool_changed = last_wallet_mempool_key != Some(mempool_key);

                            let mut history_updated = false;
                            if addrs_changed {
                                history_state.wallet_path = Some(w_path.clone());
                                history_state.addrs_key = sorted_addrs;
                                history_state.reset_chain_scan();
                                history_state.last_mempool_key = None;
                                history_updated = true;
                            }

                            let mempool_needs_refresh = dirty
                                || addrs_changed
                                || history_state.last_mempool_key != Some(mempool_key);
                            if mempool_needs_refresh {
                                let owned_set: HashSet<Hash32> =
                                    history_state.addrs_key.iter().copied().collect();
                                let mp = summarize_mempool_for_wallet(&entries, height, &owned_set);
                                history_state.mempool_rows = mp.rows;
                                history_state.unconfirmed_in_grains = mp.unconfirmed_in_grains;
                                history_state.unconfirmed_change_grains =
                                    mp.unconfirmed_change_grains;
                                history_state.unconfirmed_received_grains =
                                    mp.unconfirmed_received_grains;
                                history_state.mempool_spent_outpoints = mp.mempool_spent_outpoints;
                                history_state.last_mempool_key = Some(mempool_key);
                                history_updated = true;
                            }

                            if dirty || tip_changed || path_changed || mempool_changed {
                                let owned = if addrs.is_empty() {
                                    Vec::new()
                                } else {
                                    c.utxos_for_addresses(&addrs)
                                };
                                let next_h = height.saturating_add(1);
                                let maturity = c.params.coinbase_maturity;
                                let mut bal = WalletBalance::default();
                                let mut frozen_bal = 0u64;
                                let mut frozen_cnt = 0usize;
                                let mut live_outpoints = HashSet::with_capacity(owned.len());
                                let mut spendable_utxos = Vec::with_capacity(owned.len());
                                let mut mature_utxos = Vec::new();

                                for (op, u) in &owned {
                                    live_outpoints.insert(*op);
                                    let is_mature = !u.is_coinbase
                                        || next_h >= op.height.saturating_add(maturity);
                                    spendable_utxos.push(SpendableUtxo {
                                        outpoint: *op,
                                        utxo: u.clone(),
                                        mature: is_mature,
                                    });
                                    bal.utxo_count += 1;
                                    let is_pending = pending_spent.contains(op)
                                        || history_state.mempool_spent_outpoints.contains(op);
                                    let is_frozen = frozen_outpoints.contains(op);
                                    if is_frozen {
                                        frozen_cnt += 1;
                                        if is_mature && !is_pending {
                                            frozen_bal = frozen_bal.saturating_add(u.output.amount);
                                        }
                                    }
                                    if is_pending {
                                        bal.pending_outgoing =
                                            bal.pending_outgoing.saturating_add(u.output.amount);
                                    } else if is_mature {
                                        if !is_frozen {
                                            bal.spendable =
                                                bal.spendable.saturating_add(u.output.amount);
                                            mature_utxos.push((*op, u.clone()));
                                        }
                                    } else {
                                        bal.immature = bal.immature.saturating_add(u.output.amount);
                                    }
                                }
                                next_snap.wallet_path = Some(w_path.clone());
                                next_snap.wallet_balance = Some(bal);
                                next_snap.unconfirmed_in_grains =
                                    history_state.unconfirmed_in_grains;
                                next_snap.unconfirmed_change_grains =
                                    history_state.unconfirmed_change_grains;
                                next_snap.unconfirmed_received_grains =
                                    history_state.unconfirmed_received_grains;
                                next_snap.frozen_balance = frozen_bal;
                                next_snap.frozen_count = frozen_cnt;
                                next_snap.owned_outpoints = Some((height, live_outpoints));
                                next_snap.utxos = spendable_utxos;
                                next_snap.mature_utxos = mature_utxos;
                                last_wallet_tip = Some(tip);
                                last_wallet_mempool_key = Some(mempool_key);
                                last_wallet_path = Some(w_path);
                            }

                            // Incremental batched chain-synced transaction history.
                            let scan_incomplete = history_state.scanned_height != Some(height)
                                || history_state.last_tip_applied != Some(tip);

                            if dirty || tip_changed || scan_incomplete || mempool_needs_refresh {
                                let owned_set: HashSet<Hash32> =
                                    history_state.addrs_key.iter().copied().collect();

                                if owned_set.is_empty() || height == 0 {
                                    if !history_state.confirmed_rows.is_empty() {
                                        history_state.confirmed_rows.clear();
                                        history_state.used_in_history.clear();
                                        history_updated = true;
                                    }
                                    history_state.scanned_height = Some(height);
                                    history_state.scanned_hash = Some(tip);
                                    history_state.last_tip_applied = Some(tip);
                                } else {
                                    if let Some(prev_h) = history_state.scanned_height {
                                        if prev_h > height
                                            || c.hash_at_height(prev_h)
                                                != history_state.scanned_hash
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
                                                    &block, h, height, &prevouts, &owned_set,
                                                );
                                                for row in found {
                                                    history_state.record_used_from_row(&row);
                                                    history_state.confirmed_rows.push(row);
                                                }
                                            }
                                        }
                                        if history_state.confirmed_rows.len() > MAX_UI_HISTORY_ROWS
                                        {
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

                            // Combine all observed used address hashes (UTXOs + chain history + mempool).
                            let mut used = history_state.used_in_history.clone();
                            for u in &next_snap.utxos {
                                used.insert(u.utxo.output.addr_hash);
                            }
                            for row in &history_state.mempool_rows {
                                for o in &row.wallet_outputs {
                                    if let Ok(raw) = hex::decode(&o.addr_hash) {
                                        if let Ok(h) = raw.try_into() {
                                            used.insert(h);
                                        }
                                    }
                                }
                            }
                            next_snap.used_addr_hashes = used;
                            next_snap.history_scanning = history_more_batches;
                        }
                        None => {
                            next_snap.wallet_path = None;
                            next_snap.wallet_balance = None;
                            next_snap.unconfirmed_in_grains = 0;
                            next_snap.unconfirmed_change_grains = 0;
                            next_snap.unconfirmed_received_grains = 0;
                            next_snap.frozen_balance = 0;
                            next_snap.frozen_count = 0;
                            next_snap.owned_outpoints = None;
                            next_snap.utxos.clear();
                            next_snap.mature_utxos.clear();
                            next_snap.used_addr_hashes.clear();
                            next_snap.chain_history.clear();
                            next_snap.history_scanning = false;
                            last_wallet_tip = None;
                            last_wallet_mempool_key = None;
                            last_wallet_path = None;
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
                next_snap.wallet_path = None;
                next_snap.wallet_balance = None;
                next_snap.unconfirmed_in_grains = 0;
                next_snap.unconfirmed_change_grains = 0;
                next_snap.unconfirmed_received_grains = 0;
                next_snap.frozen_balance = 0;
                next_snap.frozen_count = 0;
                next_snap.owned_outpoints = None;
                next_snap.utxos.clear();
                next_snap.mature_utxos.clear();
                next_snap.used_addr_hashes.clear();
                next_snap.chain_history.clear();
                next_snap.history_scanning = false;
                history_state.clear();
            }

            *snapshot.lock().unwrap() = next_snap;

            if history_more_batches {
                thread::sleep(Duration::from_millis(5));
            } else {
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

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::chain::ChainState;
    use scruple::params::{Network, NetworkParams, BLOCK_REWARD};
    use scruple::pow::RandomXEngine;
    use scruple::wallet::Wallet;

    #[test]
    fn gui_chain_history_classifies_mined_received_sent_self_and_merges_pending() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (mut alice, phrase) = Wallet::create_new();
        let (bob, _) = Wallet::create_new();
        let alice_0 = alice.keys[0].addr_hash().unwrap();
        let alice_2 = alice
            .try_next_receive_address()
            .unwrap()
            .addr_hash()
            .unwrap();
        let bob_0 = bob.keys[0].addr_hash().unwrap();

        let (b1, h1, _) = chain.mine_one_block(alice_0, &mut pow).unwrap();
        let (b2, h2, _) = chain.mine_one_block(alice_0, &mut pow).unwrap();
        let (_b3, _h3, _) = chain.mine_one_block(bob_0, &mut pow).unwrap();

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

        let mut device2 = Wallet::from_mnemonic(&phrase, 2).unwrap();
        device2.rescan_utxos(&chain.utxos(), 2).unwrap();
        let alice_owned: HashSet<Hash32> = device2.address_hashes().unwrap().into_iter().collect();
        let bob_owned: HashSet<Hash32> = bob.address_hashes().unwrap().into_iter().collect();
        let tip_h = chain.height();

        let r1 = scan_block_for_wallet(
            &b1,
            h1,
            tip_h,
            &chain.resolve_block_prevouts(&b1),
            &alice_owned,
        );
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].kind, HistoryKind::Mined);
        assert_eq!(r1[0].amount, BLOCK_REWARD);
        assert_eq!(r1[0].confirmations, tip_h - h1 + 1);
        assert!(!r1[0].wtxid_hex.is_empty());
        assert!(!r1[0].raw_hex.is_empty());

        let r2 = scan_block_for_wallet(
            &b2,
            h2,
            tip_h,
            &chain.resolve_block_prevouts(&b2),
            &alice_owned,
        );
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].kind, HistoryKind::Mined);

        let r4_alice = scan_block_for_wallet(
            &b4,
            h4,
            tip_h,
            &chain.resolve_block_prevouts(&b4),
            &alice_owned,
        );
        assert_eq!(r4_alice.len(), 1);
        assert_eq!(r4_alice[0].kind, HistoryKind::Sent);
        assert_eq!(r4_alice[0].amount, 40_000_000);
        assert_eq!(r4_alice[0].fee, 100_000);
        assert_eq!(r4_alice[0].txid_hex, hex::encode(tx_send.txid()));
        assert_eq!(r4_alice[0].wallet_inputs.len(), 1);
        assert_eq!(r4_alice[0].external_outputs.len(), 1);

        let r4_bob = scan_block_for_wallet(
            &b4,
            h4,
            tip_h,
            &chain.resolve_block_prevouts(&b4),
            &bob_owned,
        );
        assert_eq!(r4_bob.len(), 2);
        assert_eq!(r4_bob[0].kind, HistoryKind::Mined);
        assert_eq!(r4_bob[1].kind, HistoryKind::Received);
        assert_eq!(r4_bob[1].amount, 40_000_000);

        let r5_alice = scan_block_for_wallet(
            &b5,
            h5,
            tip_h,
            &chain.resolve_block_prevouts(&b5),
            &alice_owned,
        );
        assert_eq!(r5_alice.len(), 1);
        assert_eq!(r5_alice[0].kind, HistoryKind::SelfTransfer);
        assert_eq!(r5_alice[0].amount, BLOCK_REWARD - 100_000);
        assert_eq!(r5_alice[0].fee, 100_000);
        assert_eq!(r5_alice[0].net_amount, -100_000);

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

    #[test]
    fn mempool_summary_tracks_returning_change_incoming_and_exact_net_delta() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (mut alice, _) = Wallet::create_new();
        let (mut bob, _) = Wallet::create_new();
        let alice_0 = alice.keys[0].addr_hash().unwrap();
        let bob_0 = bob.keys[0].addr_hash().unwrap();

        // Mine 2 blocks to Alice (2 XSL) and 3 blocks to Bob (so Alice's 2 coins & Bob's first coin
        // are mature on devnet where maturity = 2).
        chain.mine_one_block(alice_0, &mut pow).unwrap();
        chain.mine_one_block(alice_0, &mut pow).unwrap();
        chain.mine_one_block(bob_0, &mut pow).unwrap();
        chain.mine_one_block(bob_0, &mut pow).unwrap();
        chain.mine_one_block(bob_0, &mut pow).unwrap();

        // Alice spends BOTH 1 XSL coins (2.0 XSL total) to send 1.0 XSL to Bob + 0.9999 XSL change back.
        let alice_mature = chain.utxos_for_addresses(&[alice_0]);
        assert_eq!(alice_mature.len(), 2);
        let send_amount = 100_000_000u64; // 1.0 XSL
        let fee = 10_000u64; // 0.0001 XSL
        let expected_change = 2 * BLOCK_REWARD - send_amount - fee; // 0.9999 XSL

        // Build & sign outgoing tx from Alice (derives odd change key inside `alice`) and add to mempool.
        let tx_alice_send = alice
            .build_and_sign_tx(&alice_mature, bob_0, send_amount, fee)
            .unwrap();
        let alice_txid_hex = hex::encode(tx_alice_send.txid());
        chain.add_to_mempool(tx_alice_send.clone()).unwrap();

        // Bob sends Alice an incoming 0.5 XSL unconfirmed payment in the same mempool.
        let bob_mature: Vec<_> = chain
            .utxos_for_addresses(&[bob_0])
            .into_iter()
            .filter(|(op, _)| op.height == 3)
            .collect();
        assert_eq!(bob_mature.len(), 1);
        let incoming_amount = 50_000_000u64; // 0.5 XSL
        let bob_fee = 5_000u64;
        let tx_bob_to_alice = bob
            .build_and_sign_tx(&bob_mature, alice_0, incoming_amount, bob_fee)
            .unwrap();
        let bob_txid_hex = hex::encode(tx_bob_to_alice.txid());
        chain.add_to_mempool(tx_bob_to_alice.clone()).unwrap();

        let alice_owned: HashSet<Hash32> = alice.address_hashes().unwrap().into_iter().collect();
        let mp_entries = chain.mempool_entries();
        let summary = summarize_mempool_for_wallet(&mp_entries, chain.height(), &alice_owned);

        // Returning change (0.9999 XSL) + external incoming (0.5 XSL) must both be tracked!
        assert_eq!(summary.unconfirmed_change_grains, expected_change);
        assert_eq!(summary.unconfirmed_received_grains, incoming_amount);
        assert_eq!(
            summary.unconfirmed_in_grains,
            expected_change + incoming_amount
        );
        assert_eq!(summary.mempool_spent_outpoints.len(), 2);
        assert_eq!(summary.rows.len(), 2);

        // Outgoing tx row: Sent, 0 conf, in_mempool=true, can_bump_fee=true, exact net -1.0001 XSL (NOT -2 XSL!).
        let sent_row = summary
            .rows
            .iter()
            .find(|r| r.txid_hex == alice_txid_hex)
            .expect("missing unconfirmed outgoing tx row");
        assert_eq!(sent_row.kind, HistoryKind::Sent);
        assert!(!sent_row.confirmed);
        assert!(sent_row.in_mempool);
        assert!(sent_row.can_bump_fee);
        assert_eq!(sent_row.confirmations, 0);
        assert_eq!(sent_row.height, None);
        assert_eq!(sent_row.net_amount, -((send_amount + fee) as i64));
        assert_eq!(sent_row.wallet_outputs.len(), 1);
        assert_eq!(sent_row.wallet_outputs[0].amount, expected_change);

        // Incoming tx row: Received, 0 conf, in_mempool=true, can_bump_fee=false, net +0.5 XSL.
        let recv_row = summary
            .rows
            .iter()
            .find(|r| r.txid_hex == bob_txid_hex)
            .expect("missing unconfirmed incoming tx row");
        assert_eq!(recv_row.kind, HistoryKind::Received);
        assert!(!recv_row.confirmed);
        assert!(recv_row.in_mempool);
        assert!(!recv_row.can_bump_fee);
        assert_eq!(recv_row.confirmations, 0);
        assert_eq!(recv_row.height, None);
        assert_eq!(recv_row.net_amount, incoming_amount as i64);

        // Merging with local history deduplicates by txid, preserves mempool details, and inherits local timestamp.
        let local = vec![TxHistoryEntry {
            txid_hex: alice_txid_hex.clone(),
            direction: TxDirection::Sent,
            recipient_address: bob.keys[0].address.clone(),
            amount: send_amount,
            fee,
            timestamp: 1_796_257_000,
            confirmed: false,
            spent_outpoints: tx_alice_send.inputs.clone(),
        }];
        let merged = merge_history_rows(&summary.rows, &local);
        assert_eq!(merged.len(), 2);
        let merged_sent = merged
            .iter()
            .find(|r| r.txid_hex == alice_txid_hex)
            .unwrap();
        assert_eq!(merged_sent.timestamp, 1_796_257_000);
        assert!(merged_sent.in_mempool);
        assert_eq!(merged_sent.net_amount, -((send_amount + fee) as i64));
    }
}

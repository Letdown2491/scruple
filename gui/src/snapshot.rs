use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use eframe::egui;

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
    pub height: Option<u64>,
    pub timestamp: u64,
    pub confirmations: u64,
    pub coinbase: bool,
    pub counterparty: String,
    pub wallet_inputs: Vec<HistoryInput>,
    pub wallet_outputs: Vec<HistoryOutput>,
    pub external_outputs: Vec<HistoryOutput>,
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
        for (idx, out) in tx.outputs.iter().enumerate() {
            let item = HistoryOutput {
                out_index: idx as u32,
                addr_hash: hex::encode(out.addr_hash),
                amount: out.amount,
            };
            if owned_hashes.contains(&out.addr_hash) {
                mined_amount = mined_amount.saturating_add(out.amount);
                if first_addr.is_none() {
                    first_addr = Some(format_address(out.addr_version, &out.addr_hash));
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
            height,
            timestamp,
            confirmations,
            coinbase: true,
            counterparty: first_addr.unwrap_or_default(),
            wallet_inputs: Vec::new(),
            wallet_outputs,
            external_outputs,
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
    for (idx, out) in tx.outputs.iter().enumerate() {
        total_out = total_out.saturating_add(out.amount);
        let item = HistoryOutput {
            out_index: idx as u32,
            addr_hash: hex::encode(out.addr_hash),
            amount: out.amount,
        };
        if owned_hashes.contains(&out.addr_hash) {
            my_out = my_out.saturating_add(out.amount);
            if first_my_addr.is_none() {
                first_my_addr = Some(format_address(out.addr_version, &out.addr_hash));
            }
            wallet_outputs.push(item);
        } else {
            external_out = external_out.saturating_add(out.amount);
            if first_external_addr.is_none() {
                first_external_addr = Some(format_address(out.addr_version, &out.addr_hash));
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
        height,
        timestamp,
        confirmations,
        coinbase: false,
        counterparty,
        wallet_inputs,
        wallet_outputs,
        external_outputs,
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
            height: None,
            timestamp: entry.timestamp,
            confirmations: 0,
            coinbase: entry.direction == TxDirection::Mined,
            counterparty: entry.recipient_address.clone(),
            wallet_inputs: Vec::new(),
            wallet_outputs: Vec::new(),
            external_outputs: Vec::new(),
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
    last_mempool_key: Option<(usize, usize, Hash32)>,
    confirmed_rows: Vec<ChainTxHistoryRow>,
    mempool_rows: Vec<ChainTxHistoryRow>,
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
        let mut last_mempool_key: Option<(usize, usize, Hash32)> = None;
        let mut last_wallet_tip: Option<Hash32> = None;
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

                    let mempool_key = (mempool_len, mempool_bytes, tip);
                    if last_mempool_key != Some(mempool_key) {
                        let entries = c.mempool_entries();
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
                            let path_changed = last_wallet_path.as_ref() != Some(&w_path);
                            let tip_changed = last_wallet_tip != Some(tip);
                            if dirty || tip_changed || path_changed {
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
                                    let is_pending = pending_spent.contains(op);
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
                                next_snap.frozen_balance = frozen_bal;
                                next_snap.frozen_count = frozen_cnt;
                                next_snap.owned_outpoints = Some((height, live_outpoints));
                                next_snap.utxos = spendable_utxos;
                                next_snap.mature_utxos = mature_utxos;
                                last_wallet_tip = Some(tip);
                                last_wallet_path = Some(w_path.clone());
                            }

                            // Incremental batched chain-synced transaction history.
                            let mut sorted_addrs = addrs;
                            sorted_addrs.sort_unstable();
                            sorted_addrs.dedup();
                            let addrs_changed = history_state.addrs_key != sorted_addrs
                                || history_state.wallet_path.as_ref() != Some(&w_path);
                            let mut history_updated = false;
                            if addrs_changed {
                                history_state.wallet_path = Some(w_path);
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
                            next_snap.frozen_balance = 0;
                            next_snap.frozen_count = 0;
                            next_snap.owned_outpoints = None;
                            next_snap.utxos.clear();
                            next_snap.mature_utxos.clear();
                            next_snap.used_addr_hashes.clear();
                            next_snap.chain_history.clear();
                            next_snap.history_scanning = false;
                            last_wallet_tip = None;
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
}

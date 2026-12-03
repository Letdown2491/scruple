use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::crypto::{blake3_domain, verify_signature, Hash32};
use crate::params::{
    NetworkParams, ADDR_VERSION_SQISIGN_L1, BLOCK_REWARD, BLOCK_VERSION, DUST_FLOOR, LWMA_WINDOW,
    MAX_BLOCK_SIZE, MAX_FUTURE_BLOCK_TIME, MAX_MEMPOOL_BYTES, MAX_TX_IO, MAX_TX_SIZE,
    MIN_RELAY_FEE_PER_BYTE,
};
use crate::pow::{
    genesis_randomx_seed, next_target_bits, randomx_seed_height, work_from_bits, RandomXEngine,
    RandomXMiner, RandomXMode, U256,
};
use crate::storage::{
    ActiveChainUpdate, BlockCommit, BlockUndo, ChainStore, StorageError, StoredHeaderEntry,
    FLAG_BODY_VALIDATED, FLAG_HAS_BODY,
};
use crate::types::{Block, BlockHeader, OutPoint, Transaction, Utxo};

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("block already known")]
    DuplicateBlock,
    #[error("unknown parent block")]
    UnknownParent,
    #[error("block exceeds 1 MB hard limit ({0} > {MAX_BLOCK_SIZE})")]
    BlockTooLarge(usize),
    #[error("unsupported block version: {0}")]
    BadVersion(u8),
    #[error("invalid timestamp: {0}")]
    BadTimestamp(String),
    #[error("unexpected target_bits: got 0x{got:08x}, expected 0x{expected:08x}")]
    BadTargetBits { got: u32, expected: u32 },
    #[error("invalid RandomX proof-of-work")]
    InvalidPow,
    #[error("merkle root mismatch")]
    BadMerkleRoot,
    #[error("invalid coinbase: {0}")]
    BadCoinbase(String),
    #[error("invalid transaction: {0}")]
    InvalidTx(String),
    #[error("transaction fee too low: {fee} grains < minimum {min_fee} grains for {size} B ({MIN_RELAY_FEE_PER_BYTE} grain/B)")]
    FeeTooLow {
        fee: u64,
        min_fee: u64,
        size: usize,
    },
    #[error("mempool full: transaction fee rate too low to displace existing entries")]
    MempoolFull,
    #[error("cannot reorg to height {fork_height} below pruned height {pruned_below}")]
    PrunedReorg { fork_height: u64, pruned_below: u64 },
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("PoW error: {0}")]
    Pow(#[from] crate::pow::PowError),
}

#[derive(Debug, Clone)]
pub struct BlockIndexEntry {
    pub height: u64,
    pub hash: Hash32,
    pub cum_work: U256,
    pub header: BlockHeader,
}

impl From<StoredHeaderEntry> for BlockIndexEntry {
    fn from(s: StoredHeaderEntry) -> Self {
        Self {
            height: s.height,
            hash: s.hash,
            cum_work: s.cum_work,
            header: s.header,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MempoolEntry {
    pub tx: Transaction,
    pub fee: u64,
    pub size: usize,
    /// Exact UTXOs (in input order) this tx was validated against. Because the sighash commits
    /// to every spent UTXO's `txid` and `Output`, a mempool tx whose inputs still resolve to these
    /// exact UTXOs remains signature-valid without re-running SQIsign verification.
    pub spent_utxos: Vec<Utxo>,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Cryptographic commitment to the network seed, 32-byte Nostr fair-launch anchor, and genesis timestamp.
pub fn genesis_commitment(params: &NetworkParams) -> Hash32 {
    let mut data = Vec::with_capacity(params.genesis_seed.len() + 32 + 8);
    data.extend_from_slice(params.genesis_seed);
    data.extend_from_slice(&params.genesis_anchor);
    data.extend_from_slice(&params.genesis_timestamp.to_le_bytes());
    blake3_domain(b"scruple-genesis-anchor-v1", &data)
}

/// Deterministic genesis block (height 0, unspendable burn output, no PoW required).
///
/// Cryptographically commits to `params.genesis_anchor` (Nostr event ID) in both
/// `header.prev_hash` (`genesis_commitment`) and the height-0 unspendable coinbase output
/// (`params.genesis_anchor`), proving Block 1 was mined strictly after the Nostr announcement.
pub fn genesis_block(params: &NetworkParams) -> Block {
    let commitment = genesis_commitment(params);
    let coinbase = Transaction::new_coinbase(0, params.genesis_anchor, BLOCK_REWARD);
    let txs = vec![coinbase];
    let merkle_root = Block::compute_merkle_root(&txs);
    let header = BlockHeader {
        version: BLOCK_VERSION,
        prev_hash: commitment,
        merkle_root,
        timestamp: params.genesis_timestamp,
        target_bits: params.initial_target_bits,
        nonce: 0,
    };
    Block {
        header,
        transactions: txs,
    }
}

/// In-memory UTXO overlay over `ChainStore` so block validation and multi-block reorgs
/// touch only affected UTXOs (O(block txs)) without ever cloning the entire UTXO set.
struct UtxoOverlay<'a> {
    store: &'a ChainStore,
    added: HashMap<OutPoint, Utxo>,
    removed: HashSet<OutPoint>,
}

impl<'a> UtxoOverlay<'a> {
    fn new(store: &'a ChainStore) -> Self {
        Self {
            store,
            added: HashMap::new(),
            removed: HashSet::new(),
        }
    }

    fn get(&self, op: &OutPoint) -> Result<Option<Utxo>, ChainError> {
        if let Some(u) = self.added.get(op) {
            return Ok(Some(u.clone()));
        }
        if self.removed.contains(op) {
            return Ok(None);
        }
        Ok(self.store.get_utxo(op)?)
    }

    fn insert(&mut self, op: OutPoint, utxo: Utxo) {
        self.removed.remove(&op);
        self.added.insert(op, utxo);
    }

    fn remove(&mut self, op: &OutPoint) -> Result<Option<Utxo>, ChainError> {
        if let Some(u) = self.added.remove(op) {
            // Keep `op` marked removed so any pre-existing store entry at the same OutPoint
            // (e.g., from a rolled-back fork block at the same height) stays masked & deleted.
            self.removed.insert(*op);
            return Ok(Some(u));
        }
        if self.removed.contains(op) {
            return Ok(None);
        }
        if let Some(u) = self.store.get_utxo(op)? {
            self.removed.insert(*op);
            return Ok(Some(u));
        }
        Ok(None)
    }

    /// Roll back a previously connected block using its persisted `BlockUndo`.
    fn rollback(&mut self, undo: &BlockUndo) -> Result<(), ChainError> {
        for op in &undo.created {
            let _ = self.remove(op)?;
        }
        for (op, utxo) in &undo.spent {
            self.insert(*op, utxo.clone());
        }
        Ok(())
    }

    fn into_diff(self) -> (Vec<OutPoint>, Vec<(OutPoint, Utxo)>) {
        let removed: Vec<OutPoint> = self.removed.into_iter().collect();
        let added: Vec<(OutPoint, Utxo)> = self.added.into_iter().collect();
        (removed, added)
    }
}

/// Complete single-node chain state backed by pure-Rust `redb` ACID storage:
/// bounded RAM (no full-chain or full-UTXO copy in RAM), instant restarts (no replay from genesis),
/// fast undo-log reorgs, optional block pruning, headers-first sync, and DoS-hardened mempool.
pub struct ChainState {
    pub params: NetworkParams,
    store: ChainStore,
    prune_keep_blocks: Option<u64>,
    tip_entry: BlockIndexEntry,
    best_header_entry: BlockIndexEntry,
    pruned_below_height: u64,
    mempool: HashMap<Hash32, MempoolEntry>,
    mempool_spent: HashSet<OutPoint>,
    mempool_bytes: usize,
    max_mempool_bytes: usize,
}

impl ChainState {
    /// Create an ephemeral in-memory chain (backed by `redb::backends::InMemoryBackend`,
    /// exercising the exact same ACID storage engine as disk-backed nodes).
    pub fn new_in_memory(params: NetworkParams) -> Self {
        let store = ChainStore::open_in_memory().expect("in-memory redb");
        Self::from_store(params, store, None).expect("init in-memory chain")
    }

    /// Open or initialize a persistent `redb`-backed chain directory (`chain.redb`),
    /// retaining all full blocks (unpruned).
    pub fn open(
        params: NetworkParams,
        data_dir: &Path,
        pow: &mut RandomXEngine,
    ) -> Result<Self, ChainError> {
        Self::open_with_options(params, data_dir, None, pow)
    }

    /// Open or initialize a persistent `redb`-backed chain directory with optional block pruning.
    ///
    /// - `prune_keep_blocks: Some(N)` retains the most recent `N` full blocks (plus genesis)
    ///   while preserving all block headers and the complete active UTXO set.
    /// - On restart, metadata & UTXOs load directly from `chain.redb` in O(1) without replaying
    ///   from genesis.
    pub fn open_with_options(
        params: NetworkParams,
        data_dir: &Path,
        prune_keep_blocks: Option<u64>,
        pow: &mut RandomXEngine,
    ) -> Result<Self, ChainError> {
        fs::create_dir_all(data_dir)?;
        let db_path = data_dir.join("chain.redb");
        let is_fresh_db = !db_path.exists();
        let store = ChainStore::open_file(&db_path)?;
        let mut state = Self::from_store(params, store, prune_keep_blocks)?;

        // One-time migration from legacy v0.1-alpha `blocks.dat` if upgrading an existing data dir.
        let legacy_path = data_dir.join("blocks.dat");
        if is_fresh_db && legacy_path.exists() {
            state.import_legacy_blocks_dat(&legacy_path, pow)?;
        }

        // If reopened with a tighter pruning window, prune now.
        if let Some(keep) = prune_keep_blocks {
            state.pruned_below_height = state.store.prune_to_keep(keep)?;
        }

        if state.height() > 0 {
            eprintln!(
                "[chain] opened redb state (tip height {}, headers {}, utxos {}, pruned_below {})",
                state.height(),
                state.header_height(),
                state.utxo_count(),
                state.pruned_below_height(),
            );
        }
        Ok(state)
    }

    fn from_store(
        params: NetworkParams,
        store: ChainStore,
        prune_keep_blocks: Option<u64>,
    ) -> Result<Self, ChainError> {
        let gen = genesis_block(&params);
        let meta = store.ensure_initialized(&gen)?;
        let tip_stored = store
            .get_header_entry(&meta.tip_hash)?
            .ok_or_else(|| StorageError::Corrupt("missing tip header entry".into()))?;
        let best_hdr_stored = store
            .get_header_entry(&meta.best_header_hash)?
            .ok_or_else(|| StorageError::Corrupt("missing best header entry".into()))?;

        Ok(Self {
            params,
            store,
            prune_keep_blocks,
            tip_entry: tip_stored.into(),
            best_header_entry: best_hdr_stored.into(),
            pruned_below_height: meta.pruned_below_height,
            mempool: HashMap::new(),
            mempool_spent: HashSet::new(),
            mempool_bytes: 0,
            max_mempool_bytes: MAX_MEMPOOL_BYTES,
        })
    }

    fn import_legacy_blocks_dat(
        &mut self,
        blocks_path: &Path,
        pow: &mut RandomXEngine,
    ) -> Result<(), ChainError> {
        let mut f = File::open(blocks_path)?;
        let mut len_buf = [0u8; 4];
        let mut imported = 0usize;
        let gen_hash = genesis_block(&self.params).header.block_hash();
        loop {
            match f.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
            let len = u32::from_le_bytes(len_buf) as usize;
            if len > MAX_BLOCK_SIZE {
                return Err(ChainError::BlockTooLarge(len));
            }
            let mut raw = vec![0u8; len];
            f.read_exact(&mut raw)?;
            let block = Block::from_bytes(&raw)
                .map_err(|e| ChainError::InvalidTx(format!("corrupt legacy block on disk: {e}")))?;
            if block.header.block_hash() == gen_hash {
                continue;
            }
            match self.add_block(block, pow) {
                Ok(_) | Err(ChainError::DuplicateBlock) => imported += 1,
                Err(e) => return Err(e),
            }
        }
        if imported > 0 {
            eprintln!(
                "[chain] migrated {imported} blocks from legacy blocks.dat into chain.redb (tip height {})",
                self.height()
            );
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Chain & header inspection accessors
    // -----------------------------------------------------------------------

    pub fn height(&self) -> u64 {
        self.tip_entry.height
    }

    pub fn header_height(&self) -> u64 {
        self.best_header_entry.height
    }

    pub fn tip_hash(&self) -> Hash32 {
        self.tip_entry.hash
    }

    pub fn best_header_hash(&self) -> Hash32 {
        self.best_header_entry.hash
    }

    pub fn tip_entry(&self) -> &BlockIndexEntry {
        &self.tip_entry
    }

    pub fn genesis_hash(&self) -> Hash32 {
        genesis_block(&self.params).header.block_hash()
    }

    pub fn pruned_below_height(&self) -> u64 {
        self.pruned_below_height
    }

    pub fn prune_keep_blocks(&self) -> Option<u64> {
        self.prune_keep_blocks
    }

    /// Configure the mempool byte capacity (defaults to `MAX_MEMPOOL_BYTES`).
    pub fn set_max_mempool_bytes(&mut self, max_bytes: usize) {
        self.max_mempool_bytes = max_bytes;
    }

    pub fn max_mempool_bytes(&self) -> usize {
        self.max_mempool_bytes
    }

    /// Returns `true` iff the full block body is validated and currently stored (not pruned or header-only).
    pub fn has_block(&self, hash: &Hash32) -> bool {
        self.store
            .get_header_entry(hash)
            .ok()
            .flatten()
            .map(|e| e.has_body() && e.is_body_validated())
            .unwrap_or(false)
    }

    /// Returns `true` iff a validated header for `hash` is known.
    pub fn has_header(&self, hash: &Hash32) -> bool {
        self.store
            .get_header_entry(hash)
            .ok()
            .flatten()
            .is_some()
    }

    pub fn get_index_entry(&self, hash: &Hash32) -> Option<BlockIndexEntry> {
        self.store
            .get_header_entry(hash)
            .ok()
            .flatten()
            .map(Into::into)
    }

    pub fn get_header(&self, hash: &Hash32) -> Option<BlockHeader> {
        self.store
            .get_header_entry(hash)
            .ok()
            .flatten()
            .map(|e| e.header)
    }

    pub fn get_header_by_height(&self, height: u64) -> Option<BlockHeader> {
        let hash = self.hash_at_height(height)?;
        self.get_header(&hash)
    }

    pub fn get_block(&self, hash: &Hash32) -> Option<Block> {
        self.store.get_block(hash).ok().flatten()
    }

    pub fn get_block_by_height(&self, height: u64) -> Option<Block> {
        let hash = self.hash_at_height(height)?;
        self.get_block(&hash)
    }

    pub fn hash_at_height(&self, height: u64) -> Option<Hash32> {
        self.store.get_active_hash_at(height).ok().flatten()
    }

    /// Return up to `limit` most recent headers along the active chain, ordered oldest -> newest.
    /// Works even when historical block bodies have been pruned.
    pub fn recent_headers(&self, limit: usize) -> Vec<BlockHeader> {
        self.recent_headers_ending_at(self.tip_hash(), limit)
    }

    /// Compute the exact compact `target_bits` required for the next block above the active tip.
    pub fn next_target_bits(&self) -> u32 {
        let recent = self.recent_headers_ending_at(self.tip_hash(), LWMA_WINDOW + 1);
        next_target_bits(&self.params, &recent)
    }

    /// Return up to `limit` most recent available (non-pruned) full blocks on the active chain,
    /// ordered newest -> oldest as `(height, Block)`.
    pub fn recent_blocks(&self, limit: usize) -> Vec<(u64, Block)> {
        if limit == 0 {
            return Vec::new();
        }
        let tip_h = self.height();
        let min_h = if self.pruned_below_height > 0 {
            self.pruned_below_height
        } else {
            0
        };
        let mut out = Vec::with_capacity(limit.min(tip_h.saturating_sub(min_h).saturating_add(1) as usize));
        let mut h = tip_h;
        loop {
            if let Some(b) = self.get_block_by_height(h) {
                out.push((h, b));
                if out.len() >= limit {
                    break;
                }
            }
            if h == 0 || h <= min_h {
                break;
            }
            h -= 1;
        }
        out
    }

    // -----------------------------------------------------------------------
    // UTXO accessors
    // -----------------------------------------------------------------------

    /// Return a snapshot map of all active UTXOs (preserved for backwards compatibility;
    /// prefer `utxo_count()`, `get_utxo()`, or `utxos_for_addresses()` in hot paths).
    pub fn utxos(&self) -> HashMap<OutPoint, Utxo> {
        self.store.all_utxos().unwrap_or_default()
    }

    pub fn utxo_count(&self) -> usize {
        self.store.utxo_count().unwrap_or(0)
    }

    pub fn get_utxo(&self, op: &OutPoint) -> Option<Utxo> {
        self.store.get_utxo(op).ok().flatten()
    }

    /// Query active UTXOs belonging to any address hash in `addrs` via the indexed `redb` lookup.
    /// An empty `addrs` slice returns all active UTXOs.
    pub fn utxos_for_addresses(&self, addrs: &[Hash32]) -> Vec<(OutPoint, Utxo)> {
        self.store.utxos_for_addresses(addrs).unwrap_or_default()
    }

    // -----------------------------------------------------------------------
    // Mempool accessors
    // -----------------------------------------------------------------------

    pub fn mempool_txs(&self) -> Vec<Transaction> {
        self.mempool.values().map(|e| e.tx.clone()).collect()
    }

    pub fn mempool_entries(&self) -> Vec<MempoolEntry> {
        self.mempool.values().cloned().collect()
    }

    pub fn mempool_len(&self) -> usize {
        self.mempool.len()
    }

    pub fn mempool_bytes(&self) -> usize {
        self.mempool_bytes
    }

    pub fn mempool_contains(&self, txid: &Hash32) -> bool {
        self.mempool.contains_key(txid)
    }

    // -----------------------------------------------------------------------
    // Headers-first sync & locators
    // -----------------------------------------------------------------------

    /// Exponentially spaced locator hashes from the active full-block tip down to genesis.
    pub fn block_locator(&self) -> Vec<Hash32> {
        let mut loc = Vec::with_capacity(32);
        let mut h = self.height();
        let mut step: u64 = 1;
        let mut count: usize = 0;
        loop {
            if let Some(hash) = self.hash_at_height(h) {
                loc.push(hash);
            }
            if h == 0 {
                break;
            }
            count += 1;
            if count >= 10 {
                step = step.saturating_mul(2);
            }
            h = h.saturating_sub(step);
        }
        loc
    }

    /// Exponentially spaced locator hashes from the best validated header tip down to genesis.
    pub fn header_locator(&self) -> Vec<Hash32> {
        let mut loc = Vec::with_capacity(32);
        let mut h = self.header_height();
        let mut step: u64 = 1;
        let mut count: usize = 0;
        loop {
            if let Some(hash) = self.store.get_best_header_hash_at(h).ok().flatten() {
                loc.push(hash);
            }
            if h == 0 {
                break;
            }
            count += 1;
            if count >= 10 {
                step = step.saturating_mul(2);
            }
            h = h.saturating_sub(step);
        }
        loc
    }

    /// Return up to `limit` headers along our best header chain immediately following the
    /// highest hash in `locator` that appears on our best header chain (or after genesis if none match).
    pub fn get_headers_after(&self, locator: &[Hash32], limit: usize) -> Vec<BlockHeader> {
        if limit == 0 {
            return Vec::new();
        }
        let mut start_height: u64 = 1;
        for hash in locator {
            if let Ok(Some(entry)) = self.store.get_header_entry(hash) {
                if self.store.get_best_header_hash_at(entry.height).ok().flatten()
                    == Some(*hash)
                {
                    start_height = entry.height.saturating_add(1);
                    break;
                }
            }
        }

        let best_h = self.header_height();
        if start_height > best_h {
            return Vec::new();
        }
        let end_h = best_h.min(start_height.saturating_add(limit as u64 - 1));
        let mut out = Vec::with_capacity((end_h - start_height + 1) as usize);
        for h in start_height..=end_h {
            if let Ok(Some(hash)) = self.store.get_best_header_hash_at(h) {
                if let Ok(Some(entry)) = self.store.get_header_entry(&hash) {
                    out.push(entry.header);
                }
            }
        }
        out
    }

    /// Return up to `limit` block hashes along the best validated header chain (in ascending height
    /// order) whose full block bodies have not yet been downloaded and validated.
    pub fn missing_blocks_on_best_header_chain(&self, limit: usize) -> Vec<Hash32> {
        if limit == 0 || self.best_header_entry.hash == self.tip_entry.hash {
            return Vec::new();
        }
        let tip_h = self.height();
        let best_h = self.header_height();

        // Fast path: active tip is on the best header chain (standard IBD / catch-up).
        let start_h = if self
            .store
            .get_best_header_hash_at(tip_h)
            .ok()
            .flatten()
            == Some(self.tip_entry.hash)
        {
            tip_h + 1
        } else {
            // Binary search for the highest common height between active chain and best header chain.
            let mut lo = 0u64;
            let mut hi = tip_h.min(best_h);
            while lo < hi {
                let mid = lo + (hi - lo + 1) / 2;
                let a = self.store.get_active_hash_at(mid).ok().flatten();
                let b = self.store.get_best_header_hash_at(mid).ok().flatten();
                if a.is_some() && a == b {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            lo + 1
        };

        let mut missing = Vec::new();
        for h in start_h..=best_h {
            if missing.len() >= limit {
                break;
            }
            if let Ok(Some(hash)) = self.store.get_best_header_hash_at(h) {
                if let Ok(Some(entry)) = self.store.get_header_entry(&hash) {
                    if !entry.is_body_validated() {
                        missing.push(hash);
                    }
                }
            }
        }
        missing
    }

    /// Validate and store a single 85-byte block header (headers-first sync) before downloading
    /// its full 1 MB body. Verifies version, parent, MTP-11, future timestamp, exact LWMA
    /// `target_bits`, and RandomX PoW.
    ///
    /// Returns `(height, became_best_header)`. Returns `Err(ChainError::DuplicateBlock)` if the
    /// header is already known. Calling `add_block` later with the full body for this header
    /// succeeds seamlessly.
    pub fn add_header(
        &mut self,
        header: BlockHeader,
        pow: &mut RandomXEngine,
    ) -> Result<(u64, bool), ChainError> {
        let hash = header.block_hash();
        if self.store.get_header_entry(&hash)?.is_some() {
            return Err(ChainError::DuplicateBlock);
        }
        let (height, cum_work) = self.validate_header_against_parent(&header, pow)?;

        let entry = StoredHeaderEntry {
            height,
            hash,
            cum_work,
            header,
            flags: 0, // header-only until full block body arrives
        };

        let became_best = cum_work > self.best_header_entry.cum_work;
        let best_header_update = if became_best {
            let updates = self.compute_best_header_updates(&entry)?;
            Some((self.best_header_entry.height, updates, hash, height))
        } else {
            None
        };

        self.store.put_header(&entry, best_header_update)?;
        if became_best {
            self.best_header_entry = entry.into();
        }
        Ok((height, became_best))
    }

    // -----------------------------------------------------------------------
    // RandomX seed & header validation helpers
    // -----------------------------------------------------------------------

    /// Compute the RandomX seed hash required for a block at `height` along a chain ending at `parent_hash`.
    pub fn randomx_seed_for(&self, height: u64, parent_hash: Hash32) -> Hash32 {
        match randomx_seed_height(height) {
            None => genesis_randomx_seed(&self.params),
            Some(seed_h) => self
                .ancestor_hash(parent_hash, seed_h)
                .unwrap_or_else(|| genesis_randomx_seed(&self.params)),
        }
    }

    fn ancestor_hash(&self, mut cursor: Hash32, target_height: u64) -> Option<Hash32> {
        // Fast path if cursor is on the active chain or best header chain.
        if let Ok(Some(entry)) = self.store.get_header_entry(&cursor) {
            if target_height <= entry.height {
                if self.store.get_active_hash_at(entry.height).ok().flatten() == Some(cursor) {
                    return self.store.get_active_hash_at(target_height).ok().flatten();
                }
                if self
                    .store
                    .get_best_header_hash_at(entry.height)
                    .ok()
                    .flatten()
                    == Some(cursor)
                {
                    return self
                        .store
                        .get_best_header_hash_at(target_height)
                        .ok()
                        .flatten();
                }
            }
        }
        while let Ok(Some(entry)) = self.store.get_header_entry(&cursor) {
            if entry.height == target_height {
                return Some(entry.hash);
            }
            if entry.height < target_height || entry.height == 0 {
                return None;
            }
            cursor = entry.header.prev_hash;
        }
        None
    }

    fn recent_headers_ending_at(&self, mut cursor: Hash32, count: usize) -> Vec<BlockHeader> {
        let mut rev = Vec::with_capacity(count);
        while rev.len() < count {
            let Ok(Some(entry)) = self.store.get_header_entry(&cursor) else {
                break;
            };
            let prev = entry.header.prev_hash;
            rev.push(entry.header);
            if entry.height == 0 {
                break;
            }
            cursor = prev;
        }
        rev.reverse();
        rev
    }

    fn median_time_past(&self, parent_hash: Hash32) -> u64 {
        let headers = self.recent_headers_ending_at(parent_hash, 11);
        let mut times: Vec<u64> = headers.iter().map(|h| h.timestamp).collect();
        times.sort_unstable();
        times[times.len() / 2]
    }

    fn validate_header_against_parent(
        &self,
        header: &BlockHeader,
        pow: &mut RandomXEngine,
    ) -> Result<(u64, U256), ChainError> {
        if header.version != BLOCK_VERSION {
            return Err(ChainError::BadVersion(header.version));
        }
        let parent = self
            .store
            .get_header_entry(&header.prev_hash)?
            .ok_or(ChainError::UnknownParent)?;
        let height = parent.height + 1;

        // Timestamp checks: strictly greater than MTP-11, and not too far in the future.
        let mtp = self.median_time_past(parent.hash);
        if header.timestamp <= mtp {
            return Err(ChainError::BadTimestamp(format!(
                "timestamp {} <= median-time-past {mtp}",
                header.timestamp
            )));
        }
        let now = now_unix_secs();
        if header.timestamp > now + MAX_FUTURE_BLOCK_TIME {
            return Err(ChainError::BadTimestamp(format!(
                "timestamp {} too far in future (now {now})",
                header.timestamp
            )));
        }

        // Exact LWMA difficulty check.
        let recent = self.recent_headers_ending_at(parent.hash, LWMA_WINDOW + 1);
        let expected_bits = next_target_bits(&self.params, &recent);
        if header.target_bits != expected_bits {
            return Err(ChainError::BadTargetBits {
                got: header.target_bits,
                expected: expected_bits,
            });
        }

        // RandomX PoW check.
        let seed = self.randomx_seed_for(height, parent.hash);
        if !pow.verify_header(seed, header)? {
            return Err(ChainError::InvalidPow);
        }

        let block_work = work_from_bits(header.target_bits)?;
        let cum_work = parent.cum_work.saturating_add(block_work);
        Ok((height, cum_work))
    }

    /// Compute `(height, hash)` updates needed for `BEST_HEADER_HEIGHT_TABLE` to point to `new_tip`.
    fn compute_best_header_updates(
        &self,
        new_tip: &StoredHeaderEntry,
    ) -> Result<Vec<(u64, Hash32)>, ChainError> {
        let mut updates = vec![(new_tip.height, new_tip.hash)];
        let mut cursor = new_tip.header.prev_hash;
        while let Some(entry) = self.store.get_header_entry(&cursor)? {
            if self.store.get_best_header_hash_at(entry.height)? == Some(entry.hash) {
                break;
            }
            updates.push((entry.height, entry.hash));
            if entry.height == 0 {
                break;
            }
            cursor = entry.header.prev_hash;
        }
        updates.reverse();
        Ok(updates)
    }

    /// Find the common ancestor height & hash between active tip and `parent_hash`,
    /// returning `(fork_height, active_hashes_to_rollback_newest_first, side_hashes_to_apply_oldest_first)`.
    fn find_reorg_path(
        &self,
        parent_hash: Hash32,
    ) -> Result<(u64, Vec<Hash32>, Vec<Hash32>), ChainError> {
        // Walk back from `parent_hash` until hitting a block on `ACTIVE_HEIGHT_TABLE`.
        let mut side_rev = Vec::new();
        let mut cursor = parent_hash;
        let fork_height = loop {
            let entry = self
                .store
                .get_header_entry(&cursor)?
                .ok_or(ChainError::UnknownParent)?;
            if self.store.get_active_hash_at(entry.height)? == Some(entry.hash) {
                break entry.height;
            }
            side_rev.push(entry.hash);
            if entry.height == 0 {
                return Err(ChainError::UnknownParent);
            }
            cursor = entry.header.prev_hash;
        };
        side_rev.reverse();

        // Active hashes to disconnect (from current tip down to fork_height + 1).
        let mut rollback = Vec::new();
        let mut h = self.height();
        while h > fork_height {
            let hash = self
                .store
                .get_active_hash_at(h)?
                .ok_or_else(|| StorageError::Corrupt(format!("missing active hash at height {h}")))?;
            rollback.push(hash);
            h -= 1;
        }

        Ok((fork_height, rollback, side_rev))
    }

    // -----------------------------------------------------------------------
    // Transaction validation & DoS-hardened mempool
    // -----------------------------------------------------------------------

    /// Validate a transaction against an explicit UTXO map and target block height.
    /// Returns the transaction fee on success.
    pub fn validate_tx(
        params: &NetworkParams,
        tx: &Transaction,
        utxos: &HashMap<OutPoint, Utxo>,
        spend_height: u64,
    ) -> Result<u64, ChainError> {
        Self::validate_tx_with_lookup(params, tx, spend_height, |op| Ok(utxos.get(op).cloned()))
    }

    fn validate_tx_with_lookup<F>(
        params: &NetworkParams,
        tx: &Transaction,
        spend_height: u64,
        lookup: F,
    ) -> Result<u64, ChainError>
    where
        F: FnMut(&OutPoint) -> Result<Option<Utxo>, ChainError>,
    {
        let (fee, spent_utxos) = Self::check_tx_without_sigs(params, tx, spend_height, lookup)?;
        Self::verify_tx_sigs(tx, &spent_utxos)?;
        Ok(fee)
    }

    /// Verify every compressed SQIsign Round-3 signature over the reorg-safe sighash.
    fn verify_tx_sigs(tx: &Transaction, spent_utxos: &[Utxo]) -> Result<(), ChainError> {
        let sighash = tx.sighash(spent_utxos);
        for a in &tx.auth {
            verify_signature(&a.pubkey, &sighash, &a.sig).map_err(|e| {
                ChainError::InvalidTx(format!("SQIsign verification failed: {e}"))
            })?;
        }
        Ok(())
    }

    /// All consensus transaction checks EXCEPT the (expensive) SQIsign verification.
    /// Returns `(fee, spent_utxos)`; callers must run `verify_tx_sigs` before accepting the tx.
    fn check_tx_without_sigs<F>(
        params: &NetworkParams,
        tx: &Transaction,
        spend_height: u64,
        mut lookup: F,
    ) -> Result<(u64, Vec<Utxo>), ChainError>
    where
        F: FnMut(&OutPoint) -> Result<Option<Utxo>, ChainError>,
    {
        if tx.is_coinbase() {
            return Err(ChainError::InvalidTx("unexpected coinbase tx".into()));
        }
        if tx.inputs.is_empty() || tx.inputs.len() > MAX_TX_IO {
            return Err(ChainError::InvalidTx("invalid input count".into()));
        }
        if tx.outputs.is_empty() || tx.outputs.len() > MAX_TX_IO {
            return Err(ChainError::InvalidTx("invalid output count".into()));
        }
        if tx.auth.is_empty() || tx.auth.len() > tx.inputs.len() {
            return Err(ChainError::InvalidTx("invalid auth count".into()));
        }
        let encoded_len = tx.to_bytes().len();
        if encoded_len > MAX_TX_SIZE {
            return Err(ChainError::InvalidTx(format!(
                "tx size {encoded_len} exceeds max {MAX_TX_SIZE}"
            )));
        }

        // Canonical strict ascending order of inputs (also guarantees zero duplicate inputs).
        for w in tx.inputs.windows(2) {
            if w[0] >= w[1] {
                return Err(ChainError::InvalidTx(
                    "inputs must be strictly sorted ascending".into(),
                ));
            }
        }

        // Canonical non-decreasing order of outputs (prevents change-position fingerprinting).
        for w in tx.outputs.windows(2) {
            if w[0] > w[1] {
                return Err(ChainError::InvalidTx(
                    "outputs must be canonically sorted".into(),
                ));
            }
        }

        // Validate outputs (version + anti-dust floor + no overflow).
        let mut total_out: u64 = 0;
        for out in &tx.outputs {
            if out.addr_version != ADDR_VERSION_SQISIGN_L1 {
                return Err(ChainError::InvalidTx(format!(
                    "unsupported output address version {}",
                    out.addr_version
                )));
            }
            if out.amount < DUST_FLOOR {
                return Err(ChainError::InvalidTx(format!(
                    "output amount {} below dust floor {DUST_FLOOR}",
                    out.amount
                )));
            }
            total_out = total_out
                .checked_add(out.amount)
                .ok_or_else(|| ChainError::InvalidTx("output sum overflow".into()))?;
        }

        // Resolve UTXOs, check maturity, sum inputs, collect required signer address hashes.
        let mut spent_utxos = Vec::with_capacity(tx.inputs.len());
        let mut required_addrs = BTreeSet::new();
        let mut total_in: u64 = 0;
        for op in &tx.inputs {
            let utxo = lookup(op)?.ok_or_else(|| {
                ChainError::InvalidTx(format!("missing or already-spent UTXO {op:?}"))
            })?;
            if utxo.is_coinbase && spend_height < op.height.saturating_add(params.coinbase_maturity)
            {
                return Err(ChainError::InvalidTx(format!(
                    "immature coinbase UTXO at height {} (spend height {spend_height})",
                    op.height
                )));
            }
            total_in = total_in
                .checked_add(utxo.output.amount)
                .ok_or_else(|| ChainError::InvalidTx("input sum overflow".into()))?;
            required_addrs.insert(utxo.output.addr_hash);
            spent_utxos.push(utxo);
        }

        if total_in < total_out {
            return Err(ChainError::InvalidTx(format!(
                "insufficient input value ({total_in} < {total_out})"
            )));
        }

        // Canonical strict ascending auth order & exact 1-to-1 match with required signer addresses.
        let mut auth_addrs = Vec::with_capacity(tx.auth.len());
        for a in &tx.auth {
            auth_addrs.push(a.addr_hash());
        }
        for w in auth_addrs.windows(2) {
            if w[0] >= w[1] {
                return Err(ChainError::InvalidTx(
                    "auth entries must be strictly sorted by address hash".into(),
                ));
            }
        }
        let expected_addrs: Vec<Hash32> = required_addrs.into_iter().collect();
        if auth_addrs != expected_addrs {
            return Err(ChainError::InvalidTx(
                "auth public keys do not match spent UTXO addresses".into(),
            ));
        }

        Ok((total_in - total_out, spent_utxos))
    }

    /// Cheap re-check of an already-admitted mempool entry against the current UTXO set:
    /// every input must still resolve to the exact UTXO it was signed over (so the SQIsign
    /// signatures remain valid without re-verification) and coinbase maturity must hold at
    /// `spend_height` (a reorg to a heavier-but-shorter chain can lower the height).
    fn mempool_entry_still_valid(&self, entry: &MempoolEntry, spend_height: u64) -> bool {
        if entry.spent_utxos.len() != entry.tx.inputs.len() {
            return false;
        }
        for (op, recorded) in entry.tx.inputs.iter().zip(entry.spent_utxos.iter()) {
            match self.store.get_utxo(op) {
                Ok(Some(cur)) if cur == *recorded => {}
                _ => return false,
            }
            if recorded.is_coinbase
                && spend_height < op.height.saturating_add(self.params.coinbase_maturity)
            {
                return false;
            }
        }
        true
    }

    /// Submit a transaction to the local DoS-hardened mempool.
    ///
    /// Enforces:
    /// - Minimum relay fee rate (`MIN_RELAY_FEE_PER_BYTE` grains/byte).
    /// - Bounded total mempool byte cap (`max_mempool_bytes`, default `MAX_MEMPOOL_BYTES`),
    ///   atomically evicting lowest fee-rate transactions only if doing so frees enough space
    ///   for a strictly higher fee-rate incoming transaction.
    ///
    /// Returns `(txid, fee)`.
    pub fn add_to_mempool(&mut self, tx: Transaction) -> Result<(Hash32, u64), ChainError> {
        let txid = tx.txid();
        if let Some(existing) = self.mempool.get(&txid) {
            if existing.tx == tx {
                return Ok((txid, existing.fee));
            }
            // Same txid with different auth (non-SUF-CMA): verify full auth before returning Ok
            // so garbage-signature mutations are rejected rather than treated as valid.
            let next_height = self.height() + 1;
            let (_fee, spent) =
                Self::check_tx_without_sigs(&self.params, &tx, next_height, |op| {
                    Ok(self.store.get_utxo(op)?)
                })?;
            Self::verify_tx_sigs(&tx, &spent)?;
            return Ok((txid, existing.fee));
        }
        for op in &tx.inputs {
            if self.mempool_spent.contains(op) {
                return Err(ChainError::InvalidTx(
                    "double-spend conflict in mempool".into(),
                ));
            }
        }
        let size = tx.to_bytes().len();
        if size > self.max_mempool_bytes {
            return Err(ChainError::MempoolFull);
        }

        let next_height = self.height() + 1;
        // Cheap structural/UTXO/fee checks first; expensive SQIsign verification runs only after
        // the tx is known to pay the relay fee and fit in (or displace entries from) the mempool.
        let (fee, spent_utxos) =
            Self::check_tx_without_sigs(&self.params, &tx, next_height, |op| {
                Ok(self.store.get_utxo(op)?)
            })?;

        // Enforce minimum relay fee rate (anti-spam / mempool DoS protection).
        let min_fee = (size as u64).saturating_mul(MIN_RELAY_FEE_PER_BYTE);
        if fee < min_fee {
            return Err(ChainError::FeeTooLow { fee, min_fee, size });
        }

        // Enforce bounded mempool byte cap with lowest fee-rate eviction.
        let mut to_evict = Vec::new();
        if self.mempool_bytes.saturating_add(size) > self.max_mempool_bytes {
            let needed = self.mempool_bytes.saturating_add(size) - self.max_mempool_bytes;
            // Collect candidates whose fee-per-byte is strictly lower than the incoming tx.
            let mut victims: Vec<(Hash32, u64, usize)> = self
                .mempool
                .iter()
                .filter(|(_, e)| {
                    (e.fee as u128) * (size.max(1) as u128)
                        < (fee as u128) * (e.size.max(1) as u128)
                })
                .map(|(id, e)| (*id, e.fee, e.size))
                .collect();

            // Sort ascending by fee-per-byte (evict lowest fee-rate first; deterministic tie-break).
            victims.sort_by(|a, b| {
                let lhs = (a.1 as u128) * (b.2.max(1) as u128);
                let rhs = (b.1 as u128) * (a.2.max(1) as u128);
                lhs.cmp(&rhs).then_with(|| b.2.cmp(&a.2)).then_with(|| a.0.cmp(&b.0))
            });

            let mut freed = 0usize;
            for (vid, _vfee, vsize) in victims {
                to_evict.push(vid);
                freed = freed.saturating_add(vsize);
                if freed >= needed {
                    break;
                }
            }
            if freed < needed {
                return Err(ChainError::MempoolFull);
            }
        }

        Self::verify_tx_sigs(&tx, &spent_utxos)?;

        for vid in to_evict {
            if let Some(evicted) = self.mempool.remove(&vid) {
                self.mempool_bytes = self.mempool_bytes.saturating_sub(evicted.size);
                for op in &evicted.tx.inputs {
                    self.mempool_spent.remove(op);
                }
            }
        }

        for op in &tx.inputs {
            self.mempool_spent.insert(*op);
        }
        self.mempool_bytes = self.mempool_bytes.saturating_add(size);
        self.mempool.insert(
            txid,
            MempoolEntry {
                tx,
                fee,
                size,
                spent_utxos,
            },
        );
        Ok((txid, fee))
    }

    // -----------------------------------------------------------------------
    // Block connection & undo-log reorg engine
    // -----------------------------------------------------------------------

    /// Validate and insert a full block (handles tip extension, headers-first completion,
    /// side branches, and heaviest-chain reorgs via undo logs).
    /// Returns `(new_height, became_active_tip)`.
    pub fn add_block(
        &mut self,
        block: Block,
        pow: &mut RandomXEngine,
    ) -> Result<(u64, bool), ChainError> {
        let raw_bytes = block.to_bytes();
        if raw_bytes.len() > MAX_BLOCK_SIZE {
            return Err(ChainError::BlockTooLarge(raw_bytes.len()));
        }
        let hash = block.header.block_hash();

        let existing = self.store.get_header_entry(&hash)?;
        if let Some(ref e) = existing {
            if e.is_body_validated() {
                return Err(ChainError::DuplicateBlock);
            }
        }

        // Parent must exist and already have a validated full block body.
        let parent = self
            .store
            .get_header_entry(&block.header.prev_hash)?
            .ok_or(ChainError::UnknownParent)?;
        if !parent.is_body_validated() {
            return Err(ChainError::UnknownParent);
        }

        let (height, cum_work) = if let Some(ref e) = existing {
            // Header was already validated via `add_header` (exact 85-byte header match).
            if e.header != block.header {
                return Err(ChainError::InvalidPow);
            }
            (e.height, e.cum_work)
        } else {
            self.validate_header_against_parent(&block.header, pow)?
        };

        // Merkle root check.
        if block.transactions.is_empty() {
            return Err(ChainError::BadCoinbase("block has no transactions".into()));
        }
        let computed_root = Block::compute_merkle_root(&block.transactions);
        if block.header.merkle_root != computed_root {
            return Err(ChainError::BadMerkleRoot);
        }
        // Reject duplicate txids up front (closes CVE-2012-2459 odd-leaf Merkle mutation where a
        // mutated tx list with duplicated trailing leaves produces the identical block_hash).
        {
            let mut seen_txids = HashSet::with_capacity(block.transactions.len());
            for tx in &block.transactions {
                if !seen_txids.insert(tx.txid()) {
                    return Err(ChainError::InvalidTx("duplicate txid in block".into()));
                }
            }
        }

        let extends_tip = parent.hash == self.tip_hash();
        let became_tip = cum_work > self.tip_entry.cum_work;

        let mut disconnected_txs: Vec<Transaction> = Vec::new();
        let active_update = if extends_tip {
            // Fast path: directly extend the active tip with zero UTXO cloning.
            let mut overlay = UtxoOverlay::new(&self.store);
            let undo = Self::apply_block_txs_overlay(&self.params, &block, height, &mut overlay)?;
            if became_tip {
                let (utxos_removed, utxos_added) = overlay.into_diff();
                Some(ActiveChainUpdate {
                    old_tip_height: self.tip_entry.height,
                    new_tip_hash: hash,
                    new_tip_height: height,
                    active_height_updates: vec![(height, hash)],
                    undo_entries: vec![(hash, undo)],
                    utxos_removed,
                    utxos_added,
                })
            } else {
                None
            }
        } else {
            // Side branch or reorg: roll back active tip to common ancestor via undo logs,
            // then replay side branch blocks up to `block` on `UtxoOverlay`.
            let (fork_height, rollback_hashes, side_hashes) = self.find_reorg_path(parent.hash)?;

            if !rollback_hashes.is_empty() && fork_height + 1 < self.pruned_below_height {
                return Err(ChainError::PrunedReorg {
                    fork_height,
                    pruned_below: self.pruned_below_height,
                });
            }

            let mut overlay = UtxoOverlay::new(&self.store);

            // Roll back active blocks from current tip down to fork_height + 1.
            for rb_hash in &rollback_hashes {
                let undo = self.store.get_undo(rb_hash)?.ok_or(ChainError::PrunedReorg {
                    fork_height,
                    pruned_below: self.pruned_below_height,
                })?;
                overlay.rollback(&undo)?;
                if became_tip {
                    if let Some(old_blk) = self.store.get_block(rb_hash)? {
                        for tx in old_blk.transactions.into_iter().skip(1) {
                            disconnected_txs.push(tx);
                        }
                    }
                }
            }

            // Replay side-branch blocks from fork_height + 1 up to parent.
            let mut active_height_updates = Vec::with_capacity(side_hashes.len() + 1);
            let mut undo_entries = Vec::with_capacity(side_hashes.len() + 1);
            for (idx, shash) in side_hashes.iter().enumerate() {
                let sh = fork_height + 1 + idx as u64;
                let sblk = self.store.get_block(shash)?.ok_or_else(|| {
                    ChainError::PrunedReorg {
                        fork_height,
                        pruned_below: self.pruned_below_height,
                    }
                })?;
                let su = Self::apply_block_txs_overlay(&self.params, &sblk, sh, &mut overlay)?;
                active_height_updates.push((sh, *shash));
                undo_entries.push((*shash, su));
            }

            // Validate & apply the incoming block itself.
            let new_undo =
                Self::apply_block_txs_overlay(&self.params, &block, height, &mut overlay)?;
            active_height_updates.push((height, hash));
            undo_entries.push((hash, new_undo));

            if became_tip {
                let (utxos_removed, utxos_added) = overlay.into_diff();
                Some(ActiveChainUpdate {
                    old_tip_height: self.tip_entry.height,
                    new_tip_hash: hash,
                    new_tip_height: height,
                    active_height_updates,
                    undo_entries,
                    utxos_removed,
                    utxos_added,
                })
            } else {
                None
            }
        };

        let stored_entry = StoredHeaderEntry {
            height,
            hash,
            cum_work,
            header: block.header.clone(),
            flags: FLAG_HAS_BODY | FLAG_BODY_VALIDATED,
        };

        let became_best_header = cum_work > self.best_header_entry.cum_work;
        let best_header_update = if became_best_header {
            let updates = self.compute_best_header_updates(&stored_entry)?;
            Some((self.best_header_entry.height, updates, hash, height))
        } else {
            None
        };

        let new_pruned_below = self.store.commit_block(BlockCommit {
            hash,
            entry: stored_entry.clone(),
            raw_block: &raw_bytes,
            best_header_update,
            active_update,
            prune_keep_blocks: self.prune_keep_blocks,
        })?;

        self.pruned_below_height = new_pruned_below;
        if became_best_header {
            self.best_header_entry = stored_entry.clone().into();
        }
        if became_tip {
            self.tip_entry = stored_entry.into();
            self.prune_mempool();
            // Re-submit non-coinbase txs from any disconnected fork blocks if still valid.
            for tx in disconnected_txs {
                let _ = self.add_to_mempool(tx);
            }
        }

        Ok((height, became_tip))
    }

    fn apply_block_txs_overlay(
        params: &NetworkParams,
        block: &Block,
        height: u64,
        overlay: &mut UtxoOverlay<'_>,
    ) -> Result<BlockUndo, ChainError> {
        // Validate coinbase structure first.
        let cb = &block.transactions[0];
        if cb.coinbase_height != Some(height) {
            return Err(ChainError::BadCoinbase(format!(
                "coinbase height {:?} != block height {height}",
                cb.coinbase_height
            )));
        }
        if !cb.inputs.is_empty() || !cb.auth.is_empty() {
            return Err(ChainError::BadCoinbase(
                "coinbase must have empty inputs and auth".into(),
            ));
        }
        if cb.outputs.is_empty() || cb.outputs.len() > MAX_TX_IO {
            return Err(ChainError::BadCoinbase("invalid coinbase outputs".into()));
        }
        let mut cb_sum: u64 = 0;
        for out in &cb.outputs {
            if out.addr_version != ADDR_VERSION_SQISIGN_L1 {
                return Err(ChainError::BadCoinbase(
                    "unsupported address version".into(),
                ));
            }
            if out.amount < DUST_FLOOR {
                return Err(ChainError::BadCoinbase(
                    "coinbase output below dust floor".into(),
                ));
            }
            cb_sum = cb_sum
                .checked_add(out.amount)
                .ok_or_else(|| ChainError::BadCoinbase("coinbase sum overflow".into()))?;
        }

        // Validate and apply every non-coinbase transaction against the pre-block UTXO set
        // (disallowing intra-block unconfirmed spends keeps compact OutPoint rules crystal clear).
        let mut total_fees: u64 = 0;
        let mut created: Vec<(OutPoint, Utxo)> = Vec::new();
        let mut undo = BlockUndo::default();

        for (tx_idx, tx) in block.transactions.iter().enumerate().skip(1) {
            let fee = Self::validate_tx_with_lookup(params, tx, height, |op| overlay.get(op))?;
            total_fees = total_fees
                .checked_add(fee)
                .ok_or_else(|| ChainError::InvalidTx("total fee overflow".into()))?;
            // Immediately remove spent inputs so a second tx in the same block cannot double-spend.
            for op in &tx.inputs {
                if let Some(spent_utxo) = overlay.remove(op)? {
                    undo.spent.push((*op, spent_utxo));
                }
            }
            let txid = tx.txid();
            for (out_idx, out) in tx.outputs.iter().enumerate() {
                created.push((
                    OutPoint {
                        height,
                        tx_index: tx_idx as u32,
                        out_index: out_idx as u32,
                    },
                    Utxo {
                        txid,
                        output: out.clone(),
                        is_coinbase: false,
                    },
                ));
            }
        }

        let max_reward = BLOCK_REWARD
            .checked_add(total_fees)
            .ok_or_else(|| ChainError::BadCoinbase("reward overflow".into()))?;
        if cb_sum > max_reward {
            return Err(ChainError::BadCoinbase(format!(
                "coinbase {cb_sum} exceeds reward+fees {max_reward}"
            )));
        }

        // Insert coinbase outputs and newly created transaction outputs, recording them in undo log.
        let cb_txid = cb.txid();
        for (out_idx, out) in cb.outputs.iter().enumerate() {
            let op = OutPoint {
                height,
                tx_index: 0,
                out_index: out_idx as u32,
            };
            undo.created.push(op);
            overlay.insert(
                op,
                Utxo {
                    txid: cb_txid,
                    output: out.clone(),
                    is_coinbase: true,
                },
            );
        }
        for (op, u) in created {
            undo.created.push(op);
            overlay.insert(op, u);
        }

        Ok(undo)
    }

    fn prune_mempool(&mut self) {
        let next_height = self.height() + 1;
        let entries: Vec<(Hash32, MempoolEntry)> = self.mempool.drain().collect();
        self.mempool_spent.clear();
        self.mempool_bytes = 0;
        for (txid, entry) in entries {
            let conflict = entry
                .tx
                .inputs
                .iter()
                .any(|op| self.mempool_spent.contains(op));
            if conflict {
                continue;
            }
            // Cheap exact-UTXO re-check (no SQIsign re-verification of the whole mempool on
            // every block while the chain lock is held).
            if self.mempool_entry_still_valid(&entry, next_height) {
                for op in &entry.tx.inputs {
                    self.mempool_spent.insert(*op);
                }
                self.mempool_bytes = self.mempool_bytes.saturating_add(entry.size);
                self.mempool.insert(txid, entry);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Block template construction & solo CPU mining
    // -----------------------------------------------------------------------

    /// Build a candidate block template packed by highest fee-per-byte up to `MAX_BLOCK_SIZE`.
    /// Returns `(candidate_block, randomx_seed_hash, next_height)`.
    pub fn build_block_template(&self, reward_addr: Hash32) -> (Block, Hash32, u64) {
        let parent_hash = self.tip_hash();
        let next_height = self.height() + 1;
        let recent = self.recent_headers_ending_at(parent_hash, LWMA_WINDOW + 1);
        let target_bits = next_target_bits(&self.params, &recent);
        let mtp = self.median_time_past(parent_hash);
        let timestamp = now_unix_secs().max(mtp + 1);
        let seed = self.randomx_seed_for(next_height, parent_hash);

        // Sort mempool entries by descending fee-per-byte.
        let mut candidates: Vec<&MempoolEntry> = self.mempool.values().collect();
        candidates.sort_by(|a, b| {
            let lhs = (b.fee as u128) * (a.size.max(1) as u128);
            let rhs = (a.fee as u128) * (b.size.max(1) as u128);
            lhs.cmp(&rhs)
        });

        let mut selected = Vec::new();
        let mut used_utxos = HashSet::new();
        let mut total_fees: u64 = 0;
        // Reserve space for header (85 B) + tx_count varint (3 B) + coinbase (~60 B).
        let mut running_size = BlockHeader::BYTE_LEN + 128;

        for entry in candidates {
            if running_size + entry.size > MAX_BLOCK_SIZE {
                continue;
            }
            if entry.tx.inputs.iter().any(|op| used_utxos.contains(op)) {
                continue;
            }
            if !self.mempool_entry_still_valid(entry, next_height) {
                continue;
            }
            let Some(new_total_fees) = total_fees.checked_add(entry.fee) else {
                continue;
            };
            if BLOCK_REWARD.checked_add(new_total_fees).is_none() {
                continue;
            }
            for op in &entry.tx.inputs {
                used_utxos.insert(*op);
            }
            running_size += entry.size;
            total_fees = new_total_fees;
            selected.push(entry.tx.clone());
        }

        let coinbase =
            Transaction::new_coinbase(next_height, reward_addr, BLOCK_REWARD + total_fees);
        let mut transactions = Vec::with_capacity(1 + selected.len());
        transactions.push(coinbase);
        transactions.extend(selected);

        let merkle_root = Block::compute_merkle_root(&transactions);
        let header = BlockHeader {
            version: BLOCK_VERSION,
            prev_hash: parent_hash,
            merkle_root,
            timestamp,
            target_bits,
            nonce: 0,
        };

        (
            Block {
                header,
                transactions,
            },
            seed,
            next_height,
        )
    }

    /// Mine a single block on the current CPU using RandomX Light Mode until a valid nonce is found.
    pub fn mine_one_block(
        &mut self,
        reward_addr: Hash32,
        pow: &mut RandomXEngine,
    ) -> Result<(Block, u64, u64), ChainError> {
        let (mut block, seed, _height) = self.build_block_template(reward_addr);
        let mut hashes: u64 = 0;
        loop {
            hashes += 1;
            if pow.verify_header(seed, &block.header)? {
                let (h, _) = self.add_block(block.clone(), pow)?;
                return Ok((block, h, hashes));
            }
            block.header.nonce = block.header.nonce.wrapping_add(1);
            if block.header.nonce % 10_000 == 0 {
                let mtp = self.median_time_past(block.header.prev_hash);
                block.header.timestamp = now_unix_secs().max(mtp + 1);
            }
        }
    }

    /// Mine a single block using multi-threaded Light or Full-Memory (2 GB) RandomX, then connect it
    /// to the chain. Returns `Ok(None)` if `cancel` became `true` before a valid nonce was found.
    pub fn mine_one_block_mt(
        &mut self,
        reward_addr: Hash32,
        threads: usize,
        full_mem: bool,
        cancel: Arc<AtomicBool>,
        hash_counter: Arc<AtomicU64>,
    ) -> Result<Option<(Block, u64)>, ChainError> {
        let mode = if full_mem {
            RandomXMode::FullMemory
        } else {
            RandomXMode::Light
        };
        let mut miner = RandomXMiner::new(mode);
        let (mut block, seed, _next_h) = self.build_block_template(reward_addr);
        let Some((solved_header, _hash)) =
            miner.mine_header(seed, block.header.clone(), threads, cancel, hash_counter)?
        else {
            return Ok(None);
        };
        block.header = solved_header;
        let mut verifier = RandomXEngine::new();
        let (h, _) = self.add_block(block.clone(), &mut verifier)?;
        Ok(Some((block, h)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Network;
    use crate::wallet::Wallet;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "scruple_storage_test_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn nostr_genesis_anchor_prevents_premine() {
        let p1 = NetworkParams::with_nostr_anchor(
            Network::Devnet,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            1_796_256_000,
        )
        .unwrap();
        let p2 = NetworkParams::with_nostr_anchor(
            Network::Devnet,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            1_796_256_000,
        )
        .unwrap();

        let g1 = genesis_block(&p1);
        let g2 = genesis_block(&p2);
        assert_ne!(g1.header.block_hash(), g2.header.block_hash());
        assert_ne!(genesis_randomx_seed(&p1), genesis_randomx_seed(&p2));

        let mut pow = RandomXEngine::new();
        let mut chain1 = ChainState::new_in_memory(p1);
        let (block1, h1, _) = chain1.mine_one_block([0x11; 32], &mut pow).unwrap();
        assert_eq!(h1, 1);

        // Pre-mined block against anchor p1 must be rejected by node anchored to p2.
        let mut chain2 = ChainState::new_in_memory(p2);
        assert!(matches!(
            chain2.add_block(block1, &mut pow),
            Err(ChainError::UnknownParent)
        ));
    }

    #[test]
    fn disk_persistence_pruning_and_restart_without_replay() {
        let dir = temp_dir("persist_prune");
        let params = NetworkParams::for_network(Network::Devnet);
        let mut pow = RandomXEngine::new();

        let miner_a = [0xaa; 32];
        let miner_b = [0xbb; 32];

        let tip_hash;
        {
            // Prune keeping last 3 full blocks.
            let mut chain =
                ChainState::open_with_options(params, &dir, Some(3), &mut pow).unwrap();
            for i in 1..=6 {
                let addr = if i % 2 == 0 { miner_b } else { miner_a };
                let (_b, h, _) = chain.mine_one_block(addr, &mut pow).unwrap();
                assert_eq!(h, i);
            }
            tip_hash = chain.tip_hash();
            // Tip=6, keep=3 -> heights 4,5,6 kept; heights 1,2,3 pruned -> pruned_below=4.
            assert_eq!(chain.pruned_below_height(), 4);
            assert!(chain.get_block_by_height(0).is_some()); // genesis always kept
            assert!(chain.get_block_by_height(1).is_none());
            assert!(chain.get_block_by_height(3).is_none());
            assert!(chain.get_block_by_height(4).is_some());
            assert!(chain.get_block_by_height(6).is_some());
            // All headers 0..=6 are STILL retained even for pruned blocks!
            for h in 0..=6 {
                assert!(chain.get_header_by_height(h).is_some());
            }
            // All 6 coinbase UTXOs are still active and indexed by address!
            assert_eq!(chain.utxo_count(), 6);
            assert_eq!(chain.utxos_for_addresses(&[miner_a]).len(), 3);
            assert_eq!(chain.utxos_for_addresses(&[miner_b]).len(), 3);
        }

        // Restart node from disk: loads directly from redb without replaying genesis.
        {
            let chain = ChainState::open_with_options(params, &dir, Some(3), &mut pow).unwrap();
            assert_eq!(chain.height(), 6);
            assert_eq!(chain.tip_hash(), tip_hash);
            assert_eq!(chain.pruned_below_height(), 4);
            assert_eq!(chain.utxo_count(), 6);
            assert_eq!(chain.utxos_for_addresses(&[miner_a]).len(), 3);
            assert_eq!(chain.utxos_for_addresses(&[miner_b]).len(), 3);
            assert!(chain.get_block_by_height(2).is_none());
            assert!(chain.get_header_by_height(2).is_some());
            assert_eq!(chain.recent_blocks(10).len(), 3); // blocks 6, 5, 4
        }

        // Opening the same data dir with a DIFFERENT Nostr anchor must fail cleanly.
        let wrong_params = NetworkParams::with_nostr_anchor(
            Network::Devnet,
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            params.genesis_timestamp,
        )
        .unwrap();
        assert!(matches!(
            ChainState::open(wrong_params, &dir, &mut pow),
            Err(ChainError::Storage(StorageError::GenesisMismatch { .. }))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn headers_first_sync_and_undo_log_reorg() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut pow = RandomXEngine::new();

        // Chain A mines 2 blocks (miner A).
        let mut chain_a = ChainState::new_in_memory(params);
        let addr_a = [0x1a; 32];
        let (a1, _, _) = chain_a.mine_one_block(addr_a, &mut pow).unwrap();
        let (a2, _, _) = chain_a.mine_one_block(addr_a, &mut pow).unwrap();

        // Chain B mines a competing heavier 3-block fork from genesis (miner B).
        let mut chain_b = ChainState::new_in_memory(params);
        let addr_b = [0x2b; 32];
        let (b1, _, _) = chain_b.mine_one_block(addr_b, &mut pow).unwrap();
        let (b2, _, _) = chain_b.mine_one_block(addr_b, &mut pow).unwrap();
        let (b3, _, _) = chain_b.mine_one_block(addr_b, &mut pow).unwrap();

        // Headers-first sync into chain_c from chain_b.
        let mut chain_c = ChainState::new_in_memory(params);
        let loc = chain_c.header_locator();
        let hdrs = chain_b.get_headers_after(&loc, 100);
        assert_eq!(hdrs.len(), 3);
        for (i, hdr) in hdrs.into_iter().enumerate() {
            let (h, best) = chain_c.add_header(hdr, &mut pow).unwrap();
            assert_eq!(h, (i + 1) as u64);
            assert!(best);
        }
        assert_eq!(chain_c.header_height(), 3);
        assert_eq!(chain_c.height(), 0); // bodies not downloaded yet!
        assert_eq!(
            chain_c.missing_blocks_on_best_header_chain(10),
            vec![
                b1.header.block_hash(),
                b2.header.block_hash(),
                b3.header.block_hash()
            ]
        );
        // Download & connect bodies in order.
        for blk in [&b1, &b2, &b3] {
            let (_h, tip) = chain_c.add_block(blk.clone(), &mut pow).unwrap();
            assert!(tip);
        }
        assert_eq!(chain_c.height(), 3);
        assert!(chain_c.missing_blocks_on_best_header_chain(10).is_empty());

        // Now trigger a 2-block-deep reorg on chain_a (from A's 2 blocks -> B's 3 blocks)!
        assert_eq!(chain_a.utxos_for_addresses(&[addr_a]).len(), 2);
        assert_eq!(chain_a.utxos_for_addresses(&[addr_b]).len(), 0);

        let (_, tip1) = chain_a.add_block(b1.clone(), &mut pow).unwrap();
        assert!(!tip1); // side branch shorter
        let (_, tip2) = chain_a.add_block(b2.clone(), &mut pow).unwrap();
        assert!(!tip2 || chain_a.tip_hash() == b2.header.block_hash());
        let (h3, tip3) = chain_a.add_block(b3.clone(), &mut pow).unwrap();
        assert_eq!(h3, 3);
        assert!(tip3);
        assert_eq!(chain_a.tip_hash(), b3.header.block_hash());

        // Verify undo logs cleanly removed ALL of A's UTXOs (including ADDR_UTXOS index!) and applied B's!
        assert_eq!(chain_a.utxo_count(), 3);
        assert_eq!(chain_a.utxos_for_addresses(&[addr_a]).len(), 0);
        assert_eq!(chain_a.utxos_for_addresses(&[addr_b]).len(), 3);
        assert_ne!(a1.header.block_hash(), b1.header.block_hash());
        assert_ne!(a2.header.block_hash(), b2.header.block_hash());
    }

    #[test]
    fn mempool_min_fee_rate_and_eviction() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let mut alice = Wallet::default();
        let alice_rec = alice.new_address();
        let alice_hash = alice_rec.addr_hash().unwrap();
        let bob_hash = [0x99; 32];

        // Mine 5 blocks so heights 1, 2, 3 are all mature (devnet maturity = 2, next_height = 6).
        for _ in 0..5 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);
        assert!(utxos.len() >= 3);

        // 1) Transaction with fee < MIN_RELAY_FEE_PER_BYTE * size must be rejected.
        let low_fee_tx = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 50_000_000, 10)
            .unwrap();
        assert!(matches!(
            chain.add_to_mempool(low_fee_tx),
            Err(ChainError::FeeTooLow { .. })
        ));

        // 2) Transaction with valid fee (10,000 grains for ~350 B) is accepted.
        let tx_low = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 50_000_000, 10_000)
            .unwrap();
        let tx_low_size = tx_low.to_bytes().len();
        let (tx_low_id, _) = chain.add_to_mempool(tx_low).unwrap();
        assert_eq!(chain.mempool_len(), 1);
        assert_eq!(chain.mempool_bytes(), tx_low_size);

        // Set mempool cap so only 1 transaction fits at a time.
        chain.set_max_mempool_bytes(tx_low_size + 50);

        // 3) Incoming tx with LOWER fee rate than tx_low is rejected with MempoolFull (no eviction!).
        let tx_lower = alice
            .build_and_sign_tx(&[utxos[1].clone()], bob_hash, 50_000_000, 5_000)
            .unwrap();
        assert!(matches!(
            chain.add_to_mempool(tx_lower),
            Err(ChainError::MempoolFull)
        ));
        assert!(chain.mempool_contains(&tx_low_id));

        // 4) Incoming tx with HIGHER fee rate evicts tx_low cleanly!
        let tx_high = alice
            .build_and_sign_tx(&[utxos[1].clone()], bob_hash, 50_000_000, 50_000)
            .unwrap();
        let (tx_high_id, _) = chain.add_to_mempool(tx_high).unwrap();
        assert!(!chain.mempool_contains(&tx_low_id));
        assert!(chain.mempool_contains(&tx_high_id));
        assert_eq!(chain.mempool_len(), 1);
    }

    #[test]
    fn reorg_restores_spent_utxos_and_requeues_disconnected_tx() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut pow = RandomXEngine::new();

        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x77; 32];
        let miner_b = [0x88; 32];

        // Mine 3 shared blocks on both nodes so block 1's coinbase (devnet maturity 2) is spendable.
        let mut chain_a = ChainState::new_in_memory(params);
        let mut chain_b = ChainState::new_in_memory(params);
        for _ in 0..3 {
            let (blk, _, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
            chain_b.add_block(blk, &mut pow).unwrap();
        }

        // Alice spends block 1's coinbase in block 4 on chain_a.
        let mut alice_utxos = chain_a.utxos_for_addresses(&[alice_hash]);
        alice_utxos.sort_by_key(|(op, _)| *op);
        let spent_op = alice_utxos[0].0;
        let tx = alice
            .build_and_sign_tx(&[alice_utxos[0].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        let txid = tx.txid();
        chain_a.add_to_mempool(tx).unwrap();
        let (_blk4_a, h4, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(h4, 4);
        assert!(chain_a.get_utxo(&spent_op).is_none());
        assert_eq!(chain_a.utxos_for_addresses(&[bob_hash]).len(), 1);

        // Meanwhile chain_b mines 2 competing blocks (heights 4 & 5) without Alice's tx.
        let (b4, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();
        let (b5, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();

        // Connect b4 & b5 onto chain_a -> triggers reorg rolling back blk4_a via undo log!
        chain_a.add_block(b4, &mut pow).unwrap();
        let (new_h, became_tip) = chain_a.add_block(b5, &mut pow).unwrap();
        assert_eq!(new_h, 5);
        assert!(became_tip);

        // Block 1's coinbase UTXO must be restored, Bob's output removed, and Alice's tx re-queued in mempool!
        assert!(chain_a.get_utxo(&spent_op).is_some());
        assert_eq!(chain_a.utxos_for_addresses(&[bob_hash]).len(), 0);
        assert!(chain_a.mempool_contains(&txid));
    }

    /// Helper to solve PoW on a custom-built block against `chain`'s current tip.
    fn solve_custom_block(
        chain: &ChainState,
        mut block: Block,
        pow: &mut RandomXEngine,
    ) -> Block {
        let next_h = chain.height() + 1;
        let seed = chain.randomx_seed_for(next_h, block.header.prev_hash);
        loop {
            if pow.verify_header(seed, &block.header).unwrap() {
                return block;
            }
            block.header.nonce = block.header.nonce.wrapping_add(1);
        }
    }

    #[test]
    fn cve_2012_2459_duplicate_txid_merkle_mutation_rejected() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x55; 32];

        // Mine 4 blocks so blocks 1 and 2 coinbases are mature at height 5.
        for _ in 0..4 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);
        let tx1 = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 50_000_000, 10_000)
            .unwrap();
        let tx2 = alice
            .build_and_sign_tx(&[utxos[1].clone()], bob_hash, 50_000_000, 10_000)
            .unwrap();
        chain.add_to_mempool(tx1.clone()).unwrap();
        chain.add_to_mempool(tx2.clone()).unwrap();

        let (mut genuine, _seed, _h) = chain.build_block_template(alice_hash);
        assert_eq!(genuine.transactions.len(), 3);
        genuine = solve_custom_block(&chain, genuine, &mut pow);

        // Mutate [cb, A, B] -> [cb, A, B, B]: odd-leaf Merkle duplication keeps the
        // exact same merkle_root and block_hash (same PoW)!
        let mut mutated = genuine.clone();
        let last_tx = mutated.transactions.last().unwrap().clone();
        mutated.transactions.push(last_tx);
        assert_eq!(
            Block::compute_merkle_root(&mutated.transactions),
            genuine.header.merkle_root
        );
        assert_eq!(mutated.header.block_hash(), genuine.header.block_hash());

        assert!(matches!(
            chain.add_block(mutated, &mut pow),
            Err(ChainError::InvalidTx(_))
        ));
        // Genuine block must still be accepted cleanly afterward.
        let (h, is_tip) = chain.add_block(genuine, &mut pow).unwrap();
        assert_eq!(h, 5);
        assert!(is_tip);
    }

    #[test]
    fn mempool_rejects_mutated_auth_for_existing_txid_and_checks_maturity() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x66; 32];

        for _ in 0..3 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);

        // Build tx spending block 1's coinbase (mature at spend_height=4 since 1+2 <= 4).
        let tx = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 50_000_000, 10_000)
            .unwrap();
        let (txid, fee) = chain.add_to_mempool(tx.clone()).unwrap();

        // Identical re-submission is idempotent.
        assert_eq!(chain.add_to_mempool(tx.clone()).unwrap(), (txid, fee));

        // Same txid with corrupted signature bytes must be rejected (not falsely Ok).
        let mut corrupted = tx.clone();
        corrupted.auth[0].sig[0] ^= 0xff;
        assert_eq!(corrupted.txid(), txid);
        assert!(matches!(
            chain.add_to_mempool(corrupted),
            Err(ChainError::InvalidTx(_))
        ));

        // Verify mempool_entry_still_valid rejects an entry if tip height drops below maturity
        // (e.g., on a shorter-but-heavier reorg).
        let entry = chain.mempool.get(&txid).unwrap().clone();
        assert!(chain.mempool_entry_still_valid(&entry, 3)); // 1 + 2 == 3
        assert!(!chain.mempool_entry_still_valid(&entry, 2)); // immature at spend_height 2
    }

    #[test]
    fn block_validation_enforces_canonical_coinbase_and_no_intrablock_spend() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let alice_hash2 = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x33; 32];

        for _ in 0..3 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);

        let valid_tx = alice
            .build_and_sign_tx(&[utxos[0].clone()], alice_hash2, 40_000_000, 10_000)
            .unwrap();

        // Helper to build a candidate block at height 4 with custom txs & solve PoW.
        let make_block = |c: &ChainState, txs: Vec<Transaction>, pow: &mut RandomXEngine| {
            let (mut blk, _, _) = c.build_block_template(alice_hash);
            blk.transactions = txs;
            blk.header.merkle_root = Block::compute_merkle_root(&blk.transactions);
            solve_custom_block(c, blk, pow)
        };

        // 1) Second coinbase at tx[1] must fail.
        let cb = Transaction::new_coinbase(4, alice_hash, BLOCK_REWARD);
        let second_cb = Transaction::new_coinbase(4, alice_hash, BLOCK_REWARD);
        let blk = make_block(&chain, vec![cb.clone(), second_cb], &mut pow);
        assert!(matches!(
            chain.add_block(blk, &mut pow),
            Err(ChainError::InvalidTx(_))
        ));

        // 2) Intra-block unconfirmed spend (tx2 spends tx1's output in same block) must fail.
        let intra_op = OutPoint {
            height: 4,
            tx_index: 1,
            out_index: 0,
        };
        let intra_utxo = Utxo {
            txid: valid_tx.txid(),
            output: valid_tx.outputs[0].clone(),
            is_coinbase: false,
        };
        let tx_intra = alice
            .build_and_sign_tx(&[(intra_op, intra_utxo)], bob_hash, 10_000_000, 10_000)
            .unwrap();
        let cb_with_fees = Transaction::new_coinbase(4, alice_hash, BLOCK_REWARD + 20_000);
        let blk_intra = make_block(&chain, vec![cb_with_fees, valid_tx.clone(), tx_intra], &mut pow);
        assert!(matches!(
            chain.add_block(blk_intra, &mut pow),
            Err(ChainError::InvalidTx(_))
        ));

        // 3) Unsorted outputs in a mined block must fail.
        let mut unsorted_tx = valid_tx;
        assert!(unsorted_tx.outputs.len() >= 2);
        assert!(unsorted_tx.outputs[0] < unsorted_tx.outputs[1]);
        unsorted_tx.outputs.swap(0, 1);
        let cb2 = Transaction::new_coinbase(4, alice_hash, BLOCK_REWARD + 10_000);
        let blk_unsorted = make_block(&chain, vec![cb2, unsorted_tx], &mut pow);
        assert!(matches!(
            chain.add_block(blk_unsorted, &mut pow),
            Err(ChainError::InvalidTx(_))
        ));

        // 4) Coinbase inflation (BLOCK_REWARD + 1 with 0 fees) must fail.
        let inflated_cb = Transaction::new_coinbase(4, alice_hash, BLOCK_REWARD + 1);
        let blk_infl = make_block(&chain, vec![inflated_cb], &mut pow);
        assert!(matches!(
            chain.add_block(blk_infl, &mut pow),
            Err(ChainError::BadCoinbase(_))
        ));
    }
}

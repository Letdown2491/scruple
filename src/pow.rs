use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use randomx_rs::{RandomXCache, RandomXDataset, RandomXFlag, RandomXVM};
use thiserror::Error;

use crate::crypto::{blake3_domain, Hash32};
use crate::params::{NetworkParams, LWMA_WINDOW, RANDOMX_EPOCH_LAG, RANDOMX_EPOCH_LENGTH};
use crate::types::BlockHeader;

#[derive(Debug, Error)]
pub enum PowError {
    #[error("RandomX error: {0}")]
    RandomX(String),
    #[error("invalid compact target bits: 0x{0:08x}")]
    InvalidTargetBits(u32),
}

/// Minimal 256-bit unsigned integer (little-endian limbs) for deterministic target & work math.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct U256(pub [u64; 4]);

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }
}

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    pub fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let offset = (3 - i) * 8;
            limbs[i] = u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap());
        }
        Self(limbs)
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let offset = (3 - i) * 8;
            out[offset..offset + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    pub fn saturating_add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        if carry > 0 {
            Self::MAX
        } else {
            Self(out)
        }
    }

    pub fn saturating_mul_u64(self, rhs: u64) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let prod = self.0[i] as u128 * rhs as u128 + carry;
            out[i] = prod as u64;
            carry = prod >> 64;
        }
        if carry > 0 {
            Self::MAX
        } else {
            Self(out)
        }
    }

    pub fn div_u64(self, rhs: u64) -> Self {
        assert!(rhs != 0);
        let mut out = [0u64; 4];
        let mut rem = 0u128;
        for i in (0..4).rev() {
            let cur = (rem << 64) | (self.0[i] as u128);
            out[i] = (cur / rhs as u128) as u64;
            rem = cur % rhs as u128;
        }
        Self(out)
    }

    /// Exact `(self * mul) / div` using a 320-bit intermediate product so large work values
    /// never spuriously saturate before dividing. Saturates to `U256::MAX` only if the
    /// final quotient exceeds `U256::MAX`.
    pub fn mul_div_u64(self, mul: u64, div: u64) -> Self {
        assert!(div != 0);
        let mut prod = [0u64; 5];
        let mut carry = 0u128;
        for i in 0..4 {
            let p = (self.0[i] as u128) * (mul as u128) + carry;
            prod[i] = p as u64;
            carry = p >> 64;
        }
        prod[4] = carry as u64;

        let mut out = [0u64; 5];
        let mut rem = 0u128;
        for i in (0..5).rev() {
            let cur = (rem << 64) | (prod[i] as u128);
            out[i] = (cur / div as u128) as u64;
            rem = cur % div as u128;
        }
        if out[4] > 0 {
            Self::MAX
        } else {
            Self([out[0], out[1], out[2], out[3]])
        }
    }

    pub fn shl1(self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for i in 0..4 {
            out[i] = (self.0[i] << 1) | carry;
            carry = self.0[i] >> 63;
        }
        Self(out)
    }

    pub fn bit(&self, idx: usize) -> bool {
        ((self.0[idx / 64] >> (idx % 64)) & 1) == 1
    }

    pub fn set_bit(&mut self, idx: usize) {
        self.0[idx / 64] |= 1u64 << (idx % 64);
    }

    pub fn sub_checked(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for i in 0..4 {
            let diff = self.0[i] as i128 - rhs.0[i] as i128 - borrow;
            if diff < 0 {
                out[i] = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[i] = diff as u64;
                borrow = 0;
            }
        }
        if borrow != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    /// Exact unsigned 256-bit integer division (`self / rhs`).
    pub fn div_u256(self, rhs: Self) -> Self {
        assert!(!rhs.is_zero());
        if self < rhs {
            return Self::ZERO;
        }
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for i in (0..256).rev() {
            r = r.shl1();
            if self.bit(i) {
                r.0[0] |= 1;
            }
            if r >= rhs {
                r = r.sub_checked(rhs).unwrap();
                q.set_bit(i);
            }
        }
        q
    }
}

/// Decode compact `target_bits` (Bitcoin nBits style) into a non-zero 256-bit target.
pub fn bits_to_target(bits: u32) -> Result<U256, PowError> {
    let exp = (bits >> 24) as usize;
    let mant = bits & 0x00ff_ffff;
    if exp == 0 || exp > 32 || mant == 0 || (mant & 0x0080_0000) != 0 {
        return Err(PowError::InvalidTargetBits(bits));
    }
    let mut bytes = [0u8; 32];
    let mant_bytes = [(mant >> 16) as u8, (mant >> 8) as u8, mant as u8];
    // Place the 3-byte mantissa so its MSB sits at byte index (32 - exp).
    let start = 32usize.saturating_sub(exp);
    for (i, &b) in mant_bytes.iter().enumerate() {
        let idx = start + i;
        if idx < 32 {
            bytes[idx] = b;
        }
    }
    let target = U256::from_be_bytes(&bytes);
    if target.is_zero() {
        return Err(PowError::InvalidTargetBits(bits));
    }
    Ok(target)
}

/// Encode a 256-bit target back into canonical compact `target_bits`.
pub fn target_to_bits(target: U256) -> u32 {
    let bytes = target.to_be_bytes();
    let first_nonzero = match bytes.iter().position(|&b| b != 0) {
        Some(pos) => pos,
        None => return 0x0101_0000, // Encodes U256::ONE (smallest valid non-zero target).
    };
    let mut exp = 32 - first_nonzero;
    let mut mant: u32 = 0;
    for i in 0..3 {
        mant <<= 8;
        if first_nonzero + i < 32 {
            mant |= bytes[first_nonzero + i] as u32;
        }
    }
    // Keep bit 23 clear (positive mantissa convention).
    if (mant & 0x0080_0000) != 0 {
        mant >>= 8;
        exp += 1;
    }
    if exp > 32 {
        return 0x207f_ffff;
    }
    ((exp as u32) << 24) | (mant & 0x007f_ffff)
}

/// Estimated expected hashes (work) for a block with `target_bits`: `floor(2^256 / (target + 1))`.
pub fn work_from_bits(bits: u32) -> Result<U256, PowError> {
    let target = bits_to_target(bits)?;
    if target == U256::MAX {
        return Ok(U256::ONE);
    }
    let denom = target.saturating_add(U256::ONE);
    // (2^256 - 1 - target) / (target + 1) + 1  == floor(2^256 / (target + 1))
    let num = U256::MAX.sub_checked(target).unwrap();
    Ok(num.div_u256(denom).saturating_add(U256::ONE))
}

/// Check whether a 32-byte RandomX hash meets `target_bits`.
pub fn hash_meets_target(hash: &Hash32, target_bits: u32) -> Result<bool, PowError> {
    let target = bits_to_target(target_bits)?;
    let val = U256::from_be_bytes(hash);
    Ok(val <= target)
}

/// Compute the RandomX seed key height for a given block height.
/// Rotates every `RANDOMX_EPOCH_LENGTH` blocks with a `RANDOMX_EPOCH_LAG`-block delay.
pub fn randomx_seed_height(height: u64) -> Option<u64> {
    if height < RANDOMX_EPOCH_LENGTH + RANDOMX_EPOCH_LAG {
        None
    } else {
        Some(((height - RANDOMX_EPOCH_LAG) / RANDOMX_EPOCH_LENGTH) * RANDOMX_EPOCH_LENGTH)
    }
}

/// Epoch-0 RandomX seed key, cryptographically anchored to the network seed,
/// the Nostr fair-launch `genesis_anchor` (32-byte event ID), and `genesis_timestamp`.
///
/// Changing the Nostr announcement event ID changes this seed completely, making it
/// impossible to pre-mine Block 1 before the founder publishes the launch event.
pub fn genesis_randomx_seed(params: &NetworkParams) -> Hash32 {
    let mut data = Vec::with_capacity(params.genesis_seed.len() + 32 + 8);
    data.extend_from_slice(params.genesis_seed);
    data.extend_from_slice(&params.genesis_anchor);
    data.extend_from_slice(&params.genesis_timestamp.to_le_bytes());
    blake3_domain(b"scruple-rx-genesis", &data)
}

/// Per-block LWMA (Linearly Weighted Moving Average) difficulty adjustment.
/// `recent_headers` must be ordered oldest -> newest and contain the tip and up to `LWMA_WINDOW`
/// preceding headers (i.e. up to `LWMA_WINDOW + 1` headers).
pub fn next_target_bits(params: &NetworkParams, recent_headers: &[BlockHeader]) -> u32 {
    if recent_headers.len() < 2 {
        return params.initial_target_bits;
    }
    let max_target = bits_to_target(params.max_target_bits).expect("valid max_target_bits");
    let t = params.target_block_time_secs.max(1);
    let max_dt = t.saturating_mul(6).max(1);

    let slice = if recent_headers.len() > LWMA_WINDOW + 1 {
        &recent_headers[recent_headers.len() - (LWMA_WINDOW + 1)..]
    } else {
        recent_headers
    };
    let n = (slice.len() - 1) as u64;

    let mut weighted_solvetimes: u64 = 0;
    let mut sum_work = U256::ZERO;
    // Zawy LWMA-1 monotonic `previous_ts` rule: prevents miners from collapsing difficulty
    // by alternating max-future timestamps (`now + 600`) with backdated `MTP + 1` timestamps.
    let mut previous_ts = slice[0].timestamp;
    for k in 1..slice.len() {
        let this_ts = slice[k].timestamp.max(previous_ts.saturating_add(1));
        let dt = (this_ts - previous_ts).clamp(1, max_dt);
        previous_ts = this_ts;
        weighted_solvetimes = weighted_solvetimes.saturating_add((k as u64).saturating_mul(dt));
        let w = work_from_bits(slice[k].target_bits).unwrap_or(U256::ONE);
        sum_work = sum_work.saturating_add(w);
    }

    let expected_weighted = t.saturating_mul(n).saturating_mul(n + 1) / 2;
    let avg_work = sum_work.div_u64(n);
    // Exact 320-bit intermediate: next_work = avg_work * expected_weighted / weighted_solvetimes
    let next_work = avg_work.mul_div_u64(expected_weighted.max(1), weighted_solvetimes.max(1));

    let raw_target = if next_work.is_zero() {
        max_target
    } else {
        U256::MAX.div_u256(next_work).max(U256::ONE)
    };

    // Smooth single-block clamp: at most 2x harder or 2x easier than tip, never above max_target.
    let tip_target = bits_to_target(slice.last().unwrap().target_bits)
        .unwrap_or(max_target)
        .min(max_target);
    let min_step = tip_target.div_u64(2).max(U256::ONE).min(max_target);
    let max_step = tip_target
        .saturating_mul_u64(2)
        .min(max_target)
        .max(min_step);
    let clamped = raw_target.clamp(min_step, max_step).min(max_target);

    target_to_bits(clamped)
}

/// RandomX memory / performance mode for solo CPU mining.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RandomXMode {
    /// Light mode (~256 MB RAM): fast seed initialization, ideal for validating nodes & low-RAM hosts.
    Light,
    /// Full-memory mode (~2 GB shared dataset): slower per-epoch init, 5-10x faster CPU mining.
    FullMemory,
}

/// Wrapper allowing read-only sharing of an initialized `RandomXCache` across mining worker threads.
///
/// SAFETY: Per `randomx.h`, once `randomx_init_cache` returns, the cache is strictly read-only
/// and safe to share concurrently across multiple independent `randomx_vm` instances on separate threads.
#[derive(Clone)]
struct SharedCache(RandomXCache);
unsafe impl Send for SharedCache {}
unsafe impl Sync for SharedCache {}

/// Wrapper allowing read-only sharing of an initialized 2 GB `RandomXDataset` across mining worker threads.
///
/// SAFETY: Per `randomx.h`, once `randomx_init_dataset` finishes initializing all dataset items,
/// the dataset buffer is strictly read-only and safe to share concurrently across multiple
/// independent `randomx_vm` instances on separate threads.
#[derive(Clone)]
struct SharedDataset(RandomXDataset);
unsafe impl Send for SharedDataset {}
unsafe impl Sync for SharedDataset {}

/// Reusable RandomX light-mode engine (~256 MB RAM per cached seed) with automatic 2-epoch LRU
/// key caching so fork validation across a RandomX epoch boundary never thrashes cache init.
/// Used by validating full nodes and light single-threaded callers.
pub struct RandomXEngine {
    flags: RandomXFlag,
    /// Up to 2 most-recently-used `(seed, vm)` pairs (index 0 = most recently used).
    vms: Vec<(Hash32, RandomXVM)>,
}

/// SAFETY: `RandomXEngine` exclusively owns its `RandomXVM` instances and underlying `RandomXCache`s,
/// and all hashing methods require `&mut self`. RandomX holds no thread-local state, so
/// transferring ownership across threads (e.g. inside a `Mutex<RandomXEngine>`) is sound.
unsafe impl Send for RandomXEngine {}

const MAX_CACHED_RANDOMX_VMS: usize = 2;

impl RandomXEngine {
    pub fn new() -> Self {
        // Light mode with recommended CPU optimizations (JIT / AES / Argon2 SIMD where available).
        let flags = RandomXFlag::get_recommended_flags();
        Self {
            flags,
            vms: Vec::with_capacity(MAX_CACHED_RANDOMX_VMS),
        }
    }

    fn ensure_seed(&mut self, seed: Hash32) -> Result<&RandomXVM, PowError> {
        if let Some(pos) = self.vms.iter().position(|(s, _)| *s == seed) {
            if pos > 0 {
                let entry = self.vms.remove(pos);
                self.vms.insert(0, entry);
            }
            return Ok(&self.vms[0].1);
        }

        let cache = RandomXCache::new(self.flags, &seed)
            .map_err(|e| PowError::RandomX(e.to_string()))?;

        if self.vms.len() < MAX_CACHED_RANDOMX_VMS {
            let vm = RandomXVM::new(self.flags, Some(cache), None)
                .map_err(|e| PowError::RandomX(e.to_string()))?;
            self.vms.insert(0, (seed, vm));
        } else {
            // Reinitialize the least-recently-used VM slot in place and promote to MRU.
            let mut lru = self.vms.pop().unwrap();
            lru.1
                .reinit_cache(cache)
                .map_err(|e| PowError::RandomX(e.to_string()))?;
            lru.0 = seed;
            self.vms.insert(0, lru);
        }
        Ok(&self.vms[0].1)
    }

    /// Compute the 32-byte RandomX PoW hash of a serialized 85-byte block header.
    pub fn hash_header(&mut self, seed: Hash32, header: &BlockHeader) -> Result<Hash32, PowError> {
        let vm = self.ensure_seed(seed)?;
        let bytes = header.to_bytes();
        let out = vm
            .calculate_hash(&bytes)
            .map_err(|e| PowError::RandomX(e.to_string()))?;
        let hash: Hash32 = out
            .try_into()
            .map_err(|_| PowError::RandomX("unexpected hash length".into()))?;
        Ok(hash)
    }

    /// Verify that a block header satisfies its declared `target_bits` under RandomX.
    pub fn verify_header(&mut self, seed: Hash32, header: &BlockHeader) -> Result<bool, PowError> {
        let hash = self.hash_header(seed, header)?;
        hash_meets_target(&hash, header.target_bits)
    }
}

impl Default for RandomXEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Multi-threaded production RandomX miner supporting both Light (~256 MB) and Full-Memory (2 GB) modes.
///
/// Caches the active epoch's `RandomXCache` (and `RandomXDataset` in `FullMemory` mode) so
/// successive block templates within the same 2,048-block epoch share the initialized memory
/// across all `N` worker threads without re-initializing.
pub struct RandomXMiner {
    mode: RandomXMode,
    flags: RandomXFlag,
    current_seed: Option<Hash32>,
    cache: Option<SharedCache>,
    dataset: Option<SharedDataset>,
}

impl RandomXMiner {
    pub fn new(mode: RandomXMode) -> Self {
        let flags = RandomXFlag::get_recommended_flags();
        Self {
            mode,
            flags,
            current_seed: None,
            cache: None,
            dataset: None,
        }
    }

    pub fn mode(&self) -> RandomXMode {
        self.mode
    }

    /// Switch between Light and FullMemory mode.
    /// Dropping back to Light immediately frees the 2 GB dataset allocation.
    pub fn set_mode(&mut self, mode: RandomXMode) {
        if self.mode == mode {
            return;
        }
        self.mode = mode;
        if mode == RandomXMode::Light {
            self.dataset = None;
        }
    }

    /// Ensure the cache (and 2 GB dataset in `FullMemory` mode) is initialized for `seed`.
    pub fn ensure_seed(&mut self, seed: Hash32) -> Result<(), PowError> {
        let seed_changed = self.current_seed != Some(seed) || self.cache.is_none();
        if seed_changed {
            let cache = RandomXCache::new(self.flags, &seed)
                .map_err(|e| PowError::RandomX(e.to_string()))?;
            self.cache = Some(SharedCache(cache));
            self.dataset = None;
            self.current_seed = Some(seed);
        }

        if self.mode == RandomXMode::FullMemory && self.dataset.is_none() {
            let cache = self.cache.as_ref().expect("cache initialized").0.clone();
            let dataset = RandomXDataset::new(self.flags, cache, 0)
                .map_err(|e| PowError::RandomX(e.to_string()))?;
            self.dataset = Some(SharedDataset(dataset));
        }

        Ok(())
    }

    fn create_worker_vm(&self) -> Result<RandomXVM, PowError> {
        match self.mode {
            RandomXMode::Light => {
                let cache = self
                    .cache
                    .as_ref()
                    .ok_or_else(|| PowError::RandomX("cache not initialized".into()))?;
                RandomXVM::new(self.flags, Some(cache.0.clone()), None)
                    .map_err(|e| PowError::RandomX(e.to_string()))
            }
            RandomXMode::FullMemory => {
                let dataset = self
                    .dataset
                    .as_ref()
                    .ok_or_else(|| PowError::RandomX("dataset not initialized".into()))?;
                let vm_flags = self.flags | RandomXFlag::FLAG_FULL_MEM;
                RandomXVM::new(vm_flags, None, Some(dataset.0.clone()))
                    .map_err(|e| PowError::RandomX(e.to_string()))
            }
        }
    }

    /// Compute the RandomX hash of a single header using the miner's active mode.
    pub fn hash_header(&mut self, seed: Hash32, header: &BlockHeader) -> Result<Hash32, PowError> {
        self.ensure_seed(seed)?;
        let vm = self.create_worker_vm()?;
        let bytes = header.to_bytes();
        let out = vm
            .calculate_hash(&bytes)
            .map_err(|e| PowError::RandomX(e.to_string()))?;
        out.try_into()
            .map_err(|_| PowError::RandomX("unexpected hash length".into()))
    }

    /// Verify a header using the miner's active mode.
    pub fn verify_header(&mut self, seed: Hash32, header: &BlockHeader) -> Result<bool, PowError> {
        let hash = self.hash_header(seed, header)?;
        hash_meets_target(&hash, header.target_bits)
    }

    /// Mine `template_header` across `threads` CPU worker threads sharing the initialized
    /// RandomX cache (Light mode) or 2 GB dataset (FullMemory mode).
    ///
    /// - Stops immediately when `cancel` becomes `true` (returns `Ok(None)`) or when any worker
    ///   discovers a valid nonce meeting `template_header.target_bits` (returns `Ok(Some((header, hash)))`).
    /// - Increments `hash_counter` live on every hash across all workers.
    /// - Does NOT mutate `cancel` when a block is found, so continuous mining loops can keep reusing `cancel`.
    pub fn mine_header(
        &mut self,
        seed: Hash32,
        template_header: BlockHeader,
        threads: usize,
        cancel: Arc<AtomicBool>,
        hash_counter: Arc<AtomicU64>,
    ) -> Result<Option<(BlockHeader, Hash32)>, PowError> {
        // Validate target_bits up front before spawning workers.
        let target = bits_to_target(template_header.target_bits)?;
        if cancel.load(Ordering::Acquire) {
            return Ok(None);
        }

        self.ensure_seed(seed)?;
        let worker_count = threads.max(1);
        let start_nonce = template_header.nonce;

        if worker_count == 1 {
            let vm = self.create_worker_vm()?;
            let mut hdr = template_header;
            while !cancel.load(Ordering::Acquire) {
                let bytes = hdr.to_bytes();
                let out = vm
                    .calculate_hash(&bytes)
                    .map_err(|e| PowError::RandomX(e.to_string()))?;
                let hash: Hash32 = out
                    .try_into()
                    .map_err(|_| PowError::RandomX("unexpected hash length".into()))?;
                hash_counter.fetch_add(1, Ordering::Relaxed);
                if U256::from_be_bytes(&hash) <= target {
                    return Ok(Some((hdr, hash)));
                }
                hdr.nonce = hdr.nonce.wrapping_add(1);
            }
            return Ok(None);
        }

        let found_flag = Arc::new(AtomicBool::new(false));
        let winner: Arc<Mutex<Option<(BlockHeader, Hash32)>>> = Arc::new(Mutex::new(None));
        let first_err: Arc<Mutex<Option<PowError>>> = Arc::new(Mutex::new(None));

        let mode = self.mode;
        let flags = self.flags;
        let shared_cache = self.cache.clone();
        let shared_dataset = self.dataset.clone();

        let mut handles = Vec::with_capacity(worker_count);
        for worker_idx in 0..worker_count {
            let cancel_w = Arc::clone(&cancel);
            let found_w = Arc::clone(&found_flag);
            let counter_w = Arc::clone(&hash_counter);
            let winner_w = Arc::clone(&winner);
            let err_w = Arc::clone(&first_err);
            let cache_w = shared_cache.clone();
            let dataset_w = shared_dataset.clone();
            let mut hdr = template_header.clone();
            hdr.nonce = start_nonce.wrapping_add(worker_idx as u64);
            let step = worker_count as u64;

            handles.push(thread::spawn(move || {
                let vm_res = match mode {
                    RandomXMode::Light => {
                        let c = cache_w.expect("shared cache present");
                        RandomXVM::new(flags, Some(c.0), None)
                    }
                    RandomXMode::FullMemory => {
                        let d = dataset_w.expect("shared dataset present");
                        RandomXVM::new(flags | RandomXFlag::FLAG_FULL_MEM, None, Some(d.0))
                    }
                };
                let vm = match vm_res {
                    Ok(vm) => vm,
                    Err(e) => {
                        let mut slot = err_w.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(PowError::RandomX(e.to_string()));
                        }
                        found_w.store(true, Ordering::SeqCst);
                        return;
                    }
                };

                while !cancel_w.load(Ordering::Acquire) && !found_w.load(Ordering::Acquire) {
                    let bytes = hdr.to_bytes();
                    let out = match vm.calculate_hash(&bytes) {
                        Ok(v) => v,
                        Err(e) => {
                            let mut slot = err_w.lock().unwrap();
                            if slot.is_none() {
                                *slot = Some(PowError::RandomX(e.to_string()));
                            }
                            found_w.store(true, Ordering::SeqCst);
                            return;
                        }
                    };
                    let hash: Hash32 = match out.try_into() {
                        Ok(h) => h,
                        Err(_) => {
                            let mut slot = err_w.lock().unwrap();
                            if slot.is_none() {
                                *slot = Some(PowError::RandomX("unexpected hash length".into()));
                            }
                            found_w.store(true, Ordering::SeqCst);
                            return;
                        }
                    };
                    counter_w.fetch_add(1, Ordering::Relaxed);

                    if U256::from_be_bytes(&hash) <= target {
                        let mut slot = winner_w.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some((hdr, hash));
                            found_w.store(true, Ordering::SeqCst);
                        }
                        return;
                    }
                    hdr.nonce = hdr.nonce.wrapping_add(step);
                }
            }));
        }

        for h in handles {
            let _ = h.join();
        }

        if let Some(err) = first_err.lock().unwrap().take() {
            return Err(err);
        }
        let result = winner.lock().unwrap().take();
        Ok(result)
    }
}

/// Convenience one-shot helper for parallel RandomX header mining.
/// For continuous mining across multiple blocks in the same epoch, prefer reusing a `RandomXMiner`
/// so the 2 GB dataset is initialized only once per epoch.
pub fn mine_header_parallel(
    seed: Hash32,
    header: BlockHeader,
    threads: usize,
    full_mem: bool,
    cancel: Arc<AtomicBool>,
    hash_counter: Arc<AtomicU64>,
) -> Result<Option<(BlockHeader, Hash32)>, PowError> {
    let mode = if full_mem {
        RandomXMode::FullMemory
    } else {
        RandomXMode::Light
    };
    let mut miner = RandomXMiner::new(mode);
    miner.mine_header(seed, header, threads, cancel, hash_counter)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Network;

    #[test]
    fn compact_target_roundtrip_and_zero_rejection() {
        for &bits in &[0x200f_ffffu32, 0x1f7f_ffff, 0x1e0f_ffff, 0x1d00_ffff, 0x0101_0000] {
            let target = bits_to_target(bits).unwrap();
            assert_eq!(target_to_bits(target), bits);
        }
        // Zero-decoding or negative-mantissa bits must be rejected.
        assert!(bits_to_target(0x0000_0000).is_err());
        assert!(bits_to_target(0x0100_0001).is_err());
        assert!(bits_to_target(0x1e80_0000).is_err());
        assert!(bits_to_target(0x2100_0001).is_err());
        // Encoding zero produces smallest valid non-zero target (U256::ONE).
        assert_eq!(bits_to_target(target_to_bits(U256::ZERO)).unwrap(), U256::ONE);
    }

    #[test]
    fn u256_mul_div_avoids_intermediate_overflow() {
        // Value near U256::MAX where naive `saturating_mul_u64` would overflow before division.
        let huge = U256::MAX.div_u64(10);
        let res = huge.mul_div_u64(1000, 1000);
        assert_eq!(res, huge);

        let scaled = huge.mul_div_u64(500, 1000);
        assert_eq!(scaled, huge.div_u64(2));
    }

    #[test]
    fn lwma_adjusts_direction_and_handles_edge_cases() {
        let params = NetworkParams::for_network(Network::Devnet);
        let base_bits = 0x1f0f_ffff;
        let base_target = bits_to_target(base_bits).unwrap();

        // Blocks mined 3x too fast -> target should decrease (harder).
        let fast: Vec<BlockHeader> = (0..10)
            .map(|i| BlockHeader {
                version: 1,
                prev_hash: [0; 32],
                merkle_root: [0; 32],
                timestamp: 1_000_000 + i * 100, // 100s vs 300s target
                target_bits: base_bits,
                nonce: 0,
            })
            .collect();
        let harder = bits_to_target(next_target_bits(&params, &fast)).unwrap();
        assert!(harder < base_target);
        // Single-block clamp: never harder than 2x tip (within compact-bits 23-bit mantissa precision).
        let min_step_compact = bits_to_target(target_to_bits(base_target.div_u64(2))).unwrap();
        assert!(harder >= min_step_compact);

        // Blocks mined 2x too slow -> target should increase (easier).
        let slow: Vec<BlockHeader> = (0..10)
            .map(|i| BlockHeader {
                version: 1,
                prev_hash: [0; 32],
                merkle_root: [0; 32],
                timestamp: 1_000_000 + i * 600, // 600s vs 300s target
                target_bits: base_bits,
                nonce: 0,
            })
            .collect();
        let easier = bits_to_target(next_target_bits(&params, &slow)).unwrap();
        assert!(easier > base_target);

        // Edge case 1: backwards timestamps (allowed by MTP-11) & huge gaps must not panic.
        let chaotic: Vec<BlockHeader> = (0..10)
            .map(|i| BlockHeader {
                version: 1,
                prev_hash: [0; 32],
                merkle_root: [0; 32],
                timestamp: if i % 2 == 0 { 2_000_000 } else { 1_000_000 },
                target_bits: base_bits,
                nonce: 0,
            })
            .collect();
        let chaotic_bits = next_target_bits(&params, &chaotic);
        assert!(bits_to_target(chaotic_bits).is_ok());

        // Edge case 2: extreme maximum difficulty (target = 1) must not panic or overflow.
        let extreme_hard: Vec<BlockHeader> = (0..5)
            .map(|i| BlockHeader {
                version: 1,
                prev_hash: [0; 32],
                merkle_root: [0; 32],
                timestamp: 1_000_000 + i, // 1s blocks at max difficulty
                target_bits: 0x0101_0000,
                nonce: 0,
            })
            .collect();
        let hard_bits = next_target_bits(&params, &extreme_hard);
        assert_eq!(bits_to_target(hard_bits).unwrap(), U256::ONE);

        // Edge case 3: tip target above max_target must clamp safely without panicking.
        let mut strict_params = params;
        strict_params.max_target_bits = 0x1e0f_ffff;
        let above_max: Vec<BlockHeader> = (0..5)
            .map(|i| BlockHeader {
                version: 1,
                prev_hash: [0; 32],
                merkle_root: [0; 32],
                timestamp: 1_000_000 + i * 3000,
                target_bits: 0x207f_ffff, // easier than max_target_bits
                nonce: 0,
            })
            .collect();
        let clamped_bits = next_target_bits(&strict_params, &above_max);
        assert!(
            bits_to_target(clamped_bits).unwrap()
                <= bits_to_target(strict_params.max_target_bits).unwrap()
        );
    }

    #[test]
    fn nostr_anchor_changes_genesis_randomx_seed() {
        let p1 = NetworkParams::with_nostr_anchor(
            Network::Mainnet,
            "1111111111111111111111111111111111111111111111111111111111111111",
            1_800_000_000,
        )
        .unwrap();
        let p2 = NetworkParams::with_nostr_anchor(
            Network::Mainnet,
            "2222222222222222222222222222222222222222222222222222222222222222",
            1_800_000_000,
        )
        .unwrap();
        let p3 = NetworkParams::with_nostr_anchor(
            Network::Mainnet,
            "1111111111111111111111111111111111111111111111111111111111111111",
            1_800_000_001,
        )
        .unwrap();
        assert_ne!(genesis_randomx_seed(&p1), genesis_randomx_seed(&p2));
        assert_ne!(genesis_randomx_seed(&p1), genesis_randomx_seed(&p3));
    }

    #[test]
    fn multithreaded_light_miner_finds_valid_nonce_and_cancels() {
        let params = NetworkParams::for_network(Network::Devnet);
        let seed = genesis_randomx_seed(&params);
        let template = BlockHeader {
            version: 1,
            prev_hash: [0xaa; 32],
            merkle_root: [0xbb; 32],
            timestamp: params.genesis_timestamp + 10,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let hashes = Arc::new(AtomicU64::new(0));
        let mut miner = RandomXMiner::new(RandomXMode::Light);
        let found = miner
            .mine_header(seed, template.clone(), 2, Arc::clone(&cancel), Arc::clone(&hashes))
            .expect("mine")
            .expect("should find easy devnet block");

        assert!(hashes.load(Ordering::Relaxed) >= 1);
        assert!(!cancel.load(Ordering::Relaxed));

        // Independently verify with Light RandomXEngine.
        let mut verifier = RandomXEngine::new();
        assert!(verifier.verify_header(seed, &found.0).unwrap());
        assert_eq!(verifier.hash_header(seed, &found.0).unwrap(), found.1);

        // Pre-cancelled mine returns None immediately.
        cancel.store(true, Ordering::SeqCst);
        let none = miner
            .mine_header(seed, template, 2, Arc::clone(&cancel), Arc::clone(&hashes))
            .expect("cancelled mine");
        assert!(none.is_none());
    }

    #[test]
    fn full_memory_dataset_matches_light_mode_and_mines_parallel() {
        let params = NetworkParams::for_network(Network::Devnet);
        let seed = genesis_randomx_seed(&params);
        let template = BlockHeader {
            version: 1,
            prev_hash: [0x12; 32],
            merkle_root: [0x34; 32],
            timestamp: params.genesis_timestamp + 42,
            target_bits: params.initial_target_bits,
            nonce: 100,
        };

        let mut light = RandomXEngine::new();
        let light_hash = light.hash_header(seed, &template).expect("light hash");

        let mut full_miner = RandomXMiner::new(RandomXMode::FullMemory);
        let full_hash = full_miner
            .hash_header(seed, &template)
            .expect("full-mem hash");
        assert_eq!(
            light_hash, full_hash,
            "Full-Memory 2 GB dataset hash must exactly equal Light mode hash"
        );

        let cancel = Arc::new(AtomicBool::new(false));
        let counter = Arc::new(AtomicU64::new(0));
        let (solved_hdr, solved_hash) = full_miner
            .mine_header(seed, template, 4, Arc::clone(&cancel), Arc::clone(&counter))
            .expect("full-mem parallel mine")
            .expect("should find easy devnet block");

        assert!(counter.load(Ordering::Relaxed) >= 1);
        assert!(light.verify_header(seed, &solved_hdr).unwrap());
        assert_eq!(light.hash_header(seed, &solved_hdr).unwrap(), solved_hash);

        // Switching back to Light drops dataset cleanly.
        full_miner.set_mode(RandomXMode::Light);
        assert_eq!(full_miner.mode(), RandomXMode::Light);
    }

    #[test]
    fn lwma_resists_timestamp_alternation_attack() {
        let params = NetworkParams::for_network(Network::Mainnet);
        let max_target = bits_to_target(params.max_target_bits).unwrap();
        let initial_target = bits_to_target(params.initial_target_bits).unwrap();

        let make_hdr = |ts: u64, bits: u32| BlockHeader {
            version: 1,
            prev_hash: [0; 32],
            merkle_root: [0; 32],
            timestamp: ts,
            target_bits: bits,
            nonce: 0,
        };

        // Simulate 420 blocks mined at constant 300s real intervals where an attacker
        // alternates `now + 600` (max future) and `MTP_11 + 1` (minimum valid timestamp).
        let t0 = params.genesis_timestamp;
        let mut headers = vec![make_hdr(t0, params.initial_target_bits)];
        for h in 1..=420u64 {
            let real_now = t0 + h * params.target_block_time_secs;
            let recent_start = headers.len().saturating_sub(LWMA_WINDOW + 1);
            let bits = next_target_bits(&params, &headers[recent_start..]);

            let mtp_start = headers.len().saturating_sub(11);
            let mut times: Vec<u64> = headers[mtp_start..].iter().map(|x| x.timestamp).collect();
            times.sort_unstable();
            let mtp = times[times.len() / 2];

            let ts = if h % 2 == 1 {
                real_now + 600
            } else {
                mtp + 1
            };
            headers.push(make_hdr(ts, bits));
        }

        let final_bits = next_target_bits(&params, &headers[headers.len() - (LWMA_WINDOW + 1)..]);
        let final_target = bits_to_target(final_bits).unwrap();

        // With the monotonic `previous_ts` rule, target must stay close to honest (~initial_target)
        // and MUST NOT collapse toward `max_target` (which is >500,000x easier on mainnet).
        assert!(
            final_target < max_target,
            "target collapsed to max_target under timestamp alternation"
        );
        assert!(
            final_target <= initial_target.saturating_mul_u64(2),
            "target drifted more than 2x easier under timestamp alternation: final={final_bits:#010x}"
        );
        assert!(
            final_target.saturating_mul_u64(2) >= initial_target,
            "target drifted more than 2x harder under timestamp alternation: final={final_bits:#010x}"
        );
    }
}

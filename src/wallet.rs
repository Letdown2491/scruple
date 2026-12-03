use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Params, Version};
use bip39::{Language, Mnemonic};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::codec::Encoder;
use crate::crypto::{
    address_hash_from_pubkey, derive_child_seed, format_address, generate_keypair,
    generate_keypair_from_seed, multisig_address_hash, sign_message, verify_signature, Hash32,
    PK_LEN, SIG_LEN,
};
use crate::params::{
    is_supported_addr_version, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
    DUST_FLOOR, MAX_TX_IO, MAX_TX_SIZE,
};
use crate::types::{OutPoint, Output, Transaction, TxAuth, Utxo, MIN_TX_AUTH_BYTES};

/// On-disk wallet envelope format version.
pub const WALLET_FORMAT_VERSION: u32 = 1;
/// Default BIP-44-style HD address gap limit for recovery & UTXO rescan.
pub const DEFAULT_GAP_LIMIT: u32 = 20;
/// Maximum number of already-used HD addresses skipped in a single `try_next_unused_*` call
/// to prevent an adversarial or buggy predicate from looping unboundedly.
pub const MAX_UNUSED_SKIP: u32 = 1000;

/// Argon2id KDF parameters (OWASP recommended minimum: 19 MiB RAM, 2 iterations, 1 lane).
const ARGON2_M_COST: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;
const MAX_ARGON2_M_COST: u32 = 1_048_576; // 1 GiB upper sanity bound on load
const MAX_ARGON2_T_COST: u32 = 100;
const MAX_ARGON2_P_COST: u32 = 16;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

#[derive(Debug, Error)]
pub enum WalletError {
    #[error("wallet I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("wallet JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),
    #[error("invalid BIP-39 mnemonic: {0}")]
    InvalidMnemonic(String),
    #[error("wallet is encrypted; passphrase required")]
    EncryptedWalletRequiresPassphrase,
    #[error("decryption failed (wrong passphrase or corrupted wallet file)")]
    DecryptionFailed,
    #[error("encryption error: {0}")]
    EncryptionFailed(String),
    #[error("wallet file {0} is already open in another process (close scruple-gui or the other scruple process first)")]
    WalletLocked(String),
    #[error("wallet error: {0}")]
    Msg(String),
}

/// Exclusive OS-level advisory lock on a wallet sidecar file (`<wallet_path>.lock`).
///
/// Uses Rust stdlib `std::fs::File::try_lock()` (zero external crates). The OS automatically
/// releases the lock on `Drop`, process exit, or unexpected crash (`kill -9`), preventing
/// concurrent processes (such as `scruple-gui` and CLI `scruple send`) from clobbering the
/// same wallet file or reusing the same HD derivation index.
#[derive(Debug)]
pub struct WalletFileLock {
    file: File,
    lock_path: PathBuf,
}

impl WalletFileLock {
    /// Return the sidecar lockfile path (`<wallet_path>.lock`) for `wallet_path`.
    pub fn lock_path_for(wallet_path: &Path) -> PathBuf {
        let mut os = wallet_path.as_os_str().to_os_string();
        os.push(".lock");
        PathBuf::from(os)
    }

    /// Acquire an exclusive non-blocking OS lock on `<wallet_path>.lock` (mode `0600` on Unix).
    ///
    /// Returns [`WalletError::WalletLocked`] if another process (or another handle in this
    /// process) currently holds the lock.
    pub fn acquire(wallet_path: &Path) -> Result<Self, WalletError> {
        let lock_path = Self::lock_path_for(wallet_path);
        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&lock_path)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { file, lock_path }),
            Err(fs::TryLockError::WouldBlock) => Err(WalletError::WalletLocked(
                wallet_path.display().to_string(),
            )),
            Err(fs::TryLockError::Error(e)) => Err(WalletError::Io(e)),
        }
    }

    /// Path to the sidecar lockfile held by this guard.
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for WalletFileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KeyRecord {
    /// Deterministic HD derivation index (`None` for legacy randomly-generated keys).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub index: Option<u32>,
    #[zeroize(skip)]
    pub address: String,
    #[zeroize(skip)]
    pub addr_hash_hex: String,
    #[zeroize(skip)]
    pub pubkey_hex: String,
    pub secret_key_hex: String,
}

impl KeyRecord {
    pub fn addr_hash(&self) -> Result<Hash32, WalletError> {
        let b = hex::decode(&self.addr_hash_hex)
            .map_err(|e| WalletError::Msg(format!("bad addr hex: {e}")))?;
        b.try_into()
            .map_err(|_| WalletError::Msg("addr hash must be 32 bytes".into()))
    }

    pub fn pubkey_bytes(&self) -> Result<[u8; PK_LEN], WalletError> {
        let b = hex::decode(&self.pubkey_hex)
            .map_err(|e| WalletError::Msg(format!("bad pubkey hex: {e}")))?;
        b.try_into()
            .map_err(|_| WalletError::Msg("pubkey must be 83 bytes".into()))
    }

    pub fn secret_key_bytes(&self) -> Result<Vec<u8>, WalletError> {
        hex::decode(&self.secret_key_hex)
            .map_err(|e| WalletError::Msg(format!("bad secret key hex: {e}")))
    }

    /// Returns `true` if this key is an internal HD change address (odd derivation index `1, 3, 5, ...`).
    pub fn is_change(&self) -> bool {
        matches!(self.index, Some(i) if i % 2 == 1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TxDirection {
    Sent,
    Received,
    Mined,
}

/// Simple local transaction history record persisted inside the wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxHistoryEntry {
    pub txid_hex: String,
    pub direction: TxDirection,
    pub recipient_address: String,
    pub amount: u64,
    pub fee: u64,
    pub timestamp: u64,
    pub confirmed: bool,
    #[serde(default)]
    pub spent_outpoints: Vec<OutPoint>,
}

/// Summary returned by [`Wallet::rescan_utxos`] and [`Wallet::rescan_with_query`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RescanSummary {
    /// Number of additional HD addresses derived during the rescan.
    pub derived_keys: usize,
    /// Number of active UTXOs belonging to this wallet.
    pub matched_utxos: usize,
    /// Total balance (in grains) across all matched UTXOs.
    pub total_balance: u64,
    /// Highest HD derivation index observed with an active UTXO.
    pub highest_used_index: Option<u32>,
}

/// Breakdown of wallet balances across mature, immature, and pending-spent UTXOs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WalletBalance {
    /// Mature UTXOs available to spend right now (excludes `pending_spent`).
    pub spendable: u64,
    /// Immature coinbase UTXOs awaiting maturity confirmations.
    pub immature: u64,
    /// UTXOs locked by locally broadcast unconfirmed outgoing transactions.
    pub pending_outgoing: u64,
    /// Total number of active UTXOs owned by this wallet.
    pub utxo_count: usize,
}

/// Unified on-disk wallet file envelope supporting both plaintext and Argon2id + ChaCha20-Poly1305
/// passphrase-encrypted wallets.
#[derive(Debug, Serialize, Deserialize)]
struct WalletFileEnvelope {
    version: u32,
    encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_m_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_t_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_p_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    salt_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nonce_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ciphertext_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wallet: Option<Wallet>,
}

/// Deterministic HD + optionally encrypted SQIsign Round-3 Level 1 wallet.
///
/// A single 24-word BIP-39 mnemonic recovers every receiving (even HD indices `0, 2, 4, ...`)
/// and internal change (odd HD indices `1, 3, 5, ...`) address on `scruple-hd-v1`.
#[derive(Debug, Default, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Wallet {
    /// Hex-encoded 64-byte BIP-39 master seed (`None` only for legacy non-HD wallets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_seed_hex: Option<String>,
    /// High-water HD derivation index (`next_receive_index.max(next_change_index)`), retained for
    /// backward compatibility with older `wallet.json` files.
    #[serde(default)]
    #[zeroize(skip)]
    pub next_index: u32,
    /// Next even HD derivation index for external receiving addresses (`0, 2, 4, ...`).
    #[serde(default)]
    #[zeroize(skip)]
    pub next_receive_index: u32,
    /// Next odd HD derivation index for internal change addresses (`1, 3, 5, ...`).
    #[serde(default)]
    #[zeroize(skip)]
    pub next_change_index: u32,
    /// Derived (and any legacy) SQIsign Round-3 Level 1 keypairs.
    pub keys: Vec<KeyRecord>,
    /// OutPoints spent by locally broadcast transactions not yet confirmed in a block.
    /// Excluded from coin selection in `build_and_sign_tx` to prevent double-spends.
    #[serde(default)]
    #[zeroize(skip)]
    pub pending_spent: HashSet<OutPoint>,
    /// Local transaction history records.
    #[serde(default)]
    #[zeroize(skip)]
    pub tx_history: Vec<TxHistoryEntry>,
}

impl Wallet {
    /// Generate a brand-new HD wallet backed by a fresh 24-word BIP-39 mnemonic (256-bit entropy).
    ///
    /// Automatically derives receive address index `0` (leaving `next_receive_index = 2` and
    /// `next_change_index = 1`) so the wallet is immediately ready to receive or mine.
    /// Returns `(wallet, mnemonic_phrase)` — display `mnemonic_phrase` once to the user
    /// for offline paper backup.
    pub fn create_new() -> (Self, String) {
        let mut entropy = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *entropy);
        let mnemonic = Mnemonic::from_entropy(&*entropy).expect("32-byte entropy yields 24 words");
        let phrase = mnemonic.to_string();
        let seed = Zeroizing::new(mnemonic.to_seed(""));

        let mut wallet = Self {
            master_seed_hex: Some(hex::encode(&*seed)),
            next_index: 0,
            next_receive_index: 0,
            next_change_index: 1,
            keys: Vec::new(),
            pending_spent: HashSet::new(),
            tx_history: Vec::new(),
        };
        // Pre-derive index 0 so the first receive/mining address is ready immediately.
        wallet
            .try_next_receive_address()
            .expect("fresh HD wallet must derive index 0");
        (wallet, phrase)
    }

    /// Recover a deterministic HD wallet from a BIP-39 mnemonic phrase and pre-derive
    /// `gap_limit` initial receiving addresses (`0, 2, 4, ...`).
    ///
    /// Call [`Wallet::rescan_utxos`] or [`Wallet::rescan_with_query`] afterward to scan both
    /// even (receive) and odd (change) chains and automatically expand past `gap_limit`.
    pub fn from_mnemonic(phrase: &str, gap_limit: u32) -> Result<Self, WalletError> {
        let mnemonic = Mnemonic::parse_in(Language::English, phrase.trim())
            .map_err(|e| WalletError::InvalidMnemonic(e.to_string()))?;
        let seed = Zeroizing::new(mnemonic.to_seed(""));

        let mut wallet = Self {
            master_seed_hex: Some(hex::encode(&*seed)),
            next_index: 0,
            next_receive_index: 0,
            next_change_index: 1,
            keys: Vec::with_capacity((gap_limit as usize).min(1024)),
            pending_spent: HashSet::new(),
            tx_history: Vec::new(),
        };
        for _ in 0..gap_limit {
            wallet.try_next_receive_address()?;
        }
        Ok(wallet)
    }

    /// Returns `true` if this wallet is backed by a deterministic HD master seed.
    pub fn is_hd(&self) -> bool {
        self.master_seed_hex.is_some()
    }

    fn sync_next_index(&mut self) {
        self.next_index = self.next_receive_index.max(self.next_change_index);
    }

    fn decode_master_seed(&self) -> Result<Option<Zeroizing<[u8; 64]>>, WalletError> {
        let Some(hex_str) = &self.master_seed_hex else {
            return Ok(None);
        };
        let raw = Zeroizing::new(
            hex::decode(hex_str)
                .map_err(|e| WalletError::Msg(format!("invalid master_seed_hex: {e}")))?,
        );
        let arr: [u8; 64] = raw
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Msg("master_seed_hex must decode to 64 bytes".into()))?;
        Ok(Some(Zeroizing::new(arr)))
    }

    fn validate_and_normalize(&mut self) -> Result<(), WalletError> {
        let _ = self.decode_master_seed()?;
        // Verify every KeyRecord's pubkey (83 B), addr_hash commitment, and formatted xsl1: address.
        for (i, rec) in self.keys.iter().enumerate() {
            let pk = rec.pubkey_bytes().map_err(|e| {
                WalletError::Msg(format!("corrupt wallet key[{i}] pubkey: {e}"))
            })?;
            let addr_hash = rec.addr_hash().map_err(|e| {
                WalletError::Msg(format!("corrupt wallet key[{i}] addr_hash: {e}"))
            })?;
            let expected_hash = address_hash_from_pubkey(&pk);
            if addr_hash != expected_hash {
                return Err(WalletError::Msg(format!(
                    "corrupt wallet key[{i}]: addr_hash_hex does not match pubkey_hex"
                )));
            }
            let expected_addr = format_address(ADDR_VERSION_SQISIGN_L1, &addr_hash);
            if rec.address != expected_addr {
                return Err(WalletError::Msg(format!(
                    "corrupt wallet key[{i}]: address {:?} does not match derived address {:?}",
                    rec.address, expected_addr
                )));
            }
            let _ = rec.secret_key_bytes().map_err(|e| {
                WalletError::Msg(format!("corrupt wallet key[{i}] secret key: {e}"))
            })?;
        }
        if self.is_hd() {
            let max_even = self
                .keys
                .iter()
                .filter_map(|k| k.index)
                .filter(|i| i % 2 == 0)
                .max();
            let max_odd = self
                .keys
                .iter()
                .filter_map(|k| k.index)
                .filter(|i| i % 2 == 1)
                .max();

            // Legacy wallet migration: older wallet files lacked `next_receive_index` /
            // `next_change_index` (both default to 0). Initialize both safely above all existing
            // keys and `next_index` without colliding with any already-derived key.
            let legacy_missing = self.next_change_index == 0
                && (self.next_receive_index == 0 || !self.keys.is_empty());
            if legacy_missing {
                let min_even_from_keys = match max_even {
                    Some(m) => m
                        .checked_add(2)
                        .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?,
                    None => 0,
                };
                let min_even_from_next = if self.next_index % 2 == 0 {
                    self.next_index
                } else {
                    self.next_index
                        .checked_add(1)
                        .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?
                };
                self.next_receive_index = min_even_from_keys.max(min_even_from_next);

                let min_odd_from_keys = match max_odd {
                    Some(m) => m
                        .checked_add(2)
                        .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?,
                    None => 1,
                };
                let min_odd_from_next = if self.next_index % 2 == 1 {
                    self.next_index
                } else {
                    self.next_index
                        .checked_add(1)
                        .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?
                };
                self.next_change_index = min_odd_from_keys.max(min_odd_from_next);
            } else {
                // Enforce parity invariants (receive = even, change = odd).
                if self.next_receive_index % 2 != 0 {
                    self.next_receive_index = self
                        .next_receive_index
                        .checked_add(1)
                        .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?;
                }
                if self.next_change_index % 2 != 1 {
                    self.next_change_index = self
                        .next_change_index
                        .checked_add(1)
                        .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?;
                }
                if self.next_receive_index == 0 {
                    if let Some(m) = max_even {
                        self.next_receive_index = m
                            .checked_add(2)
                            .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?;
                    }
                }
            }
            self.sync_next_index();
        } else if let Some(max_idx) = self.keys.iter().filter_map(|k| k.index).max() {
            let min_next = max_idx
                .checked_add(1)
                .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?;
            if self.next_index < min_next {
                self.next_index = min_next;
            }
        }
        Ok(())
    }

    /// Deterministically derive the SQIsign keypair at HD `index` without mutating the wallet.
    pub fn derive_key_at(&self, index: u32) -> Result<KeyRecord, WalletError> {
        let seed = self
            .decode_master_seed()?
            .ok_or_else(|| WalletError::Msg("wallet has no HD master seed".into()))?;
        let child_seed = Zeroizing::new(derive_child_seed(&seed, index));
        let (pk, mut sk) = generate_keypair_from_seed(*child_seed);
        let hash = address_hash_from_pubkey(&pk);
        let rec = KeyRecord {
            index: Some(index),
            address: format_address(ADDR_VERSION_SQISIGN_L1, &hash),
            addr_hash_hex: hex::encode(hash),
            pubkey_hex: hex::encode(pk),
            secret_key_hex: hex::encode(&sk),
        };
        sk.zeroize();
        Ok(rec)
    }

    fn derive_or_get_hd_key(&mut self, index: u32) -> Result<KeyRecord, WalletError> {
        if let Some(existing) = self.keys.iter().find(|k| k.index == Some(index)) {
            return Ok(existing.clone());
        }
        let rec = self.derive_key_at(index)?;
        self.keys.push(rec.clone());
        Ok(rec)
    }

    fn generate_legacy_random_key(&mut self) -> KeyRecord {
        let (pk, mut sk) = generate_keypair();
        let hash = address_hash_from_pubkey(&pk);
        let rec = KeyRecord {
            index: None,
            address: format_address(ADDR_VERSION_SQISIGN_L1, &hash),
            addr_hash_hex: hex::encode(hash),
            pubkey_hex: hex::encode(pk),
            secret_key_hex: hex::encode(&sk),
        };
        sk.zeroize();
        self.keys.push(rec.clone());
        rec
    }

    /// Derive and store the next deterministic receiving address (even HD indices `0, 2, 4, ...`,
    /// incrementing `next_receive_index` by 2), or fall back to OS randomness for legacy non-HD
    /// wallets. Returns `Err` instead of panicking on `u32::MAX` overflow or corrupt master seed.
    pub fn try_next_receive_address(&mut self) -> Result<KeyRecord, WalletError> {
        if self.master_seed_hex.is_some() {
            let idx = self.next_receive_index;
            if idx % 2 != 0 {
                return Err(WalletError::Msg("HD receive index must be even".into()));
            }
            let next = idx
                .checked_add(2)
                .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?;
            let rec = self.derive_or_get_hd_key(idx)?;
            self.next_receive_index = next;
            self.sync_next_index();
            Ok(rec)
        } else {
            Ok(self.generate_legacy_random_key())
        }
    }

    /// Derive and store the next deterministic internal change address (odd HD indices
    /// `1, 3, 5, ...`, incrementing `next_change_index` by 2), or fall back to OS randomness
    /// for legacy non-HD wallets. Returns `Err` instead of panicking on `u32::MAX` overflow.
    pub fn try_next_change_address(&mut self) -> Result<KeyRecord, WalletError> {
        if self.master_seed_hex.is_some() {
            let idx = if self.next_change_index == 0 {
                1
            } else {
                self.next_change_index
            };
            if idx % 2 != 1 {
                return Err(WalletError::Msg("HD change index must be odd".into()));
            }
            let next = idx
                .checked_add(2)
                .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?;
            let rec = self.derive_or_get_hd_key(idx)?;
            self.next_change_index = next;
            self.sync_next_index();
            Ok(rec)
        } else {
            Ok(self.generate_legacy_random_key())
        }
    }

    /// Derive the next unused receiving address (even HD indices `0, 2, 4, ...`), automatically
    /// skipping any candidate address for which `is_used(&addr_hash)` returns `true` (capped at
    /// [`MAX_UNUSED_SKIP`] skipped addresses so an adversarial predicate cannot loop forever).
    ///
    /// Any skipped already-used HD keys are retained in `self.keys` so the wallet tracks funds
    /// received on another device sharing the same 24-word mnemonic. On cap exceeded or index
    /// overflow, wallet state is rolled back cleanly.
    pub fn try_next_unused_receive_address<F>(
        &mut self,
        mut is_used: F,
    ) -> Result<KeyRecord, WalletError>
    where
        F: FnMut(&Hash32) -> bool,
    {
        if !self.is_hd() {
            for _ in 0..=MAX_UNUSED_SKIP {
                let (pk, mut sk) = generate_keypair();
                let hash = address_hash_from_pubkey(&pk);
                let rec = KeyRecord {
                    index: None,
                    address: format_address(ADDR_VERSION_SQISIGN_L1, &hash),
                    addr_hash_hex: hex::encode(hash),
                    pubkey_hex: hex::encode(pk),
                    secret_key_hex: hex::encode(&sk),
                };
                sk.zeroize();
                if !is_used(&hash) {
                    self.keys.push(rec.clone());
                    return Ok(rec);
                }
            }
            return Err(WalletError::Msg(format!(
                "exceeded MAX_UNUSED_SKIP ({MAX_UNUSED_SKIP}) already-used addresses without finding an unused address"
            )));
        }

        let orig_recv = self.next_receive_index;
        let orig_next = self.next_index;
        let orig_keys_len = self.keys.len();

        for _ in 0..=MAX_UNUSED_SKIP {
            let rec = match self.try_next_receive_address() {
                Ok(r) => r,
                Err(e) => {
                    self.next_receive_index = orig_recv;
                    self.next_index = orig_next;
                    self.keys.truncate(orig_keys_len);
                    return Err(e);
                }
            };
            let hash = match rec.addr_hash() {
                Ok(h) => h,
                Err(e) => {
                    self.next_receive_index = orig_recv;
                    self.next_index = orig_next;
                    self.keys.truncate(orig_keys_len);
                    return Err(e);
                }
            };
            if !is_used(&hash) {
                return Ok(rec);
            }
        }

        self.next_receive_index = orig_recv;
        self.next_index = orig_next;
        self.keys.truncate(orig_keys_len);
        Err(WalletError::Msg(format!(
            "exceeded MAX_UNUSED_SKIP ({MAX_UNUSED_SKIP}) already-used HD receive addresses without finding an unused address"
        )))
    }

    /// Derive the next unused internal change address (odd HD indices `1, 3, 5, ...`),
    /// automatically skipping any candidate address for which `is_used(&addr_hash)` returns `true`
    /// (capped at [`MAX_UNUSED_SKIP`] skipped addresses).
    ///
    /// Any skipped already-used HD keys are retained in `self.keys` so this wallet tracks change
    /// UTXOs created by another device sharing the same 24-word mnemonic. On cap exceeded or index
    /// overflow, wallet state is rolled back cleanly.
    pub fn try_next_unused_change_address<F>(
        &mut self,
        mut is_used: F,
    ) -> Result<KeyRecord, WalletError>
    where
        F: FnMut(&Hash32) -> bool,
    {
        if !self.is_hd() {
            for _ in 0..=MAX_UNUSED_SKIP {
                let (pk, mut sk) = generate_keypair();
                let hash = address_hash_from_pubkey(&pk);
                let rec = KeyRecord {
                    index: None,
                    address: format_address(ADDR_VERSION_SQISIGN_L1, &hash),
                    addr_hash_hex: hex::encode(hash),
                    pubkey_hex: hex::encode(pk),
                    secret_key_hex: hex::encode(&sk),
                };
                sk.zeroize();
                if !is_used(&hash) {
                    self.keys.push(rec.clone());
                    return Ok(rec);
                }
            }
            return Err(WalletError::Msg(format!(
                "exceeded MAX_UNUSED_SKIP ({MAX_UNUSED_SKIP}) already-used addresses without finding an unused address"
            )));
        }

        let orig_chg = self.next_change_index;
        let orig_next = self.next_index;
        let orig_keys_len = self.keys.len();

        for _ in 0..=MAX_UNUSED_SKIP {
            let rec = match self.try_next_change_address() {
                Ok(r) => r,
                Err(e) => {
                    self.next_change_index = orig_chg;
                    self.next_index = orig_next;
                    self.keys.truncate(orig_keys_len);
                    return Err(e);
                }
            };
            let hash = match rec.addr_hash() {
                Ok(h) => h,
                Err(e) => {
                    self.next_change_index = orig_chg;
                    self.next_index = orig_next;
                    self.keys.truncate(orig_keys_len);
                    return Err(e);
                }
            };
            if !is_used(&hash) {
                return Ok(rec);
            }
        }

        self.next_change_index = orig_chg;
        self.next_index = orig_next;
        self.keys.truncate(orig_keys_len);
        Err(WalletError::Msg(format!(
            "exceeded MAX_UNUSED_SKIP ({MAX_UNUSED_SKIP}) already-used HD change addresses without finding an unused address"
        )))
    }

    /// Fallible version of [`Wallet::next_address`]: delegates to [`Wallet::try_next_receive_address`],
    /// deriving the next even HD receiving address (`0, 2, 4, ...`).
    pub fn try_next_address(&mut self) -> Result<KeyRecord, WalletError> {
        self.try_next_receive_address()
    }

    /// Derive the next unused receiving address (delegates to [`Wallet::try_next_unused_receive_address`]),
    /// skipping any already-used HD indices up to [`MAX_UNUSED_SKIP`].
    pub fn try_next_unused_address<F>(&mut self, is_used: F) -> Result<KeyRecord, WalletError>
    where
        F: FnMut(&Hash32) -> bool,
    {
        self.try_next_unused_receive_address(is_used)
    }

    /// Derive and store the next deterministic SQIsign Round-3 Level 1 receiving address
    /// (even HD indices `0, 2, 4, ...`), or fall back to OS randomness for legacy non-HD wallets.
    ///
    /// Prefer [`Wallet::try_next_address`] / [`Wallet::try_next_receive_address`] in fallible
    /// contexts to handle `u32::MAX` overflow without panicking.
    pub fn next_address(&mut self) -> KeyRecord {
        self.try_next_address()
            .expect("validated HD master seed must derive key without index overflow")
    }

    /// Alias for [`Wallet::next_address`] retained for backward compatibility.
    /// Deterministically derives the next even HD receiving address whenever the wallet has a master seed.
    pub fn new_address(&mut self) -> KeyRecord {
        self.next_address()
    }

    /// Expand derived HD addresses across both even (receive: `0, 2, 4, ...`) and odd (change:
    /// `1, 3, 5, ...`) chains until BOTH have at least `gap_limit` consecutive unused addresses,
    /// automatically discovering all past receive and change UTXOs after mnemonic recovery.
    ///
    /// Sets `next_receive_index = highest_used_even + 2` (or `2` if only `0` / none used) and
    /// `next_change_index = highest_used_odd + 2` (or `1` if none used), and reconciles
    /// `pending_spent` and `tx_history` against `utxos`.
    pub fn rescan_utxos(
        &mut self,
        utxos: &HashMap<OutPoint, Utxo>,
        gap_limit: u32,
    ) -> Result<RescanSummary, WalletError> {
        let mut by_addr: HashMap<Hash32, Vec<(OutPoint, Utxo)>> = HashMap::new();
        for (op, u) in utxos {
            by_addr
                .entry(u.output.addr_hash)
                .or_default()
                .push((*op, u.clone()));
        }
        let summary = self.rescan_with_query(gap_limit, |batch| {
            let mut out = Vec::new();
            for h in batch {
                if let Some(list) = by_addr.get(h) {
                    out.extend(list.iter().cloned());
                }
            }
            Ok(out)
        })?;
        self.reconcile_with_utxos(utxos);
        Ok(summary)
    }

    /// Batch-query variant of [`Wallet::rescan_utxos`] for RPC clients that query a remote node
    /// for UTXOs belonging to specific address hashes rather than holding the full UTXO set.
    ///
    /// Scans indices `0, 1, 2, 3, ...` across both even (receive) and odd (change) chains until
    /// BOTH `consecutive_unused_even >= gap_limit` AND `consecutive_unused_odd >= gap_limit`.
    pub fn rescan_with_query<F>(
        &mut self,
        gap_limit: u32,
        mut query_batch: F,
    ) -> Result<RescanSummary, WalletError>
    where
        F: FnMut(&[Hash32]) -> Result<Vec<(OutPoint, Utxo)>, WalletError>,
    {
        let mut all_found: HashMap<OutPoint, Utxo> = HashMap::new();
        let mut derived_keys: usize = 0;
        let mut highest_used_index: Option<u32> = None;

        // First query all existing keys in one batch.
        let existing_hashes = self.address_hashes()?;
        if !existing_hashes.is_empty() {
            for (op, u) in query_batch(&existing_hashes)? {
                all_found.insert(op, u);
            }
        }

        if self.is_hd() {
            let mut used_hashes: HashSet<Hash32> =
                all_found.values().map(|u| u.output.addr_hash).collect();

            let mut existing_by_idx: HashMap<u32, Hash32> = HashMap::new();
            for k in &self.keys {
                if let Some(idx) = k.index {
                    existing_by_idx.insert(idx, k.addr_hash()?);
                }
            }

            let max_existing_even = existing_by_idx
                .keys()
                .copied()
                .filter(|i| i % 2 == 0)
                .max();
            let max_existing_odd = existing_by_idx
                .keys()
                .copied()
                .filter(|i| i % 2 == 1)
                .max();

            let mut cur_even: u32 = 0;
            let mut cur_odd: u32 = 1;
            let mut consecutive_unused_even: u32 = 0;
            let mut consecutive_unused_odd: u32 = 0;
            let mut highest_used_even: Option<u32> = None;
            let mut highest_used_odd: Option<u32> = None;

            // Walk any contiguous already-derived prefix on both chains (already queried above).
            while let Some(&hash) = existing_by_idx.get(&cur_even) {
                if used_hashes.contains(&hash) {
                    consecutive_unused_even = 0;
                    highest_used_even = Some(cur_even);
                } else {
                    consecutive_unused_even = consecutive_unused_even.saturating_add(1);
                }
                cur_even = cur_even
                    .checked_add(2)
                    .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?;
            }
            while let Some(&hash) = existing_by_idx.get(&cur_odd) {
                if used_hashes.contains(&hash) {
                    consecutive_unused_odd = 0;
                    highest_used_odd = Some(cur_odd);
                } else {
                    consecutive_unused_odd = consecutive_unused_odd.saturating_add(1);
                }
                cur_odd = cur_odd
                    .checked_add(2)
                    .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?;
            }

            // Expand both chains in batches until BOTH have `gap_limit` consecutive unused
            // addresses and we have scanned past any pre-existing sparse HD keys.
            while consecutive_unused_even < gap_limit
                || consecutive_unused_odd < gap_limit
                || max_existing_even.is_some_and(|m| cur_even <= m)
                || max_existing_odd.is_some_and(|m| cur_odd <= m)
            {
                let need_even = if consecutive_unused_even < gap_limit {
                    (gap_limit - consecutive_unused_even) as usize
                } else if let Some(m) = max_existing_even {
                    if cur_even <= m {
                        ((m - cur_even) / 2 + 1) as usize
                    } else {
                        0
                    }
                } else {
                    0
                };
                let need_odd = if consecutive_unused_odd < gap_limit {
                    (gap_limit - consecutive_unused_odd) as usize
                } else if let Some(m) = max_existing_odd {
                    if cur_odd <= m {
                        ((m - cur_odd) / 2 + 1) as usize
                    } else {
                        0
                    }
                } else {
                    0
                };

                let mut even_batch: Vec<(u32, Hash32)> = Vec::with_capacity(need_even.min(1024));
                let mut odd_batch: Vec<(u32, Hash32)> = Vec::with_capacity(need_odd.min(1024));
                let mut query_hashes: Vec<Hash32> =
                    Vec::with_capacity((need_even + need_odd).min(2048));

                for _ in 0..need_even {
                    let hash = if let Some(&existing_hash) = existing_by_idx.get(&cur_even) {
                        existing_hash
                    } else {
                        let rec = self.derive_key_at(cur_even)?;
                        let h = rec.addr_hash()?;
                        self.keys.push(rec);
                        existing_by_idx.insert(cur_even, h);
                        derived_keys += 1;
                        query_hashes.push(h);
                        h
                    };
                    even_batch.push((cur_even, hash));
                    cur_even = cur_even
                        .checked_add(2)
                        .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?;
                }

                for _ in 0..need_odd {
                    let hash = if let Some(&existing_hash) = existing_by_idx.get(&cur_odd) {
                        existing_hash
                    } else {
                        let rec = self.derive_key_at(cur_odd)?;
                        let h = rec.addr_hash()?;
                        self.keys.push(rec);
                        existing_by_idx.insert(cur_odd, h);
                        derived_keys += 1;
                        query_hashes.push(h);
                        h
                    };
                    odd_batch.push((cur_odd, hash));
                    cur_odd = cur_odd
                        .checked_add(2)
                        .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?;
                }

                if !query_hashes.is_empty() {
                    for (op, u) in query_batch(&query_hashes)? {
                        used_hashes.insert(u.output.addr_hash);
                        all_found.insert(op, u);
                    }
                }

                for (idx, hash) in even_batch {
                    if used_hashes.contains(&hash) {
                        consecutive_unused_even = 0;
                        highest_used_even = Some(idx);
                    } else {
                        consecutive_unused_even = consecutive_unused_even.saturating_add(1);
                    }
                }
                for (idx, hash) in odd_batch {
                    if used_hashes.contains(&hash) {
                        consecutive_unused_odd = 0;
                        highest_used_odd = Some(idx);
                    } else {
                        consecutive_unused_odd = consecutive_unused_odd.saturating_add(1);
                    }
                }
            }

            // Keep HD keys sorted cleanly by derivation index (index 0 stays at keys[0]).
            self.keys.sort_by_key(|k| (k.index.is_none(), k.index));

            self.next_receive_index = match highest_used_even {
                Some(h) => h
                    .checked_add(2)
                    .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?,
                None => {
                    if existing_by_idx.contains_key(&0) {
                        2
                    } else {
                        0
                    }
                }
            };
            self.next_change_index = match highest_used_odd {
                Some(h) => h
                    .checked_add(2)
                    .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?,
                None => 1,
            };
            self.sync_next_index();

            highest_used_index = match (highest_used_even, highest_used_odd) {
                (Some(e), Some(o)) => Some(e.max(o)),
                (Some(e), None) => Some(e),
                (None, Some(o)) => Some(o),
                (None, None) => None,
            };
        }

        let live_outpoints: HashSet<OutPoint> = all_found.keys().copied().collect();
        self.reconcile_with_owned_outpoints(&live_outpoints);

        let total_balance = all_found
            .values()
            .fold(0u64, |acc, u| acc.saturating_add(u.output.amount));

        Ok(RescanSummary {
            derived_keys,
            matched_utxos: all_found.len(),
            total_balance,
            highest_used_index,
        })
    }

    /// Inspect a wallet file on disk without needing a passphrase to check if it is encrypted.
    pub fn is_encrypted_file(path: &Path) -> Result<bool, WalletError> {
        let data = fs::read_to_string(path)?;
        let val: serde_json::Value = serde_json::from_str(&data)?;
        Ok(val
            .get("encrypted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    }

    /// Load an unencrypted wallet from `path`, or return an empty default wallet if `path`
    /// does not exist. Returns [`WalletError::EncryptedWalletRequiresPassphrase`] if the file
    /// on disk is passphrase-encrypted.
    ///
    /// Supports both the unified envelope format (`"encrypted": false`) and legacy raw JSON files.
    pub fn load_or_create(path: &Path) -> Result<Self, WalletError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::load(path, None)
    }

    /// Unified wallet loader: handles encrypted envelopes (when `passphrase` is `Some`),
    /// unencrypted envelopes (`"encrypted": false`), and legacy raw JSON wallet files.
    pub fn load(path: &Path, passphrase: Option<&str>) -> Result<Self, WalletError> {
        #[derive(Deserialize)]
        struct EnvelopeProbe {
            encrypted: Option<serde_json::Value>,
        }

        let data = Zeroizing::new(fs::read_to_string(path)?);
        let probe: EnvelopeProbe = serde_json::from_str(&data)?;

        if probe.encrypted.is_some() {
            let env: WalletFileEnvelope = serde_json::from_str(&data)?;
            if env.encrypted {
                let pass = passphrase.ok_or(WalletError::EncryptedWalletRequiresPassphrase)?;
                return Self::decrypt_envelope(&env, pass);
            }
            if env.version != WALLET_FORMAT_VERSION {
                return Err(WalletError::Msg(format!(
                    "unsupported wallet format version {}",
                    env.version
                )));
            }
            let mut wallet = env
                .wallet
                .ok_or_else(|| WalletError::Msg("unencrypted wallet envelope missing payload".into()))?;
            wallet.validate_and_normalize()?;
            return Ok(wallet);
        }

        // Backward compatibility: legacy unencrypted wallet JSON with top-level `keys`.
        let mut wallet: Wallet = serde_json::from_str(&data)?;
        wallet.validate_and_normalize()?;
        Ok(wallet)
    }

    /// Save wallet unencrypted in the unified JSON envelope (`"encrypted": false`) using an
    /// atomic write with Unix `0600` permissions.
    pub fn save(&self, path: &Path) -> Result<(), WalletError> {
        let env = WalletFileEnvelope {
            version: WALLET_FORMAT_VERSION,
            encrypted: false,
            kdf: None,
            kdf_m_cost: None,
            kdf_t_cost: None,
            kdf_p_cost: None,
            salt_hex: None,
            nonce_hex: None,
            ciphertext_hex: None,
            wallet: Some(self.clone()),
        };
        let json = Zeroizing::new(serde_json::to_vec_pretty(&env)?);
        write_file_atomic_0600(path, &json)
    }

    /// Encrypt and save the wallet at rest using Argon2id KDF + ChaCha20-Poly1305 AEAD.
    ///
    /// Uses a fresh random 16-byte salt and 12-byte nonce on every save, binds header/KDF
    /// parameters as AAD, zeroizes intermediate key material and plaintext JSON, and writes
    /// atomically with Unix `0600` permissions.
    pub fn save_encrypted(&self, path: &Path, passphrase: &str) -> Result<(), WalletError> {
        if passphrase.is_empty() {
            return Err(WalletError::EncryptionFailed(
                "passphrase cannot be empty".into(),
            ));
        }

        let mut salt = [0u8; SALT_LEN];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);

        let derived_key = derive_argon2id_key(
            passphrase.as_bytes(),
            &salt,
            ARGON2_M_COST,
            ARGON2_T_COST,
            ARGON2_P_COST,
        )?;

        let salt_hex = hex::encode(salt);
        let nonce_hex = hex::encode(nonce_bytes);
        let aad = build_envelope_aad(
            WALLET_FORMAT_VERSION,
            ARGON2_M_COST,
            ARGON2_T_COST,
            ARGON2_P_COST,
            &salt_hex,
        );

        let plaintext = Zeroizing::new(serde_json::to_vec(self)?);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*derived_key));
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| WalletError::EncryptionFailed("ChaCha20-Poly1305 encryption failed".into()))?;

        let env = WalletFileEnvelope {
            version: WALLET_FORMAT_VERSION,
            encrypted: true,
            kdf: Some("argon2id".to_string()),
            kdf_m_cost: Some(ARGON2_M_COST),
            kdf_t_cost: Some(ARGON2_T_COST),
            kdf_p_cost: Some(ARGON2_P_COST),
            salt_hex: Some(salt_hex),
            nonce_hex: Some(nonce_hex),
            ciphertext_hex: Some(hex::encode(ciphertext)),
            wallet: None,
        };
        let json = serde_json::to_vec_pretty(&env)?;
        write_file_atomic_0600(path, &json)
    }

    /// Load and decrypt an Argon2id + ChaCha20-Poly1305 encrypted wallet file.
    ///
    /// Rejects wrong passphrases, tampered ciphertext, and tampered KDF metadata with
    /// [`WalletError::DecryptionFailed`].
    pub fn load_encrypted(path: &Path, passphrase: &str) -> Result<Self, WalletError> {
        let data = fs::read_to_string(path)?;
        let env: WalletFileEnvelope = serde_json::from_str(&data)?;
        if !env.encrypted {
            return Err(WalletError::Msg("wallet file is not encrypted".into()));
        }
        Self::decrypt_envelope(&env, passphrase)
    }

    /// Convenience saver that encrypts when `passphrase` is `Some` or saves plaintext when `None`.
    pub fn save_with_passphrase(
        &self,
        path: &Path,
        passphrase: Option<&str>,
    ) -> Result<(), WalletError> {
        match passphrase {
            Some(pass) => self.save_encrypted(path, pass),
            None => self.save(path),
        }
    }

    fn decrypt_envelope(env: &WalletFileEnvelope, passphrase: &str) -> Result<Self, WalletError> {
        if env.version != WALLET_FORMAT_VERSION {
            return Err(WalletError::Msg(format!(
                "unsupported wallet format version {}",
                env.version
            )));
        }
        if env.kdf.as_deref() != Some("argon2id") {
            return Err(WalletError::DecryptionFailed);
        }
        let m_cost = env.kdf_m_cost.ok_or(WalletError::DecryptionFailed)?;
        let t_cost = env.kdf_t_cost.ok_or(WalletError::DecryptionFailed)?;
        let p_cost = env.kdf_p_cost.ok_or(WalletError::DecryptionFailed)?;
        if m_cost == 0
            || m_cost > MAX_ARGON2_M_COST
            || t_cost == 0
            || t_cost > MAX_ARGON2_T_COST
            || p_cost == 0
            || p_cost > MAX_ARGON2_P_COST
        {
            return Err(WalletError::DecryptionFailed);
        }

        let salt_hex = env.salt_hex.as_deref().ok_or(WalletError::DecryptionFailed)?;
        let nonce_hex = env.nonce_hex.as_deref().ok_or(WalletError::DecryptionFailed)?;
        let ciphertext_hex = env
            .ciphertext_hex
            .as_deref()
            .ok_or(WalletError::DecryptionFailed)?;

        let salt: [u8; SALT_LEN] = hex::decode(salt_hex)
            .map_err(|_| WalletError::DecryptionFailed)?
            .try_into()
            .map_err(|_| WalletError::DecryptionFailed)?;
        let nonce_bytes: [u8; NONCE_LEN] = hex::decode(nonce_hex)
            .map_err(|_| WalletError::DecryptionFailed)?
            .try_into()
            .map_err(|_| WalletError::DecryptionFailed)?;
        let ciphertext = hex::decode(ciphertext_hex).map_err(|_| WalletError::DecryptionFailed)?;

        let derived_key =
            derive_argon2id_key(passphrase.as_bytes(), &salt, m_cost, t_cost, p_cost)
                .map_err(|_| WalletError::DecryptionFailed)?;

        let aad = build_envelope_aad(env.version, m_cost, t_cost, p_cost, salt_hex);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*derived_key));
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: ciphertext.as_slice(),
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| WalletError::DecryptionFailed)?,
        );

        let mut wallet: Wallet =
            serde_json::from_slice(&plaintext).map_err(|_| WalletError::DecryptionFailed)?;
        wallet.validate_and_normalize()?;
        Ok(wallet)
    }

    pub fn address_hashes(&self) -> Result<Vec<Hash32>, WalletError> {
        self.keys.iter().map(KeyRecord::addr_hash).collect()
    }

    /// Record a locally broadcast outgoing transaction to a v1 address so its spent UTXOs are locked in
    /// `pending_spent` (preventing accidental double-spends during the 5-minute block interval)
    /// and logged in `tx_history`. Idempotent by `txid`.
    pub fn record_pending_tx(
        &mut self,
        tx: &Transaction,
        recipient_hash: Hash32,
        amount: u64,
        fee: u64,
    ) {
        self.record_pending_tx_to(tx, ADDR_VERSION_SQISIGN_L1, recipient_hash, amount, fee);
    }

    /// Version-aware variant of [`Wallet::record_pending_tx`] supporting both `xsl1:` and `xsl2:` recipients.
    pub fn record_pending_tx_to(
        &mut self,
        tx: &Transaction,
        recipient_version: u8,
        recipient_hash: Hash32,
        amount: u64,
        fee: u64,
    ) {
        for op in &tx.inputs {
            self.pending_spent.insert(*op);
        }
        let txid_hex = hex::encode(tx.txid());
        if self.tx_history.iter().any(|e| e.txid_hex == txid_hex) {
            return;
        }
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.tx_history.push(TxHistoryEntry {
            txid_hex,
            direction: TxDirection::Sent,
            recipient_address: format_address(recipient_version, &recipient_hash),
            amount,
            fee,
            timestamp,
            confirmed: false,
            spent_outpoints: tx.inputs.clone(),
        });
    }

    /// Reconcile `pending_spent` and `tx_history` against the active chain UTXO set.
    ///
    /// Any `OutPoint` no longer present in `utxos` has been spent on-chain and is released from
    /// `pending_spent`; any pending `TxHistoryEntry` whose `spent_outpoints` are all gone from
    /// `utxos` is marked `confirmed = true`.
    pub fn reconcile_with_utxos(&mut self, utxos: &HashMap<OutPoint, Utxo>) {
        self.pending_spent.retain(|op| utxos.contains_key(op));
        for entry in &mut self.tx_history {
            if !entry.confirmed && !entry.spent_outpoints.is_empty() {
                if entry
                    .spent_outpoints
                    .iter()
                    .all(|op| !utxos.contains_key(op))
                {
                    entry.confirmed = true;
                }
            }
        }
    }

    /// Reconcile `pending_spent` and `tx_history` using only the set of currently live
    /// `OutPoint`s owned by this wallet (handy for RPC-based CLI clients).
    pub fn reconcile_with_owned_outpoints(&mut self, live_outpoints: &HashSet<OutPoint>) {
        self.pending_spent.retain(|op| live_outpoints.contains(op));
        for entry in &mut self.tx_history {
            if !entry.confirmed && !entry.spent_outpoints.is_empty() {
                if entry
                    .spent_outpoints
                    .iter()
                    .all(|op| !live_outpoints.contains(op))
                {
                    entry.confirmed = true;
                }
            }
        }
    }

    /// Clear all pending outgoing spend locks (escape hatch if a broadcast tx was dropped
    /// from the network mempool before confirmation).
    pub fn clear_pending_spent(&mut self) {
        self.pending_spent.clear();
    }

    /// Compute mature spendable (excluding `pending_spent`), immature coinbase, and pending
    /// outgoing balances against `utxos`.
    pub fn available_balance(
        &self,
        utxos: &HashMap<OutPoint, Utxo>,
        current_height: u64,
        coinbase_maturity: u64,
    ) -> Result<WalletBalance, WalletError> {
        let owned_hashes: HashSet<Hash32> = self.address_hashes()?.into_iter().collect();
        let next_h = current_height.saturating_add(1);
        let mut bal = WalletBalance::default();
        for (op, u) in utxos {
            if owned_hashes.contains(&u.output.addr_hash) {
                bal.utxo_count += 1;
                if self.pending_spent.contains(op) {
                    bal.pending_outgoing = bal.pending_outgoing.saturating_add(u.output.amount);
                } else if !u.is_coinbase || next_h >= op.height.saturating_add(coinbase_maturity) {
                    bal.spendable = bal.spendable.saturating_add(u.output.amount);
                } else {
                    bal.immature = bal.immature.saturating_add(u.output.amount);
                }
            }
        }
        Ok(bal)
    }

    /// Build and sign a canonically sorted, privacy-preserving spend transaction paying a v1 address.
    ///
    /// - Automatically excludes any `OutPoint` currently tracked in `pending_spent` so unconfirmed
    ///   UTXOs are never accidentally double-spent.
    /// - Automatically derives a fresh deterministic change address via `next_address()` whenever
    ///   `change >= DUST_FLOOR`.
    pub fn build_and_sign_tx(
        &mut self,
        spendable: &[(OutPoint, Utxo)],
        recipient_hash: Hash32,
        amount: u64,
        fee: u64,
    ) -> Result<Transaction, WalletError> {
        self.build_and_sign_tx_to(
            spendable,
            ADDR_VERSION_SQISIGN_L1,
            recipient_hash,
            amount,
            fee,
        )
    }

    /// Build and sign a canonically sorted spend transaction from this v1 wallet to any supported
    /// recipient address version (`xsl1:` single-sig or `xsl2:` M-of-N multisig).
    ///
    /// Routes change `>= DUST_FLOOR` to the next odd HD change address (`1, 3, 5, ...`).
    pub fn build_and_sign_tx_to(
        &mut self,
        spendable: &[(OutPoint, Utxo)],
        recipient_version: u8,
        recipient_hash: Hash32,
        amount: u64,
        fee: u64,
    ) -> Result<Transaction, WalletError> {
        self.build_and_sign_tx_checked(
            spendable,
            recipient_version,
            recipient_hash,
            amount,
            fee,
            |_| false,
        )
    }

    /// Build and sign a canonically sorted spend transaction from this v1 wallet to any supported
    /// recipient address version (`xsl1:` or `xsl2:`), automatically skipping any candidate odd
    /// HD change address for which `is_used_addr(&addr_hash)` returns `true` (capped at
    /// [`MAX_UNUSED_SKIP`]).
    pub fn build_and_sign_tx_checked<F>(
        &mut self,
        spendable: &[(OutPoint, Utxo)],
        recipient_version: u8,
        recipient_hash: Hash32,
        amount: u64,
        fee: u64,
        is_used_addr: F,
    ) -> Result<Transaction, WalletError>
    where
        F: FnMut(&Hash32) -> bool,
    {
        if !is_supported_addr_version(recipient_version) {
            return Err(WalletError::Msg(format!(
                "unsupported recipient address version {recipient_version}"
            )));
        }
        if amount < DUST_FLOOR {
            return Err(WalletError::Msg(format!(
                "send amount {amount} is below dust floor {DUST_FLOOR}"
            )));
        }
        let target_total = amount
            .checked_add(fee)
            .ok_or_else(|| WalletError::Msg("amount + fee overflow".into()))?;

        // Build lookup from addr_hash -> KeyRecord.
        let mut key_map: HashMap<Hash32, KeyRecord> = HashMap::new();
        for k in &self.keys {
            key_map.insert(k.addr_hash()?, k.clone());
        }

        // Deduplicate spendable UTXOs by OutPoint, filter to owned valid v1 outputs,
        // and exclude any already locked in `pending_spent`.
        let mut pending_locked_total: u64 = 0;
        let mut seen_ops: HashSet<OutPoint> = HashSet::new();
        let mut owned: Vec<(OutPoint, Utxo)> = Vec::new();
        for (op, u) in spendable {
            if !seen_ops.insert(*op) {
                continue;
            }
            if u.output.addr_version != ADDR_VERSION_SQISIGN_L1 || u.output.amount == 0 {
                continue;
            }
            if key_map.contains_key(&u.output.addr_hash) {
                if self.pending_spent.contains(op) {
                    pending_locked_total = pending_locked_total.saturating_add(u.output.amount);
                } else {
                    owned.push((*op, u.clone()));
                }
            }
        }
        // Largest-first selection minimizes input count (tie-broken by OutPoint ascending).
        owned.sort_by(|(op_a, ua), (op_b, ub)| {
            ub.output
                .amount
                .cmp(&ua.output.amount)
                .then_with(|| op_a.cmp(op_b))
        });

        let mut selected: Vec<(OutPoint, Utxo)> = Vec::new();
        let mut total_in: u64 = 0;
        for item in owned {
            total_in = total_in
                .checked_add(item.1.output.amount)
                .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
            selected.push(item);
            if total_in >= target_total {
                break;
            }
        }
        if total_in < target_total {
            if pending_locked_total > 0 {
                return Err(WalletError::Msg(format!(
                    "insufficient spendable funds: have {total_in}, need {target_total} ({pending_locked_total} grains locked in pending outgoing txs)"
                )));
            }
            return Err(WalletError::Msg(format!(
                "insufficient mature funds: have {total_in}, need {target_total}"
            )));
        }
        if selected.len() > MAX_TX_IO {
            return Err(WalletError::Msg(format!(
                "transaction requires {} inputs, exceeding MAX_TX_IO ({MAX_TX_IO})",
                selected.len()
            )));
        }

        // Canonical ascending sort of inputs (required by consensus).
        selected.sort_by_key(|(op, _)| *op);
        let inputs: Vec<OutPoint> = selected.iter().map(|(op, _)| *op).collect();
        let spent_utxos: Vec<Utxo> = selected.iter().map(|(_, u)| u.clone()).collect();

        // Deduplicate required signers and enforce MAX_TX_SIZE BEFORE deriving a new
        // change address or running expensive SQIsign signing.
        let mut unique_signers: BTreeMap<Hash32, KeyRecord> = BTreeMap::new();
        for u in &spent_utxos {
            let rec = key_map
                .get(&u.output.addr_hash)
                .ok_or_else(|| WalletError::Msg("missing key for selected UTXO".into()))?;
            unique_signers.insert(u.output.addr_hash, rec.clone());
        }

        let change = total_in - target_total;
        let mut preview_outputs = vec![Output::new(recipient_version, recipient_hash, amount)];
        if change >= DUST_FLOOR {
            preview_outputs.push(Output::new_v1([0u8; 32], change));
        }
        preview_outputs.sort();
        let preview_tx = Transaction {
            coinbase_height: None,
            inputs: inputs.clone(),
            outputs: preview_outputs,
            auth: Vec::new(),
        };
        let mut size_enc = Encoder::with_capacity(256);
        preview_tx.encode_body(&mut size_enc);
        size_enc.write_varint(unique_signers.len() as u64);
        let exact_tx_size =
            size_enc.as_slice().len() + unique_signers.len() * MIN_TX_AUTH_BYTES;
        if exact_tx_size > MAX_TX_SIZE {
            return Err(WalletError::Msg(format!(
                "transaction size {exact_tx_size} bytes exceeds MAX_TX_SIZE ({MAX_TX_SIZE})"
            )));
        }

        // Build outputs; derive a fresh unused odd HD change address if change >= DUST_FLOOR (otherwise donate to fee).
        let mut outputs = vec![Output::new(recipient_version, recipient_hash, amount)];
        if change >= DUST_FLOOR {
            let change_rec = self.try_next_unused_change_address(is_used_addr)?;
            outputs.push(Output::new_v1(change_rec.addr_hash()?, change));
        }
        // Canonical sort of outputs (prevents change-position wallet fingerprinting).
        outputs.sort();

        // Build unsigned transaction to compute reorg-safe sighash.
        let mut tx = Transaction {
            coinbase_height: None,
            inputs,
            outputs,
            auth: Vec::new(),
        };
        let sighash = tx.sighash(&spent_utxos);

        let mut auth = Vec::with_capacity(unique_signers.len());
        for (_addr_hash, rec) in unique_signers {
            let pubkey = rec.pubkey_bytes()?;
            let sk = Zeroizing::new(rec.secret_key_bytes()?);
            let sig = sign_message(&sk, &sighash)?;
            auth.push(TxAuth::single_sig(pubkey, sig));
        }
        tx.auth = auth;

        Ok(tx)
    }
}

// ===========================================================================
// Native M-of-N SQIsign Multisig (`xsl2:`) & Offline JSON Cosigning
// ===========================================================================

/// Canonical M-of-N SQIsign Round-3 Level 1 multisig descriptor.
///
/// Public keys are always sorted strictly ascending so every cosigner derives the exact
/// same `xsl2:<64-hex>` address regardless of argument order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigDescriptor {
    pub threshold: u8,
    pub pubkeys: Vec<[u8; PK_LEN]>,
}

#[derive(Serialize, Deserialize)]
struct MultisigDescriptorSerde {
    threshold: u8,
    pubkeys: Vec<String>,
}

impl Serialize for MultisigDescriptor {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let proxy = MultisigDescriptorSerde {
            threshold: self.threshold,
            pubkeys: self.pubkeys.iter().map(hex::encode).collect(),
        };
        proxy.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for MultisigDescriptor {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let proxy = MultisigDescriptorSerde::deserialize(deserializer)?;
        let mut pubkeys = Vec::with_capacity(proxy.pubkeys.len());
        for hex_pk in proxy.pubkeys {
            let raw = hex::decode(&hex_pk).map_err(serde::de::Error::custom)?;
            let pk: [u8; PK_LEN] = raw.try_into().map_err(|_| {
                serde::de::Error::custom(format!("multisig pubkey must be {PK_LEN} bytes"))
            })?;
            pubkeys.push(pk);
        }
        Ok(Self {
            threshold: proxy.threshold,
            pubkeys,
        })
    }
}

impl MultisigDescriptor {
    /// Create a canonical `MultisigDescriptor`, sorting `pubkeys` ascending and rejecting
    /// duplicate keys, `threshold == 0`, `threshold > N`, or `N > MAX_MULTISIG_KEYS`.
    pub fn new(threshold: u8, mut pubkeys: Vec<[u8; PK_LEN]>) -> Result<Self, WalletError> {
        pubkeys.sort();
        let desc = Self { threshold, pubkeys };
        desc.validate()?;
        Ok(desc)
    }

    /// Parse `threshold` and hex-encoded 83-byte public keys into a canonical `MultisigDescriptor`.
    pub fn from_hex(threshold: u8, pubkey_hexes: &[String]) -> Result<Self, WalletError> {
        let mut pubkeys = Vec::with_capacity(pubkey_hexes.len());
        for h in pubkey_hexes {
            let raw = hex::decode(h.trim())
                .map_err(|e| WalletError::Msg(format!("invalid pubkey hex: {e}")))?;
            let pk: [u8; PK_LEN] = raw.try_into().map_err(|v: Vec<u8>| {
                WalletError::Msg(format!(
                    "pubkey must be exactly {PK_LEN} bytes ({} hex chars), got {} bytes",
                    PK_LEN * 2,
                    v.len()
                ))
            })?;
            pubkeys.push(pk);
        }
        Self::new(threshold, pubkeys)
    }

    /// Validate that `threshold` and `pubkeys` satisfy all v2 multisig consensus invariants.
    pub fn validate(&self) -> Result<(), WalletError> {
        let _ = multisig_address_hash(self.threshold, &self.pubkeys)?;
        Ok(())
    }

    /// Derive the 32-byte `scruple-addr-v2` commitment hash.
    pub fn addr_hash(&self) -> Result<Hash32, WalletError> {
        Ok(multisig_address_hash(self.threshold, &self.pubkeys)?)
    }

    /// Format the canonical `xsl2:<64-hex>` address string.
    pub fn address(&self) -> Result<String, WalletError> {
        let hash = self.addr_hash()?;
        Ok(format_address(ADDR_VERSION_MULTISIG_SQISIGN_L1, &hash))
    }

    /// Exact wire length (bytes) of a finalized `TxAuth::Multisig` entry for this descriptor.
    pub fn auth_encoded_len(&self) -> usize {
        1 + 1 + 1 + self.pubkeys.len() * PK_LEN + 1 + (self.threshold as usize) * (1 + SIG_LEN)
    }
}

/// A single collected SQIsign signature attached to a [`PartialTx`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialSig {
    /// Hex-encoded 32-byte UTXO address hash (`xsl1` or `xsl2`) being authorized.
    pub addr_hash_hex: String,
    /// Hex-encoded 83-byte SQIsign Level 1 public key of the signer.
    pub pubkey_hex: String,
    /// Hex-encoded 176-byte compressed SQIsign Level 1 signature over the tx sighash.
    pub sig_hex: String,
}

/// A single input `OutPoint` structurally bound to its spent [`Utxo`] inside a [`PartialTx`].
///
/// Storing each `outpoint` together with its `utxo` makes positional desynchronization
/// between `inputs[i]` and `spent_utxos[i]` structurally impossible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartialInput {
    pub outpoint: OutPoint,
    pub utxo: Utxo,
}

/// Offline-cosignable unsigned transaction bundle serialized as JSON (`partial.json`).
///
/// Supports both pure `xsl2:` M-of-N multisig spends and mixed `xsl1:` + `xsl2:` transactions.
/// Inputs and spent UTXOs are stored as paired [`PartialInput`] entries strictly sorted ascending
/// by `outpoint` and validated on `load`, `sighash`, `sign_with_wallet`, `merge_signatures`, and
/// `finalize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartialTx {
    pub spent_inputs: Vec<PartialInput>,
    pub outputs: Vec<Output>,
    pub multisig_descriptors: Vec<MultisigDescriptor>,
    #[serde(default)]
    pub signatures: Vec<PartialSig>,
}

fn decode_partial_sig(ps: &PartialSig) -> Option<(Hash32, [u8; PK_LEN], [u8; SIG_LEN])> {
    let ah: Hash32 = hex::decode(ps.addr_hash_hex.trim()).ok()?.try_into().ok()?;
    let pk: [u8; PK_LEN] = hex::decode(ps.pubkey_hex.trim()).ok()?.try_into().ok()?;
    let sig: [u8; SIG_LEN] = hex::decode(ps.sig_hex.trim()).ok()?.try_into().ok()?;
    Some((ah, pk, sig))
}

fn has_valid_partial_sig(
    signatures: &[PartialSig],
    expected_addr_hash: &Hash32,
    expected_pk: &[u8; PK_LEN],
    sighash: &Hash32,
) -> bool {
    for ps in signatures {
        let Some((ah, pk, sig)) = decode_partial_sig(ps) else {
            continue;
        };
        if &ah == expected_addr_hash
            && &pk == expected_pk
            && verify_signature(&pk, sighash, &sig).is_ok()
        {
            return true;
        }
    }
    false
}

impl PartialTx {
    /// Return the canonically ordered input `OutPoint`s.
    pub fn inputs(&self) -> Vec<OutPoint> {
        self.spent_inputs.iter().map(|i| i.outpoint).collect()
    }

    /// Return the spent `Utxo`s in exact 1-to-1 canonical `OutPoint` order.
    pub fn spent_utxos(&self) -> Vec<Utxo> {
        self.spent_inputs.iter().map(|i| i.utxo.clone()).collect()
    }

    /// Validate all structural, canonical-ordering, value, descriptor, and size invariants.
    pub fn validate(&self) -> Result<(), WalletError> {
        if self.spent_inputs.is_empty() || self.spent_inputs.len() > MAX_TX_IO {
            return Err(WalletError::Msg(format!(
                "input count {} out of range 1..={MAX_TX_IO}",
                self.spent_inputs.len()
            )));
        }
        if self.outputs.is_empty() || self.outputs.len() > MAX_TX_IO {
            return Err(WalletError::Msg(format!(
                "output count {} out of range 1..={MAX_TX_IO}",
                self.outputs.len()
            )));
        }
        for w in self.spent_inputs.windows(2) {
            if w[0].outpoint >= w[1].outpoint {
                return Err(WalletError::Msg(
                    "PartialTx spent_inputs must be strictly sorted ascending by outpoint".into(),
                ));
            }
        }
        for w in self.outputs.windows(2) {
            if w[0] > w[1] {
                return Err(WalletError::Msg(
                    "PartialTx outputs must be canonically sorted".into(),
                ));
            }
        }

        let mut total_out: u64 = 0;
        for out in &self.outputs {
            if !is_supported_addr_version(out.addr_version) {
                return Err(WalletError::Msg(format!(
                    "unsupported output address version {}",
                    out.addr_version
                )));
            }
            if out.amount < DUST_FLOOR {
                return Err(WalletError::Msg(format!(
                    "output amount {} is below dust floor {DUST_FLOOR}",
                    out.amount
                )));
            }
            total_out = total_out
                .checked_add(out.amount)
                .ok_or_else(|| WalletError::Msg("output sum overflow".into()))?;
        }

        let mut total_in: u64 = 0;
        let mut required_addrs: BTreeSet<(u8, Hash32)> = BTreeSet::new();
        for inp in &self.spent_inputs {
            if !is_supported_addr_version(inp.utxo.output.addr_version) {
                return Err(WalletError::Msg(format!(
                    "unsupported spent UTXO address version {}",
                    inp.utxo.output.addr_version
                )));
            }
            total_in = total_in
                .checked_add(inp.utxo.output.amount)
                .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
            required_addrs.insert((inp.utxo.output.addr_version, inp.utxo.output.addr_hash));
        }
        if total_in < total_out {
            return Err(WalletError::Msg(format!(
                "insufficient input value ({total_in} < {total_out})"
            )));
        }

        let mut desc_map: BTreeMap<Hash32, &MultisigDescriptor> = BTreeMap::new();
        for desc in &self.multisig_descriptors {
            desc.validate()?;
            let h = desc.addr_hash()?;
            if let Some(prev) = desc_map.get(&h) {
                if *prev != desc {
                    return Err(WalletError::Msg(
                        "conflicting multisig descriptors for same address hash".into(),
                    ));
                }
            } else {
                desc_map.insert(h, desc);
            }
        }

        let mut auth_bytes: usize = 0;
        for &(ver, hash) in &required_addrs {
            if ver == ADDR_VERSION_SQISIGN_L1 {
                auth_bytes = auth_bytes.saturating_add(MIN_TX_AUTH_BYTES);
            } else {
                let desc = desc_map.get(&hash).ok_or_else(|| {
                    WalletError::Msg(format!(
                        "missing multisig descriptor for {}",
                        format_address(ver, &hash)
                    ))
                })?;
                auth_bytes = auth_bytes.saturating_add(desc.auth_encoded_len());
            }
        }

        let unsigned = self.unsigned_tx();
        let mut enc = Encoder::with_capacity(256);
        unsigned.encode_body(&mut enc);
        enc.write_varint(required_addrs.len() as u64);
        let exact_size = enc.as_slice().len().saturating_add(auth_bytes);
        if exact_size > MAX_TX_SIZE {
            return Err(WalletError::Msg(format!(
                "transaction size {exact_size} bytes exceeds MAX_TX_SIZE ({MAX_TX_SIZE})"
            )));
        }
        Ok(())
    }

    /// Propose a canonical spend from a single `xsl2:` multisig vault, selecting mature UTXOs
    /// largest-first, deduplicating/sorting inputs and outputs, routing change `>= DUST_FLOOR`
    /// back to the multisig address, and enforcing `DUST_FLOOR`, `MAX_TX_IO`, and `MAX_TX_SIZE`.
    pub fn propose(
        descriptor: MultisigDescriptor,
        spendable: &[(OutPoint, Utxo)],
        recipient_version: u8,
        recipient_hash: Hash32,
        amount: u64,
        fee: u64,
    ) -> Result<Self, WalletError> {
        descriptor.validate()?;
        let ms_hash = descriptor.addr_hash()?;
        if !is_supported_addr_version(recipient_version) {
            return Err(WalletError::Msg(format!(
                "unsupported recipient address version {recipient_version}"
            )));
        }
        if amount < DUST_FLOOR {
            return Err(WalletError::Msg(format!(
                "send amount {amount} is below dust floor {DUST_FLOOR}"
            )));
        }
        let target_total = amount
            .checked_add(fee)
            .ok_or_else(|| WalletError::Msg("amount + fee overflow".into()))?;

        // Deduplicate by OutPoint and filter to UTXOs belonging to this multisig address.
        let mut seen_ops: HashSet<OutPoint> = HashSet::new();
        let mut owned: Vec<(OutPoint, Utxo)> = Vec::new();
        for (op, u) in spendable {
            if !seen_ops.insert(*op) {
                continue;
            }
            if u.output.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
                && u.output.addr_hash == ms_hash
                && u.output.amount > 0
            {
                owned.push((*op, u.clone()));
            }
        }

        // Largest-first selection minimizes input count (tie-broken by OutPoint ascending).
        owned.sort_by(|(op_a, ua), (op_b, ub)| {
            ub.output
                .amount
                .cmp(&ua.output.amount)
                .then_with(|| op_a.cmp(op_b))
        });

        let mut selected: Vec<(OutPoint, Utxo)> = Vec::new();
        let mut total_in: u64 = 0;
        for item in owned {
            total_in = total_in
                .checked_add(item.1.output.amount)
                .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
            selected.push(item);
            if total_in >= target_total {
                break;
            }
        }
        if total_in < target_total {
            return Err(WalletError::Msg(format!(
                "insufficient mature multisig funds: have {total_in}, need {target_total}"
            )));
        }
        if selected.len() > MAX_TX_IO {
            return Err(WalletError::Msg(format!(
                "transaction requires {} inputs, exceeding MAX_TX_IO ({MAX_TX_IO})",
                selected.len()
            )));
        }

        let change = total_in - target_total;
        let mut outputs = vec![Output::new(recipient_version, recipient_hash, amount)];
        if change >= DUST_FLOOR {
            outputs.push(Output::new_v2(ms_hash, change));
        }

        Self::new_custom(&selected, outputs, vec![descriptor])
    }

    /// Construct a canonical unsigned `PartialTx` from explicit inputs (supporting mixed `xsl1:`
    /// and `xsl2:` UTXOs) and outputs, validating `DUST_FLOOR`, `MAX_TX_IO`, and `MAX_TX_SIZE`.
    pub fn new_custom(
        selected_utxos: &[(OutPoint, Utxo)],
        mut outputs: Vec<Output>,
        multisig_descriptors: Vec<MultisigDescriptor>,
    ) -> Result<Self, WalletError> {
        let mut seen_ops: HashSet<OutPoint> = HashSet::new();
        let mut spent_inputs: Vec<PartialInput> = Vec::new();
        for (op, u) in selected_utxos {
            if seen_ops.insert(*op) {
                spent_inputs.push(PartialInput {
                    outpoint: *op,
                    utxo: u.clone(),
                });
            }
        }
        spent_inputs.sort_by_key(|i| i.outpoint);
        outputs.sort();

        let mut desc_map: BTreeMap<Hash32, MultisigDescriptor> = BTreeMap::new();
        for desc in multisig_descriptors {
            desc.validate()?;
            let h = desc.addr_hash()?;
            if let Some(prev) = desc_map.get(&h) {
                if *prev != desc {
                    return Err(WalletError::Msg(
                        "conflicting multisig descriptors for same address hash".into(),
                    ));
                }
            } else {
                desc_map.insert(h, desc);
            }
        }

        let partial = Self {
            spent_inputs,
            outputs,
            multisig_descriptors: desc_map.into_values().collect(),
            signatures: Vec::new(),
        };
        partial.validate()?;
        Ok(partial)
    }

    /// Return the unsigned `Transaction` body corresponding to this `PartialTx`.
    pub fn unsigned_tx(&self) -> Transaction {
        Transaction {
            coinbase_height: None,
            inputs: self.inputs(),
            outputs: self.outputs.clone(),
            auth: Vec::new(),
        }
    }

    /// Non-malleable `txid` of this partial transaction.
    pub fn txid(&self) -> Hash32 {
        self.unsigned_tx().txid()
    }

    /// Reorg-safe sighash bound to `txid` and every spent UTXO in canonical ascending `OutPoint` order.
    pub fn sighash(&self) -> Result<Hash32, WalletError> {
        self.validate()?;
        let spent_utxos = self.spent_utxos();
        Ok(self.unsigned_tx().sighash(&spent_utxos))
    }

    /// Offline-sign this `PartialTx` with every matching SQIsign key in `wallet` (both `xsl1:`
    /// single-sig inputs and `xsl2:` multisig cosigner keys). Idempotent when a valid signature
    /// for `(addr_hash, pubkey)` is already present; if an existing entry for that key is stale
    /// or invalid for `sighash`, it is replaced with a fresh valid signature. Returns the number
    /// of newly added or refreshed signatures.
    pub fn sign_with_wallet(&mut self, wallet: &Wallet) -> Result<usize, WalletError> {
        let sighash = self.sighash()?;

        let mut pk_map: HashMap<[u8; PK_LEN], &KeyRecord> = HashMap::new();
        let mut addr_map: HashMap<Hash32, &KeyRecord> = HashMap::new();
        for k in &wallet.keys {
            pk_map.insert(k.pubkey_bytes()?, k);
            addr_map.insert(k.addr_hash()?, k);
        }

        let mut desc_map: BTreeMap<Hash32, MultisigDescriptor> = BTreeMap::new();
        for d in &self.multisig_descriptors {
            d.validate()?;
            desc_map.insert(d.addr_hash()?, d.clone());
        }

        let mut required_addrs: BTreeSet<(u8, Hash32)> = BTreeSet::new();
        for inp in &self.spent_inputs {
            required_addrs.insert((inp.utxo.output.addr_version, inp.utxo.output.addr_hash));
        }

        let mut added = 0usize;
        for (ver, addr_hash) in required_addrs {
            let addr_hex = hex::encode(addr_hash);
            if ver == ADDR_VERSION_SQISIGN_L1 {
                if let Some(rec) = addr_map.get(&addr_hash) {
                    let pk = rec.pubkey_bytes()?;
                    if !has_valid_partial_sig(&self.signatures, &addr_hash, &pk, &sighash) {
                        let pk_hex = hex::encode(pk);
                        self.signatures.retain(|s| {
                            !(s.addr_hash_hex.trim().eq_ignore_ascii_case(&addr_hex)
                                && s.pubkey_hex.trim().eq_ignore_ascii_case(&pk_hex))
                        });
                        let sk = Zeroizing::new(rec.secret_key_bytes()?);
                        let sig = sign_message(&sk, &sighash)?;
                        self.signatures.push(PartialSig {
                            addr_hash_hex: addr_hex,
                            pubkey_hex: pk_hex,
                            sig_hex: hex::encode(sig),
                        });
                        added += 1;
                    }
                }
            } else if ver == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                if let Some(desc) = desc_map.get(&addr_hash) {
                    for pk in &desc.pubkeys {
                        if let Some(rec) = pk_map.get(pk) {
                            if !has_valid_partial_sig(&self.signatures, &addr_hash, pk, &sighash) {
                                let pk_hex = hex::encode(pk);
                                self.signatures.retain(|s| {
                                    !(s.addr_hash_hex.trim().eq_ignore_ascii_case(&addr_hex)
                                        && s.pubkey_hex.trim().eq_ignore_ascii_case(&pk_hex))
                                });
                                let sk = Zeroizing::new(rec.secret_key_bytes()?);
                                let sig = sign_message(&sk, &sighash)?;
                                self.signatures.push(PartialSig {
                                    addr_hash_hex: addr_hex.clone(),
                                    pubkey_hex: pk_hex,
                                    sig_hex: hex::encode(sig),
                                });
                                added += 1;
                            }
                        }
                    }
                }
            }
        }
        Ok(added)
    }

    /// Merge valid signatures collected in parallel on another `PartialTx` for the exact same
    /// unsigned tx (replacing any stale/invalid entries for the same `(addr_hash, pubkey)`).
    /// Returns the number of newly merged valid signatures.
    pub fn merge_signatures(&mut self, other: &PartialTx) -> Result<usize, WalletError> {
        let sighash = self.sighash()?;
        if sighash != other.sighash()? || self.txid() != other.txid() {
            return Err(WalletError::Msg(
                "cannot merge signatures from a different PartialTx".into(),
            ));
        }
        let mut added = 0usize;
        for ps in &other.signatures {
            let Some((ah, pk, sig)) = decode_partial_sig(ps) else {
                continue;
            };
            if verify_signature(&pk, &sighash, &sig).is_err() {
                continue;
            }
            if has_valid_partial_sig(&self.signatures, &ah, &pk, &sighash) {
                continue;
            }
            let addr_hex = hex::encode(ah);
            let pk_hex = hex::encode(pk);
            self.signatures.retain(|s| {
                !(s.addr_hash_hex.trim().eq_ignore_ascii_case(&addr_hex)
                    && s.pubkey_hex.trim().eq_ignore_ascii_case(&pk_hex))
            });
            self.signatures.push(ps.clone());
            added += 1;
        }
        Ok(added)
    }

    /// Return `(formatted_address, valid_distinct_signature_count, required_threshold)` for
    /// each unique address spent by this `PartialTx`.
    pub fn signature_progress(&self) -> Result<Vec<(String, usize, usize)>, WalletError> {
        let sighash = self.sighash()?;
        let mut desc_map: BTreeMap<Hash32, &MultisigDescriptor> = BTreeMap::new();
        for d in &self.multisig_descriptors {
            d.validate()?;
            desc_map.insert(d.addr_hash()?, d);
        }
        let mut required: BTreeSet<(u8, Hash32)> = BTreeSet::new();
        for inp in &self.spent_inputs {
            required.insert((inp.utxo.output.addr_version, inp.utxo.output.addr_hash));
        }
        let parsed_sigs: Vec<(Hash32, [u8; PK_LEN], [u8; SIG_LEN])> = self
            .signatures
            .iter()
            .filter_map(decode_partial_sig)
            .collect();
        let mut out = Vec::with_capacity(required.len());
        for (ver, hash) in required {
            if ver == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                let mut valid_idxs: BTreeSet<u8> = BTreeSet::new();
                let needed = if let Some(desc) = desc_map.get(&hash) {
                    for &(ah, pk, sig) in &parsed_sigs {
                        if ah != hash {
                            continue;
                        }
                        if let Ok(pos) = desc.pubkeys.binary_search(&pk) {
                            let idx = pos as u8;
                            if !valid_idxs.contains(&idx)
                                && verify_signature(&pk, &sighash, &sig).is_ok()
                            {
                                valid_idxs.insert(idx);
                            }
                        }
                    }
                    desc.threshold as usize
                } else {
                    0
                };
                out.push((format_address(ver, &hash), valid_idxs.len(), needed));
            } else {
                let has_valid = parsed_sigs.iter().any(|&(ah, pk, sig)| {
                    ah == hash
                        && address_hash_from_pubkey(&pk) == hash
                        && verify_signature(&pk, &sighash, &sig).is_ok()
                });
                out.push((format_address(ver, &hash), usize::from(has_valid), 1));
            }
        }
        Ok(out)
    }

    /// Verify collected SQIsign signatures against the sighash, construct canonical `TxAuth`
    /// entries (sorted strictly ascending by `(addr_version, addr_hash)` with strictly ascending
    /// multisig `signer_idx`), and return the ready-to-broadcast `Transaction`.
    ///
    /// Malformed, stale, or invalid candidate signatures are skipped rather than aborting
    /// finalization, so `finalize` succeeds whenever `threshold` (or `1` for `xsl1:`) distinct
    /// valid signatures are present.
    pub fn finalize(&self) -> Result<Transaction, WalletError> {
        let sighash = self.sighash()?;

        let mut required_addrs: BTreeSet<(u8, Hash32)> = BTreeSet::new();
        for inp in &self.spent_inputs {
            required_addrs.insert((inp.utxo.output.addr_version, inp.utxo.output.addr_hash));
        }

        let mut desc_map: BTreeMap<Hash32, MultisigDescriptor> = BTreeMap::new();
        for desc in &self.multisig_descriptors {
            desc.validate()?;
            desc_map.insert(desc.addr_hash()?, desc.clone());
        }

        // Decode candidate signatures, ignoring malformed/corrupt entries so a poisoned
        // cosigner entry cannot block finalization when valid threshold signatures exist.
        let parsed_sigs: Vec<(Hash32, [u8; PK_LEN], [u8; SIG_LEN])> = self
            .signatures
            .iter()
            .filter_map(decode_partial_sig)
            .collect();

        let mut auth: Vec<TxAuth> = Vec::with_capacity(required_addrs.len());

        for (ver, addr_hash) in required_addrs {
            if ver == ADDR_VERSION_SQISIGN_L1 {
                let mut found: Option<([u8; PK_LEN], [u8; SIG_LEN])> = None;
                for &(ah, pk, sig) in &parsed_sigs {
                    if ah == addr_hash
                        && address_hash_from_pubkey(&pk) == addr_hash
                        && verify_signature(&pk, &sighash, &sig).is_ok()
                    {
                        found = Some((pk, sig));
                        break;
                    }
                }
                let (pk, sig) = found.ok_or_else(|| {
                    WalletError::Msg(format!(
                        "missing valid signature for {}",
                        format_address(ver, &addr_hash)
                    ))
                })?;
                auth.push(TxAuth::single_sig(pk, sig));
            } else {
                let desc = desc_map.get(&addr_hash).ok_or_else(|| {
                    WalletError::Msg(format!(
                        "missing multisig descriptor for {}",
                        format_address(ver, &addr_hash)
                    ))
                })?;
                let mut valid_by_idx: BTreeMap<u8, [u8; SIG_LEN]> = BTreeMap::new();
                for &(ah, pk, sig) in &parsed_sigs {
                    if ah != addr_hash {
                        continue;
                    }
                    if let Ok(pos) = desc.pubkeys.binary_search(&pk) {
                        let idx = pos as u8;
                        if valid_by_idx.contains_key(&idx) {
                            continue;
                        }
                        if verify_signature(&pk, &sighash, &sig).is_ok() {
                            valid_by_idx.insert(idx, sig);
                        }
                    }
                }
                let need = desc.threshold as usize;
                if valid_by_idx.len() < need {
                    return Err(WalletError::Msg(format!(
                        "insufficient valid multisig signatures for {}: have {}, need {need}",
                        format_address(ver, &addr_hash),
                        valid_by_idx.len()
                    )));
                }
                let sigs: Vec<(u8, [u8; SIG_LEN])> = valid_by_idx.into_iter().take(need).collect();
                auth.push(TxAuth::multisig(desc.threshold, desc.pubkeys.clone(), sigs));
            }
        }

        let tx = Transaction {
            coinbase_height: None,
            inputs: self.inputs(),
            outputs: self.outputs.clone(),
            auth,
        };
        let tx_bytes = tx.to_bytes().len();
        if tx_bytes > MAX_TX_SIZE {
            return Err(WalletError::Msg(format!(
                "finalized transaction size {tx_bytes} bytes exceeds MAX_TX_SIZE ({MAX_TX_SIZE})"
            )));
        }
        Ok(tx)
    }

    /// Save this `PartialTx` atomically as pretty-printed JSON.
    pub fn save(&self, path: &Path) -> Result<(), WalletError> {
        let json = serde_json::to_vec_pretty(self)?;
        write_file_atomic_0600(path, &json)
    }

    /// Load and validate a `PartialTx` JSON file from disk.
    pub fn load(path: &Path) -> Result<Self, WalletError> {
        let data = fs::read_to_string(path)?;
        let partial: Self = serde_json::from_str(&data)?;
        partial.validate()?;
        Ok(partial)
    }
}

fn derive_argon2id_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| WalletError::EncryptionFailed(format!("invalid argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, &mut *key)
        .map_err(|e| WalletError::EncryptionFailed(format!("argon2id KDF failed: {e}")))?;
    Ok(key)
}

fn build_envelope_aad(
    version: u32,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt_hex: &str,
) -> String {
    format!("scruple-wallet-v{version}:argon2id:{m_cost}:{t_cost}:{p_cost}:{salt_hex}")
}

fn write_file_atomic_0600(path: &Path, data: &[u8]) -> Result<(), WalletError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut rand_suffix = [0u8; 8];
    OsRng.fill_bytes(&mut rand_suffix);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wallet.json");
    let tmp_name = format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        hex::encode(rand_suffix)
    );
    let tmp_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => Path::new(&tmp_name).to_path_buf(),
    };

    let write_result = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(WalletError::Io(e));
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(WalletError::Io(e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::verify_signature;
    use crate::params::GRAINS_PER_SCRUPLE;

    fn temp_wallet_path(tag: &str) -> std::path::PathBuf {
        let mut r = [0u8; 8];
        OsRng.fill_bytes(&mut r);
        std::env::temp_dir().join(format!(
            "scruple_wallet_test_{tag}_{}_{}.json",
            std::process::id(),
            hex::encode(r)
        ))
    }

    fn make_utxo(addr_hash: Hash32, amount: u64, tx_seed: u8) -> Utxo {
        Utxo {
            txid: [tx_seed; 32],
            output: Output::new_v1(addr_hash, amount),
            is_coinbase: false,
        }
    }

    #[test]
    fn mnemonic_creation_recovery_and_gap_limit_rescan() {
        let (mut orig, phrase) = Wallet::create_new();
        let words: Vec<&str> = phrase.split_whitespace().collect();
        assert_eq!(words.len(), 24, "mnemonic must be 24 BIP-39 words");
        assert_eq!(orig.keys.len(), 1);
        assert_eq!(orig.keys[0].index, Some(0));
        assert!(!orig.keys[0].is_change());
        assert_eq!(orig.next_receive_index, 2);
        assert_eq!(orig.next_change_index, 1);
        assert_eq!(orig.next_index, 2);

        // Derive 5 more receiving addresses (even indices: 2, 4, 6, 8, 10) and 3 change addresses
        // (odd indices: 1, 3, 5).
        let mut recv_keys = vec![orig.keys[0].clone()];
        for _ in 0..5 {
            let k = orig.next_address();
            assert!(!k.is_change());
            recv_keys.push(k);
        }
        assert_eq!(
            recv_keys.iter().map(|k| k.index).collect::<Vec<_>>(),
            vec![Some(0), Some(2), Some(4), Some(6), Some(8), Some(10)]
        );
        assert_eq!(orig.next_receive_index, 12);

        let mut chg_keys = Vec::new();
        for _ in 0..3 {
            let k = orig.try_next_change_address().expect("change key");
            assert!(k.is_change());
            chg_keys.push(k);
        }
        assert_eq!(
            chg_keys.iter().map(|k| k.index).collect::<Vec<_>>(),
            vec![Some(1), Some(3), Some(5)]
        );
        assert_eq!(orig.next_change_index, 7);
        assert_eq!(orig.next_index, 12);

        // Place UTXOs at even index 0, even index 10 (past initial gap=4), and odd change index 5!
        let mut utxos = HashMap::new();
        let op0 = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let op10 = OutPoint {
            height: 2,
            tx_index: 0,
            out_index: 0,
        };
        let op5 = OutPoint {
            height: 5,
            tx_index: 1,
            out_index: 0,
        };
        utxos.insert(
            op0,
            make_utxo(recv_keys[0].addr_hash().unwrap(), 100_000_000, 1),
        );
        utxos.insert(
            op10,
            make_utxo(recv_keys[5].addr_hash().unwrap(), 50_000_000, 2),
        );
        utxos.insert(
            op5,
            make_utxo(chg_keys[2].addr_hash().unwrap(), 25_000_000, 3),
        );

        // Recover with initial gap_limit = 4 (derives even receive indices 0, 2, 4, 6).
        let mut recovered = Wallet::from_mnemonic(&phrase, 4).expect("valid mnemonic");
        assert_eq!(recovered.keys.len(), 4);
        for i in 0..4 {
            assert_eq!(recovered.keys[i].index, Some((i * 2) as u32));
            assert_eq!(recovered.keys[i].address, recv_keys[i].address);
            assert_eq!(recovered.keys[i].pubkey_hex, recv_keys[i].pubkey_hex);
        }

        // Invalid mnemonic must be rejected.
        assert!(matches!(
            Wallet::from_mnemonic("not a valid mnemonic phrase at all", 4),
            Err(WalletError::InvalidMnemonic(_))
        ));

        // Rescan with gap_limit = 5 discovers even index 10 (after 4 unused evens 2,4,6,8)
        // AND odd change index 5 (after 2 unused odds 1,3), then derives 5 trailing unused
        // on BOTH chains:
        // - even: 0,2,4,6,8,10 + 12,14,16,18,20 (11 even keys)
        // - odd:  1,3,5 + 7,9,11,13,15 (8 odd keys)
        // Total = 19 keys; next_receive_index = 12, next_change_index = 7.
        let summary = recovered.rescan_utxos(&utxos, 5).expect("rescan");
        assert_eq!(summary.matched_utxos, 3);
        assert_eq!(summary.total_balance, 175_000_000);
        assert_eq!(summary.highest_used_index, Some(10));
        assert_eq!(recovered.keys.len(), 19);
        assert_eq!(summary.derived_keys, 15);
        assert_eq!(recovered.next_receive_index, 12);
        assert_eq!(recovered.next_change_index, 7);
        assert_eq!(recovered.next_index, 12);
        assert_eq!(
            recovered
                .keys
                .iter()
                .find(|k| k.index == Some(10))
                .unwrap()
                .address,
            recv_keys[5].address
        );
        assert_eq!(
            recovered
                .keys
                .iter()
                .find(|k| k.index == Some(5))
                .unwrap()
                .address,
            chg_keys[2].address
        );

        // Re-running rescan with the same UTXOs is idempotent (derives 0 new keys).
        let summary2 = recovered.rescan_utxos(&utxos, 5).expect("rescan 2");
        assert_eq!(summary2.derived_keys, 0);
        assert_eq!(summary2.matched_utxos, 3);

        // Batch RPC-style rescan_with_query produces the exact same recovery result.
        let mut recovered_rpc = Wallet::from_mnemonic(&phrase, 4).expect("valid mnemonic");
        let rpc_summary = recovered_rpc
            .rescan_with_query(5, |batch| {
                let set: HashSet<Hash32> = batch.iter().copied().collect();
                Ok(utxos
                    .iter()
                    .filter(|(_, u)| set.contains(&u.output.addr_hash))
                    .map(|(op, u)| (*op, u.clone()))
                    .collect())
            })
            .expect("rescan_with_query");
        assert_eq!(rpc_summary, summary);
        assert_eq!(recovered_rpc.keys.len(), recovered.keys.len());
        assert_eq!(recovered_rpc.next_receive_index, 12);
        assert_eq!(recovered_rpc.next_change_index, 7);
    }

    #[test]
    fn encrypted_wallet_roundtrip_and_wrong_passphrase_rejection() {
        let path = temp_wallet_path("enc");
        let (mut wallet, _phrase) = Wallet::create_new();
        wallet.next_address();
        let pending_op = OutPoint {
            height: 7,
            tx_index: 1,
            out_index: 0,
        };
        wallet.pending_spent.insert(pending_op);
        wallet.tx_history.push(TxHistoryEntry {
            txid_hex: "aa".repeat(32),
            direction: TxDirection::Sent,
            recipient_address: wallet.keys[1].address.clone(),
            amount: 500_000,
            fee: 100_000,
            timestamp: 1_796_256_100,
            confirmed: false,
            spent_outpoints: vec![pending_op],
        });

        // Empty passphrase is rejected.
        assert!(wallet.save_encrypted(&path, "").is_err());

        wallet
            .save_encrypted(&path, "correct-horse-quantum-staple")
            .expect("save encrypted");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "wallet file must have 0600 permissions");
        }

        // File is detected as encrypted and load_or_create refuses without passphrase.
        assert!(Wallet::is_encrypted_file(&path).unwrap());
        assert!(matches!(
            Wallet::load_or_create(&path),
            Err(WalletError::EncryptedWalletRequiresPassphrase)
        ));

        // Raw file on disk must NOT contain plaintext secret keys or master seed.
        let disk_text = fs::read_to_string(&path).unwrap();
        assert!(!disk_text.contains(&wallet.keys[0].secret_key_hex));
        assert!(!disk_text.contains(wallet.master_seed_hex.as_ref().unwrap()));

        // Wrong passphrase MUST fail with DecryptionFailed.
        assert!(matches!(
            Wallet::load_encrypted(&path, "wrong-passphrase"),
            Err(WalletError::DecryptionFailed)
        ));

        // Correct passphrase decrypts identically (including pending_spent & tx_history).
        let loaded =
            Wallet::load_encrypted(&path, "correct-horse-quantum-staple").expect("load encrypted");
        assert_eq!(loaded.keys.len(), wallet.keys.len());
        assert_eq!(loaded.next_index, wallet.next_index);
        assert_eq!(loaded.master_seed_hex, wallet.master_seed_hex);
        assert_eq!(loaded.pending_spent, wallet.pending_spent);
        assert_eq!(loaded.tx_history, wallet.tx_history);
        for (a, b) in loaded.keys.iter().zip(wallet.keys.iter()) {
            assert_eq!(a.address, b.address);
            assert_eq!(a.secret_key_hex, b.secret_key_hex);
        }

        // Tampering with ciphertext MUST fail authentication.
        let mut tampered_ct: serde_json::Value = serde_json::from_str(&disk_text).unwrap();
        let mut ct_bytes = hex::decode(tampered_ct["ciphertext_hex"].as_str().unwrap()).unwrap();
        ct_bytes[0] ^= 0x01;
        tampered_ct["ciphertext_hex"] = serde_json::json!(hex::encode(ct_bytes));
        fs::write(&path, serde_json::to_string_pretty(&tampered_ct).unwrap()).unwrap();
        assert!(matches!(
            Wallet::load_encrypted(&path, "correct-horse-quantum-staple"),
            Err(WalletError::DecryptionFailed)
        ));

        // Tampering with KDF AAD metadata MUST fail authentication.
        let mut tampered_aad: serde_json::Value = serde_json::from_str(&disk_text).unwrap();
        tampered_aad["kdf_t_cost"] = serde_json::json!(1);
        fs::write(&path, serde_json::to_string_pretty(&tampered_aad).unwrap()).unwrap();
        assert!(matches!(
            Wallet::load_encrypted(&path, "correct-horse-quantum-staple"),
            Err(WalletError::DecryptionFailed)
        ));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn unencrypted_and_legacy_wallet_backward_compatibility() {
        let path = temp_wallet_path("plain");
        let (wallet, _phrase) = Wallet::create_new();
        wallet.save(&path).expect("save plaintext envelope");
        assert!(!Wallet::is_encrypted_file(&path).unwrap());
        let loaded = Wallet::load_or_create(&path).expect("load plaintext envelope");
        assert_eq!(loaded.keys[0].address, wallet.keys[0].address);

        // Legacy raw wallet JSON (pre-envelope format without `encrypted` field).
        let legacy_json = serde_json::json!({
            "keys": [{
                "address": wallet.keys[0].address,
                "addr_hash_hex": wallet.keys[0].addr_hash_hex,
                "pubkey_hex": wallet.keys[0].pubkey_hex,
                "secret_key_hex": wallet.keys[0].secret_key_hex,
            }]
        });
        fs::write(&path, serde_json::to_string_pretty(&legacy_json).unwrap()).unwrap();
        assert!(!Wallet::is_encrypted_file(&path).unwrap());
        let legacy_loaded = Wallet::load_or_create(&path).expect("load legacy wallet");
        assert_eq!(legacy_loaded.keys.len(), 1);
        assert!(!legacy_loaded.is_hd());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn pending_spend_exclusion_and_reconciliation() {
        let (mut wallet, phrase) = Wallet::create_new();
        let addr0 = wallet.keys[0].addr_hash().unwrap();
        let recipient = [0xABu8; 32];

        let op1 = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let op2 = OutPoint {
            height: 2,
            tx_index: 0,
            out_index: 0,
        };
        let u1 = make_utxo(addr0, GRAINS_PER_SCRUPLE, 10); // 1.0 XSL
        let u2 = make_utxo(addr0, GRAINS_PER_SCRUPLE, 20); // 1.0 XSL
        let mut utxo_map = HashMap::new();
        utxo_map.insert(op1, u1.clone());
        utxo_map.insert(op2, u2.clone());
        let spendable = vec![(op1, u1.clone()), (op2, u2.clone())];

        // First spend uses op1 (0.4 XSL + 0.001 fee -> change routed to odd HD index 1).
        let tx1 = wallet
            .build_and_sign_tx(&spendable, recipient, 40_000_000, 100_000)
            .expect("build tx1");
        assert_eq!(tx1.inputs, vec![op1]);
        assert_eq!(tx1.outputs.len(), 2); // recipient + deterministic change
        assert_eq!(wallet.next_change_index, 3); // change address derived deterministically at odd index 1
        assert_eq!(wallet.next_receive_index, 2);
        assert_eq!(wallet.next_index, 3);

        // Verify SQIsign signature on tx1.
        let sighash1 = tx1.sighash(&[u1.clone()]);
        match &tx1.auth[0] {
            TxAuth::SingleSig { pubkey, sig } => {
                verify_signature(pubkey, &sighash1, sig).expect("valid sig");
            }
            other => panic!("expected SingleSig auth, got {other:?}"),
        }

        // Record tx1 as pending broadcast.
        wallet.record_pending_tx(&tx1, recipient, 40_000_000, 100_000);
        assert!(wallet.pending_spent.contains(&op1));
        assert_eq!(wallet.tx_history.len(), 1);
        assert!(!wallet.tx_history[0].confirmed);

        // Available balance excludes op1 and reports it as pending_outgoing.
        let bal = wallet.available_balance(&utxo_map, 10, 2).unwrap();
        assert_eq!(bal.spendable, GRAINS_PER_SCRUPLE);
        assert_eq!(bal.pending_outgoing, GRAINS_PER_SCRUPLE);

        // Second spend BEFORE block confirmation MUST skip op1 and spend op2 instead (no double-spend!).
        let tx2 = wallet
            .build_and_sign_tx(&spendable, recipient, 30_000_000, 100_000)
            .expect("build tx2");
        assert_eq!(tx2.inputs, vec![op2]);
        wallet.record_pending_tx(&tx2, recipient, 30_000_000, 100_000);
        assert!(wallet.pending_spent.contains(&op2));

        // Third spend while BOTH op1 and op2 are pending MUST fail cleanly.
        let err = wallet
            .build_and_sign_tx(&spendable, recipient, 10_000_000, 100_000)
            .unwrap_err();
        assert!(err.to_string().contains("pending outgoing"));

        // Reconcile while tx1 & tx2 are still unconfirmed (op1, op2 still in utxo_map): stays locked.
        wallet.reconcile_with_utxos(&utxo_map);
        assert_eq!(wallet.pending_spent.len(), 2);
        assert!(!wallet.tx_history[0].confirmed);

        // Block confirms tx1 (op1 removed from chain UTXOs; change output added at index 1).
        utxo_map.remove(&op1);
        let change_out = tx1
            .outputs
            .iter()
            .find(|o| o.addr_hash != recipient)
            .unwrap()
            .clone();
        let change_op = OutPoint {
            height: 11,
            tx_index: 1,
            out_index: 0,
        };
        utxo_map.insert(
            change_op,
            Utxo {
                txid: tx1.txid(),
                output: change_out,
                is_coinbase: false,
            },
        );

        wallet.reconcile_with_utxos(&utxo_map);
        assert!(!wallet.pending_spent.contains(&op1));
        assert!(wallet.pending_spent.contains(&op2));
        assert!(wallet.tx_history[0].confirmed);
        assert!(!wallet.tx_history[1].confirmed);

        // Verify that recovering from the SINGLE 24-word mnemonic recovers tx1's change UTXO!
        let mut fresh = Wallet::from_mnemonic(&phrase, 1).expect("recover");
        let rescan = fresh.rescan_utxos(&utxo_map, 3).expect("rescan change");
        // Finds both op2 (at index 0) and change_op (at index 1)!
        assert_eq!(rescan.matched_utxos, 2);
        assert_eq!(rescan.total_balance, GRAINS_PER_SCRUPLE + 59_900_000);
    }

    #[test]
    fn build_and_sign_tx_deduplicates_inputs_and_enforces_limits() {
        let (mut wallet, _phrase) = Wallet::create_new();
        let addr0 = wallet.keys[0].addr_hash().unwrap();
        let recipient = [0xCDu8; 32];

        // 1. Duplicate OutPoint entries in `spendable` must not inflate balance or emit duplicate inputs.
        let op0 = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let u0 = make_utxo(addr0, 50_000_000, 1);
        let dup_spendable = vec![(op0, u0.clone()), (op0, u0.clone())];
        let err = wallet
            .build_and_sign_tx(&dup_spendable, recipient, 80_000_000, 100_000)
            .unwrap_err();
        assert!(err.to_string().contains("insufficient"));
        assert_eq!(wallet.next_index, 2, "failed build must not advance next_index");
        assert_eq!(
            wallet.next_change_index, 1,
            "failed build must not advance next_change_index"
        );

        // 2. Largest-first picks 1 large UTXO over 1,100 small UTXOs (avoiding MAX_TX_IO failure).
        let mut mixed = Vec::new();
        for i in 0..1_100u64 {
            mixed.push((
                OutPoint {
                    height: 10 + i,
                    tx_index: 0,
                    out_index: 0,
                },
                make_utxo(addr0, DUST_FLOOR, (i & 0xff) as u8),
            ));
        }
        let big_op = OutPoint {
            height: 5_000,
            tx_index: 0,
            out_index: 0,
        };
        mixed.push((big_op, make_utxo(addr0, 200_000_000, 99)));
        let tx = wallet
            .build_and_sign_tx(&mixed, recipient, 150_000_000, 100_000)
            .expect("largest-first should succeed with single large UTXO");
        assert_eq!(tx.inputs, vec![big_op]);
        let idx_before_limit_err = wallet.next_index;

        // 3. Exceeding MAX_TX_IO returns an error without mutating wallet state.
        let small_only: Vec<_> = mixed
            .into_iter()
            .filter(|(op, _)| *op != big_op)
            .collect();
        let err_io = wallet
            .build_and_sign_tx(&small_only, recipient, 105_000_000, 100_000)
            .unwrap_err();
        assert!(err_io.to_string().contains("MAX_TX_IO"));
        assert_eq!(wallet.next_index, idx_before_limit_err);

        // 4. Exceeding MAX_TX_SIZE via >386 distinct signing addresses fails before signing/mutation.
        // Construct keys directly via derive_key_at? We only need 400 keys — derive_key_at is fast enough,
        // or populate dummy KeyRecords (we never reach SQIsign signing because size check rejects first!).
        let mut many_addr_wallet = Wallet::default();
        let mut many_utxos = Vec::new();
        for i in 0..400u64 {
            let mut addr_hash = [0u8; 32];
            addr_hash[0..8].copy_from_slice(&i.to_le_bytes());
            many_addr_wallet.keys.push(KeyRecord {
                index: None,
                address: format_address(ADDR_VERSION_SQISIGN_L1, &addr_hash),
                addr_hash_hex: hex::encode(addr_hash),
                pubkey_hex: hex::encode([0u8; PK_LEN]),
                secret_key_hex: String::new(),
            });
            many_utxos.push((
                OutPoint {
                    height: 100 + i,
                    tx_index: 0,
                    out_index: 0,
                },
                make_utxo(addr_hash, DUST_FLOOR, 1),
            ));
        }
        let err_sz = many_addr_wallet
            .build_and_sign_tx(&many_utxos, recipient, 39_000_000, 100_000)
            .unwrap_err();
        assert!(err_sz.to_string().contains("MAX_TX_SIZE"));
        assert_eq!(many_addr_wallet.keys.len(), 400);
    }

    #[test]
    fn multisig_descriptor_and_partial_tx_offline_cosigning() {
        let (w1, _) = Wallet::create_new();
        let (w2, _) = Wallet::create_new();
        let (w3, _) = Wallet::create_new();
        let (mut sender, _) = Wallet::create_new();

        let pk1 = w1.keys[0].pubkey_bytes().unwrap();
        let pk2 = w2.keys[0].pubkey_bytes().unwrap();
        let pk3 = w3.keys[0].pubkey_bytes().unwrap();

        // Argument-order independence: different input permutations yield the identical xsl2: address.
        let desc_a = MultisigDescriptor::new(2, vec![pk3, pk1, pk2]).expect("valid 2-of-3");
        let desc_b = MultisigDescriptor::new(2, vec![pk1, pk2, pk3]).expect("valid 2-of-3");
        assert_eq!(desc_a, desc_b);
        let ms_addr = desc_a.address().unwrap();
        let ms_hash = desc_a.addr_hash().unwrap();
        assert!(ms_addr.starts_with("xsl2:"));

        // Duplicate pubkeys rejected.
        assert!(MultisigDescriptor::new(2, vec![pk1, pk1, pk2]).is_err());

        // Single-sig wallet can send directly to the xsl2: multisig address.
        let sender_op = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let sender_utxo = make_utxo(sender.keys[0].addr_hash().unwrap(), GRAINS_PER_SCRUPLE, 1);
        let fund_tx = sender
            .build_and_sign_tx_to(
                &[(sender_op, sender_utxo)],
                ADDR_VERSION_MULTISIG_SQISIGN_L1,
                ms_hash,
                60_000_000,
                100_000,
            )
            .expect("send v1 -> v2");
        assert!(fund_tx
            .outputs
            .iter()
            .any(|o| o.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
                && o.addr_hash == ms_hash
                && o.amount == 60_000_000));

        // Propose a spend from the multisig vault back to a v1 recipient with change returning to xsl2:.
        let ms_op = OutPoint {
            height: 5,
            tx_index: 1,
            out_index: 0,
        };
        let ms_utxo = Utxo {
            txid: fund_tx.txid(),
            output: Output::new_v2(ms_hash, 60_000_000),
            is_coinbase: false,
        };
        let recipient = [0xEEu8; 32];
        let mut partial = PartialTx::propose(
            desc_a.clone(),
            &[(ms_op, ms_utxo.clone()), (ms_op, ms_utxo.clone())], // duplicate input deduplicated
            ADDR_VERSION_SQISIGN_L1,
            recipient,
            25_000_000,
            100_000,
        )
        .expect("propose multisig spend");
        assert_eq!(partial.inputs(), vec![ms_op]);
        assert_eq!(partial.spent_inputs.len(), 1);
        assert_eq!(partial.outputs.len(), 2);
        assert!(partial
            .outputs
            .iter()
            .any(|o| o.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
                && o.addr_hash == ms_hash
                && o.amount == 34_900_000));

        // Finalizing with 0 or 1 sig fails.
        assert!(partial.finalize().is_err());

        // Cosigner 3 signs offline (idempotent on repeat).
        assert_eq!(partial.sign_with_wallet(&w3).unwrap(), 1);
        assert_eq!(partial.sign_with_wallet(&w3).unwrap(), 0);
        assert!(partial.finalize().is_err());

        // Save to disk & reload JSON (simulating air-gapped handoff to Cosigner 1).
        let ppath = temp_wallet_path("partial_tx");
        partial.save(&ppath).expect("save partial");
        let mut partial2 = PartialTx::load(&ppath).expect("load partial");
        let _ = fs::remove_file(&ppath);

        // Non-cosigner wallet adds 0 signatures.
        assert_eq!(partial2.sign_with_wallet(&sender).unwrap(), 0);

        // Cosigner 1 signs offline -> now 2-of-3 satisfied -> finalize succeeds.
        assert_eq!(partial2.sign_with_wallet(&w1).unwrap(), 1);
        let final_tx = partial2.finalize().expect("finalize 2-of-3");
        assert_eq!(final_tx.txid(), partial.txid());
        assert_eq!(final_tx.auth.len(), 1);
        match &final_tx.auth[0] {
            TxAuth::Multisig {
                threshold,
                pubkeys,
                sigs,
            } => {
                assert_eq!(*threshold, 2);
                assert_eq!(pubkeys.len(), 3);
                assert_eq!(sigs.len(), 2);
                assert!(sigs[0].0 < sigs[1].0, "signer indices must be strictly ascending");
            }
            other => panic!("expected Multisig auth, got {other:?}"),
        }

        // Tampered partial signature is rejected during finalize.
        let mut tampered = partial2.clone();
        let mut sig_bytes = hex::decode(&tampered.signatures[0].sig_hex).unwrap();
        sig_bytes[0] ^= 0xff;
        tampered.signatures[0].sig_hex = hex::encode(sig_bytes);
        assert!(tampered.finalize().is_err());

        // Wire roundtrip of finalized multisig tx.
        let raw = final_tx.to_bytes();
        assert_eq!(Transaction::from_bytes(&raw).unwrap(), final_tx);
    }

    #[test]
    fn partial_tx_paired_inputs_rejects_reordered_or_unpaired_json() {
        let (w1, _) = Wallet::create_new();
        let (w2, _) = Wallet::create_new();
        let (w3, _) = Wallet::create_new();
        let desc = MultisigDescriptor::new(
            2,
            vec![
                w1.keys[0].pubkey_bytes().unwrap(),
                w2.keys[0].pubkey_bytes().unwrap(),
                w3.keys[0].pubkey_bytes().unwrap(),
            ],
        )
        .unwrap();
        let ms_hash = desc.addr_hash().unwrap();

        let op_a = OutPoint {
            height: 2,
            tx_index: 0,
            out_index: 0,
        };
        let op_b = OutPoint {
            height: 5,
            tx_index: 1,
            out_index: 0,
        };
        let utxo_a = Utxo {
            txid: [0x11; 32],
            output: Output::new_v2(ms_hash, 40_000_000),
            is_coinbase: false,
        };
        let utxo_b = Utxo {
            txid: [0x22; 32],
            output: Output::new_v2(ms_hash, 50_000_000),
            is_coinbase: false,
        };

        // Pass inputs in reverse order; PartialTx must bind each OutPoint to its exact Utxo in
        // strictly ascending OutPoint order.
        let partial = PartialTx::propose(
            desc.clone(),
            &[(op_b, utxo_b.clone()), (op_a, utxo_a.clone())],
            ADDR_VERSION_SQISIGN_L1,
            [0xAB; 32],
            70_000_000,
            100_000,
        )
        .unwrap();
        assert_eq!(partial.spent_inputs.len(), 2);
        assert_eq!(partial.spent_inputs[0].outpoint, op_a);
        assert_eq!(partial.spent_inputs[0].utxo, utxo_a);
        assert_eq!(partial.spent_inputs[1].outpoint, op_b);
        assert_eq!(partial.spent_inputs[1].utxo, utxo_b);
        assert_eq!(partial.inputs(), vec![op_a, op_b]);
        assert_eq!(partial.spent_utxos(), vec![utxo_a.clone(), utxo_b.clone()]);
        assert_eq!(
            partial.sighash().unwrap(),
            partial.unsigned_tx().sighash(&[utxo_a.clone(), utxo_b.clone()])
        );

        // Reordering `spent_inputs` in memory or on disk MUST be rejected by validate/sighash/sign/finalize/load.
        let mut reordered = partial.clone();
        reordered.spent_inputs.swap(0, 1);
        assert!(reordered.validate().is_err());
        assert!(reordered.sighash().is_err());
        assert!(reordered.sign_with_wallet(&w1).is_err());
        assert!(reordered.finalize().is_err());

        let path = temp_wallet_path("reordered_partial");
        reordered.save(&path).unwrap();
        assert!(PartialTx::load(&path).is_err());

        // Duplicate outpoint MUST be rejected on load/sighash/finalize.
        let mut dup = partial.clone();
        dup.spent_inputs[1].outpoint = dup.spent_inputs[0].outpoint;
        assert!(dup.validate().is_err());
        assert!(dup.sighash().is_err());
        dup.save(&path).unwrap();
        assert!(PartialTx::load(&path).is_err());

        // Legacy/tampered JSON with separate unpaired `inputs` and `spent_utxos` arrays MUST be rejected.
        let legacy_unpaired = serde_json::json!({
            "inputs": [op_a, op_b],
            "outputs": partial.outputs,
            "spent_utxos": [utxo_b, utxo_a],
            "multisig_descriptors": partial.multisig_descriptors,
            "signatures": []
        });
        fs::write(&path, serde_json::to_string_pretty(&legacy_unpaired).unwrap()).unwrap();
        assert!(PartialTx::load(&path).is_err());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn partial_tx_tolerates_stale_invalid_sigs_and_replaces_on_resign() {
        let (w1, _) = Wallet::create_new();
        let (w2, _) = Wallet::create_new();
        let (w3, _) = Wallet::create_new();
        let (alice, _) = Wallet::create_new();
        let alice_hash = alice.keys[0].addr_hash().unwrap();

        let desc = MultisigDescriptor::new(
            2,
            vec![
                w1.keys[0].pubkey_bytes().unwrap(),
                w2.keys[0].pubkey_bytes().unwrap(),
                w3.keys[0].pubkey_bytes().unwrap(),
            ],
        )
        .unwrap();
        let ms_hash = desc.addr_hash().unwrap();

        let op_v1 = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let op_v2 = OutPoint {
            height: 2,
            tx_index: 0,
            out_index: 0,
        };
        let u_v1 = make_utxo(alice_hash, 50_000_000, 1);
        let u_v2 = Utxo {
            txid: [0x22; 32],
            output: Output::new_v2(ms_hash, 50_000_000),
            is_coinbase: false,
        };

        let mut partial = PartialTx::new_custom(
            &[(op_v1, u_v1), (op_v2, u_v2)],
            vec![Output::new_v1([0xCC; 32], 99_900_000)],
            vec![desc.clone()],
        )
        .unwrap();

        // Inject poisoned/stale signatures BEFORE any valid signatures:
        // 1. Corrupt hex / wrong length entry
        // 2. Stale invalid sig for Alice (v1)
        // 3. Stale invalid sig for Cosigner 3 (v2)
        // 4. Stale invalid sig for Cosigner 1 (v2) — will later be replaced by sign_with_wallet(&w1)
        partial.signatures.push(PartialSig {
            addr_hash_hex: "not-hex".into(),
            pubkey_hex: "zz".into(),
            sig_hex: "00".into(),
        });
        partial.signatures.push(PartialSig {
            addr_hash_hex: hex::encode(alice_hash),
            pubkey_hex: alice.keys[0].pubkey_hex.clone(),
            sig_hex: hex::encode([0xAAu8; SIG_LEN]),
        });
        partial.signatures.push(PartialSig {
            addr_hash_hex: hex::encode(ms_hash),
            pubkey_hex: w3.keys[0].pubkey_hex.clone(),
            sig_hex: hex::encode([0xBBu8; SIG_LEN]),
        });
        partial.signatures.push(PartialSig {
            addr_hash_hex: hex::encode(ms_hash),
            pubkey_hex: w1.keys[0].pubkey_hex.clone(),
            sig_hex: hex::encode([0xCCu8; SIG_LEN]),
        });

        // Progress reports 0 valid sigs despite stale entries being present.
        let prog0 = partial.signature_progress().unwrap();
        assert!(prog0.iter().all(|(_, have, _)| *have == 0));
        assert!(partial.finalize().is_err());

        // Re-signing with Alice replaces her stale invalid v1 signature!
        assert_eq!(partial.sign_with_wallet(&alice).unwrap(), 1);
        assert_eq!(
            partial.sign_with_wallet(&alice).unwrap(),
            0,
            "second sign with valid sig must be idempotent"
        );

        // Re-signing with w1 replaces w1's stale invalid v2 signature!
        assert_eq!(partial.sign_with_wallet(&w1).unwrap(), 1);
        assert_eq!(partial.sign_with_wallet(&w1).unwrap(), 0);
        // Still only 1/2 valid for multisig (w3's entry is still invalid).
        assert!(partial.finalize().is_err());

        // w2 adds the 2nd valid multisig signature. Even though w3's poisoned signature AND
        // the malformed hex entry are still in `partial.signatures`, finalize MUST succeed!
        assert_eq!(partial.sign_with_wallet(&w2).unwrap(), 1);
        let final_tx = partial
            .finalize()
            .expect("finalize must ignore poisoned cosigner3 & malformed sigs when 2-of-3 valid exist");
        assert_eq!(final_tx.auth.len(), 2);

        // Verify all produced auth signatures against the sighash.
        let sh = partial.sighash().unwrap();
        for a in &final_tx.auth {
            match a {
                TxAuth::SingleSig { pubkey, sig } => {
                    verify_signature(pubkey, &sh, sig).expect("valid v1 sig");
                }
                TxAuth::Multisig { pubkeys, sigs, .. } => {
                    assert_eq!(sigs.len(), 2);
                    for (idx, sig) in sigs {
                        verify_signature(&pubkeys[*idx as usize], &sh, sig)
                            .expect("valid v2 multisig sig");
                    }
                }
            }
        }
    }

    #[test]
    fn wallet_load_rejects_corrupt_key_records() {
        let (wallet, _) = Wallet::create_new();
        let path = temp_wallet_path("corrupt_keys");

        // 1. Wrong pubkey length (not 83 bytes).
        let mut bad_pk_len = wallet.clone();
        bad_pk_len.keys[0].pubkey_hex = "aa".repeat(32);
        bad_pk_len.save(&path).unwrap();
        assert!(Wallet::load(&path, None).is_err());

        // 2. addr_hash_hex does not match pubkey_hex.
        let mut bad_hash = wallet.clone();
        bad_hash.keys[0].addr_hash_hex = "ff".repeat(32);
        bad_hash.save(&path).unwrap();
        assert!(Wallet::load(&path, None).is_err());

        // 3. address string does not match format_address(1, &addr_hash).
        let mut bad_addr = wallet.clone();
        bad_addr.keys[0].address = format!("xsl1:{}", "00".repeat(32));
        bad_addr.save(&path).unwrap();
        assert!(Wallet::load(&path, None).is_err());

        // 4. Corrupt secret_key_hex (non-hex).
        let mut bad_sk = wallet.clone();
        bad_sk.keys[0].secret_key_hex = "not-valid-hex!".into();
        bad_sk.save(&path).unwrap();
        assert!(Wallet::load(&path, None).is_err());

        // Control: unmodified wallet loads cleanly.
        wallet.save(&path).unwrap();
        assert!(Wallet::load(&path, None).is_ok());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn try_next_address_returns_err_at_u32_max_without_panicking() {
        let (mut wallet, _) = Wallet::create_new();
        let addr0 = wallet.keys[0].addr_hash().unwrap();
        wallet.next_receive_index = u32::MAX - 1; // largest even u32; +2 overflows
        wallet.next_change_index = u32::MAX; // largest odd u32; +2 overflows
        wallet.next_index = u32::MAX;
        let keys_before = wallet.keys.len();

        let err = wallet
            .try_next_address()
            .expect_err("next_receive_index near u32::MAX must return Err, not panic");
        assert!(err.to_string().contains("overflow"));
        assert_eq!(wallet.next_receive_index, u32::MAX - 1);
        assert_eq!(wallet.keys.len(), keys_before);

        let chg_err = wallet
            .try_next_change_address()
            .expect_err("next_change_index == u32::MAX must return Err, not panic");
        assert!(chg_err.to_string().contains("overflow"));
        assert_eq!(wallet.next_change_index, u32::MAX);
        assert_eq!(wallet.keys.len(), keys_before);

        // Spending with change >= DUST_FLOOR at next_change_index == u32::MAX also returns Err cleanly.
        let op = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let utxo = make_utxo(addr0, GRAINS_PER_SCRUPLE, 1);
        let spend_err = wallet
            .build_and_sign_tx(&[(op, utxo)], [0xEE; 32], 40_000_000, 100_000)
            .expect_err("change derivation at u32::MAX must return Err");
        assert!(spend_err.to_string().contains("overflow"));
    }

    #[test]
    fn wallet_file_lock_blocks_second_acquisition_and_releases_on_drop() {
        let wallet_path = temp_wallet_path("file_lock");
        let lock_path = WalletFileLock::lock_path_for(&wallet_path);

        let lock1 = WalletFileLock::acquire(&wallet_path).expect("first lock acquisition");
        assert_eq!(lock1.lock_path(), lock_path.as_path());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "lockfile must be created with 0600 permissions");
        }

        // Second acquisition while lock1 is held MUST fail with WalletLocked and clear message.
        let err = WalletFileLock::acquire(&wallet_path)
            .expect_err("second concurrent lock acquisition must fail");
        assert!(matches!(err, WalletError::WalletLocked(_)));
        let msg = err.to_string();
        assert!(msg.contains("is already open in another process"));
        assert!(msg.contains("close scruple-gui or the other scruple process first"));

        // Dropping lock1 releases the OS lock so re-acquisition succeeds immediately.
        drop(lock1);
        let lock2 = WalletFileLock::acquire(&wallet_path)
            .expect("lock acquisition after drop must succeed");
        drop(lock2);

        let _ = fs::remove_file(&lock_path);
        let _ = fs::remove_file(&wallet_path);
    }

    #[test]
    fn try_next_unused_and_build_checked_skip_used_hd_indices_and_respect_cap() {
        let (mut w_a, phrase) = Wallet::create_new();
        let (mut w_b, _) = (Wallet::from_mnemonic(&phrase, 1).unwrap(), ());

        // Instance A derives receive indices 2, 4 and change indices 1, 3.
        let r2 = w_a.try_next_receive_address().unwrap();
        let r4 = w_a.try_next_receive_address().unwrap();
        let r6_expected = w_a.derive_key_at(6).unwrap();
        assert_eq!(r2.index, Some(2));
        assert_eq!(r4.index, Some(4));

        let c1 = w_a.try_next_change_address().unwrap();
        let c3 = w_a.try_next_change_address().unwrap();
        let c5_expected = w_a.derive_key_at(5).unwrap();
        assert_eq!(c1.index, Some(1));
        assert_eq!(c3.index, Some(3));

        let used_receive: HashSet<Hash32> = [r2.addr_hash().unwrap(), r4.addr_hash().unwrap()]
            .into_iter()
            .collect();

        // Instance B calls try_next_unused_address -> skips used even indices 2 and 4, returns 6!
        let got_recv = w_b
            .try_next_unused_address(|h| used_receive.contains(h))
            .expect("skip used receive indices");
        assert_eq!(got_recv.index, Some(6));
        assert_eq!(got_recv.address, r6_expected.address);
        assert_eq!(w_b.next_receive_index, 8);
        // Skipped used addresses (2 and 4) are retained in w_b.keys so B tracks their UTXOs too!
        assert!(w_b.keys.iter().any(|k| k.index == Some(2)));
        assert!(w_b.keys.iter().any(|k| k.index == Some(4)));

        // Instance B spends from index 0 using build_and_sign_tx_checked when odd indices 1 & 3
        // are already used on-chain -> skips 1 and 3 and routes change to odd index 5!
        let used_change: HashSet<Hash32> = [c1.addr_hash().unwrap(), c3.addr_hash().unwrap()]
            .into_iter()
            .collect();
        let addr0 = w_b.keys[0].addr_hash().unwrap();
        let recipient = [0x99u8; 32];
        let op = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let utxo = make_utxo(addr0, GRAINS_PER_SCRUPLE, 7);
        let tx = w_b
            .build_and_sign_tx_checked(
                &[(op, utxo)],
                ADDR_VERSION_SQISIGN_L1,
                recipient,
                40_000_000,
                100_000,
                |h| used_change.contains(h),
            )
            .expect("build_and_sign_tx_checked must skip used odd change indices");
        let change_out = tx
            .outputs
            .iter()
            .find(|o| o.addr_hash != recipient)
            .expect("change output");
        assert_eq!(change_out.addr_hash, c5_expected.addr_hash().unwrap());
        assert_eq!(w_b.next_change_index, 7);
        assert!(w_b.keys.iter().any(|k| k.index == Some(1) && k.is_change()));
        assert!(w_b.keys.iter().any(|k| k.index == Some(3) && k.is_change()));
        assert!(w_b.keys.iter().any(|k| k.index == Some(5) && k.is_change()));

        // Adversarial always-true predicate must stop at MAX_UNUSED_SKIP and roll back state.
        let recv_before = w_b.next_receive_index;
        let chg_before = w_b.next_change_index;
        let keys_before = w_b.keys.len();
        let cap_err = w_b
            .try_next_unused_address(|_| true)
            .expect_err("adversarial predicate must hit MAX_UNUSED_SKIP");
        assert!(cap_err.to_string().contains("MAX_UNUSED_SKIP"));
        assert_eq!(w_b.next_receive_index, recv_before);
        assert_eq!(w_b.keys.len(), keys_before);

        let cap_chg_err = w_b
            .try_next_unused_change_address(|_| true)
            .expect_err("adversarial change predicate must hit MAX_UNUSED_SKIP");
        assert!(cap_chg_err.to_string().contains("MAX_UNUSED_SKIP"));
        assert_eq!(w_b.next_change_index, chg_before);
        assert_eq!(w_b.keys.len(), keys_before);
    }

    #[test]
    fn legacy_hd_wallet_migration_sets_non_colliding_even_receive_and_odd_change_indices() {
        let (orig, _phrase) = Wallet::create_new();
        let k0 = orig.derive_key_at(0).unwrap();
        let k1 = orig.derive_key_at(1).unwrap();
        let k2 = orig.derive_key_at(2).unwrap();
        let path = temp_wallet_path("legacy_hd_migration");

        // Simulate an older wallet.json that had sequential indices [0, 1, 2] and `next_index = 3`,
        // without `next_receive_index` or `next_change_index` fields.
        let legacy_hd_json = serde_json::json!({
            "version": 1,
            "encrypted": false,
            "wallet": {
                "master_seed_hex": orig.master_seed_hex,
                "next_index": 3,
                "keys": [k0, k1, k2],
                "pending_spent": [],
                "tx_history": []
            }
        });
        fs::write(&path, serde_json::to_string_pretty(&legacy_hd_json).unwrap()).unwrap();

        let mut loaded = Wallet::load(&path, None).expect("load legacy HD wallet");
        assert_eq!(loaded.next_receive_index, 4); // smallest even > max_even(2) and >= 3
        assert_eq!(loaded.next_change_index, 3);  // smallest odd > max_odd(1) and >= 3
        assert_eq!(loaded.next_index, 4);

        let next_recv = loaded.try_next_receive_address().unwrap();
        let next_chg = loaded.try_next_change_address().unwrap();
        assert_eq!(next_recv.index, Some(4));
        assert!(!next_recv.is_change());
        assert_eq!(next_chg.index, Some(3));
        assert!(next_chg.is_change());

        let _ = fs::remove_file(&path);
    }
}

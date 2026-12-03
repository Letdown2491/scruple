use clap::ValueEnum;

use crate::crypto::{blake3_domain, Hash32};

/// Human-readable currency name, ticker, Unicode symbol (U+2108), and base unit.
pub const NAME: &str = "Scruple";
pub const TICKER: &str = "XSL";
pub const SYMBOL: &str = "℈";
pub const BASE_UNIT: &str = "grains";

/// 1 full Scruple (℈ / XSL) in grains (8 decimal places).
pub const GRAINS_PER_SCRUPLE: u64 = 100_000_000;

/// Fixed emission: 1 Scruple (1 ℈ = 100,000,000 grains) per block forever (no halvings).
pub const BLOCK_REWARD: u64 = GRAINS_PER_SCRUPLE;

/// Strict maximum serialized block size in bytes (1 MB, no witness discount).
pub const MAX_BLOCK_SIZE: usize = 1_000_000;

/// Maximum serialized transaction size (keep comfortably under max block size).
pub const MAX_TX_SIZE: usize = 100_000;

/// Consensus dust floor: 0.001 XSL (100,000 grains) minimum output to prevent UTXO bloat.
pub const DUST_FLOOR: u64 = 100_000;

/// Maximum inputs/outputs per transaction (keeps validation bounded).
pub const MAX_TX_IO: usize = 1_024;

/// Minimum transaction relay fee rate in grains per serialized byte (mempool DoS protection).
pub const MIN_RELAY_FEE_PER_BYTE: u64 = 1;

/// Maximum total serialized transaction bytes held in the local mempool (50 MB).
pub const MAX_MEMPOOL_BYTES: usize = 50_000_000;

/// Number of blocks in the LWMA difficulty window.
pub const LWMA_WINDOW: usize = 60;

/// RandomX seed key epoch length (rotates automatically without hard forks).
pub const RANDOMX_EPOCH_LENGTH: u64 = 2_048;

/// Lag (in blocks) before a new RandomX epoch activates its seed block hash.
pub const RANDOMX_EPOCH_LAG: u64 = 64;

/// Maximum seconds a block timestamp may be ahead of local wall clock.
pub const MAX_FUTURE_BLOCK_TIME: u64 = 600;

/// Supported block version (v1).
pub const BLOCK_VERSION: u8 = 1;

/// Address version 1: SQIsign Round-3 Level 1 (83 B pubkey, 176 B compressed sig).
pub const ADDR_VERSION_SQISIGN_L1: u8 = 1;

/// Protocol magic bytes for Scruple P2P framing.
pub const P2P_MAGIC: [u8; 4] = *b"XSL1";

/// Mainnet Nostr fair-launch genesis anchor placeholder.
///
/// LAUNCH DAY: Replace these 32 bytes with the founder's real Nostr launch announcement
/// event ID (SHA-256 hex), or pass `--nostr-anchor <64-hex> --genesis-time <unix>` at runtime.
pub const MAINNET_GENESIS_ANCHOR_PLACEHOLDER: Hash32 = [0u8; 32];

/// Deterministic default devnet genesis anchor for local development and testing.
pub const DEVNET_GENESIS_ANCHOR: Hash32 = *b"scruple-devnet-nostr-anchor-v1!!";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Network {
    /// Production parameters (5-minute blocks, higher initial difficulty).
    Mainnet,
    /// Local/alpha development network (5-minute target, easy initial difficulty for instant laptop mining).
    Devnet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkParams {
    pub network: Network,
    pub target_block_time_secs: u64,
    pub coinbase_maturity: u64,
    pub initial_target_bits: u32,
    pub max_target_bits: u32,
    pub genesis_timestamp: u64,
    pub genesis_seed: &'static [u8],
    /// 32-byte Nostr fair-launch genesis anchor (event ID bytes).
    /// Cryptographically committed into both `genesis_block()` and `genesis_randomx_seed()`,
    /// proving Block 1 was mined strictly after the Nostr launch announcement.
    pub genesis_anchor: Hash32,
}

impl NetworkParams {
    pub fn for_network(network: Network) -> Self {
        match network {
            Network::Mainnet => Self {
                network,
                target_block_time_secs: 300, // 5 minutes
                coinbase_maturity: 12,       // ~1 hour
                // Compact target: 0x1e0fffff (~65k expected RandomX hashes)
                initial_target_bits: 0x1e0f_ffff,
                max_target_bits: 0x1f7f_ffff,
                // LAUNCH DAY: update to the Nostr announcement event's `created_at` unix timestamp.
                genesis_timestamp: 1_796_256_000, // 2026-12-03 00:00:00 UTC
                genesis_seed: b"scruple-mainnet-genesis-v1",
                genesis_anchor: MAINNET_GENESIS_ANCHOR_PLACEHOLDER,
            },
            Network::Devnet => Self {
                network,
                target_block_time_secs: 300, // 5 minutes target (same rules!)
                coinbase_maturity: 2,        // Fast spendability for playtesting
                // Very easy target: top byte <= 0x0f (~16 RandomX hashes on average -> <0.5s on CPU)
                initial_target_bits: 0x200f_ffff,
                max_target_bits: 0x207f_ffff,
                genesis_timestamp: 1_796_256_000,
                genesis_seed: b"scruple-devnet-genesis-v1",
                genesis_anchor: DEVNET_GENESIS_ANCHOR,
            },
        }
    }

    /// Construct network parameters anchored to an explicit 32-byte Nostr event ID (64 hex chars)
    /// and its announcement unix timestamp.
    pub fn with_nostr_anchor(
        network: Network,
        event_id_hex: &str,
        timestamp: u64,
    ) -> Result<Self, String> {
        let trimmed = event_id_hex.trim();
        let hex_str = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        let raw = hex::decode(hex_str)
            .map_err(|e| format!("invalid Nostr event ID hex: {e}"))?;
        let anchor: Hash32 = raw.try_into().map_err(|v: Vec<u8>| {
            format!(
                "Nostr event ID must be exactly 32 bytes (64 hex chars), got {} bytes",
                v.len()
            )
        })?;
        let mut params = Self::for_network(network);
        params.genesis_anchor = anchor;
        params.genesis_timestamp = timestamp;
        Ok(params)
    }

    /// Construct network parameters anchored to a human-readable launch announcement string
    /// (hashed via domain-separated BLAKE3 into the 32-byte `genesis_anchor`) and unix timestamp.
    pub fn with_announcement(network: Network, announcement: &str, timestamp: u64) -> Self {
        let mut params = Self::for_network(network);
        params.genesis_anchor =
            blake3_domain(b"scruple-nostr-announcement-v1", announcement.as_bytes());
        params.genesis_timestamp = timestamp;
        params
    }

    /// Return the 32-byte genesis anchor formatted as 64 lowercase hex characters.
    pub fn genesis_anchor_hex(&self) -> String {
        hex::encode(self.genesis_anchor)
    }

    /// Returns true if mainnet is still using the pre-launch all-zero placeholder anchor.
    pub fn is_placeholder_anchor(&self) -> bool {
        self.network == Network::Mainnet
            && self.genesis_anchor == MAINNET_GENESIS_ANCHOR_PLACEHOLDER
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nostr_anchor_parsing_and_validation() {
        let ev = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let p = NetworkParams::with_nostr_anchor(Network::Mainnet, ev, 1_800_000_000).unwrap();
        assert_eq!(p.genesis_anchor_hex(), ev);
        assert_eq!(p.genesis_timestamp, 1_800_000_000);
        assert!(!p.is_placeholder_anchor());

        // Mainnet default is flagged as placeholder until launch day.
        assert!(NetworkParams::for_network(Network::Mainnet).is_placeholder_anchor());
        assert!(!NetworkParams::for_network(Network::Devnet).is_placeholder_anchor());

        // Reject invalid hex / wrong length.
        assert!(NetworkParams::with_nostr_anchor(Network::Mainnet, "deadbeef", 100).is_err());
        assert!(NetworkParams::with_nostr_anchor(Network::Mainnet, "zz", 100).is_err());
    }
}

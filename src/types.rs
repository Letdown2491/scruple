use serde::{Deserialize, Serialize};

use crate::codec::{CodecError, CodecResult, Decoder, Encoder};
use crate::crypto::{address_hash_from_pubkey, blake3_domain, merkle_root, Hash32, PK_LEN, SIG_LEN};
use crate::params::{ADDR_VERSION_SQISIGN_L1, MAX_TX_IO};

/// Compact UTXO pointer: `(block_height, tx_index, out_index)` instead of 36-byte `(txid, vout)`.
/// Encodes to ~3-5 bytes on-chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OutPoint {
    pub height: u64,
    pub tx_index: u32,
    pub out_index: u32,
}

impl OutPoint {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_varint(self.height);
        enc.write_varint(self.tx_index as u64);
        enc.write_varint(self.out_index as u64);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        let height = dec.read_varint()?;
        let tx_index = dec.read_varint_usize(u32::MAX as usize)? as u32;
        let out_index = dec.read_varint_usize(u32::MAX as usize)? as u32;
        Ok(Self {
            height,
            tx_index,
            out_index,
        })
    }
}

/// Fixed-format transaction output: no Script VM, no OP_RETURN, 1-byte versioned address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Output {
    pub addr_version: u8,
    pub addr_hash: Hash32,
    pub amount: u64,
}

impl Output {
    pub fn new_v1(addr_hash: Hash32, amount: u64) -> Self {
        Self {
            addr_version: ADDR_VERSION_SQISIGN_L1,
            addr_hash,
            amount,
        }
    }

    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_u8(self.addr_version);
        enc.write_bytes(&self.addr_hash);
        enc.write_varint(self.amount);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        let addr_version = dec.read_u8()?;
        let addr_hash = dec.read_array::<32>()?;
        let amount = dec.read_varint()?;
        Ok(Self {
            addr_version,
            addr_hash,
            amount,
        })
    }
}

/// Deduplicated authorization entry: one `(pubkey, compressed_sig)` per unique address spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxAuth {
    pub pubkey: [u8; PK_LEN],
    pub sig: [u8; SIG_LEN],
}

impl TxAuth {
    pub fn addr_hash(&self) -> Hash32 {
        address_hash_from_pubkey(&self.pubkey)
    }

    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_bytes(&self.pubkey);
        enc.write_bytes(&self.sig);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        let pubkey = dec.read_array::<PK_LEN>()?;
        let sig = dec.read_array::<SIG_LEN>()?;
        Ok(Self { pubkey, sig })
    }
}

/// Minimal, non-malleable, canonically-sorted UTXO transaction.
///
/// - If `coinbase_height.is_some()`: coinbase transaction (`inputs` & `auth` must be empty).
/// - Otherwise: normal spend transaction. `inputs`, `outputs`, and `auth` MUST be canonically sorted.
/// - `txid()` hashes ONLY the unsigned body (immune to SQIsign's non-SUF-CMA malleability).
/// - `wtxid()` hashes the full transaction including `auth` (committed in the block Merkle root).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub coinbase_height: Option<u64>,
    pub inputs: Vec<OutPoint>,
    pub outputs: Vec<Output>,
    pub auth: Vec<TxAuth>,
}

/// Information about a referenced UTXO bound into the sighash (0 extra bytes on-chain,
/// guarantees 100% reorg safety for compact OutPoint pointers and exact fee commitment).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Utxo {
    pub txid: Hash32,
    pub output: Output,
    pub is_coinbase: bool,
}

impl Transaction {
    pub fn is_coinbase(&self) -> bool {
        self.coinbase_height.is_some()
    }

    pub fn new_coinbase(height: u64, reward_addr: Hash32, amount: u64) -> Self {
        Self {
            coinbase_height: Some(height),
            inputs: Vec::new(),
            outputs: vec![Output::new_v1(reward_addr, amount)],
            auth: Vec::new(),
        }
    }

    /// Encode the unsigned transaction body (used for non-malleable `txid`).
    pub fn encode_body(&self, enc: &mut Encoder) {
        match self.coinbase_height {
            Some(h) => {
                enc.write_u8(1); // coinbase flag
                enc.write_varint(h);
            }
            None => {
                enc.write_u8(0); // normal tx flag
                enc.write_varint(self.inputs.len() as u64);
                for inp in &self.inputs {
                    inp.encode(enc);
                }
            }
        }
        enc.write_varint(self.outputs.len() as u64);
        for out in &self.outputs {
            out.encode(enc);
        }
    }

    /// Full canonical binary encoding (counts 1:1 toward the 1 MB block cap).
    pub fn encode(&self, enc: &mut Encoder) {
        self.encode_body(enc);
        if !self.is_coinbase() {
            enc.write_varint(self.auth.len() as u64);
            for a in &self.auth {
                a.encode(enc);
            }
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(320);
        self.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        let flag = dec.read_u8()?;
        let (coinbase_height, inputs) = match flag {
            1 => {
                let h = dec.read_varint()?;
                (Some(h), Vec::new())
            }
            0 => {
                let in_len = dec.read_varint_usize(MAX_TX_IO)?;
                let mut inputs = Vec::with_capacity(in_len.min(dec.remaining() / 3));
                for _ in 0..in_len {
                    inputs.push(OutPoint::decode(dec)?);
                }
                (None, inputs)
            }
            _ => {
                return Err(CodecError::OutOfBounds(format!(
                    "invalid tx type flag {flag}"
                )))
            }
        };

        let out_len = dec.read_varint_usize(MAX_TX_IO)?;
        let mut outputs = Vec::with_capacity(out_len.min(dec.remaining() / 34));
        for _ in 0..out_len {
            outputs.push(Output::decode(dec)?);
        }

        let auth = if coinbase_height.is_some() {
            Vec::new()
        } else {
            let auth_len = dec.read_varint_usize(MAX_TX_IO)?;
            let mut auth = Vec::with_capacity(auth_len.min(dec.remaining() / (PK_LEN + SIG_LEN)));
            for _ in 0..auth_len {
                auth.push(TxAuth::decode(dec)?);
            }
            auth
        };

        Ok(Self {
            coinbase_height,
            inputs,
            outputs,
            auth,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> CodecResult<Self> {
        let mut dec = Decoder::new(bytes);
        let tx = Self::decode(&mut dec)?;
        dec.ensure_eof()?;
        Ok(tx)
    }

    /// Non-malleable transaction ID (excludes signatures).
    pub fn txid(&self) -> Hash32 {
        let mut enc = Encoder::with_capacity(128);
        self.encode_body(&mut enc);
        blake3_domain(b"scruple-txid-v1", enc.as_slice())
    }

    /// Full transaction hash including signatures (committed in block header).
    pub fn wtxid(&self) -> Hash32 {
        let bytes = self.to_bytes();
        blake3_domain(b"scruple-wtxid-v1", &bytes)
    }

    /// Reorg-safe signature hash: binds `txid` AND the exact `(txid, amount, addr)` of every
    /// spent UTXO into the signed message at 0 extra bytes on-chain.
    pub fn sighash(&self, spent_utxos: &[Utxo]) -> Hash32 {
        assert_eq!(self.inputs.len(), spent_utxos.len());
        let mut enc = Encoder::with_capacity(64 + spent_utxos.len() * 48);
        enc.write_bytes(&self.txid());
        for u in spent_utxos {
            enc.write_bytes(&u.txid);
            u.output.encode(&mut enc);
        }
        blake3_domain(b"scruple-sighash-v1", enc.as_slice())
    }
}

/// Fixed 85-byte block header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u8,
    pub prev_hash: Hash32,
    pub merkle_root: Hash32,
    pub timestamp: u64,
    pub target_bits: u32,
    pub nonce: u64,
}

impl BlockHeader {
    pub const BYTE_LEN: usize = 1 + 32 + 32 + 8 + 4 + 8; // 85 bytes

    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_u8(self.version);
        enc.write_bytes(&self.prev_hash);
        enc.write_bytes(&self.merkle_root);
        enc.write_u64_le(self.timestamp);
        enc.write_u32_le(self.target_bits);
        enc.write_u64_le(self.nonce);
    }

    pub fn to_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut enc = Encoder::with_capacity(Self::BYTE_LEN);
        self.encode(&mut enc);
        enc.into_bytes().try_into().expect("85-byte header")
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        Ok(Self {
            version: dec.read_u8()?,
            prev_hash: dec.read_array::<32>()?,
            merkle_root: dec.read_array::<32>()?,
            timestamp: dec.read_u64_le()?,
            target_bits: dec.read_u32_le()?,
            nonce: dec.read_u64_le()?,
        })
    }

    /// Fast canonical header identifier (BLAKE3 over the 85-byte header).
    /// Note: PoW verification uses RandomX(header.to_bytes()), while block IDs use BLAKE3.
    pub fn block_hash(&self) -> Hash32 {
        blake3_domain(b"scruple-header-v1", &self.to_bytes())
    }
}

/// Full block: 85-byte header + transaction list (strictly <= 1 MB total serialized).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Commitment over both non-malleable txids and full wtxids.
    pub fn compute_merkle_root(txs: &[Transaction]) -> Hash32 {
        let txids: Vec<Hash32> = txs.iter().map(Transaction::txid).collect();
        let wtxids: Vec<Hash32> = txs.iter().map(Transaction::wtxid).collect();
        let tx_root = merkle_root(&txids);
        let wt_root = merkle_root(&wtxids);
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(&tx_root);
        combined[32..].copy_from_slice(&wt_root);
        blake3_domain(b"scruple-block-root-v1", &combined)
    }

    pub fn encode(&self, enc: &mut Encoder) {
        self.header.encode(enc);
        enc.write_varint(self.transactions.len() as u64);
        for tx in &self.transactions {
            tx.encode(enc);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(512);
        self.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CodecResult<Self> {
        let header = BlockHeader::decode(dec)?;
        let tx_count = dec.read_varint_usize(10_000)?;
        let mut transactions = Vec::with_capacity(tx_count.min(dec.remaining() / 3));
        for _ in 0..tx_count {
            transactions.push(Transaction::decode(dec)?);
        }
        Ok(Self {
            header,
            transactions,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> CodecResult<Self> {
        let mut dec = Decoder::new(bytes);
        let block = Self::decode(&mut dec)?;
        dec.ensure_eof()?;
        Ok(block)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_counts_reject_cleanly_without_large_prealloc() {
        // Normal tx claiming 1024 inputs with no input bytes left.
        let mut enc = Encoder::new();
        enc.write_u8(0);
        enc.write_varint(MAX_TX_IO as u64);
        assert!(matches!(
            Transaction::from_bytes(enc.as_slice()),
            Err(CodecError::UnexpectedEof)
        ));

        // Block header (85 zero bytes) + tx_count = 10_000 with no tx bytes left.
        let mut benc = Encoder::new();
        benc.write_bytes(&[0u8; BlockHeader::BYTE_LEN]);
        benc.write_varint(10_000);
        assert!(matches!(
            Block::from_bytes(benc.as_slice()),
            Err(CodecError::UnexpectedEof)
        ));
    }
}

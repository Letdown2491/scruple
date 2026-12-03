use rand::rngs::OsRng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sqisign_rs::{CompressedSignature, Level1, PublicKey, SigningKey};
use thiserror::Error;
use zeroize::Zeroize;

use crate::params::ADDR_VERSION_SQISIGN_L1;

/// SQIsign Round-3 Level 1 public key size in bytes.
pub const PK_LEN: usize = 83;
/// SQIsign Round-3 Level 1 compressed signature size in bytes.
pub const SIG_LEN: usize = 176;
/// 256-bit hash / address digest size.
pub const HASH_LEN: usize = 32;

pub type Hash32 = [u8; HASH_LEN];

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid public key encoding")]
    InvalidPublicKey,
    #[error("invalid secret key encoding")]
    InvalidSecretKey,
    #[error("invalid signature encoding")]
    InvalidSignatureEncoding,
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("signing failed")]
    SigningFailed,
}

/// Domain-separated BLAKE3 hash.
pub fn blake3_domain(domain: &[u8], data: &[u8]) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Derive a 32-byte v1 Scruple address hash from an 83-byte SQIsign Level 1 public key.
pub fn address_hash_from_pubkey(pk_bytes: &[u8; PK_LEN]) -> Hash32 {
    blake3_domain(b"scruple-addr-v1", pk_bytes)
}

/// Format a versioned Scruple address as human-readable hex: `xsl1:<64-hex-chars>`.
pub fn format_address(version: u8, hash: &Hash32) -> String {
    format!("xsl{version}:{}", hex::encode(hash))
}

/// Parse a formatted Scruple address (`xsl1:<hex>`) into `(version, hash)`.
pub fn parse_address(s: &str) -> Result<(u8, Hash32), String> {
    let (prefix, hex_part) = s
        .split_once(':')
        .ok_or_else(|| "address must look like xsl1:<64-hex>".to_string())?;
    let ver_str = prefix
        .strip_prefix("xsl")
        .ok_or_else(|| "address prefix must start with 'xsl'".to_string())?;
    if ver_str.is_empty()
        || !ver_str.bytes().all(|b| b.is_ascii_digit())
        || (ver_str.len() > 1 && ver_str.starts_with('0'))
    {
        return Err("invalid address version number".to_string());
    }
    let version: u8 = ver_str
        .parse()
        .map_err(|_| "invalid address version number".to_string())?;
    if version != ADDR_VERSION_SQISIGN_L1 {
        return Err(format!("unsupported address version {version}"));
    }
    if hex_part.len() != HASH_LEN * 2 {
        return Err("address hash must be 64 hex chars (32 bytes)".to_string());
    }
    let raw = hex::decode(hex_part).map_err(|e| format!("invalid hex in address: {e}"))?;
    let hash: Hash32 = raw
        .try_into()
        .map_err(|_| "address hash must be exactly 32 bytes".to_string())?;
    Ok((version, hash))
}

/// Compute a binary Merkle root over a list of 32-byte leaves using domain-separated BLAKE3.
pub fn merkle_root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<Hash32> = leaves
        .iter()
        .map(|leaf| blake3_domain(b"scruple-merkle-leaf", leaf))
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"scruple-merkle-node");
            hasher.update(&left);
            hasher.update(&right);
            next.push(*hasher.finalize().as_bytes());
        }
        level = next;
    }
    level[0]
}

/// Generate a fresh SQIsign Round-3 Level 1 keypair using OS randomness.
/// Returns `(pubkey_bytes [83], secret_key_bytes)`.
pub fn generate_keypair() -> ([u8; PK_LEN], Vec<u8>) {
    let mut rng = OsRng;
    let (pk, sk): (PublicKey<Level1>, SigningKey<Level1>) = sqisign_rs::generate(&mut rng);
    let pk_arr: [u8; PK_LEN] = pk
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("83-byte Level1 pk");
    let mut sk_zero = sk.to_bytes();
    let sk_bytes = std::mem::take(&mut *sk_zero);
    (pk_arr, sk_bytes)
}

/// Deterministically derive a SQIsign Round-3 Level 1 keypair from a 32-byte seed.
///
/// Uses `ChaCha20Rng::from_seed(seed)` feeding `sqisign_rs::generate(&mut rng)`.
/// Identical 32-byte seeds always yield byte-identical 83-byte public keys and
/// valid signing keys.
pub fn generate_keypair_from_seed(mut seed: [u8; 32]) -> ([u8; PK_LEN], Vec<u8>) {
    let mut rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    let (pk, sk): (PublicKey<Level1>, SigningKey<Level1>) = sqisign_rs::generate(&mut rng);
    let pk_arr: [u8; PK_LEN] = pk
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("83-byte Level1 pk");
    let mut sk_zero = sk.to_bytes();
    let sk_bytes = std::mem::take(&mut *sk_zero);
    (pk_arr, sk_bytes)
}

/// Derive a 32-byte child keygen seed from a 64-byte BIP-39 master seed and a
/// 32-bit derivation index using domain-separated BLAKE3 (`scruple-hd-v1`).
pub fn derive_child_seed(master_seed: &[u8; 64], index: u32) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"scruple-hd-v1");
    hasher.update(master_seed);
    hasher.update(&index.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Sign a message using a serialized SQIsign Level 1 secret key, returning a 176-byte compressed sig.
pub fn sign_message(sk_bytes: &[u8], msg: &[u8]) -> Result<[u8; SIG_LEN], CryptoError> {
    let sk = SigningKey::<Level1>::from_bytes(sk_bytes).map_err(|_| CryptoError::InvalidSecretKey)?;
    let mut rng = OsRng;
    let sig = sk.sign(msg, &mut rng).map_err(|_| CryptoError::SigningFailed)?;
    let compressed = sig.compress();
    let bytes = compressed.to_bytes();
    let arr: [u8; SIG_LEN] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::SigningFailed)?;
    Ok(arr)
}

/// Verify a 176-byte compressed SQIsign Level 1 signature against an 83-byte public key.
pub fn verify_signature(
    pk_bytes: &[u8; PK_LEN],
    msg: &[u8],
    sig_bytes: &[u8; SIG_LEN],
) -> Result<(), CryptoError> {
    let pk = PublicKey::<Level1>::from_bytes(pk_bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = CompressedSignature::<Level1>::from_bytes(sig_bytes)
        .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
    pk.verify_compressed(msg, &sig)
        .map_err(|_| CryptoError::VerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqisign_compressed_roundtrip() {
        let (pk, sk) = generate_keypair();
        let msg = b"scruple v0.1-alpha quantum-safe spend";
        let sig = sign_message(&sk, msg).expect("sign");
        verify_signature(&pk, msg, &sig).expect("verify");

        // Tampered message must fail.
        assert!(verify_signature(&pk, b"tampered", &sig).is_err());
    }

    #[test]
    fn deterministic_sqisign_keygen_from_seed() {
        let seed_a = [0x42u8; 32];
        let seed_b = [0x43u8; 32];

        let (pk1, sk1) = generate_keypair_from_seed(seed_a);
        let (pk2, sk2) = generate_keypair_from_seed(seed_a);

        // Same seed MUST produce byte-identical 83-byte pubkey and secret key.
        assert_eq!(pk1.len(), PK_LEN);
        assert_eq!(pk1, pk2);
        assert_eq!(sk1, sk2);

        // Derived keys produce valid signatures verifiable by either copy.
        let msg = b"scruple deterministic hd spend";
        let sig1 = sign_message(&sk1, msg).expect("sign1");
        let sig2 = sign_message(&sk2, msg).expect("sign2");
        verify_signature(&pk2, msg, &sig1).expect("verify sig1 against pk2");
        verify_signature(&pk1, msg, &sig2).expect("verify sig2 against pk1");
        assert!(verify_signature(&pk1, b"wrong msg", &sig1).is_err());

        // Distinct seed produces distinct public key.
        let (pk_b, _sk_b) = generate_keypair_from_seed(seed_b);
        assert_ne!(pk1, pk_b);
    }

    #[test]
    fn derive_child_seed_is_deterministic_and_unique() {
        let master_a = [0x11u8; 64];
        let master_b = [0x22u8; 64];

        let c0_first = derive_child_seed(&master_a, 0);
        let c0_second = derive_child_seed(&master_a, 0);
        let c1 = derive_child_seed(&master_a, 1);
        let c0_other_master = derive_child_seed(&master_b, 0);

        assert_eq!(c0_first, c0_second);
        assert_ne!(c0_first, c1);
        assert_ne!(c0_first, c0_other_master);
    }

    #[test]
    fn parse_address_rejects_noncanonical_variants() {
        let valid_hash = [0x12u8; 32];
        let valid = format_address(ADDR_VERSION_SQISIGN_L1, &valid_hash);
        assert_eq!(parse_address(&valid).unwrap(), (1, valid_hash));

        let hex64 = hex::encode(valid_hash);
        assert!(parse_address(&format!("xsl+1:{hex64}")).is_err());
        assert!(parse_address(&format!("xsl01:{hex64}")).is_err());
        assert!(parse_address(&format!("xsl 1:{hex64}")).is_err());
        assert!(parse_address(&format!("xsl2:{hex64}")).is_err());
        assert!(parse_address(&format!("xsl1:{}", &hex64[..62])).is_err());
        assert!(parse_address(&format!("xsl1:{hex64}00")).is_err());
        assert!(parse_address("btc1:abcd").is_err());
    }

    #[test]
    fn sqisign_rejects_malformed_encodings() {
        let (pk, sk) = generate_keypair();
        let msg = b"strict encoding test";
        let sig = sign_message(&sk, msg).expect("sign");
        verify_signature(&pk, msg, &sig).expect("valid sig");

        // All-0xff pk exceeds Fp modulus -> InvalidPublicKey.
        assert!(matches!(
            verify_signature(&[0xffu8; PK_LEN], msg, &sig),
            Err(CryptoError::InvalidPublicKey)
        ));

        // Corrupt compressed signature bits field (upper 4 bits must be zero) -> InvalidSignatureEncoding.
        let mut bad_bits = sig;
        bad_bits[SIG_LEN - 3] |= 0x80;
        assert!(matches!(
            verify_signature(&pk, msg, &bad_bits),
            Err(CryptoError::InvalidSignatureEncoding)
        ));

        // Flipping a bit in challenge/matrix fails verification.
        let mut tampered_sig = sig;
        tampered_sig[SIG_LEN - 4] ^= 0x01;
        assert!(verify_signature(&pk, msg, &tampered_sig).is_err());
    }
}

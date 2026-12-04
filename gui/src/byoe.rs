use zeroize::{Zeroize, Zeroizing};

use scruple::wallet::{
    entropy_from_coin_flips, entropy_from_dice_rolls, entropy_from_hex, entropy_from_text,
    estimate_coin_entropy_bits, estimate_dice_entropy_bits, MIN_COIN_FLIPS_PURE,
    MIN_DICE_ROLLS_PURE,
};

pub const TARGET_ENTROPY_BITS: f64 = 256.0;
pub const MIN_FREEFORM_BYTES_PURE: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropySource {
    OsRandom,
    DiceRolls,
    CoinFlips,
    RawHex,
    FreeformText,
}

impl EntropySource {
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            Self::OsRandom => "OS Random",
            Self::DiceRolls => "Dice Rolls (1-6)",
            Self::CoinFlips => "Coin Flips (H/T)",
            Self::RawHex => "Raw Hex (64)",
            Self::FreeformText => "Freeform Text",
        }
    }
}

/// Live status for rendering progress bars and validation hints in the Create Wallet dialog.
#[derive(Debug, Clone)]
pub struct EntropyStatus {
    pub valid: bool,
    pub bits: f64,
    pub ready: bool,
    pub message: String,
}

/// State for the Bring-Your-Own-Entropy (BYOE) seed wizard inside the Create Wallet dialog.
///
/// Automatically zeroizes user-entered entropy on drop.
pub struct ByoeWizardState {
    pub source: EntropySource,
    pub input: String,
    pub mix_os_rng: bool,
}

impl Default for ByoeWizardState {
    fn default() -> Self {
        Self {
            source: EntropySource::OsRandom,
            input: String::new(),
            mix_os_rng: true,
        }
    }
}

impl Drop for ByoeWizardState {
    fn drop(&mut self) {
        self.input.zeroize();
    }
}

impl ByoeWizardState {
    pub fn switch_source(&mut self, source: EntropySource) {
        if self.source != source {
            self.input.zeroize();
            self.source = source;
        }
    }

    pub fn clear_input(&mut self) {
        self.input.zeroize();
    }

    /// Evaluate live count, estimated Shannon entropy bits, and readiness for the UI.
    pub fn status(&self) -> EntropyStatus {
        match self.source {
            EntropySource::OsRandom => EntropyStatus {
                valid: true,
                bits: TARGET_ENTROPY_BITS,
                ready: true,
                message: "256-bit OS CSPRNG (recommended default)".into(),
            },
            EntropySource::DiceRolls => match estimate_dice_entropy_bits(&self.input) {
                Ok((count, bits)) => {
                    let ready = if self.mix_os_rng {
                        count > 0
                    } else {
                        count >= MIN_DICE_ROLLS_PURE
                    };
                    let msg = if self.mix_os_rng {
                        format!("{count} rolls ({bits:.1} / 256 bits) + 256-bit OS RNG")
                    } else if count >= MIN_DICE_ROLLS_PURE {
                        format!(
                            "{count} / {MIN_DICE_ROLLS_PURE} rolls ({bits:.1} bits) — ready (deterministic)"
                        )
                    } else {
                        format!(
                            "{count} / {MIN_DICE_ROLLS_PURE} rolls ({bits:.1} / 256 bits) — need {} more",
                            MIN_DICE_ROLLS_PURE - count
                        )
                    };
                    EntropyStatus {
                        valid: true,
                        bits: bits.min(TARGET_ENTROPY_BITS),
                        ready,
                        message: msg,
                    }
                }
                Err(e) => EntropyStatus {
                    valid: false,
                    bits: 0.0,
                    ready: false,
                    message: e.to_string(),
                },
            },
            EntropySource::CoinFlips => match estimate_coin_entropy_bits(&self.input) {
                Ok((count, bits)) => {
                    let ready = if self.mix_os_rng {
                        count > 0
                    } else {
                        count >= MIN_COIN_FLIPS_PURE
                    };
                    let msg = if self.mix_os_rng {
                        format!("{count} flips ({bits:.0} / 256 bits) + 256-bit OS RNG")
                    } else if count >= MIN_COIN_FLIPS_PURE {
                        format!(
                            "{count} / {MIN_COIN_FLIPS_PURE} flips ({bits:.0} bits) — ready (deterministic)"
                        )
                    } else {
                        format!(
                            "{count} / {MIN_COIN_FLIPS_PURE} flips ({bits:.0} / 256 bits) — need {} more",
                            MIN_COIN_FLIPS_PURE - count
                        )
                    };
                    EntropyStatus {
                        valid: true,
                        bits: bits.min(TARGET_ENTROPY_BITS),
                        ready,
                        message: msg,
                    }
                }
                Err(e) => EntropyStatus {
                    valid: false,
                    bits: 0.0,
                    ready: false,
                    message: e.to_string(),
                },
            },
            EntropySource::RawHex => {
                let cleaned = Zeroizing::new(
                    self.input
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect::<String>(),
                );
                let cleaned_hex = cleaned
                    .strip_prefix("0x")
                    .or_else(|| cleaned.strip_prefix("0X"))
                    .unwrap_or(cleaned.as_str());
                let bad_char = cleaned_hex.chars().any(|c| !c.is_ascii_hexdigit());
                let len = cleaned_hex.len();
                let bits = ((len as f64) * 4.0).min(TARGET_ENTROPY_BITS);
                if bad_char {
                    EntropyStatus {
                        valid: false,
                        bits: 0.0,
                        ready: false,
                        message: "Invalid hex character (expected 0-9, a-f)".into(),
                    }
                } else {
                    let ready = len == 64;
                    let msg = if ready {
                        if self.mix_os_rng {
                            "64 / 64 hex chars (256 bits) + 256-bit OS RNG".into()
                        } else {
                            "64 / 64 hex chars (256 bits) — exact BIP-39 vector (deterministic)"
                                .into()
                        }
                    } else {
                        format!("{len} / 64 hex chars ({bits:.0} / 256 bits)")
                    };
                    EntropyStatus {
                        valid: true,
                        bits,
                        ready,
                        message: msg,
                    }
                }
            }
            EntropySource::FreeformText => {
                let bytes = self.input.as_bytes().len();
                let ready = if self.mix_os_rng {
                    bytes > 0
                } else {
                    bytes >= MIN_FREEFORM_BYTES_PURE
                };
                let bits = ((bytes as f64) * 8.0).min(TARGET_ENTROPY_BITS);
                let msg = if self.mix_os_rng {
                    format!("{bytes} bytes entered + 256-bit OS RNG")
                } else if bytes >= MIN_FREEFORM_BYTES_PURE {
                    format!("{bytes} / {MIN_FREEFORM_BYTES_PURE}+ bytes — ready (deterministic)")
                } else {
                    format!(
                        "{bytes} / {MIN_FREEFORM_BYTES_PURE} bytes minimum in pure deterministic mode"
                    )
                };
                EntropyStatus {
                    valid: true,
                    bits,
                    ready,
                    message: msg,
                }
            }
        }
    }

    /// Derive the final 32-byte BIP-39 entropy (returns `Ok(None)` when `OsRandom` is selected,
    /// signaling the caller to use `Wallet::create_new()` directly).
    pub fn derive_entropy(&self) -> Result<Option<[u8; 32]>, String> {
        match self.source {
            EntropySource::OsRandom => Ok(None),
            EntropySource::DiceRolls => entropy_from_dice_rolls(&self.input, self.mix_os_rng)
                .map(Some)
                .map_err(|e| e.to_string()),
            EntropySource::CoinFlips => entropy_from_coin_flips(&self.input, self.mix_os_rng)
                .map(Some)
                .map_err(|e| e.to_string()),
            EntropySource::RawHex => {
                let cleaned = Zeroizing::new(
                    self.input
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect::<String>(),
                );
                entropy_from_hex(cleaned.as_str(), self.mix_os_rng)
                    .map(Some)
                    .map_err(|e| e.to_string())
            }
            EntropySource::FreeformText => entropy_from_text(&self.input, self.mix_os_rng)
                .map(Some)
                .map_err(|e| e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_dice_requires_99_rolls_and_is_deterministic() {
        let mut wiz = ByoeWizardState {
            source: EntropySource::DiceRolls,
            input: "123456".repeat(10), // 60 rolls
            mix_os_rng: false,
        };
        assert!(!wiz.status().ready);
        assert!(wiz.derive_entropy().is_err());

        wiz.input = "123456".repeat(17); // 102 rolls
        assert!(wiz.status().ready);
        let e1 = wiz.derive_entropy().unwrap().unwrap();
        let e2 = wiz.derive_entropy().unwrap().unwrap();
        assert_eq!(e1, e2);
    }

    #[test]
    fn pure_coins_requires_256_flips_and_is_deterministic() {
        let mut wiz = ByoeWizardState {
            source: EntropySource::CoinFlips,
            input: "HT".repeat(64), // 128 flips
            mix_os_rng: false,
        };
        assert!(!wiz.status().ready);
        assert!(wiz.derive_entropy().is_err());

        wiz.input = "HT".repeat(128); // 256 flips
        assert!(wiz.status().ready);
        let e1 = wiz.derive_entropy().unwrap().unwrap();
        let e2 = wiz.derive_entropy().unwrap().unwrap();
        assert_eq!(e1, e2);
    }

    #[test]
    fn raw_hex_pure_vector_exact() {
        let wiz = ByoeWizardState {
            source: EntropySource::RawHex,
            input: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".into(),
            mix_os_rng: false,
        };
        assert!(wiz.status().ready);
        let ent = wiz.derive_entropy().unwrap().unwrap();
        assert_eq!(ent[0], 0x00);
        assert_eq!(ent[31], 0x1f);
    }

    #[test]
    fn raw_hex_with_internal_whitespace_matches_status_and_vector() {
        let spaced = ByoeWizardState {
            source: EntropySource::RawHex,
            input:
                "00010203 04050607 08090a0b 0c0d0e0f\n10111213 14151617 18191a1b 1c1d1e1f".into(),
            mix_os_rng: false,
        };
        let status = spaced.status();
        assert!(status.valid);
        assert!(status.ready);
        let ent = spaced.derive_entropy().unwrap().unwrap();
        assert_eq!(ent[0], 0x00);
        assert_eq!(ent[15], 0x0f);
        assert_eq!(ent[16], 0x10);
        assert_eq!(ent[31], 0x1f);
    }

    #[test]
    fn mixed_os_rng_produces_distinct_entropy() {
        let wiz = ByoeWizardState {
            source: EntropySource::FreeformText,
            input: "my seed phrase salt".into(),
            mix_os_rng: true,
        };
        assert!(wiz.status().ready);
        let e1 = wiz.derive_entropy().unwrap().unwrap();
        let e2 = wiz.derive_entropy().unwrap().unwrap();
        assert_ne!(e1, e2);
    }
}

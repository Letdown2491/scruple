use std::path::Path;

use scruple::crypto::{format_address, parse_address};
use scruple::params::{MAX_MULTISIG_KEYS, MIN_RELAY_FEE_PER_BYTE};
use scruple::rpc::SpendableUtxo;
use scruple::types::{OutPoint, Utxo};
use scruple::wallet::{MultisigDescriptor, PartialTx, Wallet};

/// UI & domain state for the Multisig / Cosign tab.
pub struct MultisigState {
    // --- Vault derivation (M-of-N xsl2:) ---
    pub threshold: u8,
    pub pubkeys_text: String,
    pub local_key_idx: usize,
    pub derived_descriptor: Option<MultisigDescriptor>,
    pub derived_address: Option<String>,
    pub derive_error: Option<String>,
    pub vault_utxos: Vec<SpendableUtxo>,
    pub vault_error: Option<String>,
    // --- Propose PartialTx from vault ---
    pub propose_to: String,
    pub propose_amount: String,
    pub propose_fee_rate: u64,
    // --- PartialTx Cosign workflow ---
    pub partial_json_input: String,
    pub partial_file_path: String,
    pub partial_tx: Option<PartialTx>,
    pub partial_error: Option<String>,
    pub merge_json_input: String,
    pub merge_file_path: String,
    pub save_file_path: String,
}

impl Default for MultisigState {
    fn default() -> Self {
        Self {
            threshold: 2,
            pubkeys_text: String::new(),
            local_key_idx: 0,
            derived_descriptor: None,
            derived_address: None,
            derive_error: None,
            vault_utxos: Vec::new(),
            vault_error: None,
            propose_to: String::new(),
            propose_amount: String::new(),
            propose_fee_rate: MIN_RELAY_FEE_PER_BYTE,
            partial_json_input: String::new(),
            partial_file_path: String::new(),
            partial_tx: None,
            partial_error: None,
            merge_json_input: String::new(),
            merge_file_path: String::new(),
            save_file_path: String::from("./partial-tx.json"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PartialTxSummary {
    pub txid_hex: String,
    pub sighash_hex: String,
    pub total_in: u64,
    pub total_out: u64,
    pub fee: u64,
    pub progress: Vec<(String, usize, usize)>,
    pub ready_to_finalize: bool,
}

impl MultisigState {
    /// Parse cosigner pubkeys (one 166-char hex string per non-empty line) and derive
    /// the canonical M-of-N `xsl2:` vault descriptor & address.
    pub fn derive_vault(&mut self) -> Result<(MultisigDescriptor, String), String> {
        let keys = parse_pubkey_lines(&self.pubkeys_text);
        if keys.is_empty() {
            let msg = "Add at least one 83-byte (166-hex) cosigner public key".to_string();
            self.derived_descriptor = None;
            self.derived_address = None;
            self.derive_error = Some(msg.clone());
            return Err(msg);
        }
        if keys.len() > MAX_MULTISIG_KEYS {
            let msg = format!("At most {MAX_MULTISIG_KEYS} cosigner keys are supported");
            self.derived_descriptor = None;
            self.derived_address = None;
            self.derive_error = Some(msg.clone());
            return Err(msg);
        }
        let desc =
            MultisigDescriptor::from_hex(self.threshold, &keys).map_err(|e| e.to_string())?;
        let addr = desc.address().map_err(|e| e.to_string())?;
        self.derived_descriptor = Some(desc.clone());
        self.derived_address = Some(addr.clone());
        self.derive_error = None;
        Ok((desc, addr))
    }

    /// Append a cosigner pubkey hex line if not already present.
    pub fn append_pubkey_hex(&mut self, pubkey_hex: &str) -> bool {
        let trimmed = pubkey_hex.trim();
        if trimmed.is_empty() {
            return false;
        }
        let existing = parse_pubkey_lines(&self.pubkeys_text);
        if existing.iter().any(|k| k.eq_ignore_ascii_case(trimmed)) {
            return false;
        }
        if !self.pubkeys_text.is_empty() && !self.pubkeys_text.ends_with('\n') {
            self.pubkeys_text.push('\n');
        }
        self.pubkeys_text.push_str(trimmed);
        self.pubkeys_text.push('\n');
        true
    }

    /// Load and validate a `PartialTx` from raw JSON text.
    pub fn load_partial_json(&mut self, json_str: &str) -> Result<(), String> {
        let partial: PartialTx = serde_json::from_str(json_str.trim())
            .map_err(|e| format!("invalid PartialTx JSON: {e}"))?;
        partial.validate().map_err(|e| e.to_string())?;
        let pretty =
            serde_json::to_string_pretty(&partial).unwrap_or_else(|_| json_str.to_string());
        self.partial_json_input = pretty;
        self.partial_tx = Some(partial);
        self.partial_error = None;
        Ok(())
    }

    /// Load and validate a `PartialTx` from a file path.
    pub fn load_partial_file(&mut self, path: &Path) -> Result<(), String> {
        let partial = PartialTx::load(path).map_err(|e| e.to_string())?;
        let pretty = serde_json::to_string_pretty(&partial).map_err(|e| e.to_string())?;
        self.partial_json_input = pretty;
        self.partial_tx = Some(partial);
        self.partial_error = None;
        Ok(())
    }

    /// Sign the loaded `PartialTx` with the active wallet and refresh the JSON view.
    pub fn sign_loaded(&mut self, wallet: &Wallet) -> Result<usize, String> {
        let partial = self
            .partial_tx
            .as_mut()
            .ok_or_else(|| "Load a PartialTx first".to_string())?;
        let added = partial
            .sign_with_wallet(wallet)
            .map_err(|e| e.to_string())?;
        if let Ok(pretty) = serde_json::to_string_pretty(partial) {
            self.partial_json_input = pretty;
        }
        self.partial_error = None;
        Ok(added)
    }

    /// Merge cosigner signatures from another `PartialTx` JSON string.
    pub fn merge_json(&mut self, other_json: &str) -> Result<usize, String> {
        let other: PartialTx = serde_json::from_str(other_json.trim())
            .map_err(|e| format!("invalid cosigner PartialTx JSON: {e}"))?;
        other.validate().map_err(|e| e.to_string())?;
        let partial = self
            .partial_tx
            .as_mut()
            .ok_or_else(|| "Load a base PartialTx first".to_string())?;
        let added = partial
            .merge_signatures(&other)
            .map_err(|e| e.to_string())?;
        if let Ok(pretty) = serde_json::to_string_pretty(partial) {
            self.partial_json_input = pretty;
        }
        self.partial_error = None;
        Ok(added)
    }

    /// Merge cosigner signatures from another `PartialTx` file on disk.
    pub fn merge_file(&mut self, path: &Path) -> Result<usize, String> {
        let other = PartialTx::load(path).map_err(|e| e.to_string())?;
        let partial = self
            .partial_tx
            .as_mut()
            .ok_or_else(|| "Load a base PartialTx first".to_string())?;
        let added = partial
            .merge_signatures(&other)
            .map_err(|e| e.to_string())?;
        if let Ok(pretty) = serde_json::to_string_pretty(partial) {
            self.partial_json_input = pretty;
        }
        self.partial_error = None;
        Ok(added)
    }

    /// Propose a new `PartialTx` spending the currently derived vault's mature UTXOs.
    pub fn propose_vault_spend(
        &mut self,
        recipient: &str,
        amount_grains: u64,
        fee_rate: u64,
    ) -> Result<u64, String> {
        let desc = self
            .derived_descriptor
            .clone()
            .ok_or_else(|| "Derive a valid xsl2: vault first".to_string())?;
        let (recipient_version, recipient_hash) = parse_address(recipient.trim())
            .map_err(|e| format!("invalid recipient address: {e}"))?;
        let mature: Vec<(OutPoint, Utxo)> = self
            .vault_utxos
            .iter()
            .filter(|s| s.mature)
            .map(|s| (s.outpoint, s.utxo.clone()))
            .collect();
        if mature.is_empty() {
            return Err(
                "No mature UTXOs fetched for this vault (click Refresh Vault UTXOs)".into(),
            );
        }
        let rate = fee_rate.max(MIN_RELAY_FEE_PER_BYTE);
        let est_bytes = 16 + mature.len() * 12 + 2 * 43 + desc.auth_encoded_len();
        let fee = (est_bytes as u64)
            .saturating_mul(rate)
            .max(est_bytes as u64);
        let partial = PartialTx::propose(
            desc,
            &mature,
            recipient_version,
            recipient_hash,
            amount_grains,
            fee,
        )
        .map_err(|e| e.to_string())?;
        let pretty = serde_json::to_string_pretty(&partial).map_err(|e| e.to_string())?;
        self.partial_json_input = pretty;
        self.partial_tx = Some(partial);
        self.partial_error = None;
        Ok(fee)
    }

    pub fn summary(&self) -> Option<Result<PartialTxSummary, String>> {
        let partial = self.partial_tx.as_ref()?;
        Some(summarize_partial_tx(partial))
    }
}

pub fn parse_pubkey_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect()
}

pub fn summarize_partial_tx(partial: &PartialTx) -> Result<PartialTxSummary, String> {
    let sighash = partial.sighash().map_err(|e| e.to_string())?;
    let txid = partial.txid();
    let total_in: u64 = partial
        .spent_inputs
        .iter()
        .try_fold(0u64, |acc, i| acc.checked_add(i.utxo.output.amount))
        .ok_or_else(|| "input sum overflow".to_string())?;
    let total_out: u64 = partial
        .outputs
        .iter()
        .try_fold(0u64, |acc, o| acc.checked_add(o.amount))
        .ok_or_else(|| "output sum overflow".to_string())?;
    let fee = total_in.saturating_sub(total_out);
    let progress = partial.signature_progress().map_err(|e| e.to_string())?;
    let ready_to_finalize = !progress.is_empty()
        && progress
            .iter()
            .all(|(_, valid, required)| *required > 0 && *valid >= *required);
    Ok(PartialTxSummary {
        txid_hex: hex::encode(txid),
        sighash_hex: hex::encode(sighash),
        total_in,
        total_out,
        fee,
        progress,
        ready_to_finalize,
    })
}

pub fn format_output_addr(version: u8, hash: &[u8; 32]) -> String {
    format_address(version, hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::params::GRAINS_PER_SCRUPLE;
    use scruple::types::Output;

    #[test]
    fn multisig_derive_sign_merge_finalize_roundtrip() {
        let (w1, _) = Wallet::create_new();
        let (w2, _) = Wallet::create_new();
        let (w3, _) = Wallet::create_new();

        let mut ms = MultisigState {
            threshold: 2,
            ..Default::default()
        };
        assert!(ms.append_pubkey_hex(&w1.keys[0].pubkey_hex));
        assert!(!ms.append_pubkey_hex(&w1.keys[0].pubkey_hex));
        assert!(ms.append_pubkey_hex(&w2.keys[0].pubkey_hex));
        assert!(ms.append_pubkey_hex(&w3.keys[0].pubkey_hex));

        let (desc, vault_addr) = ms.derive_vault().expect("derive 2-of-3 vault");
        assert!(vault_addr.starts_with("xsl2:"));

        let vault_hash = desc.addr_hash().unwrap();
        let op = OutPoint {
            height: 10,
            tx_index: 0,
            out_index: 0,
        };
        let utxo = Utxo {
            txid: [1u8; 32],
            output: Output::new_v2(vault_hash, 2 * GRAINS_PER_SCRUPLE),
            is_coinbase: false,
        };
        ms.vault_utxos = vec![SpendableUtxo {
            outpoint: op,
            utxo,
            mature: true,
        }];

        let recipient = &w3.keys[0].address;
        let fee = ms
            .propose_vault_spend(recipient, GRAINS_PER_SCRUPLE, MIN_RELAY_FEE_PER_BYTE)
            .expect("propose spend");
        assert!(fee > 0);

        let base_json = ms.partial_json_input.clone();

        // Sign with wallet 1
        assert_eq!(ms.sign_loaded(&w1).expect("sign w1"), 1);
        let sum1 = ms.summary().unwrap().unwrap();
        assert!(!sum1.ready_to_finalize);
        assert_eq!(sum1.progress[0].1, 1);
        assert_eq!(sum1.progress[0].2, 2);

        // Cosigner 2 signs independently from base JSON
        let mut ms2 = MultisigState::default();
        ms2.load_partial_json(&base_json).expect("load base");
        assert_eq!(ms2.sign_loaded(&w2).expect("sign w2"), 1);
        let cosigned_json = ms2.partial_json_input.clone();

        // Merge cosigner 2 into ms
        assert_eq!(ms.merge_json(&cosigned_json).expect("merge w2"), 1);
        let sum2 = ms.summary().unwrap().unwrap();
        assert!(sum2.ready_to_finalize);
        assert_eq!(sum2.progress[0].1, 2);
        assert_eq!(sum2.progress[0].2, 2);

        // Finalize produces valid transaction
        let tx = ms
            .partial_tx
            .as_ref()
            .unwrap()
            .finalize()
            .expect("finalize");
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.auth.len(), 1);
    }
}

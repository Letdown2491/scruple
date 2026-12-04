//! Comprehensive integration tests for native `xsl2:` M-of-N SQIsign multisig:
//! - 2-of-3 address derivation, v1 -> v2 funding, mining directly to an `xsl2:` coinbase vault,
//!   and offline `PartialTx` propose -> sign -> sign -> finalize -> mempool -> block confirmation.
//! - Mixed transaction spending both an `xsl1:` input and an `xsl2:` input in one transaction.
//! - Adversarial consensus & wire-decode rejections and non-malleability verification.
//! - Explorer RPC (`get_tx` & `get_block verbose: true`) displaying `xsl2:` inputs & outputs.
//! - Full CLI end-to-end smoke test (`wallet pubkey`, `multisig address`, `propose`, `sign`, `finalize --broadcast`).

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use scruple::chain::{ChainConfig, ChainError, ChainState};
use scruple::codec::{CodecError, Decoder, Encoder};
use scruple::crypto::{
    format_address, multisig_address_hash, parse_address, sign_message, CryptoError, PK_LEN,
    SIG_LEN,
};
use scruple::p2p::NodeContext;
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
    BLOCK_REWARD, MAX_MULTISIG_KEYS,
};
use scruple::pow::RandomXEngine;
use scruple::rpc::{call_rpc, start_rpc_with_addr};
use scruple::types::{Output, Transaction, TxAuth};
use scruple::wallet::{MultisigDescriptor, PartialTx, Wallet};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple_it_multisig_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn multisig_2of3_full_lifecycle_fund_mine_and_spend() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let (bob, _) = Wallet::create_new();
    let (c1, _) = Wallet::create_new();
    let (c2, _) = Wallet::create_new();
    let (c3, _) = Wallet::create_new();

    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = bob.keys[0].addr_hash().unwrap();

    let pk1 = c1.keys[0].pubkey_bytes().unwrap();
    let pk2 = c2.keys[0].pubkey_bytes().unwrap();
    let pk3 = c3.keys[0].pubkey_bytes().unwrap();

    // 1. Canonical 2-of-3 xsl2: address derivation (order-independent across cosigners).
    let desc = MultisigDescriptor::new(2, vec![pk3, pk1, pk2]).expect("2-of-3 descriptor");
    let desc_reordered =
        MultisigDescriptor::new(2, vec![pk2, pk3, pk1]).expect("reordered descriptor");
    assert_eq!(desc, desc_reordered);
    let vault_addr = desc.address().unwrap();
    let vault_hash = desc.addr_hash().unwrap();
    assert!(vault_addr.starts_with("xsl2:"));
    assert_eq!(
        parse_address(&vault_addr).unwrap(),
        (ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash)
    );

    // 2. Mine Block 1 directly to the xsl2: coinbase vault, then Blocks 2..=4 to Alice so
    //    both the vault coinbase (height 1) and Alice's coinbase (height 2) are mature.
    let (b1, h1, _) = chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
        .expect("mine directly to xsl2: vault");
    assert_eq!(h1, 1);
    assert_eq!(
        b1.transactions[0].outputs[0].addr_version,
        ADDR_VERSION_MULTISIG_SQISIGN_L1
    );
    assert_eq!(b1.transactions[0].outputs[0].addr_hash, vault_hash);
    assert_eq!(b1.transactions[0].outputs[0].amount, BLOCK_REWARD);

    for _ in 0..3 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    assert_eq!(chain.height(), 4);

    // 3. Send 0.6 XSL from single-sig Alice (xsl1:) to the 2-of-3 vault (xsl2:).
    let mut alice_utxos = chain.utxos_for_addresses(&[alice_hash]);
    alice_utxos.sort_by_key(|(op, _)| *op);
    let fund_tx = alice
        .build_and_sign_tx_to(
            &[alice_utxos[0].clone()],
            ADDR_VERSION_MULTISIG_SQISIGN_L1,
            vault_hash,
            60_000_000,
            100_000,
        )
        .expect("single-sig wallet send to xsl2:");
    assert!(fund_tx
        .outputs
        .iter()
        .any(|o| o.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
            && o.addr_hash == vault_hash
            && o.amount == 60_000_000));
    let (fund_txid, fund_fee) = chain
        .add_to_mempool(fund_tx.clone())
        .expect("mempool accept v1->v2 funding tx");
    assert_eq!(fund_fee, 100_000);
    let (b5, h5, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
    assert_eq!(h5, 5);
    assert!(b5.transactions.iter().any(|t| t.txid() == fund_txid));

    // Vault now holds 2 UTXOs: 1.0 XSL (mature coinbase from block 1) + 0.6 XSL (from block 5) = 1.6 XSL.
    let vault_utxos = chain.utxos_for_addresses(&[vault_hash]);
    assert_eq!(vault_utxos.len(), 2);
    let vault_balance: u64 = vault_utxos.iter().map(|(_, u)| u.output.amount).sum();
    assert_eq!(vault_balance, BLOCK_REWARD + 60_000_000);

    // 4. Propose spending 1.25 XSL (forces consuming BOTH the coinbase vault UTXO and the funded UTXO,
    //    with 0.348 XSL change returning to the xsl2: vault, 0.002 XSL fee) via offline JSON handoff.
    let dir = temp_dir("lifecycle_json");
    let partial_path = dir.join("partial.json");
    let send_amount = 125_000_000u64;
    let fee = 200_000u64;
    let partial = PartialTx::propose(
        desc.clone(),
        &vault_utxos,
        ADDR_VERSION_SQISIGN_L1,
        bob_hash,
        send_amount,
        fee,
    )
    .expect("propose 2-input vault spend");
    assert_eq!(partial.spent_inputs.len(), 2);
    assert_eq!(partial.inputs().len(), 2);
    assert_eq!(partial.outputs.len(), 2);
    assert!(partial.finalize().is_err(), "0-of-3 must not finalize");
    partial.save(&partial_path).unwrap();

    // Cosigner 1 signs offline.
    let mut step1 = PartialTx::load(&partial_path).unwrap();
    assert_eq!(step1.sign_with_wallet(&c1).unwrap(), 1);
    assert_eq!(
        step1.sign_with_wallet(&c1).unwrap(),
        0,
        "re-signing must be idempotent"
    );
    assert!(step1.finalize().is_err(), "1-of-3 must not finalize");
    step1.save(&partial_path).unwrap();

    // Non-cosigner (Alice) adds 0 signatures.
    let mut step_non = PartialTx::load(&partial_path).unwrap();
    assert_eq!(step_non.sign_with_wallet(&alice).unwrap(), 0);

    // Cosigner 2 signs offline -> 2-of-3 satisfied -> finalize!
    let mut step2 = PartialTx::load(&partial_path).unwrap();
    assert_eq!(step2.sign_with_wallet(&c2).unwrap(), 1);
    let final_tx = step2.finalize().expect("finalize 2-of-3");
    assert_eq!(final_tx.txid(), partial.txid());
    // Spending 2 UTXOs belonging to the SAME xsl2: vault requires only ONE deduplicated TxAuth::Multisig entry!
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
            assert!(sigs[0].0 < sigs[1].0);
        }
        other => panic!("expected Multisig auth, got {other:?}"),
    }

    // Exact wire roundtrip.
    let raw = final_tx.to_bytes();
    assert_eq!(Transaction::from_bytes(&raw).unwrap(), final_tx);

    // 5. Submit to mempool and confirm in Block 6!
    let (ms_txid, ms_fee) = chain
        .add_to_mempool(final_tx.clone())
        .expect("mempool accept multisig spend");
    assert_eq!(ms_fee, fee);
    let (b6, h6, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
    assert_eq!(h6, 6);
    assert!(b6.transactions.iter().any(|t| t.txid() == ms_txid));

    // Verify final UTXO balances: Bob received 1.25 XSL; vault received exact change back as xsl2:.
    let bob_utxos = chain.utxos_for_addresses(&[bob_hash]);
    assert_eq!(bob_utxos.len(), 1);
    assert_eq!(bob_utxos[0].1.output.addr_version, ADDR_VERSION_SQISIGN_L1);
    assert_eq!(bob_utxos[0].1.output.amount, send_amount);

    let vault_after = chain.utxos_for_addresses(&[vault_hash]);
    assert_eq!(vault_after.len(), 1);
    assert_eq!(
        vault_after[0].1.output.addr_version,
        ADDR_VERSION_MULTISIG_SQISIGN_L1
    );
    assert_eq!(
        vault_after[0].1.output.amount,
        vault_balance - send_amount - fee
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multisig_mixed_v1_and_v2_inputs_in_single_tx() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (alice, _) = Wallet::create_new();
    let (c1, _) = Wallet::create_new();
    let (c2, _) = Wallet::create_new();
    let (c3, _) = Wallet::create_new();
    let (dave, _) = Wallet::create_new();

    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let dave_hash = dave.keys[0].addr_hash().unwrap();

    let desc = MultisigDescriptor::new(
        2,
        vec![
            c1.keys[0].pubkey_bytes().unwrap(),
            c2.keys[0].pubkey_bytes().unwrap(),
            c3.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let vault_hash = desc.addr_hash().unwrap();

    // Block 1 -> xsl2: vault; Block 2 -> xsl1: Alice; Blocks 3 & 4 -> maturity padding.
    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
        .unwrap();
    chain.mine_one_block(alice_hash, &mut pow).unwrap();
    chain.mine_one_block(dave_hash, &mut pow).unwrap();
    chain.mine_one_block(dave_hash, &mut pow).unwrap();

    let alice_utxos = chain.utxos_for_addresses(&[alice_hash]);
    let vault_utxos = chain.utxos_for_addresses(&[vault_hash]);
    assert_eq!(alice_utxos.len(), 1);
    assert_eq!(vault_utxos.len(), 1);

    // Build a mixed transaction spending BOTH Alice's xsl1: UTXO and the xsl2: vault UTXO,
    // paying 1.5 XSL to Dave (xsl1:) and 0.498 XSL back to the xsl2: vault (0.002 XSL fee).
    let mixed_inputs = vec![alice_utxos[0].clone(), vault_utxos[0].clone()];
    let total_in = 2 * BLOCK_REWARD;
    let fee = 200_000u64;
    let dave_amt = 150_000_000u64;
    let vault_change = total_in - dave_amt - fee;

    let base_partial = PartialTx::new_custom(
        &mixed_inputs,
        vec![
            Output::new_v1(dave_hash, dave_amt),
            Output::new_v2(vault_hash, vault_change),
        ],
        vec![desc.clone()],
    )
    .expect("build mixed v1+v2 PartialTx");

    // Test parallel signing & signature merging: branch A signed by Alice + c1, branch B signed by c3.
    let mut branch_a = base_partial.clone();
    let mut branch_b = base_partial.clone();
    assert_eq!(branch_a.sign_with_wallet(&alice).unwrap(), 1);
    assert_eq!(branch_a.sign_with_wallet(&c1).unwrap(), 1);
    assert_eq!(branch_b.sign_with_wallet(&c3).unwrap(), 1);

    assert!(branch_a.finalize().is_err());
    assert_eq!(branch_a.merge_signatures(&branch_b).unwrap(), 1);

    let mixed_tx = branch_a.finalize().expect("finalize merged mixed v1+v2 tx");
    assert_eq!(mixed_tx.inputs.len(), 2);
    assert_eq!(mixed_tx.auth.len(), 2);
    // Auth entries MUST be strictly sorted by (addr_version, addr_hash): v1 first, then v2!
    assert_eq!(mixed_tx.auth[0].addr_version(), ADDR_VERSION_SQISIGN_L1);
    assert_eq!(mixed_tx.auth[0].addr_hash(), alice_hash);
    assert_eq!(
        mixed_tx.auth[1].addr_version(),
        ADDR_VERSION_MULTISIG_SQISIGN_L1
    );
    assert_eq!(mixed_tx.auth[1].addr_hash(), vault_hash);

    // Wire roundtrip of mixed tx.
    let raw = mixed_tx.to_bytes();
    assert_eq!(Transaction::from_bytes(&raw).unwrap(), mixed_tx);

    // Mempool accept & confirm in block 5.
    let (txid, paid_fee) = chain
        .add_to_mempool(mixed_tx.clone())
        .expect("mempool accept mixed v1+v2 tx");
    assert_eq!(paid_fee, fee);
    let (b5, h5, _) = chain.mine_one_block(dave_hash, &mut pow).unwrap();
    assert_eq!(h5, 5);
    assert!(b5.transactions.iter().any(|t| t.txid() == txid));

    assert!(chain.utxos_for_addresses(&[alice_hash]).is_empty());
    let vault_after = chain.utxos_for_addresses(&[vault_hash]);
    assert_eq!(vault_after.len(), 1);
    assert_eq!(vault_after[0].1.output.amount, vault_change);
}

#[test]
fn multisig_adversarial_rejections_and_non_malleability() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (c1, _) = Wallet::create_new();
    let (c2, _) = Wallet::create_new();
    let (c3, _) = Wallet::create_new();
    let (other1, _) = Wallet::create_new();
    let (other2, _) = Wallet::create_new();
    let (other3, _) = Wallet::create_new();
    let (recipient, _) = Wallet::create_new();
    let recipient_hash = recipient.keys[0].addr_hash().unwrap();

    // Canonical 2-of-3 vault descriptor.
    let desc = MultisigDescriptor::new(
        2,
        vec![
            c1.keys[0].pubkey_bytes().unwrap(),
            c2.keys[0].pubkey_bytes().unwrap(),
            c3.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let vault_hash = desc.addr_hash().unwrap();

    // Mine Block 1 to xsl2: vault, then 2 padding blocks so Block 1 is mature at height 4.
    chain
        .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
        .unwrap();
    chain.mine_one_block(recipient_hash, &mut pow).unwrap();
    chain.mine_one_block(recipient_hash, &mut pow).unwrap();

    let vault_utxos = chain.utxos_for_addresses(&[vault_hash]);
    assert_eq!(vault_utxos.len(), 1);

    // Build a valid 2-of-3 finalized transaction to mutate in adversarial tests.
    let mut partial = PartialTx::propose(
        desc.clone(),
        &vault_utxos,
        ADDR_VERSION_SQISIGN_L1,
        recipient_hash,
        40_000_000,
        100_000,
    )
    .unwrap();
    // Sign with all 3 so we can pick specific indices, or sign with 2: let's find which wallet is index 0, 1, 2.
    let cosigners = [&c1, &c2, &c3];
    let sorted_wallets: Vec<&Wallet> = desc
        .pubkeys
        .iter()
        .map(|pk| {
            *cosigners
                .iter()
                .find(|w| w.keys[0].pubkey_bytes().unwrap() == *pk)
                .unwrap()
        })
        .collect();
    assert_eq!(partial.sign_with_wallet(sorted_wallets[0]).unwrap(), 1);
    assert_eq!(partial.sign_with_wallet(sorted_wallets[2]).unwrap(), 1);
    let valid_tx = partial.finalize().expect("valid 2-of-3 tx");
    let valid_sighash = valid_tx.sighash(&[vault_utxos[0].1.clone()]);

    let (valid_sig0, valid_sig2) = match &valid_tx.auth[0] {
        TxAuth::Multisig { sigs, .. } => {
            assert_eq!(sigs[0].0, 0);
            assert_eq!(sigs[1].0, 2);
            (sigs[0].1, sigs[1].1)
        }
        other => panic!("expected Multisig, got {other:?}"),
    };

    // --- 1. 1-of-3 sig when 2-of-3 required ---
    let mut only_one_sig = valid_tx.clone();
    only_one_sig.auth = vec![TxAuth::multisig(
        2,
        desc.pubkeys.clone(),
        vec![(0, valid_sig0)],
    )];
    // Raw encoding has only 1 sig (< threshold * 177 bytes), so pre-alloc bounds check rejects with UnexpectedEof;
    // padding trailing bytes so remaining >= min_needed hits the explicit m != threshold OutOfBounds check.
    assert!(matches!(
        Transaction::from_bytes(&only_one_sig.to_bytes()),
        Err(CodecError::UnexpectedEof)
    ));
    let mut padded_m1 = only_one_sig.to_bytes();
    padded_m1.extend_from_slice(&[0u8; 1 + SIG_LEN]);
    assert!(matches!(
        Transaction::from_bytes(&padded_m1),
        Err(CodecError::OutOfBounds(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(only_one_sig),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 2. Duplicate signer index (0, sig0), (0, sig0) attempting to satisfy 2-of-3 with 1 key ---
    let mut dup_signer = valid_tx.clone();
    dup_signer.auth = vec![TxAuth::multisig(
        2,
        desc.pubkeys.clone(),
        vec![(0, valid_sig0), (0, valid_sig0)],
    )];
    assert!(matches!(
        Transaction::from_bytes(&dup_signer.to_bytes()),
        Err(CodecError::OutOfBounds(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(dup_signer),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 3. Unsorted pubkeys ---
    let mut unsorted_pks = desc.pubkeys.clone();
    unsorted_pks.swap(0, 1);
    assert!(matches!(
        multisig_address_hash(2, &unsorted_pks),
        Err(CryptoError::InvalidMultisigParams(_))
    ));
    let mut unsorted_pks_tx = valid_tx.clone();
    unsorted_pks_tx.auth = vec![TxAuth::multisig(
        2,
        unsorted_pks,
        vec![(1, valid_sig0), (2, valid_sig2)],
    )];
    assert!(matches!(
        Transaction::from_bytes(&unsorted_pks_tx.to_bytes()),
        Err(CodecError::OutOfBounds(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(unsorted_pks_tx),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 4. Unsorted signer indices [(2, sig2), (0, sig0)] ---
    let mut unsorted_idxs = valid_tx.clone();
    unsorted_idxs.auth = vec![TxAuth::multisig(
        2,
        desc.pubkeys.clone(),
        vec![(2, valid_sig2), (0, valid_sig0)],
    )];
    assert!(matches!(
        Transaction::from_bytes(&unsorted_idxs.to_bytes()),
        Err(CodecError::OutOfBounds(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(unsorted_idxs),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 5. threshold = 0 ---
    assert!(matches!(
        multisig_address_hash(0, &desc.pubkeys),
        Err(CryptoError::InvalidMultisigParams(_))
    ));
    let mut zero_thresh = valid_tx.clone();
    zero_thresh.auth = vec![TxAuth::multisig(0, desc.pubkeys.clone(), vec![])];
    assert!(matches!(
        Transaction::from_bytes(&zero_thresh.to_bytes()),
        Err(CodecError::OutOfBounds(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(zero_thresh),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 6. threshold > n (4-of-3) ---
    assert!(matches!(
        multisig_address_hash(4, &desc.pubkeys),
        Err(CryptoError::InvalidMultisigParams(_))
    ));
    let mut thresh_gt_n = valid_tx.clone();
    thresh_gt_n.auth = vec![TxAuth::multisig(
        4,
        desc.pubkeys.clone(),
        vec![(0, valid_sig0), (2, valid_sig2)],
    )];
    assert!(matches!(
        Transaction::from_bytes(&thresh_gt_n.to_bytes()),
        Err(CodecError::OutOfBounds(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(thresh_gt_n),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 7. n = 16 > MAX_MULTISIG_KEYS (15) ---
    let sixteen_pks: Vec<[u8; PK_LEN]> = (1u8..=(MAX_MULTISIG_KEYS as u8 + 1))
        .map(|i| [i; PK_LEN])
        .collect();
    assert_eq!(sixteen_pks.len(), 16);
    assert!(matches!(
        multisig_address_hash(2, &sixteen_pks),
        Err(CryptoError::InvalidMultisigParams(_))
    ));
    let mut too_many_keys = valid_tx.clone();
    too_many_keys.auth = vec![TxAuth::multisig(
        2,
        sixteen_pks,
        vec![(0, valid_sig0), (1, valid_sig2)],
    )];
    assert!(matches!(
        Transaction::from_bytes(&too_many_keys.to_bytes()),
        Err(CodecError::OutOfBounds(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(too_many_keys),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 8. Wrong pubkey set not matching addr_hash (valid 2-of-3 sigs from unrelated keys) ---
    let wrong_desc = MultisigDescriptor::new(
        2,
        vec![
            other1.keys[0].pubkey_bytes().unwrap(),
            other2.keys[0].pubkey_bytes().unwrap(),
            other3.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let other_wallets = [&other1, &other2, &other3];
    let other_sorted: Vec<&Wallet> = wrong_desc
        .pubkeys
        .iter()
        .map(|pk| {
            *other_wallets
                .iter()
                .find(|w| w.keys[0].pubkey_bytes().unwrap() == *pk)
                .unwrap()
        })
        .collect();
    let wrong_sig0 = sign_message(
        &other_sorted[0].keys[0].secret_key_bytes().unwrap(),
        &valid_sighash,
    )
    .unwrap();
    let wrong_sig1 = sign_message(
        &other_sorted[1].keys[0].secret_key_bytes().unwrap(),
        &valid_sighash,
    )
    .unwrap();
    let mut wrong_keyset_tx = valid_tx.clone();
    wrong_keyset_tx.auth = vec![TxAuth::multisig(
        2,
        wrong_desc.pubkeys.clone(),
        vec![(0, wrong_sig0), (1, wrong_sig1)],
    )];
    // Structurally canonical on the wire, but MUST be rejected by consensus because addr_hash mismatches!
    assert_eq!(
        Transaction::from_bytes(&wrong_keyset_tx.to_bytes()).unwrap(),
        wrong_keyset_tx
    );
    assert!(matches!(
        chain.add_to_mempool(wrong_keyset_tx),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 9. Non-malleability: mutating a multisig signature byte preserves txid, changes wtxid, and is rejected ---
    let mut mutated_sig = valid_tx.clone();
    match &mut mutated_sig.auth[0] {
        TxAuth::Multisig { sigs, .. } => sigs[1].1[0] ^= 0xff,
        other => panic!("expected Multisig, got {other:?}"),
    }
    assert_eq!(mutated_sig.txid(), valid_tx.txid());
    assert_ne!(mutated_sig.wtxid(), valid_tx.wtxid());
    assert!(matches!(
        chain.add_to_mempool(mutated_sig),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 10. Invalid SQIsign signature (signer 0's sig assigned to signer_idx 1) rejected ---
    let mut wrong_slot_sig = valid_tx.clone();
    wrong_slot_sig.auth = vec![TxAuth::multisig(
        2,
        desc.pubkeys.clone(),
        vec![(0, valid_sig0), (1, valid_sig0)],
    )];
    assert!(matches!(
        chain.add_to_mempool(wrong_slot_sig),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 11. SingleSig auth cannot spend an xsl2: UTXO ---
    let mut v1_auth_on_v2 = valid_tx.clone();
    v1_auth_on_v2.auth = vec![TxAuth::single_sig(desc.pubkeys[0], valid_sig0)];
    assert!(matches!(
        chain.add_to_mempool(v1_auth_on_v2),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 12. Unsupported output addr_version (e.g. v3) rejected ---
    let mut bad_out_ver = valid_tx.clone();
    bad_out_ver.outputs[0].addr_version = 3;
    bad_out_ver.outputs.sort();
    assert!(matches!(
        chain.add_to_mempool(bad_out_ver),
        Err(ChainError::InvalidTx(_))
    ));

    // --- 13. Bounded allocation / unknown tag wire decode checks ---
    let mut huge_header = Encoder::new();
    huge_header.write_u8(2); // tag = Multisig
    huge_header.write_u8(15); // threshold = 15
    huge_header.write_u8(15); // n = 15 (valid max, but only 10 bytes follow)
    huge_header.write_bytes(&[0u8; 10]);
    assert!(matches!(
        TxAuth::decode(&mut Decoder::new(huge_header.as_slice())),
        Err(CodecError::UnexpectedEof)
    ));
    for bad_tag in [0u8, 3u8, 255u8] {
        let buf = [bad_tag; 1 + PK_LEN + SIG_LEN];
        assert!(matches!(
            TxAuth::decode(&mut Decoder::new(&buf)),
            Err(CodecError::OutOfBounds(_))
        ));
    }

    // Finally, confirm the unmutated valid_tx still succeeds cleanly in the mempool!
    chain
        .add_to_mempool(valid_tx)
        .expect("genuine 2-of-3 tx still accepted after all adversarial attempts");
}

#[test]
fn multisig_rpc_get_tx_and_get_block_verbose() {
    let dir = temp_dir("rpc_verbose");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (c1, _) = Wallet::create_new();
    let (c2, _) = Wallet::create_new();
    let (c3, _) = Wallet::create_new();
    let (alice, _) = Wallet::create_new();
    let alice_addr = alice.keys[0].address.clone();
    let alice_hash = alice.keys[0].addr_hash().unwrap();

    let desc = MultisigDescriptor::new(
        2,
        vec![
            c1.keys[0].pubkey_bytes().unwrap(),
            c2.keys[0].pubkey_bytes().unwrap(),
            c3.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let vault_addr = desc.address().unwrap();
    let vault_hash = desc.addr_hash().unwrap();
    let vault_hash_hex = hex::encode(vault_hash);

    let chain = ChainState::open_with_config(
        params,
        &dir,
        ChainConfig {
            txindex: true,
            ..Default::default()
        },
        &mut pow,
    )
    .unwrap();
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let addr_str = rpc_addr.to_string();

    // 1. Mine Block 1 directly to the xsl2: vault via the `mine` RPC, then Blocks 2..=3 to Alice.
    let m1 = call_rpc(
        &addr_str,
        "mine",
        serde_json::json!({ "address": vault_addr, "blocks": 1 }),
        Some(&cookie),
    )
    .expect("mine RPC directly to xsl2:");
    assert_eq!(m1["mined"].as_array().unwrap().len(), 1);
    call_rpc(
        &addr_str,
        "mine",
        serde_json::json!({ "address": alice_addr, "blocks": 2 }),
        Some(&cookie),
    )
    .unwrap();

    // Verify `get_block(height: 1, verbose: true)` displays the xsl2: coinbase output properly.
    let b1_verbose = call_rpc(
        &addr_str,
        "get_block",
        serde_json::json!({ "height": 1, "verbose": true }),
        Some(&cookie),
    )
    .unwrap();
    let b1_cb = &b1_verbose["txs"][0];
    assert_eq!(b1_cb["is_coinbase"], true);
    assert_eq!(b1_cb["outputs"][0]["address"], vault_addr);
    assert_eq!(
        b1_cb["outputs"][0]["addr_version"],
        ADDR_VERSION_MULTISIG_SQISIGN_L1
    );
    assert_eq!(b1_cb["outputs"][0]["addr_hash"], vault_hash_hex);
    assert_eq!(b1_cb["outputs"][0]["amount"], BLOCK_REWARD);

    // 2. Propose, sign (2-of-3), finalize, and submit_tx a spend of the xsl2: coinbase UTXO.
    let vault_utxos = ctx.chain.lock().unwrap().utxos_for_addresses(&[vault_hash]);
    assert_eq!(vault_utxos.len(), 1);
    let send_amount = 45_000_000u64;
    let fee = 150_000u64;
    let expected_change = BLOCK_REWARD - send_amount - fee;
    let mut partial = PartialTx::propose(
        desc,
        &vault_utxos,
        ADDR_VERSION_SQISIGN_L1,
        alice_hash,
        send_amount,
        fee,
    )
    .unwrap();
    assert_eq!(partial.sign_with_wallet(&c1).unwrap(), 1);
    assert_eq!(partial.sign_with_wallet(&c3).unwrap(), 1);
    let ms_tx = partial.finalize().unwrap();
    let ms_txid = hex::encode(ms_tx.txid());

    call_rpc(
        &addr_str,
        "submit_tx",
        serde_json::json!({ "tx_hex": hex::encode(ms_tx.to_bytes()) }),
        Some(&cookie),
    )
    .expect("submit_tx RPC for 2-of-3 multisig");

    // 3. Verify `get_tx` while in mempool resolves the xsl2: input and both outputs cleanly.
    let mp_tx = call_rpc(
        &addr_str,
        "get_tx",
        serde_json::json!({ "txid": ms_txid }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(mp_tx["status"], "mempool");
    assert_eq!(mp_tx["fee"], fee);
    let mp_in = &mp_tx["inputs"][0];
    assert_eq!(mp_in["address"], vault_addr);
    assert_eq!(mp_in["addr_version"], ADDR_VERSION_MULTISIG_SQISIGN_L1);
    assert_eq!(mp_in["addr_hash"], vault_hash_hex);
    assert_eq!(mp_in["amount"], BLOCK_REWARD);
    let mp_outs = mp_tx["outputs"].as_array().unwrap();
    assert_eq!(mp_outs.len(), 2);
    assert!(mp_outs.iter().any(|o| {
        o["address"] == alice_addr
            && o["addr_version"] == ADDR_VERSION_SQISIGN_L1
            && o["amount"] == send_amount
    }));
    assert!(mp_outs.iter().any(|o| {
        o["address"] == vault_addr
            && o["addr_version"] == ADDR_VERSION_MULTISIG_SQISIGN_L1
            && o["amount"] == expected_change
    }));

    // 4. Confirm in Block 4, then verify both `get_tx` (confirmed) and `get_block(verbose: true)`.
    call_rpc(
        &addr_str,
        "mine",
        serde_json::json!({ "address": alice_addr, "blocks": 1 }),
        Some(&cookie),
    )
    .unwrap();

    let conf_tx = call_rpc(
        &addr_str,
        "get_tx",
        serde_json::json!({ "txid": ms_txid }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(conf_tx["status"], "confirmed");
    assert_eq!(conf_tx["block_height"], 4);
    assert_eq!(conf_tx["confirmations"], 1);
    assert_eq!(conf_tx["fee"], fee);
    assert_eq!(conf_tx["inputs"][0]["address"], vault_addr);
    assert_eq!(
        conf_tx["inputs"][0]["addr_version"],
        ADDR_VERSION_MULTISIG_SQISIGN_L1
    );
    assert_eq!(conf_tx["inputs"][0]["amount"], BLOCK_REWARD);

    let b4_verbose = call_rpc(
        &addr_str,
        "get_block",
        serde_json::json!({ "height": 4, "verbose": true }),
        Some(&cookie),
    )
    .unwrap();
    let b4_txs = b4_verbose["txs"].as_array().unwrap();
    assert_eq!(b4_txs.len(), 2);
    let b4_ms = &b4_txs[1];
    assert_eq!(b4_ms["txid"], ms_txid);
    assert_eq!(b4_ms["fee"], fee);
    assert_eq!(b4_ms["inputs"][0]["address"], vault_addr);
    assert_eq!(
        b4_ms["inputs"][0]["addr_version"],
        ADDR_VERSION_MULTISIG_SQISIGN_L1
    );
    assert_eq!(b4_ms["inputs"][0]["amount"], BLOCK_REWARD);
    let b4_outs = b4_ms["outputs"].as_array().unwrap();
    assert!(b4_outs.iter().any(|o| {
        o["address"] == alice_addr
            && o["addr_version"] == ADDR_VERSION_SQISIGN_L1
            && o["amount"] == send_amount
    }));
    assert!(b4_outs.iter().any(|o| {
        o["address"] == vault_addr
            && o["addr_version"] == ADDR_VERSION_MULTISIG_SQISIGN_L1
            && o["amount"] == expected_change
    }));

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multisig_cli_end_to_end_smoke_test() {
    let bin = env!("CARGO_BIN_EXE_scruple");
    let dir = temp_dir("cli_smoke");
    let data_dir = dir.join("node_data");
    fs::create_dir_all(&data_dir).unwrap();

    // Start an in-process Devnet RPC server bound to an ephemeral loopback port.
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let chain = ChainState::open(params, &data_dir, &mut pow).unwrap();
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let (rpc_addr, cookie) =
        start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &data_dir).unwrap();
    let rpc_str = rpc_addr.to_string();

    // 1. Create 3 cosigner wallets and 1 recipient wallet via `scruple wallet new`.
    let w1_path = dir.join("cosigner1.json");
    let w2_path = dir.join("cosigner2.json");
    let w3_path = dir.join("cosigner3.json");
    for wp in [&w1_path, &w2_path, &w3_path] {
        let out = Command::new(bin)
            .args(["wallet", "new", "--wallet"])
            .arg(wp)
            .output()
            .expect("spawn scruple wallet new");
        assert!(
            out.status.success(),
            "wallet new failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let (recipient_w, _) = Wallet::create_new();
    let recipient_hash = recipient_w.keys[0].addr_hash().unwrap();
    let recipient_addr = format_address(ADDR_VERSION_SQISIGN_L1, &recipient_hash);

    // 2. Extract 83-byte pubkey hex for each cosigner via `scruple wallet pubkey`.
    let mut pks = Vec::new();
    for wp in [&w1_path, &w2_path, &w3_path] {
        let out = Command::new(bin)
            .args(["wallet", "pubkey", "--wallet"])
            .arg(wp)
            .args(["--index", "0"])
            .output()
            .expect("spawn scruple wallet pubkey");
        assert!(
            out.status.success(),
            "wallet pubkey failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let pk_hex = String::from_utf8(out.stdout).unwrap().trim().to_string();
        assert_eq!(pk_hex.len(), PK_LEN * 2, "expected 166 hex chars");
        pks.push(pk_hex);
    }

    // 3. Derive canonical 2-of-3 xsl2: address via `scruple multisig address` (and verify order independence).
    let addr_out1 = Command::new(bin)
        .args([
            "multisig",
            "address",
            "--threshold",
            "2",
            "--pubkey",
            &pks[0],
            "--pubkey",
            &pks[1],
            "--pubkey",
            &pks[2],
        ])
        .output()
        .expect("spawn scruple multisig address");
    assert!(
        addr_out1.status.success(),
        "multisig address failed: {}",
        String::from_utf8_lossy(&addr_out1.stderr)
    );
    let vault_addr = String::from_utf8(addr_out1.stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(vault_addr.starts_with("xsl2:"));
    let (vault_ver, vault_hash) = parse_address(&vault_addr).unwrap();
    assert_eq!(vault_ver, ADDR_VERSION_MULTISIG_SQISIGN_L1);

    let addr_out2 = Command::new(bin)
        .args([
            "multisig",
            "address",
            "--threshold",
            "2",
            "--pubkey",
            &pks[2],
            "--pubkey",
            &pks[0],
            "--pubkey",
            &pks[1],
        ])
        .output()
        .unwrap();
    assert!(addr_out2.status.success());
    assert_eq!(
        String::from_utf8(addr_out2.stdout).unwrap().trim(),
        vault_addr
    );

    // 4. Mine 3 blocks directly to the xsl2: vault so Block 1's coinbase is mature (devnet maturity = 2).
    let mine_out = Command::new(bin)
        .args(["mine", "--rpc", &rpc_str, "--data-dir"])
        .arg(&data_dir)
        .args(["--to", &vault_addr, "--blocks", "3"])
        .output()
        .expect("spawn scruple mine to xsl2:");
    assert!(
        mine_out.status.success(),
        "mine to xsl2: failed: {}",
        String::from_utf8_lossy(&mine_out.stderr)
    );

    // 5. Propose spending 0.4 XSL (fee 0.001 XSL) via `scruple multisig propose`.
    let partial_path = dir.join("partial.json");
    let prop_out = Command::new(bin)
        .args(["multisig", "propose", "--rpc", &rpc_str, "--data-dir"])
        .arg(&data_dir)
        .args([
            "--threshold",
            "2",
            "--pubkey",
            &pks[0],
            "--pubkey",
            &pks[1],
            "--pubkey",
            &pks[2],
            "--to",
            &recipient_addr,
            "--amount",
            "0.4",
            "--fee",
            "0.001",
            "--out",
        ])
        .arg(&partial_path)
        .output()
        .expect("spawn scruple multisig propose");
    assert!(
        prop_out.status.success(),
        "multisig propose failed: {}",
        String::from_utf8_lossy(&prop_out.stderr)
    );
    assert!(partial_path.exists());

    // 6. Cosigner 1 signs offline.
    let sign1 = Command::new(bin)
        .args(["multisig", "sign", "--in"])
        .arg(&partial_path)
        .arg("--wallet")
        .arg(&w1_path)
        .arg("--out")
        .arg(&partial_path)
        .output()
        .expect("spawn scruple multisig sign 1");
    assert!(
        sign1.status.success(),
        "multisig sign 1 failed: {}",
        String::from_utf8_lossy(&sign1.stderr)
    );
    let sign1_stdout = String::from_utf8_lossy(&sign1.stdout);
    assert!(
        sign1_stdout.contains("1 new signature(s)"),
        "{sign1_stdout}"
    );
    assert!(sign1_stdout.contains("1/2"), "{sign1_stdout}");

    // Finalizing with only 1-of-2 signatures MUST fail.
    let fin_early = Command::new(bin)
        .args(["multisig", "finalize", "--in"])
        .arg(&partial_path)
        .output()
        .unwrap();
    assert!(!fin_early.status.success(), "1/2 finalize must fail");

    // 7. Cosigner 3 signs offline (in-place update, omitting --out).
    let sign2 = Command::new(bin)
        .args(["multisig", "sign", "--in"])
        .arg(&partial_path)
        .arg("--wallet")
        .arg(&w3_path)
        .output()
        .expect("spawn scruple multisig sign 2");
    assert!(
        sign2.status.success(),
        "multisig sign 2 failed: {}",
        String::from_utf8_lossy(&sign2.stderr)
    );
    let sign2_stdout = String::from_utf8_lossy(&sign2.stdout);
    assert!(
        sign2_stdout.contains("1 new signature(s)"),
        "{sign2_stdout}"
    );
    assert!(sign2_stdout.contains("2/2"), "{sign2_stdout}");

    // 8. Finalize & broadcast via `scruple multisig finalize --broadcast`.
    let fin_out = Command::new(bin)
        .args(["multisig", "finalize", "--in"])
        .arg(&partial_path)
        .args(["--broadcast", "--rpc", &rpc_str, "--data-dir"])
        .arg(&data_dir)
        .output()
        .expect("spawn scruple multisig finalize --broadcast");
    assert!(
        fin_out.status.success(),
        "multisig finalize --broadcast failed: {}",
        String::from_utf8_lossy(&fin_out.stderr)
    );
    assert_eq!(ctx.chain.lock().unwrap().mempool_len(), 1);

    // 9. Mine 1 confirmation block and verify recipient + vault change balances on-chain!
    call_rpc(
        &rpc_str,
        "mine",
        serde_json::json!({ "address": recipient_addr, "blocks": 1 }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(ctx.chain.lock().unwrap().mempool_len(), 0);

    let recip_utxos = ctx
        .chain
        .lock()
        .unwrap()
        .utxos_for_addresses(&[recipient_hash]);
    assert!(recip_utxos
        .iter()
        .any(|(_, u)| u.output.amount == 40_000_000));

    let vault_utxos_after = ctx.chain.lock().unwrap().utxos_for_addresses(&[vault_hash]);
    // Block 1 coinbase spent (59,900,000 change back to vault) + untouched Block 2 & Block 3 coinbases!
    assert!(vault_utxos_after.iter().any(|(_, u)| {
        u.output.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 && u.output.amount == 59_900_000
    }));

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

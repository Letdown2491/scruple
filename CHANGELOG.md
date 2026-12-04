# Changelog

All notable changes to Scruple (`XSL` / `℈`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Open-source governance, security policy (`SECURITY.md`), contributor guide (`CONTRIBUTING.md`), Code of Conduct, threat model (`docs/THREAT_MODEL.md`), and release process documentation (`docs/RELEASE_PROCESS.md`).
- GitHub Actions CI, supply-chain audit (`cargo-audit` / `cargo-deny`), and draft release workflow with SHA-256 checksums and build provenance attestations.
- Official SVG brand assets (`assets/scruple-icon.svg`, `assets/scruple-logo.svg`, `assets/scruple-logo-dark.svg`).

## [0.1.0-alpha.1] - 2026-12-04

### Added
- **Consensus & Protocol (`SPEC.md` v1.0 Mainnet Candidate):**
  - Minimalist UTXO ledger with `1 XSL` (`100,000,000 grains`) fixed perpetual block subsidy, `5-minute` target block time, `1 MB` strict block cap, and zero Script VM.
  - Pure-Rust post-quantum SQIsign Round-3 Level 1 single-key (`v1`) and native M-of-N multisig (`v2`, up to 15 cosigners) authorization with domain-separated BLAKE3 hashing and Bech32m addresses.
  - RandomX CPU-first Proof-of-Work with 2,048-block epoch seed rotation (64-block lag) and 60-block LWMA per-block difficulty adjustment.
  - Dedicated `mainnet`, `testnet`, and `devnet` networks with isolated P2P magic bytes, deterministic genesis blocks, and default ports.
- **Storage & Node Infrastructure:**
  - Embedded ACID `redb` database with active UTXO index, undo-log reorg support, optional `--prune <N>`, and optional `--txindex`.
  - Framed TCP P2P networking with headers-first sync, DNS seed bootstrapping (`scruple.money`), atomic `peers.json` persistence, `/16` IPv4 & `/32` IPv6 outbound subnet diversity, misbehavior IP banning, and Dandelion++ stem/embargo/fluff relay.
  - Mempool with RBF replacement, 0-conf double-spend proofs (DSProofs), and fee-rate estimation.
  - Cookie-authenticated HTTP JSON-RPC (`0600`, regenerated per restart) including block-explorer endpoints (`info`, `get_tx`, `get_block`, `get_headers`).
- **Wallet & Desktop GUI (`scruple-gui`):**
  - 24-word BIP-39 deterministic SQIsign HD wallet (`scruple-hd-v1`), Bring-Your-Own-Entropy (BYOE) seed generation, Argon2id + ChaCha20-Poly1305 encryption at rest, OS-level lockfile (`<wallet>.lock`), gap-limit UTXO rescan, UTXO freeze/labels, explicit coin control, and offline `xsl2:` multisig cosigning.
  - Per-block rotating mining payout addresses in both `scruple mine --wallet` and `scruple-gui`.
  - Unified pure-Rust `eframe`/`egui` desktop wallet, embedded full node, multi-wallet manager, and multi-threaded RandomX solo miner.
- **Verification:**
  - Comprehensive unit, integration, fuzz, and adversarial test suites covering consensus, mempool, P2P, RPC, wallet cryptography, multisig, and reorgs.

[Unreleased]: https://github.com/scruple-money/scruple/compare/v0.1.0-alpha.1...HEAD
[0.1.0-alpha.1]: https://github.com/scruple-money/scruple/releases/tag/v0.1.0-alpha.1

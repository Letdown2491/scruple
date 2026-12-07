# Changelog

All notable changes to Scruple (`XSL` / `℈`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.0.5] - 2026-12-07

Major Shared Vault (M-of-N SQIsign multisig) release featuring privacy-first rotating HD vault addresses, vault activity history, disaster-resilient dual recovery, zero-firewall Wi-Fi pairing with Scruple Android, and built-in webcam QR scanning (no consensus changes).

### Added
- **Privacy-First Rotating HD Multisig Vaults (`src/crypto.rs`, `src/wallet.rs`, #25):**
  - Pre-derived 500-address deterministic HD SQIsign keypool (`250` even receive + `250` odd change addresses) using `BLAKE3("scruple-ms-hd-v1" || master_seed || account || index)` while remaining 100% backwards-compatible with existing single-address vaults at `(0, 0)`.
  - Pre-derives a 2,500-key Paper Backup public reserve strictly in volatile RAM before zeroizing the 24 words so future pool extensions only need PC + Phone.
  - Auto-rotates receive addresses to the lowest unused even index, routes spend change to the lowest unused odd index, supports multi-address `PartialTx::propose_multi_with_fee_rate`, and derives signing keys `sk_k` on-the-fly from the HD master seed (never persisting 500 secret keys to disk).
- **Guided Multisig Pairing (`xslms1:`), Zero-Firewall Wi-Fi Handoff & Webcam QR Scanner (`src/multisig_qr.rs`, `gui/src/pairing.rs`, `gui/src/webcam_qr.rs`, #25):**
  - Binary BLAKE3-authenticated `xslms1:` wire protocol (`i`, `r`, `v`, `k`, `p`) with SQIsign v1/v2 Proof-of-Possession, 8-digit Security Codes, and chunked animated QR framing (`xslms1:c:`) for air-gapped fallback.
  - Reverse-LAN instant Wi-Fi handoff (`xslms1:l:`) allowing Desktop to make outbound LAN TCP connections to Scruple Android (transferring Step-2 keypools and pushing Step-4 Final Vaults automatically in ~25ms with zero desktop firewall configuration).
  - Pure-Rust Linux V4L2 MMAP webcam QR scanner (`rqrr` + `image`) with multi-pass adaptive binarization, unsharp deblurring, sticky winning-pass lock, and live animated QR frame progress.
- **Disaster-Resilient Dual Vault Recovery & Streamlined Vault UI (`gui/src/multisig.rs`, `gui/src/multisig_view.rs`, `gui/src/dialogs.rs`, #25):**
  - Exportable zero-secret `.scruple-vault.json` public vault config backup (`VaultBackupConfig`, BLAKE3 checksum) surviving loss of a device and its seed phrase, plus pure all-`N` seed phrase recovery (`recover_vault_from_mnemonics`) with gap-limit scanning and volatile-RAM emergency Paper Backup cosigning.
  - Simplified balance-first Hero Vault Card with confirmed + pending mempool balance accounting, live phone-broadcast spend detection with celebratory feedback, and full **Vault Activity** history opening `Dialog::TxDetail`.

### Security
- Updated `serde_json` to `1.0.157` (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`).
- Enforced per-index rotated pubkey distinctness across cosigners, byte-safe UTF-8 prefix checks, cancellable keypool derivation, child-seed zeroization, and private-LAN IPv4 binding on ephemeral pairing listeners.

## [0.0.4] - 2026-12-06

Includes everything from unpublished `0.0.3` plus critical GUI rescan, upgrade data-dir compatibility, and cross-platform release CI fixes (no consensus changes).

### Fixed
- **GUI HD Rescan Missing Coins Past Spent-Address Gaps (`gui/src/wallet_store.rs`, `gui/src/miner.rs`, `gui/src/main.rs`, `gui/src/snapshot.rs`, `gui/src/dialogs.rs`, #20):**
  - Switched `rescan_wallet_local` from `Wallet::rescan_with_query` (live UTXOs only) to `Wallet::rescan_with_seen_query` backed by `chain.seen_addresses` (`SEEN_ADDRS_TABLE`), ensuring fresh seed imports and rescans never stop prematurely after 20+ consecutive spent addresses.
  - Wired `chain.seen_addresses` into `is_addr_used_on_node`, `derive_next_receive`, change-address selection, and `UiSnapshot::used_addr_hashes`, and added a sync warning toast when rescanning before Initial Block Download completes.
- **Backward-Compatible Legacy `./data` Upgrade Fallback (`gui/src/main.rs`, #20):**
  - Automatically retains existing `./data` wallets/chain when upgrading from `v0.0.1`/`v0.0.2` if the new OS application data directory has no `wallets/` yet (while fresh installs and macOS Finder launches with `cwd = /` continue using the platform OS app data directory).
  - Fixed Windows cross-OS `XDG_DATA_HOME` path resolution/test and macOS/Intel CI release packaging checks.

## [0.0.3] - 2026-12-06 (unpublished — superseded by 0.0.4)

Backward-compatible P2P scaling, macOS desktop fixes, anti-inscription mempool policy, RandomX mining performance, and GUI UX/Visualizer release (no consensus changes).

### Added
- **Live Visualizer Tab (`scruple-gui`, #14):**
  - Added a responsive **Visualizer** tab (`visualizer` / `charts` / `richlist`) with top KPI strip, live block pulse & coinbase maturity countdowns, solo-miner Poisson odds radar, 60-block implied network hashrate & block cadence charts, on-chain Top-20 rich list, supply concentration bar, and 100-block miner dominance breakdown.
  - Gated heavy analytics outside `ctx.chain` locks with `Arc<ChainAnalytics>`, tab-activity gating, IBD deferral/throttling, `select_nth_unstable_by` Top-20 selection, and deterministic tie-breaking.
- **GUI Backup Seed Flow, Explorer Links & Polish (`scruple-gui`, #12):**
  - Added passphrase-gated **Backup Seed** flow backed by encrypted `ZeroizeOnDrop` mnemonic entropy storage (`Wallet::recovery_mnemonic()`).
  - Added clickable `explorer.scruple.money` links (`/tx/`, `/address/`, `/block/`) across views and modals, refined `℈` currency symbol styling (`scruple_text_job`), and thousands-separator formatting for grain amounts.
- **Bootstrap Seed Graduation, `--seed-mode` & New Mainnet Seed (`src/p2p.rs`, `src/params.rs`, #13):**
  - Added `--seed-mode` for dedicated seed nodes (raises default `--max-inbound` to `256` and rotates/evicts idle served peers so newcomers are never locked out), automatic DNS-seed release once `>= 4` community peers are connected, and IPv6 bogon gossip filtering.
  - Added donated mainnet seed `vm-2294.lnvps.cloud:18333` to `MAINNET_DNS_SEEDS`.
- **Non-Consensus Anti-Inscription Mempool Policy (`src/crypto.rs`, `src/chain.rs`, `src/wallet.rs`, #18):**
  - Added supersingular-curve & torsion-basis validation (`validate_public_key_curve`) for all `TxAuth::Multisig` cosigner public keys in `add_to_mempool` and `add_rbf_bump` (preventing arbitrary data stuffing in unused multisig pubkey slots) and capped standard mempool/RBF transactions and wallet builders at `MAX_STANDARD_TX_OUTPUTS = 64` outputs (`MAX_TX_IO = 1,024` unchanged for inputs).
  - Non-standard rejections never penalize or ban un-upgraded P2P peers (`"non-standard tx:"` prefix excluded from `is_malicious_tx_error`), and block validation remains completely untouched.

### Changed / Performance
- **RandomX Large Pages Fallback & Stack Header Serialization (`src/pow.rs`, `src/types.rs`, #16):**
  - Automatically attempts OS Large Pages (`FLAG_LARGE_PAGES`) for `RandomXCache` and `RandomXDataset` (safely keeping `RandomXVM::new` on standard flags on `randomx-rs 1.6.0`), drops prior epoch allocations up front on epoch rotation, and demotes cache to standard pages on tight `1,040..1,167`-page hosts so the 2 GiB dataset keeps hugepage priority.
  - Switched `BlockHeader::to_bytes()` to zero-allocation stack serialization with in-place nonce updates via `BlockHeader::NONCE_OFFSET`.

### Fixed
- **P2P Sync Lag & Explorer Height Stalling Under Load (#13):**
  - Fixed `PeerSession.best_height` tracking across `MSG_GET_HEADERS`, `MSG_HEADERS`, duplicate `MSG_BLOCK`, and buffered out-of-order blocks.
  - Replaced per-header disk fsyncs and lock-held PoW with 3-phase lock-free PoW verification (`prepare_headers_batch` / `commit_headers_batch`) and single-transaction `put_headers_batch` commits, eliminated lagging-peer `global_inflight` stalls, reduced `INFLIGHT_BLOCK_TIMEOUT` to `15s`, and switched `pending_blocks` (`256` blocks / `64 MB` cap) to height-aware eviction.
- **macOS App Bundle Launch, Signing & App Nap Throttling (#17):**
  - Ad-hoc signed `Scruple.app` inside-out in the release workflow with `codesign --verify --deep --strict` and added Finder-like `--version` smoke testing and `xattr -cr` Gatekeeper instructions.
  - Defaulted `scruple-gui --data-dir` to the platform OS data directory (`~/Library/Application Support/Scruple`, `$XDG_DATA_HOME/scruple`, `%APPDATA%\Scruple`), filtered macOS `-psn_*` args, and added a visible `eframe` **Startup Error** dialog when launched without a TTY.
  - Added macOS `NSProcessInfo` `ActivityGuard` (`gui/src/power.rs`) to prevent App Nap & idle system sleep during mining and keep embedded node P2P sync responsive in the background.
- **Wallet 64-Output RBF Safety & Bounded Multisig Curve Checks (#18):**
  - Prevented RBF extra-input funding from burning funds when bumping a 64-output transaction with no change output, and bounded multisig cosigner curve verification to avoid pathological mempool DoS.

## [0.0.2] - 2026-12-04

Backward-compatible P2P peer discovery, scalability, and backpressure bug-fix release (no consensus changes).

### Fixed
- **Discoverable-by-default P2P & Reachability Feeler:**
  - Changed default `--p2p` bind address in `scruple node` and `scruple-gui` from `127.0.0.1:<port>` to `0.0.0.0:<port>` (`18333` mainnet/devnet, `28333` testnet) so reachable nodes accept inbound connections and announce by default with zero flags (while keeping JSON-RPC strictly on `127.0.0.1`).
  - Added an SSRF-safe reachability feeler (`inferred_feeler_addr` / `probe_peer_reachability`) that verifies `remote_ip:<port>` speaks matching `p2p_magic` and `MSG_HELLO` before promoting wildcard/NAT-forwarded listeners into `advertised_addr` and `known_addrs`, preventing unreachable NAT'd clients from polluting peer tables.
  - Added wire-compatible hairpin-NAT self-dial detection via an initial 64-bit random `MSG_PING` nonce on outbound sessions so nodes without `--external-addr` automatically detect and cache their own public `SocketAddr`.
- **Peer Gossip Budget & Polling:**
  - Counted only newly inserted addresses toward `MAX_PEERS_RECV_PER_SESSION` (`128`), fixing a bug where repeated `MSG_GET_PEERS` refreshes carrying already-known peers exhausted the session budget in ~2–5 minutes and prevented learning newly joined peers.
  - Throttled periodic `MSG_GET_PEERS` refreshes to every `30s` whenever outbound slots are open or `known_addrs` is small, and prioritized shuffled active/healthy peers while excluding the requester's own address.
- **Outbound Subnet Diversity & Send-Queue Backpressure:**
  - Pre-filtered `/16` IPv4 and `/32` IPv6 subnet clashes in `select_dial_candidates()` and stopped counting local policy skips (`DialOutcome::SkippedPolicy`) as dial failures.
  - Enforced the `PEER_SEND_BACKPRESSURE_FRAMES` (`32`-frame) non-control ceiling directly in `PeerSession::try_send_checked()` so rapid sync bursts (e.g. `MSG_GET_HEADERS`) can never fill all `64` queue slots and drop control frames (`MSG_HELLO` / `MSG_PING` / `MSG_PONG`).

### Added
- **`--no-listen` Flag (`scruple node` & `scruple-gui`):** Opt-out flag for outbound-only private mode (`127.0.0.1:0`, `max_inbound = 0`, empty `MSG_HELLO` listen address).
- **Higher Inbound Capacity & `--max-inbound <N>`:** Raised default `MAX_INBOUND` from `32` to `128` and added configurable `--max-inbound` (up to `1,024`) for public seed nodes.

## [0.0.1] - 2026-12-04

Initial Mainnet launch release (Mainnet Genesis: `2026-12-04 22:00:00 UTC` / `2026-12-04 17:00:00 EST`, timestamp `1796421600`).

### Added
- **Consensus & Protocol (`SPEC.md` v1.0):**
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
- **Project Infrastructure & Verification:**
  - Open-source governance, security policy (`SECURITY.md`), contributor guide (`CONTRIBUTING.md`), Code of Conduct, threat model (`docs/THREAT_MODEL.md`), release process (`docs/RELEASE_PROCESS.md`), and official SVG brand assets.
  - GitHub Actions CI, supply-chain audits (`cargo-audit` / `cargo-deny`), and draft release workflow with SHA-256 checksums and build provenance attestations.
  - Comprehensive unit, integration, fuzz, and adversarial test suites covering consensus, mempool, P2P, RPC, wallet cryptography, multisig, and reorgs.

[Unreleased]: https://github.com/scruple-money/scruple/compare/v0.0.5...HEAD
[0.0.5]: https://github.com/scruple-money/scruple/compare/v0.0.4...v0.0.5
[0.0.4]: https://github.com/scruple-money/scruple/compare/v0.0.2...v0.0.4
[0.0.3]: https://github.com/scruple-money/scruple/compare/v0.0.2...v0.0.3
[0.0.2]: https://github.com/scruple-money/scruple/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/scruple-money/scruple/releases/tag/v0.0.1

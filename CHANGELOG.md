# Changelog

All notable changes to Scruple (`XSL` / `℈`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/scruple-money/scruple/compare/v0.0.2...HEAD
[0.0.2]: https://github.com/scruple-money/scruple/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/scruple-money/scruple/releases/tag/v0.0.1

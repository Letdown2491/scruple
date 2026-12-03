use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::chain::{ChainError, ChainState};
use crate::codec::Decoder;
use crate::crypto::Hash32;
use crate::params::{MAX_BLOCK_SIZE, MAX_TX_SIZE, P2P_MAGIC};
use crate::pow::RandomXEngine;
use crate::types::{Block, BlockHeader, Transaction};

// ---------------------------------------------------------------------------
// Protocol wire message kinds & limits
// ---------------------------------------------------------------------------

pub const MSG_HELLO: u8 = 1;
pub const MSG_GET_HEADERS: u8 = 2;
pub const MSG_HEADERS: u8 = 3;
pub const MSG_GET_BLOCK: u8 = 4;
pub const MSG_BLOCK: u8 = 5;
pub const MSG_TX_STEM: u8 = 6; // Dandelion++ stem hop (single epoch relay peer)
pub const MSG_TX_FLUFF: u8 = 7; // Dandelion++ fluff broadcast (all peers)
pub const MSG_PING: u8 = 8;
pub const MSG_PONG: u8 = 9;
pub const MSG_GET_PEERS: u8 = 10;
pub const MSG_PEERS: u8 = 11;

/// Strict maximum P2P frame payload size (1 MB block + small framing margin).
pub const MAX_FRAME_LEN: usize = MAX_BLOCK_SIZE + 128;

/// Bounded peer connection slots.
pub const MAX_OUTBOUND: usize = 8;
pub const MAX_INBOUND: usize = 32;
const MAX_INBOUND_PER_IP: usize = 4;
const MAX_CONNECTING_ADDRS: usize = MAX_OUTBOUND * 2;

/// Protocol payload caps.
pub const MAX_HEADERS_PER_MSG: usize = 512;
pub const MAX_LOCATOR_HASHES: usize = 64;
pub const MAX_PEERS_PER_MSG: usize = 64;
pub const MAX_KNOWN_ADDRS: usize = 1_024;
pub const MAX_INFLIGHT_BLOCKS_PER_PEER: usize = 16;
const MAX_PENDING_BLOCKS: usize = 64;
const MAX_STEM_POOL: usize = 1_024;
const MAX_IP_SCORES: usize = 16_384;
const MAX_BANNED_IPS: usize = 16_384;
const MAX_PEERS_RECV_PER_SESSION: usize = MAX_PEERS_PER_MSG * 2;
const PEER_SEND_QUEUE_CAP: usize = 64;
const MAX_ADVERTISED_ADDR_LEN: usize = 128;

/// Timeouts & keepalives.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const PEER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const PEER_FRAME_TIMEOUT: Duration = Duration::from_secs(60);
pub const PEER_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
pub const PING_INTERVAL: Duration = Duration::from_secs(30);
pub const PING_TIMEOUT: Duration = Duration::from_secs(30);
pub const INFLIGHT_BLOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Misbehavior scoring & banning.
pub const BAN_THRESHOLD: u32 = 100;
pub const DEFAULT_BAN_DURATION: Duration = Duration::from_secs(3_600); // 1 hour
pub const SCORE_OVERSIZED_OR_MALFORMED_FRAME: u32 = 100;
pub const SCORE_INVALID_POW: u32 = 100;
pub const SCORE_INVALID_BLOCK: u32 = 100;
pub const SCORE_INVALID_HEADER: u32 = 100;
pub const SCORE_BAD_SIGNATURE: u32 = 100;
pub const SCORE_MALFORMED_PAYLOAD: u32 = 50;
pub const SCORE_ORPHAN_HEADER_SPAM: u32 = 20;

/// Dandelion++ defaults (10-minute epoch, 20-second embargo).
pub const DEFAULT_DANDELION_EPOCH: Duration = Duration::from_secs(600);
pub const DEFAULT_DANDELION_EMBARGO: Duration = Duration::from_secs(20);
pub const DEFAULT_DANDELION_STEM_PROB: f64 = 0.85;

// ---------------------------------------------------------------------------
// Public DTOs & errors
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum FrameError {
    BadMagic([u8; 4]),
    OversizedFrame(usize),
    Io(std::io::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::BadMagic(m) => write!(f, "bad P2P magic: {m:02x?}"),
            FrameError::OversizedFrame(n) => {
                write!(f, "P2P frame too large: {n} > {MAX_FRAME_LEN}")
            }
            FrameError::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<std::io::Error> for FrameError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerDirection {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub id: u64,
    pub addr: String,
    pub advertised_addr: Option<String>,
    pub direction: PeerDirection,
    pub best_height: u64,
    pub misbehavior_score: u32,
    pub connected_secs: u64,
    pub last_seen_secs: u64,
    pub rtt_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanInfo {
    pub ip: String,
    pub score: u32,
    pub reason: String,
    pub banned_at: u64,
    pub expires_at: u64,
    pub remaining_secs: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct DandelionConfig {
    pub epoch_duration: Duration,
    pub embargo_duration: Duration,
    pub stem_probability: f64,
}

impl Default for DandelionConfig {
    fn default() -> Self {
        Self {
            epoch_duration: DEFAULT_DANDELION_EPOCH,
            embargo_duration: DEFAULT_DANDELION_EMBARGO,
            stem_probability: DEFAULT_DANDELION_STEM_PROB,
        }
    }
}

// ---------------------------------------------------------------------------
// Framing primitives
// ---------------------------------------------------------------------------

/// Write a single framed P2P message: `[4B magic "XSL1"][1B kind][4B len LE][payload]`.
pub fn write_frame<W: Write>(stream: &mut W, kind: u8, payload: &[u8]) -> Result<(), FrameError> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(FrameError::OversizedFrame(payload.len()));
    }
    let mut hdr = [0u8; 9];
    hdr[0..4].copy_from_slice(&P2P_MAGIC);
    hdr[4] = kind;
    hdr[5..9].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    stream.write_all(&hdr)?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    stream.flush()?;
    Ok(())
}

/// Read and strictly validate a single framed P2P message.
pub fn read_frame<R: Read>(stream: &mut R) -> Result<(u8, Vec<u8>), FrameError> {
    let mut hdr = [0u8; 9];
    stream.read_exact(&mut hdr)?;
    let magic: [u8; 4] = hdr[0..4].try_into().unwrap();
    if magic != P2P_MAGIC {
        return Err(FrameError::BadMagic(magic));
    }
    let kind = hdr[4];
    let len = u32::from_le_bytes(hdr[5..9].try_into().unwrap()) as usize;
    if len > MAX_FRAME_LEN {
        return Err(FrameError::OversizedFrame(len));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload)?;
    }
    Ok((kind, payload))
}

/// Read a frame on an active TCP session without desynchronizing on idle timeouts.
/// Returns `Ok(None)` ONLY when 0 bytes of a new frame have been read before `SO_RCVTIMEO`.
/// Once >= 1 byte of a frame arrives, enforces `PEER_FRAME_TIMEOUT` across the whole frame.
fn read_frame_session(stream: &mut TcpStream) -> Result<Option<(u8, Vec<u8>)>, FrameError> {
    let mut hdr = [0u8; 9];
    loop {
        match stream.read(&mut hdr[..1]) {
            Ok(0) => {
                return Err(FrameError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "peer closed connection",
                )));
            }
            Ok(1) => break,
            Ok(_) => unreachable!(),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Ok(None);
            }
            Err(e) => return Err(FrameError::Io(e)),
        }
    }

    let deadline = Instant::now() + PEER_FRAME_TIMEOUT;
    read_exact_with_deadline(stream, &mut hdr[1..9], deadline)?;

    let magic: [u8; 4] = hdr[0..4].try_into().unwrap();
    if magic != P2P_MAGIC {
        return Err(FrameError::BadMagic(magic));
    }
    let kind = hdr[4];
    let len = u32::from_le_bytes(hdr[5..9].try_into().unwrap()) as usize;
    if len > MAX_FRAME_LEN {
        return Err(FrameError::OversizedFrame(len));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        read_exact_with_deadline(stream, &mut payload, deadline)?;
    }
    Ok(Some((kind, payload)))
}

fn read_exact_with_deadline<R: Read>(
    stream: &mut R,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<(), FrameError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        if Instant::now() > deadline {
            return Err(FrameError::Io(std::io::Error::new(
                ErrorKind::TimedOut,
                "P2P frame read deadline exceeded",
            )));
        }
        match stream.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(FrameError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "unexpected EOF mid-frame",
                )));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Err(FrameError::Io(e));
            }
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubnetKey {
    V4(u8, u8),
    V6([u8; 4]),
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().map(|v4| v4.is_loopback()).unwrap_or(false)
        }
    }
}

/// Extract the `/16` IPv4 subnet prefix for non-loopback IPv4 addresses (including IPv4-mapped IPv6).
/// Loopback (`127.0.0.0/8`) returns `None` so local multi-node setups are not blocked.
pub fn ipv4_subnet_key(ip: IpAddr) -> Option<(u8, u8)> {
    let v4 = match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => v6.to_ipv4_mapped()?,
    };
    if v4.is_loopback() {
        return None;
    }
    let o = v4.octets();
    Some((o[0], o[1]))
}

/// Unified subnet diversity key: `/16` for IPv4 (and IPv4-mapped IPv6) and `/32` for native IPv6.
fn peer_subnet_key(ip: IpAddr) -> Option<SubnetKey> {
    if let Some((a, b)) = ipv4_subnet_key(ip) {
        return Some(SubnetKey::V4(a, b));
    }
    match ip {
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none() && !v6.is_loopback() => {
            let b = v6.octets();
            Some(SubnetKey::V6([b[0], b[1], b[2], b[3]]))
        }
        _ => None,
    }
}

fn is_valid_gossip_addr(addr: &str, remote_ip: IpAddr) -> bool {
    if addr.is_empty()
        || addr.len() > MAX_ADVERTISED_ADDR_LEN
        || addr.contains(char::is_whitespace)
        || addr.contains("://")
        || addr.contains('/')
        || addr.bytes().any(|b| b.is_ascii_control())
    {
        return false;
    }
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        if sa.port() == 0 || sa.ip().is_unspecified() || sa.ip().is_multicast() {
            return false;
        }
        if !is_loopback_ip(remote_ip) && is_loopback_ip(sa.ip()) {
            return false;
        }
        return true;
    }
    let Some((host, port_str)) = addr.rsplit_once(':') else {
        return false;
    };
    if host.is_empty() || host.contains(':') {
        return false;
    }
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    if !is_loopback_ip(remote_ip) && host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ---------------------------------------------------------------------------
// Internal P2P state (sessions, bans, peer table, Dandelion++ state machine)
// ---------------------------------------------------------------------------

type Frame = (u8, Vec<u8>);

struct PeerSession {
    id: u64,
    remote_addr: SocketAddr,
    dial_addr: Option<String>,
    advertised_addr: Option<String>,
    hello_received: bool,
    peers_received: usize,
    direction: PeerDirection,
    tx: SyncSender<Frame>,
    shutdown_stream: TcpStream,
    best_height: u64,
    best_hash: Hash32,
    connected_at: Instant,
    last_seen: Instant,
    pending_ping: Option<(u64, Instant)>,
    last_rtt_ms: Option<u64>,
    inflight_blocks: HashMap<Hash32, Instant>,
}

impl PeerSession {
    fn display_addr(&self) -> String {
        self.advertised_addr
            .clone()
            .or_else(|| self.dial_addr.clone())
            .unwrap_or_else(|| self.remote_addr.to_string())
    }

    fn send(&self, kind: u8, payload: Vec<u8>) -> bool {
        self.tx.try_send((kind, payload)).is_ok()
    }

    fn try_send_checked(&self, kind: u8, payload: Vec<u8>) -> Result<(), TrySendError<Frame>> {
        self.tx.try_send((kind, payload))
    }
}

#[derive(Debug, Clone)]
struct BanEntry {
    score: u32,
    reason: String,
    banned_at_unix: u64,
    expires_at_unix: u64,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct KnownAddrInfo {
    is_seed: bool,
    failures: u32,
    next_retry: Instant,
    last_added: Instant,
}

#[derive(Debug, Clone)]
struct PendingBlockEntry {
    block: Block,
    source_ip: IpAddr,
    session_id: u64,
}

#[derive(Debug, Clone)]
struct StemEntry {
    tx: Transaction,
    embargo_deadline: Instant,
}

struct DandelionState {
    config: DandelionConfig,
    epoch_started: Instant,
    stem_relay_peer: Option<u64>,
    per_sender_stem_peers: HashMap<u64, u64>,
    stem_pool: HashMap<Hash32, StemEntry>,
    fluffed_txids: HashSet<Hash32>,
    fluffed_order: VecDeque<Hash32>,
}

impl DandelionState {
    fn new(config: DandelionConfig) -> Self {
        Self {
            config,
            epoch_started: Instant::now(),
            stem_relay_peer: None,
            per_sender_stem_peers: HashMap::new(),
            stem_pool: HashMap::new(),
            fluffed_txids: HashSet::new(),
            fluffed_order: VecDeque::new(),
        }
    }

    fn mark_fluffed(&mut self, txid: Hash32) {
        self.stem_pool.remove(&txid);
        if self.fluffed_txids.insert(txid) {
            self.fluffed_order.push_back(txid);
            while self.fluffed_order.len() > 8_192 {
                if let Some(old) = self.fluffed_order.pop_front() {
                    self.fluffed_txids.remove(&old);
                }
            }
        }
    }

    /// Select or retain the current epoch's stem relay peer, with deterministic per-inbound-peer
    /// routing for the duration of the epoch.
    fn select_stem_peer(
        &mut self,
        sessions: &HashMap<u64, PeerSession>,
        exclude_peer: Option<u64>,
    ) -> Option<u64> {
        let now = Instant::now();
        let epoch_expired = now.duration_since(self.epoch_started) >= self.config.epoch_duration;
        let current_valid = self
            .stem_relay_peer
            .map(|id| sessions.contains_key(&id))
            .unwrap_or(false);

        if epoch_expired {
            self.epoch_started = now;
            self.per_sender_stem_peers.clear();
            self.stem_relay_peer = pick_random_peer(sessions, None);
        } else if !current_valid {
            self.stem_relay_peer = pick_random_peer(sessions, None);
        }

        if let Some(sender_id) = exclude_peer {
            if let Some(id) = self.stem_relay_peer {
                if id != sender_id && sessions.contains_key(&id) {
                    return Some(id);
                }
            }
            if let Some(&mapped) = self.per_sender_stem_peers.get(&sender_id) {
                if mapped != sender_id && sessions.contains_key(&mapped) {
                    return Some(mapped);
                }
            }
            if let Some(chosen) = pick_random_peer(sessions, Some(sender_id)) {
                self.per_sender_stem_peers.insert(sender_id, chosen);
                return Some(chosen);
            }
            return None;
        }

        self.stem_relay_peer.filter(|id| sessions.contains_key(id))
    }
}

fn pick_random_peer(
    sessions: &HashMap<u64, PeerSession>,
    exclude: Option<u64>,
) -> Option<u64> {
    // Prefer outbound peers for stem relay (harder for an attacker to influence);
    // fall back to any connected peer if no outbound peer is available.
    let mut outbound: Vec<u64> = sessions
        .values()
        .filter(|s| s.direction == PeerDirection::Outbound && Some(s.id) != exclude)
        .map(|s| s.id)
        .collect();
    let pool = if !outbound.is_empty() {
        &mut outbound
    } else {
        outbound = sessions
            .keys()
            .copied()
            .filter(|&id| Some(id) != exclude)
            .collect();
        &mut outbound
    };
    if pool.is_empty() {
        return None;
    }
    let idx = rand::thread_rng().gen_range(0..pool.len());
    Some(pool[idx])
}

struct P2pState {
    effective_listen_addr: String,
    bound_sock_addr: Option<SocketAddr>,
    sessions: HashMap<u64, PeerSession>,
    known_addrs: HashMap<String, KnownAddrInfo>,
    seed_addrs: Vec<String>,
    connecting_addrs: HashSet<String>,
    pending_blocks: HashMap<Hash32, PendingBlockEntry>,
    pending_block_order: VecDeque<Hash32>,
    ip_scores: HashMap<IpAddr, (u32, Instant)>,
    banned_ips: HashMap<IpAddr, BanEntry>,
    ban_duration: Duration,
    dandelion: DandelionState,
}

impl P2pState {
    fn prune_expired_bans(&mut self) {
        let now = Instant::now();
        let expired: Vec<IpAddr> = self
            .banned_ips
            .iter()
            .filter(|(_, entry)| now >= entry.expires_at)
            .map(|(ip, _)| *ip)
            .collect();
        for ip in expired {
            self.banned_ips.remove(&ip);
            self.ip_scores.remove(&ip);
        }
    }

    fn is_banned(&mut self, ip: IpAddr) -> bool {
        self.prune_expired_bans();
        self.banned_ips.contains_key(&ip)
    }

    fn outbound_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|s| s.direction == PeerDirection::Outbound)
            .count()
    }

    fn inbound_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|s| s.direction == PeerDirection::Inbound)
            .count()
    }

    fn can_accept_inbound(&self, ip: IpAddr) -> bool {
        if self.inbound_count() >= MAX_INBOUND {
            return false;
        }
        if !is_loopback_ip(ip) {
            let per_ip = self
                .sessions
                .values()
                .filter(|s| s.direction == PeerDirection::Inbound && s.remote_addr.ip() == ip)
                .count();
            if per_ip >= MAX_INBOUND_PER_IP {
                return false;
            }
        }
        true
    }

    /// Check whether dialing `ip` as a new outbound peer satisfies slot bounds and subnet diversity
    /// (`/16` for IPv4, `/32` for native IPv6).
    fn can_add_outbound_ip(&self, ip: IpAddr) -> bool {
        if self.outbound_count() >= MAX_OUTBOUND {
            return false;
        }
        if let Some(subnet) = peer_subnet_key(ip) {
            let clash = self.sessions.values().any(|s| {
                s.direction == PeerDirection::Outbound
                    && peer_subnet_key(s.remote_addr.ip()) == Some(subnet)
            });
            if clash {
                return false;
            }
        }
        true
    }

    fn is_self_target(&self, addr_str: &str, sock: Option<SocketAddr>) -> bool {
        if addr_str == self.effective_listen_addr {
            return true;
        }
        let (Some(bound), Some(sa)) = (self.bound_sock_addr, sock) else {
            return false;
        };
        if bound == sa {
            return true;
        }
        bound.port() == sa.port()
            && (bound.ip() == sa.ip() || (bound.ip().is_unspecified() && is_loopback_ip(sa.ip())))
    }

    fn is_already_connected(&self, addr_str: &str, sock: Option<SocketAddr>) -> bool {
        self.sessions.values().any(|s| {
            s.dial_addr.as_deref() == Some(addr_str)
                || s.advertised_addr.as_deref() == Some(addr_str)
                || sock.map(|sa| s.remote_addr == sa).unwrap_or(false)
        })
    }

    fn add_known_addr(&mut self, addr: String, is_seed: bool) -> bool {
        if addr.is_empty()
            || addr.len() > MAX_ADVERTISED_ADDR_LEN
            || self.is_self_target(&addr, addr.parse::<SocketAddr>().ok())
        {
            return false;
        }
        let now = Instant::now();
        if let Some(existing) = self.known_addrs.get_mut(&addr) {
            if is_seed {
                existing.is_seed = true;
            }
            return false;
        }
        if self.known_addrs.len() >= MAX_KNOWN_ADDRS {
            // Prefer evicting non-seed addresses with dial failures, then oldest non-seed.
            let victim = self
                .known_addrs
                .iter()
                .filter(|(_, info)| !info.is_seed)
                .max_by(|a, b| {
                    a.1.failures
                        .cmp(&b.1.failures)
                        .then_with(|| b.1.last_added.cmp(&a.1.last_added))
                })
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    self.known_addrs.remove(&k);
                }
                None => return false,
            }
        }
        self.known_addrs.insert(
            addr,
            KnownAddrInfo {
                is_seed,
                failures: 0,
                next_retry: now,
                last_added: now,
            },
        );
        true
    }

    fn record_dial_failure(&mut self, addr: &str) {
        let now = Instant::now();
        let remove = if let Some(info) = self.known_addrs.get_mut(addr) {
            info.failures = info.failures.saturating_add(1);
            let shift = info.failures.min(5);
            info.next_retry = now + Duration::from_secs(15 * (1u64 << shift));
            !info.is_seed && info.failures >= 3
        } else {
            false
        };
        if remove {
            self.known_addrs.remove(addr);
        }
    }

    fn record_dial_success(&mut self, addr: &str) {
        if let Some(info) = self.known_addrs.get_mut(addr) {
            info.failures = 0;
            info.next_retry = Instant::now();
        }
    }

    fn buffer_pending_block(&mut self, hash: Hash32, entry: PendingBlockEntry) {
        if self.pending_blocks.contains_key(&hash) {
            return;
        }
        while self.pending_blocks.len() >= MAX_PENDING_BLOCKS {
            if let Some(oldest) = self.pending_block_order.pop_front() {
                self.pending_blocks.remove(&oldest);
            } else {
                break;
            }
        }
        self.pending_block_order.push_back(hash);
        self.pending_blocks.insert(hash, entry);
    }

    fn take_pending_children(&mut self, parent_hash: &Hash32) -> Vec<(Hash32, PendingBlockEntry)> {
        let child_hashes: Vec<Hash32> = self
            .pending_blocks
            .iter()
            .filter(|(_, e)| &e.block.header.prev_hash == parent_hash)
            .map(|(h, _)| *h)
            .collect();
        let mut out = Vec::with_capacity(child_hashes.len());
        for h in child_hashes {
            if let Some(e) = self.pending_blocks.remove(&h) {
                out.push((h, e));
            }
        }
        if !out.is_empty() {
            let pending = &self.pending_blocks;
            self.pending_block_order.retain(|h| pending.contains_key(h));
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Shared NodeContext
// ---------------------------------------------------------------------------

/// Shared node state used by P2P and JSON-RPC threads.
///
/// Lock hierarchy (strictly enforced to prevent deadlocks):
/// `p2p_pow` -> `chain`; `state` is never held while acquiring `p2p_pow` or `chain`.
pub struct NodeContext {
    pub chain: Mutex<ChainState>,
    pub listen_addr: String,
    p2p_pow: Mutex<RandomXEngine>,
    state: Mutex<P2pState>,
    next_session_id: AtomicU64,
    shutdown: AtomicBool,
}

impl NodeContext {
    pub fn new(chain: ChainState, listen_addr: String, initial_peers: Vec<String>) -> Arc<Self> {
        let now = Instant::now();
        let mut known_addrs = HashMap::new();
        let mut seed_addrs = Vec::new();
        for p in initial_peers {
            let trimmed = p.trim().to_string();
            if !trimmed.is_empty() && trimmed != listen_addr {
                known_addrs.insert(
                    trimmed.clone(),
                    KnownAddrInfo {
                        is_seed: true,
                        failures: 0,
                        next_retry: now,
                        last_added: now,
                    },
                );
                seed_addrs.push(trimmed);
            }
        }
        let state = P2pState {
            effective_listen_addr: listen_addr.clone(),
            bound_sock_addr: None,
            sessions: HashMap::new(),
            known_addrs,
            seed_addrs,
            connecting_addrs: HashSet::new(),
            pending_blocks: HashMap::new(),
            pending_block_order: VecDeque::new(),
            ip_scores: HashMap::new(),
            banned_ips: HashMap::new(),
            ban_duration: DEFAULT_BAN_DURATION,
            dandelion: DandelionState::new(DandelionConfig::default()),
        };
        Arc::new(Self {
            chain: Mutex::new(chain),
            listen_addr,
            p2p_pow: Mutex::new(RandomXEngine::new()),
            state: Mutex::new(state),
            next_session_id: AtomicU64::new(1),
            shutdown: AtomicBool::new(false),
        })
    }

    /// Return the actual listen address (reflects OS-assigned port if bound to `:0`).
    pub fn effective_listen_addr(&self) -> String {
        self.state.lock().unwrap().effective_listen_addr.clone()
    }

    /// Signal background P2P threads to stop and disconnect all active peers.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let mut st = self.state.lock().unwrap();
        for (_, sess) in st.sessions.drain() {
            let _ = sess.shutdown_stream.shutdown(Shutdown::Both);
        }
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Relaxed)
    }

    /// Validate and insert a full block using the reusable P2P RandomX engine.
    pub fn add_block_validated(&self, block: Block) -> Result<(u64, bool), ChainError> {
        let mut pow = self.p2p_pow.lock().unwrap();
        let mut chain = self.chain.lock().unwrap();
        chain.add_block(block, &mut pow)
    }

    /// Validate and insert a single 85-byte header using the reusable P2P RandomX engine.
    pub fn add_header_validated(&self, header: BlockHeader) -> Result<(u64, bool), ChainError> {
        let mut pow = self.p2p_pow.lock().unwrap();
        let mut chain = self.chain.lock().unwrap();
        chain.add_header(header, &mut pow)
    }

    /// Return a list of connected peer addresses (falling back to known addresses if none connected).
    pub fn peer_list(&self) -> Vec<String> {
        let st = self.state.lock().unwrap();
        let mut set: HashSet<String> = st
            .sessions
            .values()
            .map(PeerSession::display_addr)
            .collect();
        for k in st.known_addrs.keys() {
            set.insert(k.clone());
        }
        let mut out: Vec<String> = set.into_iter().collect();
        out.sort();
        out
    }

    /// Number of currently active persistent TCP peer sessions.
    pub fn connected_peer_count(&self) -> usize {
        self.state.lock().unwrap().sessions.len()
    }

    /// Detailed metadata about currently connected peers (for RPC `peers` and GUI).
    pub fn peer_infos(&self) -> Vec<PeerInfo> {
        let st = self.state.lock().unwrap();
        let now = Instant::now();
        let mut list: Vec<PeerInfo> = st
            .sessions
            .values()
            .map(|s| PeerInfo {
                id: s.id,
                addr: s.display_addr(),
                advertised_addr: s.advertised_addr.clone(),
                direction: s.direction,
                best_height: s.best_height,
                misbehavior_score: st
                    .ip_scores
                    .get(&s.remote_addr.ip())
                    .map(|(score, _)| *score)
                    .unwrap_or(0),
                connected_secs: now.duration_since(s.connected_at).as_secs(),
                last_seen_secs: now.duration_since(s.last_seen).as_secs(),
                rtt_ms: s.last_rtt_ms,
            })
            .collect();
        list.sort_by_key(|p| p.id);
        list
    }

    /// Check whether an IP is eligible for a new outbound connection (slot cap + `/16` diversity).
    pub fn can_add_outbound_ip(&self, ip: IpAddr) -> bool {
        let mut st = self.state.lock().unwrap();
        if st.is_banned(ip) {
            return false;
        }
        st.can_add_outbound_ip(ip)
    }

    /// Add a peer address to the peer table and initiate a persistent outbound session.
    pub fn add_peer(self: &Arc<Self>, peer: &str) -> Result<(), String> {
        let addr = peer.trim().to_string();
        if addr.is_empty() || addr.len() > MAX_ADVERTISED_ADDR_LEN {
            return Err("invalid peer address".into());
        }
        let sock = resolve_first_addr(&addr)?;
        {
            let mut st = self.state.lock().unwrap();
            if st.is_self_target(&addr, Some(sock)) {
                return Err("cannot connect to self".into());
            }
            if st.is_banned(sock.ip()) {
                return Err(format!("peer IP {} is currently banned", sock.ip()));
            }
            if !st.can_add_outbound_ip(sock.ip()) && !st.is_already_connected(&addr, Some(sock)) {
                return Err(
                    "outbound peer slot limit or subnet diversity limit reached".into(),
                );
            }
            st.add_known_addr(addr.clone(), false);
        }
        self.spawn_outbound_connect(addr);
        Ok(())
    }

    /// Add a misbehavior penalty to an IP. Returns `true` if the IP is now banned.
    pub fn record_misbehavior(&self, ip: IpAddr, delta: u32, reason: &str) -> bool {
        let mut st = self.state.lock().unwrap();
        st.prune_expired_bans();
        let now = Instant::now();
        if !st.ip_scores.contains_key(&ip) && st.ip_scores.len() >= MAX_IP_SCORES {
            if let Some(evict_ip) = st
                .ip_scores
                .iter()
                .filter(|(k, _)| !st.banned_ips.contains_key(*k))
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| *k)
                .or_else(|| {
                    st.ip_scores
                        .iter()
                        .min_by_key(|(_, (_, ts))| *ts)
                        .map(|(k, _)| *k)
                })
            {
                st.ip_scores.remove(&evict_ip);
            }
        }
        let entry = st.ip_scores.entry(ip).or_insert((0, now));
        entry.0 = entry.0.saturating_add(delta);
        entry.1 = now;
        let score = entry.0;
        if score >= BAN_THRESHOLD {
            let now_unix = unix_now_secs();
            let dur = st.ban_duration;
            let expires_unix = now_unix.saturating_add(dur.as_secs());
            if !st.banned_ips.contains_key(&ip) && st.banned_ips.len() >= MAX_BANNED_IPS {
                if let Some(oldest_ban) = st
                    .banned_ips
                    .iter()
                    .min_by_key(|(_, b)| b.expires_at)
                    .map(|(k, _)| *k)
                {
                    st.banned_ips.remove(&oldest_ban);
                }
            }
            st.banned_ips.insert(
                ip,
                BanEntry {
                    score,
                    reason: reason.to_string(),
                    banned_at_unix: now_unix,
                    expires_at_unix: expires_unix,
                    expires_at: now + dur,
                },
            );
            eprintln!(
                "[p2p] banned IP {ip} for {}s (score={score}, reason={reason})",
                dur.as_secs()
            );
            // Disconnect all active sessions from this IP immediately.
            let to_drop: Vec<u64> = st
                .sessions
                .iter()
                .filter(|(_, s)| s.remote_addr.ip() == ip)
                .map(|(id, _)| *id)
                .collect();
            for id in to_drop {
                if let Some(sess) = st.sessions.remove(&id) {
                    let _ = sess.shutdown_stream.shutdown(Shutdown::Both);
                }
            }
            return true;
        }
        false
    }

    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.state.lock().unwrap().is_banned(ip)
    }

    pub fn misbehavior_score(&self, ip: IpAddr) -> u32 {
        let mut st = self.state.lock().unwrap();
        st.prune_expired_bans();
        st.ip_scores.get(&ip).map(|(s, _)| *s).unwrap_or(0)
    }

    pub fn unban_ip(&self, ip: IpAddr) -> bool {
        let mut st = self.state.lock().unwrap();
        st.ip_scores.remove(&ip);
        st.banned_ips.remove(&ip).is_some()
    }

    pub fn set_ban_duration(&self, duration: Duration) {
        self.state.lock().unwrap().ban_duration = duration;
    }

    pub fn ban_count(&self) -> usize {
        let mut st = self.state.lock().unwrap();
        st.prune_expired_bans();
        st.banned_ips.len()
    }

    pub fn ban_list(&self) -> Vec<BanInfo> {
        let mut st = self.state.lock().unwrap();
        st.prune_expired_bans();
        let now = Instant::now();
        let mut out: Vec<BanInfo> = st
            .banned_ips
            .iter()
            .map(|(ip, b)| BanInfo {
                ip: ip.to_string(),
                score: b.score,
                reason: b.reason.clone(),
                banned_at: b.banned_at_unix,
                expires_at: b.expires_at_unix,
                remaining_secs: b.expires_at.saturating_duration_since(now).as_secs(),
            })
            .collect();
        out.sort_by(|a, b| a.ip.cmp(&b.ip));
        out
    }

    // -----------------------------------------------------------------------
    // Dandelion++ configuration & state inspection
    // -----------------------------------------------------------------------

    pub fn set_dandelion_config(&self, config: DandelionConfig) {
        let mut st = self.state.lock().unwrap();
        st.dandelion.config = config;
    }

    pub fn dandelion_stem_pool_len(&self) -> usize {
        self.state.lock().unwrap().dandelion.stem_pool.len()
    }

    pub fn dandelion_is_fluffed(&self, txid: &Hash32) -> bool {
        self.state
            .lock()
            .unwrap()
            .dandelion
            .fluffed_txids
            .contains(txid)
    }

    pub fn dandelion_stem_peer(&self) -> Option<String> {
        let st = self.state.lock().unwrap();
        st.dandelion
            .stem_relay_peer
            .and_then(|id| st.sessions.get(&id))
            .map(PeerSession::display_addr)
    }

    /// Check Dandelion++ embargo timers and epoch rotation.
    /// Automatically fluff-broadcasts any stem tx not observed fluffed before its embargo expires.
    /// Returns the number of embargoed transactions fluffed in this tick.
    pub fn tick_dandelion(&self) -> usize {
        let now = Instant::now();
        let mut st = self.state.lock().unwrap();
        let P2pState {
            ref sessions,
            ref mut dandelion,
            ..
        } = *st;

        // Rotate epoch stem peer when the 10-minute epoch expires.
        if now.duration_since(dandelion.epoch_started) >= dandelion.config.epoch_duration {
            dandelion.epoch_started = now;
            dandelion.per_sender_stem_peers.clear();
            dandelion.stem_relay_peer = pick_random_peer(sessions, None);
        }

        let expired_ids: Vec<Hash32> = dandelion
            .stem_pool
            .iter()
            .filter(|(_, entry)| now >= entry.embargo_deadline)
            .map(|(txid, _)| *txid)
            .collect();

        let mut fluffed = 0usize;
        for txid in expired_ids {
            if let Some(entry) = dandelion.stem_pool.remove(&txid) {
                dandelion.mark_fluffed(txid);
                let payload = entry.tx.to_bytes();
                eprintln!(
                    "[dandelion] embargo expired for tx {}.., fluff-broadcasting to {} peers",
                    hex::encode(&txid[..6]),
                    sessions.len()
                );
                for sess in sessions.values() {
                    let _ = sess.send(MSG_TX_FLUFF, payload.clone());
                }
                fluffed += 1;
            }
        }
        fluffed
    }

    // -----------------------------------------------------------------------
    // Block & transaction propagation over persistent sessions
    // -----------------------------------------------------------------------

    /// Broadcast a newly mined or accepted tip block to all connected peers.
    pub fn broadcast_block(&self, block: &Block) {
        self.broadcast_block_except(block, None);
    }

    fn broadcast_block_except(&self, block: &Block, exclude_session: Option<u64>) {
        let payload = block.to_bytes();
        let st = self.state.lock().unwrap();
        for sess in st.sessions.values() {
            if Some(sess.id) != exclude_session {
                let _ = sess.send(MSG_BLOCK, payload.clone());
            }
        }
    }

    /// Relay a transaction using Dandelion++ (epoch stem relay + embargo timer -> fluff fallback).
    pub fn relay_tx(&self, tx: &Transaction, stem: bool) {
        self.relay_tx_internal(tx, stem, None);
    }

    fn relay_tx_internal(&self, tx: &Transaction, stem: bool, exclude_sender: Option<u64>) {
        let txid = tx.txid();
        let payload = tx.to_bytes();
        let now = Instant::now();

        let mut st = self.state.lock().unwrap();
        let P2pState {
            ref sessions,
            ref mut dandelion,
            ..
        } = *st;

        if dandelion.fluffed_txids.contains(&txid) {
            return;
        }

        // Local origination (`exclude_sender.is_none()`): always stem to the epoch relay peer
        // when `stem` is true, and arm the embargo timer so black-hole peers cannot drop it.
        // Forwarded stem hops (`exclude_sender.is_some()`): flip coin with `stem_probability`.
        let do_stem = if !stem {
            false
        } else if exclude_sender.is_none() {
            true
        } else {
            rand::thread_rng().gen_bool(dandelion.config.stem_probability.clamp(0.0, 1.0))
        };

        if do_stem {
            let can_queue_stem = dandelion.stem_pool.len() < MAX_STEM_POOL
                || dandelion.stem_pool.contains_key(&txid);
            let target_id = if can_queue_stem {
                dandelion.select_stem_peer(sessions, exclude_sender)
            } else {
                None
            };
            if let Some(tid) = target_id {
                let embargo = dandelion.config.embargo_duration;
                dandelion.stem_pool.entry(txid).or_insert(StemEntry {
                    tx: tx.clone(),
                    embargo_deadline: now + embargo,
                });
                if let Some(sess) = sessions.get(&tid) {
                    let _ = sess.send(MSG_TX_STEM, payload);
                }
                return;
            }
            // No connected peers yet during local origination: keep in stem pool so embargo fluffs once connected.
            if exclude_sender.is_none() && can_queue_stem {
                let embargo = dandelion.config.embargo_duration;
                dandelion.stem_pool.entry(txid).or_insert(StemEntry {
                    tx: tx.clone(),
                    embargo_deadline: now + embargo,
                });
                return;
            }
        }

        // Fluff broadcast to all connected peers except sender.
        dandelion.mark_fluffed(txid);
        for sess in sessions.values() {
            if Some(sess.id) != exclude_sender {
                let _ = sess.send(MSG_TX_FLUFF, payload.clone());
            }
        }
    }

    /// Connect to (if needed) and request headers-first sync from a peer.
    pub fn sync_from_peer(self: &Arc<Self>, peer: &str) {
        let addr = peer.trim().to_string();
        if addr.is_empty() {
            return;
        }
        let locator = {
            let chain = self.chain.lock().unwrap();
            chain.header_locator()
        };
        let get_headers = encode_get_headers(&locator);

        let existing_id = {
            let st = self.state.lock().unwrap();
            st.sessions
                .values()
                .find(|s| {
                    s.dial_addr.as_deref() == Some(&addr)
                        || s.advertised_addr.as_deref() == Some(&addr)
                        || s.remote_addr.to_string() == addr
                })
                .map(|s| s.id)
        };

        if let Some(id) = existing_id {
            let st = self.state.lock().unwrap();
            if let Some(sess) = st.sessions.get(&id) {
                let _ = sess.send(MSG_GET_HEADERS, get_headers);
            }
        } else {
            let _ = self.add_peer(&addr);
        }
    }

    /// Trigger headers-first sync on a specific connected session.
    fn request_headers_from_session(&self, session_id: u64) {
        let locator = {
            let chain = self.chain.lock().unwrap();
            chain.header_locator()
        };
        let payload = encode_get_headers(&locator);
        let st = self.state.lock().unwrap();
        if let Some(sess) = st.sessions.get(&session_id) {
            let _ = sess.send(MSG_GET_HEADERS, payload);
        }
    }

    /// Request missing full blocks on our best verified header chain from `session_id`.
    fn request_missing_blocks_from_session(&self, session_id: u64) {
        let missing = {
            let chain = self.chain.lock().unwrap();
            chain.missing_blocks_on_best_header_chain(MAX_INFLIGHT_BLOCKS_PER_PEER)
        };
        if missing.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut st = self.state.lock().unwrap();
        let Some(sess) = st.sessions.get_mut(&session_id) else {
            return;
        };
        // Expire stale in-flight requests so stalled downloads are retried.
        sess.inflight_blocks
            .retain(|_, ts| now.duration_since(*ts) < INFLIGHT_BLOCK_TIMEOUT);

        for hash in missing {
            if sess.inflight_blocks.len() >= MAX_INFLIGHT_BLOCKS_PER_PEER {
                break;
            }
            if sess.inflight_blocks.contains_key(&hash) {
                continue;
            }
            if sess.send(MSG_GET_BLOCK, hash.to_vec()) {
                sess.inflight_blocks.insert(hash, now);
            }
        }
    }

    fn build_hello_payload(&self) -> Vec<u8> {
        let (height, tip) = {
            let c = self.chain.lock().unwrap();
            (c.height(), c.tip_hash())
        };
        let addr = self.effective_listen_addr();
        encode_hello(height, tip, &addr)
    }

    fn spawn_outbound_connect(self: &Arc<Self>, addr: String) {
        {
            let mut st = self.state.lock().unwrap();
            if st.connecting_addrs.len() >= MAX_CONNECTING_ADDRS
                || st.connecting_addrs.contains(&addr)
                || st.is_already_connected(&addr, None)
            {
                return;
            }
            st.connecting_addrs.insert(addr.clone());
        }

        let ctx = Arc::clone(self);
        thread::spawn(move || {
            let res = connect_outbound(Arc::clone(&ctx), &addr);
            let mut st = ctx.state.lock().unwrap();
            st.connecting_addrs.remove(&addr);
            match res {
                Ok(()) => st.record_dial_success(&addr),
                Err(_) => st.record_dial_failure(&addr),
            }
        });
    }
}

// ---------------------------------------------------------------------------
// P2P Server & Maintenance Loops
// ---------------------------------------------------------------------------

/// Start the multi-threaded persistent TCP P2P listener + peer/Dandelion maintenance loops.
pub fn start_p2p(ctx: Arc<NodeContext>) -> std::io::Result<()> {
    start_p2p_with_addr(ctx).map(|_| ())
}

/// Start P2P and return the actual bound `SocketAddr` (handy when binding to `:0` in tests).
pub fn start_p2p_with_addr(ctx: Arc<NodeContext>) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind(&ctx.listen_addr)?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    {
        let mut st = ctx.state.lock().unwrap();
        st.bound_sock_addr = Some(local_addr);
        if ctx.listen_addr.ends_with(":0") {
            st.effective_listen_addr = local_addr.to_string();
        }
    }
    eprintln!("[p2p] listening on {local_addr}");

    // Initial outbound bootstrap to seed peers.
    {
        let seeds = ctx.state.lock().unwrap().seed_addrs.clone();
        for peer in seeds {
            ctx.spawn_outbound_connect(peer);
        }
    }

    // Background maintenance thread: Dandelion++ embargo ticks (every 200ms),
    // peer slot replenishment, Ping/Pong keepalives, and periodic headers sync.
    {
        let maint_ctx = Arc::clone(&ctx);
        thread::spawn(move || {
            let mut last_peer_maint = Instant::now();
            let mut last_sync_tick = Instant::now();
            while !maint_ctx.is_shutdown() {
                thread::sleep(Duration::from_millis(200));
                if maint_ctx.is_shutdown() {
                    break;
                }

                // 1. Dandelion++ embargo timer check (200ms granularity).
                maint_ctx.tick_dandelion();

                // 2. Peer keepalive & outbound slot management every 5 seconds.
                if last_peer_maint.elapsed() >= Duration::from_secs(5) {
                    last_peer_maint = Instant::now();
                    maintain_peers(&maint_ctx);
                }

                // 3. Periodic headers-first catch-up & missing block retry every 15 seconds.
                if last_sync_tick.elapsed() >= Duration::from_secs(15) {
                    last_sync_tick = Instant::now();
                    let session_ids: Vec<u64> = maint_ctx
                        .state
                        .lock()
                        .unwrap()
                        .sessions
                        .keys()
                        .copied()
                        .collect();
                    for sid in session_ids {
                        maint_ctx.request_headers_from_session(sid);
                        maint_ctx.request_missing_blocks_from_session(sid);
                    }
                }
            }
        });
    }

    // Inbound TCP accept loop.
    {
        let accept_ctx = Arc::clone(&ctx);
        thread::spawn(move || {
            while !accept_ctx.is_shutdown() {
                match listener.accept() {
                    Ok((stream, remote_addr)) => {
                        let _ = stream.set_nonblocking(false);
                        if accept_ctx.is_banned(remote_addr.ip()) {
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                        let inbound_allowed = {
                            let st = accept_ctx.state.lock().unwrap();
                            st.can_accept_inbound(remote_addr.ip())
                        };
                        if !inbound_allowed {
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                        if let Ok(sid) = register_session(
                            Arc::clone(&accept_ctx),
                            stream,
                            remote_addr,
                            PeerDirection::Inbound,
                            None,
                        ) {
                            let hello = accept_ctx.build_hello_payload();
                            let st = accept_ctx.state.lock().unwrap();
                            if let Some(sess) = st.sessions.get(&sid) {
                                let _ = sess.send(MSG_HELLO, hello);
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => {
                        if accept_ctx.is_shutdown() {
                            break;
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        });
    }

    Ok(local_addr)
}

fn maintain_peers(ctx: &Arc<NodeContext>) {
    let now = Instant::now();
    let mut to_disconnect = Vec::new();
    let mut to_dial = Vec::new();

    {
        let mut st = ctx.state.lock().unwrap();
        st.prune_expired_bans();

        // Check keepalive Ping/Pong health for every active session.
        for sess in st.sessions.values_mut() {
            if let Some((_, sent_at)) = sess.pending_ping {
                if now.duration_since(sent_at) >= PING_TIMEOUT {
                    to_disconnect.push(sess.id);
                    continue;
                }
            } else if now.duration_since(sess.last_seen) >= PING_INTERVAL {
                let nonce: u64 = rand::thread_rng().gen();
                match sess.try_send_checked(MSG_PING, nonce.to_le_bytes().to_vec()) {
                    Ok(()) => {
                        sess.pending_ping = Some((nonce, now));
                    }
                    Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                        to_disconnect.push(sess.id);
                    }
                }
            }
        }

        for id in to_disconnect {
            if let Some(sess) = st.sessions.remove(&id) {
                let _ = sess.shutdown_stream.shutdown(Shutdown::Both);
            }
        }

        // Fill outbound slots up to MAX_OUTBOUND from known_addrs (respecting dial backoff).
        let deficit = MAX_OUTBOUND.saturating_sub(st.outbound_count());
        if deficit > 0 {
            let mut candidates: Vec<(bool, u32, Instant, String)> = st
                .known_addrs
                .iter()
                .filter(|(a, info)| {
                    now >= info.next_retry
                        && !st.connecting_addrs.contains(*a)
                        && !st.is_already_connected(a, None)
                })
                .map(|(a, info)| (!info.is_seed, info.failures, info.last_added, a.clone()))
                .collect();
            candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
            for (_, _, _, addr) in candidates.into_iter().take(deficit) {
                to_dial.push(addr);
            }
        }

        // Ask peers for more addresses if our peer table is small.
        if st.known_addrs.len() < MAX_OUTBOUND * 2 {
            for sess in st.sessions.values() {
                let _ = sess.send(MSG_GET_PEERS, Vec::new());
            }
        }
    }

    for addr in to_dial {
        ctx.spawn_outbound_connect(addr);
    }
}

fn resolve_first_addr(addr: &str) -> Result<SocketAddr, String> {
    addr.to_socket_addrs()
        .map_err(|e| format!("failed to resolve peer {addr}: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address resolved for {addr}"))
}

fn connect_outbound(ctx: Arc<NodeContext>, addr: &str) -> Result<(), String> {
    let sock = resolve_first_addr(addr)?;
    {
        let mut st = ctx.state.lock().unwrap();
        if st.is_self_target(addr, Some(sock)) {
            return Err("self address".into());
        }
        if st.is_banned(sock.ip()) {
            return Err("banned IP".into());
        }
        if st.is_already_connected(addr, Some(sock)) {
            return Ok(());
        }
        if !st.can_add_outbound_ip(sock.ip()) {
            return Err("outbound slot or subnet diversity limit".into());
        }
    }

    let stream = TcpStream::connect_timeout(&sock, CONNECT_TIMEOUT)
        .map_err(|e| format!("connect {addr} failed: {e}"))?;
    let is_self_local = {
        let st = ctx.state.lock().unwrap();
        st.bound_sock_addr
            .map(|b| {
                b.port() == sock.port()
                    && b.ip().is_unspecified()
                    && stream
                        .local_addr()
                        .ok()
                        .map(|l| l.ip() == sock.ip())
                        .unwrap_or(false)
            })
            .unwrap_or(false)
    };
    if is_self_local {
        let _ = stream.shutdown(Shutdown::Both);
        return Err("self address".into());
    }
    let sid = register_session(
        Arc::clone(&ctx),
        stream,
        sock,
        PeerDirection::Outbound,
        Some(addr.to_string()),
    )
    .map_err(|e| format!("register session failed: {e}"))?;

    // Kick off handshake, peer gossip, and headers-first sync on the persistent connection.
    let hello = ctx.build_hello_payload();
    let locator = {
        let c = ctx.chain.lock().unwrap();
        c.header_locator()
    };
    let get_headers = encode_get_headers(&locator);
    let st = ctx.state.lock().unwrap();
    if let Some(sess) = st.sessions.get(&sid) {
        let _ = sess.send(MSG_HELLO, hello);
        let _ = sess.send(MSG_GET_PEERS, Vec::new());
        let _ = sess.send(MSG_GET_HEADERS, get_headers);
    }
    Ok(())
}

fn register_session(
    ctx: Arc<NodeContext>,
    stream: TcpStream,
    remote_addr: SocketAddr,
    direction: PeerDirection,
    dial_addr: Option<String>,
) -> std::io::Result<u64> {
    let _ = stream.set_nodelay(true);
    let mut read_stream = stream.try_clone()?;
    let mut write_stream = stream.try_clone()?;
    let shutdown_stream = stream;

    read_stream.set_read_timeout(Some(PEER_READ_TIMEOUT))?;
    write_stream.set_write_timeout(Some(PEER_WRITE_TIMEOUT))?;

    let (tx, rx) = mpsc::sync_channel::<Frame>(PEER_SEND_QUEUE_CAP);
    let session_id = ctx.next_session_id.fetch_add(1, Ordering::Relaxed);
    let now = Instant::now();

    {
        let mut st = ctx.state.lock().unwrap();
        if st.is_banned(remote_addr.ip()) {
            let _ = shutdown_stream.shutdown(Shutdown::Both);
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "peer IP is banned",
            ));
        }
        match direction {
            PeerDirection::Outbound => {
                if !st.can_add_outbound_ip(remote_addr.ip()) {
                    let _ = shutdown_stream.shutdown(Shutdown::Both);
                    return Err(std::io::Error::new(
                        ErrorKind::Other,
                        "outbound slot or /16 subnet limit reached",
                    ));
                }
            }
            PeerDirection::Inbound => {
                if !st.can_accept_inbound(remote_addr.ip()) {
                    let _ = shutdown_stream.shutdown(Shutdown::Both);
                    return Err(std::io::Error::new(
                        ErrorKind::Other,
                        "inbound slot limit reached",
                    ));
                }
            }
        }
        st.sessions.insert(
            session_id,
            PeerSession {
                id: session_id,
                remote_addr,
                dial_addr,
                advertised_addr: None,
                hello_received: false,
                peers_received: 0,
                direction,
                tx,
                shutdown_stream,
                best_height: 0,
                best_hash: [0u8; 32],
                connected_at: now,
                last_seen: now,
                pending_ping: None,
                last_rtt_ms: None,
                inflight_blocks: HashMap::new(),
            },
        );
    }

    // Writer thread.
    let writer_ctx = Arc::clone(&ctx);
    thread::spawn(move || {
        while let Ok((kind, payload)) = rx.recv() {
            if writer_ctx.is_shutdown() {
                break;
            }
            if write_frame(&mut write_stream, kind, &payload).is_err() {
                let _ = write_stream.shutdown(Shutdown::Both);
                break;
            }
        }
    });

    // Reader thread.
    let reader_ctx = Arc::clone(&ctx);
    let remote_ip = remote_addr.ip();
    thread::spawn(move || {
        loop {
            if reader_ctx.is_shutdown() {
                break;
            }
            match read_frame_session(&mut read_stream) {
                Ok(Some((kind, payload))) => {
                    {
                        let mut st = reader_ctx.state.lock().unwrap();
                        if let Some(sess) = st.sessions.get_mut(&session_id) {
                            sess.last_seen = Instant::now();
                        } else {
                            break;
                        }
                    }
                    handle_frame(&reader_ctx, session_id, remote_ip, kind, payload);
                    if reader_ctx.is_banned(remote_ip) {
                        break;
                    }
                }
                Ok(None) => {
                    if reader_ctx.is_shutdown() {
                        break;
                    }
                    let alive = reader_ctx
                        .state
                        .lock()
                        .unwrap()
                        .sessions
                        .contains_key(&session_id);
                    if !alive {
                        break;
                    }
                }
                Err(FrameError::BadMagic(_)) => {
                    reader_ctx.record_misbehavior(
                        remote_ip,
                        SCORE_OVERSIZED_OR_MALFORMED_FRAME,
                        "bad P2P magic",
                    );
                    break;
                }
                Err(FrameError::OversizedFrame(n)) => {
                    reader_ctx.record_misbehavior(
                        remote_ip,
                        SCORE_OVERSIZED_OR_MALFORMED_FRAME,
                        &format!("oversized P2P frame ({n} bytes)"),
                    );
                    break;
                }
                Err(FrameError::Io(_)) => {
                    break;
                }
            }
        }

        // Clean up session on disconnect (dropping `tx` also terminates writer thread).
        let next_peer = {
            let mut st = reader_ctx.state.lock().unwrap();
            if let Some(sess) = st.sessions.remove(&session_id) {
                let _ = sess.shutdown_stream.shutdown(Shutdown::Both);
            }
            st.sessions.keys().next().copied()
        };
        if !reader_ctx.is_shutdown() {
            if let Some(other_sid) = next_peer {
                reader_ctx.request_missing_blocks_from_session(other_sid);
            }
        }
    });

    Ok(session_id)
}

// ---------------------------------------------------------------------------
// Wire message codecs
// ---------------------------------------------------------------------------

pub fn encode_hello(height: u64, tip_hash: Hash32, listen_addr: &str) -> Vec<u8> {
    let addr_bytes = listen_addr.as_bytes();
    let addr_len = addr_bytes.len().min(MAX_ADVERTISED_ADDR_LEN);
    let mut out = Vec::with_capacity(42 + addr_len);
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&tip_hash);
    out.extend_from_slice(&(addr_len as u16).to_le_bytes());
    out.extend_from_slice(&addr_bytes[..addr_len]);
    out
}

pub fn decode_hello(payload: &[u8]) -> Option<(u64, Hash32, String)> {
    if payload.len() < 42 {
        return None;
    }
    let height = u64::from_le_bytes(payload[0..8].try_into().ok()?);
    let tip: Hash32 = payload[8..40].try_into().ok()?;
    let addr_len = u16::from_le_bytes(payload[40..42].try_into().ok()?) as usize;
    if addr_len > MAX_ADVERTISED_ADDR_LEN || payload.len() != 42 + addr_len {
        return None;
    }
    let addr = String::from_utf8(payload[42..].to_vec()).ok()?;
    Some((height, tip, addr))
}

pub fn encode_get_headers(locator: &[Hash32]) -> Vec<u8> {
    let count = locator.len().min(MAX_LOCATOR_HASHES);
    let mut out = Vec::with_capacity(2 + count * 32);
    out.extend_from_slice(&(count as u16).to_le_bytes());
    for h in &locator[..count] {
        out.extend_from_slice(h);
    }
    out
}

pub fn decode_get_headers(payload: &[u8]) -> Option<Vec<Hash32>> {
    if payload.len() < 2 {
        return None;
    }
    let count = u16::from_le_bytes(payload[0..2].try_into().ok()?) as usize;
    if count > MAX_LOCATOR_HASHES || payload.len() != 2 + count * 32 {
        return None;
    }
    let mut hashes = Vec::with_capacity(count);
    for i in 0..count {
        let start = 2 + i * 32;
        let h: Hash32 = payload[start..start + 32].try_into().ok()?;
        hashes.push(h);
    }
    Some(hashes)
}

pub fn encode_headers(headers: &[BlockHeader]) -> Vec<u8> {
    let count = headers.len().min(MAX_HEADERS_PER_MSG);
    let mut out = Vec::with_capacity(2 + count * BlockHeader::BYTE_LEN);
    out.extend_from_slice(&(count as u16).to_le_bytes());
    for h in &headers[..count] {
        out.extend_from_slice(&h.to_bytes());
    }
    out
}

pub fn decode_headers(payload: &[u8]) -> Option<Vec<BlockHeader>> {
    if payload.len() < 2 {
        return None;
    }
    let count = u16::from_le_bytes(payload[0..2].try_into().ok()?) as usize;
    if count > MAX_HEADERS_PER_MSG || payload.len() != 2 + count * BlockHeader::BYTE_LEN {
        return None;
    }
    let mut headers = Vec::with_capacity(count);
    for i in 0..count {
        let start = 2 + i * BlockHeader::BYTE_LEN;
        let mut dec = Decoder::new(&payload[start..start + BlockHeader::BYTE_LEN]);
        let hdr = BlockHeader::decode(&mut dec).ok()?;
        headers.push(hdr);
    }
    Some(headers)
}

pub fn encode_peers(peers: &[String]) -> Vec<u8> {
    let mut valid: Vec<&str> = peers
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty() && s.len() <= MAX_ADVERTISED_ADDR_LEN)
        .take(MAX_PEERS_PER_MSG)
        .collect();
    valid.truncate(MAX_PEERS_PER_MSG);
    let mut out = Vec::with_capacity(2 + valid.len() * 24);
    out.extend_from_slice(&(valid.len() as u16).to_le_bytes());
    for p in valid {
        out.extend_from_slice(&(p.len() as u16).to_le_bytes());
        out.extend_from_slice(p.as_bytes());
    }
    out
}

pub fn decode_peers(payload: &[u8]) -> Option<Vec<String>> {
    if payload.len() < 2 {
        return None;
    }
    let count = u16::from_le_bytes(payload[0..2].try_into().ok()?) as usize;
    if count > MAX_PEERS_PER_MSG {
        return None;
    }
    let mut cursor = 2usize;
    let mut peers = Vec::with_capacity(count);
    for _ in 0..count {
        if cursor + 2 > payload.len() {
            return None;
        }
        let len = u16::from_le_bytes(payload[cursor..cursor + 2].try_into().ok()?) as usize;
        cursor += 2;
        if len == 0 || len > MAX_ADVERTISED_ADDR_LEN || cursor + len > payload.len() {
            return None;
        }
        let s = String::from_utf8(payload[cursor..cursor + len].to_vec()).ok()?;
        cursor += len;
        peers.push(s);
    }
    if cursor != payload.len() {
        return None;
    }
    Some(peers)
}

// ---------------------------------------------------------------------------
// Frame dispatch
// ---------------------------------------------------------------------------

fn handle_frame(
    ctx: &Arc<NodeContext>,
    session_id: u64,
    remote_ip: IpAddr,
    kind: u8,
    payload: Vec<u8>,
) {
    match kind {
        MSG_HELLO => {
            let Some((peer_height, peer_tip, peer_addr)) = decode_hello(&payload) else {
                ctx.record_misbehavior(remote_ip, SCORE_MALFORMED_PAYLOAD, "malformed HELLO");
                return;
            };
            let valid_addr = !peer_addr.is_empty() && is_valid_gossip_addr(&peer_addr, remote_ip);
            {
                let mut st = ctx.state.lock().unwrap();
                let Some(sess) = st.sessions.get_mut(&session_id) else {
                    return;
                };
                if sess.hello_received {
                    return;
                }
                sess.hello_received = true;
                sess.best_height = peer_height;
                sess.best_hash = peer_tip;
                if valid_addr {
                    sess.advertised_addr = Some(peer_addr.clone());
                }
                if valid_addr {
                    st.add_known_addr(peer_addr, false);
                }
            }
            let my_height = ctx.chain.lock().unwrap().height();
            if peer_height > my_height {
                ctx.request_headers_from_session(session_id);
            }
        }

        MSG_PING => {
            if payload.len() != 8 {
                ctx.record_misbehavior(remote_ip, SCORE_MALFORMED_PAYLOAD, "malformed PING");
                return;
            }
            let st = ctx.state.lock().unwrap();
            if let Some(sess) = st.sessions.get(&session_id) {
                let _ = sess.send(MSG_PONG, payload);
            }
        }

        MSG_PONG => {
            if payload.len() != 8 {
                ctx.record_misbehavior(remote_ip, SCORE_MALFORMED_PAYLOAD, "malformed PONG");
                return;
            }
            let nonce = u64::from_le_bytes(payload.try_into().unwrap());
            let mut st = ctx.state.lock().unwrap();
            if let Some(sess) = st.sessions.get_mut(&session_id) {
                if let Some((expected, sent_at)) = sess.pending_ping {
                    if expected == nonce {
                        sess.last_rtt_ms = Some(sent_at.elapsed().as_millis() as u64);
                        sess.pending_ping = None;
                    }
                }
            }
        }

        MSG_GET_PEERS => {
            if !payload.is_empty() {
                ctx.record_misbehavior(remote_ip, SCORE_MALFORMED_PAYLOAD, "malformed GET_PEERS");
                return;
            }
            let peers_to_share: Vec<String> = {
                let mut st = ctx.state.lock().unwrap();
                st.prune_expired_bans();
                let mut set = HashSet::new();
                for s in st.sessions.values() {
                    if let Some(addr) = &s.advertised_addr {
                        if addr != &st.effective_listen_addr
                            && !st.banned_ips.contains_key(&s.remote_addr.ip())
                        {
                            set.insert(addr.clone());
                        }
                    }
                }
                for a in st.known_addrs.keys() {
                    if a != &st.effective_listen_addr {
                        let banned = a
                            .parse::<SocketAddr>()
                            .map(|sa| st.banned_ips.contains_key(&sa.ip()))
                            .unwrap_or(false);
                        if !banned {
                            set.insert(a.clone());
                        }
                    }
                }
                set.into_iter().take(MAX_PEERS_PER_MSG).collect()
            };
            let encoded = encode_peers(&peers_to_share);
            let st = ctx.state.lock().unwrap();
            if let Some(sess) = st.sessions.get(&session_id) {
                let _ = sess.send(MSG_PEERS, encoded);
            }
        }

        MSG_PEERS => {
            let Some(peers) = decode_peers(&payload) else {
                ctx.record_misbehavior(remote_ip, SCORE_MALFORMED_PAYLOAD, "malformed PEERS");
                return;
            };
            let mut st = ctx.state.lock().unwrap();
            let remaining = {
                let Some(sess) = st.sessions.get_mut(&session_id) else {
                    return;
                };
                let avail = MAX_PEERS_RECV_PER_SESSION.saturating_sub(sess.peers_received);
                let take = avail.min(peers.len());
                sess.peers_received = sess.peers_received.saturating_add(take);
                take
            };
            for addr in peers.into_iter().take(remaining) {
                if is_valid_gossip_addr(&addr, remote_ip) {
                    st.add_known_addr(addr, false);
                }
            }
        }

        MSG_GET_HEADERS => {
            let Some(locator) = decode_get_headers(&payload) else {
                ctx.record_misbehavior(
                    remote_ip,
                    SCORE_MALFORMED_PAYLOAD,
                    "malformed GET_HEADERS",
                );
                return;
            };
            let headers = {
                let chain = ctx.chain.lock().unwrap();
                chain.get_headers_after(&locator, MAX_HEADERS_PER_MSG)
            };
            let encoded = encode_headers(&headers);
            let st = ctx.state.lock().unwrap();
            if let Some(sess) = st.sessions.get(&session_id) {
                let _ = sess.send(MSG_HEADERS, encoded);
            }
        }

        MSG_HEADERS => {
            let Some(headers) = decode_headers(&payload) else {
                ctx.record_misbehavior(remote_ip, SCORE_INVALID_HEADER, "malformed HEADERS");
                return;
            };
            if headers.is_empty() {
                // Still check if we have missing bodies for previously verified headers.
                ctx.request_missing_blocks_from_session(session_id);
                return;
            }

            let batch_len = headers.len();
            let mut any_new = false;
            let mut any_new_or_known = false;
            for hdr in headers {
                match ctx.add_header_validated(hdr) {
                    Ok((_h, _became_best)) => {
                        any_new = true;
                        any_new_or_known = true;
                    }
                    Err(ChainError::DuplicateBlock) => {
                        any_new_or_known = true;
                    }
                    Err(ChainError::UnknownParent) => {
                        // Do not ban on unknown parent (e.g. reorg/fork race or unsolicited batch).
                        return;
                    }
                    Err(ChainError::InvalidPow) => {
                        ctx.record_misbehavior(
                            remote_ip,
                            SCORE_INVALID_POW,
                            "invalid RandomX PoW in header",
                        );
                        return;
                    }
                    Err(ChainError::BadTimestamp(ref msg)) if msg.contains("too far in future") => {
                        // Do not ban on mild clock skew; reject header quietly.
                        return;
                    }
                    Err(
                        ChainError::BadVersion(_)
                        | ChainError::BadTargetBits { .. }
                        | ChainError::BadTimestamp(_),
                    ) => {
                        ctx.record_misbehavior(
                            remote_ip,
                            SCORE_INVALID_HEADER,
                            "invalid consensus header",
                        );
                        return;
                    }
                    Err(e) => {
                        eprintln!("[p2p] header validation error: {e}");
                        return;
                    }
                }
            }

            if any_new_or_known {
                // Headers verified (PoW + LWMA + MTP)! Now request missing full blocks.
                ctx.request_missing_blocks_from_session(session_id);
                // If peer returned a full batch with new headers, ask for the next batch too.
                if any_new && batch_len == MAX_HEADERS_PER_MSG {
                    ctx.request_headers_from_session(session_id);
                }
            }
        }

        MSG_GET_BLOCK => {
            if payload.len() != 32 {
                ctx.record_misbehavior(remote_ip, SCORE_MALFORMED_PAYLOAD, "malformed GET_BLOCK");
                return;
            }
            let hash: Hash32 = payload.try_into().unwrap();
            let maybe_raw = {
                let chain = ctx.chain.lock().unwrap();
                chain.get_block(&hash).map(|b| b.to_bytes())
            };
            if let Some(raw) = maybe_raw {
                let st = ctx.state.lock().unwrap();
                if let Some(sess) = st.sessions.get(&session_id) {
                    let _ = sess.send(MSG_BLOCK, raw);
                }
            }
        }

        MSG_BLOCK => {
            if payload.len() > MAX_BLOCK_SIZE {
                ctx.record_misbehavior(
                    remote_ip,
                    SCORE_INVALID_BLOCK,
                    "block payload exceeds MAX_BLOCK_SIZE",
                );
                return;
            }
            let block = match Block::from_bytes(&payload) {
                Ok(b) => b,
                Err(_) => {
                    ctx.record_misbehavior(
                        remote_ip,
                        SCORE_MALFORMED_PAYLOAD,
                        "malformed block bytes",
                    );
                    return;
                }
            };
            let block_hash = block.header.block_hash();

            // Clear from this session's in-flight set.
            {
                let mut st = ctx.state.lock().unwrap();
                if let Some(sess) = st.sessions.get_mut(&session_id) {
                    sess.inflight_blocks.remove(&block_hash);
                }
            }

            match ctx.add_block_validated(block.clone()) {
                Ok((h, became_tip)) => {
                    accept_block_and_drain(ctx, session_id, &block, block_hash, h, became_tip);
                    // Pipeline the next batch of missing blocks if still syncing.
                    ctx.request_missing_blocks_from_session(session_id);
                }
                Err(ChainError::DuplicateBlock) => {
                    ctx.request_missing_blocks_from_session(session_id);
                }
                Err(ChainError::UnknownParent) => {
                    // If the header is already consensus-validated (out-of-order block delivery),
                    // buffer it until its parent arrives; otherwise request headers-first sync.
                    let header_known = ctx.chain.lock().unwrap().get_header(&block_hash).is_some();
                    if header_known {
                        ctx.state.lock().unwrap().buffer_pending_block(
                            block_hash,
                            PendingBlockEntry {
                                block,
                                source_ip: remote_ip,
                                session_id,
                            },
                        );
                    } else {
                        ctx.request_headers_from_session(session_id);
                    }
                }
                Err(ChainError::InvalidPow) => {
                    ctx.record_misbehavior(
                        remote_ip,
                        SCORE_INVALID_POW,
                        "invalid RandomX PoW in block",
                    );
                }
                Err(ChainError::BadTimestamp(ref msg)) if msg.contains("too far in future") => {
                    // Do not ban on mild clock skew.
                }
                Err(
                    ChainError::BlockTooLarge(_)
                    | ChainError::BadVersion(_)
                    | ChainError::BadTargetBits { .. }
                    | ChainError::BadMerkleRoot
                    | ChainError::BadCoinbase(_)
                    | ChainError::InvalidTx(_)
                    | ChainError::BadTimestamp(_),
                ) => {
                    ctx.record_misbehavior(
                        remote_ip,
                        SCORE_INVALID_BLOCK,
                        "invalid consensus block",
                    );
                }
                Err(e) => {
                    eprintln!("[p2p] block processing error: {e}");
                }
            }
        }

        MSG_TX_STEM | MSG_TX_FLUFF => {
            if payload.len() > MAX_TX_SIZE {
                ctx.record_misbehavior(
                    remote_ip,
                    SCORE_MALFORMED_PAYLOAD,
                    "transaction exceeds MAX_TX_SIZE",
                );
                return;
            }
            let tx = match Transaction::from_bytes(&payload) {
                Ok(t) => t,
                Err(_) => {
                    ctx.record_misbehavior(
                        remote_ip,
                        SCORE_MALFORMED_PAYLOAD,
                        "malformed transaction bytes",
                    );
                    return;
                }
            };
            let txid = tx.txid();
            let is_fluff = kind == MSG_TX_FLUFF;

            let (already_in_mempool, res) = {
                let mut chain = ctx.chain.lock().unwrap();
                let existed = chain.mempool_contains(&txid);
                let res = chain.add_to_mempool(tx.clone());
                (existed, res)
            };
            match res {
                Ok((id, fee)) => {
                    if already_in_mempool {
                        if is_fluff {
                            // Observing a valid fluff for a tx in our stem pool cancels its embargo timer!
                            let was_in_stem = {
                                let mut st = ctx.state.lock().unwrap();
                                let in_stem = st.dandelion.stem_pool.contains_key(&txid);
                                st.dandelion.mark_fluffed(txid);
                                in_stem
                            };
                            if was_in_stem {
                                let raw = tx.to_bytes();
                                let st = ctx.state.lock().unwrap();
                                for sess in st.sessions.values() {
                                    if sess.id != session_id {
                                        let _ = sess.send(MSG_TX_FLUFF, raw.clone());
                                    }
                                }
                            }
                        }
                        return;
                    }
                    let phase = if is_fluff { "fluff" } else { "stem" };
                    eprintln!(
                        "[p2p] accepted tx {}.. (fee={fee}, dandelion={phase})",
                        hex::encode(&id[..6])
                    );
                    ctx.relay_tx_internal(&tx, !is_fluff, Some(session_id));
                }
                Err(ChainError::InvalidTx(msg)) => {
                    // Penalize cryptographic signature failures & structural consensus violations,
                    // but do not ban for benign mempool races (missing UTXO, low fee, conflicts).
                    if is_malicious_tx_error(&msg) {
                        ctx.record_misbehavior(
                            remote_ip,
                            SCORE_BAD_SIGNATURE,
                            &format!("invalid tx: {msg}"),
                        );
                    }
                }
                Err(_) => {}
            }
        }

        _ => {
            ctx.record_misbehavior(
                remote_ip,
                SCORE_MALFORMED_PAYLOAD,
                &format!("unknown P2P message kind {kind}"),
            );
        }
    }
}

fn accept_block_and_drain(
    ctx: &Arc<NodeContext>,
    session_id: u64,
    first_block: &Block,
    first_hash: Hash32,
    first_height: u64,
    first_became_tip: bool,
) {
    let mut queue = VecDeque::new();
    let header_h = ctx.chain.lock().unwrap().header_height();
    {
        let mut st = ctx.state.lock().unwrap();
        if let Some(sess) = st.sessions.get_mut(&session_id) {
            if first_height > sess.best_height {
                sess.best_height = first_height;
                sess.best_hash = first_hash;
            }
        }
    }
    eprintln!(
        "[p2p] accepted block height={first_height} hash={}.. (tip={first_became_tip})",
        hex::encode(&first_hash[..6])
    );
    if first_became_tip && first_height >= header_h {
        ctx.broadcast_block_except(first_block, Some(session_id));
    }
    queue.push_back(first_hash);

    while let Some(parent_hash) = queue.pop_front() {
        let children = ctx.state.lock().unwrap().take_pending_children(&parent_hash);
        for (child_hash, entry) in children {
            match ctx.add_block_validated(entry.block.clone()) {
                Ok((h, became_tip)) => {
                    let cur_header_h = ctx.chain.lock().unwrap().header_height();
                    {
                        let mut st = ctx.state.lock().unwrap();
                        if let Some(sess) = st.sessions.get_mut(&entry.session_id) {
                            if h > sess.best_height {
                                sess.best_height = h;
                                sess.best_hash = child_hash;
                            }
                        }
                    }
                    if became_tip && h >= cur_header_h {
                        ctx.broadcast_block_except(&entry.block, Some(entry.session_id));
                    }
                    queue.push_back(child_hash);
                }
                Err(ChainError::InvalidPow) => {
                    ctx.record_misbehavior(
                        entry.source_ip,
                        SCORE_INVALID_POW,
                        "invalid RandomX PoW in block",
                    );
                }
                Err(ChainError::BadTimestamp(ref msg)) if msg.contains("too far in future") => {}
                Err(
                    ChainError::BlockTooLarge(_)
                    | ChainError::BadVersion(_)
                    | ChainError::BadTargetBits { .. }
                    | ChainError::BadMerkleRoot
                    | ChainError::BadCoinbase(_)
                    | ChainError::InvalidTx(_)
                    | ChainError::BadTimestamp(_),
                ) => {
                    ctx.record_misbehavior(
                        entry.source_ip,
                        SCORE_INVALID_BLOCK,
                        "invalid consensus block",
                    );
                }
                Err(_) => {}
            }
        }
    }
}

fn is_malicious_tx_error(msg: &str) -> bool {
    msg.contains("SQIsign verification failed")
        || msg.contains("unexpected coinbase")
        || msg.contains("strictly sorted")
        || msg.contains("canonically sorted")
        || msg.contains("unsupported output address version")
        || msg.contains("auth public keys do not match")
        || msg.contains("exceeds max")
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::Ipv4Addr;

    use crate::params::{Network, NetworkParams};

    #[test]
    fn framing_roundtrip_and_strict_limits() {
        let mut buf = Vec::new();
        let payload = b"hello scruple p2p".to_vec();
        write_frame(&mut buf, MSG_PING, &payload).unwrap();

        let mut cursor = Cursor::new(buf);
        let (kind, decoded) = read_frame(&mut cursor).unwrap();
        assert_eq!(kind, MSG_PING);
        assert_eq!(decoded, payload);

        // Bad magic rejected.
        let mut bad_magic = Cursor::new(b"BAD!\x01\x00\x00\x00\x00".to_vec());
        assert!(matches!(
            read_frame(&mut bad_magic),
            Err(FrameError::BadMagic([b'B', b'A', b'D', b'!']))
        ));

        // Oversized frame rejected before allocating huge buffer.
        let mut oversized = Vec::new();
        oversized.extend_from_slice(&P2P_MAGIC);
        oversized.push(MSG_BLOCK);
        oversized.extend_from_slice(&((MAX_FRAME_LEN as u32) + 1).to_le_bytes());
        let mut cur = Cursor::new(oversized);
        assert!(matches!(
            read_frame(&mut cur),
            Err(FrameError::OversizedFrame(n)) if n == MAX_FRAME_LEN + 1
        ));

        // write_frame also refuses oversized payloads.
        let huge = vec![0u8; MAX_FRAME_LEN + 1];
        let mut sink = Vec::new();
        assert!(matches!(
            write_frame(&mut sink, MSG_BLOCK, &huge),
            Err(FrameError::OversizedFrame(_))
        ));
    }

    #[test]
    fn ipv4_slash16_subnet_diversity_enforced() {
        assert_eq!(
            ipv4_subnet_key(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            Some((198, 51))
        );
        assert_eq!(
            ipv4_subnet_key(IpAddr::V4(Ipv4Addr::new(198, 51, 200, 99))),
            Some((198, 51))
        );
        assert_eq!(
            ipv4_subnet_key(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            Some((203, 0))
        );
        // Loopback exempted for local testing.
        assert_eq!(
            ipv4_subnet_key(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            None
        );

        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);

        // Simulate an active outbound session in 198.51.0.0/16 using a loopback socket pair.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let _server = listener.accept().unwrap();
        let (tx, _rx) = mpsc::sync_channel(8);
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(
                1,
                PeerSession {
                    id: 1,
                    remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 10, 1)), 18333),
                    dial_addr: Some("198.51.10.1:18333".into()),
                    advertised_addr: None,
                    hello_received: false,
                    peers_received: 0,
                    direction: PeerDirection::Outbound,
                    tx,
                    shutdown_stream: client,
                    best_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: Instant::now(),
                    last_seen: Instant::now(),
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                },
            );
        }

        // Same /16 subnet rejected for outbound; different /16 allowed.
        assert!(!ctx.can_add_outbound_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 99, 42))));
        assert!(ctx.can_add_outbound_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))));
    }

    #[test]
    fn misbehavior_scoring_and_temporary_ban() {
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        ctx.set_ban_duration(Duration::from_millis(120));

        let attacker = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        assert!(!ctx.is_banned(attacker));

        // Partial score below threshold does not ban yet.
        assert!(!ctx.record_misbehavior(attacker, 50, "malformed payload"));
        assert!(!ctx.is_banned(attacker));
        assert_eq!(ctx.misbehavior_score(attacker), 50);

        // Reaching >= 100 bans the IP.
        assert!(ctx.record_misbehavior(attacker, 50, "second violation"));
        assert!(ctx.is_banned(attacker));
        assert_eq!(ctx.ban_count(), 1);
        let bans = ctx.ban_list();
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0].ip, "203.0.113.9");
        assert_eq!(bans[0].score, 100);

        // Ban expires cleanly after configured duration.
        thread::sleep(Duration::from_millis(160));
        assert!(!ctx.is_banned(attacker));
        assert_eq!(ctx.ban_count(), 0);
    }

    #[test]
    fn dandelion_embargo_fallback_and_fluff_cancellation() {
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        ctx.set_dandelion_config(DandelionConfig {
            epoch_duration: Duration::from_secs(600),
            embargo_duration: Duration::from_millis(80),
            stem_probability: 1.0,
        });

        // Attach two mock connected outbound peer sessions with channels we can inspect.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let s1 = TcpStream::connect(addr).unwrap();
        let _a1 = listener.accept().unwrap();
        let s2 = TcpStream::connect(addr).unwrap();
        let _a2 = listener.accept().unwrap();

        let (tx1, rx1) = mpsc::sync_channel::<Frame>(16);
        let (tx2, rx2) = mpsc::sync_channel::<Frame>(16);
        {
            let mut st = ctx.state.lock().unwrap();
            for (id, port, tx, stream) in [(1, 18334, tx1, s1), (2, 18335, tx2, s2)] {
                st.sessions.insert(
                    id,
                    PeerSession {
                        id,
                        remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                        dial_addr: Some(format!("127.0.0.1:{port}")),
                        advertised_addr: None,
                        hello_received: false,
                        peers_received: 0,
                        direction: PeerDirection::Outbound,
                        tx,
                        shutdown_stream: stream,
                        best_height: 0,
                        best_hash: [0u8; 32],
                        connected_at: Instant::now(),
                        last_seen: Instant::now(),
                        pending_ping: None,
                        last_rtt_ms: None,
                        inflight_blocks: HashMap::new(),
                    },
                );
            }
        }

        // Originate a dummy transaction in stem phase.
        let dummy_tx = Transaction::new_coinbase(1, [7u8; 32], 100_000_000);
        let txid = dummy_tx.txid();
        ctx.relay_tx(&dummy_tx, true);

        // Exactly ONE peer receives MSG_TX_STEM; the other receives nothing yet!
        let m1 = rx1.try_recv().ok();
        let m2 = rx2.try_recv().ok();
        assert_eq!(m1.is_some() ^ m2.is_some(), true);
        let (kind, _) = m1.or(m2).unwrap();
        assert_eq!(kind, MSG_TX_STEM);
        assert_eq!(ctx.dandelion_stem_pool_len(), 1);
        assert!(!ctx.dandelion_is_fluffed(&txid));

        // Before embargo expires, tick_dandelion does not fluff.
        assert_eq!(ctx.tick_dandelion(), 0);

        // Simulate black-hole stem peer: wait past embargo, tick_dandelion fluffs to ALL peers!
        thread::sleep(Duration::from_millis(100));
        assert_eq!(ctx.tick_dandelion(), 1);
        assert_eq!(ctx.dandelion_stem_pool_len(), 0);
        assert!(ctx.dandelion_is_fluffed(&txid));

        let f1 = rx1.try_recv().unwrap();
        let f2 = rx2.try_recv().unwrap();
        assert_eq!(f1.0, MSG_TX_FLUFF);
        assert_eq!(f2.0, MSG_TX_FLUFF);

        // Now test a second tx where fluff is observed BEFORE embargo -> cancels embargo!
        let dummy_tx2 = Transaction::new_coinbase(2, [9u8; 32], 100_000_000);
        let txid2 = dummy_tx2.txid();
        ctx.relay_tx(&dummy_tx2, true);
        let _ = rx1.try_recv();
        let _ = rx2.try_recv();
        assert_eq!(ctx.dandelion_stem_pool_len(), 1);

        // Observe fluff -> removes from stem_pool so embargo tick emits 0.
        ctx.state.lock().unwrap().dandelion.mark_fluffed(txid2);
        thread::sleep(Duration::from_millis(100));
        assert_eq!(ctx.tick_dandelion(), 0);
        assert!(ctx.dandelion_is_fluffed(&txid2));
        assert!(rx1.try_recv().is_err());
        assert!(rx2.try_recv().is_err());
    }

    #[test]
    fn live_tcp_persistent_session_ping_and_malformed_frame_ban() {
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        // Connect and exchange Ping/Pong on a persistent TCP stream.
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (hello_kind, _hello_payload) = read_frame(&mut stream).unwrap();
        assert_eq!(hello_kind, MSG_HELLO);

        let nonce = 0xdead_beef_cafe_1234u64;
        write_frame(&mut stream, MSG_PING, &nonce.to_le_bytes()).unwrap();
        let (pong_kind, pong_payload) = read_frame(&mut stream).unwrap();
        assert_eq!(pong_kind, MSG_PONG);
        assert_eq!(pong_payload, nonce.to_le_bytes());

        // Now send bad magic -> server must ban our IP immediately.
        stream.write_all(b"NOPE\x01\x00\x00\x00\x00").unwrap();
        stream.flush().unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)) {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        ctx.shutdown();
    }

    #[test]
    fn live_two_node_headers_first_sync_and_peer_gossip() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain_a = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        for _ in 0..3 {
            chain_a.mine_one_block([0x11u8; 32], &mut pow).unwrap();
        }
        let expected_tip = chain_a.tip_hash();
        assert_eq!(chain_a.height(), 3);

        let ctx_a = NodeContext::new(chain_a, "127.0.0.1:0".into(), vec![]);
        let addr_a = start_p2p_with_addr(Arc::clone(&ctx_a)).unwrap();

        let chain_b = ChainState::new_in_memory(params);
        let ctx_b = NodeContext::new(chain_b, "127.0.0.1:0".into(), vec![addr_a.to_string()]);
        let _addr_b = start_p2p_with_addr(Arc::clone(&ctx_b)).unwrap();

        // Wait for Node B to complete headers-first sync (GetHeaders -> Headers -> GetBlock -> Block).
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if ctx_b.chain.lock().unwrap().height() == 3 {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }

        assert_eq!(ctx_b.chain.lock().unwrap().height(), 3);
        assert_eq!(ctx_b.chain.lock().unwrap().tip_hash(), expected_tip);
        assert!(ctx_b.connected_peer_count() >= 1);
        assert!(ctx_a.connected_peer_count() >= 1);

        ctx_b.shutdown();
        ctx_a.shutdown();
    }

    #[test]
    fn invalid_pow_header_bans_peer_ip() {
        let params = NetworkParams::for_network(Network::Devnet);
        let chain = ChainState::new_in_memory(params);
        let genesis_hash = chain.tip_hash();
        let genesis_ts = chain.get_header_by_height(0).unwrap().timestamp;
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (hello_kind, _) = read_frame(&mut stream).unwrap();
        assert_eq!(hello_kind, MSG_HELLO);

        // Craft a header with an impossibly hard target_bits / invalid PoW.
        let bad_hdr = BlockHeader {
            version: crate::params::BLOCK_VERSION,
            prev_hash: genesis_hash,
            merkle_root: [0xaa; 32],
            timestamp: genesis_ts + 300,
            target_bits: 0x0100_0001, // mismatches expected target_bits
            nonce: 0,
        };
        let payload = encode_headers(&[bad_hdr]);
        write_frame(&mut stream, MSG_HEADERS, &payload).unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)) {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(ctx.ban_count(), 1);
        ctx.shutdown();
    }

    #[test]
    fn partial_frame_timeout_does_not_desync_or_ban() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut writer = TcpStream::connect(addr).unwrap();
        let (mut reader, _) = listener.accept().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_millis(60)))
            .unwrap();

        // 1) Idle timeout with 0 bytes read returns Ok(None) and keeps stream synchronized.
        assert!(matches!(read_frame_session(&mut reader), Ok(None)));
        write_frame(&mut writer, MSG_PING, &7u64.to_le_bytes()).unwrap();
        let frame = read_frame_session(&mut reader).unwrap().unwrap();
        assert_eq!(frame.0, MSG_PING);
        assert_eq!(frame.1, 7u64.to_le_bytes());

        // 2) Partial frame followed by timeout returns Err(FrameError::Io) instead of
        // silently discarding bytes and misinterpreting the tail as BadMagic.
        writer.write_all(&P2P_MAGIC).unwrap();
        writer.flush().unwrap();
        assert!(matches!(
            read_frame_session(&mut reader),
            Err(FrameError::Io(_))
        ));
    }

    #[test]
    fn unknown_parent_headers_and_future_timestamp_do_not_ban() {
        let params = NetworkParams::for_network(Network::Devnet);
        let chain = ChainState::new_in_memory(params);
        let genesis_hash = chain.tip_hash();
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        assert_eq!(read_frame(&mut stream).unwrap().0, MSG_HELLO);

        // Unknown-parent header batch must not incur ban points.
        let orphan_hdr = BlockHeader {
            version: crate::params::BLOCK_VERSION,
            prev_hash: [0x99; 32],
            merkle_root: [0xaa; 32],
            timestamp: unix_now_secs(),
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        for _ in 0..6 {
            write_frame(&mut stream, MSG_HEADERS, &encode_headers(&[orphan_hdr.clone()])).unwrap();
        }

        // Mildly future timestamp header (> now + MAX_FUTURE_BLOCK_TIME) must not instant-ban.
        let future_hdr = BlockHeader {
            version: crate::params::BLOCK_VERSION,
            prev_hash: genesis_hash,
            merkle_root: [0xbb; 32],
            timestamp: unix_now_secs() + crate::params::MAX_FUTURE_BLOCK_TIME + 120,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        write_frame(&mut stream, MSG_HEADERS, &encode_headers(&[future_hdr])).unwrap();

        write_frame(&mut stream, MSG_PING, &99u64.to_le_bytes()).unwrap();
        let (kind, payload) = read_frame(&mut stream).unwrap();
        assert_eq!(kind, MSG_PONG);
        assert_eq!(payload, 99u64.to_le_bytes());
        assert_eq!(ctx.misbehavior_score(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0);
        assert!(!ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        ctx.shutdown();
    }

    #[test]
    fn out_of_order_blocks_buffered_and_accepted_in_order() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain_a = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let mut blocks = Vec::new();
        for _ in 0..3 {
            let (b, _, _) = chain_a.mine_one_block([0x22; 32], &mut pow).unwrap();
            blocks.push(b);
        }
        let expected_tip = chain_a.tip_hash();

        let chain_b = ChainState::new_in_memory(params);
        let ctx_b = NodeContext::new(chain_b, "127.0.0.1:0".into(), vec![]);
        let addr_b = start_p2p_with_addr(Arc::clone(&ctx_b)).unwrap();

        let mut stream = TcpStream::connect(addr_b).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        assert_eq!(read_frame(&mut stream).unwrap().0, MSG_HELLO);

        // Send all 3 validated headers first.
        let headers: Vec<BlockHeader> = blocks.iter().map(|b| b.header.clone()).collect();
        write_frame(&mut stream, MSG_HEADERS, &encode_headers(&headers)).unwrap();

        // Deliver blocks in reverse order: 3, 2, then 1!
        write_frame(&mut stream, MSG_BLOCK, &blocks[2].to_bytes()).unwrap();
        write_frame(&mut stream, MSG_BLOCK, &blocks[1].to_bytes()).unwrap();
        write_frame(&mut stream, MSG_BLOCK, &blocks[0].to_bytes()).unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && ctx_b.chain.lock().unwrap().height() < 3 {
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(ctx_b.chain.lock().unwrap().height(), 3);
        assert_eq!(ctx_b.chain.lock().unwrap().tip_hash(), expected_tip);
        assert!(ctx_b.state.lock().unwrap().pending_blocks.is_empty());
        ctx_b.shutdown();
    }

    #[test]
    fn ipv6_subnet_diversity_inbound_per_ip_and_self_connect() {
        use std::net::Ipv6Addr;

        // IPv4-mapped IPv6 unwraps cleanly to /16; mapped loopback is exempted.
        let mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 1).to_ipv6_mapped());
        assert_eq!(ipv4_subnet_key(mapped), Some((198, 51)));
        let mapped_lo = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        assert_eq!(ipv4_subnet_key(mapped_lo), None);

        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "0.0.0.0:18333".into(), vec![]);
        {
            let mut st = ctx.state.lock().unwrap();
            st.bound_sock_addr = Some("0.0.0.0:18333".parse().unwrap());
            assert!(st.is_self_target("127.0.0.1:18333", Some("127.0.0.1:18333".parse().unwrap())));
            assert!(!st.is_self_target("127.0.0.1:18334", Some("127.0.0.1:18334".parse().unwrap())));
        }

        // Simulate an active IPv6 outbound session in 2001:db8:1::/32.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let _server = listener.accept().unwrap();
        let (tx, _rx) = mpsc::sync_channel(8);
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(
                1,
                PeerSession {
                    id: 1,
                    remote_addr: SocketAddr::new(
                        IpAddr::V6("2001:db8:1::1".parse::<Ipv6Addr>().unwrap()),
                        18333,
                    ),
                    dial_addr: None,
                    advertised_addr: None,
                    hello_received: false,
                    peers_received: 0,
                    direction: PeerDirection::Outbound,
                    tx,
                    shutdown_stream: client,
                    best_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: Instant::now(),
                    last_seen: Instant::now(),
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                },
            );
        }
        // Same IPv6 /32 (2001:db8::/32) rejected; different IPv6 /32 (2001:db9::/32) allowed.
        assert!(!ctx.can_add_outbound_ip(IpAddr::V6("2001:db8:1:ffff::2".parse().unwrap())));
        assert!(!ctx.can_add_outbound_ip(IpAddr::V6("2001:db8:2::1".parse().unwrap())));
        assert!(ctx.can_add_outbound_ip(IpAddr::V6("2001:db9:2::1".parse().unwrap())));

        // Per-IP inbound cap enforced for non-loopback IPs.
        let ext_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44));
        for i in 10..(10 + MAX_INBOUND_PER_IP as u64) {
            let c = TcpStream::connect(addr).unwrap();
            let _s = listener.accept().unwrap();
            let (tx, _rx) = mpsc::sync_channel(4);
            let mut st = ctx.state.lock().unwrap();
            assert!(st.can_accept_inbound(ext_ip));
            st.sessions.insert(
                i,
                PeerSession {
                    id: i,
                    remote_addr: SocketAddr::new(ext_ip, 40000 + i as u16),
                    dial_addr: None,
                    advertised_addr: None,
                    hello_received: false,
                    peers_received: 0,
                    direction: PeerDirection::Inbound,
                    tx,
                    shutdown_stream: c,
                    best_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: Instant::now(),
                    last_seen: Instant::now(),
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                },
            );
        }
        assert!(!ctx.state.lock().unwrap().can_accept_inbound(ext_ip));
        assert!(ctx.state.lock().unwrap().can_accept_inbound(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn gossip_addr_validation_dandelion_per_sender_and_mutated_auth_fluff() {
        let ext = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(!is_valid_gossip_addr("0.0.0.0:18333", lo));
        assert!(!is_valid_gossip_addr("127.0.0.1:0", lo));
        assert!(!is_valid_gossip_addr("foo:bar", lo));
        assert!(!is_valid_gossip_addr("http://evil.com:80", lo));
        assert!(!is_valid_gossip_addr("127.0.0.1:18333", ext));
        assert!(is_valid_gossip_addr("127.0.0.1:18333", lo));
        assert!(is_valid_gossip_addr("198.51.100.2:18333", ext));

        // Dandelion per-sender stem routing stays deterministic within an epoch.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut sessions = HashMap::new();
        for id in [1u64, 2, 3] {
            let s = TcpStream::connect(addr).unwrap();
            let _a = listener.accept().unwrap();
            let (tx, _rx) = mpsc::sync_channel(4);
            sessions.insert(
                id,
                PeerSession {
                    id,
                    remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19000 + id as u16),
                    dial_addr: None,
                    advertised_addr: None,
                    hello_received: false,
                    peers_received: 0,
                    direction: PeerDirection::Outbound,
                    tx,
                    shutdown_stream: s,
                    best_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: Instant::now(),
                    last_seen: Instant::now(),
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                },
            );
        }
        let mut ds = DandelionState::new(DandelionConfig::default());
        ds.stem_relay_peer = Some(1);
        let first = ds.select_stem_peer(&sessions, Some(1)).unwrap();
        assert_ne!(first, 1);
        for _ in 0..10 {
            assert_eq!(ds.select_stem_peer(&sessions, Some(1)), Some(first));
        }

        // Mutated-auth MSG_TX_FLUFF with an existing mempool txid must NOT cancel stem embargo
        // and MUST ban the peer (non-SUF-CMA protection).
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let (mut alice, _) = crate::wallet::Wallet::create_new();
        let alice_hash = alice.keys[0].addr_hash().unwrap();
        for _ in 0..3 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let utxos = chain.utxos_for_addresses(&[alice_hash]);
        let tx = alice
            .build_and_sign_tx(&utxos, [0x55; 32], 40_000_000, 100_000)
            .unwrap();
        let txid = tx.txid();
        chain.add_to_mempool(tx.clone()).unwrap();

        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        ctx.set_dandelion_config(DandelionConfig {
            epoch_duration: Duration::from_secs(600),
            embargo_duration: Duration::from_secs(60),
            stem_probability: 1.0,
        });
        ctx.relay_tx(&tx, true);
        assert_eq!(ctx.dandelion_stem_pool_len(), 1);
        assert!(!ctx.dandelion_is_fluffed(&txid));

        let p2p_addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();
        let mut peer_stream = TcpStream::connect(p2p_addr).unwrap();
        peer_stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert_eq!(read_frame(&mut peer_stream).unwrap().0, MSG_HELLO);

        let mut bad_fluff = tx;
        bad_fluff.auth[0].sig[0] ^= 0xff;
        assert_eq!(bad_fluff.txid(), txid);
        write_frame(&mut peer_stream, MSG_TX_FLUFF, &bad_fluff.to_bytes()).unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)) {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(ctx.dandelion_stem_pool_len(), 1);
        assert!(!ctx.dandelion_is_fluffed(&txid));
        ctx.shutdown();
    }
}

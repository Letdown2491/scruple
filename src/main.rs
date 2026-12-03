use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use clap::{Parser, Subcommand};

use scruple::chain::{genesis_block, genesis_commitment, ChainConfig, ChainState};
use scruple::crypto::{parse_address, Hash32};
use scruple::p2p::{start_p2p, NodeContext};
use scruple::params::{Network, NetworkParams, GRAINS_PER_SCRUPLE, SYMBOL, TICKER};
use scruple::pow::{genesis_randomx_seed, RandomXEngine};
use scruple::rpc::{
    call_rpc, read_rpc_cookie, start_rpc, ChainInfo, SpendableUtxo, RPC_COOKIE_FILENAME,
};
use scruple::types::OutPoint;
use scruple::wallet::{Wallet, WalletError, DEFAULT_GAP_LIMIT};
use zeroize::Zeroizing;

/// Environment variable consulted for the wallet passphrase when `--passphrase` is omitted
/// (keeps the secret out of `ps` output and shell history).
const PASSPHRASE_ENV: &str = "SCRUPLE_PASSPHRASE";

/// Minimum `--prune` depth: undo logs older than this are deleted, so the node cannot reorg
/// deeper than `N` blocks. 288 blocks = 1 day at the 5-minute target.
const MIN_PRUNE_KEEP: u64 = 288;

#[derive(Parser)]
#[command(
    name = "scruple",
    version,
    about = "Scruple (XSL / ℈) — minimalist post-quantum (SQIsign Round-3 + RandomX) UTXO cryptocurrency node"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Manage local SQIsign Round-3 HD & encrypted wallets
    Wallet {
        #[command(subcommand)]
        action: WalletAction,
    },
    /// Run a full validating node (redb storage + RandomX PoW + SQIsign + P2P + cookie-auth JSON-RPC)
    Node {
        /// mainnet refuses to start on the all-zero placeholder anchor; use devnet for local testing
        #[arg(long, default_value = "mainnet")]
        network: Network,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:18333")]
        p2p: String,
        #[arg(long, default_value = "127.0.0.1:18332")]
        rpc: String,
        /// Initial peer addresses (repeatable)
        #[arg(long = "peer")]
        peers: Vec<String>,
        /// Seed peer addresses for bootstrapping (repeatable, host:port)
        #[arg(long = "seed")]
        seeds: Vec<String>,
        /// Optional block pruning: keep only the most recent N (>= 288) full blocks (retains all headers & UTXOs)
        #[arg(long)]
        prune: Option<u64>,
        /// Maintain a persistent txid -> (height, tx_index) index in redb for `get_tx` RPC queries (mutually exclusive with --prune)
        #[arg(long, default_value_t = false)]
        txindex: bool,
        /// Nostr fair-launch 32-byte event ID (64 hex chars) anchoring genesis & RandomX epoch-0 seed
        #[arg(long)]
        nostr_anchor: Option<String>,
        /// Genesis Unix timestamp (the Nostr launch announcement `created_at`; required with --nostr-anchor on mainnet)
        #[arg(long)]
        genesis_time: Option<u64>,
        /// Optional extra path to write the generated RPC .cookie file (mode 0600); <data-dir>/.cookie is always written
        #[arg(long)]
        rpc_cookie: Option<PathBuf>,
    },
    /// Inspect and verify the deterministic Nostr fair-launch Genesis block & RandomX Epoch-0 seed
    Genesis {
        #[arg(long, default_value = "mainnet")]
        network: Network,
        /// 32-byte Nostr launch announcement event ID (64 hex chars)
        #[arg(long, alias = "nostr-anchor")]
        nostr_event: Option<String>,
        /// Announcement Unix timestamp (seconds)
        #[arg(long, alias = "genesis-time")]
        timestamp: Option<u64>,
    },
    /// Query live chain status from a running node
    Info {
        #[arg(long, default_value = "127.0.0.1:18332")]
        rpc: String,
        /// Node data directory (reads <data-dir>/.cookie automatically)
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Explicit RPC cookie hex token or path to .cookie file (overrides --data-dir)
        #[arg(long, alias = "rpc-cookie")]
        cookie: Option<String>,
    },
    /// Mine RandomX blocks on a running node (multi-threaded, Light or 2 GB Full-Memory mode)
    Mine {
        #[arg(long, default_value = "127.0.0.1:18332")]
        rpc: String,
        /// Node data directory (reads <data-dir>/.cookie automatically)
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Explicit RPC cookie hex token or path to .cookie file (overrides --data-dir)
        #[arg(long, alias = "rpc-cookie")]
        cookie: Option<String>,
        /// Wallet file (uses first address, or creates a new HD wallet if missing)
        #[arg(long)]
        wallet: Option<PathBuf>,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
        /// Explicit xsl1:... reward address (overrides --wallet)
        #[arg(long)]
        to: Option<String>,
        /// Number of blocks to mine
        #[arg(long, default_value_t = 1)]
        blocks: u64,
        /// Number of CPU worker threads for RandomX mining
        #[arg(long, default_value_t = 1)]
        threads: usize,
        /// Enable RandomX Full-Memory mode (~2 GB RAM dataset shared across threads for 5-10x faster CPU mining)
        #[arg(long, default_value_t = false)]
        full_mem: bool,
    },
    /// Show mature, immature, and pending outgoing balances for a wallet
    Balance {
        #[arg(long, default_value = "127.0.0.1:18332")]
        rpc: String,
        /// Node data directory (reads <data-dir>/.cookie automatically)
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Explicit RPC cookie hex token or path to .cookie file (overrides --data-dir)
        #[arg(long, alias = "rpc-cookie")]
        cookie: Option<String>,
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Build, sign (SQIsign Round-3), and broadcast a transaction
    Send {
        #[arg(long, default_value = "127.0.0.1:18332")]
        rpc: String,
        /// Node data directory (reads <data-dir>/.cookie automatically)
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Explicit RPC cookie hex token or path to .cookie file (overrides --data-dir)
        #[arg(long, alias = "rpc-cookie")]
        cookie: Option<String>,
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
        /// Recipient address (xsl1:<64-hex>)
        #[arg(long)]
        to: String,
        /// Amount in Scruples (exact decimal XSL, up to 8 decimals, e.g. 0.5)
        #[arg(long)]
        amount: String,
        /// Fee in Scruples (exact decimal XSL; default 0.001 XSL = 100,000 grains)
        #[arg(long, default_value = "0.001")]
        fee: String,
    },
}

#[derive(Subcommand)]
enum WalletAction {
    /// Create a new HD SQIsign wallet (prints 24-word BIP-39 mnemonic backup) or derive the next address if wallet exists
    New {
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Prompt (no echo) for a passphrase to encrypt the wallet at rest (Argon2id + ChaCha20-Poly1305)
        #[arg(long, default_value_t = false)]
        encrypt: bool,
        /// Encryption passphrase (discouraged: visible in `ps`/shell history; prefer --encrypt or $SCRUPLE_PASSPHRASE)
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Recover a deterministic SQIsign HD wallet from a 24-word BIP-39 mnemonic
    Recover {
        /// 24-word BIP-39 recovery phrase (omit to be prompted on stdin, keeping it out of shell history)
        #[arg(long)]
        mnemonic: Option<String>,
        /// Destination wallet file (must not already exist)
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Prompt (no echo) for a passphrase to encrypt the recovered wallet at rest
        #[arg(long, default_value_t = false)]
        encrypt: bool,
        /// Encryption passphrase (discouraged: visible in `ps`/shell history; prefer --encrypt or $SCRUPLE_PASSPHRASE)
        #[arg(long)]
        passphrase: Option<String>,
        /// Initial HD address gap limit to derive
        #[arg(long, default_value_t = DEFAULT_GAP_LIMIT)]
        gap_limit: u32,
    },
    /// Rescan a running node's active UTXO set to discover all used receive & change HD addresses
    Rescan {
        #[arg(long, default_value = "127.0.0.1:18332")]
        rpc: String,
        /// Node data directory (reads <data-dir>/.cookie automatically)
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Explicit RPC cookie hex token or path to .cookie file (overrides --data-dir)
        #[arg(long, alias = "rpc-cookie")]
        cookie: Option<String>,
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
        /// Consecutive unused HD addresses to scan past the highest used index
        #[arg(long, default_value_t = DEFAULT_GAP_LIMIT)]
        gap_limit: u32,
    },
    /// List addresses stored in a wallet file
    List {
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
    },
}

/// Parse an exact decimal XSL amount (e.g. "0.1", "12", ".5") into grains without any
/// floating-point rounding. Rejects signs, exponents, NaN/inf, more than 8 decimals, and `u64` overflow.
fn parse_scruples(input: &str) -> Result<u64, String> {
    let s = input.trim();
    let (int_part, frac_part) = s.split_once('.').unwrap_or((s, ""));
    let all_digits = |p: &str| p.bytes().all(|b| b.is_ascii_digit());
    if (int_part.is_empty() && frac_part.is_empty()) || !all_digits(int_part) || !all_digits(frac_part)
    {
        return Err(format!(
            "invalid amount {input:?}: expected a plain decimal XSL value like 0.5"
        ));
    }
    if frac_part.len() > 8 {
        return Err(format!(
            "invalid amount {input:?}: at most 8 decimal places (1 grain = 0.00000001 XSL)"
        ));
    }
    let too_large = || format!("invalid amount {input:?}: too large");
    let whole: u64 = if int_part.is_empty() {
        0
    } else {
        int_part.parse().map_err(|_| too_large())?
    };
    let mut frac: u64 = 0;
    for i in 0..8 {
        let digit = frac_part.as_bytes().get(i).map_or(0, |b| u64::from(b - b'0'));
        frac = frac * 10 + digit;
    }
    whole
        .checked_mul(GRAINS_PER_SCRUPLE)
        .and_then(|g| g.checked_add(frac))
        .ok_or_else(too_large)
}

fn format_scruples(grains: u64) -> String {
    format!(
        "{}.{:08}",
        grains / GRAINS_PER_SCRUPLE,
        grains % GRAINS_PER_SCRUPLE
    )
}

fn resolve_rpc_cookie(cookie_arg: Option<&str>, data_dir: &Path) -> Result<String, String> {
    if let Some(raw) = cookie_arg {
        let trimmed = raw.trim();
        let candidate_path = Path::new(trimmed);
        if candidate_path.is_file() {
            let content = fs::read_to_string(candidate_path).map_err(|e| {
                format!(
                    "failed to read RPC cookie file {}: {e}",
                    candidate_path.display()
                )
            })?;
            let token = content.trim().to_string();
            if token.is_empty() {
                return Err(format!(
                    "RPC cookie file {} is empty",
                    candidate_path.display()
                ));
            }
            return Ok(token);
        }
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    read_rpc_cookie(data_dir)
}

fn write_cookie_file_0600(path: &Path, cookie: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
    }
    // Remove any pre-existing file (which may have looser permissions or be a symlink) and create
    // a fresh one with O_EXCL so the token is never written into a world-readable inode.
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("failed to replace RPC cookie {}: {e}", path.display())),
    }
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("failed to write RPC cookie {}: {e}", path.display()))?;
    f.write_all(cookie.as_bytes())
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("failed to flush RPC cookie {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to chmod RPC cookie {}: {e}", path.display()))?;
    }
    Ok(())
}

fn build_network_params(
    network: Network,
    nostr_anchor: Option<&str>,
    genesis_time: Option<u64>,
) -> Result<NetworkParams, String> {
    let mut params = match nostr_anchor {
        Some(anchor_hex) => {
            // On mainnet the anchor and its announcement timestamp jointly define genesis; silently
            // falling back to the compiled-in timestamp would fork the node off the real chain.
            if network == Network::Mainnet && genesis_time.is_none() {
                return Err(
                    "--nostr-anchor / --nostr-event on mainnet requires --genesis-time / --timestamp <Nostr created_at unix ts>"
                        .into(),
                );
            }
            let ts = genesis_time.unwrap_or_else(|| NetworkParams::for_network(network).genesis_timestamp);
            NetworkParams::with_nostr_anchor(network, anchor_hex, ts)?
        }
        None => NetworkParams::for_network(network),
    };
    if let Some(ts) = genesis_time {
        params.genesis_timestamp = ts;
    }
    Ok(params)
}

/// Refuse to run a mainnet node on the all-zero pre-launch placeholder anchor.
fn ensure_launchable(params: &NetworkParams) -> Result<(), String> {
    if params.is_placeholder_anchor() {
        return Err("refusing to start mainnet on the pre-launch placeholder genesis anchor: pass \
             --nostr-anchor <64-hex event id> --genesis-time <unix ts> from the published Nostr \
             launch note (verify with `scruple genesis` first), or use --network devnet for local testing"
            .into());
    }
    Ok(())
}

fn check_prune(prune: Option<u64>) -> Result<(), String> {
    match prune {
        Some(n) if n < MIN_PRUNE_KEEP => Err(format!(
            "--prune {n} is too small: must be >= {MIN_PRUNE_KEEP} blocks (deeper reorgs would be impossible)"
        )),
        _ => Ok(()),
    }
}

fn check_storage_flags(prune: Option<u64>, txindex: bool) -> Result<(), String> {
    check_prune(prune)?;
    if txindex && prune.is_some() {
        return Err(
            "--txindex cannot be combined with --prune (pruned nodes discard historical block bodies needed by get_tx)"
                .into(),
        );
    }
    Ok(())
}

#[cfg(unix)]
fn set_tty_echo(on: bool) -> bool {
    std::process::Command::new("stty")
        .arg(if on { "echo" } else { "-echo" })
        .stdin(std::process::Stdio::inherit())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Read one line of secret input from stdin, disabling terminal echo when stdin is a TTY.
fn read_secret_line(prompt: &str) -> Result<Zeroizing<String>, String> {
    let stdin = std::io::stdin();
    let is_tty = stdin.is_terminal();
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    #[cfg(unix)]
    let echo_off = is_tty && set_tty_echo(false);
    #[cfg(not(unix))]
    let echo_off = false;
    if is_tty && !echo_off {
        eprint!("(warning: input will be visible) ");
    }
    let mut line = Zeroizing::new(String::new());
    let res = stdin.lock().read_line(&mut line);
    #[cfg(unix)]
    if echo_off {
        set_tty_echo(true);
        eprintln!();
    }
    if res.map_err(|e| format!("failed to read from stdin: {e}"))? == 0 {
        return Err("no input received on stdin".into());
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

/// Passphrase supplied explicitly via `--passphrase` or `$SCRUPLE_PASSPHRASE` (never prompts).
fn explicit_passphrase(arg: Option<String>) -> Option<Zeroizing<String>> {
    arg.map(Zeroizing::new).or_else(|| {
        std::env::var(PASSPHRASE_ENV)
            .ok()
            .filter(|p| !p.is_empty())
            .map(Zeroizing::new)
    })
}

/// Passphrase for a newly created wallet: explicit (flag/env), else prompted twice if `encrypt`.
fn new_wallet_passphrase(
    arg: Option<String>,
    encrypt: bool,
) -> Result<Option<Zeroizing<String>>, String> {
    if let Some(p) = explicit_passphrase(arg) {
        if p.is_empty() {
            return Err("passphrase cannot be empty".into());
        }
        return Ok(Some(p));
    }
    if !encrypt {
        return Ok(None);
    }
    let first = read_secret_line("New wallet passphrase: ")?;
    if first.is_empty() {
        return Err("passphrase cannot be empty".into());
    }
    let second = read_secret_line("Confirm passphrase: ")?;
    if *first != *second {
        return Err("passphrases do not match".into());
    }
    Ok(Some(first))
}

fn pass_str(p: &Option<Zeroizing<String>>) -> Option<&str> {
    p.as_ref().map(|s| s.as_str())
}

fn print_mnemonic_backup(mnemonic: &str) {
    println!("========================================================================");
    println!("  WRITE DOWN THIS 24-WORD RECOVERY PHRASE AND STORE IT OFFLINE!");
    println!("  It recovers EVERY receiving and change address in this HD wallet.");
    println!("========================================================================");
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    for (row_idx, chunk) in words.chunks(6).enumerate() {
        let line: Vec<String> = chunk
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{:>2}. {:<12}", row_idx * 6 + i + 1, w))
            .collect();
        println!("  {}", line.join(" "));
    }
    println!("------------------------------------------------------------------------");
    println!("  Mnemonic: {mnemonic}");
    println!("========================================================================");
}

/// Load an existing wallet, obtaining the passphrase from `--passphrase`/`$SCRUPLE_PASSPHRASE`
/// or (for encrypted files) an echo-free prompt. Returns the wallet plus the passphrase to use
/// when saving it back, so an encrypted wallet is never re-saved in plaintext.
fn load_existing_wallet(
    path: &Path,
    passphrase_arg: Option<String>,
) -> Result<(Wallet, bool, Option<Zeroizing<String>>), String> {
    if !path.exists() {
        return Err(format!(
            "wallet file {} does not exist (create one with `scruple wallet new --wallet {}`)",
            path.display(),
            path.display()
        ));
    }
    let encrypted = Wallet::is_encrypted_file(path).map_err(|e| e.to_string())?;
    let passphrase = match explicit_passphrase(passphrase_arg) {
        Some(p) => Some(p),
        None if encrypted => Some(read_secret_line(&format!(
            "Passphrase for {}: ",
            path.display()
        ))?),
        None => None,
    };
    let wallet = Wallet::load(path, pass_str(&passphrase)).map_err(|e| e.to_string())?;
    Ok((wallet, encrypted, passphrase))
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Wallet { action } => match action {
            WalletAction::New {
                wallet,
                encrypt,
                passphrase,
            } => {
                if !wallet.exists() {
                    let passphrase = new_wallet_passphrase(passphrase, encrypt)?;
                    let (w, mnemonic) = Wallet::create_new();
                    let mnemonic = Zeroizing::new(mnemonic);
                    w.save_with_passphrase(&wallet, pass_str(&passphrase))
                        .map_err(|e| e.to_string())?;
                    let mode = if passphrase.is_some() {
                        "encrypted (Argon2id + ChaCha20-Poly1305)"
                    } else {
                        "unencrypted"
                    };
                    println!(
                        "Created new SQIsign Level 1 HD wallet in {} ({mode}):",
                        wallet.display()
                    );
                    print_mnemonic_backup(&mnemonic);
                    println!("  [0] {}", w.keys[0].address);
                } else {
                    if encrypt {
                        return Err(
                            "wallet already exists; `--encrypt` only applies when creating a new wallet"
                                .into(),
                        );
                    }
                    let (mut w, _was_encrypted, save_pass) =
                        load_existing_wallet(&wallet, passphrase)?;
                    let rec = w.next_address();
                    w.save_with_passphrase(&wallet, pass_str(&save_pass))
                        .map_err(|e| e.to_string())?;
                    let idx_label = rec
                        .index
                        .map(|i| format!("[{i}]"))
                        .unwrap_or_else(|| format!("[{}]", w.keys.len().saturating_sub(1)));
                    println!(
                        "Derived new SQIsign Level 1 address in {}:",
                        wallet.display()
                    );
                    println!("  {idx_label} {}", rec.address);
                }
            }
            WalletAction::Recover {
                mnemonic,
                wallet,
                encrypt,
                passphrase,
                gap_limit,
            } => {
                if wallet.exists() {
                    return Err(format!(
                        "wallet file {} already exists; refusing to overwrite it (choose another --wallet path)",
                        wallet.display()
                    ));
                }
                let mnemonic = match mnemonic {
                    Some(m) => Zeroizing::new(m),
                    None => read_secret_line("Enter 24-word recovery phrase: ")?,
                };
                let w = Wallet::from_mnemonic(&mnemonic, gap_limit).map_err(|e| e.to_string())?;
                let passphrase = new_wallet_passphrase(passphrase, encrypt)?;
                w.save_with_passphrase(&wallet, pass_str(&passphrase))
                    .map_err(|e| e.to_string())?;
                let mode = if passphrase.is_some() {
                    "encrypted (Argon2id + ChaCha20-Poly1305)"
                } else {
                    "unencrypted"
                };
                println!(
                    "Recovered SQIsign HD wallet to {} ({mode}, {} initial addresses derived).",
                    wallet.display(),
                    w.keys.len()
                );
                if let Some(first) = w.keys.first() {
                    println!("  [0] {}", first.address);
                }
                println!(
                    "Next: run `scruple wallet rescan --wallet {}` against a synced node to discover all UTXOs.",
                    wallet.display()
                );
            }
            WalletAction::Rescan {
                rpc,
                data_dir,
                cookie,
                wallet,
                passphrase,
                gap_limit,
            } => {
                let rpc_cookie = resolve_rpc_cookie(cookie.as_deref(), &data_dir)?;
                let (mut w, _was_encrypted, save_pass) = load_existing_wallet(&wallet, passphrase)?;
                let summary = w
                    .rescan_with_query(gap_limit, |hashes: &[Hash32]| {
                        let hex_hashes: Vec<String> = hashes.iter().map(hex::encode).collect();
                        let val = call_rpc(
                            &rpc,
                            "utxos",
                            serde_json::json!({ "addr_hashes": hex_hashes }),
                            Some(&rpc_cookie),
                        )
                        .map_err(WalletError::Msg)?;
                        let list: Vec<SpendableUtxo> =
                            serde_json::from_value(val).map_err(WalletError::Json)?;
                        Ok(list.into_iter().map(|s| (s.outpoint, s.utxo)).collect())
                    })
                    .map_err(|e| e.to_string())?;
                w.save_with_passphrase(&wallet, pass_str(&save_pass))
                    .map_err(|e| e.to_string())?;
                println!("Rescan complete for {}:", wallet.display());
                println!("  total_addresses:    {}", w.keys.len());
                println!("  newly_derived:      {}", summary.derived_keys);
                println!("  matched_utxos:      {}", summary.matched_utxos);
                println!(
                    "  total_balance:      {SYMBOL}{} {TICKER} ({} grains)",
                    format_scruples(summary.total_balance),
                    summary.total_balance
                );
                if let Some(hi) = summary.highest_used_index {
                    println!("  highest_used_index: {hi}");
                }
            }
            WalletAction::List { wallet, passphrase } => {
                if !wallet.exists() {
                    println!("Wallet file {} does not exist yet.", wallet.display());
                    return Ok(());
                }
                let (w, encrypted, _) = load_existing_wallet(&wallet, passphrase)?;
                println!(
                    "Wallet: {} (type={}, encrypted={}, keys={}, pending_outgoing_utxos={})",
                    wallet.display(),
                    if w.is_hd() { "HD" } else { "legacy" },
                    encrypted,
                    w.keys.len(),
                    w.pending_spent.len()
                );
                if w.keys.is_empty() {
                    println!("  (no addresses)");
                } else {
                    for (i, k) in w.keys.iter().enumerate() {
                        let idx_str = k
                            .index
                            .map(|idx| format!("{idx}"))
                            .unwrap_or_else(|| format!("legacy-{i}"));
                        println!("  [{idx_str}] {}", k.address);
                    }
                }
                if !w.tx_history.is_empty() {
                    println!("Recent local transactions:");
                    for entry in w.tx_history.iter().rev().take(10) {
                        let status = if entry.confirmed { "confirmed" } else { "pending" };
                        println!(
                            "  {}..  {:?}  {SYMBOL}{} {TICKER}  fee={SYMBOL}{}  [{}]",
                            &entry.txid_hex[..entry.txid_hex.len().min(16)],
                            entry.direction,
                            format_scruples(entry.amount),
                            format_scruples(entry.fee),
                            status
                        );
                    }
                }
            }
        },
        Commands::Node {
            network,
            data_dir,
            p2p,
            rpc,
            peers,
            seeds,
            prune,
            txindex,
            nostr_anchor,
            genesis_time,
            rpc_cookie,
        } => {
            let params =
                build_network_params(network, nostr_anchor.as_deref(), genesis_time)?;
            ensure_launchable(&params)?;
            check_storage_flags(prune, txindex)?;
            let mut pow = RandomXEngine::new();
            let chain = ChainState::open_with_config(
                params,
                &data_dir,
                ChainConfig {
                    prune_keep_blocks: prune,
                    txindex,
                },
                &mut pow,
            )
            .map_err(|e| e.to_string())?;
            let genesis_hex = hex::encode(chain.genesis_hash());
            let tip_hex = hex::encode(chain.tip_hash());
            eprintln!(
                "[node] started ({network:?}) height={} header_height={} tip={}.. genesis={}.. anchor={}.. prune={:?} txindex={}",
                chain.height(),
                chain.header_height(),
                &tip_hex[..12],
                &genesis_hex[..12],
                &params.genesis_anchor_hex()[..12],
                prune,
                chain.txindex_enabled(),
            );

            let mut initial_peers = Vec::new();
            let mut seen = HashSet::new();
            for p in peers.into_iter().chain(seeds.into_iter()) {
                let trimmed = p.trim().to_string();
                if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
                    initial_peers.push(trimmed);
                }
            }

            if let Ok(addr) = rpc.parse::<std::net::SocketAddr>() {
                if !addr.ip().is_loopback() {
                    eprintln!(
                        "[warn] JSON-RPC is bound to non-loopback address {addr}; RPC traffic is plaintext HTTP"
                    );
                }
            }
            let ctx = NodeContext::new(chain, p2p, initial_peers);
            start_p2p(ctx.clone()).map_err(|e| e.to_string())?;
            let cookie = match start_rpc(ctx.clone(), rpc, &data_dir) {
                Ok(c) => c,
                Err(e) => {
                    ctx.shutdown();
                    return Err(e.to_string());
                }
            };
            let default_cookie_path = data_dir.join(RPC_COOKIE_FILENAME);
            eprintln!(
                "[rpc] auth cookie written to {} (0600)",
                default_cookie_path.display()
            );
            if let Some(extra_cookie_path) = rpc_cookie {
                if extra_cookie_path != default_cookie_path {
                    write_cookie_file_0600(&extra_cookie_path, &cookie)?;
                    eprintln!(
                        "[rpc] auth cookie mirrored to {} (0600)",
                        extra_cookie_path.display()
                    );
                }
            }
            loop {
                thread::sleep(Duration::from_secs(60));
            }
        }
        Commands::Genesis {
            network,
            nostr_event,
            timestamp,
        } => {
            let params = build_network_params(network, nostr_event.as_deref(), timestamp)?;
            let gen = genesis_block(&params);
            let commitment = genesis_commitment(&params);
            let gen_hash = gen.header.block_hash();
            let rx_seed = genesis_randomx_seed(&params);
            let raw = gen.to_bytes();

            if params.is_placeholder_anchor() {
                eprintln!("[warn] mainnet placeholder anchor: this is NOT the launch genesis (`scruple node` refuses to run on it)");
            }
            println!("network:              {network:?}");
            println!("nostr_event_anchor:   {}", params.genesis_anchor_hex());
            println!("placeholder_anchor:   {}", params.is_placeholder_anchor());
            println!("genesis_timestamp:    {}", params.genesis_timestamp);
            println!("initial_target_bits:  0x{:08x}", params.initial_target_bits);
            println!("genesis_commitment:   {}", hex::encode(commitment));
            println!("genesis_merkle_root:  {}", hex::encode(gen.header.merkle_root));
            println!("genesis_hash:         {}", hex::encode(gen_hash));
            println!("randomx_epoch0_seed:  {}", hex::encode(rx_seed));
            println!("genesis_bytes:        {} bytes", raw.len());
        }
        Commands::Info {
            rpc,
            data_dir,
            cookie,
        } => {
            let rpc_cookie = resolve_rpc_cookie(cookie.as_deref(), &data_dir)?;
            let val = call_rpc(&rpc, "info", serde_json::json!({}), Some(&rpc_cookie))?;
            let info: ChainInfo = serde_json::from_value(val).map_err(|e| e.to_string())?;
            if !info.network.is_empty() {
                println!("network:         {}", info.network);
            }
            println!("height:          {}", info.height);
            println!("header_height:   {}", info.header_height);
            println!("genesis_hash:    {}", info.genesis_hash);
            println!("tip_hash:        {}", info.tip_hash);
            println!("target_bits:     {}", info.next_target_bits);
            println!("utxos:           {}", info.utxo_count);
            println!(
                "mempool:         {} txs ({} bytes)",
                info.mempool_len, info.mempool_bytes
            );
            println!("pruned_below:    {}", info.pruned_below_height);
            println!("txindex:         {}", info.txindex);
            println!(
                "peers:           {} connected / {} known ({:?})",
                info.connected_peers,
                info.peers.len(),
                info.peers
            );
            println!("banned_ips:      {}", info.ban_count);
        }
        Commands::Mine {
            rpc,
            data_dir,
            cookie,
            wallet,
            passphrase,
            to,
            blocks,
            threads,
            full_mem,
        } => {
            let rpc_cookie = resolve_rpc_cookie(cookie.as_deref(), &data_dir)?;
            let address = if let Some(addr) = to {
                addr
            } else {
                let path = wallet.unwrap_or_else(|| PathBuf::from("./wallet.json"));
                if !path.exists() {
                    let passphrase = new_wallet_passphrase(passphrase, false)?;
                    let (w, mnemonic) = Wallet::create_new();
                    let mnemonic = Zeroizing::new(mnemonic);
                    w.save_with_passphrase(&path, pass_str(&passphrase))
                        .map_err(|e| e.to_string())?;
                    println!("Created new HD mining wallet in {}:", path.display());
                    print_mnemonic_backup(&mnemonic);
                    println!("Mining to address [0]: {}", w.keys[0].address);
                    w.keys[0].address.clone()
                } else {
                    let (mut w, _was_encrypted, save_pass) = load_existing_wallet(&path, passphrase)?;
                    if w.keys.is_empty() {
                        let rec = w.next_address();
                        w.save_with_passphrase(&path, pass_str(&save_pass))
                            .map_err(|e| e.to_string())?;
                        println!("Generated new mining address: {}", rec.address);
                        rec.address.clone()
                    } else {
                        w.keys[0].address.clone()
                    }
                }
            };
            let thread_count = threads.max(1);
            let res = call_rpc(
                &rpc,
                "mine",
                serde_json::json!({
                    "address": address,
                    "blocks": blocks,
                    "threads": thread_count,
                    "full_mem": full_mem,
                }),
                Some(&rpc_cookie),
            )?;
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
        }
        Commands::Balance {
            rpc,
            data_dir,
            cookie,
            wallet,
            passphrase,
        } => {
            let rpc_cookie = resolve_rpc_cookie(cookie.as_deref(), &data_dir)?;
            let (mut w, _was_encrypted, save_pass) = load_existing_wallet(&wallet, passphrase)?;
            let hashes: Vec<String> = w.keys.iter().map(|k| k.addr_hash_hex.clone()).collect();
            if hashes.is_empty() {
                println!("Wallet has no addresses yet.");
                return Ok(());
            }
            let val = call_rpc(
                &rpc,
                "utxos",
                serde_json::json!({ "addr_hashes": hashes }),
                Some(&rpc_cookie),
            )?;
            let list: Vec<SpendableUtxo> =
                serde_json::from_value(val).map_err(|e| e.to_string())?;

            let live_outpoints: HashSet<OutPoint> = list.iter().map(|u| u.outpoint).collect();
            let prev_pending = w.pending_spent.len();
            w.reconcile_with_owned_outpoints(&live_outpoints);
            if w.pending_spent.len() != prev_pending {
                if let Err(e) = w.save_with_passphrase(&wallet, pass_str(&save_pass)) {
                    eprintln!("[warn] failed to persist reconciled wallet {}: {e}", wallet.display());
                }
            }

            let mut spendable_sum: u64 = 0;
            let mut immature_sum: u64 = 0;
            let mut pending_out_sum: u64 = 0;
            let mut spendable_count: usize = 0;
            for item in &list {
                if w.pending_spent.contains(&item.outpoint) {
                    pending_out_sum = pending_out_sum.saturating_add(item.utxo.output.amount);
                } else if item.mature {
                    spendable_sum = spendable_sum.saturating_add(item.utxo.output.amount);
                    spendable_count += 1;
                } else {
                    immature_sum = immature_sum.saturating_add(item.utxo.output.amount);
                }
            }
            println!(
                "spendable: {SYMBOL}{} {TICKER} ({spendable_sum} grains, {spendable_count} UTXOs)",
                format_scruples(spendable_sum),
            );
            if immature_sum > 0 {
                println!(
                    "immature:  {SYMBOL}{} {TICKER} ({immature_sum} grains)",
                    format_scruples(immature_sum)
                );
            }
            if pending_out_sum > 0 {
                println!(
                    "pending:   {SYMBOL}{} {TICKER} ({pending_out_sum} grains locked in unconfirmed outgoing tx)",
                    format_scruples(pending_out_sum)
                );
            }
        }
        Commands::Send {
            rpc,
            data_dir,
            cookie,
            wallet,
            passphrase,
            to,
            amount,
            fee,
        } => {
            let rpc_cookie = resolve_rpc_cookie(cookie.as_deref(), &data_dir)?;
            let (_ver, recipient_hash) = parse_address(&to)?;
            let amount_grains = parse_scruples(&amount)?;
            if amount_grains == 0 {
                return Err("amount must be greater than zero".into());
            }
            let fee_grains = parse_scruples(&fee)?;
            let (mut w, _was_encrypted, save_pass) = load_existing_wallet(&wallet, passphrase)?;

            let hashes: Vec<String> = w.keys.iter().map(|k| k.addr_hash_hex.clone()).collect();
            let val = call_rpc(
                &rpc,
                "utxos",
                serde_json::json!({ "addr_hashes": hashes }),
                Some(&rpc_cookie),
            )?;
            let list: Vec<SpendableUtxo> =
                serde_json::from_value(val).map_err(|e| e.to_string())?;
            let live_outpoints: HashSet<OutPoint> = list.iter().map(|u| u.outpoint).collect();
            w.reconcile_with_owned_outpoints(&live_outpoints);

            let mature: Vec<_> = list
                .into_iter()
                .filter(|u| u.mature)
                .map(|u| (u.outpoint, u.utxo))
                .collect();

            let tx = w
                .build_and_sign_tx(&mature, recipient_hash, amount_grains, fee_grains)
                .map_err(|e| e.to_string())?;

            let raw = tx.to_bytes();
            let res = call_rpc(
                &rpc,
                "submit_tx",
                serde_json::json!({ "tx_hex": hex::encode(&raw) }),
                Some(&rpc_cookie),
            )?;

            // Lock spent inputs against double-spends and persist change key + tx history.
            w.record_pending_tx(&tx, recipient_hash, amount_grains, fee_grains);
            println!("Broadcasted SQIsign transaction ({} bytes):", raw.len());
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
            w.save_with_passphrase(&wallet, pass_str(&save_pass))
                .map_err(|e| format!("transaction was broadcast but saving the wallet failed: {e}"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_scruples_exact_decimal_no_float_rounding() {
        assert_eq!(parse_scruples("0").unwrap(), 0);
        assert_eq!(parse_scruples("0.00000001").unwrap(), 1);
        assert_eq!(parse_scruples(".5").unwrap(), 50_000_000);
        assert_eq!(parse_scruples("0.1").unwrap(), 10_000_000);
        assert_eq!(parse_scruples("0.3").unwrap(), 30_000_000);
        assert_eq!(parse_scruples("123.45678901").unwrap(), 12_345_678_901);
        assert_eq!(parse_scruples("184467440737.09551615").unwrap(), u64::MAX);

        for bad in [
            "",
            ".",
            "-0.1",
            "+1",
            "NaN",
            "inf",
            "1e5",
            "0.000000001",
            "1.2.3",
            "184467440737.09551616",
        ] {
            assert!(parse_scruples(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn mainnet_defaults_and_launch_guards() {
        let cli = Cli::try_parse_from(["scruple", "node"]).unwrap();
        match cli.command {
            Commands::Node { network, p2p, rpc, .. } => {
                assert_eq!(network, Network::Mainnet);
                assert_eq!(p2p, "127.0.0.1:18333");
                assert_eq!(rpc, "127.0.0.1:18332");
            }
            _ => panic!("expected Node"),
        }

        let placeholder = build_network_params(Network::Mainnet, None, None).unwrap();
        assert!(ensure_launchable(&placeholder).is_err());

        let devnet = build_network_params(Network::Devnet, None, None).unwrap();
        assert!(ensure_launchable(&devnet).is_ok());

        let anchor = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(build_network_params(Network::Mainnet, Some(anchor), None).is_err());
        let mainnet =
            build_network_params(Network::Mainnet, Some(anchor), Some(1_800_000_000)).unwrap();
        assert!(ensure_launchable(&mainnet).is_ok());

        assert!(check_prune(Some(0)).is_err());
        assert!(check_prune(Some(MIN_PRUNE_KEEP - 1)).is_err());
        assert!(check_prune(Some(MIN_PRUNE_KEEP)).is_ok());
        assert!(check_prune(None).is_ok());
        assert!(check_storage_flags(Some(MIN_PRUNE_KEEP), true).is_err());
        assert!(check_storage_flags(None, true).is_ok());

        let cli_tx = Cli::try_parse_from(["scruple", "node", "--txindex"]).unwrap();
        match cli_tx.command {
            Commands::Node { txindex, prune, .. } => {
                assert!(txindex);
                assert!(prune.is_none());
            }
            _ => panic!("expected Node"),
        }
    }
}

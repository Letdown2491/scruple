//! Block explorer URL builders and safe cross-platform browser launcher for
//! `https://explorer.scruple.money`.

use std::process::{Command, Stdio};

use scruple::params::Network;

pub const EXPLORER_BASE_URL: &str = "https://explorer.scruple.money";

pub fn tx_url(txid_hex: &str) -> String {
    format!("{EXPLORER_BASE_URL}/tx/{}", txid_hex.trim())
}

pub fn address_url(address: &str) -> String {
    format!("{EXPLORER_BASE_URL}/address/{}", address.trim())
}

pub fn block_height_url(height: u64) -> String {
    format!("{EXPLORER_BASE_URL}/block/{height}")
}

pub fn block_hash_url(hash_hex: &str) -> String {
    format!("{EXPLORER_BASE_URL}/block/{}", hash_hex.trim())
}

pub fn explorer_tooltip(kind: &str, url: &str, network: Network) -> String {
    if network == Network::Mainnet {
        format!("View {kind} on explorer.scruple.money\n{url}")
    } else {
        format!("View {kind} on explorer.scruple.money (mainnet explorer)\n{url}")
    }
}

/// Validate that `url` is strictly an `https://explorer.scruple.money/...` URL with
/// safe ASCII characters before handing it to the OS launcher.
pub fn validate_explorer_url(url: &str) -> Result<(), String> {
    if !url.starts_with(EXPLORER_BASE_URL) {
        return Err("Refusing to open non-explorer URL.".into());
    }
    let rest = &url[EXPLORER_BASE_URL.len()..];
    if !rest.is_empty() && !rest.starts_with('/') {
        return Err("Invalid explorer URL path.".into());
    }
    if !url
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'/' | b'.' | b'_' | b'-'))
    {
        return Err("Explorer URL contains unexpected characters.".into());
    }
    Ok(())
}

/// Open a validated `explorer.scruple.money` URL in the user's default system browser.
pub fn open_explorer_url(url: &str) -> Result<(), String> {
    validate_explorer_url(url)?;

    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("open");
        c.arg(url);
        c
    };

    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    };

    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Could not launch browser: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explorer_urls_and_validation() {
        let tx = tx_url("969532205c206fff13dbb815aae3e05aa9654aaa15e01cfc34f62ddcb74d9a77");
        assert_eq!(
            tx,
            "https://explorer.scruple.money/tx/969532205c206fff13dbb815aae3e05aa9654aaa15e01cfc34f62ddcb74d9a77"
        );
        assert!(validate_explorer_url(&tx).is_ok());

        let addr =
            address_url("xsl1:b1c07281f9376149ca75b838bbb128f5db64bd13ec7a2aab89f88abaf0381f8a");
        assert_eq!(
            addr,
            "https://explorer.scruple.money/address/xsl1:b1c07281f9376149ca75b838bbb128f5db64bd13ec7a2aab89f88abaf0381f8a"
        );
        assert!(validate_explorer_url(&addr).is_ok());

        let blk_h = block_height_url(287);
        assert_eq!(blk_h, "https://explorer.scruple.money/block/287");
        assert!(validate_explorer_url(&blk_h).is_ok());

        let blk_hash =
            block_hash_url("cbec6e97c9d8e8ca9b47d9e8a48dd5b46b6d159ceac1bdf3954bf7ee3cf02b5a");
        assert_eq!(
            blk_hash,
            "https://explorer.scruple.money/block/cbec6e97c9d8e8ca9b47d9e8a48dd5b46b6d159ceac1bdf3954bf7ee3cf02b5a"
        );
        assert!(validate_explorer_url(&blk_hash).is_ok());

        assert!(validate_explorer_url("https://evil.example/tx/00").is_err());
        assert!(validate_explorer_url("https://explorer.scruple.money.evil.com/tx/00").is_err());
        assert!(validate_explorer_url("https://explorer.scruple.money/tx/00;rm -rf /").is_err());
    }
}

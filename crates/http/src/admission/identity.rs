use anyhow::ensure;
use aquatic_http_protocol::request::Request;

use crate::config::ClientConfig;

// Fingerprints are case sensitive. Match the first UA product, never a
// substring in an unrelated product or comment. See BEP 20.
type Family = (&'static [&'static str], &'static [&'static str]);
const FAMILIES: &[Family] = &[
    (&["-qB"], &["qBittorrent"]),
    (&["-TR"], &["Transmission"]),
    (&["-DE"], &["Deluge"]),
    (
        &["-UT", "-UM", "-UE", "-UW"],
        &["uTorrent", "µTorrent", "uTorrentMac", "uTorrentWeb"],
    ),
    (&["-BT", "-BW"], &["BitTorrent", "BitTorrentWeb"]),
    (&["-BI"], &["BiglyBT"]),
    (&["-lt"], &["rTorrent"]),
    (&["A2-", "aria2-", "-aria2-"], &["aria2"]),
    (&["-LT"], &["libtorrent"]),
    (&["-FD", "FD6"], &["FDM", "Free Download Manager"]),
    (&["TIX", "-TX"], &["Tixati"]),
    (&["-WW", "-WD"], &["WebTorrent", "WebTorrentDesktop"]),
];

fn matches_product(ua: &[u8], product: &str) -> bool {
    ua.get(..product.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(product.as_bytes()))
        && matches!(ua.get(product.len()), None | Some(b'/' | b' ' | b'\t'))
}

fn matches_id(id: &[u8; 20], prefix: &str) -> bool {
    if !id.starts_with(prefix.as_bytes()) {
        return false;
    }
    // Standard Azureus-style IDs have a four-character version followed by '-'.
    if prefix.starts_with('-') && prefix.len() == 3 {
        let long_version = matches!(prefix, "-UT" | "-UM" | "-UE" | "-UW" | "-BT" | "-BW")
            && id[7].is_ascii_digit();
        return id[3..7].iter().all(u8::is_ascii_alphanumeric) && (id[7] == b'-' || long_version);
    }
    true
}

pub(super) struct Identity {
    extra: Vec<(String, String)>,
}

impl Identity {
    pub(super) fn new(cfg: &ClientConfig) -> anyhow::Result<Self> {
        let mut extra = Vec::new();
        for pair in &cfg.extra_clients {
            let Some((id, product)) = pair.split_once('=') else {
                anyhow::bail!("extra_clients entries must be peer-prefix=UA-product");
            };
            let (id, product) = (id.trim(), product.trim());
            ensure!(
                (1..=20).contains(&id.len()) && !product.is_empty() && !product.contains('/'),
                "Invalid extra_clients entry {pair:?}"
            );
            extra.push((id.to_owned(), product.to_owned()));
        }
        ensure!(
            cfg.blocked_peer_prefixes
                .iter()
                .all(|s| (1..=20).contains(&s.len())),
            "Invalid blocked_peer_prefixes entry"
        );
        ensure!(
            cfg.blocked_user_agents.iter().all(|s| !s.trim().is_empty()),
            "Empty blocked_user_agents entry"
        );
        Ok(Self { extra })
    }

    pub(super) fn violation(
        &self,
        cfg: &ClientConfig,
        request: &Request,
        ua: &[u8],
    ) -> Option<&'static str> {
        let id = match request {
            Request::Announce(a) => Some(&a.peer_id.0),
            // BEP 48 has no peer_id parameter.
            Request::Scrape(_) => None,
        };
        if id.is_some_and(|id| {
            cfg.blocked_peer_prefixes
                .iter()
                .any(|p| id.starts_with(p.as_bytes()))
        }) {
            return Some("blocked_peer");
        }
        if cfg.blocked_user_agents.iter().any(|pattern| {
            ua.windows(pattern.len())
                .any(|w| w.eq_ignore_ascii_case(pattern.as_bytes()))
        }) {
            return Some("blocked_agent");
        }
        if !cfg.require_whitelist {
            return None;
        }
        if ua.is_empty() {
            return Some("missing_agent");
        }
        let known = FAMILIES.iter().any(|(prefixes, products)| {
            id.is_none_or(|id| prefixes.iter().any(|prefix| matches_id(id, prefix)))
                && products.iter().any(|product| matches_product(ua, product))
        }) || self.extra.iter().any(|(prefix, product)| {
            id.is_none_or(|id| id.starts_with(prefix.as_bytes())) && matches_product(ua, product)
        });
        (!known).then_some("client_mismatch")
    }
}

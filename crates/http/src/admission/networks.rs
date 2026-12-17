use std::{fs, net::IpAddr, path::Path, time::SystemTime};

use anyhow::{Context, Result};
use ipnet::IpNet;

/// Sorted, disjoint inclusive intervals. Lookup is independent of file order.
#[derive(Default)]
pub(super) struct Networks(Vec<(IpAddr, IpAddr)>);

impl Networks {
    pub(super) fn parse<'a>(lines: impl Iterator<Item = &'a str>) -> Result<Self> {
        let mut ranges = Vec::new();
        for (i, line) in lines.enumerate() {
            let value = line.split('#').next().unwrap_or("").trim();
            if value.is_empty() {
                continue;
            }
            let net = match value.parse::<IpAddr>() {
                Ok(ip) => IpNet::from(ip.to_canonical()),
                Err(_) => value
                    .parse::<IpNet>()
                    .with_context(|| format!("invalid network on line {}", i + 1))?,
            };
            let (start, end) = (net.network(), net.broadcast());
            // Map only ranges wholly inside ::ffff:0:0/96. A larger IPv6
            // network must never accidentally include ordinary IPv4 addresses.
            if start.to_canonical().is_ipv4() && end.to_canonical().is_ipv4() {
                ranges.push((start.to_canonical(), end.to_canonical()));
            } else {
                ranges.push((start, end));
            }
        }
        ranges.sort_unstable();
        let mut merged: Vec<(IpAddr, IpAddr)> = Vec::new();
        for (start, end) in ranges {
            if let Some((_, last_end)) = merged.last_mut() {
                if *last_end >= start {
                    *last_end = (*last_end).max(end);
                    continue;
                }
            }
            merged.push((start, end));
        }
        Ok(Self(merged))
    }

    pub(super) fn load(path: &Path) -> Result<Self> {
        if path.as_os_str().is_empty() {
            return Ok(Self::default());
        }
        let contents =
            fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Self::parse(contents.lines()).with_context(|| format!("parse {}", path.display()))
    }

    pub(super) fn contains(&self, ip: IpAddr) -> bool {
        let i = self.0.partition_point(|&(first, _)| first <= ip);
        i > 0 && self.0[i - 1].1 >= ip
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

// Never truncate or unlink an operator-supplied file. A subsequent, unrelated
// SIGUSR1 must not replay the same unban when a client has since been banned again.
pub(super) fn unban_timestamp(path: &Path) -> Result<Option<SystemTime>> {
    if path.as_os_str().is_empty() {
        return Ok(None);
    }
    match fs::metadata(path) {
        Ok(meta) => Ok(Some(meta.modified()?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

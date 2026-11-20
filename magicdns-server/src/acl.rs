//! Client networks allowed to use recursion (`[recursion] allow`).

use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: u128,
    prefix: u8,
    v4: bool,
}

impl Cidr {
    /// Parses `addr/prefix` (or a bare address = host route).
    ///
    /// # Errors
    /// Malformed address or prefix out of range.
    pub fn parse(spec: &str) -> anyhow::Result<Self> {
        let (addr, prefix) = spec.trim().split_once('/').unwrap_or((spec.trim(), ""));
        let ip: IpAddr = addr
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid CIDR {spec:?}"))?;
        let (bits, v4) = match ip {
            IpAddr::V4(_) => (32, true),
            IpAddr::V6(_) => (128, false),
        };
        let prefix = if prefix.is_empty() {
            bits
        } else {
            prefix
                .parse::<u8>()
                .map_err(|_| anyhow::anyhow!("invalid CIDR {spec:?}"))?
        };
        anyhow::ensure!(
            prefix <= bits,
            "invalid CIDR {spec:?}: prefix above /{bits}"
        );
        Ok(Self {
            net: mask(to_bits(ip), prefix, v4),
            prefix,
            v4,
        })
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical(); // ::ffff:a.b.c.d (dual-stack sockets) matches IPv4 ranges
        ip.is_ipv4() == self.v4 && mask(to_bits(ip), self.prefix, self.v4) == self.net
    }
}

fn to_bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => u128::from(u32::from(a)),
        IpAddr::V6(a) => u128::from(a),
    }
}

fn mask(bits: u128, prefix: u8, v4: bool) -> u128 {
    let width = if v4 { 32 } else { 128 };
    let host = u32::from(width - prefix);
    if host >= 128 { 0 } else { bits >> host << host }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_v4_v6_and_mapped_addresses() {
        let lan = Cidr::parse("192.168.0.0/16").expect("v4");
        assert!(lan.contains("192.168.10.1".parse().expect("ip")));
        assert!(lan.contains("::ffff:192.168.10.1".parse().expect("ip")));
        assert!(!lan.contains("192.169.0.1".parse().expect("ip")));
        let ula = Cidr::parse("fc00::/7").expect("v6");
        assert!(ula.contains("fd12::1".parse().expect("ip")));
        assert!(!ula.contains("2001:db8::1".parse().expect("ip")));
        assert!(
            Cidr::parse("0.0.0.0/0")
                .expect("any")
                .contains("8.8.8.8".parse().expect("ip"))
        );
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("nope").is_err());
    }
}

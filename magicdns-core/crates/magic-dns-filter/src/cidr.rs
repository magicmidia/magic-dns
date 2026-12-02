//! IPv4/IPv6 CIDR matching (ACLs, views, transfer grants and filtering policies, docs/16 A4).
//!
//! [`CidrTrie`] is a path-compressed binary (Patricia) trie: one tree for IPv4 (32 bits) and one for
//! IPv6 (128 bits), built once and swapped whole by the daemon (`ArcSwap`). Lookups walk at most one
//! node per distinct prefix length on the path, without allocating.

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
    pub fn parse(spec: &str) -> Result<Self, crate::FilterError> {
        let invalid = || crate::FilterError::Cidr(spec.to_owned());
        let (addr, prefix) = spec.trim().split_once('/').unwrap_or((spec.trim(), ""));
        let ip: IpAddr = addr.parse().map_err(|_| invalid())?;
        let (bits, v4) = match ip {
            IpAddr::V4(_) => (32, true),
            IpAddr::V6(_) => (128, false),
        };
        let prefix = if prefix.is_empty() {
            bits
        } else {
            prefix.parse::<u8>().map_err(|_| invalid())?
        };
        if prefix > bits {
            return Err(invalid());
        }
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

    /// Network bits left-aligned in 128 bits (the trie's key form).
    fn key(self) -> u128 {
        if self.v4 { self.net << 96 } else { self.net }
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

#[derive(Debug, Clone)]
struct Node<T> {
    /// Prefix bits, left-aligned, host bits zero.
    key: u128,
    len: u8,
    value: Option<T>,
    children: [Option<u32>; 2],
}

#[derive(Debug, Clone)]
struct Tree<T> {
    nodes: Vec<Node<T>>,
    root: Option<u32>,
}

impl<T> Default for Tree<T> {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            root: None,
        }
    }
}

fn bit(key: u128, i: u8) -> usize {
    usize::from(key >> (127 - u32::from(i)) & 1 == 1)
}

fn prefix_mask(key: u128, len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        key & (u128::MAX << (128 - u32::from(len)))
    }
}

fn common(a: u128, b: u128) -> u8 {
    u8::try_from((a ^ b).leading_zeros()).unwrap_or(128)
}

impl<T> Tree<T> {
    fn push(&mut self, key: u128, len: u8, children: [Option<u32>; 2]) -> u32 {
        self.nodes.push(Node {
            key,
            len,
            value: None,
            children,
        });
        u32::try_from(self.nodes.len() - 1).unwrap_or(u32::MAX)
    }

    /// Index of the node holding exactly `key/len`, created (value-less) when missing.
    fn node_for(&mut self, key: u128, len: u8) -> usize {
        let key = prefix_mask(key, len);
        // `parent` = (node, branch) whose child slot we are looking at; `None` = the root slot.
        let mut parent: Option<(usize, usize)> = None;
        loop {
            let slot = match parent {
                None => self.root,
                Some((p, b)) => self.nodes[p].children[b],
            };
            let Some(i) = slot.map(|i| i as usize) else {
                let new = self.push(key, len, [None, None]);
                self.set(parent, new);
                return new as usize;
            };
            let (nkey, nlen) = (self.nodes[i].key, self.nodes[i].len);
            let shared = common(nkey, key).min(nlen).min(len);
            if shared == nlen && shared == len {
                return i;
            }
            if shared == nlen {
                parent = Some((i, bit(key, nlen)));
                continue;
            }
            // Split: the new node (or a branching node) takes this slot, the old node goes below it.
            let old = u32::try_from(i).unwrap_or(u32::MAX);
            if shared == len {
                let mut children = [None, None];
                children[bit(nkey, len)] = Some(old);
                let new = self.push(key, len, children);
                self.set(parent, new);
                return new as usize;
            }
            let leaf = self.push(key, len, [None, None]);
            let mut children = [None, None];
            children[bit(nkey, shared)] = Some(old);
            children[bit(key, shared)] = Some(leaf);
            let branch = self.push(prefix_mask(key, shared), shared, children);
            self.set(parent, branch);
            return leaf as usize;
        }
    }

    fn set(&mut self, parent: Option<(usize, usize)>, child: u32) {
        match parent {
            None => self.root = Some(child),
            Some((p, b)) => self.nodes[p].children[b] = Some(child),
        }
    }

    /// Values of every prefix containing `key`, shortest first.
    fn walk<'a>(&'a self, key: u128, mut f: impl FnMut(&'a T)) {
        let mut cur = self.root;
        while let Some(i) = cur {
            let node = &self.nodes[i as usize];
            if common(node.key, key) < node.len {
                return;
            }
            if let Some(v) = &node.value {
                f(v);
            }
            if node.len >= 128 {
                return;
            }
            cur = node.children[bit(key, node.len)];
        }
    }
}

/// Immutable-after-build Patricia trie from CIDRs to `T` (IPv4-mapped IPv6 addresses match IPv4).
#[derive(Debug, Clone)]
pub struct CidrTrie<T> {
    v4: Tree<T>,
    v6: Tree<T>,
}

impl<T> Default for CidrTrie<T> {
    fn default() -> Self {
        Self {
            v4: Tree::default(),
            v6: Tree::default(),
        }
    }
}

/// A set of CIDRs (ACLs, exemptions, transfer grants).
pub type CidrSet = CidrTrie<()>;

impl<T> CidrTrie<T> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn slot(&mut self, cidr: Cidr) -> &mut Option<T> {
        let tree = if cidr.v4 { &mut self.v4 } else { &mut self.v6 };
        let i = tree.node_for(cidr.key(), cidr.prefix);
        &mut tree.nodes[i].value
    }

    /// Sets the value of `cidr` (replacing a previous one).
    pub fn insert(&mut self, cidr: Cidr, value: T) {
        *self.slot(cidr) = Some(value);
    }

    /// The value of `cidr`, inserting `default()` first when the prefix had none.
    pub fn entry(&mut self, cidr: Cidr, default: impl FnOnce() -> T) -> &mut T {
        self.slot(cidr).get_or_insert_with(default)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.v4.root.is_none() && self.v6.root.is_none()
    }

    /// Calls `f` with the value of every prefix containing `ip`, from the shortest to the longest.
    pub fn for_each_match<'a>(&'a self, ip: IpAddr, f: impl FnMut(&'a T)) {
        match ip.to_canonical() {
            IpAddr::V4(a) => self.v4.walk(u128::from(u32::from(a)) << 96, f),
            IpAddr::V6(a) => self.v6.walk(u128::from(a), f),
        }
    }

    /// Value of the longest prefix containing `ip`.
    #[must_use]
    pub fn longest(&self, ip: IpAddr) -> Option<&T> {
        let mut found = None;
        self.for_each_match(ip, |v| found = Some(v));
        found
    }

    /// Whether any prefix contains `ip`.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.longest(ip).is_some()
    }
}
impl FromIterator<Cidr> for CidrSet {
    fn from_iter<I: IntoIterator<Item = Cidr>>(iter: I) -> Self {
        let mut set = Self::new();
        for cidr in iter {
            set.insert(cidr, ());
        }
        set
    }
}

impl CidrSet {
    /// Parses every spec into a set.
    ///
    /// # Errors
    /// The first malformed CIDR.
    pub fn parse_all<S: AsRef<str>>(specs: &[S]) -> Result<Self, crate::FilterError> {
        specs.iter().map(|s| Cidr::parse(s.as_ref())).collect()
    }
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

    /// xorshift64: deterministic pseudo-random input without a dev-dependency.
    fn rng(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    fn random_cidr(seed: &mut u64) -> Cidr {
        let r = rng(seed);
        // Few distinct high bits so prefixes nest and overlap often.
        let spec = if r % 2 == 0 {
            let ip = std::net::Ipv4Addr::from(u32::try_from(r >> 32).unwrap_or(0) & 0xF0F0_FF00);
            format!("{ip}/{}", rng(seed) % 33)
        } else {
            let ip = std::net::Ipv6Addr::from(u128::from(r) << 64 & 0xF0F0_FFFF << 96);
            format!("{ip}/{}", rng(seed) % 129)
        };
        Cidr::parse(&spec).expect("generated CIDR")
    }

    fn random_ip(seed: &mut u64) -> IpAddr {
        let r = rng(seed);
        match r % 3 {
            0 => IpAddr::from(std::net::Ipv4Addr::from(
                u32::try_from(r >> 32).unwrap_or(0) & 0xF0F0_FFFF,
            )),
            1 => IpAddr::from(
                std::net::Ipv4Addr::from(u32::try_from(r >> 32).unwrap_or(0) & 0xF0F0_FFFF)
                    .to_ipv6_mapped(),
            ),
            _ => IpAddr::from(std::net::Ipv6Addr::from(
                u128::from(r) << 64 & 0xF0F0_FFFF_FFFF << 80,
            )),
        }
    }

    /// `CidrTrie` ≡ linear scan: set membership (ACL), lowest matching index (views) and every
    /// matching index (policies).
    #[test]
    fn trie_matches_linear_scan() {
        let mut seed = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..50 {
            let cidrs: Vec<Cidr> = (0..(rng(&mut seed) % 200))
                .map(|_| random_cidr(&mut seed))
                .collect();
            let set: CidrSet = cidrs.iter().copied().collect();
            let mut first = CidrTrie::new();
            let mut all: CidrTrie<Vec<usize>> = CidrTrie::new();
            for (i, c) in cidrs.iter().enumerate() {
                first.entry(*c, || i);
                all.entry(*c, Vec::new).push(i);
            }
            for _ in 0..200 {
                let ip = random_ip(&mut seed);
                let linear: Vec<usize> = (0..cidrs.len())
                    .filter(|&i| cidrs[i].contains(ip))
                    .collect();
                assert_eq!(set.contains(ip), !linear.is_empty(), "{ip}");
                let mut lowest = None::<usize>;
                first.for_each_match(ip, |&i| lowest = Some(lowest.map_or(i, |l| l.min(i))));
                assert_eq!(lowest, linear.first().copied(), "{ip}");
                let mut found: Vec<usize> = Vec::new();
                all.for_each_match(ip, |v| found.extend(v));
                found.sort_unstable();
                assert_eq!(found, linear, "{ip}");
            }
        }
        assert!(CidrSet::new().is_empty() && !CidrSet::new().contains("::1".parse().expect("ip")));
    }

    /// `cargo test -p magic-dns-filter --release -- --ignored --nocapture` (docs/16 A4: < 150 ns).
    #[test]
    #[ignore = "benchmark"]
    fn ten_thousand_cidrs() {
        let mut seed = 42;
        let mut trie = CidrTrie::new();
        for i in 0..10_000u32 {
            let ip = std::net::Ipv4Addr::from(u32::try_from(rng(&mut seed) >> 32).unwrap_or(0));
            trie.entry(
                Cidr::parse(&format!("{ip}/{}", 8 + rng(&mut seed) % 25)).expect("cidr"),
                || i,
            );
        }
        let ips: Vec<IpAddr> = (0..1024).map(|_| random_ip(&mut seed)).collect();
        let started = std::time::Instant::now();
        let mut hits = 0usize;
        for round in 0..1000 {
            hits += usize::from(trie.longest(ips[round % ips.len()]).is_some());
        }
        let per = started.elapsed() / 1000;
        println!("{per:?}/lookup ({hits} hits)");
        assert!(per.as_nanos() < 150);
    }
}

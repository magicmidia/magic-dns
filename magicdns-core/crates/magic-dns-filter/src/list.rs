//! A compiled blocklist (docs/10 §2): sorted 64-bit name hashes. 1M domains ≈ 8 MB, lookups are a
//! binary search per QNAME suffix, and the blob is persisted as-is in LMDB (instant load at boot).

use crate::name::{Suffixes, hash_text};

const MAGIC: &[u8; 4] = b"MDF1";
const HEADER: usize = 4 + 64 + 4 + 4;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainList {
    /// SHA-256 (hex) of the normalized text this list was compiled from.
    pub sha256: String,
    deny: Vec<u64>,
    allow: Vec<u64>,
}

/// Result of matching a name against a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListMatch {
    None,
    /// `@@domain` exception.
    Allow,
    Deny,
}

impl DomainList {
    /// Compiles normalized lines (`domain` or `@@domain`); blank lines are ignored.
    pub fn compile<'a>(sha256: &str, lines: impl IntoIterator<Item = &'a str>) -> Self {
        let (mut deny, mut allow) = (Vec::new(), Vec::new());
        for line in lines {
            let line = line.trim();
            if let Some(domain) = line.strip_prefix("@@") {
                allow.push(hash_text(domain));
            } else if !line.is_empty() {
                deny.push(hash_text(line));
            }
        }
        for v in [&mut deny, &mut allow] {
            v.sort_unstable();
            v.dedup();
        }
        Self {
            sha256: sha256.to_owned(),
            deny,
            allow,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.deny.len() + self.allow.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Entries match the domain and every subdomain; exceptions win over entries.
    #[must_use]
    pub fn matches(&self, name: &Suffixes) -> ListMatch {
        let hit = |set: &[u64]| name.all().iter().any(|h| set.binary_search(h).is_ok());
        if !self.allow.is_empty() && hit(&self.allow) {
            ListMatch::Allow
        } else if hit(&self.deny) {
            ListMatch::Deny
        } else {
            ListMatch::None
        }
    }

    /// `MDF1 | sha256 (64 ASCII) | n_deny u32 LE | n_allow u32 LE | deny u64 LE… | allow u64 LE…`
    #[must_use]
    pub fn to_blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + 8 * self.len());
        out.extend_from_slice(MAGIC);
        let mut sha = [b'0'; 64];
        let n = self.sha256.len().min(64);
        sha[..n].copy_from_slice(&self.sha256.as_bytes()[..n]);
        out.extend_from_slice(&sha);
        for v in [&self.deny, &self.allow] {
            out.extend_from_slice(&u32::try_from(v.len()).unwrap_or(u32::MAX).to_le_bytes());
        }
        for h in self.deny.iter().chain(&self.allow) {
            out.extend_from_slice(&h.to_le_bytes());
        }
        out
    }

    /// `None` for a blob of another format or a truncated one.
    #[must_use]
    pub fn from_blob(blob: &[u8]) -> Option<Self> {
        if blob.get(..4)? != MAGIC {
            return None;
        }
        let sha256 = std::str::from_utf8(blob.get(4..68)?).ok()?.to_owned();
        let count = |at: usize| -> Option<usize> {
            Some(u32::from_le_bytes(blob.get(at..at + 4)?.try_into().ok()?) as usize)
        };
        let (n_deny, n_allow) = (count(68)?, count(72)?);
        let body = blob.get(HEADER..)?;
        if body.len() != 8 * (n_deny + n_allow) {
            return None;
        }
        let mut hashes = body
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap_or_default()));
        let deny = hashes.by_ref().take(n_deny).collect();
        let allow = hashes.collect();
        Some(Self {
            sha256,
            deny,
            allow,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(name: &str) -> Suffixes {
        Suffixes::of_wire(&crate::name::to_wire(name).expect("wire")).expect("suffixes")
    }

    #[test]
    fn subdomains_match_and_exceptions_win() {
        let list = DomainList::compile(
            "ab",
            ["ads.example.com", "@@ok.ads.example.com", "", "tracker.net"],
        );
        assert_eq!(list.matches(&wire("ads.example.com")), ListMatch::Deny);
        assert_eq!(list.matches(&wire("x.y.ads.example.com")), ListMatch::Deny);
        assert_eq!(list.matches(&wire("ok.ads.example.com")), ListMatch::Allow);
        assert_eq!(list.matches(&wire("example.com")), ListMatch::None);
        assert_eq!(list.matches(&wire("notads.example.com")), ListMatch::None);
        let back = DomainList::from_blob(&list.to_blob()).expect("roundtrip");
        assert_eq!(back.deny, list.deny);
        assert_eq!(back.allow, list.allow);
        assert!(DomainList::from_blob(&list.to_blob()[..20]).is_none());
    }
}

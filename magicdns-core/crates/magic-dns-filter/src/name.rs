//! Name hashing for the domain sets. Lookups run on the stack: a QNAME's suffix hashes are computed
//! straight from its wire form, so checking a query against millions of domains allocates nothing.

/// Labels of a DNS name are at most 127 (255 bytes, 1-byte labels).
const MAX_LABELS: usize = 128;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

/// FNV-1a 64 of a dotted, lowercase name without the trailing dot (`ads.example.com`).
/// Stable across runs and platforms: compiled lists are persisted with these hashes.
#[must_use]
pub fn hash_text(name: &str) -> u64 {
    name.trim_end_matches('.').bytes().fold(FNV_OFFSET, |h, b| {
        (h ^ u64::from(b.to_ascii_lowercase())).wrapping_mul(FNV_PRIME)
    })
}

/// Hashes of every suffix of a wire-format name, longest first (`www.ads.com`, `ads.com`, `com`).
#[derive(Debug)]
pub struct Suffixes {
    hashes: [u64; MAX_LABELS],
    len: usize,
}

impl Suffixes {
    /// `None` for malformed or compressed names (queries never carry pointers in the question).
    #[must_use]
    pub fn of_wire(wire: &[u8]) -> Option<Self> {
        let mut out = Self {
            hashes: [0; MAX_LABELS],
            len: 0,
        };
        let mut start = 0;
        loop {
            let label = usize::from(*wire.get(start)?);
            if label == 0 {
                return Some(out);
            }
            if label > 63 || out.len == MAX_LABELS {
                return None;
            }
            out.hashes[out.len] = hash_wire_from(wire, start)?;
            out.len += 1;
            start += 1 + label;
        }
    }

    /// The full name's hash (`None` for the root).
    #[must_use]
    pub fn full(&self) -> Option<u64> {
        (self.len > 0).then(|| self.hashes[0])
    }

    /// All suffixes, the full name included.
    #[must_use]
    pub fn all(&self) -> &[u64] {
        &self.hashes[..self.len]
    }

    /// Proper suffixes only (parents of the name).
    #[must_use]
    pub fn parents(&self) -> &[u64] {
        &self.hashes[self.len.min(1)..self.len]
    }
}

fn hash_wire_from(wire: &[u8], mut pos: usize) -> Option<u64> {
    let mut h = FNV_OFFSET;
    let mut first = true;
    loop {
        let len = usize::from(*wire.get(pos)?);
        if len == 0 {
            return Some(h);
        }
        if !first {
            h = (h ^ u64::from(b'.')).wrapping_mul(FNV_PRIME);
        }
        first = false;
        for &b in wire.get(pos + 1..pos + 1 + len)? {
            h = (h ^ u64::from(b.to_ascii_lowercase())).wrapping_mul(FNV_PRIME);
        }
        pos += 1 + len;
    }
}

/// Writes the dotted lowercase text of a wire name into `buf` (for regex matching).
#[must_use]
pub fn dotted<'b>(wire: &[u8], buf: &'b mut [u8; 256]) -> Option<&'b str> {
    let (mut pos, mut out) = (0, 0);
    loop {
        let len = usize::from(*wire.get(pos)?);
        if len == 0 {
            return std::str::from_utf8(&buf[..out]).ok();
        }
        if out > 0 {
            *buf.get_mut(out)? = b'.';
            out += 1;
        }
        for &b in wire.get(pos + 1..pos + 1 + len)? {
            *buf.get_mut(out)? = b.to_ascii_lowercase();
            out += 1;
        }
        pos += 1 + len;
    }
}

/// Wire form of a dotted name (ingestion only).
#[must_use]
pub fn to_wire(name: &str) -> Option<Box<[u8]>> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name
        .trim_end_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
    {
        out.push(u8::try_from(label.len()).ok().filter(|l| *l <= 63)?);
        out.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
    }
    out.push(0);
    (out.len() <= 255).then(|| out.into_boxed_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_suffixes_match_text_hashes() {
        let wire = b"\x03WWW\x03ads\x03com\x00";
        let s = Suffixes::of_wire(wire).expect("valid");
        assert_eq!(
            s.all(),
            [
                hash_text("www.ads.com"),
                hash_text("ads.com"),
                hash_text("com.")
            ]
        );
        assert_eq!(s.parents(), [hash_text("ads.com"), hash_text("com")]);
        let mut buf = [0u8; 256];
        assert_eq!(dotted(wire, &mut buf), Some("www.ads.com"));
        assert_eq!(
            to_wire("WWW.ads.com.").as_deref(),
            Some(&b"\x03www\x03ads\x03com\x00"[..])
        );
        assert!(Suffixes::of_wire(b"\x03ab").is_none(), "truncated");
    }
}

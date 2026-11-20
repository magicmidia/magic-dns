//! Domain names in the two shapes the data plane uses (docs/03 §3.2):
//! wire format (RFC 1035 §3.1) and the reversed-label LMDB key (`com\0example\0www\0`).

/// Maximum wire length of a domain name (RFC 1035 §2.3.4).
pub const MAX_NAME: usize = 255;
/// Maximum labels in a name (255 bytes / 2 bytes per minimal label).
pub const MAX_LABELS: usize = 128;

/// Reversed-label key of a wire name, lowercased, built on the stack (no heap on the hot path).
///
/// `bounds[i]` is the key length covering the `i + 1` rightmost labels, so `&key[..bounds[i]]`
/// is the key of a suffix of the name: walking `bounds` walks from the TLD towards the full name.
/// `wire_offsets[i]` is the offset, inside the wire name, of the label that starts that suffix
/// (used for compression pointers back into the question).
#[derive(Debug)]
pub struct ReversedKey {
    buf: [u8; MAX_NAME],
    len: usize,
    bounds: [u8; MAX_LABELS],
    wire_offsets: [u8; MAX_LABELS],
    labels: usize,
}

impl ReversedKey {
    /// Builds the key from an uncompressed wire name (already validated by the parser).
    #[must_use]
    pub fn from_wire(wire: &[u8]) -> Option<Self> {
        let mut starts = [0u8; MAX_LABELS];
        let mut labels = 0;
        let mut pos = 0;
        loop {
            let len = usize::from(*wire.get(pos)?);
            if len == 0 {
                break;
            }
            if labels == MAX_LABELS || len > 63 {
                return None;
            }
            starts[labels] = u8::try_from(pos).ok()?;
            labels += 1;
            pos += 1 + len;
        }

        let mut key = Self {
            buf: [0; MAX_NAME],
            len: 0,
            bounds: [0; MAX_LABELS],
            wire_offsets: [0; MAX_LABELS],
            labels,
        };
        for (i, &start) in starts[..labels].iter().rev().enumerate() {
            let start = usize::from(start);
            let len = usize::from(wire[start]);
            let label = wire.get(start + 1..start + 1 + len)?;
            // A NUL inside a label would alias the key separator (`a\0b` vs `b.a`): not keyable.
            if label.contains(&0) {
                return None;
            }
            let end = key.len + len + 1;
            if end > MAX_NAME {
                return None;
            }
            for (dst, src) in key.buf[key.len..key.len + len].iter_mut().zip(label) {
                *dst = src.to_ascii_lowercase();
            }
            key.buf[key.len + len] = 0;
            key.len = end;
            key.bounds[i] = u8::try_from(end).ok()?;
            key.wire_offsets[i] = u8::try_from(start).ok()?;
        }
        Some(key)
    }

    /// Full key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Number of labels (0 for the root).
    #[must_use]
    pub fn labels(&self) -> usize {
        self.labels
    }

    /// Key of the suffix made of the `n` rightmost labels (`n = 0` is the root).
    #[must_use]
    pub fn suffix(&self, n: usize) -> &[u8] {
        if n == 0 {
            &[]
        } else {
            &self.buf[..usize::from(self.bounds[n - 1])]
        }
    }

    /// Offset inside the wire name where the suffix of `n` labels starts.
    #[must_use]
    pub fn wire_offset(&self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            usize::from(self.wire_offsets[n - 1])
        }
    }
}

/// Reversed-label key of a textual FQDN ("www.example.com." → `com\0example\0www\0`). Ingestion only.
#[must_use]
pub fn reversed_key_from_text(fqdn: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(fqdn.len() + 1);
    for label in fqdn
        .trim_end_matches('.')
        .rsplit('.')
        .filter(|l| !l.is_empty())
    {
        key.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
        key.push(0);
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    const WWW: &[u8] = b"\x03WwW\x07example\x03com\x00";

    #[test]
    fn reversed_key_matches_text_form_and_suffixes() {
        let key = ReversedKey::from_wire(WWW).expect("valid");
        assert_eq!(key.as_bytes(), b"com\0example\0www\0");
        assert_eq!(
            key.as_bytes(),
            reversed_key_from_text("www.EXAMPLE.com.").as_slice()
        );
        assert_eq!(key.labels(), 3);
        assert_eq!(key.suffix(2), b"com\0example\0");
        assert_eq!(key.wire_offset(2), 4); // "example" label starts at byte 4
        assert_eq!(key.wire_offset(3), 0);
    }

    #[test]
    fn root_and_invalid_names() {
        assert_eq!(ReversedKey::from_wire(b"\x00").expect("root").labels(), 0);
        assert!(ReversedKey::from_wire(b"\x03ab").is_none());
    }
}

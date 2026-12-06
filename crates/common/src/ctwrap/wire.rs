//! Small strict decoding helpers shared by the ct-wrap wire formats.

/// A cursor over wire bytes. Every accessor fails instead of panicking, and
/// [`Reader::finish`] rejects trailing bytes, so each format has exactly one encoding.
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.rest.len() < n {
            return None;
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Some(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N).map(|b| b.try_into().expect("take returned N bytes"))
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub(crate) fn u16_be(&mut self) -> Option<u16> {
        self.array::<2>().map(u16::from_be_bytes)
    }

    pub(crate) fn u32_le(&mut self) -> Option<u32> {
        self.array::<4>().map(u32::from_le_bytes)
    }

    pub(crate) fn u64_le(&mut self) -> Option<u64> {
        self.array::<8>().map(u64::from_le_bytes)
    }

    /// A `u32 LE` length followed by that many bytes, at most `max`.
    pub(crate) fn var_bytes(&mut self, max: usize) -> Option<&'a [u8]> {
        let n = self.u32_le()? as usize;
        if n > max {
            return None;
        }
        self.take(n)
    }

    /// True if every byte was consumed.
    pub(crate) fn finish(self) -> bool {
        self.rest.is_empty()
    }
}

pub(crate) fn put_var_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// RFC 4648 base32, lower case, no padding.
pub(crate) fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Inverse of [`base32_encode`]. Accepts upper case; rejects any other character, an
/// impossible length and non-zero padding bits, so a string has one decoding and a byte
/// string one encoding.
pub(crate) fn base32_decode(s: &str) -> Option<Vec<u8>> {
    if matches!(s.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = match c {
            b'a'..=b'z' => c - b'a',
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if acc != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc4648_vectors() {
        for (plain, enc) in [
            ("", ""),
            ("f", "my"),
            ("fo", "mzxq"),
            ("foo", "mzxw6"),
            ("foob", "mzxw6yq"),
            ("fooba", "mzxw6ytb"),
            ("foobar", "mzxw6ytboi"),
        ] {
            assert_eq!(base32_encode(plain.as_bytes()), enc);
            assert_eq!(base32_decode(enc).unwrap(), plain.as_bytes());
            assert_eq!(base32_decode(&enc.to_uppercase()).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn base32_rejects_non_canonical_input() {
        assert_eq!(base32_decode("m"), None, "impossible length");
        assert_eq!(base32_decode("mz"), None, "non-zero padding bits");
        assert_eq!(base32_decode("my="), None, "padding character");
        assert_eq!(base32_decode("m1"), None, "1 is not in the alphabet");
        assert_eq!(base32_decode("mz xq"), None, "whitespace");
    }

    #[test]
    fn base32_round_trips_every_length() {
        let data: Vec<u8> = (0..=255u8).collect();
        for n in 0..data.len() {
            assert_eq!(base32_decode(&base32_encode(&data[..n])).unwrap(), &data[..n]);
        }
    }

    #[test]
    fn reader_is_strict() {
        let mut r = Reader::new(&[1, 2, 0, 0, 0, 9, 9]);
        assert_eq!(r.u8(), Some(1));
        assert_eq!(r.var_bytes(8), Some(&[9u8, 9][..]));
        assert!(r.finish());
        let mut r = Reader::new(&[3, 0, 0, 0, 1]);
        assert_eq!(r.var_bytes(8), None, "length beyond the input");
        let mut r = Reader::new(&[3, 0, 0, 0, 1, 2, 3]);
        assert_eq!(r.var_bytes(2), None, "length beyond the cap");
        let mut r = Reader::new(&[1, 2]);
        assert_eq!(r.u8(), Some(1));
        assert!(!r.finish(), "trailing bytes are an error");
    }
}

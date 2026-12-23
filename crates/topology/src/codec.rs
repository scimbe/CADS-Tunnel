//! The byte codec of the canonical form: length-prefixed, little-endian, one encoding per value.
//!
//! Everything a control plane can hand to a reader goes through [`Dec`]. It never allocates
//! more than the input it was given, counts are checked against a limit before the first
//! element is read, and the caller states where it is, so an error names the element.

use std::fmt;

/// A decoding error: where (an element path such as `node api / service pg`) and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeError {
    pub at: String,
    pub reason: &'static str,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.at.is_empty() {
            write!(f, "{}", self.reason)
        } else {
            write!(f, "{}: {}", self.at, self.reason)
        }
    }
}

impl std::error::Error for DecodeError {}

/// The format version this build reads and writes for every signed object.
pub const FORMAT_VERSION: u8 = 1;
/// Longest extension block of a signed object.
pub const MAX_EXT: usize = 256;
/// The reason of the error for an object this build cannot read correctly.
pub const NEWER_VERSION: &str = "newer version needed: the object requires a reader newer than this build (reads format version 1)";

impl DecodeError {
    /// Is this the "newer version needed" refusal (and not a damaged object)?
    pub fn needs_newer_version(&self) -> bool {
        self.reason == NEWER_VERSION
    }
}

/// Version header and extension block that every signed object carries inside the signed bytes.
///
/// `version` is the format the writer used, `min_reader` the oldest reader that reads the
/// object correctly. A reader refuses `min_reader` above its own with [`NEWER_VERSION`]. Fields
/// a newer format adds that an older reader may ignore go into `ext`, which is kept verbatim
/// (so the signature and hashes still check) and must be empty in the object of a version this
/// build knows: an extension in a current object would be content nobody agreed to read.
///
/// **Rule for writers.** Content that an older reader must not ignore (it changes what the
/// object means or what it allows) is *critical*: the writer raises `min_reader` to the version
/// that defines it, so every older reader refuses the object. Only content that may be ignored
/// without changing what the object means goes into `ext`, and `min_reader` then stays at the
/// oldest version that reads the rest. The fields are private and the only constructors are
/// [`Meta::current`], [`Meta::critical`] and [`Meta::ignorable`], none of which can produce
/// critical content under a low `min_reader`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    version: u8,
    min_reader: u8,
    ext: Vec<u8>,
}

impl Default for Meta {
    fn default() -> Self {
        Meta::current()
    }
}

impl Meta {
    /// The version this build writes, readable by every reader of that version.
    pub fn current() -> Self {
        Meta { version: FORMAT_VERSION, min_reader: FORMAT_VERSION, ext: Vec::new() }
    }
    /// An object of `version` whose content an older reader must not ignore: `min_reader` is
    /// `version` itself, and there is no extension block.
    pub fn critical(version: u8) -> Self {
        Meta { version: version.max(1), min_reader: version.max(1), ext: Vec::new() }
    }
    /// An object of a newer `version` that this build's readers (version [`FORMAT_VERSION`])
    /// can read by ignoring `ext`. Refused for a version this build defines itself, and for an
    /// extension longer than [`MAX_EXT`].
    pub fn ignorable(version: u8, ext: Vec<u8>) -> Result<Self, &'static str> {
        if version <= FORMAT_VERSION {
            return Err("an extension belongs to a newer version than this build defines");
        }
        if ext.len() > MAX_EXT {
            return Err("extension longer than allowed");
        }
        Ok(Meta { version, min_reader: FORMAT_VERSION, ext })
    }
    pub fn version(&self) -> u8 {
        self.version
    }
    pub fn min_reader(&self) -> u8 {
        self.min_reader
    }
    pub fn ext(&self) -> &[u8] {
        &self.ext
    }
    /// First two bytes of the object.
    pub fn put_head(&self, e: &mut Enc) {
        e.u8(self.version).u8(self.min_reader);
    }
    /// Last bytes of the object.
    pub fn put_tail(&self, e: &mut Enc) {
        e.bytes(&self.ext);
    }
    pub fn read_head(d: &mut Dec) -> Result<(u8, u8), DecodeError> {
        let version = d.u8()?;
        let min_reader = d.u8()?;
        if min_reader == 0 || min_reader > version {
            return Err(d.err("malformed version header"));
        }
        if min_reader > FORMAT_VERSION {
            return Err(d.err(NEWER_VERSION));
        }
        Ok((version, min_reader))
    }
    pub fn read_tail(d: &mut Dec, head: (u8, u8)) -> Result<Meta, DecodeError> {
        let ext = d.bytes(MAX_EXT)?.to_vec();
        if head.0 <= FORMAT_VERSION && !ext.is_empty() {
            return Err(d.err("extension bytes in an object of a version that defines none"));
        }
        Ok(Meta { version: head.0, min_reader: head.1, ext })
    }
}

/// Append-only writer.
#[derive(Default)]
pub struct Enc {
    buf: Vec<u8>,
}

impl Enc {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(b);
        self
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.raw(&v.to_le_bytes())
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.raw(&v.to_le_bytes())
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.raw(&v.to_le_bytes())
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.u32(b.len() as u32).raw(b)
    }
    pub fn str(&mut self, s: &str) -> &mut Self {
        self.bytes(s.as_bytes())
    }
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Strict reader over a byte slice.
pub struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
    path: Vec<String>,
}

impl<'a> Dec<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0, path: Vec::new() }
    }

    /// Run `f` with `what` added to the element path of every error raised inside it.
    pub fn within<T>(&mut self, what: String, f: impl FnOnce(&mut Self) -> Result<T, DecodeError>) -> Result<T, DecodeError> {
        self.path.push(what);
        let r = f(self);
        self.path.pop();
        r
    }

    pub fn err(&self, reason: &'static str) -> DecodeError {
        DecodeError { at: self.path.join(" / "), reason }
    }

    /// Like [`Dec::err`], with one more element on the path.
    pub fn err_at(&self, what: &str, reason: &'static str) -> DecodeError {
        let mut p = self.path.clone();
        p.push(what.to_string());
        DecodeError { at: p.join(" / "), reason }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or_else(|| self.err("length overflow"))?;
        if end > self.buf.len() {
            return Err(self.err("truncated"));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    /// Exactly `n` bytes.
    pub fn exact(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        self.take(n)
    }

    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("2 bytes")))
    }
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }
    pub fn flag(&mut self) -> Result<bool, DecodeError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(self.err("flag is neither 0 nor 1")),
        }
    }
    /// A length-prefixed byte string of at most `max` bytes.
    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8], DecodeError> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(self.err("longer than allowed"));
        }
        self.take(n)
    }
    pub fn str(&mut self, max: usize) -> Result<&'a str, DecodeError> {
        let b = self.bytes(max)?;
        std::str::from_utf8(b).map_err(|_| self.err("not UTF-8"))
    }
    /// An element count, checked against `max` and against the bytes left (every element takes
    /// at least `min_each` bytes), so a forged count cannot make the reader loop or reserve.
    pub fn count(&mut self, max: usize, min_each: usize) -> Result<usize, DecodeError> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(self.err("more elements than allowed"));
        }
        if n.saturating_mul(min_each) > self.buf.len() - self.pos {
            return Err(self.err("truncated"));
        }
        Ok(n)
    }
    pub fn finish(self) -> Result<(), DecodeError> {
        if self.pos != self.buf.len() {
            return Err(DecodeError { at: self.path.join(" / "), reason: "trailing bytes" });
        }
        Ok(())
    }
}

/// Keys of a sorted collection must come strictly increasing: one encoding per value.
pub fn strictly_after<T: Ord>(prev: &Option<T>, next: &T) -> bool {
    prev.as_ref().is_none_or(|p| p < next)
}

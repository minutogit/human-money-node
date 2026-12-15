//! Strict little-endian binary reader and writer enforcing fail-closed canonical decoding (`SPEC.md` §1.1).

use crate::error::HmnnWireError;
use humoco_proto::is_valid_locator_url;

/// Canonical little-endian binary writer.
#[derive(Clone, Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// Creates an empty writer.
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Creates a writer pre-allocated with `capacity` bytes.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Consumes the writer and returns the encoded byte vector.
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    /// Returns the current written length in bytes.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns whether no bytes have been written yet.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Writes raw fixed bytes without a length prefix.
    pub fn write_fixed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Writes a single byte.
    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// Writes a little-endian `u16`.
    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Writes a little-endian `u32`.
    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Writes a little-endian `u64`.
    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Writes a `u16 LE`-prefixed byte slice.
    pub fn write_bytes_u16(&mut self, bytes: &[u8]) -> Result<(), HmnnWireError> {
        let len = u16::try_from(bytes.len())
            .map_err(|_| HmnnWireError::InvalidBatch("bytes exceed u16 length"))?;
        self.write_u16(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Writes a `u32 LE`-prefixed byte slice.
    pub fn write_bytes_u32(&mut self, bytes: &[u8]) -> Result<(), HmnnWireError> {
        let len = u32::try_from(bytes.len())
            .map_err(|_| HmnnWireError::InvalidBatch("bytes exceed u32 length"))?;
        self.write_u32(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Validates and writes a `u16 LE`-prefixed UTF-8 string without NUL or control chars.
    pub fn write_str(&mut self, s: &str) -> Result<(), HmnnWireError> {
        validate_canonical_str(s)?;
        self.write_bytes_u16(s.as_bytes())
    }
}

/// Strict little-endian binary reader.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Creates a reader over `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Returns the number of unread bytes.
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    /// Fails closed unless every byte in `data` was consumed.
    pub fn finish(&self) -> Result<(), HmnnWireError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(HmnnWireError::TrailingBytes(self.remaining()))
        }
    }

    /// Reads an exact slice of `len` bytes.
    pub fn read_slice(&mut self, len: usize) -> Result<&'a [u8], HmnnWireError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(HmnnWireError::UnexpectedEof)?;
        if end > self.data.len() {
            return Err(HmnnWireError::UnexpectedEof);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Reads a fixed-size byte array `[u8; N]`.
    pub fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], HmnnWireError> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    /// Reads a single `u8`.
    pub fn read_u8(&mut self) -> Result<u8, HmnnWireError> {
        let b = self.read_slice(1)?;
        Ok(b[0])
    }

    /// Reads a canonical boolean byte (`0` or `1` only).
    pub fn read_bool_u8(&mut self) -> Result<bool, HmnnWireError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(HmnnWireError::InvalidTag(other)),
        }
    }

    /// Reads a little-endian `u16`.
    pub fn read_u16(&mut self) -> Result<u16, HmnnWireError> {
        Ok(u16::from_le_bytes(self.read_fixed::<2>()?))
    }

    /// Reads a little-endian `u32`.
    pub fn read_u32(&mut self) -> Result<u32, HmnnWireError> {
        Ok(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    /// Reads a little-endian `u64`.
    pub fn read_u64(&mut self) -> Result<u64, HmnnWireError> {
        Ok(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    /// Reads a `u16 LE`-prefixed byte vector capped at `max_len`.
    pub fn read_bytes_u16(&mut self, max_len: usize) -> Result<Vec<u8>, HmnnWireError> {
        let len = usize::from(self.read_u16()?);
        if len > max_len {
            return Err(HmnnWireError::InvalidBatch("length exceeds maximum"));
        }
        Ok(self.read_slice(len)?.to_vec())
    }

    /// Reads a `u32 LE`-prefixed byte vector capped at `max_len`.
    pub fn read_bytes_u32(&mut self, max_len: usize) -> Result<Vec<u8>, HmnnWireError> {
        let len = usize::try_from(self.read_u32()?)
            .map_err(|_| HmnnWireError::InvalidBatch("u32 length overflow"))?;
        if len > max_len {
            return Err(HmnnWireError::InvalidBatch("length exceeds maximum"));
        }
        Ok(self.read_slice(len)?.to_vec())
    }

    /// Reads a `u16 LE`-prefixed UTF-8 string capped at `max_len`, rejecting control/NUL chars.
    pub fn read_str(&mut self, max_len: usize) -> Result<String, HmnnWireError> {
        let bytes = self.read_bytes_u16(max_len)?;
        let s = String::from_utf8(bytes).map_err(|_| HmnnWireError::InvalidString)?;
        validate_canonical_str(&s)?;
        Ok(s)
    }
}

/// Validates that a wire string contains no NUL bytes or ASCII control characters (`0x00..=0x1F`, `0x7F`).
pub fn validate_canonical_str(s: &str) -> Result<(), HmnnWireError> {
    if s.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(HmnnWireError::InvalidString);
    }
    Ok(())
}

/// Validates a canonical HTTPS (or loopback HTTP) operator locator URL without trailing slash.
pub fn validate_operator_url(url: &str) -> Result<(), HmnnWireError> {
    validate_canonical_str(url)?;
    if url.ends_with('/') || !is_valid_locator_url(url) {
        return Err(HmnnWireError::InvalidLocatorUrl);
    }
    Ok(())
}

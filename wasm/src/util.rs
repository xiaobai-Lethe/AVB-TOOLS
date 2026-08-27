/**
 * 2026-08-28 05:24
 * 实现十六进制编解码、大端整数读取与 AVB 对齐计算的公共工具
 * by white 2026
 */
use crate::error::{AvbError, Result};

pub fn round_to_multiple(number: u64, size: u64) -> u64 {
    let remainder = number % size;
    if remainder == 0 {
        number
    } else {
        number + size - remainder
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>> {
    let cleaned: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if cleaned.len() % 2 != 0 {
        return Err(AvbError::InvalidSalt(text.to_string()));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.chunks_exact(2) {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| AvbError::InvalidSalt(text.to_string()))?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| AvbError::InvalidSalt(text.to_string()))?;
        out.push(((high << 4) | low) as u8);
    }
    Ok(out)
}

pub fn serialize_hex<S>(bytes: &Vec<u8>, serializer: S) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&hex_encode(bytes))
}

/// A bounds-checked big-endian reader over a byte slice.
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        if self.remaining() < count {
            return Err(AvbError::TooShort {
                expected: self.pos + count,
                actual: self.data.len(),
            });
        }
        let slice = &self.data[self.pos..self.pos + count];
        self.pos += count;
        Ok(slice)
    }

    pub fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn u64(&mut self) -> Result<u64> {
        let bytes = self.take(8)?;
        Ok(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    pub fn skip(&mut self, count: usize) -> Result<()> {
        self.take(count).map(|_| ())
    }
}

/// Reads a NUL-padded fixed width ASCII field, such as `hash_algorithm[32]`.
pub fn fixed_ascii(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

pub fn utf8_field(bytes: &[u8], field: &str) -> Result<String> {
    String::from_utf8(bytes.to_vec())
        .map_err(|error| AvbError::InvalidDescriptor(format!("{field} 不是合法 UTF-8：{error}")))
}

/// Writes an ASCII string into a fixed width NUL-padded field.
pub fn write_fixed_ascii(out: &mut Vec<u8>, text: &str, width: usize) {
    let bytes = text.as_bytes();
    let copied = bytes.len().min(width);
    out.extend_from_slice(&bytes[..copied]);
    out.extend(std::iter::repeat_n(0u8, width - copied));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounds_up_to_multiple() {
        assert_eq!(round_to_multiple(0, 8), 0);
        assert_eq!(round_to_multiple(1, 8), 8);
        assert_eq!(round_to_multiple(8, 8), 8);
        assert_eq!(round_to_multiple(9, 64), 64);
    }

    #[test]
    fn hex_round_trips() {
        let bytes = vec![0x00, 0x0f, 0xa5, 0xff];
        assert_eq!(hex_encode(&bytes), "000fa5ff");
        assert_eq!(hex_decode("000FA5FF").unwrap(), bytes);
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }

    #[test]
    fn reader_reports_overrun() {
        let mut reader = Reader::new(&[0, 0, 0, 1]);
        assert_eq!(reader.u32().unwrap(), 1);
        assert!(reader.u32().is_err());
    }

    #[test]
    fn fixed_ascii_trims_nul_padding() {
        assert_eq!(fixed_ascii(b"sha256\0\0\0\0"), "sha256");
        assert_eq!(fixed_ascii(b"sha512"), "sha512");
    }
}

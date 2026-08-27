/**
 * 2026-08-28 05:08
 * 实现 PEM 解码与最小 DER 读取器，替代 avbtool 对 openssl 子进程的依赖
 * by white 2026
 */
use crate::error::{AvbError, Result};

pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_SEQUENCE: u8 = 0x30;

/// A single decoded PEM block.
pub struct PemBlock {
    pub label: String,
    pub contents: Vec<u8>,
}

/// Decodes the first PEM block in `input`. When `input` carries no PEM armour the
/// bytes are treated as raw DER, which lets the caller accept `.der` key files too.
pub fn decode_pem_or_der(input: &[u8]) -> Result<PemBlock> {
    let text = String::from_utf8_lossy(input);
    let Some(begin) = text.find("-----BEGIN ") else {
        return Ok(PemBlock {
            label: String::new(),
            contents: input.to_vec(),
        });
    };

    let after_begin = &text[begin + 11..];
    let label_end = after_begin
        .find("-----")
        .ok_or_else(|| AvbError::InvalidPem("BEGIN 行不完整".to_string()))?;
    let label = after_begin[..label_end].trim().to_string();

    if label.contains("ENCRYPTED") {
        return Err(AvbError::EncryptedKey);
    }

    let body_start = begin + 11 + label_end + 5;
    let end_marker = format!("-----END {label}-----");
    let body_end = text[body_start..]
        .find(&end_marker)
        .ok_or_else(|| AvbError::InvalidPem(format!("缺少 {end_marker}")))?
        + body_start;

    let body = &text[body_start..body_end];
    if body.contains("Proc-Type") && body.contains("ENCRYPTED") {
        return Err(AvbError::EncryptedKey);
    }

    let base64_body: String = body
        .lines()
        .filter(|line| !line.contains(':'))
        .flat_map(|line| line.chars())
        .filter(|character| !character.is_whitespace())
        .collect();

    Ok(PemBlock {
        label,
        contents: base64_decode(&base64_body)?,
    })
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let stripped = bytes.strip_suffix(b"==").unwrap_or_else(|| {
        bytes
            .strip_suffix(b"=")
            .unwrap_or(bytes.as_slice())
    });
    let padding = bytes.len() - stripped.len();

    let mut out = Vec::with_capacity(stripped.len() * 3 / 4 + 3);
    let mut accumulator: u32 = 0;
    let mut bits: u32 = 0;
    for byte in stripped {
        let value = base64_value(*byte)
            .ok_or_else(|| AvbError::InvalidPem(format!("非法 Base64 字符 0x{byte:02x}")))?;
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((accumulator >> bits) & 0xff) as u8);
        }
    }
    if padding > 2 {
        return Err(AvbError::InvalidPem("Base64 填充过长".to_string()));
    }
    Ok(out)
}

/// A cursor over a DER encoded value sequence.
#[derive(Clone)]
pub struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        if self.pos + count > self.data.len() {
            return Err(AvbError::InvalidDer(format!(
                "读取 {count} 字节越界，剩余 {}",
                self.data.len().saturating_sub(self.pos)
            )));
        }
        let slice = &self.data[self.pos..self.pos + count];
        self.pos += count;
        Ok(slice)
    }

    /// Reads one tag-length-value triple and returns the tag with its contents.
    pub fn read_any(&mut self) -> Result<(u8, &'a [u8])> {
        let tag = self.take(1)?[0];
        let first_length = self.take(1)?[0];
        let length = if first_length < 0x80 {
            usize::from(first_length)
        } else {
            let count = usize::from(first_length & 0x7f);
            if count == 0 || count > 4 {
                return Err(AvbError::InvalidDer(format!("不支持的长度字节数 {count}")));
            }
            let raw = self.take(count)?;
            raw.iter()
                .fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte))
        };
        Ok((tag, self.take(length)?))
    }

    pub fn read_tagged(&mut self, expected: u8) -> Result<&'a [u8]> {
        let (tag, contents) = self.read_any()?;
        if tag != expected {
            return Err(AvbError::InvalidDer(format!(
                "期望 DER 标签 0x{expected:02x}，实际 0x{tag:02x}"
            )));
        }
        Ok(contents)
    }

    pub fn read_sequence(&mut self) -> Result<DerReader<'a>> {
        Ok(DerReader::new(self.read_tagged(TAG_SEQUENCE)?))
    }

    /// Reads an INTEGER and returns it as unsigned big-endian bytes with the DER
    /// sign byte and any leading zeros removed.
    pub fn read_unsigned_integer(&mut self) -> Result<&'a [u8]> {
        let raw = self.read_tagged(TAG_INTEGER)?;
        let trimmed = raw
            .iter()
            .position(|byte| *byte != 0)
            .map_or(&raw[raw.len().saturating_sub(1)..], |index| &raw[index..]);
        Ok(trimmed)
    }

    pub fn read_octet_string(&mut self) -> Result<&'a [u8]> {
        self.read_tagged(TAG_OCTET_STRING)
    }

    /// Reads a BIT STRING and strips the leading "unused bits" octet.
    pub fn read_bit_string(&mut self) -> Result<&'a [u8]> {
        let raw = self.read_tagged(TAG_BIT_STRING)?;
        let (unused, body) = raw
            .split_first()
            .ok_or_else(|| AvbError::InvalidDer("BIT STRING 为空".to_string()))?;
        if *unused != 0 {
            return Err(AvbError::InvalidDer(format!(
                "BIT STRING 存在 {unused} 个未使用位"
            )));
        }
        Ok(body)
    }

    pub fn skip(&mut self) -> Result<()> {
        self.read_any().map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_base64_with_padding() {
        assert_eq!(base64_decode("QUJD").unwrap(), b"ABC");
        assert_eq!(base64_decode("QUJDRA==").unwrap(), b"ABCD");
        assert_eq!(base64_decode("QUJDREU=").unwrap(), b"ABCDE");
        assert_eq!(base64_decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn reads_nested_sequence() {
        // SEQUENCE { INTEGER 0, OCTET STRING "hi" }
        let der = [0x30, 0x07, 0x02, 0x01, 0x00, 0x04, 0x02, b'h', b'i'];
        let mut outer = DerReader::new(&der);
        let mut inner = outer.read_sequence().unwrap();
        assert_eq!(inner.read_unsigned_integer().unwrap(), &[0u8]);
        assert_eq!(inner.read_octet_string().unwrap(), b"hi");
        assert!(inner.is_empty());
    }

    #[test]
    fn rejects_encrypted_pem() {
        let pem = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----";
        assert!(matches!(
            decode_pem_or_der(pem.as_bytes()),
            Err(AvbError::EncryptedKey)
        ));
    }

    #[test]
    fn passes_through_raw_der() {
        let der = [0x30, 0x03, 0x02, 0x01, 0x2a];
        let block = decode_pem_or_der(&der).unwrap();
        assert_eq!(block.label, "");
        assert_eq!(block.contents, der);
    }
}

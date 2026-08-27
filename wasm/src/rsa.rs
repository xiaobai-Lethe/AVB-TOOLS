/**
 * 2026-08-28 05:16
 * 实现 RSA 密钥解析、AvbRSAPublicKeyHeader 编码与 raw PKCS#1 v1.5 签名/验签
 * by white 2026
 */
use num_bigint_dig::BigUint;
use num_traits::Zero;

use crate::algorithm::Algorithm;
use crate::der::{DerReader, TAG_BIT_STRING, TAG_INTEGER, TAG_SEQUENCE, decode_pem_or_der};
use crate::error::{AvbError, Result};

/// Chinese Remainder Theorem parameters, present in every well-formed PKCS#1 key.
#[derive(Debug, Clone)]
struct CrtParams {
    p: BigUint,
    q: BigUint,
    dp: BigUint,
    dq: BigUint,
    qinv: BigUint,
}

#[derive(Debug, Clone)]
pub struct RsaKey {
    modulus: BigUint,
    exponent: BigUint,
    private_exponent: Option<BigUint>,
    crt: Option<CrtParams>,
}

/// avbtool derives the key size as `round_to_pow2(ceil(log2(n)))`; for every real RSA
/// modulus that equals `round_to_pow2(bit_length(n))`.
fn round_to_pow2(value: u32) -> u32 {
    if value <= 1 {
        return 1;
    }
    1u32 << (32 - (value - 1).leading_zeros())
}

/// Newton iteration for the inverse of an odd `value` modulo 2^32.
fn inverse_mod_2_pow_32(value: u32) -> u32 {
    let mut inverse: u32 = 1;
    for _ in 0..5 {
        inverse = inverse.wrapping_mul(2u32.wrapping_sub(value.wrapping_mul(inverse)));
    }
    inverse
}

fn low_u32(value: &BigUint) -> u32 {
    let bytes = value.to_bytes_le();
    let mut word = [0u8; 4];
    for (index, slot) in word.iter_mut().enumerate() {
        *slot = bytes.get(index).copied().unwrap_or(0);
    }
    u32::from_le_bytes(word)
}

fn big_to_fixed_be(value: &BigUint, length: usize) -> Result<Vec<u8>> {
    let raw = value.to_bytes_be();
    // BigUint renders zero as a single 0x00 byte, which must not count as overflow.
    let raw = if value.is_zero() { &[][..] } else { &raw[..] };
    if raw.len() > length {
        return Err(AvbError::Message(format!(
            "数值需要 {} 字节，超出字段长度 {length}",
            raw.len()
        )));
    }
    let mut out = vec![0u8; length - raw.len()];
    out.extend_from_slice(raw);
    Ok(out)
}

impl RsaKey {
    /// Parses PKCS#1 / PKCS#8 private keys and SPKI / PKCS#1 public keys, in either
    /// PEM or raw DER form.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let block = decode_pem_or_der(input)?;
        let der = block.contents.as_slice();

        let mut outer = DerReader::new(der);
        let mut body = outer
            .read_sequence()
            .map_err(|_| AvbError::InvalidDer("密钥文件不是以 DER SEQUENCE 开头".to_string()))?;

        let mut tags: Vec<u8> = Vec::new();
        while !body.is_empty() {
            tags.push(body.read_any()?.0);
        }
        if tags.is_empty() {
            return Err(AvbError::InvalidDer("密钥 SEQUENCE 为空".to_string()));
        }

        match (tags[0], tags.get(1).copied()) {
            // SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING }
            (TAG_SEQUENCE, Some(TAG_BIT_STRING)) => {
                let mut reader = DerReader::new(der);
                let mut spki = reader.read_sequence()?;
                spki.skip()?;
                let bits = spki.read_bit_string()?;
                Self::from_pkcs1_public(bits)
            }
            // PrivateKeyInfo: SEQUENCE { INTEGER version, AlgorithmIdentifier, OCTET STRING }
            (TAG_INTEGER, Some(TAG_SEQUENCE)) => {
                let mut reader = DerReader::new(der);
                let mut info = reader.read_sequence()?;
                info.skip()?;
                info.skip()?;
                let inner = info.read_octet_string()?;
                Self::from_pkcs1_private(inner)
            }
            // PKCS#1: a flat sequence of INTEGERs — two for a public key, nine for a private one.
            (TAG_INTEGER, _) if tags.len() == 2 => Self::from_pkcs1_public(der),
            (TAG_INTEGER, _) => Self::from_pkcs1_private(der),
            (tag, _) => Err(AvbError::InvalidDer(format!(
                "无法识别的密钥结构，首元素标签 0x{tag:02x}"
            ))),
        }
    }

    fn from_pkcs1_public(der: &[u8]) -> Result<Self> {
        let mut reader = DerReader::new(der);
        let mut sequence = reader.read_sequence()?;
        let modulus = BigUint::from_bytes_be(sequence.read_unsigned_integer()?);
        let exponent = BigUint::from_bytes_be(sequence.read_unsigned_integer()?);
        Self::build(modulus, exponent, None, None)
    }

    fn from_pkcs1_private(der: &[u8]) -> Result<Self> {
        let mut reader = DerReader::new(der);
        let mut sequence = reader.read_sequence()?;
        let version = BigUint::from_bytes_be(sequence.read_unsigned_integer()?);
        if !version.is_zero() {
            return Err(AvbError::InvalidDer(
                "仅支持双素数 RSA 私钥（version 必须为 0）".to_string(),
            ));
        }
        let modulus = BigUint::from_bytes_be(sequence.read_unsigned_integer()?);
        let exponent = BigUint::from_bytes_be(sequence.read_unsigned_integer()?);
        let private_exponent = BigUint::from_bytes_be(sequence.read_unsigned_integer()?);
        let p = BigUint::from_bytes_be(sequence.read_unsigned_integer()?);
        let q = BigUint::from_bytes_be(sequence.read_unsigned_integer()?);
        let dp = BigUint::from_bytes_be(sequence.read_unsigned_integer()?);
        let dq = BigUint::from_bytes_be(sequence.read_unsigned_integer()?);
        let qinv = BigUint::from_bytes_be(sequence.read_unsigned_integer()?);

        let crt = if p.is_zero() || q.is_zero() {
            None
        } else {
            Some(CrtParams { p, q, dp, dq, qinv })
        };
        Self::build(modulus, exponent, Some(private_exponent), crt)
    }

    fn build(
        modulus: BigUint,
        exponent: BigUint,
        private_exponent: Option<BigUint>,
        crt: Option<CrtParams>,
    ) -> Result<Self> {
        if modulus.is_zero() {
            return Err(AvbError::InvalidDer("模数为 0".to_string()));
        }
        if exponent != BigUint::from(65537u32) {
            return Err(AvbError::UnsupportedExponent(exponent.to_string()));
        }
        Ok(Self {
            modulus,
            exponent,
            private_exponent,
            crt,
        })
    }

    pub fn num_bits(&self) -> u32 {
        round_to_pow2(self.modulus.bits() as u32)
    }

    pub fn has_private_parts(&self) -> bool {
        self.private_exponent.is_some()
    }

    /// Serialises the key as `AvbRSAPublicKeyHeader` followed by the modulus and the
    /// Montgomery constant `r^2 mod n`, exactly as `RSAPublicKey.encode()` does.
    pub fn encode_public_key_blob(&self) -> Result<Vec<u8>> {
        let num_bits = self.num_bits();
        let field_length = (num_bits / 8) as usize;

        let n0inv = 0u32.wrapping_sub(inverse_mod_2_pow_32(low_u32(&self.modulus)));
        let r = BigUint::from(1u32) << self.modulus.bits();
        let rrmodn = (&r * &r) % &self.modulus;

        let mut blob = Vec::with_capacity(8 + 2 * field_length);
        blob.extend_from_slice(&num_bits.to_be_bytes());
        blob.extend_from_slice(&n0inv.to_be_bytes());
        blob.extend_from_slice(&big_to_fixed_be(&self.modulus, field_length)?);
        blob.extend_from_slice(&big_to_fixed_be(&rrmodn, field_length)?);
        Ok(blob)
    }

    /// Applies the RSA private key operation to a fully padded EMSA block, matching
    /// `openssl rsautl -sign -raw`.
    pub fn sign_padded_block(&self, block: &[u8]) -> Result<Vec<u8>> {
        let private_exponent = self
            .private_exponent
            .as_ref()
            .ok_or_else(|| AvbError::Message("该密钥只包含公钥，无法用于签名".to_string()))?;

        let message = BigUint::from_bytes_be(block);
        if message >= self.modulus {
            return Err(AvbError::Message(
                "待签名数据大于模数，密钥与算法不匹配".to_string(),
            ));
        }

        let signature = match &self.crt {
            Some(crt) => {
                let m1 = message.modpow(&crt.dp, &crt.p);
                let m2 = message.modpow(&crt.dq, &crt.q);
                let m2_mod_p = &m2 % &crt.p;
                let diff = if m1 >= m2_mod_p {
                    &m1 - &m2_mod_p
                } else {
                    (&crt.p + &m1) - &m2_mod_p
                };
                let h = (&crt.qinv * diff) % &crt.p;
                m2 + h * &crt.q
            }
            None => message.modpow(private_exponent, &self.modulus),
        };

        big_to_fixed_be(&signature, (self.num_bits() / 8) as usize)
    }

    /// Applies the RSA public key operation, returning the recovered padded block.
    pub fn recover_padded_block(&self, signature: &[u8]) -> Result<Vec<u8>> {
        let value = BigUint::from_bytes_be(signature);
        if value >= self.modulus {
            return Err(AvbError::Message("签名值大于模数".to_string()));
        }
        let recovered = value.modpow(&self.exponent, &self.modulus);
        big_to_fixed_be(&recovered, signature.len())
    }

    pub fn ensure_matches(&self, algorithm: &Algorithm) -> Result<()> {
        if self.num_bits() != algorithm.key_num_bits() {
            return Err(AvbError::KeySizeMismatch {
                algorithm: algorithm.name.to_string(),
                expected: algorithm.key_num_bits(),
                actual: self.num_bits(),
            });
        }
        Ok(())
    }
}

/// Reads a public key blob in `AvbRSAPublicKeyHeader` form back into a verifying key.
pub fn public_key_from_blob(blob: &[u8]) -> Result<RsaKey> {
    if blob.len() < 8 {
        return Err(AvbError::TooShort {
            expected: 8,
            actual: blob.len(),
        });
    }
    let num_bits = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]);
    let field_length = (num_bits / 8) as usize;
    if blob.len() < 8 + field_length {
        return Err(AvbError::TooShort {
            expected: 8 + field_length,
            actual: blob.len(),
        });
    }
    let modulus = BigUint::from_bytes_be(&blob[8..8 + field_length]);
    RsaKey::build(modulus, BigUint::from(65537u32), None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY_2048: &str = include_str!("../../keys/testkey_rsa2048.pem");
    const TEST_KEY_4096: &str = include_str!("../../keys/testkey_rsa4096.pem");

    #[test]
    fn round_to_pow2_matches_python() {
        assert_eq!(round_to_pow2(2048), 2048);
        assert_eq!(round_to_pow2(4096), 4096);
        assert_eq!(round_to_pow2(2047), 2048);
        assert_eq!(round_to_pow2(1025), 2048);
    }

    #[test]
    fn inverse_mod_2_pow_32_is_correct() {
        for candidate in [3u32, 65537, 0x9e37_79b9, u32::MAX] {
            let inverse = inverse_mod_2_pow_32(candidate);
            assert_eq!(candidate.wrapping_mul(inverse), 1);
        }
    }

    #[test]
    fn parses_both_aosp_test_keys() {
        let key2048 = RsaKey::parse(TEST_KEY_2048.as_bytes()).unwrap();
        assert_eq!(key2048.num_bits(), 2048);
        assert!(key2048.has_private_parts());

        let key4096 = RsaKey::parse(TEST_KEY_4096.as_bytes()).unwrap();
        assert_eq!(key4096.num_bits(), 4096);
        assert!(key4096.has_private_parts());
    }

    #[test]
    fn sign_then_recover_round_trips() {
        let key = RsaKey::parse(TEST_KEY_2048.as_bytes()).unwrap();
        let algorithm = Algorithm::by_name("SHA256_RSA2048").unwrap();
        key.ensure_matches(algorithm).unwrap();

        let mut block = algorithm.padding();
        block.extend_from_slice(&[0x5au8; 32]);
        assert_eq!(block.len(), algorithm.signature_num_bytes);

        let signature = key.sign_padded_block(&block).unwrap();
        assert_eq!(signature.len(), 256);
        assert_eq!(key.recover_padded_block(&signature).unwrap(), block);
    }

    #[test]
    fn public_key_blob_layout_and_montgomery_constant() {
        let key = RsaKey::parse(TEST_KEY_2048.as_bytes()).unwrap();
        let blob = key.encode_public_key_blob().unwrap();
        assert_eq!(blob.len(), 8 + 2 * 256);
        assert_eq!(u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]), 2048);

        // n0inv is defined as -1/n mod 2^32, so n * n0inv must be 0xffffffff + 1 ≡ -1.
        let n0inv = u32::from_be_bytes([blob[4], blob[5], blob[6], blob[7]]);
        let modulus_low = u32::from_be_bytes([blob[260], blob[261], blob[262], blob[263]]);
        assert_eq!(modulus_low.wrapping_mul(n0inv), u32::MAX);

        let recovered = public_key_from_blob(&blob).unwrap();
        assert_eq!(recovered.num_bits(), 2048);
        assert!(!recovered.has_private_parts());
    }

    #[test]
    fn key_size_mismatch_is_reported() {
        let key = RsaKey::parse(TEST_KEY_2048.as_bytes()).unwrap();
        let algorithm = Algorithm::by_name("SHA256_RSA4096").unwrap();
        assert!(matches!(
            key.ensure_matches(algorithm),
            Err(AvbError::KeySizeMismatch { .. })
        ));
    }
}

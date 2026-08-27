/**
 * 2026-08-28 05:02
 * 实现 AVB 签名算法表与 PKCS#1 v1.5 填充块构造
 * by white 2026
 */
use crate::error::{AvbError, Result};

/// DigestInfo DER prefix for SHA-256, per RFC 8017 section 9.2 note 1.
const ASN1_SHA256: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// DigestInfo DER prefix for SHA-512.
const ASN1_SHA512: [u8; 19] = [
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

/// SHA-1 never appears in the signing table but dm-verity hash trees still use it,
/// so the digest primitive covers it even though `ALGORITHMS` does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashKind {
    None,
    Sha1,
    Sha256,
    Sha512,
}

impl HashKind {
    pub fn from_name(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "sha1" => Ok(HashKind::Sha1),
            "sha256" => Ok(HashKind::Sha256),
            "sha512" => Ok(HashKind::Sha512),
            other => Err(AvbError::UnknownAlgorithm(other.to_string())),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            HashKind::None => "",
            HashKind::Sha1 => "sha1",
            HashKind::Sha256 => "sha256",
            HashKind::Sha512 => "sha512",
        }
    }

    pub fn digest_size(self) -> usize {
        match self {
            HashKind::None => 0,
            HashKind::Sha1 => 20,
            HashKind::Sha256 => 32,
            HashKind::Sha512 => 64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Algorithm {
    pub name: &'static str,
    pub algorithm_type: u32,
    pub hash: HashKind,
    pub hash_num_bytes: usize,
    pub signature_num_bytes: usize,
    pub public_key_num_bytes: usize,
}

/// Mirrors the `ALGORITHMS` table in avbtool.py, which is itself kept in sync with
/// `avb_crypto.h`. Order matters only for `all()`; lookups are by name or type.
pub const ALGORITHMS: [Algorithm; 7] = [
    Algorithm {
        name: "NONE",
        algorithm_type: 0,
        hash: HashKind::None,
        hash_num_bytes: 0,
        signature_num_bytes: 0,
        public_key_num_bytes: 0,
    },
    Algorithm {
        name: "SHA256_RSA2048",
        algorithm_type: 1,
        hash: HashKind::Sha256,
        hash_num_bytes: 32,
        signature_num_bytes: 256,
        public_key_num_bytes: 8 + 2 * 2048 / 8,
    },
    Algorithm {
        name: "SHA256_RSA4096",
        algorithm_type: 2,
        hash: HashKind::Sha256,
        hash_num_bytes: 32,
        signature_num_bytes: 512,
        public_key_num_bytes: 8 + 2 * 4096 / 8,
    },
    Algorithm {
        name: "SHA256_RSA8192",
        algorithm_type: 3,
        hash: HashKind::Sha256,
        hash_num_bytes: 32,
        signature_num_bytes: 1024,
        public_key_num_bytes: 8 + 2 * 8192 / 8,
    },
    Algorithm {
        name: "SHA512_RSA2048",
        algorithm_type: 4,
        hash: HashKind::Sha512,
        hash_num_bytes: 64,
        signature_num_bytes: 256,
        public_key_num_bytes: 8 + 2 * 2048 / 8,
    },
    Algorithm {
        name: "SHA512_RSA4096",
        algorithm_type: 5,
        hash: HashKind::Sha512,
        hash_num_bytes: 64,
        signature_num_bytes: 512,
        public_key_num_bytes: 8 + 2 * 4096 / 8,
    },
    Algorithm {
        name: "SHA512_RSA8192",
        algorithm_type: 6,
        hash: HashKind::Sha512,
        hash_num_bytes: 64,
        signature_num_bytes: 1024,
        public_key_num_bytes: 8 + 2 * 8192 / 8,
    },
];

impl Algorithm {
    pub fn by_name(name: &str) -> Result<&'static Algorithm> {
        ALGORITHMS
            .iter()
            .find(|alg| alg.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| AvbError::UnknownAlgorithm(name.to_string()))
    }

    pub fn by_type(algorithm_type: u32) -> Result<&'static Algorithm> {
        ALGORITHMS
            .iter()
            .find(|alg| alg.algorithm_type == algorithm_type)
            .ok_or(AvbError::UnknownAlgorithmType(algorithm_type))
    }

    pub fn key_num_bits(&self) -> u32 {
        (self.signature_num_bytes * 8) as u32
    }

    /// The literal padding block avbtool prepends to the digest before handing the
    /// result to `openssl rsautl -sign -raw`. It is a complete PKCS#1 v1.5 EMSA
    /// block minus the trailing digest: `00 01 ff..ff 00 <DigestInfo prefix>`.
    pub fn padding(&self) -> Vec<u8> {
        if self.hash == HashKind::None {
            return Vec::new();
        }
        let asn1: &[u8] = match self.hash {
            HashKind::Sha256 => &ASN1_SHA256,
            HashKind::Sha512 => &ASN1_SHA512,
            // No AVB signing algorithm uses SHA-1; it exists only for hash trees.
            HashKind::Sha1 | HashKind::None => &[],
        };
        let filler = self.signature_num_bytes - 3 - asn1.len() - self.hash_num_bytes;
        let mut padding = Vec::with_capacity(self.signature_num_bytes - self.hash_num_bytes);
        padding.push(0x00);
        padding.push(0x01);
        padding.extend(std::iter::repeat_n(0xffu8, filler));
        padding.push(0x00);
        padding.extend_from_slice(asn1);
        padding
    }
}

pub fn digest(kind: HashKind, parts: &[&[u8]]) -> Vec<u8> {
    use sha2::{Digest, Sha256, Sha512};
    match kind {
        HashKind::None => Vec::new(),
        HashKind::Sha1 => {
            let mut hasher = sha1::Sha1::new();
            for part in parts {
                hasher.update(part);
            }
            hasher.finalize().to_vec()
        }
        HashKind::Sha256 => {
            let mut hasher = Sha256::new();
            for part in parts {
                hasher.update(part);
            }
            hasher.finalize().to_vec()
        }
        HashKind::Sha512 => {
            let mut hasher = Sha512::new();
            for part in parts {
                hasher.update(part);
            }
            hasher.finalize().to_vec()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_matches_avbtool_layout() {
        let alg = Algorithm::by_name("SHA256_RSA4096").unwrap();
        let padding = alg.padding();
        assert_eq!(padding.len(), 512 - 32);
        assert_eq!(&padding[0..2], &[0x00, 0x01]);
        assert!(padding[2..2 + 458].iter().all(|byte| *byte == 0xff));
        assert_eq!(padding[460], 0x00);
        assert_eq!(&padding[461..], &ASN1_SHA256);
    }

    #[test]
    fn sha512_padding_filler_length() {
        let alg = Algorithm::by_name("SHA512_RSA2048").unwrap();
        let padding = alg.padding();
        assert_eq!(padding.len(), 256 - 64);
        assert!(padding[2..2 + 170].iter().all(|byte| *byte == 0xff));
        assert_eq!(padding[172], 0x00);
        assert_eq!(&padding[173..], &ASN1_SHA512);
    }

    #[test]
    fn public_key_blob_sizes() {
        assert_eq!(Algorithm::by_name("SHA256_RSA2048").unwrap().public_key_num_bytes, 520);
        assert_eq!(Algorithm::by_name("SHA256_RSA4096").unwrap().public_key_num_bytes, 1032);
        assert_eq!(Algorithm::by_type(0).unwrap().name, "NONE");
    }
}

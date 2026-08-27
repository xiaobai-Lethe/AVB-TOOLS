/**
 * 2026-08-28 05:42
 * 实现 AVB footer、vbmeta 头部与已签名 vbmeta blob 的生成与解析
 * by white 2026
 */
use std::collections::BTreeMap;

use serde::Serialize;

use crate::algorithm::{Algorithm, HashKind, digest};
use crate::descriptor::{Descriptor, parse_descriptors};
use crate::error::{AvbError, Result};
use crate::rsa::{RsaKey, public_key_from_blob};
use crate::util::{Reader, round_to_multiple, utf8_field};

pub const AVB_VERSION_MAJOR: u32 = 1;
pub const AVB_VERSION_MINOR: u32 = 3;
pub const AVB_VERSION_SUB: u32 = 0;

pub const FOOTER_MAGIC: &[u8; 4] = b"AVBf";
pub const FOOTER_SIZE: usize = 64;
pub const FOOTER_VERSION_MAJOR: u32 = 1;
pub const FOOTER_VERSION_MINOR: u32 = 0;

pub const VBMETA_MAGIC: &[u8; 4] = b"AVB0";
pub const VBMETA_HEADER_SIZE: usize = 256;
const RELEASE_STRING_SIZE: usize = 47;
const HEADER_RESERVED: usize = 80;

/// Conservative metadata budget avbtool reserves inside a partition.
pub const MAX_VBMETA_SIZE: u64 = 64 * 1024;
pub const MAX_FOOTER_SIZE: u64 = 4096;
pub const DEFAULT_BLOCK_SIZE: u64 = 4096;

pub const VBMETA_FLAG_HASHTREE_DISABLED: u32 = 1;
pub const VBMETA_FLAG_VERIFICATION_DISABLED: u32 = 2;

pub fn release_string() -> String {
    format!("avbtool {AVB_VERSION_MAJOR}.{AVB_VERSION_MINOR}.{AVB_VERSION_SUB}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Footer {
    pub version_major: u32,
    pub version_minor: u32,
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
}

impl Footer {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() != FOOTER_SIZE {
            return Err(AvbError::TooShort {
                expected: FOOTER_SIZE,
                actual: data.len(),
            });
        }
        if &data[0..4] != FOOTER_MAGIC {
            return Err(AvbError::NoFooter);
        }
        let mut reader = Reader::new(&data[4..]);
        Ok(Self {
            version_major: reader.u32()?,
            version_minor: reader.u32()?,
            original_image_size: reader.u64()?,
            vbmeta_offset: reader.u64()?,
            vbmeta_size: reader.u64()?,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FOOTER_SIZE);
        out.extend_from_slice(FOOTER_MAGIC);
        out.extend_from_slice(&self.version_major.to_be_bytes());
        out.extend_from_slice(&self.version_minor.to_be_bytes());
        out.extend_from_slice(&self.original_image_size.to_be_bytes());
        out.extend_from_slice(&self.vbmeta_offset.to_be_bytes());
        out.extend_from_slice(&self.vbmeta_size.to_be_bytes());
        out.extend(std::iter::repeat_n(0u8, 28));
        debug_assert_eq!(out.len(), FOOTER_SIZE);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VbmetaHeader {
    pub required_libavb_version_major: u32,
    pub required_libavb_version_minor: u32,
    pub authentication_data_block_size: u64,
    pub auxiliary_data_block_size: u64,
    pub algorithm_type: u32,
    pub hash_offset: u64,
    pub hash_size: u64,
    pub signature_offset: u64,
    pub signature_size: u64,
    pub public_key_offset: u64,
    pub public_key_size: u64,
    pub public_key_metadata_offset: u64,
    pub public_key_metadata_size: u64,
    pub descriptors_offset: u64,
    pub descriptors_size: u64,
    pub rollback_index: u64,
    pub flags: u32,
    pub rollback_index_location: u32,
    pub release_string: String,
}

impl Default for VbmetaHeader {
    fn default() -> Self {
        Self {
            required_libavb_version_major: AVB_VERSION_MAJOR,
            required_libavb_version_minor: 0,
            authentication_data_block_size: 0,
            auxiliary_data_block_size: 0,
            algorithm_type: 0,
            hash_offset: 0,
            hash_size: 0,
            signature_offset: 0,
            signature_size: 0,
            public_key_offset: 0,
            public_key_size: 0,
            public_key_metadata_offset: 0,
            public_key_metadata_size: 0,
            descriptors_offset: 0,
            descriptors_size: 0,
            rollback_index: 0,
            flags: 0,
            rollback_index_location: 0,
            release_string: release_string(),
        }
    }
}

impl VbmetaHeader {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < VBMETA_HEADER_SIZE {
            return Err(AvbError::TooShort {
                expected: VBMETA_HEADER_SIZE,
                actual: data.len(),
            });
        }
        if &data[0..4] != VBMETA_MAGIC {
            return Err(AvbError::NotVbmeta);
        }
        let mut reader = Reader::new(&data[4..VBMETA_HEADER_SIZE]);
        let header = Self {
            required_libavb_version_major: reader.u32()?,
            required_libavb_version_minor: reader.u32()?,
            authentication_data_block_size: reader.u64()?,
            auxiliary_data_block_size: reader.u64()?,
            algorithm_type: reader.u32()?,
            hash_offset: reader.u64()?,
            hash_size: reader.u64()?,
            signature_offset: reader.u64()?,
            signature_size: reader.u64()?,
            public_key_offset: reader.u64()?,
            public_key_size: reader.u64()?,
            public_key_metadata_offset: reader.u64()?,
            public_key_metadata_size: reader.u64()?,
            descriptors_offset: reader.u64()?,
            descriptors_size: reader.u64()?,
            rollback_index: reader.u64()?,
            flags: reader.u32()?,
            rollback_index_location: reader.u32()?,
            release_string: {
                let raw = reader.take(RELEASE_STRING_SIZE)?;
                let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
                utf8_field(&raw[..end], "release string")?
            },
        };
        Ok(header)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VBMETA_HEADER_SIZE);
        out.extend_from_slice(VBMETA_MAGIC);
        out.extend_from_slice(&self.required_libavb_version_major.to_be_bytes());
        out.extend_from_slice(&self.required_libavb_version_minor.to_be_bytes());
        out.extend_from_slice(&self.authentication_data_block_size.to_be_bytes());
        out.extend_from_slice(&self.auxiliary_data_block_size.to_be_bytes());
        out.extend_from_slice(&self.algorithm_type.to_be_bytes());
        out.extend_from_slice(&self.hash_offset.to_be_bytes());
        out.extend_from_slice(&self.hash_size.to_be_bytes());
        out.extend_from_slice(&self.signature_offset.to_be_bytes());
        out.extend_from_slice(&self.signature_size.to_be_bytes());
        out.extend_from_slice(&self.public_key_offset.to_be_bytes());
        out.extend_from_slice(&self.public_key_size.to_be_bytes());
        out.extend_from_slice(&self.public_key_metadata_offset.to_be_bytes());
        out.extend_from_slice(&self.public_key_metadata_size.to_be_bytes());
        out.extend_from_slice(&self.descriptors_offset.to_be_bytes());
        out.extend_from_slice(&self.descriptors_size.to_be_bytes());
        out.extend_from_slice(&self.rollback_index.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.rollback_index_location.to_be_bytes());

        let release = self.release_string.as_bytes();
        let copied = release.len().min(RELEASE_STRING_SIZE);
        out.extend_from_slice(&release[..copied]);
        out.extend(std::iter::repeat_n(0u8, RELEASE_STRING_SIZE - copied));
        // One NUL terminator byte, then the reserved tail.
        out.push(0);
        out.extend(std::iter::repeat_n(0u8, HEADER_RESERVED));
        debug_assert_eq!(out.len(), VBMETA_HEADER_SIZE);
        out
    }

    pub fn bump_required_libavb_version_minor(&mut self, minor: u32) {
        self.required_libavb_version_minor = self.required_libavb_version_minor.max(minor);
    }
}

/// Inputs for `_generate_vbmeta_blob`.
pub struct VbmetaOptions<'a> {
    pub algorithm: &'static Algorithm,
    pub key: Option<&'a RsaKey>,
    pub public_key_metadata: &'a [u8],
    pub rollback_index: u64,
    pub flags: u32,
    pub rollback_index_location: u32,
    pub release_string: Option<String>,
    pub append_to_release_string: Option<String>,
    pub required_libavb_version_minor: u32,
}

impl Default for VbmetaOptions<'_> {
    fn default() -> Self {
        Self {
            algorithm: &crate::algorithm::ALGORITHMS[0],
            key: None,
            public_key_metadata: &[],
            rollback_index: 0,
            flags: 0,
            rollback_index_location: 0,
            release_string: None,
            append_to_release_string: None,
            required_libavb_version_minor: 0,
        }
    }
}

/// Builds the complete vbmeta struct: header, authentication block, auxiliary block.
pub fn generate_vbmeta_blob(
    descriptors: &[Descriptor],
    options: &VbmetaOptions<'_>,
) -> Result<Vec<u8>> {
    let algorithm = options.algorithm;
    let mut header = VbmetaHeader::default();
    header.bump_required_libavb_version_minor(options.required_libavb_version_minor);
    for descriptor in descriptors {
        header.bump_required_libavb_version_minor(descriptor.required_libavb_version_minor());
    }

    let mut encoded_descriptors = Vec::new();
    for descriptor in descriptors {
        encoded_descriptors.extend_from_slice(&descriptor.encode());
    }

    let mut encoded_key = Vec::new();
    if algorithm.public_key_num_bytes > 0 {
        let key = options
            .key
            .ok_or_else(|| AvbError::KeyRequired(algorithm.name.to_string()))?;
        key.ensure_matches(algorithm)?;
        encoded_key = key.encode_public_key_blob()?;
        if encoded_key.len() != algorithm.public_key_num_bytes {
            return Err(AvbError::KeySizeMismatch {
                algorithm: algorithm.name.to_string(),
                expected: algorithm.key_num_bits(),
                actual: key.num_bits(),
            });
        }
    }

    if let Some(value) = &options.release_string {
        header.release_string = value.clone();
    }
    if let Some(value) = &options.append_to_release_string {
        header.release_string = format!("{} {}", header.release_string, value);
    }

    let pkmd = options.public_key_metadata;
    header.auxiliary_data_block_size = round_to_multiple(
        (encoded_descriptors.len() + encoded_key.len() + pkmd.len()) as u64,
        64,
    );
    header.descriptors_offset = 0;
    header.descriptors_size = encoded_descriptors.len() as u64;
    header.public_key_offset = header.descriptors_size;
    header.public_key_size = encoded_key.len() as u64;
    header.public_key_metadata_offset = header.public_key_offset + header.public_key_size;
    header.public_key_metadata_size = pkmd.len() as u64;

    header.authentication_data_block_size = round_to_multiple(
        (algorithm.hash_num_bytes + algorithm.signature_num_bytes) as u64,
        64,
    );
    header.algorithm_type = algorithm.algorithm_type;
    header.hash_offset = 0;
    header.hash_size = algorithm.hash_num_bytes as u64;
    header.signature_offset = algorithm.hash_num_bytes as u64;
    header.signature_size = algorithm.signature_num_bytes as u64;

    header.rollback_index = options.rollback_index;
    header.flags = options.flags;
    header.rollback_index_location = options.rollback_index_location;

    let header_blob = header.encode();

    let mut aux_blob = Vec::with_capacity(header.auxiliary_data_block_size as usize);
    aux_blob.extend_from_slice(&encoded_descriptors);
    aux_blob.extend_from_slice(&encoded_key);
    aux_blob.extend_from_slice(pkmd);
    aux_blob.resize(header.auxiliary_data_block_size as usize, 0);

    let mut auth_blob = Vec::with_capacity(header.authentication_data_block_size as usize);
    if algorithm.hash != HashKind::None {
        let key = options
            .key
            .ok_or_else(|| AvbError::KeyRequired(algorithm.name.to_string()))?;
        let binary_hash = digest(algorithm.hash, &[&header_blob, &aux_blob]);

        let mut padded_block = algorithm.padding();
        padded_block.extend_from_slice(&binary_hash);
        let signature = key.sign_padded_block(&padded_block)?;

        auth_blob.extend_from_slice(&binary_hash);
        auth_blob.extend_from_slice(&signature);
    }
    auth_blob.resize(header.authentication_data_block_size as usize, 0);

    let mut blob =
        Vec::with_capacity(header_blob.len() + auth_blob.len() + aux_blob.len());
    blob.extend_from_slice(&header_blob);
    blob.extend_from_slice(&auth_blob);
    blob.extend_from_slice(&aux_blob);
    Ok(blob)
}

/// Merges descriptors pulled in through `--include_descriptors_from_image`, using
/// avbtool's rule: descriptors without a partition name keep their arrival order,
/// descriptors with one are deduplicated by class + partition and appended sorted.
pub fn append_included_descriptors(base: &mut Vec<Descriptor>, images: &[Vec<Descriptor>]) {
    let mut deduped: BTreeMap<String, Descriptor> = BTreeMap::new();
    for image_descriptors in images {
        for descriptor in image_descriptors {
            match descriptor.dedup_key() {
                Some(key) => {
                    deduped.insert(key, descriptor.clone());
                }
                None => base.push(descriptor.clone()),
            }
        }
    }
    base.extend(deduped.into_values());
}

#[derive(Debug, Clone)]
pub struct ParsedImage {
    pub footer: Option<Footer>,
    pub header: VbmetaHeader,
    pub descriptors: Vec<Descriptor>,
    pub image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_blob: Vec<u8>,
}

/// Locates and decodes the vbmeta struct in either a bare vbmeta image or an image
/// carrying an AVB footer.
pub fn parse_image(data: &[u8]) -> Result<ParsedImage> {
    let image_size = data.len() as u64;
    let footer = if data.len() >= FOOTER_SIZE {
        Footer::parse(&data[data.len() - FOOTER_SIZE..]).ok()
    } else {
        None
    };

    let vbmeta_offset = footer.map_or(0, |value| value.vbmeta_offset);
    let start = usize::try_from(vbmeta_offset).map_err(|_| AvbError::Overflow)?;
    if start + VBMETA_HEADER_SIZE > data.len() {
        return Err(AvbError::FooterOutOfBounds {
            offset: vbmeta_offset,
            image_size,
        });
    }

    let header = VbmetaHeader::parse(&data[start..])?;
    let total = VBMETA_HEADER_SIZE as u64
        + header.authentication_data_block_size
        + header.auxiliary_data_block_size;
    let end = start as u64 + total;
    if end > image_size {
        return Err(AvbError::VbmetaOutOfBounds {
            needed: total,
            available: image_size - start as u64,
        });
    }
    let end = end as usize;
    let vbmeta_blob = data[start..end].to_vec();

    let aux_offset = VBMETA_HEADER_SIZE as u64 + header.authentication_data_block_size;
    let descriptor_start = (aux_offset + header.descriptors_offset) as usize;
    let descriptor_end = descriptor_start + header.descriptors_size as usize;
    if descriptor_end > vbmeta_blob.len() {
        return Err(AvbError::InvalidDescriptor(
            "描述符区间超出 vbmeta 结构".to_string(),
        ));
    }
    let descriptors = parse_descriptors(&vbmeta_blob[descriptor_start..descriptor_end])?;

    Ok(ParsedImage {
        footer,
        header,
        descriptors,
        image_size,
        vbmeta_offset,
        vbmeta_blob,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SignatureCheck {
    /// The vbmeta struct declares algorithm NONE, so there is nothing to verify.
    Unsigned,
    /// Digest and signature both match the embedded public key.
    Valid,
    /// The stored digest does not cover the header and auxiliary blocks.
    DigestMismatch,
    /// The digest is right but the signature was not produced by the embedded key.
    SignatureMismatch,
}

/// Reimplements `verify_vbmeta_signature`: recompute the digest, then check that the
/// signature recovers `padding || digest` under the embedded public key.
pub fn verify_vbmeta_signature(header: &VbmetaHeader, vbmeta_blob: &[u8]) -> Result<SignatureCheck> {
    let algorithm = Algorithm::by_type(header.algorithm_type)?;
    if algorithm.hash == HashKind::None {
        return Ok(SignatureCheck::Unsigned);
    }

    let auth_offset = VBMETA_HEADER_SIZE as u64;
    let aux_offset = auth_offset + header.authentication_data_block_size;

    let slice = |offset: u64, size: u64| -> Result<&[u8]> {
        let start = usize::try_from(offset).map_err(|_| AvbError::Overflow)?;
        let end = start
            .checked_add(usize::try_from(size).map_err(|_| AvbError::Overflow)?)
            .ok_or(AvbError::Overflow)?;
        vbmeta_blob
            .get(start..end)
            .ok_or(AvbError::VbmetaOutOfBounds {
                needed: end as u64,
                available: vbmeta_blob.len() as u64,
            })
    };

    let header_blob = slice(0, VBMETA_HEADER_SIZE as u64)?;
    let aux_blob = slice(aux_offset, header.auxiliary_data_block_size)?;
    let stored_digest = slice(auth_offset + header.hash_offset, header.hash_size)?;
    let signature = slice(auth_offset + header.signature_offset, header.signature_size)?;
    let public_key = slice(
        aux_offset + header.public_key_offset,
        header.public_key_size,
    )?;

    let computed = digest(algorithm.hash, &[header_blob, aux_blob]);
    if computed != stored_digest {
        return Ok(SignatureCheck::DigestMismatch);
    }

    let mut expected = algorithm.padding();
    expected.extend_from_slice(&computed);

    let key = public_key_from_blob(public_key)?;
    let recovered = key.recover_padded_block(signature)?;
    if recovered == expected {
        Ok(SignatureCheck::Valid)
    } else {
        Ok(SignatureCheck::SignatureMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::{HashDescriptor, PropertyDescriptor};

    const TEST_KEY_2048: &str = include_str!("../../keys/testkey_rsa2048.pem");

    #[test]
    fn footer_round_trips_and_is_64_bytes() {
        let footer = Footer {
            version_major: FOOTER_VERSION_MAJOR,
            version_minor: FOOTER_VERSION_MINOR,
            original_image_size: 12_345_678,
            vbmeta_offset: 12_349_440,
            vbmeta_size: 2624,
        };
        let encoded = footer.encode();
        assert_eq!(encoded.len(), FOOTER_SIZE);
        assert_eq!(&encoded[0..4], FOOTER_MAGIC);
        assert_eq!(Footer::parse(&encoded).unwrap(), footer);
    }

    #[test]
    fn footer_rejects_foreign_magic() {
        let mut encoded = Footer {
            version_major: 1,
            version_minor: 0,
            original_image_size: 0,
            vbmeta_offset: 0,
            vbmeta_size: 0,
        }
        .encode();
        encoded[0] = b'X';
        assert!(matches!(Footer::parse(&encoded), Err(AvbError::NoFooter)));
    }

    #[test]
    fn header_round_trips_and_is_256_bytes() {
        let mut header = VbmetaHeader::default();
        header.rollback_index = 7;
        header.flags = VBMETA_FLAG_HASHTREE_DISABLED;
        header.algorithm_type = 2;
        header.descriptors_size = 320;
        let encoded = header.encode();
        assert_eq!(encoded.len(), VBMETA_HEADER_SIZE);
        assert_eq!(&encoded[0..4], VBMETA_MAGIC);
        assert_eq!(VbmetaHeader::parse(&encoded).unwrap(), header);
        assert_eq!(header.release_string, "avbtool 1.3.0");
    }

    #[test]
    fn unsigned_blob_has_no_authentication_block() {
        let descriptors = vec![Descriptor::Prop(PropertyDescriptor {
            key: "k".to_string(),
            value: "v".to_string(),
        })];
        let options = VbmetaOptions {
            algorithm: Algorithm::by_name("NONE").unwrap(),
            ..Default::default()
        };
        let blob = generate_vbmeta_blob(&descriptors, &options).unwrap();
        let parsed = parse_image(&blob).unwrap();
        assert!(parsed.footer.is_none());
        assert_eq!(parsed.header.authentication_data_block_size, 0);
        assert_eq!(parsed.descriptors, descriptors);
        assert_eq!(
            verify_vbmeta_signature(&parsed.header, &parsed.vbmeta_blob).unwrap(),
            SignatureCheck::Unsigned
        );
    }

    #[test]
    fn signed_blob_verifies_against_embedded_key() {
        let key = RsaKey::parse(TEST_KEY_2048.as_bytes()).unwrap();
        let descriptors = vec![Descriptor::Hash(HashDescriptor {
            image_size: 4096,
            hash_algorithm: "sha256".to_string(),
            partition_name: "boot".to_string(),
            salt: vec![0x01; 32],
            digest: vec![0x02; 32],
            flags: 0,
        })];
        let options = VbmetaOptions {
            algorithm: Algorithm::by_name("SHA256_RSA2048").unwrap(),
            key: Some(&key),
            rollback_index: 3,
            ..Default::default()
        };
        let blob = generate_vbmeta_blob(&descriptors, &options).unwrap();

        // Header 256 + auth round_to_multiple(32+256, 64)=320 + aux round_to_multiple(desc+520, 64).
        assert_eq!(blob.len() % 64, 0);
        let parsed = parse_image(&blob).unwrap();
        assert_eq!(parsed.header.algorithm_type, 1);
        assert_eq!(parsed.header.authentication_data_block_size, 320);
        assert_eq!(parsed.header.rollback_index, 3);
        assert_eq!(parsed.descriptors, descriptors);
        assert_eq!(
            verify_vbmeta_signature(&parsed.header, &parsed.vbmeta_blob).unwrap(),
            SignatureCheck::Valid
        );
    }

    #[test]
    fn tampering_with_a_descriptor_breaks_the_digest() {
        let key = RsaKey::parse(TEST_KEY_2048.as_bytes()).unwrap();
        let descriptors = vec![Descriptor::Prop(PropertyDescriptor {
            key: "com.android.build.boot.os_version".to_string(),
            value: "14".to_string(),
        })];
        let options = VbmetaOptions {
            algorithm: Algorithm::by_name("SHA256_RSA2048").unwrap(),
            key: Some(&key),
            ..Default::default()
        };
        let mut blob = generate_vbmeta_blob(&descriptors, &options).unwrap();
        // Flip a byte inside the auxiliary block's embedded public key: the structure
        // still parses, but the digest over header + auxiliary no longer matches.
        let last = blob.len() - 1;
        blob[last] ^= 0xff;

        let parsed = parse_image(&blob).unwrap();
        assert_eq!(
            verify_vbmeta_signature(&parsed.header, &parsed.vbmeta_blob).unwrap(),
            SignatureCheck::DigestMismatch
        );
    }

    #[test]
    fn missing_key_is_reported_for_signed_algorithms() {
        let options = VbmetaOptions {
            algorithm: Algorithm::by_name("SHA256_RSA4096").unwrap(),
            ..Default::default()
        };
        assert!(matches!(
            generate_vbmeta_blob(&[], &options),
            Err(AvbError::KeyRequired(_))
        ));
    }

    #[test]
    fn included_descriptors_dedupe_and_sort() {
        let hash_a = Descriptor::Hash(HashDescriptor {
            image_size: 1,
            hash_algorithm: "sha256".to_string(),
            partition_name: "boot".to_string(),
            salt: Vec::new(),
            digest: Vec::new(),
            flags: 0,
        });
        let hash_b = Descriptor::Hash(HashDescriptor {
            image_size: 2,
            hash_algorithm: "sha256".to_string(),
            partition_name: "boot".to_string(),
            salt: Vec::new(),
            digest: Vec::new(),
            flags: 0,
        });
        let cmdline = Descriptor::KernelCmdline(crate::descriptor::KernelCmdlineDescriptor {
            flags: 0,
            kernel_cmdline: "x".to_string(),
        });

        let mut base = Vec::new();
        append_included_descriptors(&mut base, &[vec![hash_a, cmdline.clone()], vec![
            hash_b.clone(),
        ]]);
        // The kernel cmdline keeps arrival order; the later boot hash wins.
        assert_eq!(base, vec![cmdline, hash_b]);
    }
}

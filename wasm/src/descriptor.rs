/**
 * 2026-08-28 05:30
 * 实现 AVB 五类描述符的字节级编解码，对齐 avbtool.py 的 struct 布局
 * by white 2026
 */
use serde::Serialize;

use crate::error::{AvbError, Result};
use crate::util::{
    Reader, fixed_ascii, hex_encode, round_to_multiple, serialize_hex, utf8_field,
    write_fixed_ascii,
};

pub const TAG_PROPERTY: u64 = 0;
pub const TAG_HASHTREE: u64 = 1;
pub const TAG_HASH: u64 = 2;
pub const TAG_KERNEL_CMDLINE: u64 = 3;
pub const TAG_CHAIN_PARTITION: u64 = 4;

const HASHTREE_RESERVED: usize = 60;
const HASHTREE_SIZE: usize = 120 + HASHTREE_RESERVED;
const HASH_RESERVED: usize = 60;
const HASH_SIZE: usize = 72 + HASH_RESERVED;
const CHAIN_RESERVED: usize = 60;
const CHAIN_SIZE: usize = 32 + CHAIN_RESERVED;
const PROPERTY_SIZE: usize = 32;
const KERNEL_CMDLINE_SIZE: usize = 24;
const HEADER_SIZE: usize = 16;

/// `AVB_HASH_DESCRIPTOR_FLAGS_DO_NOT_USE_AB` / `AVB_HASHTREE_DESCRIPTOR_FLAGS_DO_NOT_USE_AB`.
pub const FLAGS_DO_NOT_USE_AB: u32 = 1 << 0;
pub const FLAGS_CHECK_AT_MOST_ONCE: u32 = 1 << 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PropertyDescriptor {
    pub key: String,
    /// Property values are arbitrary bytes but are almost always UTF-8 text.
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HashDescriptor {
    pub image_size: u64,
    pub hash_algorithm: String,
    pub partition_name: String,
    #[serde(serialize_with = "serialize_hex")]
    pub salt: Vec<u8>,
    #[serde(serialize_with = "serialize_hex")]
    pub digest: Vec<u8>,
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HashtreeDescriptor {
    pub dm_verity_version: u32,
    pub image_size: u64,
    pub tree_offset: u64,
    pub tree_size: u64,
    pub data_block_size: u32,
    pub hash_block_size: u32,
    pub fec_num_roots: u32,
    pub fec_offset: u64,
    pub fec_size: u64,
    pub hash_algorithm: String,
    pub partition_name: String,
    #[serde(serialize_with = "serialize_hex")]
    pub salt: Vec<u8>,
    #[serde(serialize_with = "serialize_hex")]
    pub root_digest: Vec<u8>,
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelCmdlineDescriptor {
    pub flags: u32,
    pub kernel_cmdline: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainPartitionDescriptor {
    pub partition_name: String,
    pub rollback_index_location: u32,
    #[serde(skip)]
    pub public_key: Vec<u8>,
    pub public_key_sha1: String,
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Descriptor {
    Prop(PropertyDescriptor),
    Hashtree(HashtreeDescriptor),
    Hash(HashDescriptor),
    KernelCmdline(KernelCmdlineDescriptor),
    Chain(ChainPartitionDescriptor),
    Unknown {
        tag: u64,
        #[serde(serialize_with = "serialize_hex")]
        data: Vec<u8>,
    },
}

fn write_header(out: &mut Vec<u8>, tag: u64, num_bytes_following: u64) {
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&num_bytes_following.to_be_bytes());
}

/// Appends the trailing zero padding that brings a descriptor up to an 8-byte boundary.
fn finish(out: &mut Vec<u8>, padded_len: u64) {
    out.resize(HEADER_SIZE + padded_len as usize, 0);
}

impl Descriptor {
    pub fn partition_name(&self) -> Option<&str> {
        match self {
            Descriptor::Hash(desc) => Some(&desc.partition_name),
            Descriptor::Hashtree(desc) => Some(&desc.partition_name),
            Descriptor::Chain(desc) => Some(&desc.partition_name),
            _ => None,
        }
    }

    /// The `type(desc).__name__ + '_' + partition_name` key avbtool uses to dedupe
    /// descriptors pulled in via `--include_descriptors_from_image`.
    pub fn dedup_key(&self) -> Option<String> {
        let class = match self {
            Descriptor::Hash(_) => "AvbHashDescriptor",
            Descriptor::Hashtree(_) => "AvbHashtreeDescriptor",
            Descriptor::Chain(_) => "AvbChainPartitionDescriptor",
            _ => return None,
        };
        self.partition_name()
            .map(|name| format!("{class}_{name}"))
    }

    /// The minimum libavb minor version required to parse this descriptor.
    pub fn required_libavb_version_minor(&self) -> u32 {
        match self {
            Descriptor::Hash(desc) if desc.flags & FLAGS_DO_NOT_USE_AB != 0 => 1,
            Descriptor::Hashtree(desc) if desc.flags & FLAGS_DO_NOT_USE_AB != 0 => 1,
            Descriptor::Chain(desc) if desc.flags & FLAGS_DO_NOT_USE_AB != 0 => 3,
            _ => 0,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Descriptor::Prop(desc) => {
                let key = desc.key.as_bytes();
                let value = desc.value.as_bytes();
                let num_bytes_following = (PROPERTY_SIZE + key.len() + value.len() + 2
                    - HEADER_SIZE) as u64;
                let padded = round_to_multiple(num_bytes_following, 8);
                let mut out = Vec::with_capacity(HEADER_SIZE + padded as usize);
                write_header(&mut out, TAG_PROPERTY, padded);
                out.extend_from_slice(&(key.len() as u64).to_be_bytes());
                out.extend_from_slice(&(value.len() as u64).to_be_bytes());
                out.extend_from_slice(key);
                out.push(0);
                out.extend_from_slice(value);
                out.push(0);
                finish(&mut out, padded);
                out
            }
            Descriptor::Hashtree(desc) => {
                let partition = desc.partition_name.as_bytes();
                let num_bytes_following = (HASHTREE_SIZE + partition.len()
                    + desc.salt.len()
                    + desc.root_digest.len()
                    - HEADER_SIZE) as u64;
                let padded = round_to_multiple(num_bytes_following, 8);
                let mut out = Vec::with_capacity(HEADER_SIZE + padded as usize);
                write_header(&mut out, TAG_HASHTREE, padded);
                out.extend_from_slice(&desc.dm_verity_version.to_be_bytes());
                out.extend_from_slice(&desc.image_size.to_be_bytes());
                out.extend_from_slice(&desc.tree_offset.to_be_bytes());
                out.extend_from_slice(&desc.tree_size.to_be_bytes());
                out.extend_from_slice(&desc.data_block_size.to_be_bytes());
                out.extend_from_slice(&desc.hash_block_size.to_be_bytes());
                out.extend_from_slice(&desc.fec_num_roots.to_be_bytes());
                out.extend_from_slice(&desc.fec_offset.to_be_bytes());
                out.extend_from_slice(&desc.fec_size.to_be_bytes());
                write_fixed_ascii(&mut out, &desc.hash_algorithm, 32);
                out.extend_from_slice(&(partition.len() as u32).to_be_bytes());
                out.extend_from_slice(&(desc.salt.len() as u32).to_be_bytes());
                out.extend_from_slice(&(desc.root_digest.len() as u32).to_be_bytes());
                out.extend_from_slice(&desc.flags.to_be_bytes());
                out.extend(std::iter::repeat_n(0u8, HASHTREE_RESERVED));
                out.extend_from_slice(partition);
                out.extend_from_slice(&desc.salt);
                out.extend_from_slice(&desc.root_digest);
                finish(&mut out, padded);
                out
            }
            Descriptor::Hash(desc) => {
                let partition = desc.partition_name.as_bytes();
                let num_bytes_following = (HASH_SIZE + partition.len()
                    + desc.salt.len()
                    + desc.digest.len()
                    - HEADER_SIZE) as u64;
                let padded = round_to_multiple(num_bytes_following, 8);
                let mut out = Vec::with_capacity(HEADER_SIZE + padded as usize);
                write_header(&mut out, TAG_HASH, padded);
                out.extend_from_slice(&desc.image_size.to_be_bytes());
                write_fixed_ascii(&mut out, &desc.hash_algorithm, 32);
                out.extend_from_slice(&(partition.len() as u32).to_be_bytes());
                out.extend_from_slice(&(desc.salt.len() as u32).to_be_bytes());
                out.extend_from_slice(&(desc.digest.len() as u32).to_be_bytes());
                out.extend_from_slice(&desc.flags.to_be_bytes());
                out.extend(std::iter::repeat_n(0u8, HASH_RESERVED));
                out.extend_from_slice(partition);
                out.extend_from_slice(&desc.salt);
                out.extend_from_slice(&desc.digest);
                finish(&mut out, padded);
                out
            }
            Descriptor::KernelCmdline(desc) => {
                let cmdline = desc.kernel_cmdline.as_bytes();
                let num_bytes_following =
                    (KERNEL_CMDLINE_SIZE + cmdline.len() - HEADER_SIZE) as u64;
                let padded = round_to_multiple(num_bytes_following, 8);
                let mut out = Vec::with_capacity(HEADER_SIZE + padded as usize);
                write_header(&mut out, TAG_KERNEL_CMDLINE, padded);
                out.extend_from_slice(&desc.flags.to_be_bytes());
                out.extend_from_slice(&(cmdline.len() as u32).to_be_bytes());
                out.extend_from_slice(cmdline);
                finish(&mut out, padded);
                out
            }
            Descriptor::Chain(desc) => {
                let partition = desc.partition_name.as_bytes();
                let num_bytes_following =
                    (CHAIN_SIZE + partition.len() + desc.public_key.len() - HEADER_SIZE) as u64;
                let padded = round_to_multiple(num_bytes_following, 8);
                let mut out = Vec::with_capacity(HEADER_SIZE + padded as usize);
                write_header(&mut out, TAG_CHAIN_PARTITION, padded);
                out.extend_from_slice(&desc.rollback_index_location.to_be_bytes());
                out.extend_from_slice(&(partition.len() as u32).to_be_bytes());
                out.extend_from_slice(&(desc.public_key.len() as u32).to_be_bytes());
                out.extend_from_slice(&desc.flags.to_be_bytes());
                out.extend(std::iter::repeat_n(0u8, CHAIN_RESERVED));
                out.extend_from_slice(partition);
                out.extend_from_slice(&desc.public_key);
                finish(&mut out, padded);
                out
            }
            Descriptor::Unknown { tag, data } => {
                let padded = round_to_multiple(data.len() as u64, 8);
                let mut out = Vec::with_capacity(HEADER_SIZE + padded as usize);
                write_header(&mut out, *tag, padded);
                out.extend_from_slice(data);
                finish(&mut out, padded);
                out
            }
        }
    }
}

pub fn sha1_hex(data: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

fn expect_size(tag: &str, declared: u64, expected: u64) -> Result<()> {
    if declared != expected {
        return Err(AvbError::InvalidDescriptor(format!(
            "{tag} 描述符长度 {declared} 与结构推算值 {expected} 不符"
        )));
    }
    Ok(())
}

fn parse_one(tag: u64, body: &[u8]) -> Result<Descriptor> {
    let declared = body.len() as u64;
    match tag {
        TAG_PROPERTY => {
            let mut reader = Reader::new(body);
            let key_size = reader.u64()? as usize;
            let value_size = reader.u64()? as usize;
            expect_size(
                "Prop",
                declared,
                round_to_multiple(
                    (PROPERTY_SIZE - HEADER_SIZE + key_size + 1 + value_size + 1) as u64,
                    8,
                ),
            )?;
            let key = utf8_field(reader.take(key_size)?, "属性名")?;
            reader.skip(1)?;
            let value = String::from_utf8_lossy(reader.take(value_size)?).into_owned();
            Ok(Descriptor::Prop(PropertyDescriptor { key, value }))
        }
        TAG_HASHTREE => {
            let mut reader = Reader::new(body);
            let dm_verity_version = reader.u32()?;
            let image_size = reader.u64()?;
            let tree_offset = reader.u64()?;
            let tree_size = reader.u64()?;
            let data_block_size = reader.u32()?;
            let hash_block_size = reader.u32()?;
            let fec_num_roots = reader.u32()?;
            let fec_offset = reader.u64()?;
            let fec_size = reader.u64()?;
            let hash_algorithm = fixed_ascii(reader.take(32)?);
            let partition_name_len = reader.u32()? as usize;
            let salt_len = reader.u32()? as usize;
            let root_digest_len = reader.u32()? as usize;
            let flags = reader.u32()?;
            reader.skip(HASHTREE_RESERVED)?;
            expect_size(
                "Hashtree",
                declared,
                round_to_multiple(
                    (HASHTREE_SIZE - HEADER_SIZE + partition_name_len + salt_len + root_digest_len)
                        as u64,
                    8,
                ),
            )?;
            let partition_name = utf8_field(reader.take(partition_name_len)?, "分区名")?;
            let salt = reader.take(salt_len)?.to_vec();
            let root_digest = reader.take(root_digest_len)?.to_vec();
            Ok(Descriptor::Hashtree(HashtreeDescriptor {
                dm_verity_version,
                image_size,
                tree_offset,
                tree_size,
                data_block_size,
                hash_block_size,
                fec_num_roots,
                fec_offset,
                fec_size,
                hash_algorithm,
                partition_name,
                salt,
                root_digest,
                flags,
            }))
        }
        TAG_HASH => {
            let mut reader = Reader::new(body);
            let image_size = reader.u64()?;
            let hash_algorithm = fixed_ascii(reader.take(32)?);
            let partition_name_len = reader.u32()? as usize;
            let salt_len = reader.u32()? as usize;
            let digest_len = reader.u32()? as usize;
            let flags = reader.u32()?;
            reader.skip(HASH_RESERVED)?;
            expect_size(
                "Hash",
                declared,
                round_to_multiple(
                    (HASH_SIZE - HEADER_SIZE + partition_name_len + salt_len + digest_len) as u64,
                    8,
                ),
            )?;
            let partition_name = utf8_field(reader.take(partition_name_len)?, "分区名")?;
            let salt = reader.take(salt_len)?.to_vec();
            let digest = reader.take(digest_len)?.to_vec();
            Ok(Descriptor::Hash(HashDescriptor {
                image_size,
                hash_algorithm,
                partition_name,
                salt,
                digest,
                flags,
            }))
        }
        TAG_KERNEL_CMDLINE => {
            let mut reader = Reader::new(body);
            let flags = reader.u32()?;
            let cmdline_len = reader.u32()? as usize;
            expect_size(
                "Kernel Cmdline",
                declared,
                round_to_multiple((KERNEL_CMDLINE_SIZE - HEADER_SIZE + cmdline_len) as u64, 8),
            )?;
            let kernel_cmdline = utf8_field(reader.take(cmdline_len)?, "内核命令行")?;
            Ok(Descriptor::KernelCmdline(KernelCmdlineDescriptor {
                flags,
                kernel_cmdline,
            }))
        }
        TAG_CHAIN_PARTITION => {
            let mut reader = Reader::new(body);
            let rollback_index_location = reader.u32()?;
            let partition_name_len = reader.u32()? as usize;
            let public_key_len = reader.u32()? as usize;
            let flags = reader.u32()?;
            reader.skip(CHAIN_RESERVED)?;
            expect_size(
                "Chain Partition",
                declared,
                round_to_multiple(
                    (CHAIN_SIZE - HEADER_SIZE + partition_name_len + public_key_len) as u64,
                    8,
                ),
            )?;
            let partition_name = utf8_field(reader.take(partition_name_len)?, "分区名")?;
            let public_key = reader.take(public_key_len)?.to_vec();
            let public_key_sha1 = sha1_hex(&public_key);
            Ok(Descriptor::Chain(ChainPartitionDescriptor {
                partition_name,
                rollback_index_location,
                public_key,
                public_key_sha1,
                flags,
            }))
        }
        other => Ok(Descriptor::Unknown {
            tag: other,
            data: body.to_vec(),
        }),
    }
}

pub fn parse_descriptors(data: &[u8]) -> Result<Vec<Descriptor>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        if data.len() - offset < HEADER_SIZE {
            return Err(AvbError::InvalidDescriptor(
                "描述符头部被截断".to_string(),
            ));
        }
        let mut header = Reader::new(&data[offset..offset + HEADER_SIZE]);
        let tag = header.u64()?;
        let num_bytes_following = header.u64()? as usize;
        let body_start = offset + HEADER_SIZE;
        let body_end = body_start
            .checked_add(num_bytes_following)
            .ok_or(AvbError::Overflow)?;
        if body_end > data.len() {
            return Err(AvbError::InvalidDescriptor(format!(
                "描述符声明 {num_bytes_following} 字节，但只剩 {} 字节",
                data.len() - body_start
            )));
        }
        out.push(parse_one(tag, &data[body_start..body_end])?);
        offset = body_end;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(descriptor: Descriptor) {
        let encoded = descriptor.encode();
        assert_eq!(encoded.len() % 8, 0, "描述符必须按 8 字节对齐");
        let parsed = parse_descriptors(&encoded).unwrap();
        assert_eq!(parsed, vec![descriptor]);
    }

    #[test]
    fn hash_descriptor_round_trip_and_size() {
        let descriptor = Descriptor::Hash(HashDescriptor {
            image_size: 33_554_432,
            hash_algorithm: "sha256".to_string(),
            partition_name: "boot".to_string(),
            salt: vec![0xab; 32],
            digest: vec![0xcd; 32],
            flags: 0,
        });
        // 132 fixed bytes + "boot" + 32 salt + 32 digest = 200, already 8-aligned.
        assert_eq!(descriptor.encode().len(), 132 + 4 + 32 + 32);
        round_trip(descriptor);
    }

    #[test]
    fn hashtree_descriptor_round_trip() {
        round_trip(Descriptor::Hashtree(HashtreeDescriptor {
            dm_verity_version: 1,
            image_size: 1_073_741_824,
            tree_offset: 1_073_741_824,
            tree_size: 8_454_144,
            data_block_size: 4096,
            hash_block_size: 4096,
            fec_num_roots: 2,
            fec_offset: 1_082_195_968,
            fec_size: 8_601_600,
            hash_algorithm: "sha1".to_string(),
            partition_name: "system".to_string(),
            salt: vec![0x11; 32],
            root_digest: vec![0x22; 20],
            flags: FLAGS_CHECK_AT_MOST_ONCE,
        }));
    }

    #[test]
    fn property_and_cmdline_round_trip() {
        round_trip(Descriptor::Prop(PropertyDescriptor {
            key: "com.android.build.boot.fingerprint".to_string(),
            value: "Lenovo/Y700/TB320FC:14/UP1A".to_string(),
        }));
        round_trip(Descriptor::KernelCmdline(KernelCmdlineDescriptor {
            flags: 1,
            kernel_cmdline: "androidboot.vbmeta.device_state=locked".to_string(),
        }));
    }

    #[test]
    fn chain_descriptor_round_trip_keeps_key_digest() {
        let public_key = vec![0x7fu8; 1032];
        let expected_sha1 = sha1_hex(&public_key);
        round_trip(Descriptor::Chain(ChainPartitionDescriptor {
            partition_name: "vbmeta_system".to_string(),
            rollback_index_location: 1,
            public_key,
            public_key_sha1: expected_sha1,
            flags: 0,
        }));
    }

    #[test]
    fn unknown_tag_survives_round_trip() {
        round_trip(Descriptor::Unknown {
            tag: 99,
            data: vec![1, 2, 3, 4, 5, 6, 7, 8],
        });
    }

    #[test]
    fn parses_a_stream_of_descriptors() {
        let mut blob = Vec::new();
        let first = Descriptor::Prop(PropertyDescriptor {
            key: "a".to_string(),
            value: "1".to_string(),
        });
        let second = Descriptor::KernelCmdline(KernelCmdlineDescriptor {
            flags: 0,
            kernel_cmdline: "root=/dev/sda".to_string(),
        });
        blob.extend_from_slice(&first.encode());
        blob.extend_from_slice(&second.encode());
        assert_eq!(parse_descriptors(&blob).unwrap(), vec![first, second]);
    }

    #[test]
    fn truncated_descriptor_is_rejected() {
        let descriptor = Descriptor::Prop(PropertyDescriptor {
            key: "a".to_string(),
            value: "1".to_string(),
        });
        let encoded = descriptor.encode();
        assert!(parse_descriptors(&encoded[..encoded.len() - 8]).is_err());
    }

    #[test]
    fn dedup_keys_sort_like_python_class_names() {
        let chain = Descriptor::Chain(ChainPartitionDescriptor {
            partition_name: "boot".to_string(),
            rollback_index_location: 1,
            public_key: Vec::new(),
            public_key_sha1: String::new(),
            flags: 0,
        });
        let hash = Descriptor::Hash(HashDescriptor {
            image_size: 0,
            hash_algorithm: "sha256".to_string(),
            partition_name: "boot".to_string(),
            salt: Vec::new(),
            digest: Vec::new(),
            flags: 0,
        });
        assert_eq!(chain.dedup_key().unwrap(), "AvbChainPartitionDescriptor_boot");
        assert_eq!(hash.dedup_key().unwrap(), "AvbHashDescriptor_boot");
        assert!(chain.dedup_key() < hash.dedup_key());
    }
}

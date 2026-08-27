/**
 * 2026-08-28 06:20
 * 实现 avbtool 各子命令的核心逻辑：镜像解析、footer 规划、vbmeta 生成与校验
 * by white 2026
 */
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use crate::algorithm::{Algorithm, HashKind, digest};
use crate::descriptor::{
    ChainPartitionDescriptor, Descriptor, FLAGS_CHECK_AT_MOST_ONCE, FLAGS_DO_NOT_USE_AB,
    HashDescriptor, HashtreeDescriptor, KernelCmdlineDescriptor, PropertyDescriptor, sha1_hex,
};
use crate::error::{AvbError, Result};
use crate::hashtree::{calc_hash_level_offsets, digest_padding, generate_hash_tree};
use crate::rsa::RsaKey;
use crate::util::{hex_decode, hex_encode, round_to_multiple, serialize_hex};
use crate::vbmeta::{
    DEFAULT_BLOCK_SIZE, FOOTER_SIZE, FOOTER_VERSION_MAJOR, FOOTER_VERSION_MINOR, Footer,
    MAX_FOOTER_SIZE, MAX_VBMETA_SIZE, SignatureCheck, VBMETA_HEADER_SIZE, VbmetaHeader,
    VbmetaOptions, append_included_descriptors, generate_vbmeta_blob, parse_image,
    verify_vbmeta_signature,
};

// ---------------------------------------------------------------------------
// Shared request pieces
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PropSpec {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ChainPartitionSpec {
    pub partition_name: String,
    pub rollback_index_location: u32,
    /// An `AvbRSAPublicKeyHeader` blob, as produced by `extract_public_key`.
    ///
    /// Byte fields use `ByteBuf` so serde-wasm-bindgen reads a `Uint8Array` directly;
    /// a plain `Vec<u8>` would demand a JavaScript array of numbers.
    pub public_key: ByteBuf,
    pub do_not_use_ab: bool,
}

/// Everything `_generate_vbmeta_blob` needs beyond the descriptor list itself.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SigningRequest {
    pub algorithm: String,
    /// PEM or DER private key bytes. Empty when the algorithm is `NONE`.
    pub key: ByteBuf,
    pub public_key_metadata: ByteBuf,
    pub rollback_index: u64,
    pub flags: u32,
    pub rollback_index_location: u32,
    pub props: Vec<PropSpec>,
    pub kernel_cmdlines: Vec<String>,
    pub chain_partitions: Vec<ChainPartitionSpec>,
    /// Raw vbmeta structs to merge descriptors from, mirroring
    /// `--include_descriptors_from_image`. Callers pass the extracted vbmeta blob
    /// rather than the whole partition image so large files never enter WASM memory.
    pub include_descriptors_from: Vec<ByteBuf>,
    pub release_string: Option<String>,
    pub append_to_release_string: Option<String>,
}

struct ResolvedSigning {
    algorithm: &'static Algorithm,
    key: Option<RsaKey>,
    descriptors: Vec<Descriptor>,
    required_libavb_version_minor: u32,
}

impl SigningRequest {
    fn resolve(&self, leading: Vec<Descriptor>) -> Result<ResolvedSigning> {
        let algorithm = Algorithm::by_name(if self.algorithm.is_empty() {
            "NONE"
        } else {
            &self.algorithm
        })?;

        let key = if algorithm.public_key_num_bytes > 0 {
            if self.key.is_empty() {
                return Err(AvbError::KeyRequired(algorithm.name.to_string()));
            }
            let parsed = RsaKey::parse(&self.key)?;
            parsed.ensure_matches(algorithm)?;
            Some(parsed)
        } else {
            None
        };

        let mut required_minor = 0u32;
        if self.rollback_index_location > 0 {
            required_minor = required_minor.max(2);
        }

        let mut descriptors = leading;
        let mut used_locations = vec![self.rollback_index_location];
        for chain in &self.chain_partitions {
            if chain.rollback_index_location < 1 {
                return Err(AvbError::InvalidRollbackLocation);
            }
            if used_locations.contains(&chain.rollback_index_location) {
                return Err(AvbError::DuplicateRollbackLocation(
                    chain.rollback_index_location,
                ));
            }
            used_locations.push(chain.rollback_index_location);
            if chain.do_not_use_ab {
                required_minor = required_minor.max(3);
            }
            descriptors.push(Descriptor::Chain(ChainPartitionDescriptor {
                partition_name: chain.partition_name.clone(),
                rollback_index_location: chain.rollback_index_location,
                public_key_sha1: sha1_hex(&chain.public_key),
                public_key: chain.public_key.to_vec(),
                flags: u32::from(chain.do_not_use_ab),
            }));
        }

        for prop in &self.props {
            descriptors.push(Descriptor::Prop(PropertyDescriptor {
                key: prop.key.clone(),
                value: prop.value.clone(),
            }));
        }

        for cmdline in &self.kernel_cmdlines {
            descriptors.push(Descriptor::KernelCmdline(KernelCmdlineDescriptor {
                flags: 0,
                kernel_cmdline: cmdline.clone(),
            }));
        }

        let mut included = Vec::with_capacity(self.include_descriptors_from.len());
        for blob in &self.include_descriptors_from {
            let parsed = parse_image(blob)?;
            required_minor = required_minor.max(parsed.header.required_libavb_version_minor);
            included.push(parsed.descriptors);
        }
        append_included_descriptors(&mut descriptors, &included);

        Ok(ResolvedSigning {
            algorithm,
            key,
            descriptors,
            required_libavb_version_minor: required_minor,
        })
    }

    fn build_blob(&self, leading: Vec<Descriptor>, extra_minor: u32) -> Result<Vec<u8>> {
        let resolved = self.resolve(leading)?;
        let options = VbmetaOptions {
            algorithm: resolved.algorithm,
            key: resolved.key.as_ref(),
            public_key_metadata: &self.public_key_metadata,
            rollback_index: self.rollback_index,
            flags: self.flags,
            rollback_index_location: self.rollback_index_location,
            release_string: self.release_string.clone(),
            append_to_release_string: self.append_to_release_string.clone(),
            required_libavb_version_minor: resolved
                .required_libavb_version_minor
                .max(extra_minor),
        };
        generate_vbmeta_blob(&resolved.descriptors, &options)
    }
}

// ---------------------------------------------------------------------------
// info_image
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageInfo {
    pub image_size: u64,
    pub footer: Option<Footer>,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
    pub header: VbmetaHeader,
    pub algorithm: String,
    /// True when the image carries its own signature and can be verified without
    /// a top-level vbmeta — what the source tooling calls a "chained" partition.
    pub self_signed: bool,
    pub public_key_sha1: Option<String>,
    pub public_key_sha256: Option<String>,
    pub descriptors: Vec<Descriptor>,
    pub signature: SignatureCheck,
    pub text: String,
}

pub fn info_image(data: &[u8]) -> Result<ImageInfo> {
    let parsed = parse_image(data)?;
    build_info(
        parsed.header,
        parsed.descriptors,
        &parsed.vbmeta_blob,
        parsed.footer,
        parsed.image_size,
        parsed.vbmeta_offset,
    )
}

/// Builds the same report from a vbmeta struct that was sliced out of a partition,
/// so inspecting a multi-hundred-megabyte image only reads a few kilobytes of it.
pub fn info_from_vbmeta(
    vbmeta_blob: &[u8],
    footer: Option<Footer>,
    image_size: u64,
) -> Result<ImageInfo> {
    let parsed = parse_image(vbmeta_blob)?;
    let vbmeta_offset = footer.map_or(0, |value| value.vbmeta_offset);
    let image_size = if image_size == 0 {
        parsed.image_size
    } else {
        image_size
    };
    build_info(
        parsed.header,
        parsed.descriptors,
        &parsed.vbmeta_blob,
        footer,
        image_size,
        vbmeta_offset,
    )
}

fn build_info(
    header: VbmetaHeader,
    descriptors: Vec<Descriptor>,
    vbmeta_blob: &[u8],
    footer: Option<Footer>,
    image_size: u64,
    vbmeta_offset: u64,
) -> Result<ImageInfo> {
    let algorithm = Algorithm::by_type(header.algorithm_type)?;
    let signature = verify_vbmeta_signature(&header, vbmeta_blob)?;

    let aux_offset = VBMETA_HEADER_SIZE as u64 + header.authentication_data_block_size;
    let key_start = (aux_offset + header.public_key_offset) as usize;
    let key_end = key_start + header.public_key_size as usize;
    let public_key = vbmeta_blob
        .get(key_start..key_end)
        .filter(|slice| !slice.is_empty());

    let info = ImageInfo {
        image_size,
        footer,
        vbmeta_offset,
        vbmeta_size: vbmeta_blob.len() as u64,
        algorithm: algorithm.name.to_string(),
        self_signed: algorithm.algorithm_type != 0,
        public_key_sha1: public_key.map(sha1_hex),
        public_key_sha256: public_key.map(|key| hex_encode(&digest(HashKind::Sha256, &[key]))),
        descriptors,
        signature,
        header,
        text: String::new(),
    };
    Ok(ImageInfo {
        text: render_info_text(&info),
        ..info
    })
}

/// Reproduces the `avbtool info_image` report so operators can compare output
/// against the desktop tool line by line.
pub fn render_info_text(info: &ImageInfo) -> String {
    let mut out = String::new();
    if let Some(footer) = &info.footer {
        out.push_str(&format!(
            "Footer version:           {}.{}\n",
            footer.version_major, footer.version_minor
        ));
        out.push_str(&format!("Image size:               {} bytes\n", info.image_size));
        out.push_str(&format!(
            "Original image size:      {} bytes\n",
            footer.original_image_size
        ));
        out.push_str(&format!("VBMeta offset:            {}\n", footer.vbmeta_offset));
        out.push_str(&format!(
            "VBMeta size:              {} bytes\n",
            footer.vbmeta_size
        ));
        out.push_str("--\n");
    }

    let header = &info.header;
    out.push_str(&format!(
        "Minimum libavb version:   {}.{}\n",
        header.required_libavb_version_major, header.required_libavb_version_minor
    ));
    out.push_str(&format!("Header Block:             {VBMETA_HEADER_SIZE} bytes\n"));
    out.push_str(&format!(
        "Authentication Block:     {} bytes\n",
        header.authentication_data_block_size
    ));
    out.push_str(&format!(
        "Auxiliary Block:          {} bytes\n",
        header.auxiliary_data_block_size
    ));
    if let Some(sha1) = &info.public_key_sha1 {
        out.push_str(&format!("Public key (sha1):        {sha1}\n"));
    }
    out.push_str(&format!("Algorithm:                {}\n", info.algorithm));
    out.push_str(&format!("Rollback Index:           {}\n", header.rollback_index));
    out.push_str(&format!("Flags:                    {}\n", header.flags));
    out.push_str(&format!(
        "Rollback Index Location:  {}\n",
        header.rollback_index_location
    ));
    out.push_str(&format!(
        "Release String:           '{}'\n",
        header.release_string
    ));
    out.push_str("Descriptors:\n");

    for descriptor in &info.descriptors {
        match descriptor {
            Descriptor::Hash(desc) => {
                out.push_str("    Hash descriptor:\n");
                out.push_str(&format!("      Image Size:            {} bytes\n", desc.image_size));
                out.push_str(&format!("      Hash Algorithm:        {}\n", desc.hash_algorithm));
                out.push_str(&format!("      Partition Name:        {}\n", desc.partition_name));
                out.push_str(&format!("      Salt:                  {}\n", hex_encode(&desc.salt)));
                out.push_str(&format!("      Digest:                {}\n", hex_encode(&desc.digest)));
                out.push_str(&format!("      Flags:                 {}\n", desc.flags));
            }
            Descriptor::Hashtree(desc) => {
                out.push_str("    Hashtree descriptor:\n");
                out.push_str(&format!("      Version of dm-verity:  {}\n", desc.dm_verity_version));
                out.push_str(&format!("      Image Size:            {} bytes\n", desc.image_size));
                out.push_str(&format!("      Tree Offset:           {}\n", desc.tree_offset));
                out.push_str(&format!("      Tree Size:             {} bytes\n", desc.tree_size));
                out.push_str(&format!("      Data Block Size:       {} bytes\n", desc.data_block_size));
                out.push_str(&format!("      Hash Block Size:       {} bytes\n", desc.hash_block_size));
                out.push_str(&format!("      FEC num roots:         {}\n", desc.fec_num_roots));
                out.push_str(&format!("      FEC offset:            {}\n", desc.fec_offset));
                out.push_str(&format!("      FEC size:              {} bytes\n", desc.fec_size));
                out.push_str(&format!("      Hash Algorithm:        {}\n", desc.hash_algorithm));
                out.push_str(&format!("      Partition Name:        {}\n", desc.partition_name));
                out.push_str(&format!("      Salt:                  {}\n", hex_encode(&desc.salt)));
                out.push_str(&format!("      Root Digest:           {}\n", hex_encode(&desc.root_digest)));
                out.push_str(&format!("      Flags:                 {}\n", desc.flags));
            }
            Descriptor::Chain(desc) => {
                out.push_str("    Chain Partition descriptor:\n");
                out.push_str(&format!("      Partition Name:          {}\n", desc.partition_name));
                out.push_str(&format!(
                    "      Rollback Index Location: {}\n",
                    desc.rollback_index_location
                ));
                out.push_str(&format!("      Public key (sha1):       {}\n", desc.public_key_sha1));
                out.push_str(&format!("      Flags:                   {}\n", desc.flags));
            }
            Descriptor::Prop(desc) => {
                out.push_str(&format!("    Prop: {} -> '{}'\n", desc.key, desc.value));
            }
            Descriptor::KernelCmdline(desc) => {
                out.push_str("    Kernel Cmdline descriptor:\n");
                out.push_str(&format!("      Flags:                 {}\n", desc.flags));
                out.push_str(&format!("      Kernel Cmdline:        '{}'\n", desc.kernel_cmdline));
            }
            Descriptor::Unknown { tag, data } => {
                out.push_str("    Unknown descriptor:\n");
                out.push_str(&format!("      Tag:  {tag}\n"));
                out.push_str(&format!("      Data: {} bytes\n", data.len()));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// erase_footer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ErasePlan {
    /// Number of bytes to keep from the start of the image.
    pub new_size: u64,
    pub removed_bytes: u64,
    pub kept_hashtree: bool,
}

/// Computes the truncation point that removes the AVB footer, optionally keeping the
/// hashtree and FEC data that sit between the payload and the footer.
pub fn plan_erase_footer(data: &[u8], keep_hashtree: bool) -> Result<ErasePlan> {
    let parsed = parse_image(data)?;
    let footer = parsed.footer.ok_or(AvbError::NoFooter)?;
    erase_plan_from_parts(&parsed.descriptors, footer, parsed.image_size, keep_hashtree)
}

/// The same calculation from a vbmeta struct that was sliced out of a large partition.
pub fn erase_plan_from_vbmeta(
    vbmeta_blob: &[u8],
    footer: Footer,
    image_size: u64,
    keep_hashtree: bool,
) -> Result<ErasePlan> {
    let parsed = parse_image(vbmeta_blob)?;
    erase_plan_from_parts(&parsed.descriptors, footer, image_size, keep_hashtree)
}

fn erase_plan_from_parts(
    descriptors: &[Descriptor],
    footer: Footer,
    image_size: u64,
    keep_hashtree: bool,
) -> Result<ErasePlan> {
    let new_size = if keep_hashtree {
        let hashtree = descriptors
            .iter()
            .find_map(|descriptor| match descriptor {
                Descriptor::Hashtree(desc) => Some(desc),
                _ => None,
            })
            .ok_or_else(|| {
                AvbError::Message("请求保留哈希树，但镜像中没有 hashtree 描述符".to_string())
            })?;
        let mut size = hashtree.tree_offset + hashtree.tree_size;
        if hashtree.fec_offset > 0 {
            size = size.max(hashtree.fec_offset + hashtree.fec_size);
        }
        size
    } else {
        footer.original_image_size
    };

    Ok(ErasePlan {
        new_size,
        removed_bytes: image_size.saturating_sub(new_size),
        kept_hashtree: keep_hashtree,
    })
}

// ---------------------------------------------------------------------------
// add_hash_footer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HashFooterRequest {
    pub partition_name: String,
    /// Target partition size. Ignored when `dynamicPartitionSize` is set.
    pub partition_size: u64,
    pub dynamic_partition_size: bool,
    pub hash_algorithm: String,
    /// Payload size after any existing footer has been stripped.
    pub image_size: u64,
    /// Digest of `salt || image`, produced by the streaming hasher.
    pub digest: ByteBuf,
    /// Salt actually used to produce `digest`, as a hex string.
    pub salt: String,
    pub do_not_use_ab: bool,
    pub use_persistent_digest: bool,
    pub block_size: u64,
    /// Kept as a nested object rather than `#[serde(flatten)]`: flattening routes the
    /// whole struct through `deserialize_any`, where serde-wasm-bindgen reports a JS
    /// `undefined` as a present unit value instead of a missing field.
    pub signing: SigningRequest,
}

/// A byte-exact layout for the data that must be appended after the payload.
///
/// The byte blobs are skipped during serialisation: the browser reads them through
/// dedicated `Uint8Array` getters so a multi-kilobyte struct never round-trips as a
/// JavaScript number array.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FooterPlan {
    pub partition_size: u64,
    pub original_image_size: u64,
    /// Zero bytes appended to round the payload up to the block size.
    pub image_padding: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
    /// Zero bytes between the padded vbmeta struct and the final footer block.
    pub dont_care_bytes: u64,
    pub block_size: u64,
    pub max_image_size: u64,
    #[serde(skip)]
    pub vbmeta_blob: Vec<u8>,
    /// The complete trailing block: `block_size - 64` zero bytes then the footer.
    #[serde(skip)]
    pub footer_block: Vec<u8>,
}

fn footer_block(block_size: u64, footer: &Footer) -> Vec<u8> {
    let mut block = vec![0u8; (block_size - FOOTER_SIZE as u64) as usize];
    block.extend_from_slice(&footer.encode());
    block
}

pub fn plan_hash_footer(request: &HashFooterRequest) -> Result<FooterPlan> {
    let block_size = if request.block_size == 0 {
        DEFAULT_BLOCK_SIZE
    } else {
        request.block_size
    };
    let max_metadata_size = MAX_VBMETA_SIZE + MAX_FOOTER_SIZE;

    let partition_size = if request.dynamic_partition_size {
        round_to_multiple(request.image_size + max_metadata_size, block_size)
    } else {
        request.partition_size
    };

    if partition_size < max_metadata_size {
        return Err(AvbError::PartitionTooSmall {
            partition_size,
            minimum: max_metadata_size,
        });
    }
    if partition_size % block_size != 0 {
        return Err(AvbError::PartitionSizeNotAligned {
            partition_size,
            block_size,
        });
    }

    let max_image_size = partition_size - max_metadata_size;
    if request.image_size > max_image_size {
        return Err(AvbError::ImageTooLarge {
            image_size: request.image_size,
            max_image_size,
            partition_size,
        });
    }

    let salt = hex_decode(&request.salt)?;
    let hash_algorithm = if request.hash_algorithm.is_empty() {
        "sha256".to_string()
    } else {
        request.hash_algorithm.to_ascii_lowercase()
    };
    HashKind::from_name(&hash_algorithm)?;

    let mut flags = 0u32;
    if request.do_not_use_ab {
        flags |= FLAGS_DO_NOT_USE_AB;
    }
    let hash_descriptor = Descriptor::Hash(HashDescriptor {
        image_size: request.image_size,
        hash_algorithm,
        partition_name: request.partition_name.clone(),
        salt,
        digest: if request.use_persistent_digest {
            Vec::new()
        } else {
            request.digest.to_vec()
        },
        flags,
    });

    let extra_minor = u32::from(request.use_persistent_digest || request.do_not_use_ab);
    let vbmeta_blob = request.signing.build_blob(vec![hash_descriptor], extra_minor)?;

    let padded_image_size = round_to_multiple(request.image_size, block_size);
    let vbmeta_offset = padded_image_size;
    let padded_vbmeta_size = round_to_multiple(vbmeta_blob.len() as u64, block_size);
    let vbmeta_end = vbmeta_offset + padded_vbmeta_size;

    let dont_care_bytes = partition_size
        .checked_sub(vbmeta_end + block_size)
        .ok_or(AvbError::PartitionTooSmall {
            partition_size,
            minimum: vbmeta_end + block_size,
        })?;

    let footer = Footer {
        version_major: FOOTER_VERSION_MAJOR,
        version_minor: FOOTER_VERSION_MINOR,
        original_image_size: request.image_size,
        vbmeta_offset,
        vbmeta_size: vbmeta_blob.len() as u64,
    };

    Ok(FooterPlan {
        partition_size,
        original_image_size: request.image_size,
        image_padding: padded_image_size - request.image_size,
        vbmeta_offset,
        vbmeta_size: vbmeta_blob.len() as u64,
        dont_care_bytes,
        block_size,
        max_image_size,
        footer_block: footer_block(block_size, &footer),
        vbmeta_blob,
    })
}

/// Materialises a full partition image from a payload and its plan. Used by tests and
/// by the browser only for images small enough to hold in memory twice.
pub fn assemble_hash_footer(payload: &[u8], plan: &FooterPlan, block_size: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(plan.partition_size as usize);
    out.extend_from_slice(payload);
    out.resize(out.len() + plan.image_padding as usize, 0);
    out.extend_from_slice(&plan.vbmeta_blob);
    let padded_vbmeta = round_to_multiple(plan.vbmeta_blob.len() as u64, block_size);
    out.resize(
        plan.vbmeta_offset as usize + padded_vbmeta as usize,
        0,
    );
    out.resize(out.len() + plan.dont_care_bytes as usize, 0);
    out.extend_from_slice(&plan.footer_block);
    out
}

// ---------------------------------------------------------------------------
// add_hashtree_footer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HashtreeFooterRequest {
    pub partition_name: String,
    pub partition_size: u64,
    pub hash_algorithm: String,
    pub salt: String,
    pub block_size: u64,
    pub do_not_use_ab: bool,
    pub check_at_most_once: bool,
    pub use_persistent_root_digest: bool,
    pub no_hashtree: bool,
    pub signing: SigningRequest,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HashtreePlan {
    pub plan: FooterPlan,
    pub tree_offset: u64,
    pub tree_size: u64,
    #[serde(serialize_with = "serialize_hex")]
    pub root_digest: Vec<u8>,
    #[serde(skip)]
    pub hash_tree: Vec<u8>,
}

/// Builds a dm-verity hash tree and the trailing metadata for it. FEC generation is
/// out of scope: upstream avbtool shells out to the external `fec` binary for it.
pub fn plan_hashtree_footer(image: &[u8], request: &HashtreeFooterRequest) -> Result<HashtreePlan> {
    let block_size = if request.block_size == 0 {
        DEFAULT_BLOCK_SIZE
    } else {
        request.block_size
    };
    let hash_algorithm = if request.hash_algorithm.is_empty() {
        "sha256".to_string()
    } else {
        request.hash_algorithm.to_ascii_lowercase()
    };
    let hash = HashKind::from_name(&hash_algorithm)?;
    let salt = hex_decode(&request.salt)?;

    // The payload is rounded up to the block size before the tree is computed.
    let rounded_image_size = round_to_multiple(image.len() as u64, block_size);
    let mut payload = image.to_vec();
    payload.resize(rounded_image_size as usize, 0);

    let digest_size = hash.digest_size() as u64;
    let padding_per_digest = digest_padding(digest_size);
    let (level_offsets, tree_size) =
        calc_hash_level_offsets(rounded_image_size, block_size, digest_size + padding_per_digest);

    let (root_digest, hash_tree) = generate_hash_tree(
        &payload,
        rounded_image_size,
        block_size,
        hash,
        &salt,
        padding_per_digest,
        &level_offsets,
        tree_size,
    );

    let (tree_size, hash_tree) = if request.no_hashtree {
        (0u64, Vec::new())
    } else {
        (tree_size, hash_tree)
    };

    let mut flags = 0u32;
    if request.do_not_use_ab {
        flags |= FLAGS_DO_NOT_USE_AB;
    }
    if request.check_at_most_once {
        flags |= FLAGS_CHECK_AT_MOST_ONCE;
    }

    let tree_offset = rounded_image_size;
    let descriptor = Descriptor::Hashtree(HashtreeDescriptor {
        dm_verity_version: 1,
        image_size: rounded_image_size,
        tree_offset,
        tree_size,
        data_block_size: block_size as u32,
        hash_block_size: block_size as u32,
        fec_num_roots: 0,
        fec_offset: 0,
        fec_size: 0,
        hash_algorithm,
        partition_name: request.partition_name.clone(),
        salt,
        root_digest: if request.use_persistent_root_digest {
            Vec::new()
        } else {
            root_digest.clone()
        },
        flags,
    });

    let extra_minor =
        u32::from(request.use_persistent_root_digest || request.do_not_use_ab);
    let vbmeta_blob = request.signing.build_blob(vec![descriptor], extra_minor)?;

    let padded_tree_size = round_to_multiple(hash_tree.len() as u64, block_size);
    let vbmeta_offset = tree_offset + padded_tree_size;
    let padded_vbmeta_size = round_to_multiple(vbmeta_blob.len() as u64, block_size);

    let partition_size = if request.partition_size > 0 {
        request.partition_size
    } else {
        vbmeta_offset + padded_vbmeta_size + block_size
    };
    if partition_size % block_size != 0 {
        return Err(AvbError::PartitionSizeNotAligned {
            partition_size,
            block_size,
        });
    }

    let occupied = vbmeta_offset + padded_vbmeta_size + block_size;
    let dont_care_bytes = partition_size
        .checked_sub(occupied)
        .ok_or(AvbError::PartitionTooSmall {
            partition_size,
            minimum: occupied,
        })?;

    let footer = Footer {
        version_major: FOOTER_VERSION_MAJOR,
        version_minor: FOOTER_VERSION_MINOR,
        original_image_size: image.len() as u64,
        vbmeta_offset,
        vbmeta_size: vbmeta_blob.len() as u64,
    };

    Ok(HashtreePlan {
        plan: FooterPlan {
            partition_size,
            original_image_size: image.len() as u64,
            image_padding: rounded_image_size - image.len() as u64,
            vbmeta_offset,
            vbmeta_size: vbmeta_blob.len() as u64,
            dont_care_bytes,
            block_size,
            max_image_size: partition_size,
            footer_block: footer_block(block_size, &footer),
            vbmeta_blob,
        },
        tree_offset,
        tree_size,
        root_digest,
        hash_tree,
    })
}

/// Materialises a full hashtree partition. Used by tests and by callers that already
/// hold the payload in memory.
pub fn assemble_hashtree_footer(
    payload: &[u8],
    plan: &HashtreePlan,
    block_size: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(plan.plan.partition_size as usize);
    out.extend_from_slice(payload);
    out.resize(plan.tree_offset as usize, 0);
    out.extend_from_slice(&plan.hash_tree);
    out.resize(plan.plan.vbmeta_offset as usize, 0);
    out.extend_from_slice(&plan.plan.vbmeta_blob);
    out.resize(
        (plan.plan.vbmeta_offset
            + round_to_multiple(plan.plan.vbmeta_blob.len() as u64, block_size))
            as usize,
        0,
    );
    out.resize(out.len() + plan.plan.dont_care_bytes as usize, 0);
    out.extend_from_slice(&plan.plan.footer_block);
    out
}

// ---------------------------------------------------------------------------
// make_vbmeta_image
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct MakeVbmetaRequest {
    pub padding_size: u64,
    pub signing: SigningRequest,
}

pub fn make_vbmeta_image(request: &MakeVbmetaRequest) -> Result<Vec<u8>> {
    let mut blob = request.signing.build_blob(Vec::new(), 0)?;
    if request.padding_size > 0 {
        let padded = round_to_multiple(blob.len() as u64, request.padding_size);
        blob.resize(padded as usize, 0);
    }
    Ok(blob)
}

// ---------------------------------------------------------------------------
// verify_image
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionCheck {
    pub partition_name: String,
    pub kind: String,
    pub expected: String,
    pub actual: String,
    pub matched: bool,
}

/// Recomputes the digest for one hash descriptor against the payload it covers.
pub fn verify_hash_descriptor(descriptor: &HashDescriptor, payload: &[u8]) -> Result<PartitionCheck> {
    let hash = HashKind::from_name(&descriptor.hash_algorithm)?;
    let size = descriptor.image_size as usize;
    if payload.len() < size {
        return Err(AvbError::TooShort {
            expected: size,
            actual: payload.len(),
        });
    }
    let actual = digest(hash, &[&descriptor.salt, &payload[..size]]);
    Ok(PartitionCheck {
        partition_name: descriptor.partition_name.clone(),
        kind: "hash".to_string(),
        expected: hex_encode(&descriptor.digest),
        actual: hex_encode(&actual),
        matched: actual == descriptor.digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vbmeta::SignatureCheck;

    const TEST_KEY_2048: &str = include_str!("../../keys/testkey_rsa2048.pem");
    const BLOCK: u64 = DEFAULT_BLOCK_SIZE;

    fn signing(algorithm: &str) -> SigningRequest {
        SigningRequest {
            algorithm: algorithm.to_string(),
            key: if algorithm == "NONE" {
                ByteBuf::new()
            } else {
                ByteBuf::from(TEST_KEY_2048.as_bytes())
            },
            ..Default::default()
        }
    }

    fn hash_request(payload: &[u8], salt: &[u8], algorithm: &str) -> HashFooterRequest {
        HashFooterRequest {
            partition_name: "boot".to_string(),
            partition_size: 8 * 1024 * 1024,
            hash_algorithm: "sha256".to_string(),
            image_size: payload.len() as u64,
            digest: ByteBuf::from(digest(HashKind::Sha256, &[salt, payload])),
            salt: hex_encode(salt),
            block_size: BLOCK,
            signing: signing(algorithm),
            ..Default::default()
        }
    }

    #[test]
    fn hash_footer_produces_a_partition_sized_image() {
        let payload = vec![0x42u8; 100_000];
        let salt = [0x0eu8; 32];
        let plan = plan_hash_footer(&hash_request(&payload, &salt, "SHA256_RSA2048")).unwrap();

        assert_eq!(plan.partition_size, 8 * 1024 * 1024);
        assert_eq!(plan.original_image_size, 100_000);
        assert_eq!(plan.image_padding, round_to_multiple(100_000, BLOCK) - 100_000);
        assert_eq!(plan.vbmeta_offset, round_to_multiple(100_000, BLOCK));
        assert_eq!(plan.footer_block.len(), BLOCK as usize);

        let image = assemble_hash_footer(&payload, &plan, BLOCK);
        assert_eq!(image.len() as u64, plan.partition_size);
        assert_eq!(&image[..payload.len()], payload.as_slice());
        assert_eq!(&image[image.len() - FOOTER_SIZE..image.len() - FOOTER_SIZE + 4], b"AVBf");
    }

    #[test]
    fn hash_footer_round_trips_through_info_image() {
        let payload = vec![0x7fu8; 40_000];
        let salt = [0xa1u8; 32];
        let plan = plan_hash_footer(&hash_request(&payload, &salt, "SHA256_RSA2048")).unwrap();
        let image = assemble_hash_footer(&payload, &plan, BLOCK);

        let info = info_image(&image).unwrap();
        assert_eq!(info.signature, SignatureCheck::Valid);
        assert_eq!(info.algorithm, "SHA256_RSA2048");
        assert!(info.self_signed);

        let footer = info.footer.unwrap();
        assert_eq!(footer.original_image_size, 40_000);
        assert_eq!(footer.vbmeta_offset, plan.vbmeta_offset);

        let Descriptor::Hash(descriptor) = &info.descriptors[0] else {
            panic!("第一个描述符应当是 hash descriptor");
        };
        assert_eq!(descriptor.partition_name, "boot");
        assert_eq!(descriptor.image_size, 40_000);
        assert_eq!(descriptor.salt, salt.to_vec());

        let check = verify_hash_descriptor(descriptor, &payload).unwrap();
        assert!(check.matched, "重算摘要必须与描述符一致");
    }

    #[test]
    fn unsigned_hash_footer_is_accepted() {
        let payload = vec![0x01u8; 8192];
        let salt = [0x00u8; 32];
        let plan = plan_hash_footer(&hash_request(&payload, &salt, "NONE")).unwrap();
        let image = assemble_hash_footer(&payload, &plan, BLOCK);
        let info = info_image(&image).unwrap();
        assert_eq!(info.algorithm, "NONE");
        assert_eq!(info.signature, SignatureCheck::Unsigned);
        assert!(!info.self_signed);
    }

    #[test]
    fn erase_footer_recovers_the_original_payload() {
        let payload = vec![0x33u8; 12_345];
        let salt = [0x5cu8; 32];
        let plan = plan_hash_footer(&hash_request(&payload, &salt, "SHA256_RSA2048")).unwrap();
        let image = assemble_hash_footer(&payload, &plan, BLOCK);

        let erase = plan_erase_footer(&image, false).unwrap();
        assert_eq!(erase.new_size, 12_345);
        assert_eq!(&image[..erase.new_size as usize], payload.as_slice());
    }

    #[test]
    fn erase_footer_requires_a_footer() {
        let request = MakeVbmetaRequest {
            signing: signing("NONE"),
            ..Default::default()
        };
        let vbmeta = make_vbmeta_image(&request).unwrap();
        assert!(matches!(
            plan_erase_footer(&vbmeta, false),
            Err(AvbError::NoFooter)
        ));
    }

    #[test]
    fn partition_too_small_is_rejected_before_signing() {
        let payload = vec![0u8; 1024];
        let mut request = hash_request(&payload, &[0u8; 32], "SHA256_RSA2048");
        request.partition_size = 4096;
        assert!(matches!(
            plan_hash_footer(&request),
            Err(AvbError::PartitionTooSmall { .. })
        ));
    }

    #[test]
    fn misaligned_partition_size_is_rejected() {
        let payload = vec![0u8; 1024];
        let mut request = hash_request(&payload, &[0u8; 32], "SHA256_RSA2048");
        request.partition_size = 8 * 1024 * 1024 + 1;
        assert!(matches!(
            plan_hash_footer(&request),
            Err(AvbError::PartitionSizeNotAligned { .. })
        ));
    }

    #[test]
    fn oversized_payload_is_rejected() {
        let payload = vec![0u8; 1024];
        let mut request = hash_request(&payload, &[0u8; 32], "SHA256_RSA2048");
        request.partition_size = 1024 * 1024;
        request.image_size = 1024 * 1024;
        assert!(matches!(
            plan_hash_footer(&request),
            Err(AvbError::ImageTooLarge { .. })
        ));
    }

    #[test]
    fn dynamic_partition_size_grows_to_fit_metadata() {
        let payload = vec![0u8; 100_000];
        let mut request = hash_request(&payload, &[0u8; 32], "SHA256_RSA2048");
        request.partition_size = 0;
        request.dynamic_partition_size = true;
        let plan = plan_hash_footer(&request).unwrap();
        assert_eq!(
            plan.partition_size,
            round_to_multiple(100_000 + 64 * 1024 + 4096, BLOCK)
        );
        assert_eq!(
            assemble_hash_footer(&payload, &plan, BLOCK).len() as u64,
            plan.partition_size
        );
    }

    #[test]
    fn vbmeta_image_carries_descriptors_from_a_signed_partition() {
        let payload = vec![0x9bu8; 20_000];
        let salt = [0x77u8; 32];
        let boot_plan =
            plan_hash_footer(&hash_request(&payload, &salt, "SHA256_RSA2048")).unwrap();

        let request = MakeVbmetaRequest {
            padding_size: 4096,
            signing: SigningRequest {
                include_descriptors_from: vec![ByteBuf::from(boot_plan.vbmeta_blob.clone())],
                rollback_index: 5,
                ..signing("SHA256_RSA2048")
            },
        };
        let vbmeta = make_vbmeta_image(&request).unwrap();
        assert_eq!(vbmeta.len() % 4096, 0);

        let info = info_image(&vbmeta).unwrap();
        assert!(info.footer.is_none());
        assert_eq!(info.signature, SignatureCheck::Valid);
        assert_eq!(info.header.rollback_index, 5);
        assert_eq!(info.descriptors.len(), 1);
        let Descriptor::Hash(descriptor) = &info.descriptors[0] else {
            panic!("应当继承 boot 的 hash descriptor");
        };
        assert_eq!(descriptor.partition_name, "boot");
        assert_eq!(descriptor.digest, digest(HashKind::Sha256, &[&salt, &payload]));
    }

    #[test]
    fn chain_partition_descriptor_is_emitted_with_its_key_digest() {
        let key = RsaKey::parse(TEST_KEY_2048.as_bytes()).unwrap();
        let public_key = key.encode_public_key_blob().unwrap();
        let request = MakeVbmetaRequest {
            padding_size: 0,
            signing: SigningRequest {
                chain_partitions: vec![ChainPartitionSpec {
                    partition_name: "vbmeta_system".to_string(),
                    rollback_index_location: 1,
                    public_key: ByteBuf::from(public_key.clone()),
                    do_not_use_ab: false,
                }],
                ..signing("SHA256_RSA2048")
            },
        };
        let vbmeta = make_vbmeta_image(&request).unwrap();
        let info = info_image(&vbmeta).unwrap();

        let Descriptor::Chain(descriptor) = &info.descriptors[0] else {
            panic!("应当生成 chain partition descriptor");
        };
        assert_eq!(descriptor.partition_name, "vbmeta_system");
        assert_eq!(descriptor.rollback_index_location, 1);
        assert_eq!(descriptor.public_key_sha1, sha1_hex(&public_key));
        assert_eq!(info.signature, SignatureCheck::Valid);
    }

    #[test]
    fn duplicate_rollback_locations_are_rejected() {
        let request = MakeVbmetaRequest {
            padding_size: 0,
            signing: SigningRequest {
                chain_partitions: vec![
                    ChainPartitionSpec {
                        partition_name: "a".to_string(),
                        rollback_index_location: 1,
                        public_key: ByteBuf::from(vec![0u8; 8]),
                        do_not_use_ab: false,
                    },
                    ChainPartitionSpec {
                        partition_name: "b".to_string(),
                        rollback_index_location: 1,
                        public_key: ByteBuf::from(vec![0u8; 8]),
                        do_not_use_ab: false,
                    },
                ],
                ..signing("NONE")
            },
        };
        assert!(matches!(
            make_vbmeta_image(&request),
            Err(AvbError::DuplicateRollbackLocation(1))
        ));
    }

    #[test]
    fn hashtree_footer_round_trips() {
        let image = vec![0x5au8; 64 * 1024];
        let request = HashtreeFooterRequest {
            partition_name: "system".to_string(),
            partition_size: 4 * 1024 * 1024,
            hash_algorithm: "sha256".to_string(),
            salt: hex_encode(&[0x3cu8; 32]),
            block_size: BLOCK,
            signing: signing("SHA256_RSA2048"),
            ..Default::default()
        };
        let plan = plan_hashtree_footer(&image, &request).unwrap();
        assert_eq!(plan.tree_offset, 64 * 1024);
        assert!(plan.tree_size > 0);
        assert_eq!(plan.root_digest.len(), 32);

        let mut assembled = image.clone();
        assembled.extend_from_slice(&plan.hash_tree);
        assembled.resize(
            (plan.tree_offset + round_to_multiple(plan.hash_tree.len() as u64, BLOCK)) as usize,
            0,
        );
        assembled.extend_from_slice(&plan.plan.vbmeta_blob);
        assembled.resize(
            (plan.plan.vbmeta_offset
                + round_to_multiple(plan.plan.vbmeta_blob.len() as u64, BLOCK)) as usize,
            0,
        );
        assembled.resize(assembled.len() + plan.plan.dont_care_bytes as usize, 0);
        assembled.extend_from_slice(&plan.plan.footer_block);
        assert_eq!(assembled.len() as u64, plan.plan.partition_size);

        let info = info_image(&assembled).unwrap();
        assert_eq!(info.signature, SignatureCheck::Valid);
        let Descriptor::Hashtree(descriptor) = &info.descriptors[0] else {
            panic!("应当生成 hashtree descriptor");
        };
        assert_eq!(descriptor.partition_name, "system");
        assert_eq!(descriptor.root_digest, plan.root_digest);
        assert_eq!(descriptor.tree_offset, 64 * 1024);
    }

    #[test]
    fn info_text_matches_avbtool_field_labels() {
        let payload = vec![0u8; 4096];
        let plan =
            plan_hash_footer(&hash_request(&payload, &[0u8; 32], "SHA256_RSA2048")).unwrap();
        let image = assemble_hash_footer(&payload, &plan, BLOCK);
        let text = info_image(&image).unwrap().text;

        assert!(text.contains("Footer version:           1.0"));
        assert!(text.contains("Algorithm:                SHA256_RSA2048"));
        assert!(text.contains("Release String:           'avbtool 1.3.0'"));
        assert!(text.contains("    Hash descriptor:"));
        assert!(text.contains("      Partition Name:        boot"));
    }

    #[test]
    fn wrong_key_size_is_rejected_before_any_work() {
        let payload = vec![0u8; 4096];
        let mut request = hash_request(&payload, &[0u8; 32], "SHA256_RSA4096");
        request.signing.key = ByteBuf::from(TEST_KEY_2048.as_bytes());
        assert!(matches!(
            plan_hash_footer(&request),
            Err(AvbError::KeySizeMismatch { .. })
        ));
    }
}

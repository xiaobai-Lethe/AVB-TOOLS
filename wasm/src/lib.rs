/**
 * 2026-08-28 07:05
 * 实现 AVB 核心的 wasm-bindgen 导出层
 * by white 2026
 *
 * 边界约定：大镜像永远不整份进入 WASM 线性内存。浏览器用 WasmImageDigest 分片喂入
 * 计算摘要，再用 planHashFooter 得到尾部字节与布局，最后在 JS 侧用 Blob 拼装。
 */
pub mod algorithm;
pub mod der;
pub mod descriptor;
pub mod error;
pub mod hashtree;
pub mod ops;
pub mod rsa;
pub mod util;
pub mod vbmeta;

use serde::Serialize;
use wasm_bindgen::prelude::*;

use algorithm::{ALGORITHMS, HashKind};
use descriptor::{Descriptor, sha1_hex};
use error::AvbError;
use ops::{HashFooterRequest, HashtreeFooterRequest, MakeVbmetaRequest};
use rsa::RsaKey;
use util::hex_encode;
use vbmeta::{DEFAULT_BLOCK_SIZE, FOOTER_SIZE, Footer};

fn js_error(error: AvbError) -> JsValue {
    JsValue::from_str(&error.to_string())
}

/// `None` must cross the boundary as `null`, not `undefined`, so the TypeScript types
/// that declare `T | null` stay honest.
fn to_js<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    let serializer = serde_wasm_bindgen::Serializer::new().serialize_missing_as_null(true);
    value
        .serialize(&serializer)
        .map_err(|error| JsValue::from_str(&error.to_string()))
}

fn from_js<T: serde::de::DeserializeOwned>(value: JsValue) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value)
        .map_err(|error| JsValue::from_str(&format!("请求参数无效：{error}")))
}

#[wasm_bindgen(js_name = avbCoreVersion)]
pub fn avb_core_version() -> String {
    format!(
        "avb-wasm {} / {}",
        env!("CARGO_PKG_VERSION"),
        vbmeta::release_string()
    )
}

#[wasm_bindgen(js_name = defaultBlockSize)]
pub fn default_block_size() -> u32 {
    DEFAULT_BLOCK_SIZE as u32
}

#[wasm_bindgen(js_name = footerSize)]
pub fn footer_size() -> u32 {
    FOOTER_SIZE as u32
}

#[wasm_bindgen(js_name = maxMetadataSize)]
pub fn max_metadata_size() -> u32 {
    (vbmeta::MAX_VBMETA_SIZE + vbmeta::MAX_FOOTER_SIZE) as u32
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AlgorithmInfo {
    name: &'static str,
    algorithm_type: u32,
    hash: &'static str,
    key_bits: u32,
    signature_bytes: u32,
    public_key_bytes: u32,
}

/// The signing algorithms this build understands, for populating UI selectors.
#[wasm_bindgen(js_name = listAlgorithms)]
pub fn list_algorithms() -> Result<JsValue, JsValue> {
    let list: Vec<AlgorithmInfo> = ALGORITHMS
        .iter()
        .map(|algorithm| AlgorithmInfo {
            name: algorithm.name,
            algorithm_type: algorithm.algorithm_type,
            hash: algorithm.hash.name(),
            key_bits: algorithm.key_num_bits(),
            signature_bytes: algorithm.signature_num_bytes as u32,
            public_key_bytes: algorithm.public_key_num_bytes as u32,
        })
        .collect();
    to_js(&list)
}

/// Parses the trailing 64 bytes of a partition. Returns `null` when the bytes are not
/// an AVB footer, which is the normal answer for an unsigned image.
#[wasm_bindgen(js_name = readFooter)]
pub fn read_footer(tail: &[u8]) -> Result<JsValue, JsValue> {
    if tail.len() < FOOTER_SIZE {
        return Ok(JsValue::NULL);
    }
    match Footer::parse(&tail[tail.len() - FOOTER_SIZE..]) {
        Ok(footer) => to_js(&footer),
        Err(_) => Ok(JsValue::NULL),
    }
}

/// Full `info_image` for a vbmeta struct or a small image that already carries one.
#[wasm_bindgen(js_name = inspectImage)]
pub fn inspect_image(data: &[u8]) -> Result<JsValue, JsValue> {
    to_js(&ops::info_image(data).map_err(js_error)?)
}

/// `info_image` for a vbmeta struct that was sliced out of a large partition. Pass the
/// partition's trailing 64 bytes as `footer_tail`, or an empty slice when there is no
/// footer, so the report can quote the real offsets and original image size.
#[wasm_bindgen(js_name = inspectVbmeta)]
pub fn inspect_vbmeta(
    vbmeta_blob: &[u8],
    footer_tail: &[u8],
    image_size: f64,
) -> Result<JsValue, JsValue> {
    let footer = if footer_tail.len() >= FOOTER_SIZE {
        Footer::parse(&footer_tail[footer_tail.len() - FOOTER_SIZE..]).ok()
    } else {
        None
    };
    to_js(
        &ops::info_from_vbmeta(vbmeta_blob, footer, image_size.max(0.0) as u64)
            .map_err(js_error)?,
    )
}

#[wasm_bindgen(js_name = planEraseFooter)]
pub fn plan_erase_footer(data: &[u8], keep_hashtree: bool) -> Result<JsValue, JsValue> {
    to_js(&ops::plan_erase_footer(data, keep_hashtree).map_err(js_error)?)
}

/// `erase_footer` for a large partition: pass only its vbmeta struct and trailing
/// 64 bytes, and the caller truncates the original file to the returned size.
#[wasm_bindgen(js_name = planEraseFooterFromVbmeta)]
pub fn plan_erase_footer_from_vbmeta(
    vbmeta_blob: &[u8],
    footer_tail: &[u8],
    image_size: f64,
    keep_hashtree: bool,
) -> Result<JsValue, JsValue> {
    if footer_tail.len() < FOOTER_SIZE {
        return Err(js_error(AvbError::NoFooter));
    }
    let footer =
        Footer::parse(&footer_tail[footer_tail.len() - FOOTER_SIZE..]).map_err(js_error)?;
    to_js(
        &ops::erase_plan_from_vbmeta(
            vbmeta_blob,
            footer,
            image_size.max(0.0) as u64,
            keep_hashtree,
        )
        .map_err(js_error)?,
    )
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyInfo {
    key_bits: u32,
    has_private_parts: bool,
    public_key_bytes: u32,
    public_key_sha1: String,
    public_key_sha256: String,
    /// Signing algorithms this key can be used with.
    algorithms: Vec<&'static str>,
}

/// Describes a PEM or DER key without exposing any private material to JavaScript.
#[wasm_bindgen(js_name = describeKey)]
pub fn describe_key(key: &[u8]) -> Result<JsValue, JsValue> {
    let parsed = RsaKey::parse(key).map_err(js_error)?;
    let blob = parsed.encode_public_key_blob().map_err(js_error)?;
    let key_bits = parsed.num_bits();
    to_js(&KeyInfo {
        key_bits,
        has_private_parts: parsed.has_private_parts(),
        public_key_bytes: blob.len() as u32,
        public_key_sha1: sha1_hex(&blob),
        public_key_sha256: hex_encode(&algorithm::digest(HashKind::Sha256, &[&blob])),
        algorithms: ALGORITHMS
            .iter()
            .filter(|algorithm| algorithm.key_num_bits() == key_bits)
            .map(|algorithm| algorithm.name)
            .collect(),
    })
}

/// `avbtool extract_public_key`: the `AvbRSAPublicKeyHeader` blob for a key file.
#[wasm_bindgen(js_name = extractPublicKey)]
pub fn extract_public_key(key: &[u8]) -> Result<Vec<u8>, JsValue> {
    RsaKey::parse(key)
        .and_then(|parsed| parsed.encode_public_key_blob())
        .map_err(js_error)
}

/// `avbtool make_vbmeta_image`.
#[wasm_bindgen(js_name = makeVbmetaImage)]
pub fn make_vbmeta_image(request: JsValue) -> Result<Vec<u8>, JsValue> {
    let request: MakeVbmetaRequest = from_js(request)?;
    ops::make_vbmeta_image(&request).map_err(js_error)
}

/// The trailing bytes and layout produced by `add_hash_footer`.
#[wasm_bindgen]
pub struct HashFooterPlan {
    inner: ops::FooterPlan,
}

#[wasm_bindgen]
impl HashFooterPlan {
    /// Numeric layout: partition size, offsets and padding runs.
    #[wasm_bindgen(js_name = layout)]
    pub fn layout(&self) -> Result<JsValue, JsValue> {
        to_js(&self.inner)
    }

    /// The signed vbmeta struct, also usable as `includeDescriptorsFrom` input.
    #[wasm_bindgen(js_name = vbmetaBlob)]
    pub fn vbmeta_blob(&self) -> Vec<u8> {
        self.inner.vbmeta_blob.clone()
    }

    /// The final `block_size` bytes of the partition, ending in the 64-byte footer.
    #[wasm_bindgen(js_name = footerBlock)]
    pub fn footer_block(&self) -> Vec<u8> {
        self.inner.footer_block.clone()
    }
}

/// `avbtool add_hash_footer`, split so the payload never enters WASM memory.
#[wasm_bindgen(js_name = planHashFooter)]
pub fn plan_hash_footer(request: JsValue) -> Result<HashFooterPlan, JsValue> {
    let request: HashFooterRequest = from_js(request)?;
    Ok(HashFooterPlan {
        inner: ops::plan_hash_footer(&request).map_err(js_error)?,
    })
}

/// The trailing bytes and layout produced by `add_hashtree_footer`.
#[wasm_bindgen]
pub struct HashtreeFooterPlan {
    inner: ops::HashtreePlan,
}

#[wasm_bindgen]
impl HashtreeFooterPlan {
    #[wasm_bindgen(js_name = layout)]
    pub fn layout(&self) -> Result<JsValue, JsValue> {
        to_js(&self.inner)
    }

    #[wasm_bindgen(js_name = hashTree)]
    pub fn hash_tree(&self) -> Vec<u8> {
        self.inner.hash_tree.clone()
    }

    #[wasm_bindgen(js_name = rootDigest)]
    pub fn root_digest(&self) -> Vec<u8> {
        self.inner.root_digest.clone()
    }

    #[wasm_bindgen(js_name = vbmetaBlob)]
    pub fn vbmeta_blob(&self) -> Vec<u8> {
        self.inner.plan.vbmeta_blob.clone()
    }

    #[wasm_bindgen(js_name = footerBlock)]
    pub fn footer_block(&self) -> Vec<u8> {
        self.inner.plan.footer_block.clone()
    }
}

/// `avbtool add_hashtree_footer` without FEC. Unlike the hash footer path this needs
/// the whole payload, because the Merkle tree is built over every block.
#[wasm_bindgen(js_name = planHashtreeFooter)]
pub fn plan_hashtree_footer(
    image: &[u8],
    request: JsValue,
) -> Result<HashtreeFooterPlan, JsValue> {
    let request: HashtreeFooterRequest = from_js(request)?;
    Ok(HashtreeFooterPlan {
        inner: ops::plan_hashtree_footer(image, &request).map_err(js_error)?,
    })
}

enum DigestState {
    Sha1(Box<sha1::Sha1>),
    Sha256(Box<sha2::Sha256>),
    Sha512(Box<sha2::Sha512>),
}

/// A salt-prefixed streaming hasher, so a multi-hundred-megabyte partition can be
/// digested chunk by chunk straight from a `File`.
#[wasm_bindgen]
pub struct WasmImageDigest {
    state: DigestState,
    bytes_hashed: f64,
}

#[wasm_bindgen]
impl WasmImageDigest {
    #[wasm_bindgen(constructor)]
    pub fn new(hash_algorithm: &str, salt: &[u8]) -> Result<WasmImageDigest, JsValue> {
        use sha2::Digest as _;
        let kind = HashKind::from_name(hash_algorithm).map_err(js_error)?;
        let mut hasher = WasmImageDigest {
            state: match kind {
                HashKind::Sha1 => DigestState::Sha1(Box::new(sha1::Sha1::new())),
                HashKind::Sha256 => DigestState::Sha256(Box::new(sha2::Sha256::new())),
                HashKind::Sha512 => DigestState::Sha512(Box::new(sha2::Sha512::new())),
                HashKind::None => {
                    return Err(JsValue::from_str("哈希算法不能为空"));
                }
            },
            bytes_hashed: 0.0,
        };
        // AVB always hashes the salt first, then the payload.
        hasher.absorb(salt);
        hasher.bytes_hashed = 0.0;
        Ok(hasher)
    }

    fn absorb(&mut self, chunk: &[u8]) {
        use sha2::Digest as _;
        match &mut self.state {
            DigestState::Sha1(hasher) => hasher.update(chunk),
            DigestState::Sha256(hasher) => hasher.update(chunk),
            DigestState::Sha512(hasher) => hasher.update(chunk),
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        self.absorb(chunk);
        self.bytes_hashed += chunk.len() as f64;
    }

    #[wasm_bindgen(js_name = bytesHashed)]
    pub fn bytes_hashed(&self) -> f64 {
        self.bytes_hashed
    }

    /// Consumes the hasher and returns the digest.
    pub fn finalize(self) -> Vec<u8> {
        use sha2::Digest as _;
        match self.state {
            DigestState::Sha1(hasher) => hasher.finalize().to_vec(),
            DigestState::Sha256(hasher) => hasher.finalize().to_vec(),
            DigestState::Sha512(hasher) => hasher.finalize().to_vec(),
        }
    }
}

/// Compares a freshly computed digest against the one recorded in a hash descriptor.
#[wasm_bindgen(js_name = compareHashDescriptor)]
pub fn compare_hash_descriptor(
    vbmeta_blob: &[u8],
    partition_name: &str,
    computed_digest: &[u8],
) -> Result<JsValue, JsValue> {
    let parsed = vbmeta::parse_image(vbmeta_blob).map_err(js_error)?;
    let descriptor = parsed
        .descriptors
        .iter()
        .find_map(|descriptor| match descriptor {
            Descriptor::Hash(hash) if hash.partition_name == partition_name => Some(hash),
            _ => None,
        })
        .ok_or_else(|| {
            JsValue::from_str(&format!("vbmeta 中没有分区 {partition_name} 的 hash 描述符"))
        })?;

    to_js(&ops::PartitionCheck {
        partition_name: descriptor.partition_name.clone(),
        kind: "hash".to_string(),
        expected: hex_encode(&descriptor.digest),
        actual: hex_encode(computed_digest),
        matched: computed_digest == descriptor.digest.as_slice(),
    })
}

/// In-memory `add_hash_footer` for images small enough to hold twice. The browser
/// uses the plan + Blob path instead; this exists for tests and tiny payloads.
#[wasm_bindgen(js_name = assembleHashFooter)]
pub fn assemble_hash_footer(payload: &[u8], request: JsValue) -> Result<Vec<u8>, JsValue> {
    let request: HashFooterRequest = from_js(request)?;
    let block_size = if request.block_size == 0 {
        DEFAULT_BLOCK_SIZE
    } else {
        request.block_size
    };
    let plan = ops::plan_hash_footer(&request).map_err(js_error)?;
    Ok(ops::assemble_hash_footer(payload, &plan, block_size))
}

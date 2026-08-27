/**
 * 2026-08-28 06:52
 * 实现与真实 avbtool.py 输出的逐字节对拍测试
 * by white 2026
 *
 * 基准文件由 testdata/generate_parity_fixtures.py 使用 avb签名工具 附带的
 * avbtool.py 与 openssl 生成。任何一个字段偏移、填充或签名细节出错，
 * 这里都会立刻暴露。
 */
use avb_wasm::algorithm::{HashKind, digest};
use avb_wasm::descriptor::Descriptor;
use avb_wasm::ops::{
    HashFooterRequest, HashtreeFooterRequest, MakeVbmetaRequest, PropSpec, SigningRequest,
    assemble_hash_footer, assemble_hashtree_footer, info_image, plan_hash_footer,
    plan_hashtree_footer, make_vbmeta_image,
};
use avb_wasm::rsa::RsaKey;
use avb_wasm::util::hex_encode;
use avb_wasm::vbmeta::{DEFAULT_BLOCK_SIZE, SignatureCheck};
use serde_bytes::ByteBuf;

const KEY_2048: &str = include_str!("../../keys/testkey_rsa2048.pem");
const KEY_4096: &str = include_str!("../../keys/testkey_rsa4096.pem");

const SALT_HEX: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
const IMAGE_SIZE: usize = 40960;
const PARTITION_SIZE: u64 = 262_144;
const HASHTREE_IMAGE_SIZE: usize = 65536;
const HASHTREE_PARTITION_SIZE: u64 = 524_288;
const BLOCK: u64 = DEFAULT_BLOCK_SIZE;

/// Must stay identical to `deterministic_image` in the fixture generator.
fn deterministic_image(size: usize) -> Vec<u8> {
    (0..size).map(|index| (index % 256) as u8).collect()
}

fn salt_bytes() -> Vec<u8> {
    avb_wasm::util::hex_decode(SALT_HEX).unwrap()
}

fn key_pem(bits: u32) -> &'static str {
    match bits {
        2048 => KEY_2048,
        4096 => KEY_4096,
        _ => unreachable!(),
    }
}

fn golden(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    std::fs::read(&path)
        .unwrap_or_else(|error| panic!("缺少基准文件 {}: {error}", path.display()))
}

fn golden_text(name: &str) -> String {
    String::from_utf8(golden(name)).unwrap().trim().to_string()
}

fn signing_for(bits: u32) -> SigningRequest {
    SigningRequest {
        algorithm: format!("SHA256_RSA{bits}"),
        key: ByteBuf::from(key_pem(bits).as_bytes()),
        ..Default::default()
    }
}

fn hash_footer_request(bits: u32, payload: &[u8]) -> HashFooterRequest {
    HashFooterRequest {
        partition_name: "boot".to_string(),
        partition_size: PARTITION_SIZE,
        hash_algorithm: "sha256".to_string(),
        image_size: payload.len() as u64,
        digest: ByteBuf::from(digest(HashKind::Sha256, &[&salt_bytes(), payload])),
        salt: SALT_HEX.to_string(),
        block_size: BLOCK,
        signing: SigningRequest {
            rollback_index: 3,
            props: vec![PropSpec {
                key: "com.android.build.boot.os_version".to_string(),
                value: "14".to_string(),
            }],
            ..signing_for(bits)
        },
        ..Default::default()
    }
}

#[test]
fn extract_public_key_matches_avbtool() {
    for bits in [2048u32, 4096] {
        let key = RsaKey::parse(key_pem(bits).as_bytes()).unwrap();
        let blob = key.encode_public_key_blob().unwrap();
        assert_eq!(
            blob,
            golden(&format!("pubkey_rsa{bits}.bin")),
            "RSA{bits} 公钥 blob 与 avbtool extract_public_key 不一致"
        );
    }
}

#[test]
fn add_hash_footer_matches_avbtool_byte_for_byte() {
    let payload = deterministic_image(IMAGE_SIZE);

    for bits in [2048u32, 4096] {
        let plan = plan_hash_footer(&hash_footer_request(bits, &payload)).unwrap();

        assert_eq!(
            plan.vbmeta_blob,
            golden(&format!("hash_footer_rsa{bits}.vbmeta")),
            "RSA{bits} vbmeta 结构与 avbtool 不一致"
        );
        assert_eq!(
            plan.footer_block[plan.footer_block.len() - 64..].to_vec(),
            golden(&format!("hash_footer_rsa{bits}.footer")),
            "RSA{bits} footer 与 avbtool 不一致"
        );

        let image = assemble_hash_footer(&payload, &plan, BLOCK);
        assert_eq!(image.len() as u64, PARTITION_SIZE);
        assert_eq!(
            hex_encode(&digest(HashKind::Sha256, &[&image])),
            golden_text(&format!("hash_footer_rsa{bits}.sha256")),
            "RSA{bits} 完整分区镜像与 avbtool 不一致"
        );

        let info = info_image(&image).unwrap();
        assert_eq!(info.signature, SignatureCheck::Valid);
        assert_eq!(info.algorithm, format!("SHA256_RSA{bits}"));
        assert_eq!(info.header.rollback_index, 3);
    }
}

#[test]
fn make_vbmeta_image_matches_avbtool_byte_for_byte() {
    let payload = deterministic_image(IMAGE_SIZE);

    for bits in [2048u32, 4096] {
        let boot = plan_hash_footer(&hash_footer_request(bits, &payload)).unwrap();
        let request = MakeVbmetaRequest {
            padding_size: 4096,
            signing: SigningRequest {
                rollback_index: 5,
                include_descriptors_from: vec![ByteBuf::from(boot.vbmeta_blob.clone())],
                ..signing_for(bits)
            },
        };
        let vbmeta = make_vbmeta_image(&request).unwrap();
        assert_eq!(
            vbmeta,
            golden(&format!("vbmeta_rsa{bits}.img")),
            "RSA{bits} vbmeta.img 与 avbtool make_vbmeta_image 不一致"
        );

        // The inherited descriptors must survive the round trip intact.
        let info = info_image(&vbmeta).unwrap();
        assert_eq!(info.descriptors.len(), 2);
        assert!(matches!(info.descriptors[0], Descriptor::Prop(_)));
        assert!(matches!(info.descriptors[1], Descriptor::Hash(_)));
    }
}

#[test]
fn add_hashtree_footer_matches_avbtool_byte_for_byte() {
    let payload = deterministic_image(HASHTREE_IMAGE_SIZE);
    let request = HashtreeFooterRequest {
        partition_name: "system".to_string(),
        partition_size: HASHTREE_PARTITION_SIZE,
        hash_algorithm: "sha256".to_string(),
        salt: SALT_HEX.to_string(),
        block_size: BLOCK,
        signing: signing_for(2048),
        ..Default::default()
    };

    let plan = plan_hashtree_footer(&payload, &request).unwrap();
    assert_eq!(
        plan.plan.vbmeta_blob,
        golden("hashtree_rsa2048.vbmeta"),
        "hashtree vbmeta 结构与 avbtool 不一致"
    );
    assert_eq!(
        plan.plan.footer_block[plan.plan.footer_block.len() - 64..].to_vec(),
        golden("hashtree_rsa2048.footer"),
        "hashtree footer 与 avbtool 不一致"
    );

    let image = assemble_hashtree_footer(&payload, &plan, BLOCK);
    assert_eq!(image.len() as u64, HASHTREE_PARTITION_SIZE);
    assert_eq!(
        hex_encode(&digest(HashKind::Sha256, &[&image])),
        golden_text("hashtree_rsa2048.sha256"),
        "hashtree 完整分区镜像与 avbtool 不一致"
    );
}

#[test]
fn info_image_reads_avbtool_output() {
    for bits in [2048u32, 4096] {
        let info = info_image(&golden(&format!("vbmeta_rsa{bits}.img"))).unwrap();
        assert_eq!(info.signature, SignatureCheck::Valid);
        assert_eq!(info.algorithm, format!("SHA256_RSA{bits}"));
        assert_eq!(info.header.release_string, "avbtool 1.3.0");
        assert_eq!(info.header.rollback_index, 5);
        assert!(info.footer.is_none());

        let Some(Descriptor::Hash(hash)) = info.descriptors.get(1) else {
            panic!("avbtool 生成的 vbmeta 应含继承自 boot 的 hash descriptor");
        };
        assert_eq!(hash.partition_name, "boot");
        assert_eq!(hash.image_size, IMAGE_SIZE as u64);
        assert_eq!(hash.salt, salt_bytes());
        assert_eq!(
            hash.digest,
            digest(HashKind::Sha256, &[&salt_bytes(), &deterministic_image(IMAGE_SIZE)])
        );
    }
}

/**
 * 2026-08-28 04:58
 * 实现 AVB 核心的错误类型定义
 * by white 2026
 */
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AvbError {
    #[error("数据长度不足：需要 {expected} 字节，实际 {actual} 字节")]
    TooShort { expected: usize, actual: usize },
    #[error("镜像不包含 AVB footer（末尾 64 字节魔数不是 AVBf）")]
    NoFooter,
    #[error("镜像不是 vbmeta 结构（魔数不是 AVB0）")]
    NotVbmeta,
    #[error("footer 记录的 vbmeta 偏移 {offset} 超出镜像长度 {image_size}")]
    FooterOutOfBounds { offset: u64, image_size: u64 },
    #[error("vbmeta 结构越界：需要 {needed} 字节，可用 {available} 字节")]
    VbmetaOutOfBounds { needed: u64, available: u64 },
    #[error("描述符数据损坏：{0}")]
    InvalidDescriptor(String),
    #[error("不支持的签名算法：{0}")]
    UnknownAlgorithm(String),
    #[error("未知的算法编号：{0}")]
    UnknownAlgorithmType(u32),
    #[error("算法 {algorithm} 需要 {expected} 位密钥，提供的密钥是 {actual} 位")]
    KeySizeMismatch {
        algorithm: String,
        expected: u32,
        actual: u32,
    },
    #[error("算法 {0} 需要提供私钥")]
    KeyRequired(String),
    #[error("PEM 解析失败：{0}")]
    InvalidPem(String),
    #[error("DER 解析失败：{0}")]
    InvalidDer(String),
    #[error("仅支持公钥指数为 65537 的 RSA 密钥，当前为 {0}")]
    UnsupportedExponent(String),
    #[error("私钥已加密，请先用 openssl 解密后再导入")]
    EncryptedKey,
    #[error("salt 必须是偶数长度的十六进制字符串：{0}")]
    InvalidSalt(String),
    #[error("分区大小 {partition_size} 不是块大小 {block_size} 的整数倍")]
    PartitionSizeNotAligned {
        partition_size: u64,
        block_size: u64,
    },
    #[error("分区大小 {partition_size} 过小，至少需要 {minimum} 字节用于存放 AVB 元数据")]
    PartitionTooSmall { partition_size: u64, minimum: u64 },
    #[error("镜像大小 {image_size} 超过分区 {partition_size} 允许的最大镜像 {max_image_size}")]
    ImageTooLarge {
        image_size: u64,
        max_image_size: u64,
        partition_size: u64,
    },
    #[error("属性格式无效，应为 key:value，实际为 {0}")]
    InvalidProperty(String),
    #[error("链式分区回滚索引位置 {0} 已被占用")]
    DuplicateRollbackLocation(u32),
    #[error("链式分区回滚索引位置必须大于等于 1")]
    InvalidRollbackLocation,
    #[error("数值运算溢出")]
    Overflow,
    #[error("{0}")]
    Message(String),
}

pub type Result<T> = std::result::Result<T, AvbError>;

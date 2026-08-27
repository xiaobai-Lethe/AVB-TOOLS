# AVB 结构与实现约束

本文件记录 Rust 核心实现的字节级约定。任何改动都必须先通过 `wasm/tests/parity.rs` 的对拍测试——
它把本实现的输出与真实 `avbtool.py` 的输出逐字节比较。

## 职责划分

| 层 | 负责 |
| --- | --- |
| `wasm/src/` | AVB 结构编解码、RSA、摘要、布局计算。纯函数，不接触 I/O |
| `src/services/` | 文件分片读取、流式摘要、Blob 组装、密钥库、重建编排 |
| `src/components/` | 工作台 UI |

**内存边界**：分区镜像不整份进入 WASM 线性内存。`planHashFooter` 只接收镜像长度与预先算好的摘要，
返回需要追加的尾部字节与布局；`assemblePartition` 在 JS 侧用 `Blob` 把原文件切片与尾部拼起来。
唯一的例外是 `planHashtreeFooter`：Merkle 树必须遍历每个数据块，因此需要完整载荷。

## AvbFooter（64 字节，位于分区末尾）

```
偏移  长度  字段
  0     4   magic "AVBf"
  4     4   version_major (u32 BE) = 1
  8     4   version_minor (u32 BE) = 0
 12     8   original_image_size (u64 BE)
 20     8   vbmeta_offset (u64 BE)
 28     8   vbmeta_size (u64 BE)
 36    28   保留（全零）
```

## AvbVBMetaImageHeader（256 字节）

全部字段大端序，无对齐填充：

```
magic "AVB0" (4) | required_libavb_version_major (4) | required_libavb_version_minor (4)
authentication_data_block_size (8) | auxiliary_data_block_size (8)
algorithm_type (4)
hash_offset (8) | hash_size (8)
signature_offset (8) | signature_size (8)
public_key_offset (8) | public_key_size (8)
public_key_metadata_offset (8) | public_key_metadata_size (8)
descriptors_offset (8) | descriptors_size (8)
rollback_index (8) | flags (4) | rollback_index_location (4)
release_string (47) | NUL (1) | 保留 (80)
```

`release_string` 固定为 `avbtool 1.3.0`（`AVB_VERSION_MAJOR.MINOR.SUB`），除非调用方显式覆盖。

## vbmeta blob 的三段结构

```
[ Header 256 字节 ][ Authentication 块 ][ Auxiliary 块 ]
```

- **Auxiliary** = `descriptors || public_key || public_key_metadata`，整体向上对齐到 **64** 字节。
- **Authentication** = `hash || signature`，整体向上对齐到 **64** 字节。
- `hash = H(header || auxiliary)`，其中 header 已经填好全部长度与偏移字段。
- `signature = RSA_private(padding || hash)`，即对完整 PKCS#1 v1.5 EMSA 块做裸的私钥幂运算，
  等价于 `openssl rsautl -sign -raw`。

`padding` 的构成是 `00 01 ff…ff 00 <DigestInfo DER 前缀>`，填充长度为
`signature_num_bytes - 3 - len(前缀) - hash_num_bytes`。

## 描述符

头部统一为 `tag (u64 BE) | num_bytes_following (u64 BE)`，`num_bytes_following` 已向上对齐到 8 字节，
不足部分在结构尾部补零。

| tag | 类型 | 固定部分长度 | 变长部分 |
| --- | --- | --- | --- |
| 0 | Property | 32 | `key \0 value \0` |
| 1 | Hashtree | 180（含 60 字节保留） | `partition_name + salt + root_digest` |
| 2 | Hash | 132（含 60 字节保留） | `partition_name + salt + digest` |
| 3 | Kernel Cmdline | 24 | `cmdline` |
| 4 | Chain Partition | 92（含 60 字节保留） | `partition_name + public_key` |

Hash 描述符的 `digest = H(salt || image[0..image_size])`。

## AvbRSAPublicKeyHeader

`extract_public_key` 的输出，长度 `8 + 2 × num_bits / 8`：

```
num_bits (u32 BE) | n0inv (u32 BE) | modulus (num_bits/8 BE) | r² mod n (num_bits/8 BE)
```

- `num_bits = round_to_pow2(bit_length(n))`。
- `n0inv = -n⁻¹ mod 2³²`，实现用 5 轮牛顿迭代求奇数的模 2³² 逆元。
- `r = 2^bit_length(n)`，注意指数用的是 `bit_length` 而不是 `num_bits`。

## add_hash_footer 的分区布局

```
[ 载荷 image_size ][ 补零到 block_size ][ vbmeta blob ][ 补零到 block_size ]
[ 全零 dont_care ][ block_size - 64 字节零 + 64 字节 footer ]
```

总长恰好等于 `partition_size`。约束：

- `partition_size` 必须是 `block_size`（默认 4096）的整数倍。
- `partition_size >= 64 KiB + 4096`（`MAX_VBMETA_SIZE + MAX_FOOTER_SIZE`）。
- `image_size <= partition_size - (64 KiB + 4096)`。
- 载荷若已带 footer，先按 `footer.original_image_size` 截断，因此重复签名是幂等的（salt 除外）。

## add_hashtree_footer 的分区布局

```
[ 载荷补齐到 block_size ][ 哈希树补齐到 block_size ][ vbmeta blob 补齐 ]
[ 全零 dont_care ][ footer 块 ]
```

层偏移由 `calc_hash_level_offsets` 预先算出：树自底向上生成，但存储顺序自顶向下。
每个摘要按 `round_to_pow2(digest_size)` 补齐（SHA-1 的 20 字节占 32 字节槽位）。
不足一个块的尾部数据按补零到整块参与哈希。

不生成 FEC：`fec_num_roots`、`fec_offset`、`fec_size` 恒为 0。

## --include_descriptors_from_image 的合并规则

这条规则决定了「重建 vbmeta」能否正确覆盖旧摘要，必须与 avbtool 完全一致：

1. 没有分区名的描述符（Kernel Cmdline 等）按到达顺序直接追加。
2. 有分区名的描述符按 `"{类名}_{分区名}"` 去重，后加入的覆盖先加入的。
3. 去重后的描述符按该键**字典序**排序，追加在所有非分区描述符之后。

类名沿用 Python 的形式：`AvbChainPartitionDescriptor` < `AvbHashDescriptor` < `AvbHashtreeDescriptor`。

## 描述符在 vbmeta 中的最终顺序

```
[前置描述符（hash / hashtree）] [chain partitions] [props] [kernel cmdlines] [继承的描述符]
```

## required_libavb_version_minor 的抬升

- `rollback_index_location > 0` → 至少 2
- 链式分区带 `do_not_use_ab` → 至少 3
- 描述符带 `DO_NOT_USE_AB` 标志 → 至少 1
- 继承的镜像声明了更高版本 → 取最大值

## 签名验证

`verify_vbmeta_signature` 复算 `H(header || auxiliary)` 与存储摘要比对，再用内嵌公钥对签名做公钥幂运算，
要求还原出的块与 `padding || digest` 完全相同。结果分四种：`unsigned`、`valid`、`digestMismatch`、
`signatureMismatch`——不用布尔值，因为「摘要错」和「签名错」指向完全不同的问题。

## WASM 边界注意事项

- **不要用 `#[serde(flatten)]`。** 扁平化会让整个结构走 `deserialize_any` 的缓冲路径，
  `Uint8Array` 与值为 `undefined` 的属性都会被误判。请求结构一律使用嵌套字段。
- 字节字段用 `serde_bytes::ByteBuf`，这样 serde-wasm-bindgen 能直接读 `Uint8Array`；
  裸 `Vec<u8>` 会要求 JS 传数字数组。
- TypeScript 侧在跨界前剥掉值为 `undefined` 的属性，让 Rust 的 `#[serde(default)]` 生效。
- 序列化统一开启 `serialize_missing_as_null`，让 `Option::None` 变成 `null` 而不是 `undefined`，
  与 TypeScript 声明的 `T | null` 保持一致。

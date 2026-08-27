# AVB Tools

浏览器本地运行的 Android Verified Boot 元数据工作台。它把 AOSP `avbtool.py` 的核心子命令移植到
Rust/WASM，在 Chrome 或 Edge 中为修补过的分区镜像重新计算摘要、重建 hash / hashtree 描述符并重新签名
vbmeta。镜像、私钥与产出文件全程留在本机，不经过任何服务器。

产出与桌面 `avbtool` **逐字节一致**——这一点由针对真实 `avbtool.py` 输出的对拍测试保证。

## 功能

| 工作区 | 对应的 avbtool 能力 |
| --- | --- |
| 智能重建 | `rebuild_avb.py` 的完整流程：分区分类、`erase_footer`、`add_hash_footer`、`make_vbmeta_image` |
| 镜像检查 | `info_image`，含 footer、vbmeta 头部、全部描述符与签名验证 |
| 密钥 | `extract_public_key`，内置 AOSP 测试密钥并支持导入自己的私钥 |
| 高级操作 | `add_hash_footer`、`add_hashtree_footer`、`make_vbmeta_image`、`erase_footer` 单命令入口 |

支持的签名算法：`NONE`、`SHA256_RSA2048/4096/8192`、`SHA512_RSA2048/4096/8192`。
支持的摘要算法：`sha1`、`sha256`、`sha512`。

## 使用流程（对应桌面工具的两个 .bat 入口）

**非链式模式** —— 等价于 `面具_lkm_非链式.bat`

1. 用 9008 或 fastboot 提取当前生效槽位的分区镜像与同槽位的 `vbmeta.img`。
2. 把修补后的 `boot.img` 或 `init_boot.img` 与原始 `vbmeta.img` 拖进「智能重建」。
3. 工具识别出分区是普通分区（footer 未签名，信任由 vbmeta 承载），保持模式为「非链式」。
4. 开始重建。普通分区会写入未签名 hash footer，随后用原 vbmeta 的算法、密钥、回滚索引与标志重新签名
   `vbmeta.img`，并把新分区的描述符合并进去。
5. 下载 `boot.img` / `init_boot.img` 与 `vbmeta.img`，按原槽位刷回。

**链式模式** —— 等价于 `boot_gki_链式.bat`

1. 只提取自带签名的分区（`info_image` 显示 `Algorithm` 不是 `NONE`）。
2. 拖进「智能重建」，工具会自动切到链式模式，不需要 `vbmeta.img`。
3. 重建后分区仍用它原有的算法与回滚索引签名，可独立通过校验。

## 环境要求

- 桌面版 Chrome 或 Edge（需要 WebAssembly 与 File API）。
- 通过 `http(s)` 打开；`file://` 无法加载 WASM 模块。
- 无需安装 Python、OpenSSL 或任何本地依赖。

## 开发

```bash
npm install
npm run dev          # 先构建 WASM，再启动 Vite
npm run build        # WASM + tsc --noEmit + vite build
npm test             # cargo test（含 avbtool 对拍）+ vitest
npm run lint         # oxlint
```

Rust 侧需要 `wasm32-unknown-unknown` target 与 `wasm-pack`：

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-pack
```

### 重新生成对拍基准

基准数据由真实 `avbtool.py` 与其自带的 OpenSSL 生成，已提交到 `wasm/testdata/`。需要重新生成时：

```bash
"../avb签名工具/tools/python-3.8.0/python.exe" wasm/testdata/generate_parity_fixtures.py \
  --avbtool "../avb签名工具/tools/avbtool.py" --keys keys --out wasm/testdata
```

## 边界与已知限制

- **不生成 FEC 纠错数据。** 上游 `avbtool` 同样需要外部 `fec` 程序才能生成，本项目不重新实现它。
  `add_hashtree_footer` 的行为等价于 `--do_not_generate_fec`。
- **不解锁、不绕过。** 这是元数据工具，不提供 Bootloader 解锁、认证绕过或密钥伪造。只有设备的
  vbmeta 或 `avb_custom_key` 已经信任的密钥，签名结果才会被接受。
- **内置的是公开测试密钥。** `testkey_rsa2048.pem` 与 `testkey_rsa4096.pem` 来自 AOSP，任何人都能获取。
- **不支持加密私钥。** 请先用 `openssl rsa -in enc.pem -out plain.pem` 解密。公钥指数必须是 65537。
- **哈希树受内存约束。** 构建 Merkle 树需要整个镜像进入 WASM 线性内存，浏览器下建议不超过 512 MiB。
  hash footer 路径没有这个限制：镜像以分片流式计算摘要，尾部用 `Blob` 拼装。
- **刷写有风险。** 分区名、分区大小、槽位、密钥与算法任何一项不匹配都可能导致设备无法开机。
  操作前请确保有可回退的完整刷机包。

## 许可

MIT License，by white 2026。内置的 AOSP 测试密钥遵循其上游许可。

# 贡献指南

## 范围

本项目只做通用的 AVB 元数据能力。以下内容不会被接受：

- Bootloader 解锁、厂商认证绕过、SLA/VIP 绕过。
- 密钥伪造、私钥泄露、针对特定厂商的在线授权服务。
- 任何形式的遥测、服务端上传或登录。
- 与 AVB 无关的刷机协议（Fastboot、9008、MTK 属于同目录下的其他项目）。

## 改动 Rust 核心的硬性要求

`wasm/tests/parity.rs` 把本实现的输出与真实 `avbtool.py` 的输出逐字节比较。**任何触及字节布局、
描述符编码、填充、对齐或签名的改动都必须先让对拍测试通过。** 如果改动确实需要新的基准数据，
用真实 avbtool 重新生成，不要手工编辑基准文件：

```bash
"../avb签名工具/tools/python-3.8.0/python.exe" wasm/testdata/generate_parity_fixtures.py \
  --avbtool "../avb签名工具/tools/avbtool.py" --keys keys --out wasm/testdata
```

新增协议行为时同时补单元测试。`docs/AVB.md` 记录了所有字节级约定，改行为就要改文档。

## WASM 边界

- 不要使用 `#[serde(flatten)]`：它会让结构走 `deserialize_any` 缓冲路径，`Uint8Array` 与
  值为 `undefined` 的属性都会被误判。请求结构使用嵌套字段。
- 字节字段用 `serde_bytes::ByteBuf`。
- 大镜像不得整份进入 WASM 内存。新增操作时优先设计成「传入长度与摘要，返回尾部字节与布局」，
  由 TypeScript 侧用 `Blob` 组装。

## 提交前

```bash
npm run build     # WASM + tsc --noEmit + vite build
npm test          # cargo test（含对拍）+ vitest
npm run lint
```

## 文件头注释

每个源文件以如下注释开头：

```
/**
 * YYYY-MM-DD HH:mm
 * 实现 …
 * by white 2026
 */
```

## 代码注释

只在代码本身无法表达约束时写注释：解释非显而易见的意图、权衡或外部约束。不要用注释复述代码做了什么，
也不要用注释说明这次改动为什么正确——那是给 reviewer 看的，合并之后就是噪音。

<div align="center">

# AVB Tools

**基于 Rust + WebAssembly 的浏览器端 Android Verified Boot (AVB 2.0) 元数据解析与镜像重构工具**

纯本地运行零上传 · 分片流式摘要计算（大镜像不占满 WASM 线性内存） · 支持 `vbmeta` 重构与 RSA 签名

[English](README.md) | **简体中文**

[![Rust + WASM](https://img.shields.io/badge/Core-Rust%20%2B%20WASM-orange?logo=rust&logoColor=white)](wasm/)
[![React 18 + TypeScript](https://img.shields.io/badge/UI-React%2018%20%2B%20TypeScript-3178C6?logo=typescript&logoColor=white)](src/)
[![Vite](https://img.shields.io/badge/Build-Vite-646CFF?logo=vite&logoColor=white)](vite.config.ts)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

</div>

---

## 项目简介

**AVB Tools** 是一款在浏览器内本地运行的 **Android Verified Boot 2.0 (AVB)** 工程工具，底层由 **Rust + `wasm-bindgen`** 实现核心解析、哈希树计算与签名逻辑，前端采用 **React 18 + TypeScript + Vite** 构建。

为避免浏览器处理 GB 级分区镜像时内存溢出，大镜像**永远不会整份加载进 WASM 线性内存**：前端通过分片流式喂入 `WasmImageDigest` 计算摘要，由 Rust 规划 AVB Footer / `vbmeta` 布局，最后在 JS 侧通过 `Blob` 零拷贝拼装输出镜像。

---

## 核心特性

- **AVB Footer & `vbmeta` 解析**：支持解析分区末尾 64 字节 AVB Footer、`vbmeta` 头部、标志位与各类 Descriptor。
- **Hash / Hashtree 分片构建**：支持流式摘要与 DM-verity Hashtree Footer 规划，全程本地执行。
- **RSA 签名与算法选择**：内置常见 AVB RSA 签名算法支持，可直接构造并校验签名后的 `vbmeta` 镜像。
- **清晰的工程界面**：偏移、Salt、回滚索引与签名信息直观展示（详见 [DESIGN.md](DESIGN.md)）。

---

## 快速开始

### 环境要求

- Node.js 20+
- Rust 工具链与 `wasm-pack`

### 编译与运行

```bash
# 安装前端依赖
npm install

# 编译 Rust WASM 核心并启动开发服务
npm run dev

# 运行 Rust 与前端测试套件
npm test

# 生产构建（WASM + TypeScript 类型检查 + Vite 打包）
npm run build
```

---

## 贡献与开源协议

欢迎提交 Issue 与 PR，详见 [CONTRIBUTING.md](CONTRIBUTING.md)。  
本项目采用 [MIT License](LICENSE) 开源。

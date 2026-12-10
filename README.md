<div align="center">

# AVB Tools

**Browser-Native Android Verified Boot (AVB 2.0) Metadata Inspector & Image Builder powered by Rust + WebAssembly**

Zero Server Upload · Streaming Chunked Digest (Never Loads Full Images Into WASM RAM) · RSA Signing & `vbmeta` Rebuilding

**English** | [简体中文](README.zh-CN.md)

[![Rust + WASM](https://img.shields.io/badge/Core-Rust%20%2B%20WASM-orange?logo=rust&logoColor=white)](wasm/)
[![React 18 + TypeScript](https://img.shields.io/badge/UI-React%2018%20%2B%20TypeScript-3178C6?logo=typescript&logoColor=white)](src/)
[![Vite](https://img.shields.io/badge/Build-Vite-646CFF?logo=vite&logoColor=white)](vite.config.ts)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

</div>

---

## Overview

**AVB Tools** is a local-first desktop/browser instrument for inspecting and rebuilding **Android Verified Boot 2.0 (AVB)** metadata (`vbmeta`, hash footers, hashtree footers, descriptors, and RSA signatures) directly in the browser using a **Rust + `wasm-bindgen`** core.

Large Android partition images are **never loaded in full into WebAssembly linear memory** — the frontend streams file chunks through `WasmImageDigest`, plans footer/metadata layouts in Rust, and reassembles output images via browser `Blob`s.

---

## Core Capabilities

- **AVB Footer & `vbmeta` Inspection**: Parse trailing 64-byte AVB footers, `vbmeta` headers, flags, and descriptors (`hash`, `hashtree`, `chain_partition`, `property`, `kernel_cmdline`).
- **Hash & Hashtree Footer Planning**: Compute streaming SHA digests and DM-verity hashtree metadata without uploading gigabyte images to a server.
- **RSA Signing & Key Management**: Build signed `vbmeta` images and verify signatures across supported AVB signing algorithms (`listAlgorithms`).
- **Transparent Inspection UI**: Inspect offsets, salts, rollback indices, and signatures cleanly (see [DESIGN.md](DESIGN.md) for the UI architecture).

---

## Project Structure

```text
AVB-TOOLS/
├── wasm/              # Rust + wasm-bindgen AVB 2.0 core (vbmeta, descriptor, hashtree, rsa, ops)
├── src/               # React 18 + TypeScript + Arco Design web UI
├── keys/              # Test/reference signing keys
├── docs/              # Additional documentation
└── DESIGN.md          # UI design tokens & layout specification
```

---

## Quick Start

### Prerequisites

- [Node.js](https://nodejs.org/) 20+
- [Rust](https://rustup.rs/) + [`wasm-pack`](https://rustwasm.github.io/wasm-pack/)

### Build & Run

```bash
# Install frontend dependencies
npm install

# Compile Rust WASM core and start dev server
npm run dev

# Run Rust + frontend test suites
npm test

# Production build (WASM + TypeScript typecheck + Vite bundle)
npm run build
```

---

## Contributing & License

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).  
Licensed under the [MIT License](LICENSE).

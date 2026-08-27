/**
 * 2026-08-28 07:35
 * 实现 AVB WASM 核心的初始化、类型化封装与大文件流式处理
 * by white 2026
 *
 * 内存边界：分区镜像不整份进入 WASM。摘要通过分片喂入流式哈希器，签名结果通过
 * Blob 组装，WASM 只负责协议正确性与密码学运算。
 */
import initWasm, {
  HashFooterPlan,
  HashtreeFooterPlan,
  WasmImageDigest,
  assembleHashFooter,
  avbCoreVersion,
  compareHashDescriptor,
  defaultBlockSize,
  describeKey,
  extractPublicKey,
  footerSize,
  inspectImage,
  inspectVbmeta,
  listAlgorithms,
  makeVbmetaImage,
  maxMetadataSize,
  planEraseFooter,
  planEraseFooterFromVbmeta,
  planHashFooter,
  planHashtreeFooter,
  readFooter,
} from '../wasm/pkg/avb_wasm';
import type {
  AlgorithmInfo,
  AvbFooter,
  ErasePlan,
  FooterLayout,
  HashFooterRequest,
  HashtreeFooterRequest,
  HashtreeLayout,
  ImageInfo,
  KeyInfo,
  MakeVbmetaRequest,
  PartitionCheck,
  SigningRequest,
} from '../types/avb';

/**
 * A byte array backed by a plain `ArrayBuffer`, which is what `Blob` accepts.
 * wasm-bindgen copies data out of linear memory into exactly this, but its generated
 * declarations widen the type to `ArrayBufferLike`, so the boundary re-narrows it.
 */
export type Bytes = Uint8Array<ArrayBuffer>;

function owned(bytes: Uint8Array): Bytes {
  return bytes as Bytes;
}

/**
 * serde reads a property that is explicitly `undefined` as a present unit value rather
 * than a missing field, which then fails against `Vec` and byte fields. Dropping those
 * keys lets the Rust-side `#[serde(default)]` apply instead.
 */
function compact<T extends object>(value: T): T {
  return Object.fromEntries(
    Object.entries(value).filter(([, item]) => item !== undefined),
  ) as T;
}

function prepareSigning(signing: SigningRequest): SigningRequest {
  return compact({
    ...signing,
    chainPartitions: signing.chainPartitions?.map((chain) => compact(chain)),
  });
}

/** Chunk size for streaming a `File` through the digest, tuned for slice overhead. */
export const DIGEST_CHUNK_BYTES = 8 * 1024 * 1024;

let readyPromise: Promise<void> | null = null;

/**
 * Loads the WASM core. The browser resolves the module URL itself; tests pass the
 * compiled bytes directly because there is no `fetch`-able asset URL there.
 */
export function initAvbCore(moduleOrPath?: BufferSource | WebAssembly.Module): Promise<void> {
  readyPromise ??= initWasm(
    moduleOrPath ? { module_or_path: moduleOrPath } : undefined,
  ).then(() => undefined);
  return readyPromise;
}

export function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (typeof error === 'string') return error;
  return String(error);
}

export function coreVersion(): string {
  return avbCoreVersion();
}

export function blockSize(): number {
  return defaultBlockSize();
}

export function avbFooterSize(): number {
  return footerSize();
}

export function metadataReserve(): number {
  return maxMetadataSize();
}

export function algorithms(): AlgorithmInfo[] {
  return listAlgorithms() as AlgorithmInfo[];
}

export function inspect(data: Uint8Array): ImageInfo {
  return inspectImage(data) as ImageInfo;
}

export function describePrivateKey(key: Uint8Array): KeyInfo {
  return describeKey(key) as KeyInfo;
}

export function publicKeyBlob(key: Uint8Array): Bytes {
  return owned(extractPublicKey(key));
}

export function erasePlan(data: Uint8Array, keepHashtree: boolean): ErasePlan {
  return planEraseFooter(data, keepHashtree) as ErasePlan;
}

/** Computes the erase truncation point for a file, reading only its metadata. */
export async function erasePlanForFile(file: Blob, keepHashtree: boolean): Promise<ErasePlan> {
  const tailSize = avbFooterSize();
  if (file.size < tailSize) {
    return erasePlan(await readWhole(file), keepHashtree);
  }
  const tail = await readSlice(file, file.size - tailSize, file.size);
  const footer = readFooter(tail) as AvbFooter | null;
  if (!footer) {
    return erasePlan(await readWhole(file), keepHashtree);
  }
  const vbmeta = await readSlice(
    file,
    footer.vbmetaOffset,
    footer.vbmetaOffset + footer.vbmetaSize,
  );
  return planEraseFooterFromVbmeta(vbmeta, tail, file.size, keepHashtree) as ErasePlan;
}

export function buildVbmetaImage(request: MakeVbmetaRequest): Bytes {
  return owned(
    makeVbmetaImage(compact({ ...request, signing: prepareSigning(request.signing) })),
  );
}

export function compareDigest(
  vbmetaBlob: Uint8Array,
  partitionName: string,
  digest: Uint8Array,
): PartitionCheck {
  return compareHashDescriptor(vbmetaBlob, partitionName, digest) as PartitionCheck;
}

export function assembleSmallHashFooter(payload: Uint8Array, request: HashFooterRequest): Bytes {
  return owned(
    assembleHashFooter(
      payload,
      compact({ ...request, signing: prepareSigning(request.signing) }),
    ),
  );
}

/** A hash-footer plan with its byte blobs already pulled across the WASM boundary. */
export interface HashFooterResult {
  layout: FooterLayout;
  vbmetaBlob: Bytes;
  footerBlock: Bytes;
}

export function buildHashFooter(request: HashFooterRequest): HashFooterResult {
  let plan: HashFooterPlan | undefined;
  try {
    plan = planHashFooter(compact({ ...request, signing: prepareSigning(request.signing) }));
    return {
      layout: plan.layout() as FooterLayout,
      vbmetaBlob: owned(plan.vbmetaBlob()),
      footerBlock: owned(plan.footerBlock()),
    };
  } finally {
    plan?.free();
  }
}

export interface HashtreeFooterResult {
  layout: HashtreeLayout;
  hashTree: Bytes;
  rootDigest: Bytes;
  vbmetaBlob: Bytes;
  footerBlock: Bytes;
}

export function buildHashtreeFooter(
  image: Uint8Array,
  request: HashtreeFooterRequest,
): HashtreeFooterResult {
  let plan: HashtreeFooterPlan | undefined;
  try {
    plan = planHashtreeFooter(
      image,
      compact({ ...request, signing: prepareSigning(request.signing) }),
    );
    return {
      layout: plan.layout() as HashtreeLayout,
      hashTree: owned(plan.hashTree()),
      rootDigest: owned(plan.rootDigest()),
      vbmetaBlob: owned(plan.vbmetaBlob()),
      footerBlock: owned(plan.footerBlock()),
    };
  } finally {
    plan?.free();
  }
}

// ---------------------------------------------------------------------------
// File helpers
// ---------------------------------------------------------------------------

export async function readSlice(file: Blob, start: number, end: number): Promise<Bytes> {
  const buffer = await file.slice(start, end).arrayBuffer();
  return new Uint8Array(buffer);
}

export async function readWhole(file: Blob): Promise<Bytes> {
  return readSlice(file, 0, file.size);
}

/** Reads the AVB footer from the last 64 bytes of a file without loading the rest. */
export async function readFileFooter(file: Blob): Promise<AvbFooter | null> {
  const size = avbFooterSize();
  if (file.size < size) return null;
  const tail = await readSlice(file, file.size - size, file.size);
  return readFooter(tail) as AvbFooter | null;
}

/**
 * Reads only the vbmeta struct out of a partition image. Falls back to treating the
 * whole file as a bare vbmeta image when there is no footer.
 */
export async function readVbmetaBlob(file: Blob): Promise<Bytes> {
  const footer = await readFileFooter(file);
  if (!footer) return readWhole(file);
  return readSlice(file, footer.vbmetaOffset, footer.vbmetaOffset + footer.vbmetaSize);
}

/** Parses a partition image by reading only its footer and vbmeta struct. */
export async function inspectFile(file: Blob): Promise<ImageInfo> {
  const tailSize = avbFooterSize();
  if (file.size < tailSize) {
    return inspect(await readWhole(file));
  }
  const tail = await readSlice(file, file.size - tailSize, file.size);
  const footer = readFooter(tail) as AvbFooter | null;
  if (!footer) {
    return inspect(await readWhole(file));
  }
  const blob = await readSlice(
    file,
    footer.vbmetaOffset,
    footer.vbmetaOffset + footer.vbmetaSize,
  );
  return inspectVbmeta(blob, tail, file.size) as ImageInfo;
}

export interface DigestProgress {
  bytesHashed: number;
  totalBytes: number;
}

/** Streams a file through the salt-prefixed hasher, reporting progress as it goes. */
export async function digestFile(
  file: Blob,
  hashAlgorithm: string,
  salt: Uint8Array,
  length: number,
  onProgress?: (progress: DigestProgress) => void,
  signal?: AbortSignal,
): Promise<Bytes> {
  const hasher = new WasmImageDigest(hashAlgorithm, salt);
  try {
    let offset = 0;
    while (offset < length) {
      if (signal?.aborted) throw new Error('操作已取消');
      const end = Math.min(offset + DIGEST_CHUNK_BYTES, length);
      hasher.update(await readSlice(file, offset, end));
      offset = end;
      onProgress?.({ bytesHashed: offset, totalBytes: length });
      // Yield so the progress bar can paint between chunks.
      await new Promise((resolve) => setTimeout(resolve, 0));
    }
    return owned(hasher.finalize());
  } catch (error) {
    hasher.free();
    throw error;
  }
}

// ---------------------------------------------------------------------------
// Blob assembly
// ---------------------------------------------------------------------------

const ZERO_CHUNK_BYTES = 4 * 1024 * 1024;

/** Emits a run of zero bytes as several Blob parts so nothing over-allocates. */
export function zeroParts(total: number): BlobPart[] {
  if (total <= 0) return [];
  const chunk = new Uint8Array(Math.min(total, ZERO_CHUNK_BYTES));
  const parts: BlobPart[] = [];
  let remaining = total;
  while (remaining > 0) {
    const size = Math.min(remaining, chunk.length);
    parts.push(size === chunk.length ? chunk : chunk.subarray(0, size));
    remaining -= size;
  }
  return parts;
}

/**
 * Assembles the signed partition: payload, block padding, vbmeta struct, its padding,
 * the don't-care run, and the final footer block.
 */
export function assemblePartition(
  payload: Blob,
  result: HashFooterResult,
): Blob {
  const { layout, vbmetaBlob, footerBlock } = result;
  const vbmetaPadding =
    Math.ceil(vbmetaBlob.length / layout.blockSize) * layout.blockSize - vbmetaBlob.length;

  return new Blob([
    payload.slice(0, layout.originalImageSize),
    ...zeroParts(layout.imagePadding),
    vbmetaBlob,
    ...zeroParts(vbmetaPadding),
    ...zeroParts(layout.dontCareBytes),
    footerBlock,
  ]);
}

/** Assembles a hashtree partition: payload, tree, vbmeta struct, footer block. */
export function assembleHashtreePartition(
  payload: Blob,
  result: HashtreeFooterResult,
): Blob {
  const { layout, hashTree, vbmetaBlob, footerBlock } = result;
  const block = layout.plan.blockSize;
  const treePadding = Math.ceil(hashTree.length / block) * block - hashTree.length;
  const vbmetaPadding = Math.ceil(vbmetaBlob.length / block) * block - vbmetaBlob.length;

  return new Blob([
    payload.slice(0, layout.plan.originalImageSize),
    ...zeroParts(layout.plan.imagePadding),
    hashTree,
    ...zeroParts(treePadding),
    vbmetaBlob,
    ...zeroParts(vbmetaPadding),
    ...zeroParts(layout.plan.dontCareBytes),
    footerBlock,
  ]);
}

export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  // Give the browser a beat to start the download before revoking.
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

export function randomSalt(byteLength: number): Bytes {
  const salt = new Uint8Array(byteLength);
  crypto.getRandomValues(salt);
  return salt;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function fromHex(hex: string): Bytes {
  const clean = hex.replace(/\s+/g, '');
  const out = new Uint8Array(clean.length / 2);
  for (let index = 0; index < out.length; index += 1) {
    out[index] = Number.parseInt(clean.slice(index * 2, index * 2 + 2), 16);
  }
  return out;
}

/**
 * 2026-08-28 08:00
 * 实现 rebuild_avb.py 的浏览器编排：分区分类、footer 重建与 vbmeta 重新签名
 * by white 2026
 */
import {
  assemblePartition,
  buildHashFooter,
  buildVbmetaImage,
  digestFile,
  errorMessage,
  inspectFile,
  randomSalt,
  readFileFooter,
  readSlice,
  readVbmetaBlob,
  toHex,
  type Bytes,
} from './avb-core';
import { resolveKey, type SigningKey } from './key-store';
import type {
  AvbDescriptor,
  HashDescriptor,
  ImageInfo,
  PropDescriptor,
  PropSpec,
} from '../types/avb';

export type PartitionKind = 'chained' | 'regular';

export interface PartitionInput {
  /** Partition name without the A/B suffix, e.g. `boot` or `init_boot`. */
  name: string;
  file: File;
}

export interface PartitionPlan extends PartitionInput {
  kind: PartitionKind;
  info: ImageInfo;
  hashDescriptor: HashDescriptor | null;
  props: PropSpec[];
  /** Payload length once the existing footer is discarded. */
  payloadSize: number;
  /** Partition size to rebuild into, taken from the current image length. */
  partitionSize: number;
  algorithm: string;
  hashAlgorithm: string;
  rollbackIndex: number;
}

export interface RebuildArtifact {
  filename: string;
  partitionName: string;
  kind: 'partition' | 'vbmeta';
  blob: Blob;
  vbmetaBlob: Bytes;
  saltHex: string;
  digestHex: string;
  verification: ImageInfo;
}

export type LogLevel = 'info' | 'success' | 'warning' | 'danger';

export interface RebuildLogEntry {
  level: LogLevel;
  message: string;
  at: number;
}

export interface RebuildProgress {
  stage: string;
  detail: string;
  /** 0 to 1, or null while the stage has no measurable length. */
  ratio: number | null;
}

export interface RebuildOptions {
  partitions: PartitionInput[];
  vbmetaFile: File | null;
  chainedMode: boolean;
  useOriginalSalt: boolean;
  keys: SigningKey[];
  preferredKeyId?: string | null;
  onLog?: (entry: RebuildLogEntry) => void;
  onProgress?: (progress: RebuildProgress) => void;
  signal?: AbortSignal;
}

export interface RebuildResult {
  artifacts: RebuildArtifact[];
  plans: PartitionPlan[];
  skipped: PartitionPlan[];
}

function isHashDescriptor(
  descriptor: AvbDescriptor,
  partitionName: string,
): descriptor is HashDescriptor {
  return descriptor.type === 'hash' && descriptor.partitionName === partitionName;
}

function isProp(descriptor: AvbDescriptor): descriptor is PropDescriptor {
  return descriptor.type === 'prop';
}

/**
 * Classifies one image the way `rebuild_avb.py` does: an image whose own vbmeta is
 * signed verifies independently ("链式"), anything else needs the top-level vbmeta.
 */
export async function planPartition(input: PartitionInput): Promise<PartitionPlan> {
  // Check the footer before parsing: a payload with no footer is a normal situation
  // that deserves an actionable message, not a vbmeta magic-number error.
  if (!(await readFileFooter(input.file))) {
    throw new Error(
      `${input.file.name} 没有 AVB footer，无法推断原始镜像大小与分区大小；请改用「高级操作」手动指定分区大小`,
    );
  }

  const info = await inspectFile(input.file);
  if (!info.footer) {
    throw new Error(`${input.file.name} 没有 AVB footer`);
  }

  const hashDescriptor =
    info.descriptors.find((descriptor) => isHashDescriptor(descriptor, input.name)) ?? null;
  const props = info.descriptors.filter(isProp).map((descriptor) => ({
    key: descriptor.key,
    value: descriptor.value,
  }));

  return {
    ...input,
    kind: info.selfSigned ? 'chained' : 'regular',
    info,
    hashDescriptor: hashDescriptor as HashDescriptor | null,
    props,
    payloadSize: info.footer.originalImageSize,
    partitionSize: info.imageSize,
    // A regular partition's footer is unsigned; the top-level vbmeta carries the trust.
    algorithm: info.selfSigned ? info.algorithm : 'NONE',
    hashAlgorithm: hashDescriptor?.hashAlgorithm ?? 'sha256',
    rollbackIndex: info.header.rollbackIndex,
  };
}

function resolveSalt(plan: PartitionPlan, useOriginal: boolean, digestBytes: number): Uint8Array {
  const original = plan.hashDescriptor?.salt ?? '';
  const usable = useOriginal && original.length > 0 && /[^0]/.test(original);
  if (!usable) return randomSalt(digestBytes);

  const bytes = new Uint8Array(original.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(original.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function digestSizeFor(hashAlgorithm: string): number {
  switch (hashAlgorithm.toLowerCase()) {
    case 'sha1':
      return 20;
    case 'sha512':
      return 64;
    default:
      return 32;
  }
}

async function rebuildPartition(
  plan: PartitionPlan,
  options: RebuildOptions,
): Promise<RebuildArtifact> {
  const log = (level: LogLevel, message: string) =>
    options.onLog?.({ level, message, at: Date.now() });

  const salt = resolveSalt(plan, options.useOriginalSalt, digestSizeFor(plan.hashAlgorithm));
  const saltHex = toHex(salt);
  log(
    'info',
    `${plan.name}：${plan.kind === 'chained' ? '链式分区' : '普通分区'}，算法 ${plan.algorithm}，` +
      `分区大小 ${plan.partitionSize} 字节，salt ${saltHex.slice(0, 16)}…`,
  );

  options.onProgress?.({
    stage: `计算 ${plan.name} 摘要`,
    detail: `${plan.hashAlgorithm} over ${plan.payloadSize} 字节`,
    ratio: 0,
  });

  const digest = await digestFile(
    plan.file,
    plan.hashAlgorithm,
    salt,
    plan.payloadSize,
    (progress) =>
      options.onProgress?.({
        stage: `计算 ${plan.name} 摘要`,
        detail: `${progress.bytesHashed} / ${progress.totalBytes} 字节`,
        ratio: progress.totalBytes > 0 ? progress.bytesHashed / progress.totalBytes : null,
      }),
    options.signal,
  );

  let key: SigningKey | null = null;
  if (plan.algorithm !== 'NONE') {
    key = resolveKey(options.keys, plan.algorithm, options.preferredKeyId);
    if (!key) {
      throw new Error(`没有与算法 ${plan.algorithm} 匹配的私钥，请先在「密钥」中导入`);
    }
    log('info', `${plan.name}：使用密钥 ${key.label}（${key.info.keyBits} 位）`);
  }

  options.onProgress?.({
    stage: `签名 ${plan.name}`,
    detail: plan.algorithm === 'NONE' ? '生成未签名 hash footer' : `RSA ${plan.algorithm}`,
    ratio: null,
  });

  const result = buildHashFooter({
    partitionName: plan.name,
    partitionSize: plan.partitionSize,
    hashAlgorithm: plan.hashAlgorithm,
    imageSize: plan.payloadSize,
    digest,
    salt: saltHex,
    signing: {
      algorithm: plan.algorithm,
      key: key?.bytes,
      // A regular partition's own footer is unsigned, so its rollback index lives in
      // the top-level vbmeta rather than here.
      rollbackIndex: plan.kind === 'chained' ? plan.rollbackIndex : 0,
      props: plan.props,
    },
  });

  const blob = assemblePartition(plan.file, result);
  const verification = await inspectFile(blob);
  if (plan.kind === 'chained' && verification.signature !== 'valid') {
    throw new Error(`${plan.name} 重建后签名校验未通过：${verification.signature}`);
  }
  log('success', `${plan.name}：重建完成，输出 ${blob.size} 字节`);

  return {
    filename: `${plan.name}.img`,
    partitionName: plan.name,
    kind: 'partition',
    blob,
    vbmetaBlob: result.vbmetaBlob,
    saltHex,
    digestHex: toHex(digest),
    verification,
  };
}

async function rebuildVbmeta(
  vbmetaFile: File,
  regularArtifacts: RebuildArtifact[],
  options: RebuildOptions,
): Promise<RebuildArtifact> {
  const log = (level: LogLevel, message: string) =>
    options.onLog?.({ level, message, at: Date.now() });

  const originalInfo = await inspectFile(vbmetaFile);
  const originalBlob = await readVbmetaBlob(vbmetaFile);
  log(
    'info',
    `vbmeta：算法 ${originalInfo.algorithm}，回滚索引 ${originalInfo.header.rollbackIndex}，` +
      `标志 ${originalInfo.header.flags}，原有描述符 ${originalInfo.descriptors.length} 条`,
  );

  const key = resolveKey(options.keys, originalInfo.algorithm, options.preferredKeyId);
  if (originalInfo.algorithm !== 'NONE' && !key) {
    throw new Error(`没有与 vbmeta 算法 ${originalInfo.algorithm} 匹配的私钥`);
  }

  options.onProgress?.({ stage: '重建 vbmeta', detail: '合并分区描述符并签名', ratio: null });

  const blob = buildVbmetaImage({
    paddingSize: 4096,
    signing: {
      algorithm: originalInfo.algorithm,
      key: key?.bytes,
      rollbackIndex: originalInfo.header.rollbackIndex,
      flags: originalInfo.header.flags,
      rollbackIndexLocation: 0,
      // The original vbmeta contributes every descriptor it already had; the freshly
      // signed partitions override theirs by (descriptor class, partition name).
      includeDescriptorsFrom: [
        originalBlob,
        ...regularArtifacts.map((item) => item.vbmetaBlob),
      ],
    },
  });

  const verification = await inspectFile(new Blob([blob]));
  if (originalInfo.algorithm !== 'NONE' && verification.signature !== 'valid') {
    throw new Error(`vbmeta 重建后签名校验未通过：${verification.signature}`);
  }
  log('success', `vbmeta：重建完成，输出 ${blob.length} 字节，描述符 ${verification.descriptors.length} 条`);

  return {
    filename: 'vbmeta.img',
    partitionName: 'vbmeta',
    kind: 'vbmeta',
    blob: new Blob([blob]),
    vbmetaBlob: blob,
    saltHex: '',
    digestHex: '',
    verification,
  };
}

/**
 * The browser equivalent of `rebuild_avb.py`. Nothing on disk is touched: the original
 * files stay untouched and the rebuilt images are returned as downloadable blobs.
 */
export async function rebuildAvb(options: RebuildOptions): Promise<RebuildResult> {
  const log = (level: LogLevel, message: string) =>
    options.onLog?.({ level, message, at: Date.now() });

  log('info', `=== AVB 重建开始（${options.chainedMode ? '链式模式' : '非链式模式'}）===`);

  const plans: PartitionPlan[] = [];
  for (const input of options.partitions) {
    options.onProgress?.({ stage: `解析 ${input.name}`, detail: input.file.name, ratio: null });
    plans.push(await planPartition(input));
  }

  const chained = plans.filter((plan) => plan.kind === 'chained');
  const regular = plans.filter((plan) => plan.kind === 'regular');
  const skipped: PartitionPlan[] = [];

  if (options.chainedMode) {
    if (regular.length > 0) {
      log(
        'warning',
        `链式模式下跳过普通分区：${regular.map((plan) => plan.name).join('、')}（它们需要 vbmeta.img）`,
      );
      skipped.push(...regular);
    }
    if (chained.length === 0) {
      throw new Error('链式模式下未发现任何自带签名的分区');
    }
  } else if (regular.length > 0 && !options.vbmetaFile) {
    throw new Error('发现普通分区但缺少 vbmeta.img；若只处理链式分区请切换到链式模式');
  }

  const active = options.chainedMode ? chained : plans;
  const artifacts: RebuildArtifact[] = [];
  for (const plan of active) {
    if (options.signal?.aborted) throw new Error('操作已取消');
    artifacts.push(await rebuildPartition(plan, options));
  }

  if (!options.chainedMode && regular.length > 0 && options.vbmetaFile) {
    const regularArtifacts = artifacts.filter((artifact) =>
      regular.some((plan) => plan.name === artifact.partitionName),
    );
    artifacts.push(await rebuildVbmeta(options.vbmetaFile, regularArtifacts, options));
  }

  log('success', `=== 重建完成，共产出 ${artifacts.length} 个文件 ===`);
  return { artifacts, plans, skipped };
}

/** Verifies a rebuilt partition by re-reading its payload and recomputing the digest. */
export async function verifyArtifact(artifact: RebuildArtifact): Promise<boolean> {
  const info = artifact.verification;
  const descriptor = info.descriptors.find(
    (candidate) => candidate.type === 'hash' && candidate.partitionName === artifact.partitionName,
  ) as HashDescriptor | undefined;
  if (!descriptor || !info.footer) return false;

  const salt = new Uint8Array(descriptor.salt.length / 2);
  for (let index = 0; index < salt.length; index += 1) {
    salt[index] = Number.parseInt(descriptor.salt.slice(index * 2, index * 2 + 2), 16);
  }
  const payload = await readSlice(artifact.blob, 0, descriptor.imageSize);
  const digest = await digestFile(
    new Blob([payload]),
    descriptor.hashAlgorithm,
    salt,
    descriptor.imageSize,
  );
  return toHex(digest) === descriptor.digest;
}

export function describeRebuildError(error: unknown): string {
  return errorMessage(error);
}

/**
 * 2026-08-28 07:25
 * 实现 AVB WASM 核心返回结构在 TypeScript 侧的类型镜像
 * by white 2026
 */

export type SignatureCheck =
  | 'unsigned'
  | 'valid'
  | 'digestMismatch'
  | 'signatureMismatch';

export interface AvbFooter {
  versionMajor: number;
  versionMinor: number;
  originalImageSize: number;
  vbmetaOffset: number;
  vbmetaSize: number;
}

export interface VbmetaHeader {
  requiredLibavbVersionMajor: number;
  requiredLibavbVersionMinor: number;
  authenticationDataBlockSize: number;
  auxiliaryDataBlockSize: number;
  algorithmType: number;
  hashOffset: number;
  hashSize: number;
  signatureOffset: number;
  signatureSize: number;
  publicKeyOffset: number;
  publicKeySize: number;
  publicKeyMetadataOffset: number;
  publicKeyMetadataSize: number;
  descriptorsOffset: number;
  descriptorsSize: number;
  rollbackIndex: number;
  flags: number;
  rollbackIndexLocation: number;
  releaseString: string;
}

export interface HashDescriptor {
  type: 'hash';
  imageSize: number;
  hashAlgorithm: string;
  partitionName: string;
  salt: string;
  digest: string;
  flags: number;
}

export interface HashtreeDescriptor {
  type: 'hashtree';
  dmVerityVersion: number;
  imageSize: number;
  treeOffset: number;
  treeSize: number;
  dataBlockSize: number;
  hashBlockSize: number;
  fecNumRoots: number;
  fecOffset: number;
  fecSize: number;
  hashAlgorithm: string;
  partitionName: string;
  salt: string;
  rootDigest: string;
  flags: number;
}

export interface ChainDescriptor {
  type: 'chain';
  partitionName: string;
  rollbackIndexLocation: number;
  publicKeySha1: string;
  flags: number;
}

export interface PropDescriptor {
  type: 'prop';
  key: string;
  value: string;
}

export interface KernelCmdlineDescriptor {
  type: 'kernelCmdline';
  flags: number;
  kernelCmdline: string;
}

export interface UnknownDescriptor {
  type: 'unknown';
  tag: number;
  data: string;
}

export type AvbDescriptor =
  | HashDescriptor
  | HashtreeDescriptor
  | ChainDescriptor
  | PropDescriptor
  | KernelCmdlineDescriptor
  | UnknownDescriptor;

export interface ImageInfo {
  imageSize: number;
  footer: AvbFooter | null;
  vbmetaOffset: number;
  vbmetaSize: number;
  header: VbmetaHeader;
  algorithm: string;
  /** True when the image verifies on its own — the source tooling's "链式分区". */
  selfSigned: boolean;
  publicKeySha1: string | null;
  publicKeySha256: string | null;
  descriptors: AvbDescriptor[];
  signature: SignatureCheck;
  /** The report rendered in `avbtool info_image` format. */
  text: string;
}

export interface AlgorithmInfo {
  name: string;
  algorithmType: number;
  hash: string;
  keyBits: number;
  signatureBytes: number;
  publicKeyBytes: number;
}

export interface KeyInfo {
  keyBits: number;
  hasPrivateParts: boolean;
  publicKeyBytes: number;
  publicKeySha1: string;
  publicKeySha256: string;
  algorithms: string[];
}

export interface ErasePlan {
  newSize: number;
  removedBytes: number;
  keptHashtree: boolean;
}

export interface FooterLayout {
  partitionSize: number;
  originalImageSize: number;
  imagePadding: number;
  vbmetaOffset: number;
  vbmetaSize: number;
  dontCareBytes: number;
  blockSize: number;
  maxImageSize: number;
}

export interface HashtreeLayout {
  plan: FooterLayout;
  treeOffset: number;
  treeSize: number;
  rootDigest: string;
}

export interface PartitionCheck {
  partitionName: string;
  kind: string;
  expected: string;
  actual: string;
  matched: boolean;
}

export interface PropSpec {
  key: string;
  value: string;
}

export interface ChainPartitionSpec {
  partitionName: string;
  rollbackIndexLocation: number;
  publicKey: Uint8Array;
  doNotUseAb?: boolean;
}

/** Shared signing inputs for every command that emits a vbmeta struct. */
export interface SigningRequest {
  algorithm: string;
  /** PEM or DER private key bytes; empty for algorithm `NONE`. */
  key?: Uint8Array;
  publicKeyMetadata?: Uint8Array;
  rollbackIndex?: number;
  flags?: number;
  rollbackIndexLocation?: number;
  props?: PropSpec[];
  kernelCmdlines?: string[];
  chainPartitions?: ChainPartitionSpec[];
  /** vbmeta structs to inherit descriptors from, not whole partition images. */
  includeDescriptorsFrom?: Uint8Array[];
  releaseString?: string;
  appendToReleaseString?: string;
}

export interface HashFooterRequest {
  partitionName: string;
  partitionSize?: number;
  dynamicPartitionSize?: boolean;
  hashAlgorithm?: string;
  imageSize: number;
  digest: Uint8Array;
  /** Hex encoding of the salt that produced `digest`. */
  salt: string;
  doNotUseAb?: boolean;
  usePersistentDigest?: boolean;
  blockSize?: number;
  signing: SigningRequest;
}

export interface HashtreeFooterRequest {
  partitionName: string;
  partitionSize?: number;
  hashAlgorithm?: string;
  salt: string;
  blockSize?: number;
  doNotUseAb?: boolean;
  checkAtMostOnce?: boolean;
  usePersistentRootDigest?: boolean;
  noHashtree?: boolean;
  signing: SigningRequest;
}

export interface MakeVbmetaRequest {
  paddingSize?: number;
  signing: SigningRequest;
}

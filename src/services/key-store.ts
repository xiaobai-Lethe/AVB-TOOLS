/**
 * 2026-08-28 07:50
 * 实现签名密钥库：内置 AOSP 测试密钥、用户导入密钥与按算法自动匹配
 * by white 2026
 *
 * 私钥只存在于当前标签页的内存中，不写入 localStorage，也不离开本机。
 */
import testkeyRsa2048 from '../../keys/testkey_rsa2048.pem?raw';
import testkeyRsa4096 from '../../keys/testkey_rsa4096.pem?raw';
import { describePrivateKey, errorMessage, publicKeyBlob, type Bytes } from './avb-core';
import type { KeyInfo } from '../types/avb';

export interface SigningKey {
  id: string;
  label: string;
  /** Where the key came from, so the UI can warn about the public test keys. */
  origin: 'builtin' | 'imported';
  bytes: Bytes;
  info: KeyInfo;
}

const encoder = new TextEncoder();

const BUILTIN_SOURCES: { id: string; label: string; pem: string }[] = [
  { id: 'testkey_rsa4096', label: 'testkey_rsa4096.pem', pem: testkeyRsa4096 },
  { id: 'testkey_rsa2048', label: 'testkey_rsa2048.pem', pem: testkeyRsa2048 },
];

/**
 * The two AOSP test keys the desktop tool ships with. They are public keys in every
 * sense that matters — anything signed with them is only accepted by a device whose
 * `avb_custom_key` or vbmeta already trusts them.
 */
export function builtinKeys(): SigningKey[] {
  return BUILTIN_SOURCES.map((source) => {
    const bytes = encoder.encode(source.pem);
    return {
      id: source.id,
      label: source.label,
      origin: 'builtin' as const,
      bytes,
      info: describePrivateKey(bytes),
    };
  });
}

export function importKey(label: string, bytes: Bytes): SigningKey {
  const info = describePrivateKey(bytes);
  if (!info.hasPrivateParts) {
    throw new Error('该文件只包含公钥，无法用于签名');
  }
  return {
    id: `imported:${label}:${info.publicKeySha1}`,
    label,
    origin: 'imported',
    bytes,
    info,
  };
}

export async function importKeyFile(file: File): Promise<SigningKey> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  try {
    return importKey(file.name, bytes);
  } catch (error) {
    throw new Error(`导入 ${file.name} 失败：${errorMessage(error)}`);
  }
}

/** Number of key bits an algorithm name implies, e.g. `SHA256_RSA4096` → 4096. */
export function algorithmKeyBits(algorithm: string): number | null {
  const match = /RSA(\d+)$/.exec(algorithm.toUpperCase());
  return match ? Number.parseInt(match[1], 10) : null;
}

/**
 * Picks the key an algorithm needs, preferring an explicit choice and otherwise
 * matching on key size the way `rebuild_avb.py` does.
 */
export function resolveKey(
  keys: SigningKey[],
  algorithm: string,
  preferredId?: string | null,
): SigningKey | null {
  const bits = algorithmKeyBits(algorithm);
  if (bits === null) return null;

  if (preferredId) {
    const preferred = keys.find((key) => key.id === preferredId);
    if (preferred && preferred.info.keyBits === bits) return preferred;
  }
  return (
    keys.find((key) => key.origin === 'imported' && key.info.keyBits === bits) ??
    keys.find((key) => key.info.keyBits === bits) ??
    null
  );
}

export function publicKeyFor(key: SigningKey): Bytes {
  return publicKeyBlob(key.bytes);
}

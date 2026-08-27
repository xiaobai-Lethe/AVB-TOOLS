/**
 * 2026-08-28 08:33
 * 实现字节、时间与摘要文本的展示格式化
 * by white 2026
 */

const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];

export function formatBytes(bytes: number, fractionDigits = 2): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes < 1024) return `${bytes} B`;
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < BYTE_UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(fractionDigits)} ${BYTE_UNITS[unit]}`;
}

/** Byte counts stay exact next to their human-readable form, because AVB offsets matter. */
export function formatExactBytes(bytes: number): string {
  return `${bytes.toLocaleString('en-US')} 字节 · ${formatBytes(bytes)}`;
}

export function formatClockTime(timestamp: number): string {
  return new Date(timestamp).toLocaleTimeString('zh-CN', { hour12: false });
}

/** Shortens a digest for inline display while keeping both ends recognisable. */
export function shortenHex(hex: string, keep = 12): string {
  if (hex.length <= keep * 2 + 1) return hex;
  return `${hex.slice(0, keep)}…${hex.slice(-keep)}`;
}

export function describeFlags(flags: number): string {
  if (flags === 0) return '0';
  const parts: string[] = [];
  if (flags & 1) parts.push('HASHTREE_DISABLED');
  if (flags & 2) parts.push('VERIFICATION_DISABLED');
  const known = flags & ~3;
  if (known !== 0) parts.push(`0x${known.toString(16)}`);
  return `${flags}（${parts.join(' | ')}）`;
}

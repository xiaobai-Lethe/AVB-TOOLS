/**
 * 2026-08-28 08:40
 * 实现状态标记：颜色、图标与文本三重编码，不依赖颜色单独传达状态
 * by white 2026
 */
import type { ReactNode } from 'react';
import { CheckCircle2, CircleAlert, CircleSlash, Info, ShieldCheck, ShieldX } from 'lucide-react';
import type { SignatureCheck } from '../types/avb';

export type ChipTone = 'neutral' | 'success' | 'warning' | 'danger' | 'info';

const TONE_CLASS: Record<ChipTone, string> = {
  neutral: '',
  success: 'is-success',
  warning: 'is-warning',
  danger: 'is-danger',
  info: 'is-info',
};

export function StatusChip({
  tone = 'neutral',
  icon,
  children,
}: {
  tone?: ChipTone;
  icon?: ReactNode;
  children: ReactNode;
}) {
  return (
    <span className={`status-chip ${TONE_CLASS[tone]}`.trim()}>
      {icon}
      <span>{children}</span>
    </span>
  );
}

const SIGNATURE_PRESENTATION: Record<
  SignatureCheck,
  { tone: ChipTone; label: string; icon: ReactNode }
> = {
  valid: {
    tone: 'success',
    label: '签名有效',
    icon: <ShieldCheck aria-hidden="true" />,
  },
  unsigned: {
    tone: 'neutral',
    label: '未签名（算法 NONE）',
    icon: <CircleSlash aria-hidden="true" />,
  },
  digestMismatch: {
    tone: 'danger',
    label: '摘要不匹配',
    icon: <CircleAlert aria-hidden="true" />,
  },
  signatureMismatch: {
    tone: 'danger',
    label: '签名与内嵌公钥不匹配',
    icon: <ShieldX aria-hidden="true" />,
  },
};

export function SignatureChip({ signature }: { signature: SignatureCheck }) {
  const presentation = SIGNATURE_PRESENTATION[signature];
  return (
    <StatusChip tone={presentation.tone} icon={presentation.icon}>
      {presentation.label}
    </StatusChip>
  );
}

export function PartitionKindChip({ selfSigned }: { selfSigned: boolean }) {
  return selfSigned ? (
    <StatusChip tone="info" icon={<ShieldCheck aria-hidden="true" />}>
      链式分区（自带签名）
    </StatusChip>
  ) : (
    <StatusChip tone="neutral" icon={<Info aria-hidden="true" />}>
      普通分区（依赖 vbmeta）
    </StatusChip>
  );
}

export function MatchChip({ matched, label }: { matched: boolean; label?: string }) {
  return matched ? (
    <StatusChip tone="success" icon={<CheckCircle2 aria-hidden="true" />}>
      {label ?? '一致'}
    </StatusChip>
  ) : (
    <StatusChip tone="danger" icon={<CircleAlert aria-hidden="true" />}>
      {label ?? '不一致'}
    </StatusChip>
  );
}

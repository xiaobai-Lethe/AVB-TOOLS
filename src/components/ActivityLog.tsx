/**
 * 2026-08-28 08:50
 * 实现固定深色日志控制台：等宽输出、语义级别与复制/清空
 * by white 2026
 */
import { useEffect, useRef } from 'react';
import { Button, Tooltip } from '@arco-design/web-react';
import { Copy, Trash2 } from 'lucide-react';
import { formatClockTime } from '../utils/format';
import type { RebuildLogEntry } from '../services/rebuild';

const LEVEL_CLASS: Record<RebuildLogEntry['level'], string> = {
  info: 'is-info',
  success: 'is-success',
  warning: 'is-warning',
  danger: 'is-danger',
};

export function ActivityLog({
  entries,
  onClear,
}: {
  entries: RebuildLogEntry[];
  onClear: () => void;
}) {
  const bodyRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const body = bodyRef.current;
    if (!body) return;
    // Log rows never animate; the console just follows the newest line.
    body.scrollTop = body.scrollHeight;
  }, [entries.length]);

  const copyAll = async () => {
    const text = entries
      .map((entry) => `${formatClockTime(entry.at)}  ${entry.message}`)
      .join('\n');
    await navigator.clipboard.writeText(text);
  };

  return (
    <section className="log-console" aria-label="操作日志">
      <header className="log-console-head">
        <span>操作日志 · {entries.length} 条</span>
        <span style={{ display: 'flex', gap: 4 }}>
          <Tooltip content="复制全部日志">
            <Button
              size="mini"
              type="text"
              aria-label="复制全部日志"
              disabled={entries.length === 0}
              icon={<Copy aria-hidden="true" />}
              onClick={copyAll}
            />
          </Tooltip>
          <Tooltip content="清空日志">
            <Button
              size="mini"
              type="text"
              aria-label="清空日志"
              disabled={entries.length === 0}
              icon={<Trash2 aria-hidden="true" />}
              onClick={onClear}
            />
          </Tooltip>
        </span>
      </header>
      <div className="log-console-body" ref={bodyRef} role="log" aria-live="polite">
        {entries.length === 0 ? (
          <p style={{ margin: 0, color: 'var(--console-muted)' }}>
            尚无操作记录。选择镜像并开始重建后，每一步协议动作都会记录在这里。
          </p>
        ) : (
          entries.map((entry, index) => (
            <p className={`log-line ${LEVEL_CLASS[entry.level]}`} key={`${entry.at}-${index}`}>
              <time dateTime={new Date(entry.at).toISOString()}>{formatClockTime(entry.at)}</time>
              <span>{entry.message}</span>
            </p>
          ))
        )}
      </div>
    </section>
  );
}

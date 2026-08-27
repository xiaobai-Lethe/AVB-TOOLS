/**
 * 2026-08-28 08:44
 * 实现分区镜像文件槽位：点击选择、拖放、状态回显与清除
 * by white 2026
 */
import { useRef, useState, type ReactNode } from 'react';
import { Button, Tooltip } from '@arco-design/web-react';
import { FileCheck2, FilePlus2, X } from 'lucide-react';
import { formatBytes } from '../utils/format';

export interface FileSlotProps {
  label: string;
  hint: string;
  file: File | null;
  disabled?: boolean;
  accept?: string;
  meta?: ReactNode;
  onSelect: (file: File) => void;
  onClear: () => void;
}

export function FileSlot({
  label,
  hint,
  file,
  disabled = false,
  accept = '.img,.bin,application/octet-stream',
  meta,
  onSelect,
  onClear,
}: FileSlotProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragOver, setDragOver] = useState(false);

  const classes = ['file-slot'];
  if (file) classes.push('is-filled');
  if (dragOver) classes.push('is-dragover');

  return (
    <div
      className={classes.join(' ')}
      onDragOver={(event) => {
        if (disabled) return;
        event.preventDefault();
        setDragOver(true);
      }}
      onDragLeave={() => setDragOver(false)}
      onDrop={(event) => {
        if (disabled) return;
        event.preventDefault();
        setDragOver(false);
        const dropped = event.dataTransfer.files[0];
        if (dropped) onSelect(dropped);
      }}
    >
      <input
        ref={inputRef}
        type="file"
        accept={accept}
        hidden
        onChange={(event) => {
          const selected = event.target.files?.[0];
          if (selected) onSelect(selected);
          event.target.value = '';
        }}
      />

      <button
        type="button"
        className="file-slot-main"
        disabled={disabled}
        onClick={() => inputRef.current?.click()}
      >
        <span className="file-slot-head">
          {file ? <FileCheck2 aria-hidden="true" /> : <FilePlus2 aria-hidden="true" />}
          {label}
        </span>
        <span className="file-slot-name">{file ? file.name : hint}</span>
        <span className="file-slot-meta">
          {file ? (
            <>
              <span className="mono">{formatBytes(file.size)}</span>
              {meta}
            </>
          ) : (
            <span>点击选择或拖放文件</span>
          )}
        </span>
      </button>

      {file ? (
        <div className="file-slot-clear">
          <span className="mono">{file.size.toLocaleString('en-US')} 字节</span>
          <Tooltip content={`移除 ${label}`}>
            <Button
              size="mini"
              type="text"
              disabled={disabled}
              aria-label={`移除 ${label}`}
              icon={<X aria-hidden="true" />}
              onClick={onClear}
            />
          </Tooltip>
        </div>
      ) : null}
    </div>
  );
}

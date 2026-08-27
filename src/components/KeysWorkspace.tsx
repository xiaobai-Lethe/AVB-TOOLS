/**
 * 2026-08-28 09:30
 * 实现密钥工作台：内置测试密钥、导入私钥、公钥 blob 导出与指纹核对
 * by white 2026
 */
import { useRef } from 'react';
import { Button, Message, Table, Tooltip } from '@arco-design/web-react';
import { Download, KeyRound, Trash2, Upload } from 'lucide-react';
import { StatusChip } from './StatusChip';
import { downloadBlob, errorMessage } from '../services/avb-core';
import { importKeyFile, publicKeyFor, type SigningKey } from '../services/key-store';
import { shortenHex } from '../utils/format';
import type { RebuildLogEntry } from '../services/rebuild';

export interface KeysWorkspaceProps {
  keys: SigningKey[];
  onImport: (key: SigningKey) => void;
  onRemove: (id: string) => void;
  onLog: (entry: RebuildLogEntry) => void;
}

export function KeysWorkspace({ keys, onImport, onRemove, onLog }: KeysWorkspaceProps) {
  const inputRef = useRef<HTMLInputElement>(null);

  const handleFiles = async (files: FileList) => {
    for (const file of Array.from(files)) {
      try {
        const key = await importKeyFile(file);
        onImport(key);
        onLog({
          level: 'success',
          at: Date.now(),
          message: `导入密钥 ${key.label}：RSA${key.info.keyBits}，公钥 SHA1 ${key.info.publicKeySha1}`,
        });
        Message.success(`已导入 ${key.label}`);
      } catch (error) {
        const message = errorMessage(error);
        onLog({ level: 'danger', at: Date.now(), message });
        Message.error(message);
      }
    }
  };

  const rows = keys.map((key) => ({ ...key, key: key.id }));

  return (
    <div className="workspace">
      <section className="work-panel">
        <header className="panel-head">
          <div className="panel-title">
            <h2>签名密钥</h2>
          </div>
          <div className="panel-tools">
            <input
              ref={inputRef}
              type="file"
              accept=".pem,.key,.der,application/x-pem-file"
              multiple
              hidden
              onChange={(event) => {
                if (event.target.files) void handleFiles(event.target.files);
                event.target.value = '';
              }}
            />
            <Button
              type="primary"
              size="small"
              icon={<Upload aria-hidden="true" />}
              onClick={() => inputRef.current?.click()}
            >
              导入私钥
            </Button>
          </div>
        </header>
        <div className="panel-body is-flush">
          <Table
            size="mini"
            border={{ wrapper: true, cell: false }}
            pagination={false}
            data={rows}
            rowKey="id"
            noDataElement={<span style={{ fontSize: 11 }}>没有可用密钥</span>}
            columns={[
              {
                title: '名称',
                dataIndex: 'label',
                render: (value: string, row: SigningKey) => (
                  <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <KeyRound
                      aria-hidden="true"
                      style={{ width: 14, height: 14, color: 'var(--text-tertiary)' }}
                    />
                    <span className="truncate">{value}</span>
                    {row.origin === 'builtin' ? (
                      <StatusChip tone="warning">内置测试密钥</StatusChip>
                    ) : (
                      <StatusChip tone="success">已导入</StatusChip>
                    )}
                  </span>
                ),
              },
              {
                title: '位数',
                dataIndex: 'info.keyBits',
                width: 90,
                render: (_: unknown, row: SigningKey) => (
                  <span className="numeric">RSA{row.info.keyBits}</span>
                ),
              },
              {
                title: '支持算法',
                dataIndex: 'info.algorithms',
                width: 220,
                render: (_: unknown, row: SigningKey) => (
                  <span className="mono truncate" style={{ display: 'block', fontSize: 10 }}>
                    {row.info.algorithms.join(' · ')}
                  </span>
                ),
              },
              {
                title: '公钥 SHA1',
                dataIndex: 'info.publicKeySha1',
                render: (_: unknown, row: SigningKey) => (
                  <Tooltip content={row.info.publicKeySha1}>
                    <span className="mono">{shortenHex(row.info.publicKeySha1, 10)}</span>
                  </Tooltip>
                ),
              },
              {
                title: '操作',
                dataIndex: 'actions',
                width: 190,
                render: (_: unknown, row: SigningKey) => (
                  <span style={{ display: 'flex', gap: 6 }}>
                    <Button
                      size="mini"
                      icon={<Download aria-hidden="true" />}
                      onClick={() => {
                        const blob = new Blob([publicKeyFor(row)]);
                        downloadBlob(blob, `${row.label.replace(/\.[^.]+$/, '')}.avbpubkey`);
                        onLog({
                          level: 'info',
                          at: Date.now(),
                          message: `导出 ${row.label} 的公钥 blob（${blob.size} 字节）`,
                        });
                      }}
                    >
                      导出公钥
                    </Button>
                    {row.origin === 'imported' ? (
                      <Button
                        size="mini"
                        status="danger"
                        aria-label={`移除 ${row.label}`}
                        icon={<Trash2 aria-hidden="true" />}
                        onClick={() => onRemove(row.id)}
                      />
                    ) : null}
                  </span>
                ),
              },
            ]}
          />
        </div>
      </section>
    </div>
  );
}

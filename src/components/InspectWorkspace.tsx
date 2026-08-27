/**
 * 2026-08-28 09:20
 * 实现镜像检查工作台：footer / vbmeta 头部 / 描述符 / 签名状态与 avbtool 原格式报告
 * by white 2026
 */
import { useState } from 'react';
import { Alert, Button, Message, Tooltip } from '@arco-design/web-react';
import { Copy } from 'lucide-react';
import { FileSlot } from './FileSlot';
import { DescriptorTable } from './DescriptorTable';
import { PartitionKindChip, SignatureChip, StatusChip } from './StatusChip';
import { errorMessage, inspectFile } from '../services/avb-core';
import { describeFlags, formatExactBytes, shortenHex } from '../utils/format';
import type { ImageInfo } from '../types/avb';
import type { RebuildLogEntry } from '../services/rebuild';

export function InspectWorkspace({ onLog }: { onLog: (entry: RebuildLogEntry) => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [info, setInfo] = useState<ImageInfo | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const select = async (selected: File) => {
    setFile(selected);
    setInfo(null);
    setFailure(null);
    setBusy(true);
    try {
      const parsed = await inspectFile(selected);
      setInfo(parsed);
      onLog({
        level: 'info',
        at: Date.now(),
        message: `检查 ${selected.name}：${parsed.algorithm}，${parsed.descriptors.length} 条描述符，签名 ${parsed.signature}`,
      });
    } catch (error) {
      const message = errorMessage(error);
      setFailure(message);
      onLog({ level: 'danger', at: Date.now(), message: `检查 ${selected.name} 失败：${message}` });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="workspace">
      <div className={info ? 'workspace-grid' : 'workspace-grid is-single'}>
        <div className="workspace-primary">
          <section className="work-panel">
            <header className="panel-head">
              <div className="panel-title">
                <h2>镜像检查</h2>
              </div>
            </header>
            <div className="panel-body">
              <div className="file-grid">
                <FileSlot
                  label="任意分区镜像"
                  hint="boot.img / init_boot.img / vbmeta.img / system.img …"
                  file={file}
                  disabled={busy}
                  meta={info ? <span>{info.algorithm}</span> : busy ? <span>解析中…</span> : null}
                  onSelect={(selected) => void select(selected)}
                  onClear={() => {
                    setFile(null);
                    setInfo(null);
                    setFailure(null);
                  }}
                />
              </div>
              {failure ? <Alert type="error" title="解析失败" content={failure} /> : null}
              {info ? (
                <div className="chip-row">
                  <SignatureChip signature={info.signature} />
                  <PartitionKindChip selfSigned={info.selfSigned} />
                  <StatusChip tone="info">{info.algorithm}</StatusChip>
                  <StatusChip>
                    libavb {info.header.requiredLibavbVersionMajor}.
                    {info.header.requiredLibavbVersionMinor}
                  </StatusChip>
                  {info.footer ? (
                    <StatusChip>
                      footer {info.footer.versionMajor}.{info.footer.versionMinor}
                    </StatusChip>
                  ) : (
                    <StatusChip tone="warning">无 AVB footer（裸 vbmeta）</StatusChip>
                  )}
                </div>
              ) : null}
            </div>
          </section>

          {info ? (
            <section className="work-panel">
              <header className="panel-head">
                <div className="panel-title">
                  <h2>描述符</h2>
                  <p>{info.descriptors.length} 条，按镜像中的存储顺序</p>
                </div>
              </header>
              <div className="panel-body is-flush">
                <DescriptorTable descriptors={info.descriptors} />
              </div>
            </section>
          ) : null}

          {info ? (
            <section className="work-panel">
              <header className="panel-head">
                <div className="panel-title">
                  <h2>avbtool 报告</h2>
                  <p>与桌面 avbtool info_image 的输出格式一致，便于逐行比对</p>
                </div>
                <div className="panel-tools">
                  <Tooltip content="复制报告">
                    <Button
                      size="small"
                      icon={<Copy aria-hidden="true" />}
                      onClick={async () => {
                        await navigator.clipboard.writeText(info.text);
                        Message.success('报告已复制');
                      }}
                    >
                      复制
                    </Button>
                  </Tooltip>
                </div>
              </header>
              <div className="panel-body">
                <pre className="console-report">{info.text}</pre>
              </div>
            </section>
          ) : null}
        </div>

        {info ? (
          <aside className="workspace-inspector">
            <section className="work-panel">
              <header className="panel-head">
                <div className="panel-title">
                  <h2>结构事实</h2>
                </div>
              </header>
              <div className="panel-body">
                <dl className="fact-list">
                  <dt>镜像大小</dt>
                  <dd>{formatExactBytes(info.imageSize)}</dd>
                  {info.footer ? (
                    <>
                      <dt>原始大小</dt>
                      <dd>{formatExactBytes(info.footer.originalImageSize)}</dd>
                      <dt>vbmeta 偏移</dt>
                      <dd>{info.footer.vbmetaOffset.toLocaleString('en-US')}</dd>
                    </>
                  ) : null}
                  <dt>vbmeta 长度</dt>
                  <dd>{formatExactBytes(info.vbmetaSize)}</dd>
                  <dt>认证块</dt>
                  <dd>{info.header.authenticationDataBlockSize.toLocaleString('en-US')} 字节</dd>
                  <dt>辅助块</dt>
                  <dd>{info.header.auxiliaryDataBlockSize.toLocaleString('en-US')} 字节</dd>
                  <dt>回滚索引</dt>
                  <dd>{info.header.rollbackIndex}</dd>
                  <dt>回滚位置</dt>
                  <dd>{info.header.rollbackIndexLocation}</dd>
                  <dt>标志</dt>
                  <dd>{describeFlags(info.header.flags)}</dd>
                  <dt>发布串</dt>
                  <dd className="mono">{info.header.releaseString}</dd>
                  {info.publicKeySha1 ? (
                    <>
                      <dt>公钥 SHA1</dt>
                      <dd className="mono" title={info.publicKeySha1}>
                        {shortenHex(info.publicKeySha1, 10)}
                      </dd>
                      <dt>公钥 SHA256</dt>
                      <dd className="mono" title={info.publicKeySha256 ?? ''}>
                        {shortenHex(info.publicKeySha256 ?? '', 10)}
                      </dd>
                    </>
                  ) : null}
                </dl>
              </div>
            </section>
          </aside>
        ) : null}
      </div>
    </div>
  );
}

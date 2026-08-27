/**
 * 2026-08-28 09:45
 * 实现高级操作工作台：add_hash_footer / add_hashtree_footer / make_vbmeta_image / erase_footer
 * by white 2026
 */
import { useMemo, useRef, useState } from 'react';
import {
  Alert,
  Button,
  Input,
  InputNumber,
  Select,
  Switch,
  Tabs,
  Tooltip,
} from '@arco-design/web-react';
import { Download, Play, Scissors, Upload } from 'lucide-react';
import { FileSlot } from './FileSlot';
import { SignatureChip, StatusChip } from './StatusChip';
import {
  algorithms as listAlgorithms,
  assembleHashtreePartition,
  assemblePartition,
  blockSize as coreBlockSize,
  buildHashFooter,
  buildHashtreeFooter,
  buildVbmetaImage,
  digestFile,
  downloadBlob,
  erasePlanForFile,
  errorMessage,
  inspectFile,
  randomSalt,
  readVbmetaBlob,
  readWhole,
  toHex,
} from '../services/avb-core';
import { resolveKey, type SigningKey } from '../services/key-store';
import { formatBytes, formatExactBytes } from '../utils/format';
import type { ImageInfo } from '../types/avb';
import type { RebuildLogEntry } from '../services/rebuild';

/** Building a Merkle tree needs the whole payload in WASM memory, so cap the input. */
const HASHTREE_MEMORY_LIMIT = 512 * 1024 * 1024;

export interface AdvancedWorkspaceProps {
  keys: SigningKey[];
  onLog: (entry: RebuildLogEntry) => void;
}

interface Outcome {
  filename: string;
  blob: Blob;
  info: ImageInfo | null;
  note: string;
}

export function AdvancedWorkspace({ keys, onLog }: AdvancedWorkspaceProps) {
  const [tab, setTab] = useState('hash');

  return (
    <div className="workspace">
      <section className="work-panel">
        <header className="panel-head">
          <div className="panel-title">
            <h2>高级操作</h2>
          </div>
        </header>
        <div className="panel-body">
          <Alert
            type="info"
            content="这些操作面向已经清楚自己要做什么的用户。如果只是想给修补后的 boot / init_boot 重新签名，请使用「智能重建」。"
          />
          <Tabs activeTab={tab} onChange={setTab} type="line">
            <Tabs.TabPane key="hash" title="add_hash_footer">
              <HashFooterForm keys={keys} onLog={onLog} />
            </Tabs.TabPane>
            <Tabs.TabPane key="hashtree" title="add_hashtree_footer">
              <HashtreeFooterForm keys={keys} onLog={onLog} />
            </Tabs.TabPane>
            <Tabs.TabPane key="vbmeta" title="make_vbmeta_image">
              <MakeVbmetaForm keys={keys} onLog={onLog} />
            </Tabs.TabPane>
            <Tabs.TabPane key="erase" title="erase_footer">
              <EraseFooterForm onLog={onLog} />
            </Tabs.TabPane>
          </Tabs>
        </div>
      </section>
    </div>
  );
}

function OutcomePanel({ outcome }: { outcome: Outcome | null }) {
  if (!outcome) return null;
  return (
    <section className="work-panel" style={{ marginTop: 12 }}>
      <header className="panel-head">
        <div className="panel-title">
          <h2>产出</h2>
          <p>{outcome.note}</p>
        </div>
        <div className="panel-tools">
          <Button
            type="primary"
            size="small"
            icon={<Download aria-hidden="true" />}
            onClick={() => downloadBlob(outcome.blob, outcome.filename)}
          >
            下载 {outcome.filename}
          </Button>
        </div>
      </header>
      <div className="panel-body">
        <div className="chip-row">
          <StatusChip>{formatBytes(outcome.blob.size)}</StatusChip>
          {outcome.info ? <SignatureChip signature={outcome.info.signature} /> : null}
          {outcome.info ? (
            <StatusChip tone="info">{outcome.info.algorithm}</StatusChip>
          ) : null}
          {outcome.info ? (
            <StatusChip>{outcome.info.descriptors.length} 条描述符</StatusChip>
          ) : null}
        </div>
        {outcome.info ? <pre className="console-report">{outcome.info.text}</pre> : null}
      </div>
    </section>
  );
}

function useAlgorithmOptions() {
  return useMemo(
    () =>
      listAlgorithms().map((algorithm) => ({
        label: `${algorithm.name}${algorithm.keyBits > 0 ? ` · RSA${algorithm.keyBits}` : ' · 不签名'}`,
        value: algorithm.name,
      })),
    [],
  );
}

function KeySelect({
  keys,
  algorithm,
  value,
  onChange,
  disabled,
}: {
  keys: SigningKey[];
  algorithm: string;
  value: string | null;
  onChange: (id: string | null) => void;
  disabled?: boolean;
}) {
  if (algorithm === 'NONE') return null;
  return (
    <div className="setting-field">
      <label className="setting-label" htmlFor="advanced-key">
        签名密钥
      </label>
      <Select
        id="advanced-key"
        placeholder="按算法自动匹配"
        allowClear
        disabled={disabled}
        value={value ?? undefined}
        options={keys.map((key) => ({
          label: `${key.label} · RSA${key.info.keyBits}`,
          value: key.id,
        }))}
        onChange={(next) => onChange((next as string) ?? null)}
      />
    </div>
  );
}

function saltField(saltHex: string, setSaltHex: (value: string) => void, digestBytes: number) {
  return (
    <div className="setting-field">
      <label className="setting-label" htmlFor="advanced-salt">
        Salt（十六进制）
      </label>
      <Input
        id="advanced-salt"
        value={saltHex}
        placeholder="留空表示不使用 salt"
        onChange={setSaltHex}
        suffix={
          <Tooltip content={`生成 ${digestBytes} 字节随机 salt`}>
            <Button
              size="mini"
              type="text"
              aria-label="生成随机 salt"
              onClick={() => setSaltHex(toHex(randomSalt(digestBytes)))}
            >
              随机
            </Button>
          </Tooltip>
        }
      />
      <span className="setting-help">avbtool 默认使用与摘要等长的随机 salt。</span>
    </div>
  );
}

function digestBytesFor(hashAlgorithm: string): number {
  if (hashAlgorithm === 'sha512') return 64;
  if (hashAlgorithm === 'sha1') return 20;
  return 32;
}

function HashFooterForm({ keys, onLog }: AdvancedWorkspaceProps) {
  const algorithmOptions = useAlgorithmOptions();
  const [file, setFile] = useState<File | null>(null);
  const [partitionName, setPartitionName] = useState('boot');
  const [partitionSize, setPartitionSize] = useState<number>(64 * 1024 * 1024);
  const [dynamicSize, setDynamicSize] = useState(false);
  const [hashAlgorithm, setHashAlgorithm] = useState('sha256');
  const [algorithm, setAlgorithm] = useState('SHA256_RSA4096');
  const [keyId, setKeyId] = useState<string | null>(null);
  const [rollbackIndex, setRollbackIndex] = useState(0);
  const [saltHex, setSaltHex] = useState('');
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  const run = async () => {
    if (!file) return;
    setBusy(true);
    setFailure(null);
    setOutcome(null);
    try {
      const salt = saltHex.trim();
      const saltBytes = salt
        ? Uint8Array.from(salt.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16))
        : new Uint8Array(0);
      const digest = await digestFile(file, hashAlgorithm, saltBytes, file.size);

      const key = algorithm === 'NONE' ? null : resolveKey(keys, algorithm, keyId);
      if (algorithm !== 'NONE' && !key) throw new Error(`没有与 ${algorithm} 匹配的私钥`);

      const plan = buildHashFooter({
        partitionName,
        partitionSize: dynamicSize ? 0 : partitionSize,
        dynamicPartitionSize: dynamicSize,
        hashAlgorithm,
        imageSize: file.size,
        digest,
        salt,
        signing: { algorithm, key: key?.bytes, rollbackIndex },
      });
      const blob = assemblePartition(file, plan);
      const info = await inspectFile(blob);
      setOutcome({
        filename: `${partitionName}.img`,
        blob,
        info,
        note: `分区大小 ${formatExactBytes(plan.layout.partitionSize)}，vbmeta 偏移 ${plan.layout.vbmetaOffset}`,
      });
      onLog({
        level: 'success',
        at: Date.now(),
        message: `add_hash_footer ${partitionName}：输出 ${blob.size} 字节，摘要 ${toHex(digest)}`,
      });
    } catch (error) {
      const message = errorMessage(error);
      setFailure(message);
      onLog({ level: 'danger', at: Date.now(), message: `add_hash_footer 失败：${message}` });
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="file-grid" style={{ marginBottom: 12 }}>
        <FileSlot
          label="待签名镜像"
          hint="不带 footer 的裸镜像；已有 footer 会按其原始大小截断"
          file={file}
          disabled={busy}
          onSelect={setFile}
          onClear={() => setFile(null)}
        />
      </div>
      <div className="setting-grid">
        <div className="setting-field">
          <label className="setting-label" htmlFor="hash-partition">
            分区名
          </label>
          <Input id="hash-partition" value={partitionName} onChange={setPartitionName} disabled={busy} />
        </div>
        <div className="setting-field">
          <label className="setting-label" htmlFor="hash-partition-size">
            分区大小（字节）
          </label>
          <InputNumber
            id="hash-partition-size"
            value={partitionSize}
            min={0}
            step={4096}
            disabled={busy || dynamicSize}
            onChange={(value) => setPartitionSize(value ?? 0)}
          />
          <span className="setting-help" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Switch size="small" checked={dynamicSize} disabled={busy} onChange={setDynamicSize} />
            按镜像大小自动推算（--dynamic_partition_size）
          </span>
        </div>
        <div className="setting-field">
          <label className="setting-label" htmlFor="hash-algorithm">
            摘要算法
          </label>
          <Select
            id="hash-algorithm"
            value={hashAlgorithm}
            disabled={busy}
            options={[
              { label: 'sha256', value: 'sha256' },
              { label: 'sha512', value: 'sha512' },
              { label: 'sha1', value: 'sha1' },
            ]}
            onChange={(value) => setHashAlgorithm(value as string)}
          />
        </div>
        <div className="setting-field">
          <label className="setting-label" htmlFor="hash-signing">
            签名算法
          </label>
          <Select
            id="hash-signing"
            value={algorithm}
            disabled={busy}
            options={algorithmOptions}
            onChange={(value) => setAlgorithm(value as string)}
          />
        </div>
        <KeySelect keys={keys} algorithm={algorithm} value={keyId} onChange={setKeyId} disabled={busy} />
        <div className="setting-field">
          <label className="setting-label" htmlFor="hash-rollback">
            回滚索引
          </label>
          <InputNumber
            id="hash-rollback"
            value={rollbackIndex}
            min={0}
            disabled={busy}
            onChange={(value) => setRollbackIndex(value ?? 0)}
          />
        </div>
        {saltField(saltHex, setSaltHex, digestBytesFor(hashAlgorithm))}
      </div>
      <div className="inline-actions" style={{ marginTop: 12 }}>
        <Button
          type="primary"
          loading={busy}
          disabled={!file || busy}
          icon={<Play aria-hidden="true" />}
          onClick={() => void run()}
        >
          生成签名镜像
        </Button>
      </div>
      {failure ? <Alert type="error" content={failure} style={{ marginTop: 12 }} /> : null}
      <OutcomePanel outcome={outcome} />
    </>
  );
}

function HashtreeFooterForm({ keys, onLog }: AdvancedWorkspaceProps) {
  const algorithmOptions = useAlgorithmOptions();
  const [file, setFile] = useState<File | null>(null);
  const [partitionName, setPartitionName] = useState('system');
  const [partitionSize, setPartitionSize] = useState<number>(0);
  const [hashAlgorithm, setHashAlgorithm] = useState('sha256');
  const [algorithm, setAlgorithm] = useState('SHA256_RSA4096');
  const [keyId, setKeyId] = useState<string | null>(null);
  const [saltHex, setSaltHex] = useState('');
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  const tooLarge = file !== null && file.size > HASHTREE_MEMORY_LIMIT;

  const run = async () => {
    if (!file) return;
    setBusy(true);
    setFailure(null);
    setOutcome(null);
    try {
      const payload = await readWhole(file);
      const key = algorithm === 'NONE' ? null : resolveKey(keys, algorithm, keyId);
      if (algorithm !== 'NONE' && !key) throw new Error(`没有与 ${algorithm} 匹配的私钥`);

      const plan = buildHashtreeFooter(payload, {
        partitionName,
        partitionSize,
        hashAlgorithm,
        salt: saltHex.trim(),
        blockSize: coreBlockSize(),
        signing: { algorithm, key: key?.bytes },
      });
      const blob = assembleHashtreePartition(file, plan);
      const info = await inspectFile(blob);
      setOutcome({
        filename: `${partitionName}.img`,
        blob,
        info,
        note:
          `哈希树 ${plan.layout.treeSize} 字节 @ ${plan.layout.treeOffset}，` +
          `根摘要 ${toHex(plan.rootDigest)}`,
      });
      onLog({
        level: 'success',
        at: Date.now(),
        message: `add_hashtree_footer ${partitionName}：根摘要 ${toHex(plan.rootDigest)}`,
      });
    } catch (error) {
      const message = errorMessage(error);
      setFailure(message);
      onLog({ level: 'danger', at: Date.now(), message: `add_hashtree_footer 失败：${message}` });
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Alert
        type="warning"
        content="不生成 FEC 纠错数据——上游 avbtool 也需要外部 fec 程序。构建 Merkle 树需要把整个镜像读入内存，浏览器下建议不超过 512 MiB。"
        style={{ marginBottom: 12 }}
      />
      <div className="file-grid" style={{ marginBottom: 12 }}>
        <FileSlot
          label="待处理镜像"
          hint="system.img / vendor.img 等 dm-verity 分区"
          file={file}
          disabled={busy}
          onSelect={setFile}
          onClear={() => setFile(null)}
        />
      </div>
      {tooLarge ? (
        <Alert
          type="error"
          content={`镜像 ${formatBytes(file!.size)} 超过 ${formatBytes(HASHTREE_MEMORY_LIMIT)} 的浏览器内存上限。`}
          style={{ marginBottom: 12 }}
        />
      ) : null}
      <div className="setting-grid">
        <div className="setting-field">
          <label className="setting-label" htmlFor="tree-partition">
            分区名
          </label>
          <Input id="tree-partition" value={partitionName} onChange={setPartitionName} disabled={busy} />
        </div>
        <div className="setting-field">
          <label className="setting-label" htmlFor="tree-partition-size">
            分区大小（字节，0 表示紧凑输出）
          </label>
          <InputNumber
            id="tree-partition-size"
            value={partitionSize}
            min={0}
            step={4096}
            disabled={busy}
            onChange={(value) => setPartitionSize(value ?? 0)}
          />
        </div>
        <div className="setting-field">
          <label className="setting-label" htmlFor="tree-hash">
            摘要算法
          </label>
          <Select
            id="tree-hash"
            value={hashAlgorithm}
            disabled={busy}
            options={[
              { label: 'sha256', value: 'sha256' },
              { label: 'sha512', value: 'sha512' },
              { label: 'sha1', value: 'sha1' },
            ]}
            onChange={(value) => setHashAlgorithm(value as string)}
          />
        </div>
        <div className="setting-field">
          <label className="setting-label" htmlFor="tree-signing">
            签名算法
          </label>
          <Select
            id="tree-signing"
            value={algorithm}
            disabled={busy}
            options={algorithmOptions}
            onChange={(value) => setAlgorithm(value as string)}
          />
        </div>
        <KeySelect keys={keys} algorithm={algorithm} value={keyId} onChange={setKeyId} disabled={busy} />
        {saltField(saltHex, setSaltHex, digestBytesFor(hashAlgorithm))}
      </div>
      <div className="inline-actions" style={{ marginTop: 12 }}>
        <Button
          type="primary"
          loading={busy}
          disabled={!file || busy || tooLarge}
          icon={<Play aria-hidden="true" />}
          onClick={() => void run()}
        >
          生成哈希树镜像
        </Button>
      </div>
      {failure ? <Alert type="error" content={failure} style={{ marginTop: 12 }} /> : null}
      <OutcomePanel outcome={outcome} />
    </>
  );
}

function MakeVbmetaForm({ keys, onLog }: AdvancedWorkspaceProps) {
  const algorithmOptions = useAlgorithmOptions();
  const inputRef = useRef<HTMLInputElement>(null);
  const [sources, setSources] = useState<File[]>([]);
  const [algorithm, setAlgorithm] = useState('SHA256_RSA4096');
  const [keyId, setKeyId] = useState<string | null>(null);
  const [rollbackIndex, setRollbackIndex] = useState(0);
  const [flags, setFlags] = useState(0);
  const [paddingSize, setPaddingSize] = useState(4096);
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setFailure(null);
    setOutcome(null);
    try {
      const key = algorithm === 'NONE' ? null : resolveKey(keys, algorithm, keyId);
      if (algorithm !== 'NONE' && !key) throw new Error(`没有与 ${algorithm} 匹配的私钥`);

      const includeDescriptorsFrom = await Promise.all(sources.map(readVbmetaBlob));
      const bytes = buildVbmetaImage({
        paddingSize,
        signing: {
          algorithm,
          key: key?.bytes,
          rollbackIndex,
          flags,
          rollbackIndexLocation: 0,
          includeDescriptorsFrom,
        },
      });
      const blob = new Blob([bytes]);
      const info = await inspectFile(blob);
      setOutcome({
        filename: 'vbmeta.img',
        blob,
        info,
        note: `继承 ${sources.length} 个镜像的描述符，共 ${info.descriptors.length} 条`,
      });
      onLog({
        level: 'success',
        at: Date.now(),
        message: `make_vbmeta_image：输出 ${bytes.length} 字节，${info.descriptors.length} 条描述符`,
      });
    } catch (error) {
      const message = errorMessage(error);
      setFailure(message);
      onLog({ level: 'danger', at: Date.now(), message: `make_vbmeta_image 失败：${message}` });
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="setting-grid">
        <div className="setting-field">
          <label className="setting-label" htmlFor="vbmeta-signing">
            签名算法
          </label>
          <Select
            id="vbmeta-signing"
            value={algorithm}
            disabled={busy}
            options={algorithmOptions}
            onChange={(value) => setAlgorithm(value as string)}
          />
        </div>
        <KeySelect keys={keys} algorithm={algorithm} value={keyId} onChange={setKeyId} disabled={busy} />
        <div className="setting-field">
          <label className="setting-label" htmlFor="vbmeta-rollback">
            回滚索引
          </label>
          <InputNumber
            id="vbmeta-rollback"
            value={rollbackIndex}
            min={0}
            disabled={busy}
            onChange={(value) => setRollbackIndex(value ?? 0)}
          />
        </div>
        <div className="setting-field">
          <label className="setting-label" htmlFor="vbmeta-flags">
            标志位
          </label>
          <InputNumber
            id="vbmeta-flags"
            value={flags}
            min={0}
            disabled={busy}
            onChange={(value) => setFlags(value ?? 0)}
          />
          <span className="setting-help">1 = HASHTREE_DISABLED，2 = VERIFICATION_DISABLED。</span>
        </div>
        <div className="setting-field">
          <label className="setting-label" htmlFor="vbmeta-padding">
            填充对齐（字节）
          </label>
          <InputNumber
            id="vbmeta-padding"
            value={paddingSize}
            min={0}
            step={4096}
            disabled={busy}
            onChange={(value) => setPaddingSize(value ?? 0)}
          />
        </div>
      </div>

      <div className="setting-field" style={{ marginTop: 12 }}>
        <span className="setting-label">继承描述符的镜像（--include_descriptors_from_image）</span>
        <div className="inline-actions">
          <input
            ref={inputRef}
            type="file"
            multiple
            hidden
            onChange={(event) => {
              if (event.target.files) setSources(Array.from(event.target.files));
              event.target.value = '';
            }}
          />
          <Button
            size="small"
            disabled={busy}
            icon={<Upload aria-hidden="true" />}
            onClick={() => inputRef.current?.click()}
          >
            选择镜像
          </Button>
          {sources.length > 0 ? (
            <Button size="small" type="text" disabled={busy} onClick={() => setSources([])}>
              清空（{sources.length}）
            </Button>
          ) : null}
        </div>
        {sources.length > 0 ? (
          <div className="chip-row" style={{ marginTop: 6 }}>
            {sources.map((source) => (
              <StatusChip key={source.name}>
                {source.name} · {formatBytes(source.size)}
              </StatusChip>
            ))}
          </div>
        ) : (
          <span className="setting-help">
            通常是原始 vbmeta.img 加上刚刚签好的分区镜像；同名分区的描述符以后加入的为准。
          </span>
        )}
      </div>

      <div className="inline-actions" style={{ marginTop: 12 }}>
        <Button
          type="primary"
          loading={busy}
          disabled={busy}
          icon={<Play aria-hidden="true" />}
          onClick={() => void run()}
        >
          生成 vbmeta.img
        </Button>
      </div>
      {failure ? <Alert type="error" content={failure} style={{ marginTop: 12 }} /> : null}
      <OutcomePanel outcome={outcome} />
    </>
  );
}

function EraseFooterForm({ onLog }: { onLog: (entry: RebuildLogEntry) => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [keepHashtree, setKeepHashtree] = useState(false);
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  const run = async () => {
    if (!file) return;
    setBusy(true);
    setFailure(null);
    setOutcome(null);
    try {
      const plan = await erasePlanForFile(file, keepHashtree);
      const truncated = file.slice(0, plan.newSize);
      setOutcome({
        filename: `${file.name.replace(/\.img$/i, '')}_no_footer.img`,
        blob: truncated,
        info: null,
        note: `截断到 ${formatExactBytes(plan.newSize)}，移除 ${formatExactBytes(plan.removedBytes)}`,
      });
      onLog({
        level: 'success',
        at: Date.now(),
        message: `erase_footer ${file.name}：${file.size} → ${plan.newSize} 字节`,
      });
    } catch (error) {
      const message = errorMessage(error);
      setFailure(message);
      onLog({ level: 'danger', at: Date.now(), message: `erase_footer 失败：${message}` });
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="file-grid" style={{ marginBottom: 12 }}>
        <FileSlot
          label="带 footer 的镜像"
          hint="移除 AVB footer 与 vbmeta，恢复原始载荷"
          file={file}
          disabled={busy}
          onSelect={setFile}
          onClear={() => setFile(null)}
        />
      </div>
      <div className="setting-field">
        <span className="setting-label" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Switch size="small" checked={keepHashtree} disabled={busy} onChange={setKeepHashtree} />
          保留哈希树与 FEC（--keep_hashtree）
        </span>
      </div>
      <div className="inline-actions" style={{ marginTop: 12 }}>
        <Button
          type="primary"
          loading={busy}
          disabled={!file || busy}
          icon={<Scissors aria-hidden="true" />}
          onClick={() => void run()}
        >
          计算截断点
        </Button>
      </div>
      {failure ? <Alert type="error" content={failure} style={{ marginTop: 12 }} /> : null}
      <OutcomePanel outcome={outcome} />
      {outcome ? (
        <Alert
          type="info"
          content="截断结果直接来自原文件的前 N 字节，没有重新编码，内容与原始载荷逐字节一致。"
          style={{ marginTop: 12 }}
        />
      ) : null}
    </>
  );
}

export { HASHTREE_MEMORY_LIMIT };

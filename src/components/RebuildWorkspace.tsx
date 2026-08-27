/**
 * 2026-08-28 09:05
 * 实现智能重建工作台：分区分类、模式选择、签名执行与产出校验
 * by white 2026
 *
 * 这是 rebuild_avb.py 与两个 .bat 入口的浏览器等价物：
 * 面具_lkm_非链式.bat -> 非链式模式，boot_gki_链式.bat -> 链式模式。
 */
import { useCallback, useMemo, useRef, useState } from 'react';
import {
  Alert,
  Button,
  Message,
  Radio,
  Select,
  Tooltip,
} from '@arco-design/web-react';
import {
  Download,
  FileSearch,
  Play,
  RotateCcw,
  ShieldCheck,
  Square,
} from 'lucide-react';
import { FileSlot } from './FileSlot';
import { MatchChip, PartitionKindChip, SignatureChip, StatusChip } from './StatusChip';
import { downloadBlob, errorMessage, inspectFile } from '../services/avb-core';
import {
  planPartition,
  rebuildAvb,
  type PartitionPlan,
  type RebuildArtifact,
  type RebuildLogEntry,
  type RebuildProgress,
} from '../services/rebuild';
import { algorithmKeyBits, type SigningKey } from '../services/key-store';
import { formatBytes, shortenHex } from '../utils/format';

interface PartitionSlotState {
  id: string;
  partition: string;
  label: string;
  hint: string;
  file: File | null;
  plan: PartitionPlan | null;
  error: string | null;
}

const INITIAL_SLOTS: PartitionSlotState[] = [
  {
    id: 'boot',
    partition: 'boot',
    label: 'boot.img',
    hint: '5.10 及以下内核，面具 / LKM 修补的是 boot 分区',
    file: null,
    plan: null,
    error: null,
  },
  {
    id: 'init_boot',
    partition: 'init_boot',
    label: 'init_boot.img',
    hint: '5.15 及以上内核，面具 / LKM 修补的是 init_boot 分区',
    file: null,
    plan: null,
    error: null,
  },
];

export interface RebuildWorkspaceProps {
  keys: SigningKey[];
  onLog: (entry: RebuildLogEntry) => void;
}

export function RebuildWorkspace({ keys, onLog }: RebuildWorkspaceProps) {
  const [slots, setSlots] = useState<PartitionSlotState[]>(INITIAL_SLOTS);
  const [vbmetaFile, setVbmetaFile] = useState<File | null>(null);
  const [vbmetaPlan, setVbmetaPlan] = useState<PartitionPlan['info'] | null>(null);
  const [chainedMode, setChainedMode] = useState(false);
  const [modeTouched, setModeTouched] = useState(false);
  const [useOriginalSalt, setUseOriginalSalt] = useState(true);
  const [preferredKeyId, setPreferredKeyId] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<RebuildProgress | null>(null);
  const [artifacts, setArtifacts] = useState<RebuildArtifact[]>([]);
  const [failure, setFailure] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const loadedSlots = slots.filter((slot) => slot.file !== null);
  const plans = loadedSlots.map((slot) => slot.plan).filter((plan): plan is PartitionPlan => !!plan);
  const hasRegular = plans.some((plan) => plan.kind === 'regular');
  const suggestedChained = plans.length > 0 && !hasRegular;

  const applyDetectedMode = useCallback(
    (nextPlans: (PartitionPlan | null)[]) => {
      if (modeTouched) return;
      const usable = nextPlans.filter((plan): plan is PartitionPlan => !!plan);
      if (usable.length === 0) return;
      setChainedMode(usable.every((plan) => plan.kind === 'chained'));
    },
    [modeTouched],
  );

  const selectPartition = async (id: string, file: File) => {
    setSlots((current) =>
      current.map((slot) =>
        slot.id === id ? { ...slot, file, plan: null, error: null } : slot,
      ),
    );
    try {
      const plan = await planPartition({ name: id, file });
      onLog({
        level: 'info',
        at: Date.now(),
        message:
          `${id}：${plan.kind === 'chained' ? '链式分区' : '普通分区'}，算法 ${plan.info.algorithm}，` +
          `原始 ${plan.payloadSize} 字节，分区 ${plan.partitionSize} 字节`,
      });
      setSlots((current) => {
        const next = current.map((slot) =>
          slot.id === id ? { ...slot, plan, error: null } : slot,
        );
        applyDetectedMode(next.map((slot) => slot.plan));
        return next;
      });
    } catch (error) {
      const message = errorMessage(error);
      onLog({ level: 'danger', at: Date.now(), message: `${id}：${message}` });
      setSlots((current) =>
        current.map((slot) => (slot.id === id ? { ...slot, plan: null, error: message } : slot)),
      );
    }
  };

  const selectVbmeta = async (file: File) => {
    setVbmetaFile(file);
    setVbmetaPlan(null);
    try {
      const info = await inspectFile(file);
      setVbmetaPlan(info);
      onLog({
        level: 'info',
        at: Date.now(),
        message: `vbmeta：算法 ${info.algorithm}，描述符 ${info.descriptors.length} 条，签名 ${info.signature}`,
      });
    } catch (error) {
      const message = errorMessage(error);
      onLog({ level: 'danger', at: Date.now(), message: `vbmeta：${message}` });
      Message.error(`解析 vbmeta.img 失败：${message}`);
      setVbmetaFile(null);
    }
  };

  const requiredKeyBits = useMemo(() => {
    const algorithms = new Set<string>();
    plans.forEach((plan) => {
      if (plan.algorithm !== 'NONE') algorithms.add(plan.algorithm);
    });
    if (!chainedMode && vbmetaPlan && vbmetaPlan.algorithm !== 'NONE') {
      algorithms.add(vbmetaPlan.algorithm);
    }
    return [...algorithms]
      .map(algorithmKeyBits)
      .filter((bits): bits is number => bits !== null);
  }, [plans, chainedMode, vbmetaPlan]);

  const missingKeyBits = requiredKeyBits.filter(
    (bits) => !keys.some((key) => key.info.keyBits === bits),
  );

  const blockingReason = (() => {
    if (loadedSlots.length === 0) return '请先选择至少一个分区镜像';
    if (loadedSlots.some((slot) => slot.error)) return '有镜像解析失败，请先移除或更换';
    if (plans.length !== loadedSlots.length) return '正在解析镜像…';
    if (chainedMode && plans.every((plan) => plan.kind === 'regular'))
      return '链式模式下没有可处理的自带签名分区';
    if (!chainedMode && hasRegular && !vbmetaFile) return '非链式模式需要提供 vbmeta.img';
    if (missingKeyBits.length > 0)
      return `缺少 RSA${missingKeyBits.join(' / RSA')} 私钥，请先在「密钥」中导入`;
    return null;
  })();

  const run = async () => {
    setRunning(true);
    setFailure(null);
    setArtifacts([]);
    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const result = await rebuildAvb({
        partitions: loadedSlots.map((slot) => ({ name: slot.partition, file: slot.file! })),
        vbmetaFile,
        chainedMode,
        useOriginalSalt,
        keys,
        preferredKeyId,
        onLog,
        onProgress: setProgress,
        signal: controller.signal,
      });
      setArtifacts(result.artifacts);
      Message.success(`重建完成，产出 ${result.artifacts.length} 个文件`);
    } catch (error) {
      const message = errorMessage(error);
      setFailure(message);
      onLog({ level: 'danger', at: Date.now(), message: `重建失败：${message}` });
      Message.error(message);
    } finally {
      setRunning(false);
      setProgress(null);
      abortRef.current = null;
    }
  };

  const reset = () => {
    setSlots(INITIAL_SLOTS);
    setVbmetaFile(null);
    setVbmetaPlan(null);
    setArtifacts([]);
    setFailure(null);
    setModeTouched(false);
  };

  const keyOptions = keys.map((key) => ({
    label: `${key.label} · RSA${key.info.keyBits}${key.origin === 'builtin' ? '（内置测试密钥）' : ''}`,
    value: key.id,
  }));

  return (
    <div className="workspace">
      <div className="workspace-grid">
        <div className="workspace-primary">
          <section className="work-panel">
            <header className="panel-head">
              <div className="panel-title">
                <h2>分区镜像</h2>
              </div>
              <div className="panel-tools">
                <Button
                  size="small"
                  disabled={running}
                  icon={<RotateCcw aria-hidden="true" />}
                  onClick={reset}
                >
                  重置
                </Button>
              </div>
            </header>
            <div className="panel-body">
              <div className="file-grid">
                {slots.map((slot) => (
                  <FileSlot
                    key={slot.id}
                    label={slot.label}
                    hint={slot.hint}
                    file={slot.file}
                    disabled={running}
                    meta={
                      slot.plan ? (
                        <>
                          <span>{slot.plan.info.algorithm}</span>
                          <span>·</span>
                          <span>{slot.plan.kind === 'chained' ? '链式' : '普通'}</span>
                        </>
                      ) : slot.error ? (
                        <span style={{ color: 'var(--danger)' }}>解析失败</span>
                      ) : slot.file ? (
                        <span>解析中…</span>
                      ) : null
                    }
                    onSelect={(file) => void selectPartition(slot.id, file)}
                    onClear={() =>
                      setSlots((current) =>
                        current.map((item) =>
                          item.id === slot.id
                            ? { ...item, file: null, plan: null, error: null }
                            : item,
                        ),
                      )
                    }
                  />
                ))}
                <FileSlot
                  label="vbmeta.img"
                  hint="非链式模式必需；链式模式可留空"
                  file={vbmetaFile}
                  disabled={running}
                  meta={
                    vbmetaPlan ? (
                      <>
                        <span>{vbmetaPlan.algorithm}</span>
                        <span>·</span>
                        <span>{vbmetaPlan.descriptors.length} 条描述符</span>
                      </>
                    ) : vbmetaFile ? (
                      <span>解析中…</span>
                    ) : null
                  }
                  onSelect={(file) => void selectVbmeta(file)}
                  onClear={() => {
                    setVbmetaFile(null);
                    setVbmetaPlan(null);
                  }}
                />
              </div>

              {slots
                .filter((slot) => slot.error)
                .map((slot) => (
                  <Alert key={slot.id} type="error" content={`${slot.label}：${slot.error}`} />
                ))}

              {plans.length > 0 ? (
                <div className="fact-list" style={{ gridTemplateColumns: 'auto minmax(0, 1fr)' }}>
                  {plans.map((plan) => (
                    <PartitionFacts key={plan.name} plan={plan} />
                  ))}
                </div>
              ) : null}
            </div>
          </section>

          <section className="work-panel">
            <header className="panel-head">
              <div className="panel-title">
                <h2>重建设置</h2>
              </div>
            </header>
            <div className="panel-body">
              <div className="setting-grid">
                <div className="setting-field">
                  <span className="setting-label" id="mode-label">
                    重建模式
                  </span>
                  <Radio.Group
                    type="button"
                    aria-labelledby="mode-label"
                    disabled={running}
                    value={chainedMode ? 'chained' : 'standard'}
                    onChange={(value) => {
                      setModeTouched(true);
                      setChainedMode(value === 'chained');
                    }}
                  >
                    <Radio value="standard">非链式（需 vbmeta）</Radio>
                    <Radio value="chained">链式（仅独立签名）</Radio>
                  </Radio.Group>
                  <span className="setting-help">
                    {chainedMode
                      ? '等价于 boot_gki_链式.bat：只处理自带签名的分区，不生成 vbmeta.img。'
                      : '等价于 面具_lkm_非链式.bat：普通分区写入未签名 footer，再用原 vbmeta 的算法与密钥重新签名 vbmeta.img。'}
                  </span>
                </div>

                <div className="setting-field">
                  <span className="setting-label" id="salt-label">
                    Salt 策略
                  </span>
                  <Radio.Group
                    type="button"
                    aria-labelledby="salt-label"
                    disabled={running}
                    value={useOriginalSalt ? 'original' : 'regenerate'}
                    onChange={(value) => setUseOriginalSalt(value === 'original')}
                  >
                    <Radio value="original">沿用原有</Radio>
                    <Radio value="regenerate">重新生成</Radio>
                  </Radio.Group>
                  <span className="setting-help">
                    沿用原 salt 可让输出与原厂元数据保持一致；原镜像没有可用 salt 时会自动生成随机值。
                  </span>
                </div>

                <div className="setting-field">
                  <label className="setting-label" htmlFor="key-select">
                    签名密钥
                  </label>
                  <Select
                    id="key-select"
                    placeholder="按算法自动匹配"
                    allowClear
                    disabled={running}
                    value={preferredKeyId ?? undefined}
                    options={keyOptions}
                    onChange={(value) => setPreferredKeyId((value as string) ?? null)}
                  />
                  <span className="setting-help">
                    留空则按算法位数自动选择，优先使用你导入的密钥；这与 rebuild_avb.py 的行为一致。
                  </span>
                </div>
              </div>

              {suggestedChained && !chainedMode ? (
                <Alert
                  type="info"
                  content="所有已加载分区都自带签名，可以切换到链式模式，无需提供 vbmeta.img。"
                />
              ) : null}
              {!chainedMode && hasRegular && !vbmetaFile ? (
                <Alert type="warning" content="存在普通分区，必须提供原始 vbmeta.img 才能重建信任链。" />
              ) : null}
              {missingKeyBits.length > 0 ? (
                <Alert
                  type="error"
                  content={`缺少 RSA${missingKeyBits.join(' / RSA')} 私钥。内置的 AOSP 测试密钥只有在设备已信任时才有效。`}
                />
              ) : null}
            </div>
          </section>

          <section className="work-panel">
            <header className="panel-head">
              <div className="panel-title">
                <h2>执行</h2>
                <p>原始文件不会被修改，产出以新文件形式下载</p>
              </div>
            </header>
            <div className="panel-body">
              <div className="execution-row">
                <div className="execution-status">
                  <div className="execution-stage">
                    <span>{progress?.stage ?? (running ? '准备中' : '就绪')}</span>
                    <span>{progress?.detail ?? blockingReason ?? '可以开始重建'}</span>
                  </div>
                  <div
                    className={[
                      'progress-track',
                      failure ? 'is-error' : '',
                      !running && artifacts.length > 0 ? 'is-complete' : '',
                      running && progress?.ratio === null ? 'is-indeterminate' : '',
                    ]
                      .filter(Boolean)
                      .join(' ')}
                    role="progressbar"
                    aria-label="重建进度"
                    aria-valuemin={0}
                    aria-valuemax={100}
                    aria-valuenow={
                      progress?.ratio != null ? Math.round(progress.ratio * 100) : undefined
                    }
                  >
                    <span
                      style={{
                        transform: `scaleX(${
                          running
                            ? (progress?.ratio ?? 0)
                            : artifacts.length > 0 || failure
                              ? 1
                              : 0
                        })`,
                      }}
                    />
                  </div>
                </div>

                {running ? (
                  <Button
                    status="danger"
                    icon={<Square aria-hidden="true" />}
                    onClick={() => abortRef.current?.abort()}
                  >
                    取消
                  </Button>
                ) : (
                  <Tooltip content={blockingReason ?? '开始重建'} disabled={!blockingReason}>
                    <Button
                      type="primary"
                      disabled={blockingReason !== null}
                      icon={<Play aria-hidden="true" />}
                      onClick={() => void run()}
                    >
                      开始重建
                    </Button>
                  </Tooltip>
                )}
              </div>

              {failure ? <Alert type="error" title="重建失败" content={failure} /> : null}
            </div>
          </section>
        </div>

        <aside className="workspace-inspector">
          <section className="work-panel">
            <header className="panel-head">
              <div className="panel-title">
                <h2>产出文件</h2>
                <p>下载后按分区刷回设备</p>
              </div>
              {artifacts.length > 1 ? (
                <div className="panel-tools">
                  <Button
                    size="small"
                    icon={<Download aria-hidden="true" />}
                    onClick={() =>
                      artifacts.forEach((artifact, index) =>
                        setTimeout(
                          () => downloadBlob(artifact.blob, artifact.filename),
                          index * 250,
                        ),
                      )
                    }
                  >
                    全部下载
                  </Button>
                </div>
              ) : null}
            </header>
            {artifacts.length === 0 ? (
              <div className="empty-state">
                <FileSearch aria-hidden="true" />
                <span>尚无产出。完成一次重建后，签名结果会出现在这里并附带校验状态。</span>
              </div>
            ) : (
              <div className="artifact-list">
                {artifacts.map((artifact) => (
                  <div className="artifact-row" key={artifact.filename}>
                    <div className="artifact-facts">
                      <span className="artifact-name">
                        {artifact.filename}
                        <SignatureChip signature={artifact.verification.signature} />
                      </span>
                      <span className="artifact-meta">
                        {formatBytes(artifact.blob.size)}
                        {artifact.digestHex ? ` · digest ${shortenHex(artifact.digestHex, 8)}` : ''}
                        {artifact.saltHex ? ` · salt ${shortenHex(artifact.saltHex, 8)}` : ''}
                      </span>
                    </div>
                    <Button
                      size="small"
                      type="primary"
                      icon={<Download aria-hidden="true" />}
                      aria-label={`下载 ${artifact.filename}`}
                      onClick={() => downloadBlob(artifact.blob, artifact.filename)}
                    >
                      下载
                    </Button>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="work-panel">
            <header className="panel-head">
              <div className="panel-title">
                <h2>刷回提示</h2>
                <p>输出文件名对应目标分区</p>
              </div>
            </header>
            <div className="panel-body">
              <p style={{ margin: 0, fontSize: 11, color: 'var(--text-secondary)', lineHeight: 1.7 }}>
                产出的 <code className="mono">boot.img</code> 刷入 <code className="mono">boot_a</code> 或{' '}
                <code className="mono">boot_b</code>，<code className="mono">init_boot.img</code> 刷入对应的{' '}
                <code className="mono">init_boot</code> 分区，<code className="mono">vbmeta.img</code> 刷入同槽位的{' '}
                <code className="mono">vbmeta</code>。务必与提取时的槽位一致。
              </p>
              <div className="chip-row">
                <StatusChip tone="warning">刷写出现的一切问题由你自愿承担</StatusChip>
              </div>
            </div>
          </section>
        </aside>
      </div>
    </div>
  );
}

function PartitionFacts({ plan }: { plan: PartitionPlan }) {
  return (
    <>
      <dt style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
        <span className="mono" style={{ fontWeight: 600, color: 'var(--text)' }}>
          {plan.name}
        </span>
      </dt>
      <dd>
        <div className="chip-row" style={{ marginBottom: 4 }}>
          <PartitionKindChip selfSigned={plan.kind === 'chained'} />
          <SignatureChip signature={plan.info.signature} />
          <StatusChip icon={<ShieldCheck aria-hidden="true" />}>{plan.info.algorithm}</StatusChip>
          {plan.hashDescriptor ? (
            <MatchChip matched label={`${plan.hashDescriptor.hashAlgorithm} 描述符`} />
          ) : (
            <StatusChip tone="warning">无对应 hash 描述符</StatusChip>
          )}
        </div>
        <span className="mono" style={{ fontSize: 10, color: 'var(--text-tertiary)' }}>
          原始 {plan.payloadSize.toLocaleString('en-US')} 字节 · 分区{' '}
          {plan.partitionSize.toLocaleString('en-US')} 字节 · 回滚索引 {plan.rollbackIndex}
          {plan.props.length > 0 ? ` · ${plan.props.length} 条属性` : ''}
        </span>
      </dd>
    </>
  );
}

/**
 * 2026-08-28 10:10
 * 实现 AVB 工作台外壳：WASM 初始化、导航、主题与共享日志
 * by white 2026
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Alert, Message, Select, Spin } from '@arco-design/web-react';
import { KeyRound, ScanSearch, ShieldCheck, SlidersHorizontal, SunMoon } from 'lucide-react';
import { ActivityLog } from './components/ActivityLog';
import { AdvancedWorkspace } from './components/AdvancedWorkspace';
import { InspectWorkspace } from './components/InspectWorkspace';
import { KeysWorkspace } from './components/KeysWorkspace';
import { OnboardingFlow, hasAcceptedEula } from './components/OnboardingFlow';
import { RebuildWorkspace } from './components/RebuildWorkspace';
import { coreVersion, errorMessage, initAvbCore } from './services/avb-core';
import { builtinKeys, type SigningKey } from './services/key-store';
import { THEME_OPTIONS, usePersistentTheme } from './hooks/use-persistent-theme';
import type { RebuildLogEntry } from './services/rebuild';

type ViewId = 'rebuild' | 'inspect' | 'keys' | 'advanced';

const VIEWS: {
  id: ViewId;
  label: string;
  title: string;
  icon: typeof ShieldCheck;
}[] = [
  { id: 'rebuild', label: '智能重建', title: '智能重建', icon: ShieldCheck },
  { id: 'inspect', label: '镜像检查', title: '镜像检查', icon: ScanSearch },
  { id: 'keys', label: '密钥', title: '签名密钥', icon: KeyRound },
  { id: 'advanced', label: '高级操作', title: '高级操作', icon: SlidersHorizontal },
];

const MAX_LOG_ENTRIES = 500;

export default function App() {
  const [onboardingVisible, setOnboardingVisible] = useState(() => !hasAcceptedEula());
  const [workbenchPrepared, setWorkbenchPrepared] = useState(() => hasAcceptedEula());

  return (
    <div className="application-stage">
      {workbenchPrepared ? <Workbench /> : null}
      {onboardingVisible ? (
        <OnboardingFlow
          onPrepare={() => setWorkbenchPrepared(true)}
          onComplete={() => setOnboardingVisible(false)}
        />
      ) : null}
    </div>
  );
}

function Workbench() {
  const { theme, setTheme } = usePersistentTheme();
  const [view, setView] = useState<ViewId>('rebuild');
  const [ready, setReady] = useState(false);
  const [initError, setInitError] = useState<string | null>(null);
  const [keys, setKeys] = useState<SigningKey[]>([]);
  const [log, setLog] = useState<RebuildLogEntry[]>([]);

  const appendLog = useCallback((entry: RebuildLogEntry) => {
    setLog((current) => {
      const next = [...current, entry];
      return next.length > MAX_LOG_ENTRIES ? next.slice(-MAX_LOG_ENTRIES) : next;
    });
  }, []);

  useEffect(() => {
    let cancelled = false;
    initAvbCore()
      .then(() => {
        if (cancelled) return;
        setKeys(builtinKeys());
        setReady(true);
        appendLog({
          level: 'info',
          at: Date.now(),
          message: `${coreVersion()} 已就绪，内置 AOSP 测试密钥已加载`,
        });
      })
      .catch((error) => {
        if (cancelled) return;
        setInitError(errorMessage(error));
      });
    return () => {
      cancelled = true;
    };
  }, [appendLog]);

  const active = useMemo(() => VIEWS.find((item) => item.id === view) ?? VIEWS[0], [view]);

  return (
    <div className="app-shell">
      <a className="skip-link" href="#workspace-main">
        跳到主内容
      </a>

      <aside className="tool-sidebar">
        <div className="tool-wordmark">
          <span className="tool-wordmark-mark">
            <ShieldCheck aria-hidden="true" style={{ width: 15, height: 15 }} />
          </span>
          <span className="tool-wordmark-text">
            <b>AVB Tools</b>
            <span>Verified Boot 元数据工作台</span>
          </span>
        </div>

        <nav className="tool-nav" aria-label="工作区">
          {VIEWS.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={item.id === view ? 'page' : undefined}
                onClick={() => setView(item.id)}
              >
                <Icon aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="tool-sidebar-meta">
          <span className="mono">{ready ? coreVersion() : '核心加载中…'}</span>
          <span>本地运行 · 无服务端 · 无遥测</span>
        </div>
      </aside>

      <div className="app-body">
        <header className="topbar">
          <div className="topbar-heading">
            <h1>{active.title}</h1>
          </div>
          <div className="topbar-tools">
            <SunMoon aria-hidden="true" style={{ width: 15, height: 15, color: 'var(--text-tertiary)' }} />
            <Select
              size="small"
              aria-label="界面主题"
              style={{ width: 132 }}
              value={theme}
              options={THEME_OPTIONS.map((option) => ({
                label: `${option.name} · ${option.description}`,
                value: option.id,
              }))}
              onChange={(value) => setTheme(value as typeof theme)}
            />
          </div>
        </header>

        <main className="app-main" id="workspace-main">
          {initError ? (
            <Alert
              type="error"
              title="AVB 核心加载失败"
              content={`${initError}。请确认浏览器支持 WebAssembly，并通过 http(s) 而非 file:// 打开页面。`}
            />
          ) : !ready ? (
            <div style={{ display: 'grid', placeItems: 'center', minHeight: 240, gap: 12 }}>
              <Spin tip="正在加载 AVB 核心…" />
            </div>
          ) : (
            <>
              {view === 'rebuild' ? <RebuildWorkspace keys={keys} onLog={appendLog} /> : null}
              {view === 'inspect' ? <InspectWorkspace onLog={appendLog} /> : null}
              {view === 'keys' ? (
                <KeysWorkspace
                  keys={keys}
                  onLog={appendLog}
                  onImport={(key) =>
                    setKeys((current) =>
                      current.some((item) => item.id === key.id) ? current : [...current, key],
                    )
                  }
                  onRemove={(id) => {
                    setKeys((current) => current.filter((item) => item.id !== id));
                    Message.info('已从内存中移除该密钥');
                  }}
                />
              ) : null}
              {view === 'advanced' ? <AdvancedWorkspace keys={keys} onLog={appendLog} /> : null}

              <div style={{ maxWidth: 1880, margin: '14px auto 0' }}>
                <ActivityLog entries={log} onClear={() => setLog([])} />
              </div>
            </>
          )}
        </main>
      </div>
    </div>
  );
}

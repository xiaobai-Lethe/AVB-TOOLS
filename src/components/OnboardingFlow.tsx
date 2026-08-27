/**
 * 2026-08-28 10:00
 * 实现首次运行的欢迎与责任声明流程
 * by white 2026
 */
import { useEffect, useRef, useState } from 'react';
import { Button } from '@arco-design/web-react';
import { ArrowRight, Check, ShieldCheck, X } from 'lucide-react';
import { gsap } from 'gsap';
import { useGSAP } from '@gsap/react';
import { EULA_SECTIONS, EULA_STORAGE_KEY, EULA_VERSION, LICENSE_TEXT } from '../content/eula';

gsap.registerPlugin(useGSAP);

type Scene = 'welcome' | 'agreement' | 'declined';

const prefersReducedMotion = () =>
  window.matchMedia('(prefers-reduced-motion: reduce)').matches;

export function OnboardingFlow({
  onPrepare,
  onComplete,
}: {
  onPrepare: () => void;
  onComplete: () => void;
}) {
  const [scene, setScene] = useState<Scene>('welcome');
  const [readProgress, setReadProgress] = useState(0);
  const rootRef = useRef<HTMLDivElement>(null);
  const readingRef = useRef<HTMLDivElement>(null);

  useGSAP(
    () => {
      if (prefersReducedMotion()) return;
      if (scene === 'welcome') {
        gsap.from('.onboarding-mark', {
          opacity: 0,
          y: 18,
          scale: 0.94,
          duration: 0.84,
          ease: 'power3.out',
        });
        gsap.from(['.onboarding-title', '.onboarding-actions'], {
          opacity: 0,
          y: 14,
          duration: 0.52,
          stagger: 0.08,
          ease: 'power3.out',
          delay: 0.12,
        });
      } else {
        gsap.from('.onboarding-window > *', {
          opacity: 0,
          y: 10,
          duration: 0.42,
          stagger: 0.04,
          ease: 'power3.out',
        });
      }
    },
    { scope: rootRef, dependencies: [scene], revertOnUpdate: true },
  );

  useEffect(() => {
    if (scene === 'agreement') onPrepare();
  }, [scene, onPrepare]);

  const accept = () => {
    try {
      window.localStorage.setItem(EULA_STORAGE_KEY, EULA_VERSION);
    } catch {
      // Acceptance still applies to this session when storage is unavailable.
    }
    onComplete();
  };

  return (
    <div className="onboarding-scrim" ref={rootRef}>
      <div className="onboarding-window" role="dialog" aria-modal="true" aria-label="首次运行说明">
        {scene === 'welcome' ? (
          <div className="onboarding-welcome">
            <div className="onboarding-mark">
              <ShieldCheck aria-hidden="true" />
            </div>
            <h1 className="onboarding-title">AVB Tools</h1>
            <div className="onboarding-actions">
              <Button
                type="primary"
                icon={<ArrowRight aria-hidden="true" />}
                onClick={() => setScene('agreement')}
              >
                继续
              </Button>
            </div>
          </div>
        ) : null}

        {scene === 'agreement' ? (
          <>
            <header className="onboarding-head">
              <div>
                <h2>使用前请确认</h2>
                <p>阅读进度 {Math.round(readProgress * 100)}%</p>
              </div>
              <div
                className="progress-track"
                style={{ width: 160 }}
                role="progressbar"
                aria-label="条款阅读进度"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={Math.round(readProgress * 100)}
              >
                <span style={{ transform: `scaleX(${readProgress})` }} />
              </div>
            </header>

            <div
              className="onboarding-reading"
              ref={readingRef}
              onScroll={(event) => {
                const target = event.currentTarget;
                const scrollable = target.scrollHeight - target.clientHeight;
                setReadProgress(scrollable <= 0 ? 1 : Math.min(1, target.scrollTop / scrollable));
              }}
            >
              <div className="onboarding-copy">
                {EULA_SECTIONS.map((section) => (
                  <section key={section.title}>
                    <h3>{section.title}</h3>
                    {section.paragraphs.map((paragraph) => (
                      <p key={paragraph}>{paragraph}</p>
                    ))}
                    {section.bullets ? (
                      <ul>
                        {section.bullets.map((bullet) => (
                          <li key={bullet}>{bullet}</li>
                        ))}
                      </ul>
                    ) : null}
                  </section>
                ))}
                <section>
                  <h3>许可</h3>
                  <pre
                    className="mono"
                    style={{
                      margin: 0,
                      fontSize: 11,
                      lineHeight: 1.6,
                      color: 'var(--text-tertiary)',
                      whiteSpace: 'pre-wrap',
                    }}
                  >
                    {LICENSE_TEXT}
                  </pre>
                </section>
              </div>
            </div>

            <footer className="onboarding-foot">
              <span style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>
                接受后本提示不再出现；条款更新时会重新征求同意。
              </span>
              <div className="onboarding-actions">
                <Button icon={<X aria-hidden="true" />} onClick={() => setScene('declined')}>
                  不接受
                </Button>
                <Button type="primary" icon={<Check aria-hidden="true" />} onClick={accept}>
                  我已阅读并接受
                </Button>
              </div>
            </footer>
          </>
        ) : null}

        {scene === 'declined' ? (
          <div className="onboarding-welcome">
            <h2 className="onboarding-title" style={{ fontSize: 22 }}>
              已退出
            </h2>
            <p className="onboarding-lede">
              你没有接受使用条款，因此工作台不会启动。如果改变主意，可以返回重新阅读。
            </p>
            <div className="onboarding-actions">
              <Button onClick={() => setScene('agreement')}>返回条款</Button>
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}

export function hasAcceptedEula(): boolean {
  try {
    return window.localStorage.getItem(EULA_STORAGE_KEY) === EULA_VERSION;
  } catch {
    return false;
  }
}

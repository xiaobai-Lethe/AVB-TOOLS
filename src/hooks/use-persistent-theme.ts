/**
 * 2026-08-28 08:30
 * 实现四套桌面主题的持久化切换、浏览器配色与 Arco 门户同步
 * by white 2026
 */
import { useEffect, useState } from 'react';

export type ThemeId = 'light' | 'dark' | 'industrial' | 'eye';

export interface ThemeOption {
  id: ThemeId;
  name: string;
  description: string;
}

export const THEME_OPTIONS: ThemeOption[] = [
  { id: 'light', name: '银白', description: '明亮工作区' },
  { id: 'dark', name: '石墨', description: '低光工作区' },
  { id: 'industrial', name: '工作台', description: '高对比设备台' },
  { id: 'eye', name: '柔和', description: '低刺激长时使用' },
];

const THEME_STORAGE_KEY = 'avb-tools-theme';
const THEME_SCHEMA_KEY = 'avb-tools-theme-schema';
const THEME_SCHEMA_VERSION = '1';

export const THEME_BROWSER_COLOR: Record<ThemeId, string> = {
  light: '#e9eef4',
  dark: '#111315',
  industrial: '#151613',
  eye: '#e8efe9',
};

const isThemeId = (value: string | null): value is ThemeId =>
  THEME_OPTIONS.some((theme) => theme.id === value);

export function usePersistentTheme() {
  const [theme, setTheme] = useState<ThemeId>(() => {
    try {
      if (window.localStorage.getItem(THEME_SCHEMA_KEY) !== THEME_SCHEMA_VERSION) return 'dark';
      const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
      return isThemeId(stored) ? stored : 'dark';
    } catch {
      return 'dark';
    }
  });

  useEffect(() => {
    const darkTheme = theme === 'dark' || theme === 'industrial';
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = darkTheme ? 'dark' : 'light';
    document.documentElement.style.backgroundColor = THEME_BROWSER_COLOR[theme];
    document.documentElement.classList.toggle('arco-theme-dark', darkTheme);
    document.body.classList.toggle('arco-theme-dark', darkTheme);
    document
      .querySelector<HTMLMetaElement>('meta[name="theme-color"]')
      ?.setAttribute('content', THEME_BROWSER_COLOR[theme]);
    try {
      window.localStorage.setItem(THEME_SCHEMA_KEY, THEME_SCHEMA_VERSION);
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // The selected theme remains active for this session when storage is unavailable.
    }
  }, [theme]);

  return { theme, setTheme };
}

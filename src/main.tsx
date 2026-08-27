/**
 * 2026-08-28 10:15
 * 实现 React 应用挂载、Arco 中文环境与全局样式加载
 * by white 2026
 */
import React from 'react';
import ReactDOM from 'react-dom/client';
import { ConfigProvider } from '@arco-design/web-react';
import zhCN from '@arco-design/web-react/es/locale/zh-CN';
import '@arco-design/web-react/dist/css/arco.css';
import App from './App';
import './styles.css';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ConfigProvider locale={zhCN} componentConfig={{ Card: { bordered: false } }}>
      <App />
    </ConfigProvider>
  </React.StrictMode>,
);

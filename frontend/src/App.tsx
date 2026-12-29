import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { App as AntdApp, ConfigProvider } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import { AppProvider } from './store/AppContext';
import { ConsoleLayout } from './components/ConsoleLayout';
import { LoginPage } from './pages/LoginPage';
import { AppsPage } from './pages/AppsPage';
import { AppDetailPage } from './pages/AppDetailPage';
import { PromptGuardPage } from './pages/PromptGuardPage';
import { ToolGuardPage } from './pages/ToolGuardPage';
import { DlpGuardPage } from './pages/DlpGuardPage';
import { SettingsPage } from './pages/SettingsPage';

export const App: React.FC = () => {
  return (
    <ConfigProvider
      locale={zhCN}
      theme={{
        token: {
          colorPrimary: '#1677ff',
          borderRadius: 8,
          fontFamily:
            "'Inter', -apple-system, BlinkMacSystemFont, 'PingFang SC', 'Microsoft YaHei', sans-serif",
          colorBgLayout: '#f4f7fb',
        },
        components: {
          Table: {
            headerBg: '#f8fafc',
            headerColor: '#475569',
            borderColor: '#eef2f7',
          },
          Card: {
            borderRadiusLG: 12,
          },
        },
      }}
    >
      <AntdApp>
        <AppProvider>
          <BrowserRouter>
            <Routes>
              <Route path="/login" element={<LoginPage />} />
              <Route element={<ConsoleLayout />}>
                <Route path="/" element={<Navigate to="/apps" replace />} />
                <Route path="/apps" element={<AppsPage />} />
                <Route path="/apps/:appId" element={<AppDetailPage />} />
                <Route path="/modules/prompt-guard" element={<PromptGuardPage />} />
                <Route path="/modules/tool-guard" element={<ToolGuardPage />} />
                <Route path="/modules/dlp-guard" element={<DlpGuardPage />} />
                <Route path="/modules/dlp-audit" element={<Navigate to="/modules/dlp-guard" replace />} />
                <Route path="/settings" element={<SettingsPage />} />
                <Route path="/guard-channels" element={<Navigate to="/settings?tab=models" replace />} />
                <Route path="/settings/users" element={<Navigate to="/settings?tab=users" replace />} />
              </Route>
              <Route path="*" element={<Navigate to="/apps" replace />} />
            </Routes>
          </BrowserRouter>
        </AppProvider>
      </AntdApp>
    </ConfigProvider>
  );
};

export default App;

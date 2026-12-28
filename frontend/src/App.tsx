import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { ConfigProvider } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import { AppProvider } from './store/AppContext';
import { ConsoleLayout } from './components/ConsoleLayout';
import { LoginPage } from './pages/LoginPage';
import { DashboardPage } from './pages/DashboardPage';
import { AppsPage } from './pages/AppsPage';
import { AppDetailPage } from './pages/AppDetailPage';
import { GuardChannelsPage } from './pages/GuardChannelsPage';
import { PromptGuardPage } from './pages/PromptGuardPage';
import { ToolGuardPage } from './pages/ToolGuardPage';
import { DlpAuditPage } from './pages/DlpAuditPage';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { UsersPage } from './pages/UsersPage';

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
      <AppProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route element={<ConsoleLayout />}>
              <Route path="/" element={<Navigate to="/dashboard" replace />} />
              <Route path="/dashboard" element={<DashboardPage />} />
              <Route path="/apps" element={<AppsPage />} />
              <Route path="/apps/:appId" element={<AppDetailPage />} />
              <Route path="/guard-channels" element={<GuardChannelsPage />} />
              <Route path="/modules/prompt-guard" element={<PromptGuardPage />} />
              <Route path="/modules/tool-guard" element={<ToolGuardPage />} />
              <Route path="/modules/dlp-audit" element={<DlpAuditPage />} />
              <Route path="/audit-logs" element={<AuditLogsPage />} />
              <Route path="/settings/users" element={<UsersPage />} />
            </Route>
            <Route path="*" element={<Navigate to="/dashboard" replace />} />
          </Routes>
        </BrowserRouter>
      </AppProvider>
    </ConfigProvider>
  );
};

export default App;

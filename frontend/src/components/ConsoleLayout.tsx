import React, { useState } from 'react';
import { Navigate, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { App as AntdApp, Avatar, Button, Dropdown, Layout, Menu, Spin } from 'antd';
import type { MenuProps } from 'antd';
import {
  AppstoreOutlined,
  DatabaseOutlined,
  FileProtectOutlined,
  LockOutlined,
  LogoutOutlined,
  MenuFoldOutlined,
  MenuUnfoldOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SettingOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { UserRole } from '../types';

const { Sider, Header, Content } = Layout;

const ROUTE_TITLES: Record<string, string> = {
  '/apps': '接入应用',
  '/modules/prompt-guard': 'Prompt 注入防护',
  '/modules/tool-guard': '工具防护',
  '/modules/dlp-guard': '数据脱敏防护',
  '/settings': '系统设置',
};

export const ConsoleLayout: React.FC = () => {
  const { message } = AntdApp.useApp();
  const [collapsed, setCollapsed] = useState(false);
  const location = useLocation();
  const navigate = useNavigate();
  const { session, authReady, logout, refreshAll } = useAppStore();

  if (!authReady) {
    return (
      <div
        style={{
          minHeight: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          background: 'var(--asg-bg)',
        }}
      >
        <Spin size="large" />
      </div>
    );
  }

  if (!session.loggedIn) {
    return <Navigate to="/login" replace />;
  }

  const isAdmin = session.role === 'admin';

  if (!isAdmin && location.pathname.startsWith('/settings')) {
    return <Navigate to="/apps" replace />;
  }

  const selectedKey = location.pathname.startsWith('/apps/')
    ? '/apps'
    : location.pathname;

  const pageTitle = location.pathname.startsWith('/apps/')
    ? '应用防护管理'
    : ROUTE_TITLES[location.pathname] || 'AI-SecGateway';

  const menuItems: MenuProps['items'] = [
    {
      key: '/apps',
      icon: <AppstoreOutlined />,
      label: '接入应用',
    },
    {
      key: '/modules/prompt-guard',
      icon: <SafetyCertificateOutlined />,
      label: 'Prompt 注入防护',
    },
    {
      key: '/modules/tool-guard',
      icon: <DatabaseOutlined />,
      label: '工具防护',
    },
    {
      key: '/modules/dlp-guard',
      icon: <FileProtectOutlined />,
      label: '数据脱敏防护',
    },
    ...(isAdmin
      ? [
          {
            key: '/settings',
            icon: <SettingOutlined />,
            label: '系统设置',
          },
        ]
      : []),
  ];

  const userMenu: MenuProps['items'] = [
    {
      key: 'refresh',
      icon: <ReloadOutlined />,
      label: '刷新数据',
      onClick: async () => {
        try {
          await refreshAll();
          message.success('已同步最新数据');
        } catch (err) {
          message.error((err as Error).message);
        }
      },
    },
    { type: 'divider' },
    {
      key: 'logout',
      icon: <LogoutOutlined />,
      danger: true,
      label: '退出登录',
      onClick: () => {
        logout();
        navigate('/login', { replace: true });
      },
    },
  ];

  const roleColor: Record<UserRole, string> = {
    admin: '#1677ff',
    customer: '#0891b2',
  };

  const roleLabel: Record<UserRole, string> = {
    admin: '管理员',
    customer: '客户',
  };

  return (
    <Layout style={{ minHeight: '100vh', background: 'var(--asg-bg)' }}>
      <Sider
        className="asg-sidebar"
        collapsible
        collapsed={collapsed}
        trigger={null}
        width={224}
        style={{
          background: '#0b1221',
          borderRight: '1px solid #1e293b',
          position: 'fixed',
          left: 0,
          top: 0,
          bottom: 0,
          zIndex: 100,
        }}
      >
        <div
          onClick={() => navigate('/apps')}
          style={{
            height: 60,
            padding: collapsed ? '0 22px' : '0 20px',
            display: 'flex',
            alignItems: 'center',
            gap: 11,
            cursor: 'pointer',
            borderBottom: '1px solid rgba(148,163,184,0.1)',
          }}
        >
          <div
            style={{
              width: 32,
              height: 32,
              borderRadius: 8,
              background: 'linear-gradient(135deg, #1677ff 0%, #06b6d4 100%)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              flexShrink: 0,
            }}
          >
            <LockOutlined style={{ color: '#fff', fontSize: 16 }} />
          </div>
          {!collapsed && (
            <span
              style={{
                color: '#f8fafc',
                fontWeight: 700,
                fontSize: 15.5,
                letterSpacing: '-0.02em',
              }}
            >
              AI-SecGateway
            </span>
          )}
        </div>

        <Menu
          theme="dark"
          mode="inline"
          selectedKeys={[selectedKey]}
          items={menuItems}
          onClick={({ key }) => navigate(key)}
          style={{ borderInlineEnd: 'none', paddingTop: 14 }}
        />
      </Sider>

      <Layout
        style={{
          marginLeft: collapsed ? 80 : 224,
          transition: 'margin-left 0.2s ease',
          background: 'var(--asg-bg)',
        }}
      >
        <Header
          style={{
            height: 56,
            lineHeight: '56px',
            background: '#ffffff',
            borderBottom: '1px solid var(--asg-border)',
            padding: '0 24px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            position: 'sticky',
            top: 0,
            zIndex: 90,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <Button
              type="text"
              icon={collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
              onClick={() => setCollapsed((c) => !c)}
              style={{ fontSize: 15 }}
            />
            <span style={{ fontWeight: 650, fontSize: 15, color: '#0f172a' }}>{pageTitle}</span>
          </div>

          <Dropdown menu={{ items: userMenu }} trigger={['click']} placement="bottomRight">
            <div
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 9,
                cursor: 'pointer',
                padding: '4px 10px',
                borderRadius: 8,
                border: '1px solid #e2e8f0',
                background: '#f8fafc',
                lineHeight: 1.2,
              }}
            >
              <Avatar
                size={26}
                style={{
                  backgroundColor: roleColor[session.role],
                  fontSize: 12,
                  fontWeight: 700,
                }}
              >
                {session.role.slice(0, 1).toUpperCase()}
              </Avatar>
              <div>
                <div style={{ fontSize: 12.5, fontWeight: 600, color: '#0f172a' }}>
                  {session.username}
                </div>
                <div style={{ fontSize: 11, color: '#64748b' }}>{roleLabel[session.role]}</div>
              </div>
            </div>
          </Dropdown>
        </Header>

        <Content
          style={{
            padding: '22px 26px 32px',
            maxWidth: 1480,
            width: '100%',
            margin: '0 auto',
          }}
        >
          <Outlet />
        </Content>
      </Layout>
    </Layout>
  );
};

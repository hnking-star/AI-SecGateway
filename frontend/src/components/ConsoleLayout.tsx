import React, { useState } from 'react';
import { Navigate, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { Avatar, Button, Dropdown, Layout, Menu, message } from 'antd';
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
  SwapOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { UserRole } from '../types';

const { Sider, Header, Content } = Layout;

const ROUTE_TITLES: Record<string, string> = {
  '/apps': '接入应用',
  '/modules/prompt-guard': 'Prompt 注入防护',
  '/modules/tool-guard': 'SQL 与工具防护',
  '/modules/dlp-guard': '数据脱敏防护',
  '/settings': '系统设置',
};

export const ConsoleLayout: React.FC = () => {
  const [collapsed, setCollapsed] = useState(false);
  const location = useLocation();
  const navigate = useNavigate();
  const { session, loginAsRole, logout, resetDemoData } = useAppStore();

  if (!session.loggedIn) {
    return <Navigate to="/login" replace />;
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
      label: 'SQL 与工具防护',
    },
    {
      key: '/modules/dlp-guard',
      icon: <FileProtectOutlined />,
      label: '数据脱敏防护',
    },
    {
      key: '/settings',
      icon: <SettingOutlined />,
      label: '系统设置',
    },
  ];

  const handleRoleChange = (role: UserRole) => {
    loginAsRole(role);
    const labelMap: Record<UserRole, string> = {
      admin: '安全管理员',
      employee: '普通研发',
      guest: '只读访客',
    };
    message.success(`已切换角色：${labelMap[role]}`);
  };

  const userMenu: MenuProps['items'] = [
    {
      key: 'role_admin',
      icon: <SwapOutlined />,
      label: '切换为 安全管理员 (admin)',
      onClick: () => handleRoleChange('admin'),
    },
    {
      key: 'role_employee',
      icon: <SwapOutlined />,
      label: '切换为 普通研发 (employee)',
      onClick: () => handleRoleChange('employee'),
    },
    {
      key: 'role_guest',
      icon: <SwapOutlined />,
      label: '切换为 只读访客 (guest)',
      onClick: () => handleRoleChange('guest'),
    },
    { type: 'divider' },
    {
      key: 'reset_demo',
      icon: <ReloadOutlined />,
      label: '重置演示数据',
      onClick: () => {
        resetDemoData();
        message.success('已重置本地演示数据');
      },
    },
    {
      key: 'logout',
      icon: <LogoutOutlined />,
      danger: true,
      label: '退出登录',
      onClick: () => {
        logout();
        navigate('/login');
      },
    },
  ];

  const roleColor: Record<UserRole, string> = {
    admin: '#1677ff',
    employee: '#0891b2',
    guest: '#64748b',
  };

  const roleLabel: Record<UserRole, string> = {
    admin: '管理员',
    employee: '研发',
    guest: '访客',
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
                  {session.username || 'sec_admin'}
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

import React, { useState } from 'react';
import { Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Avatar,
  Badge,
  Button,
  Dropdown,
  Layout,
  Menu,
  message,
  Segmented,
  Space,
  Tooltip,
} from 'antd';
import type { MenuProps } from 'antd';
import {
  AppstoreOutlined,
  AuditOutlined,
  BellOutlined,
  CheckCircleFilled,
  CloudServerOutlined,
  DashboardOutlined,
  DatabaseOutlined,
  ExclamationCircleFilled,
  FileProtectOutlined,
  LockOutlined,
  LogoutOutlined,
  MenuFoldOutlined,
  MenuUnfoldOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SwapOutlined,
  TeamOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { UserRole } from '../types';

const { Sider, Header, Content } = Layout;

const ROUTE_TITLES: Record<string, string> = {
  '/dashboard': '安全态势总览',
  '/apps': '接入应用中心',
  '/guard-channels': 'Guard 检测模型渠道池',
  '/modules/prompt-guard': '专页一 · Prompt 双层概率检测',
  '/modules/tool-guard': '专页二 · SQLi & Tool 工具安全防护',
  '/modules/dlp-audit': '专页三 · 插件槽位 / DLP / 水印与链式审计',
  '/audit-logs': '全局链式审计日志中心',
  '/settings/users': '用户与 RBAC 角色管理',
};

export const ConsoleLayout: React.FC = () => {
  const [collapsed, setCollapsed] = useState(false);
  const location = useLocation();
  const navigate = useNavigate();
  const {
    session,
    chainStatus,
    pendingApprovalCount,
    apiMode,
    setApiMode,
    loginAsRole,
    logout,
    resetDemoData,
  } = useAppStore();

  const selectedKey = location.pathname.startsWith('/apps/')
    ? '/apps'
    : location.pathname;

  const pageTitle = location.pathname.startsWith('/apps/')
    ? '接入应用专属管理'
    : ROUTE_TITLES[location.pathname] || 'AI-SecGateway 控制台';

  const menuItems: MenuProps['items'] = [
    {
      type: 'group',
      label: collapsed ? '' : '态势感知',
      children: [
        {
          key: '/dashboard',
          icon: <DashboardOutlined />,
          label: '安全态势总览',
        },
      ],
    },
    {
      type: 'group',
      label: collapsed ? '' : '网关接入与引擎',
      children: [
        {
          key: '/apps',
          icon: <AppstoreOutlined />,
          label: '接入应用中心',
        },
        {
          key: '/guard-channels',
          icon: <CloudServerOutlined />,
          label: 'Guard 模型渠道池',
        },
      ],
    },
    {
      type: 'group',
      label: collapsed ? '' : '三大防护专页',
      children: [
        {
          key: '/modules/prompt-guard',
          icon: <SafetyCertificateOutlined />,
          label: 'Prompt 双层检测',
        },
        {
          key: '/modules/tool-guard',
          icon: <DatabaseOutlined />,
          label: (
            <span style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span>SQLi & Tool 安全</span>
              {pendingApprovalCount > 0 && !collapsed && (
                <Badge
                  count={pendingApprovalCount}
                  size="small"
                  style={{ backgroundColor: '#ef4444', boxShadow: 'none' }}
                />
              )}
            </span>
          ),
        },
        {
          key: '/modules/dlp-audit',
          icon: <FileProtectOutlined />,
          label: 'DLP · 水印 · 链审计',
        },
      ],
    },
    {
      type: 'group',
      label: collapsed ? '' : '审计与系统权限',
      children: [
        {
          key: '/audit-logs',
          icon: <AuditOutlined />,
          label: '全局链式审计日志',
        },
        {
          key: '/settings/users',
          icon: <TeamOutlined />,
          label: '用户与 RBAC 角色',
        },
      ],
    },
  ];

  const handleRoleChange = (role: UserRole) => {
    loginAsRole(role);
    const labelMap: Record<UserRole, string> = {
      admin: '安全管理员 (admin)',
      employee: '普通研发 (employee)',
      guest: '只读访客 (guest)',
    };
    message.success(`已切换当前体验角色为：${labelMap[role]}`);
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
      label: '重置本地演示种子数据',
      onClick: () => {
        resetDemoData();
        message.success('已重置全部演示种子数据与哈希链');
      },
    },
    {
      key: 'logout',
      icon: <LogoutOutlined />,
      danger: true,
      label: '退出至登录页',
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

  return (
    <Layout style={{ minHeight: '100vh', background: 'var(--asg-bg)' }}>
      <Sider
        className="asg-sidebar"
        collapsible
        collapsed={collapsed}
        trigger={null}
        width={248}
        style={{
          background: 'linear-gradient(180deg, #09101f 0%, #0f172a 100%)',
          borderRight: '1px solid #1e293b',
          position: 'fixed',
          left: 0,
          top: 0,
          bottom: 0,
          zIndex: 100,
          overflowY: 'auto',
        }}
      >
        {/* Brand Header */}
        <div
          onClick={() => navigate('/dashboard')}
          style={{
            height: 60,
            padding: collapsed ? '0 16px' : '0 18px',
            display: 'flex',
            alignItems: 'center',
            gap: 11,
            cursor: 'pointer',
            borderBottom: '1px solid rgba(148,163,184,0.12)',
          }}
        >
          <div
            style={{
              width: 34,
              height: 34,
              borderRadius: 9,
              background: 'linear-gradient(135deg, #1677ff 0%, #06b6d4 100%)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              boxShadow: '0 4px 12px rgba(22, 119, 255, 0.42)',
              flexShrink: 0,
            }}
          >
            <LockOutlined style={{ color: '#fff', fontSize: 17 }} />
          </div>
          {!collapsed && (
            <div style={{ lineHeight: 1.2 }}>
              <div
                style={{
                  color: '#f8fafc',
                  fontWeight: 700,
                  fontSize: 15.5,
                  letterSpacing: '-0.02em',
                }}
              >
                AI-SecGateway
              </div>
              <div style={{ color: '#64748b', fontSize: 11, fontWeight: 500 }}>
                Enterprise LLM Security
              </div>
            </div>
          )}
        </div>

        <Menu
          theme="dark"
          mode="inline"
          selectedKeys={[selectedKey]}
          items={menuItems}
          onClick={({ key }) => navigate(key)}
          style={{ borderInlineEnd: 'none', paddingTop: 6 }}
        />

        {/* Sidebar bottom engine status card */}
        {!collapsed && (
          <div
            style={{
              margin: '18px 12px 16px',
              padding: '12px 13px',
              borderRadius: 10,
              background: 'rgba(30, 41, 59, 0.72)',
              border: '1px solid rgba(148, 163, 184, 0.16)',
            }}
          >
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                marginBottom: 6,
              }}
            >
              <span style={{ color: '#e2e8f0', fontSize: 12, fontWeight: 600 }}>
                <ThunderboltOutlined style={{ color: '#38bdf8', marginRight: 5 }} />
                数据面网关引擎
              </span>
              <span
                style={{
                  fontSize: 11,
                  color: '#34d399',
                  fontWeight: 600,
                }}
              >
                ● ONLINE
              </span>
            </div>
            <div className="mono" style={{ fontSize: 11, color: '#94a3b8', lineHeight: 1.55 }}>
              <div>Port: :8090 /gw/:app_key</div>
              <div>PolicyCache: 写时失效 · 30s</div>
            </div>
          </div>
        )}
      </Sider>

      <Layout
        style={{
          marginLeft: collapsed ? 80 : 248,
          transition: 'margin-left 0.2s ease',
          background: 'var(--asg-bg)',
        }}
      >
        <Header
          style={{
            height: 58,
            lineHeight: '58px',
            background: '#ffffff',
            borderBottom: '1px solid var(--asg-border)',
            padding: '0 22px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            position: 'sticky',
            top: 0,
            zIndex: 90,
          }}
        >
          <Space size={12}>
            <Button
              type="text"
              icon={collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
              onClick={() => setCollapsed((c) => !c)}
              style={{ fontSize: 16 }}
            />
            <span style={{ fontWeight: 650, fontSize: 15, color: '#0f172a' }}>{pageTitle}</span>
            <span
              style={{
                fontSize: 11.5,
                color: '#1677ff',
                background: '#eff6ff',
                border: '1px solid #bfdbfe',
                padding: '2px 9px',
                borderRadius: 99,
                fontWeight: 600,
                lineHeight: '18px',
              }}
            >
              控制面 /api/v1/admin · 逻辑分离
            </span>
          </Space>

          <Space size={14}>
            {/* SHA-256 Hash Chain Live Health Badge */}
            <Tooltip
              title={
                chainStatus.valid
                  ? `SHA-256 链式审计校验通过 (${chainStatus.verified_blocks}/${chainStatus.total_blocks} 块完整)`
                  : `警告！第 #${chainStatus.broken_seq} 条审计日志哈希断链，点击前往排查修复`
              }
            >
              <div
                onClick={() => navigate('/modules/dlp-audit?tab=audit')}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 6,
                  padding: '4px 11px',
                  borderRadius: 99,
                  cursor: 'pointer',
                  fontSize: 12,
                  fontWeight: 600,
                  lineHeight: '18px',
                  background: chainStatus.valid ? '#ecfdf5' : '#fef2f2',
                  color: chainStatus.valid ? '#047857' : '#dc2626',
                  border: `1px solid ${chainStatus.valid ? '#a7f3d0' : '#fca5a5'}`,
                }}
              >
                {chainStatus.valid ? (
                  <CheckCircleFilled style={{ color: '#10b981' }} />
                ) : (
                  <ExclamationCircleFilled style={{ color: '#ef4444' }} />
                )}
                {chainStatus.valid
                  ? `SHA-256 链完整 (${chainStatus.total_blocks}块)`
                  : `哈希链断链 (#${chainStatus.broken_seq})`}
              </div>
            </Tooltip>

            {/* Pending Approvals Shortcut */}
            <Tooltip title="查看待人工审批高危工具工单">
              <Badge count={pendingApprovalCount} size="small" offset={[-2, 2]}>
                <Button
                  shape="circle"
                  size="middle"
                  icon={<BellOutlined />}
                  onClick={() => navigate('/modules/tool-guard?tab=approvals')}
                />
              </Badge>
            </Tooltip>

            {/* Sandbox / Live API Mode Switch */}
            <Segmented
              size="small"
              value={apiMode}
              onChange={(val) => {
                setApiMode(val as 'mock' | 'live');
                message.info(
                  val === 'mock'
                    ? '已切换至本地持久化 Mock 沙盒模式（全量 CRUD 实时联动）'
                    : '已切换至后端 API 联调模式 (/api/v1/admin/*)'
                );
              }}
              options={[
                { label: '沙盒持久化', value: 'mock' },
                { label: 'API 联调', value: 'live' },
              ]}
            />

            {/* Role Quick Switch & Profile */}
            <Dropdown menu={{ items: userMenu }} trigger={['click']} placement="bottomRight">
              <div
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 9,
                  cursor: 'pointer',
                  padding: '4px 10px',
                  borderRadius: 10,
                  border: '1px solid #e2e8f0',
                  background: '#f8fafc',
                  lineHeight: 1.2,
                }}
              >
                <Avatar
                  size={28}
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
                  <div style={{ fontSize: 11, color: '#64748b' }}>
                    {session.role === 'admin'
                      ? '安全管理员'
                      : session.role === 'employee'
                      ? '普通研发'
                      : '只读访客'}
                  </div>
                </div>
              </div>
            </Dropdown>
          </Space>
        </Header>

        <Content style={{ padding: '20px 24px 32px', maxWidth: 1600, width: '100%', margin: '0 auto' }}>
          <Outlet />
        </Content>
      </Layout>
    </Layout>
  );
};

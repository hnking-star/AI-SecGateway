import React from 'react';
import { Tag } from 'antd';
import {
  ApiOutlined,
  BranchesOutlined,
  CloudServerOutlined,
  RobotOutlined,
} from '@ant-design/icons';
import { IntegrationStatus, PlatformType, UpstreamStatus, UserRole } from '../types';

export const PLATFORM_META: Record<
  PlatformType,
  { label: string; color: string; bg: string; icon: React.ReactNode }
> = {
  dify: {
    label: 'Dify',
    color: '#1677ff',
    bg: '#eff6ff',
    icon: <RobotOutlined />,
  },
  langchain: {
    label: 'LangChain',
    color: '#059669',
    bg: '#ecfdf5',
    icon: <BranchesOutlined />,
  },
  openai_sdk: {
    label: 'OpenAI SDK',
    color: '#7c3aed',
    bg: '#f5f3ff',
    icon: <ApiOutlined />,
  },
  custom: {
    label: 'Custom',
    color: '#d97706',
    bg: '#fffbeb',
    icon: <CloudServerOutlined />,
  },
};

export const PlatformBadge: React.FC<{ type: PlatformType; compact?: boolean }> = ({
  type,
  compact,
}) => {
  const m = PLATFORM_META[type];
  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 5,
        padding: compact ? '2px 8px' : '2px 9px',
        borderRadius: 6,
        fontSize: 12,
        fontWeight: 600,
        color: m.color,
        background: m.bg,
        border: `1px solid ${m.color}24`,
        whiteSpace: 'nowrap',
        flexShrink: 0,
      }}
    >
      {m.icon}
      {m.label}
    </span>
  );
};

export const IntegrationStatusBadge: React.FC<{
  status: IntegrationStatus;
  compact?: boolean;
}> = ({ status, compact }) => {
  if (status === 'connected') {
    return (
      <span
        style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: 6,
          padding: compact ? '2px 9px' : '3px 11px',
          borderRadius: 99,
          fontSize: 12,
          fontWeight: 600,
          background: '#ecfdf5',
          color: '#047857',
          border: '1px solid #a7f3d0',
          whiteSpace: 'nowrap',
          flexShrink: 0,
        }}
      >
        <span className="asg-pulse-dot green" />
        已接入
      </span>
    );
  }
  if (status === 'waiting_traffic') {
    return (
      <span
        style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: 6,
          padding: compact ? '2px 9px' : '3px 11px',
          borderRadius: 99,
          fontSize: 12,
          fontWeight: 600,
          background: '#fffbeb',
          color: '#b45309',
          border: '1px solid #fde68a',
          whiteSpace: 'nowrap',
          flexShrink: 0,
        }}
      >
        <span className="asg-pulse-dot amber" />
        待接入
      </span>
    );
  }
  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 6,
        padding: compact ? '2px 9px' : '3px 11px',
        borderRadius: 99,
        fontSize: 12,
        fontWeight: 600,
        background: '#f1f5f9',
        color: '#64748b',
        border: '1px solid #cbd5e1',
        whiteSpace: 'nowrap',
        flexShrink: 0,
      }}
    >
      <span className="asg-pulse-dot" style={{ background: '#94a3b8' }} />
      已停用
    </span>
  );
};

export const UpstreamStatusBadge: React.FC<{
  status: UpstreamStatus;
  latencyMs?: number;
}> = ({ status, latencyMs }) => {
  const map: Record<UpstreamStatus, { color: string; text: string }> = {
    online: { color: 'success', text: `在线${latencyMs ? ` · ${latencyMs}ms` : ''}` },
    degraded: { color: 'warning', text: '波动' },
    offline: { color: 'error', text: '异常' },
    unknown: { color: 'default', text: '未探测' },
  };
  const cfg = map[status];
  return (
    <Tag color={cfg.color} style={{ margin: 0, borderRadius: 6, fontWeight: 500 }}>
      {cfg.text}
    </Tag>
  );
};

export const RoleBadge: React.FC<{ role: UserRole }> = ({ role }) => {
  const map: Record<UserRole, { color: string; label: string }> = {
    admin: { color: 'blue', label: '管理员' },
    customer: { color: 'cyan', label: '客户' },
  };
  const cfg = map[role] || { color: 'default', label: role };
  return (
    <Tag color={cfg.color} style={{ margin: 0, fontWeight: 500, borderRadius: 6 }}>
      {cfg.label}
    </Tag>
  );
};

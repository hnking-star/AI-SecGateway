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
    label: 'Dify Workflow',
    color: '#1677ff',
    bg: '#eff6ff',
    icon: <RobotOutlined />,
  },
  langchain: {
    label: 'LangChain Agent',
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
    label: 'Custom Gateway',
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
        gap: compact ? 4 : 6,
        padding: compact ? '2px 7px' : '3px 10px',
        borderRadius: 6,
        fontSize: compact ? 11 : 12,
        fontWeight: 600,
        color: m.color,
        background: m.bg,
        border: `1px solid ${m.color}28`,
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
          gap: compact ? 5 : 7,
          padding: compact ? '2px 8px' : '4px 12px',
          borderRadius: 99,
          fontSize: compact ? 11 : 12.5,
          fontWeight: 600,
          background: '#ecfdf5',
          color: '#047857',
          border: '1px solid #a7f3d0',
          whiteSpace: 'nowrap',
          flexShrink: 0,
        }}
      >
        <span className="asg-pulse-dot green" />
        当前已接入
      </span>
    );
  }
  if (status === 'waiting_traffic') {
    return (
      <span
        style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: compact ? 5 : 7,
          padding: compact ? '2px 8px' : '4px 12px',
          borderRadius: 99,
          fontSize: compact ? 11 : 12.5,
          fontWeight: 600,
          background: '#fffbeb',
          color: '#b45309',
          border: '1px solid #fde68a',
          whiteSpace: 'nowrap',
          flexShrink: 0,
        }}
      >
        <span className="asg-pulse-dot amber" />
        等待首包流量
      </span>
    );
  }
  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: compact ? 5 : 7,
        padding: compact ? '2px 8px' : '4px 12px',
        borderRadius: 99,
        fontSize: compact ? 11 : 12.5,
        fontWeight: 600,
        background: '#f1f5f9',
        color: '#64748b',
        border: '1px solid #cbd5e1',
        whiteSpace: 'nowrap',
        flexShrink: 0,
      }}
    >
      <span className="asg-pulse-dot red" style={{ background: '#94a3b8', boxShadow: 'none' }} />
      已停用
    </span>
  );
};

export const UpstreamStatusBadge: React.FC<{
  status: UpstreamStatus;
  latencyMs?: number;
}> = ({ status, latencyMs }) => {
  const map: Record<UpstreamStatus, { color: string; text: string }> = {
    online: { color: 'success', text: `上游在线${latencyMs ? ` · ${latencyMs}ms` : ''}` },
    degraded: { color: 'warning', text: '上游波动' },
    offline: { color: 'error', text: '上游不可达' },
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
    admin: { color: 'blue', label: '安全管理员 (admin)' },
    employee: { color: 'cyan', label: '普通研发 (employee)' },
    guest: { color: 'default', label: '只读访客 (guest)' },
  };
  return (
    <Tag color={map[role].color} style={{ margin: 0, fontWeight: 500, borderRadius: 6 }}>
      {map[role].label}
    </Tag>
  );
};

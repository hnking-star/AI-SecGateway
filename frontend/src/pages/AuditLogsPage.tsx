import React, { useMemo, useState } from 'react';
import {
  Button,
  Descriptions,
  Drawer,
  Input,
  message,
  Select,
  Space,
  Table,
  Tag,
} from 'antd';
import {
  AuditOutlined,
  CheckCircleFilled,
  DownloadOutlined,
  ExclamationCircleFilled,
  EyeOutlined,
  SafetyCertificateOutlined,
  SearchOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { AuditLog } from '../types';

export const AuditLogsPage: React.FC = () => {
  const { db, chainStatus, verifyChainNow } = useAppStore();
  const [search, setSearch] = useState('');
  const [appFilter, setAppFilter] = useState<string>('all');
  const [moduleFilter, setModuleFilter] = useState<string>('all');
  const [actionFilter, setActionFilter] = useState<string>('all');
  const [detailLog, setDetailLog] = useState<AuditLog | null>(null);

  const filteredLogs = useMemo(() => {
    return [...db.auditLogs]
      .sort((a, b) => b.seq - a.seq)
      .filter((log) => {
        const matchSearch =
          !search ||
          log.summary.toLowerCase().includes(search.toLowerCase()) ||
          log.actor.toLowerCase().includes(search.toLowerCase()) ||
          log.curr_hash.toLowerCase().includes(search.toLowerCase());
        const matchApp = appFilter === 'all' || log.app_key === appFilter;
        const matchModule = moduleFilter === 'all' || log.module_code === moduleFilter;
        const matchAction = actionFilter === 'all' || log.action === actionFilter;
        return matchSearch && matchApp && matchModule && matchAction;
      });
  }, [actionFilter, appFilter, db.auditLogs, moduleFilter, search]);

  const exportJson = () => {
    const blob = new Blob([JSON.stringify(filteredLogs, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ai-secgateway-audit-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    message.success(`已导出 ${filteredLogs.length} 条链式审计日志 (JSON)`);
  };

  return (
    <div>
      <div className="asg-page-header">
        <div>
          <h1 className="asg-page-title">
            <AuditOutlined style={{ color: '#1677ff' }} />
            全局链式审计日志中心
            <Tag
              color={chainStatus.valid ? 'success' : 'error'}
              icon={chainStatus.valid ? <CheckCircleFilled /> : <ExclamationCircleFilled />}
              style={{ borderRadius: 99, fontWeight: 600 }}
            >
              {chainStatus.valid
                ? `SHA-256 链校验通过 (${chainStatus.total_blocks} 块)`
                : `第 #${chainStatus.broken_seq} 块哈希断链`}
            </Tag>
          </h1>
          <p className="asg-page-subtitle">
            全平台数据面拦截与控制面配置变更统一留痕，支持按应用、模块、动作、哈希值多维检索与合规导出
          </p>
        </div>
        <Space>
          <Button
            icon={<SafetyCertificateOutlined />}
            onClick={() => {
              const r = verifyChainNow();
              if (r.valid) message.success(`全链核验完好：${r.total_blocks} 条记录 SHA-256 连续无篡改`);
              else message.error(`警报：第 #${r.broken_seq} 条记录哈希校验失败！`);
            }}
          >
            全链哈希核验
          </Button>
          <Button type="primary" icon={<DownloadOutlined />} onClick={exportJson}>
            导出审计取证 JSON
          </Button>
        </Space>
      </div>

      {/* Filters */}
      <div
        className="asg-card"
        style={{ padding: '14px 18px', marginBottom: 16, display: 'flex', flexWrap: 'wrap', gap: 12 }}
      >
        <Input
          allowClear
          prefix={<SearchOutlined style={{ color: '#94a3b8' }} />}
          placeholder="搜索事件摘要、触发账号或 SHA-256 哈希..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          style={{ width: 290 }}
        />
        <Select
          value={appFilter}
          onChange={setAppFilter}
          style={{ width: 185 }}
          options={[
            { value: 'all', label: '全部接入应用' },
            ...db.applications.map((a) => ({ value: a.app_key, label: a.name })),
            { value: 'global', label: '全局策略中心' },
          ]}
        />
        <Select
          value={moduleFilter}
          onChange={setModuleFilter}
          style={{ width: 175 }}
          options={[
            { value: 'all', label: '全部防护模块' },
            { value: 'm1_prompt_guard', label: 'M1 Prompt 检测' },
            { value: 'm2_tool_sqli', label: 'M2 SQLi & Tool' },
            { value: 'm3_dlp_audit', label: 'M3 DLP & 水印' },
            { value: 'control_plane', label: '控制面配置变更' },
          ]}
        />
        <Select
          value={actionFilter}
          onChange={setActionFilter}
          style={{ width: 145 }}
          options={[
            { value: 'all', label: '全部处置动作' },
            { value: 'block', label: '攻击拦截 (block)' },
            { value: 'warn', label: '预警放行 (warn)' },
            { value: 'approval_pending', label: '待审批' },
            { value: 'allow', label: '正常放行 (allow)' },
            { value: 'config_change', label: '策略变更' },
          ]}
        />
      </div>

      <div className="asg-card" style={{ padding: 16 }}>
        <Table
          size="small"
          rowKey="id"
          dataSource={filteredLogs}
          pagination={{ pageSize: 10 }}
          columns={[
            {
              title: '区块',
              dataIndex: 'seq',
              width: 72,
              render: (v: number) => {
                const isBroken = !chainStatus.valid && chainStatus.broken_seq === v;
                return (
                  <Tag color={isBroken ? 'error' : 'default'} className="mono" style={{ fontWeight: 700 }}>
                    #{v}
                  </Tag>
                );
              },
            },
            {
              title: '发生时间',
              dataIndex: 'timestamp',
              width: 158,
              render: (v: string) => <span className="mono">{v}</span>,
            },
            {
              title: '应用 / 模块',
              width: 210,
              render: (_, log) => (
                <div>
                  <div style={{ fontWeight: 600 }}>{log.app_name}</div>
                  <Tag color="blue" className="mono" style={{ marginTop: 2, fontSize: 11 }}>
                    {log.module_code}
                  </Tag>
                </div>
              ),
            },
            {
              title: '动作 / 风险',
              width: 120,
              render: (_, log) => (
                <Space direction="vertical" size={2}>
                  <Tag
                    color={
                      log.action === 'block'
                        ? 'error'
                        : log.action === 'warn'
                        ? 'warning'
                        : log.action === 'approval_pending'
                        ? 'purple'
                        : 'success'
                    }
                    style={{ margin: 0 }}
                  >
                    {log.action.toUpperCase()}
                  </Tag>
                  <span style={{ fontSize: 11, color: '#64748b' }}>Risk: {log.risk_level}</span>
                </Space>
              ),
            },
            {
              title: '事件摘要',
              dataIndex: 'summary',
              ellipsis: true,
            },
            {
              title: '区块哈希 (curr_hash)',
              dataIndex: 'curr_hash',
              width: 155,
              render: (h: string) => (
                <span className="mono" style={{ fontSize: 11.5, color: '#047857' }}>
                  {h.slice(0, 16)}...
                </span>
              ),
            },
            {
              title: '详情',
              width: 78,
              render: (_, log) => (
                <Button size="small" icon={<EyeOutlined />} onClick={() => setDetailLog(log)}>
                  查看
                </Button>
              ),
            },
          ]}
        />
      </div>

      <Drawer
        open={!!detailLog}
        title={`链式审计区块详情 #${detailLog?.seq}`}
        onClose={() => setDetailLog(null)}
        width={560}
      >
        {detailLog && (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <Descriptions column={1} bordered size="small">
              <Descriptions.Item label="日志 ID">
                <span className="mono">{detailLog.id}</span>
              </Descriptions.Item>
              <Descriptions.Item label="时间戳">
                <span className="mono">{detailLog.timestamp}</span>
              </Descriptions.Item>
              <Descriptions.Item label="接入应用">
                {detailLog.app_name} (<span className="mono">{detailLog.app_key}</span>)
              </Descriptions.Item>
              <Descriptions.Item label="防护模块">{detailLog.module_code}</Descriptions.Item>
              <Descriptions.Item label="触发账号">
                <span className="mono">{detailLog.actor}</span>
              </Descriptions.Item>
              <Descriptions.Item label="事件摘要">{detailLog.summary}</Descriptions.Item>
              <Descriptions.Item label="前序哈希 (prev_hash)">
                <span className="mono" style={{ fontSize: 11.5, wordBreak: 'break-all' }}>
                  {detailLog.prev_hash}
                </span>
              </Descriptions.Item>
              <Descriptions.Item label="当前哈希 (curr_hash)">
                <span className="mono" style={{ fontSize: 11.5, wordBreak: 'break-all', color: '#047857' }}>
                  {detailLog.curr_hash}
                </span>
              </Descriptions.Item>
            </Descriptions>

            <div>
              <div style={{ fontWeight: 650, marginBottom: 6 }}>原始载荷详情 (detail_json)</div>
              <pre className="asg-code-block" style={{ margin: 0 }}>
                {(() => {
                  try {
                    return JSON.stringify(JSON.parse(detailLog.detail_json), null, 2);
                  } catch {
                    return detailLog.detail_json;
                  }
                })()}
              </pre>
            </div>
          </Space>
        )}
      </Drawer>
    </div>
  );
};

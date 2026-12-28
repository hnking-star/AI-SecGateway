import React, { useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button, Col, Progress, Row, Space, Table, Tag, Tooltip } from 'antd';
import type { EChartsOption } from 'echarts';
import {
  AppstoreOutlined,
  ArrowRightOutlined,
  CheckCircleFilled,
  ExclamationCircleFilled,
  SafetyCertificateOutlined,
  StopOutlined,
  ThunderboltOutlined,
  WarningOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { EChartBox } from '../components/EChartBox';
import { IntegrationStatusBadge, PlatformBadge, UpstreamStatusBadge } from '../components/PlatformBadge';

export const DashboardPage: React.FC = () => {
  const navigate = useNavigate();
  const { db, chainStatus, pendingApprovalCount } = useAppStore();

  const totalRequests = useMemo(
    () => db.applications.reduce((sum, a) => sum + a.today_requests, 0),
    [db.applications]
  );
  const totalBlocked = useMemo(
    () => db.applications.reduce((sum, a) => sum + a.today_blocked, 0),
    [db.applications]
  );
  const connectedAppsCount = useMemo(
    () => db.applications.filter((a) => a.integration_status === 'connected').length,
    [db.applications]
  );
  const avgLatency = useMemo(() => {
    const active = db.applications.filter((a) => a.avg_latency_ms > 0);
    if (!active.length) return 38;
    return Math.round(active.reduce((s, a) => s + a.avg_latency_ms, 0) / active.length);
  }, [db.applications]);

  const trafficOption: EChartsOption = useMemo(
    () => ({
      tooltip: {
        trigger: 'axis',
        backgroundColor: '#0f172a',
        borderColor: '#334155',
        textStyle: { color: '#f8fafc', fontSize: 12 },
      },
      legend: {
        top: 0,
        left: 'center',
        itemWidth: 10,
        itemHeight: 10,
        textStyle: { color: '#64748b', fontSize: 12 },
      },
      grid: { left: 46, right: 42, top: 48, bottom: 26 },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: [
          '02:00', '04:00', '06:00', '08:00', '10:00', '12:00',
          '14:00', '16:00', '18:00', '20:00', '22:00', '00:00', '01:50',
        ],
        axisLine: { lineStyle: { color: '#e2e8f0' } },
        axisLabel: { color: '#64748b', fontSize: 11 },
      },
      yAxis: [
        {
          type: 'value',
          name: '代理请求数',
          nameTextStyle: { color: '#94a3b8', fontSize: 11 },
          splitLine: { lineStyle: { color: '#f1f5f9', type: 'dashed' } },
          axisLabel: { color: '#64748b', fontSize: 11 },
        },
        {
          type: 'value',
          name: '拦截数',
          nameTextStyle: { color: '#94a3b8', fontSize: 11 },
          splitLine: { show: false },
          axisLabel: { color: '#64748b', fontSize: 11 },
        },
      ],
      series: [
        {
          name: '代理总流量',
          type: 'line',
          smooth: true,
          showSymbol: false,
          lineStyle: { width: 2.5, color: '#1677ff' },
          areaStyle: {
            color: {
              type: 'linear',
              x: 0, y: 0, x2: 0, y2: 1,
              colorStops: [
                { offset: 0, color: 'rgba(22, 119, 255, 0.22)' },
                { offset: 1, color: 'rgba(22, 119, 255, 0.01)' },
              ],
            },
          },
          data: [920, 740, 810, 1890, 3120, 2860, 3480, 3920, 3340, 2910, 2480, 2190, 1978],
        },
        {
          name: 'Prompt 注入拦截',
          type: 'line',
          yAxisIndex: 1,
          smooth: true,
          showSymbol: false,
          lineStyle: { width: 2, color: '#ef4444' },
          data: [8, 5, 6, 14, 24, 19, 28, 31, 25, 22, 18, 16, 15],
        },
        {
          name: 'SQLi/Tool 阻断',
          type: 'line',
          yAxisIndex: 1,
          smooth: true,
          showSymbol: false,
          lineStyle: { width: 2, color: '#f59e0b' },
          data: [3, 2, 2, 7, 11, 9, 15, 13, 12, 9, 8, 7, 6],
        },
        {
          name: 'DLP 脱敏/阻断',
          type: 'line',
          yAxisIndex: 1,
          smooth: true,
          showSymbol: false,
          lineStyle: { width: 2, color: '#7c3aed' },
          data: [4, 3, 4, 9, 14, 12, 16, 18, 14, 11, 9, 8, 9],
        },
      ],
    }),
    []
  );

  const attackDistOption: EChartsOption = useMemo(
    () => ({
      tooltip: {
        trigger: 'item',
        backgroundColor: '#0f172a',
        borderColor: '#334155',
        textStyle: { color: '#f8fafc', fontSize: 12 },
        formatter: '{b}: {c} 次 ({d}%)',
      },
      legend: {
        bottom: 0,
        itemWidth: 10,
        itemHeight: 10,
        textStyle: { color: '#475569', fontSize: 11.5 },
      },
      series: [
        {
          name: '拦截分布',
          type: 'pie',
          radius: ['52%', '74%'],
          center: ['50%', '43%'],
          avoidLabelOverlap: true,
          itemStyle: { borderRadius: 6, borderColor: '#fff', borderWidth: 2 },
          label: { show: false },
          data: [
            { value: 148, name: 'Prompt 越狱/角色扮演', itemStyle: { color: '#ef4444' } },
            { value: 68, name: '外部文档间接注入', itemStyle: { color: '#f97316' } },
            { value: 84, name: 'SQLi AST 语法树拦截', itemStyle: { color: '#f59e0b' } },
            { value: 42, name: 'SSRF/越权 Tool 拦截', itemStyle: { color: '#1677ff' } },
            { value: 63, name: 'DLP 凭证与敏感数据', itemStyle: { color: '#7c3aed' } },
          ],
        },
      ],
    }),
    []
  );

  const recentHighRisk = useMemo(
    () =>
      [...db.auditLogs]
        .sort((a, b) => b.seq - a.seq)
        .filter((l) => l.action === 'block' || l.action === 'approval_pending' || l.action === 'warn')
        .slice(0, 5),
    [db.auditLogs]
  );

  return (
    <div>
      {/* Page Header */}
      <div className="asg-page-header">
        <div>
          <h1 className="asg-page-title">
            全局安全态势总览
            <Tag color="blue" style={{ fontWeight: 600, borderRadius: 6 }}>
              实时防护运行中
            </Tag>
          </h1>
          <p className="asg-page-subtitle">
            统一观测所有接入 LLM / Agent 应用的数据面流量、三大安全模块拦截趋势、待审批工单与 SHA-256 链式审计健康度
          </p>
        </div>
        <Space>
          <Button onClick={() => navigate('/modules/prompt-guard')}>
            Prompt 双层演练台
          </Button>
          <Button type="primary" icon={<AppstoreOutlined />} onClick={() => navigate('/apps')}>
            管理接入应用
          </Button>
        </Space>
      </div>

      {/* 4 Core KPI Cards */}
      <Row gutter={[16, 16]} style={{ marginBottom: 18 }}>
        <Col xs={24} sm={12} xl={6}>
          <div className="asg-kpi-card" onClick={() => navigate('/apps')} style={{ cursor: 'pointer' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
              <div>
                <div style={{ fontSize: 12.5, color: '#64748b', fontWeight: 600 }}>已接入防护应用</div>
                <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, marginTop: 8 }}>
                  <span style={{ fontSize: 30, fontWeight: 800, color: '#0f172a', lineHeight: 1 }}>
                    {connectedAppsCount}
                  </span>
                  <span style={{ fontSize: 13, color: '#64748b' }}>/ {db.applications.length} 总应用</span>
                </div>
              </div>
              <div
                style={{
                  width: 42,
                  height: 42,
                  borderRadius: 11,
                  background: '#eff6ff',
                  color: '#1677ff',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontSize: 20,
                }}
              >
                <AppstoreOutlined />
              </div>
            </div>
            <div style={{ marginTop: 14, display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 12 }}>
              <span style={{ color: '#059669', fontWeight: 600 }}>
                ● {db.applications.filter((a) => a.upstream_status === 'online').length} 上游探活在线
              </span>
              <span style={{ color: '#64748b' }}>Dify · LangChain · SDK</span>
            </div>
          </div>
        </Col>

        <Col xs={24} sm={12} xl={6}>
          <div className="asg-kpi-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
              <div>
                <div style={{ fontSize: 12.5, color: '#64748b', fontWeight: 600 }}>今日代理请求 / 平均延迟</div>
                <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, marginTop: 8 }}>
                  <span style={{ fontSize: 30, fontWeight: 800, color: '#0f172a', lineHeight: 1 }}>
                    {totalRequests.toLocaleString()}
                  </span>
                  <Tag color="cyan" style={{ margin: 0, fontWeight: 600 }}>
                    {avgLatency} ms
                  </Tag>
                </div>
              </div>
              <div
                style={{
                  width: 42,
                  height: 42,
                  borderRadius: 11,
                  background: '#ecfeff',
                  color: '#0891b2',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontSize: 20,
                }}
              >
                <ThunderboltOutlined />
              </div>
            </div>
            <div style={{ marginTop: 14, display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 12 }}>
              <span style={{ color: '#059669', fontWeight: 600 }}>↑ 14.8% 较昨日同期</span>
              <span style={{ color: '#64748b' }}>本地短路 P99 11ms</span>
            </div>
          </div>
        </Col>

        <Col xs={24} sm={12} xl={6}>
          <div
            className="asg-kpi-card"
            onClick={() => navigate('/modules/prompt-guard')}
            style={{ cursor: 'pointer' }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
              <div>
                <div style={{ fontSize: 12.5, color: '#64748b', fontWeight: 600 }}>累计拦截高危攻击</div>
                <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, marginTop: 8 }}>
                  <span style={{ fontSize: 30, fontWeight: 800, color: '#dc2626', lineHeight: 1 }}>
                    {totalBlocked}
                  </span>
                  <span style={{ fontSize: 12.5, color: '#ef4444', fontWeight: 600 }}>
                    拦截率 {totalRequests ? ((totalBlocked / totalRequests) * 100).toFixed(2) : '0.00'}%
                  </span>
                </div>
              </div>
              <div
                style={{
                  width: 42,
                  height: 42,
                  borderRadius: 11,
                  background: '#fef2f2',
                  color: '#ef4444',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontSize: 20,
                }}
              >
                <StopOutlined />
              </div>
            </div>
            <div style={{ marginTop: 14, display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 12 }}>
              <span style={{ color: '#475569' }}>Prompt 216 · SQLi/Tool 126</span>
              <span style={{ color: '#7c3aed', fontWeight: 600 }}>DLP 63</span>
            </div>
          </div>
        </Col>

        <Col xs={24} sm={12} xl={6}>
          <div className="asg-kpi-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
              <div>
                <div style={{ fontSize: 12.5, color: '#64748b', fontWeight: 600 }}>待审批工单 & 哈希链状态</div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginTop: 8 }}>
                  <span
                    onClick={() => navigate('/modules/tool-guard?tab=approvals')}
                    style={{
                      fontSize: 30,
                      fontWeight: 800,
                      color: pendingApprovalCount > 0 ? '#d97706' : '#0f172a',
                      lineHeight: 1,
                      cursor: 'pointer',
                    }}
                  >
                    {pendingApprovalCount}
                  </span>
                  <Tag
                    onClick={() => navigate('/modules/dlp-audit?tab=audit')}
                    color={chainStatus.valid ? 'success' : 'error'}
                    icon={chainStatus.valid ? <CheckCircleFilled /> : <ExclamationCircleFilled />}
                    style={{ margin: 0, fontWeight: 600, cursor: 'pointer', borderRadius: 6 }}
                  >
                    {chainStatus.valid ? 'SHA-256 链完好' : `第#${chainStatus.broken_seq}块异常`}
                  </Tag>
                </div>
              </div>
              <div
                style={{
                  width: 42,
                  height: 42,
                  borderRadius: 11,
                  background: chainStatus.valid ? '#ecfdf5' : '#fef2f2',
                  color: chainStatus.valid ? '#10b981' : '#ef4444',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontSize: 20,
                }}
              >
                <SafetyCertificateOutlined />
              </div>
            </div>
            <div style={{ marginTop: 14, display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 12 }}>
              <span
                style={{ color: '#1677ff', fontWeight: 600, cursor: 'pointer' }}
                onClick={() => navigate('/modules/tool-guard?tab=approvals')}
              >
                前往处理待审批 →
              </span>
              <span className="mono" style={{ color: '#64748b' }}>
                {chainStatus.verified_blocks}/{chainStatus.total_blocks} blocks
              </span>
            </div>
          </div>
        </Col>
      </Row>

      {/* Charts Row */}
      <Row gutter={[16, 16]} style={{ marginBottom: 18 }}>
        <Col xs={24} lg={16}>
          <div className="asg-card">
            <div className="asg-card-header">
              <div>
                <div style={{ fontWeight: 700, fontSize: 15, color: '#0f172a' }}>
                  24h 代理流量与三大安全模块拦截趋势
                </div>
                <div style={{ fontSize: 12, color: '#64748b', marginTop: 2 }}>
                  数据面 /gw/:app_key/v1 实时检测吞吐与 Prompt / SQLi-Tool / DLP 三维阻断统计
                </div>
              </div>
              <Tag color="blue" style={{ margin: 0 }}>今日实时</Tag>
            </div>
            <div className="asg-card-body">
              <EChartBox option={trafficOption} height={268} />
            </div>
          </div>
        </Col>

        <Col xs={24} lg={8}>
          <div className="asg-card" style={{ height: '100%' }}>
            <div className="asg-card-header">
              <div>
                <div style={{ fontWeight: 700, fontSize: 15, color: '#0f172a' }}>
                  攻击威胁类型分布
                </div>
                <div style={{ fontSize: 12, color: '#64748b', marginTop: 2 }}>
                  按三大核心防护引擎归类统计
                </div>
              </div>
              <Tag color="red" style={{ margin: 0 }}>近 24h</Tag>
            </div>
            <div className="asg-card-body">
              <EChartBox option={attackDistOption} height={268} />
            </div>
          </div>
        </Col>
      </Row>

      {/* Connected Apps Health Matrix */}
      <div className="asg-card" style={{ marginBottom: 18 }}>
        <div className="asg-card-header">
          <div>
            <div style={{ fontWeight: 700, fontSize: 15, color: '#0f172a' }}>
              已接入 AI 应用健康矩阵（点击卡片直达应用专属防护台）
            </div>
            <div style={{ fontSize: 12, color: '#64748b', marginTop: 2 }}>
              双维接入态校验：上游探活连通性 + 下游真实网关流量触达状态
            </div>
          </div>
          <Button type="link" onClick={() => navigate('/apps')} style={{ padding: 0 }}>
            全部应用 ({db.applications.length}) <ArrowRightOutlined />
          </Button>
        </div>
        <div className="asg-card-body">
          <Row gutter={[14, 14]}>
            {db.applications.map((app) => {
              const enabledModules = app.bindings.filter((b) => b.enabled).length;
              return (
                <Col xs={24} md={12} xl={6} key={app.id}>
                  <div
                    onClick={() => navigate(`/apps/${app.id}`)}
                    style={{
                      padding: 15,
                      borderRadius: 11,
                      border: '1px solid #e2e8f0',
                      background: '#fafcff',
                      cursor: 'pointer',
                      transition: 'all 0.18s ease',
                    }}
                    onMouseEnter={(e) => {
                      e.currentTarget.style.borderColor = '#1677ff';
                      e.currentTarget.style.boxShadow = '0 6px 18px rgba(22,119,255,0.1)';
                    }}
                    onMouseLeave={(e) => {
                      e.currentTarget.style.borderColor = '#e2e8f0';
                      e.currentTarget.style.boxShadow = 'none';
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, marginBottom: 10 }}>
                      <PlatformBadge type={app.platform_type} compact />
                      <IntegrationStatusBadge status={app.integration_status} compact />
                    </div>
                    <div style={{ fontWeight: 700, fontSize: 14.5, color: '#0f172a', marginBottom: 3 }}>
                      {app.name}
                    </div>
                    <div className="mono" style={{ fontSize: 11.5, color: '#64748b', marginBottom: 10 }}>
                      /gw/{app.app_key}/v1
                    </div>

                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: '#475569', marginBottom: 8 }}>
                      <span>今日请求 <strong>{app.today_requests.toLocaleString()}</strong></span>
                      <span>拦截 <strong style={{ color: '#dc2626' }}>{app.today_blocked}</strong></span>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingTop: 9, borderTop: '1px dashed #e2e8f0' }}>
                      <UpstreamStatusBadge status={app.upstream_status} latencyMs={app.upstream_latency_ms} />
                      <Tooltip title="已启用三大防护模块数量">
                        <span style={{ fontSize: 11.5, color: '#1677ff', fontWeight: 600 }}>
                          防护 {enabledModules}/3 模块
                        </span>
                      </Tooltip>
                    </div>
                  </div>
                </Col>
              );
            })}
          </Row>
        </div>
      </div>

      {/* Bottom: Recent High-Risk Events + Guard Channels Health */}
      <Row gutter={[16, 16]}>
        <Col xs={24} lg={16}>
          <div className="asg-card">
            <div className="asg-card-header">
              <div style={{ fontWeight: 700, fontSize: 15, color: '#0f172a' }}>
                <WarningOutlined style={{ color: '#ef4444', marginRight: 7 }} />
                实时高危拦截与审批动态
              </div>
              <Button type="link" size="small" onClick={() => navigate('/audit-logs')}>
                完整链式审计日志 →
              </Button>
            </div>
            <div style={{ padding: '4px 16px 14px' }}>
              <Table
                size="small"
                pagination={false}
                rowKey="id"
                dataSource={recentHighRisk}
                columns={[
                  {
                    title: '时间',
                    dataIndex: 'timestamp',
                    width: 145,
                    render: (v: string) => <span className="mono" style={{ fontSize: 12, color: '#64748b' }}>{v.slice(5)}</span>,
                  },
                  {
                    title: '接入应用',
                    dataIndex: 'app_name',
                    width: 150,
                    render: (v: string) => <span style={{ fontWeight: 600 }}>{v}</span>,
                  },
                  {
                    title: '处置动作',
                    dataIndex: 'action',
                    width: 100,
                    render: (v: string) => {
                      const map: Record<string, { color: string; text: string }> = {
                        block: { color: 'error', text: '攻击拦截' },
                        warn: { color: 'warning', text: '预警放行' },
                        approval_pending: { color: 'purple', text: '待审批' },
                      };
                      const cfg = map[v] || { color: 'default', text: v };
                      return <Tag color={cfg.color} style={{ margin: 0 }}>{cfg.text}</Tag>;
                    },
                  },
                  {
                    title: '事件摘要',
                    dataIndex: 'summary',
                    ellipsis: true,
                  },
                ]}
              />
            </div>
          </div>
        </Col>

        <Col xs={24} lg={8}>
          <div className="asg-card" style={{ height: '100%' }}>
            <div className="asg-card-header">
              <div style={{ fontWeight: 700, fontSize: 15, color: '#0f172a' }}>
                Guard 检测模型渠道池健康度
              </div>
              <Button type="link" size="small" onClick={() => navigate('/guard-channels')}>
                渠道配置 →
              </Button>
            </div>
            <div className="asg-card-body">
              <Space direction="vertical" size={12} style={{ width: '100%' }}>
                {db.guardChannels.map((ch) => (
                  <div
                    key={ch.id}
                    style={{
                      padding: '10px 12px',
                      borderRadius: 9,
                      border: '1px solid #eef2f7',
                      background: ch.enabled ? '#ffffff' : '#f8fafc',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                      <span style={{ fontWeight: 650, fontSize: 13 }}>
                        <Tag color="blue" style={{ marginRight: 6 }}>P{ch.priority}</Tag>
                        {ch.name}
                      </span>
                      <Tag
                        color={ch.enabled && ch.health_status === 'healthy' ? 'success' : 'default'}
                        style={{ margin: 0 }}
                      >
                        {ch.enabled ? `${ch.last_latency_ms}ms` : '已停用'}
                      </Tag>
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 11.5, color: '#64748b' }}>
                      <span className="mono">{ch.model_name}</span>
                      <span>{ch.json_schema_verified ? 'JSON Schema ✓' : '待验证'}</span>
                    </div>
                    <Progress
                      percent={ch.enabled ? Math.max(25, 100 - Math.round(ch.last_latency_ms / 5)) : 0}
                      showInfo={false}
                      size="small"
                      strokeColor={ch.enabled ? '#10b981' : '#cbd5e1'}
                      style={{ marginTop: 4, marginBottom: 0 }}
                    />
                  </div>
                ))}
              </Space>
            </div>
          </div>
        </Col>
      </Row>
    </div>
  );
};

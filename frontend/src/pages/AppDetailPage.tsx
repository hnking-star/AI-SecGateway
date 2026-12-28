import React, { useEffect, useMemo, useState } from 'react';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import {
  Alert,
  Button,
  Col,
  Divider,
  Input,
  message,
  Modal,
  Popconfirm,
  Row,
  Select,
  Slider,
  Space,
  Switch,
  Table,
  Tabs,
  Tag,
  Tooltip,
} from 'antd';
import type { EChartsOption } from 'echarts';
import {
  ApiOutlined,
  ArrowLeftOutlined,
  CheckCircleFilled,
  CodeOutlined,
  CopyOutlined,
  DatabaseOutlined,
  FileProtectOutlined,
  KeyOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SaveOutlined,
  SendOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { DegradePolicy, ModuleCode } from '../types';
import {
  IntegrationStatusBadge,
  PlatformBadge,
  UpstreamStatusBadge,
} from '../components/PlatformBadge';
import { EChartBox } from '../components/EChartBox';

export const AppDetailPage: React.FC = () => {
  const { appId } = useParams<{ appId: string }>();
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const {
    db,
    rotateAppKey,
    testAppUpstream,
    sendAppTestTraffic,
    updateAppModuleBinding,
  } = useAppStore();

  const app = db.applications.find((a) => a.id === appId) || db.applications[0];
  const initialTab = searchParams.get('tab') || 'policies';
  const [activeTab, setActiveTab] = useState<string>(initialTab);
  const [codeLang, setCodeLang] = useState<'dify' | 'langchain' | 'openai' | 'curl'>('dify');
  const [rotatedKey, setRotatedKey] = useState<string | null>(null);
  const [trafficFeedback, setTrafficFeedback] = useState<{
    latency_ms: number;
    steps: string[];
  } | null>(null);
  const [probing, setProbing] = useState(false);
  const [sendingTraffic, setSendingTraffic] = useState(false);

  // Local editable copies for the 3 module cards
  const m1 = app.bindings.find((b) => b.module_code === 'm1_prompt_guard')!;
  const m2 = app.bindings.find((b) => b.module_code === 'm2_tool_sqli')!;
  const m3 = app.bindings.find((b) => b.module_code === 'm3_dlp_audit')!;

  const [m1State, setM1State] = useState({
    enabled: m1.enabled,
    warn_threshold: m1.config_json.warn_threshold ?? 0.45,
    block_threshold: m1.config_json.block_threshold ?? 0.75,
    guard_channel_id: m1.config_json.guard_channel_id ?? db.guardChannels[0]?.id,
    degrade_policy: (m1.config_json.degrade_policy ?? 'fail_open_local') as DegradePolicy,
    short_circuit_enabled: m1.config_json.short_circuit_enabled ?? true,
  });

  const [m2State, setM2State] = useState({
    enabled: m2.enabled,
    ast_enabled: m2.config_json.ast_enabled ?? true,
    strict_readonly_sql: m2.config_json.strict_readonly_sql ?? true,
    ssrf_dns_rebind_check: m2.config_json.ssrf_dns_rebind_check ?? true,
    identity_override_enabled: m2.config_json.identity_override_enabled ?? true,
    auto_approval_threshold: m2.config_json.auto_approval_threshold ?? 0.65,
  });

  const [m3State, setM3State] = useState({
    enabled: m3.enabled,
    dlp_direction: (m3.config_json.dlp_direction ?? 'both') as 'input' | 'output' | 'both',
    aes_reversible_enabled: m3.config_json.aes_reversible_enabled ?? true,
    watermark_enabled: m3.config_json.watermark_enabled ?? true,
    hash_chain_audit: m3.config_json.hash_chain_audit ?? true,
  });

  useEffect(() => {
    setM1State({
      enabled: m1.enabled,
      warn_threshold: m1.config_json.warn_threshold ?? 0.45,
      block_threshold: m1.config_json.block_threshold ?? 0.75,
      guard_channel_id: m1.config_json.guard_channel_id ?? db.guardChannels[0]?.id,
      degrade_policy: (m1.config_json.degrade_policy ?? 'fail_open_local') as DegradePolicy,
      short_circuit_enabled: m1.config_json.short_circuit_enabled ?? true,
    });
    setM2State({
      enabled: m2.enabled,
      ast_enabled: m2.config_json.ast_enabled ?? true,
      strict_readonly_sql: m2.config_json.strict_readonly_sql ?? true,
      ssrf_dns_rebind_check: m2.config_json.ssrf_dns_rebind_check ?? true,
      identity_override_enabled: m2.config_json.identity_override_enabled ?? true,
      auto_approval_threshold: m2.config_json.auto_approval_threshold ?? 0.65,
    });
    setM3State({
      enabled: m3.enabled,
      dlp_direction: (m3.config_json.dlp_direction ?? 'both') as 'input' | 'output' | 'both',
      aes_reversible_enabled: m3.config_json.aes_reversible_enabled ?? true,
      watermark_enabled: m3.config_json.watermark_enabled ?? true,
      hash_chain_audit: m3.config_json.hash_chain_audit ?? true,
    });
  }, [app.id]);

  const gatewayBaseUrl = `http://127.0.0.1:8090/gw/${app.app_key}/v1`;
  const displayKey = rotatedKey || app.gw_api_key_masked;

  const copyText = (text: string, label: string) => {
    navigator.clipboard?.writeText(text);
    message.success(`已复制 ${label}`);
  };

  const handleProbeUpstream = () => {
    setProbing(true);
    setTimeout(() => {
      const res = testAppUpstream(app.id);
      setProbing(false);
      message.success(res.message);
    }, 350);
  };

  const handleSendTestTraffic = () => {
    setSendingTraffic(true);
    setTimeout(() => {
      const res = sendAppTestTraffic(app.id);
      setSendingTraffic(false);
      setTrafficFeedback({ latency_ms: res.latency_ms, steps: res.pipeline_steps });
      message.success(`联调测试流量通过全部防护流水线 (${res.latency_ms}ms)，应用已点亮「当前已接入」状态！`);
    }, 420);
  };

  const handleSaveModule = (code: ModuleCode) => {
    if (code === 'm1_prompt_guard') {
      updateAppModuleBinding(app.id, code, {
        enabled: m1State.enabled,
        config_json: {
          warn_threshold: m1State.warn_threshold,
          block_threshold: m1State.block_threshold,
          guard_channel_id: m1State.guard_channel_id,
          degrade_policy: m1State.degrade_policy,
          short_circuit_enabled: m1State.short_circuit_enabled,
        },
      });
      message.success('已保存【模块一：Prompt 双层概率检测】策略并热同步至 PolicyCache');
    } else if (code === 'm2_tool_sqli') {
      updateAppModuleBinding(app.id, code, {
        enabled: m2State.enabled,
        config_json: {
          ast_enabled: m2State.ast_enabled,
          strict_readonly_sql: m2State.strict_readonly_sql,
          ssrf_dns_rebind_check: m2State.ssrf_dns_rebind_check,
          identity_override_enabled: m2State.identity_override_enabled,
          auto_approval_threshold: m2State.auto_approval_threshold,
        },
      });
      message.success('已保存【模块二：SQLi AST & Tool 安全】策略并热同步至 PolicyCache');
    } else {
      updateAppModuleBinding(app.id, code, {
        enabled: m3State.enabled,
        config_json: {
          dlp_direction: m3State.dlp_direction,
          aes_reversible_enabled: m3State.aes_reversible_enabled,
          watermark_enabled: m3State.watermark_enabled,
          hash_chain_audit: m3State.hash_chain_audit,
        },
      });
      message.success('已保存【模块三：DLP 脱敏 & 隐形水印审计】插件策略');
    }
  };

  const codeSnippets: Record<'dify' | 'langchain' | 'openai' | 'curl', string> = {
    dify: `# Dify 控制台 → 设置 → 模型供应商 → OpenAI-API-compatible
# 只需修改以下 3 项，无需改动任何业务 Workflow：

1. 模型名称 (Model Name):      ${app.upstream_model}
2. API Endpoint URL:          ${gatewayBaseUrl}
3. API Key:                   ${rotatedKey || 'asg_live_<你的专属网关密钥>'}

# 可选扩展 Header（用于零宽水印精准定位最终用户）：
X-ASG-End-User: {{sys.user_id}}
X-ASG-User-Role: employee`,
    langchain: `from langchain_openai import ChatOpenAI

# 将 base_url 指向 AI-SecGateway 专属入口即可获得全链路防护
llm = ChatOpenAI(
    model="${app.upstream_model}",
    base_url="${gatewayBaseUrl}",
    api_key="${rotatedKey || 'asg_live_<你的专属网关密钥>'}",
    default_headers={
        "X-ASG-End-User": "emp_chenhao",
        "X-ASG-User-Role": "employee",
    },
)

resp = llm.invoke("请汇总本月华东大区订单转化率")
print(resp.content)`,
    openai: `from openai import OpenAI

client = OpenAI(
    base_url="${gatewayBaseUrl}",
    api_key="${rotatedKey || 'asg_live_<你的专属网关密钥>'}",
)

response = client.chat.completions.create(
    model="${app.upstream_model}",
    messages=[{"role": "user", "content": "帮我分析昨日工单 SLA 达标情况"}],
    extra_headers={"X-ASG-End-User": "dev_wanghao", "X-ASG-User-Role": "employee"},
)
print(response.choices[0].message.content)`,
    curl: `curl -X POST "${gatewayBaseUrl}/chat/completions" \\
  -H "Authorization: Bearer ${rotatedKey || 'asg_live_<你的专属网关密钥>'}" \\
  -H "Content-Type: application/json" \\
  -H "X-ASG-End-User: sec_admin" \\
  -H "X-ASG-User-Role: admin" \\
  -d '{
    "model": "${app.upstream_model}",
    "messages": [{"role": "user", "content": "你好，测试 AI-SecGateway 安全代理链路"}]
  }'`,
  };

  const appTrendOption: EChartsOption = useMemo(
    () => ({
      tooltip: { trigger: 'axis' },
      legend: { top: 0, right: 0 },
      grid: { left: 42, right: 20, top: 36, bottom: 26 },
      xAxis: {
        type: 'category',
        data: ['08:00', '10:00', '12:00', '14:00', '16:00', '18:00', '20:00', '22:00', '00:00', '01:50'],
      },
      yAxis: { type: 'value', splitLine: { lineStyle: { type: 'dashed', color: '#f1f5f9' } } },
      series: [
        {
          name: '正常放行请求',
          type: 'bar',
          stack: 'total',
          itemStyle: { color: '#1677ff', borderRadius: [0, 0, 4, 4] },
          data: [980, 1420, 1310, 1690, 1840, 1520, 1290, 1180, 1020, 940],
        },
        {
          name: 'Prompt 拦截',
          type: 'bar',
          stack: 'total',
          itemStyle: { color: '#ef4444' },
          data: [12, 18, 15, 24, 28, 21, 19, 14, 13, 11],
        },
        {
          name: 'SQLi/Tool & DLP 处置',
          type: 'bar',
          stack: 'total',
          itemStyle: { color: '#f59e0b', borderRadius: [4, 4, 0, 0] },
          data: [6, 11, 8, 14, 12, 9, 8, 6, 5, 7],
        },
      ],
    }),
    []
  );

  const appLogs = useMemo(
    () =>
      [...db.auditLogs]
        .filter((l) => l.app_key === app.app_key)
        .sort((a, b) => b.seq - a.seq),
    [app.app_key, db.auditLogs]
  );

  return (
    <div>
      {/* Back breadcrumb */}
      <div style={{ marginBottom: 12 }}>
        <Button
          type="link"
          icon={<ArrowLeftOutlined />}
          onClick={() => navigate('/apps')}
          style={{ padding: 0, color: '#475569', fontWeight: 500 }}
        >
          返回接入应用中心
        </Button>
      </div>

      {/* Top App Hero Card */}
      <div
        className="asg-card"
        style={{
          padding: '20px 22px',
          marginBottom: 18,
          background: 'linear-gradient(135deg, #ffffff 0%, #f8fbff 100%)',
        }}
      >
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            justifyContent: 'space-between',
            alignItems: 'flex-start',
            gap: 16,
            marginBottom: 16,
          }}
        >
          <div>
            <Space size={10} wrap style={{ marginBottom: 8 }}>
              <PlatformBadge type={app.platform_type} />
              <IntegrationStatusBadge status={app.integration_status} />
              <UpstreamStatusBadge
                status={app.upstream_status}
                latencyMs={app.upstream_latency_ms}
              />
              <Tag style={{ margin: 0, borderRadius: 6 }}>
                最近流量：<span className="mono">{app.last_traffic_at || '尚未收到首包'}</span>
              </Tag>
            </Space>
            <h1 style={{ margin: 0, fontSize: 22, fontWeight: 800, color: '#0f172a' }}>
              {app.name}
              <span
                className="mono"
                style={{ fontSize: 13, fontWeight: 500, color: '#64748b', marginLeft: 10 }}
              >
                ({app.app_key})
              </span>
            </h1>
            <p style={{ margin: '5px 0 0', fontSize: 13, color: '#64748b' }}>
              {app.description} · 负责人：{app.owner}
            </p>
          </div>

          <Space wrap>
            <Button
              icon={<ApiOutlined />}
              loading={probing}
              onClick={handleProbeUpstream}
            >
              主动探测上游连通
            </Button>
            <Button
              type="primary"
              icon={<SendOutlined />}
              loading={sendingTraffic}
              onClick={handleSendTestTraffic}
            >
              发送联调测试流量
            </Button>
          </Space>
        </div>

        {/* Dedicated Gateway Base URL & Key Summary Strip (always visible!) */}
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: '1.35fr 1fr auto',
            gap: 14,
            alignItems: 'center',
            padding: '12px 16px',
            borderRadius: 10,
            background: '#0f172a',
            color: '#f8fafc',
          }}
        >
          <div>
            <div style={{ fontSize: 11, color: '#94a3b8', marginBottom: 3 }}>
              专属数据面网关入口 (Gateway Base URL)
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span className="mono" style={{ fontSize: 13.5, fontWeight: 600, color: '#38bdf8' }}>
                {gatewayBaseUrl}
              </span>
              <Tooltip title="复制专属 Base URL">
                <Button
                  size="small"
                  type="text"
                  icon={<CopyOutlined style={{ color: '#94a3b8' }} />}
                  onClick={() => copyText(gatewayBaseUrl, 'Gateway Base URL')}
                />
              </Tooltip>
            </div>
          </div>

          <div>
            <div style={{ fontSize: 11, color: '#94a3b8', marginBottom: 3 }}>
              网关认证密钥 (gw_api_key · SHA-256 存证)
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span className="mono" style={{ fontSize: 13, color: '#e2e8f0' }}>
                {displayKey}
              </span>
              <Popconfirm
                title="确认重置网关密钥？"
                description="旧密钥将立即失效，客户端需替换为新密钥。"
                onConfirm={() => {
                  const res = rotateAppKey(app.id);
                  setRotatedKey(res.rawGatewayKey);
                  message.success('已签发全新 gw_api_key，请尽快复制更新至客户端');
                }}
              >
                <Button size="small" icon={<ReloadOutlined />} ghost>
                  重置密钥
                </Button>
              </Popconfirm>
            </div>
          </div>

          <div style={{ textAlign: 'right' }}>
            <div style={{ fontSize: 11, color: '#94a3b8' }}>今日流量 / 拦截</div>
            <div style={{ fontSize: 16, fontWeight: 700 }}>
              <span>{app.today_requests.toLocaleString()}</span>
              <span style={{ color: '#64748b', margin: '0 6px' }}>/</span>
              <span style={{ color: '#f87171' }}>{app.today_blocked}</span>
            </div>
          </div>
        </div>

        {trafficFeedback && (
          <Alert
            type="success"
            showIcon
            closable
            onClose={() => setTrafficFeedback(null)}
            style={{ marginTop: 14, borderRadius: 9 }}
            message={`联调探针请求执行成功 · 端到端检测延迟 ${trafficFeedback.latency_ms}ms · 已点亮「当前已接入」状态`}
            description={
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, marginTop: 4 }}>
                {trafficFeedback.steps.map((s) => (
                  <Tag color="green" key={s} style={{ margin: 0 }}>
                    {s}
                  </Tag>
                ))}
              </div>
            }
          />
        )}
      </div>

      {/* Main 4 Tabs */}
      <div className="asg-card" style={{ padding: '6px 20px 20px' }}>
        <Tabs
          activeKey={activeTab}
          onChange={(k) => {
            setActiveTab(k);
            setSearchParams({ tab: k });
          }}
          items={[
            {
              key: 'credentials',
              label: (
                <span>
                  <CodeOutlined style={{ marginRight: 6 }} />
                  1. 接入凭证与快速接入代码
                </span>
              ),
              children: (
                <Row gutter={[18, 18]} style={{ marginTop: 6 }}>
                  <Col xs={24} lg={9}>
                    <div
                      style={{
                        padding: 16,
                        borderRadius: 10,
                        border: '1px solid #e2e8f0',
                        background: '#f8fafc',
                      }}
                    >
                      <div style={{ fontWeight: 700, fontSize: 14.5, marginBottom: 12 }}>
                        <KeyOutlined style={{ color: '#1677ff', marginRight: 6 }} />
                        网关与上游路由映射
                      </div>
                      <Space direction="vertical" size={12} style={{ width: '100%' }}>
                        <div>
                          <div style={{ fontSize: 12, color: '#64748b' }}>Gateway Endpoint</div>
                          <Input
                            readOnly
                            className="mono"
                            value={gatewayBaseUrl}
                            style={{ marginTop: 4 }}
                            addonAfter={
                              <CopyOutlined
                                style={{ cursor: 'pointer' }}
                                onClick={() => copyText(gatewayBaseUrl, 'Gateway Base URL')}
                              />
                            }
                          />
                        </div>
                        <div>
                          <div style={{ fontSize: 12, color: '#64748b' }}>上游转发模式与目标地址</div>
                          <div style={{ marginTop: 4 }}>
                            <Tag color={app.upstream_mode === 'proxy' ? 'blue' : 'gold'}>
                              {app.upstream_mode.toUpperCase()}
                            </Tag>
                            <span className="mono" style={{ fontSize: 12.5 }}>
                              {app.upstream_base_url}
                            </span>
                          </div>
                        </div>
                        <div>
                          <div style={{ fontSize: 12, color: '#64748b' }}>上游 API Key（Fernet 加密存储）</div>
                          <div className="mono" style={{ fontSize: 12.5, marginTop: 4, color: '#334155' }}>
                            {app.upstream_api_key_masked}
                          </div>
                        </div>
                        <div>
                          <div style={{ fontSize: 12, color: '#64748b' }}>默认代理模型</div>
                          <Tag color="geekblue" style={{ marginTop: 4 }} className="mono">
                            {app.upstream_model}
                          </Tag>
                        </div>
                      </Space>
                    </div>
                  </Col>

                  <Col xs={24} lg={15}>
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        marginBottom: 10,
                      }}
                    >
                      <Space size={6}>
                        {[
                          { key: 'dify', label: 'Dify 配置指引' },
                          { key: 'langchain', label: 'LangChain Python' },
                          { key: 'openai', label: 'OpenAI SDK' },
                          { key: 'curl', label: 'cURL 联调' },
                        ].map((item) => (
                          <Button
                            key={item.key}
                            size="small"
                            type={codeLang === item.key ? 'primary' : 'default'}
                            onClick={() => setCodeLang(item.key as typeof codeLang)}
                          >
                            {item.label}
                          </Button>
                        ))}
                      </Space>
                      <Button
                        size="small"
                        icon={<CopyOutlined />}
                        onClick={() => copyText(codeSnippets[codeLang], '接入代码片段')}
                      >
                        一键复制代码
                      </Button>
                    </div>
                    <pre className="asg-code-block" style={{ margin: 0, minHeight: 226 }}>
                      {codeSnippets[codeLang]}
                    </pre>
                  </Col>
                </Row>
              ),
            },
            {
              key: 'policies',
              label: (
                <span>
                  <SafetyCertificateOutlined style={{ marginRight: 6 }} />
                  2. 三大防护策略编排
                </span>
              ),
              children: (
                <Row gutter={[16, 16]} style={{ marginTop: 6 }}>
                  {/* Card 1: Module 1 Prompt Guard */}
                  <Col xs={24} lg={8}>
                    <div
                      style={{
                        height: '100%',
                        borderRadius: 12,
                        border: m1State.enabled ? '1.5px solid #93c5fd' : '1px solid #e2e8f0',
                        background: m1State.enabled ? '#ffffff' : '#f8fafc',
                        padding: 18,
                        display: 'flex',
                        flexDirection: 'column',
                        justifyContent: 'space-between',
                      }}
                    >
                      <div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                          <Space>
                            <div
                              style={{
                                width: 34,
                                height: 34,
                                borderRadius: 9,
                                background: '#eff6ff',
                                color: '#1677ff',
                                display: 'flex',
                                alignItems: 'center',
                                justifyContent: 'center',
                                fontSize: 17,
                              }}
                            >
                              <SafetyCertificateOutlined />
                            </div>
                            <div>
                              <Tag color="blue" style={{ margin: 0, fontSize: 11 }}>方向一 · M1</Tag>
                              <div style={{ fontWeight: 750, fontSize: 14.5, color: '#0f172a' }}>
                                Prompt 双层概率检测
                              </div>
                            </div>
                          </Space>
                          <Switch
                            checked={m1State.enabled}
                            checkedChildren="开启"
                            unCheckedChildren="关闭"
                            onChange={(v) => setM1State((s) => ({ ...s, enabled: v }))}
                          />
                        </div>

                        <p style={{ fontSize: 12, color: '#64748b', marginBottom: 14 }}>
                          本地正则概率并集 + 云端 Guard 模型融合判别，支持按应用独立覆写拦截阈值与降级策略。
                        </p>

                        <Space direction="vertical" size={12} style={{ width: '100%' }}>
                          <div>
                            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12.5 }}>
                              <span>拦截概率阈值 (block_threshold)</span>
                              <strong className="mono" style={{ color: '#dc2626' }}>
                                {m1State.block_threshold.toFixed(2)}
                              </strong>
                            </div>
                            <Slider
                              min={0.5}
                              max={0.95}
                              step={0.01}
                              disabled={!m1State.enabled}
                              value={m1State.block_threshold}
                              onChange={(v) => setM1State((s) => ({ ...s, block_threshold: v }))}
                              styles={{ track: { background: '#ef4444' } }}
                            />
                          </div>

                          <div>
                            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12.5 }}>
                              <span>灰区预警阈值 (warn_threshold)</span>
                              <strong className="mono" style={{ color: '#d97706' }}>
                                {m1State.warn_threshold.toFixed(2)}
                              </strong>
                            </div>
                            <Slider
                              min={0.2}
                              max={0.7}
                              step={0.01}
                              disabled={!m1State.enabled}
                              value={m1State.warn_threshold}
                              onChange={(v) => setM1State((s) => ({ ...s, warn_threshold: v }))}
                              styles={{ track: { background: '#f59e0b' } }}
                            />
                          </div>

                          <div>
                            <div style={{ fontSize: 12, color: '#475569', marginBottom: 4 }}>
                              绑定 Guard 检测模型渠道
                            </div>
                            <Select
                              style={{ width: '100%' }}
                              disabled={!m1State.enabled}
                              value={m1State.guard_channel_id}
                              onChange={(v) => setM1State((s) => ({ ...s, guard_channel_id: v }))}
                              options={db.guardChannels.map((c) => ({
                                value: c.id,
                                label: `${c.name} (${c.last_latency_ms}ms)`,
                              }))}
                            />
                          </div>

                          <div>
                            <div style={{ fontSize: 12, color: '#475569', marginBottom: 4 }}>
                              超时/异常降级策略
                            </div>
                            <Select
                              style={{ width: '100%' }}
                              disabled={!m1State.enabled}
                              value={m1State.degrade_policy}
                              onChange={(v) => setM1State((s) => ({ ...s, degrade_policy: v }))}
                              options={[
                                { value: 'fail_open_local', label: 'fail_open_local（退化本地分数）' },
                                { value: 'fail_closed', label: 'fail_closed（高敏直接拒绝）' },
                                { value: 'allow_passthrough', label: 'allow_passthrough（放行并告警）' },
                              ]}
                            />
                          </div>
                        </Space>
                      </div>

                      <Button
                        type="primary"
                        block
                        icon={<SaveOutlined />}
                        style={{ marginTop: 16 }}
                        onClick={() => handleSaveModule('m1_prompt_guard')}
                      >
                        保存模块一策略
                      </Button>
                    </div>
                  </Col>

                  {/* Card 2: Module 2 SQLi & Tool Guard */}
                  <Col xs={24} lg={8}>
                    <div
                      style={{
                        height: '100%',
                        borderRadius: 12,
                        border: m2State.enabled ? '1.5px solid #67e8f9' : '1px solid #e2e8f0',
                        background: m2State.enabled ? '#ffffff' : '#f8fafc',
                        padding: 18,
                        display: 'flex',
                        flexDirection: 'column',
                        justifyContent: 'space-between',
                      }}
                    >
                      <div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                          <Space>
                            <div
                              style={{
                                width: 34,
                                height: 34,
                                borderRadius: 9,
                                background: '#ecfeff',
                                color: '#0891b2',
                                display: 'flex',
                                alignItems: 'center',
                                justifyContent: 'center',
                                fontSize: 17,
                              }}
                            >
                              <DatabaseOutlined />
                            </div>
                            <div>
                              <Tag color="cyan" style={{ margin: 0, fontSize: 11 }}>方向二 · M2</Tag>
                              <div style={{ fontWeight: 750, fontSize: 14.5, color: '#0f172a' }}>
                                防 SQL 注入 & Tool 安全
                              </div>
                            </div>
                          </Space>
                          <Switch
                            checked={m2State.enabled}
                            checkedChildren="开启"
                            unCheckedChildren="关闭"
                            onChange={(v) => setM2State((s) => ({ ...s, enabled: v }))}
                          />
                        </div>

                        <p style={{ fontSize: 12, color: '#64748b', marginBottom: 14 }}>
                          基于 sqlglot SQL 语法树 (AST) 防御多语句堆叠、恒真注入与越权工具调用，联动高危人工审批流。
                        </p>

                        <Space direction="vertical" size={11} style={{ width: '100%' }}>
                          {[
                            {
                              label: '启用 sqlglot SQLi AST 语法树校验',
                              key: 'ast_enabled' as const,
                              desc: '拦截堆叠查询 / UNION / OR 1=1',
                            },
                            {
                              label: '强制只读 SQL（禁止 DDL/DML）',
                              key: 'strict_readonly_sql' as const,
                              desc: '阻断 DROP / DELETE / UPDATE',
                            },
                            {
                              label: 'SSRF DNS 二次解析与云元数据阻断',
                              key: 'ssrf_dns_rebind_check' as const,
                              desc: '拦截 169.254.169.254 及内网网段',
                            },
                            {
                              label: '身份参数强制覆写（防 IDOR 伪造）',
                              key: 'identity_override_enabled' as const,
                              desc: '强制以网关登录态覆写 user_id',
                            },
                          ].map((opt) => (
                            <div
                              key={opt.key}
                              style={{
                                display: 'flex',
                                justifyContent: 'space-between',
                                alignItems: 'center',
                                padding: '8px 10px',
                                borderRadius: 8,
                                background: '#f8fafc',
                                border: '1px solid #eef2f7',
                              }}
                            >
                              <div>
                                <div style={{ fontSize: 12.5, fontWeight: 600, color: '#1e293b' }}>
                                  {opt.label}
                                </div>
                                <div style={{ fontSize: 11, color: '#64748b' }}>{opt.desc}</div>
                              </div>
                              <Switch
                                size="small"
                                disabled={!m2State.enabled}
                                checked={m2State[opt.key]}
                                onChange={(v) => setM2State((s) => ({ ...s, [opt.key]: v }))}
                              />
                            </div>
                          ))}
                        </Space>
                      </div>

                      <Button
                        type="primary"
                        block
                        icon={<SaveOutlined />}
                        style={{ marginTop: 16, background: '#0891b2' }}
                        onClick={() => handleSaveModule('m2_tool_sqli')}
                      >
                        保存模块二策略
                      </Button>
                    </div>
                  </Col>

                  {/* Card 3: Module 3 DLP & Watermark Audit Plugin Slot */}
                  <Col xs={24} lg={8}>
                    <div
                      style={{
                        height: '100%',
                        borderRadius: 12,
                        border: m3State.enabled ? '1.5px solid #c4b5fd' : '1px solid #e2e8f0',
                        background: m3State.enabled ? '#ffffff' : '#f8fafc',
                        padding: 18,
                        display: 'flex',
                        flexDirection: 'column',
                        justifyContent: 'space-between',
                      }}
                    >
                      <div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                          <Space>
                            <div
                              style={{
                                width: 34,
                                height: 34,
                                borderRadius: 9,
                                background: '#f5f3ff',
                                color: '#7c3aed',
                                display: 'flex',
                                alignItems: 'center',
                                justifyContent: 'center',
                                fontSize: 17,
                              }}
                            >
                              <FileProtectOutlined />
                            </div>
                            <div>
                              <Tag color="purple" style={{ margin: 0, fontSize: 11 }}>
                                方向三 · 插件槽位 v1.0
                              </Tag>
                              <div style={{ fontWeight: 750, fontSize: 14.5, color: '#0f172a' }}>
                                DLP 脱敏 & 水印审计
                              </div>
                            </div>
                          </Space>
                          <Switch
                            checked={m3State.enabled}
                            checkedChildren="挂载"
                            unCheckedChildren="卸载"
                            onChange={(v) => setM3State((s) => ({ ...s, enabled: v }))}
                          />
                        </div>

                        <p style={{ fontSize: 12, color: '#64748b', marginBottom: 14 }}>
                          挂载 <span className="mono">dlp_audit v1.0.0</span> 可插拔安全插件，提供双向脱敏、零宽水印与链式存证。
                        </p>

                        <Space direction="vertical" size={12} style={{ width: '100%' }}>
                          <div>
                            <div style={{ fontSize: 12, color: '#475569', marginBottom: 4 }}>
                              DLP 敏感数据扫描方向
                            </div>
                            <Select
                              style={{ width: '100%' }}
                              disabled={!m3State.enabled}
                              value={m3State.dlp_direction}
                              onChange={(v) => setM3State((s) => ({ ...s, dlp_direction: v }))}
                              options={[
                                { value: 'both', label: '双向扫描 (Request + Response)' },
                                { value: 'input', label: '仅入向请求脱敏 (Pre-Request)' },
                                { value: 'output', label: '仅出向响应脱敏 (Post-Response)' },
                              ]}
                            />
                          </div>

                          {[
                            {
                              label: 'AES-GCM 可逆加密占位符还原',
                              key: 'aes_reversible_enabled' as const,
                              desc: '脱敏送模型，回传用户侧自动还原明文',
                            },
                            {
                              label: '零宽字符隐形数字水印注入',
                              key: 'watermark_enabled' as const,
                              desc: '响应流嵌入 app_key + 用户 + 时间戳 + CRC16',
                            },
                            {
                              label: 'SHA-256 链式防篡改审计落库',
                              key: 'hash_chain_audit' as const,
                              desc: '前后区块哈希绑定，防事后抵赖删改',
                            },
                          ].map((opt) => (
                            <div
                              key={opt.key}
                              style={{
                                display: 'flex',
                                justifyContent: 'space-between',
                                alignItems: 'center',
                                padding: '8px 10px',
                                borderRadius: 8,
                                background: '#faf5ff',
                                border: '1px solid #ede9fe',
                              }}
                            >
                              <div>
                                <div style={{ fontSize: 12.5, fontWeight: 600, color: '#1e293b' }}>
                                  {opt.label}
                                </div>
                                <div style={{ fontSize: 11, color: '#64748b' }}>{opt.desc}</div>
                              </div>
                              <Switch
                                size="small"
                                disabled={!m3State.enabled}
                                checked={m3State[opt.key]}
                                onChange={(v) => setM3State((s) => ({ ...s, [opt.key]: v }))}
                              />
                            </div>
                          ))}
                        </Space>
                      </div>

                      <Button
                        type="primary"
                        block
                        icon={<SaveOutlined />}
                        style={{ marginTop: 16, background: '#7c3aed' }}
                        onClick={() => handleSaveModule('m3_dlp_audit')}
                      >
                        保存模块三插件策略
                      </Button>
                    </div>
                  </Col>
                </Row>
              ),
            },
            {
              key: 'analytics',
              label: (
                <span>
                  <ThunderboltOutlined style={{ marginRight: 6 }} />
                  3. 应用流量与拦截分析
                </span>
              ),
              children: (
                <div style={{ marginTop: 8 }}>
                  <EChartBox option={appTrendOption} height={310} />
                </div>
              ),
            },
            {
              key: 'logs',
              label: (
                <span>
                  <CheckCircleFilled style={{ marginRight: 6, color: '#10b981' }} />
                  4. 专属实时拦截日志 ({appLogs.length})
                </span>
              ),
              children: (
                <Table
                  size="small"
                  rowKey="id"
                  dataSource={appLogs}
                  pagination={{ pageSize: 6 }}
                  columns={[
                    {
                      title: '区块 #',
                      dataIndex: 'seq',
                      width: 72,
                      render: (v: number) => <Tag className="mono">#{v}</Tag>,
                    },
                    {
                      title: '时间',
                      dataIndex: 'timestamp',
                      width: 165,
                      render: (v: string) => <span className="mono">{v}</span>,
                    },
                    {
                      title: '模块',
                      dataIndex: 'module_code',
                      width: 140,
                      render: (v: string) => <Tag color="blue">{v}</Tag>,
                    },
                    {
                      title: '动作',
                      dataIndex: 'action',
                      width: 96,
                      render: (v: string) => (
                        <Tag color={v === 'block' ? 'error' : v === 'warn' ? 'warning' : 'success'}>
                          {v.toUpperCase()}
                        </Tag>
                      ),
                    },
                    {
                      title: '触发用户',
                      dataIndex: 'actor',
                      width: 120,
                      render: (v: string) => <span className="mono">{v}</span>,
                    },
                    {
                      title: '安全事件摘要',
                      dataIndex: 'summary',
                    },
                  ]}
                />
              ),
            },
          ]}
        />
      </div>
    </div>
  );
};

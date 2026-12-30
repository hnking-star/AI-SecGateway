import React, { useEffect, useMemo, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import {
  App as AntdApp,
  Button,
  Col,
  Empty,
  Form,
  Input,
  Modal,
  Popconfirm,
  Radio,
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
import {
  ApiOutlined,
  ArrowLeftOutlined,
  CloudServerOutlined,
  CodeOutlined,
  CopyOutlined,
  DatabaseOutlined,
  EditOutlined,
  FileProtectOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  UserOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { getGatewayCompatBaseUrl, getGatewayOrigin } from '../api/client';
import { IntegrationStatusBadge, PlatformBadge } from '../components/PlatformBadge';

interface UnifiedHitItem {
  ruleName: string;
  ruleType?: string;
  pattern?: string;
  location?: string;
  snippet?: string;
  context?: string;
  score?: number;
}

interface UnifiedAppLog {
  id: string;
  time: string;
  module: string;
  summary: string;
  fullText?: string;
  responsePreview?: string;
  risk: string;
  status: string;
  statusColor: string;
  ruleTags: string[];
  hitLocationSummary: string;
  reason: string;
  channelInfo?: string;
  argsPreview?: string;
  toolName?: string;
  hitItems: UnifiedHitItem[];
}

export const AppDetailPage: React.FC = () => {
  const { message } = AntdApp.useApp();
  const { appId } = useParams<{ appId: string }>();
  const navigate = useNavigate();
  const { db, session, rotateAppKey, probeApp, updateApp, updateAppModuleBinding } = useAppStore();
  const isAdmin = session.role === 'admin';

  const app = db.applications.find((a) => a.id === appId);
  const [rotatedKey, setRotatedKey] = useState<string | null>(null);
  const [probing, setProbing] = useState(false);
  const [codeModalOpen, setCodeModalOpen] = useState(false);
  const [upstreamModalOpen, setUpstreamModalOpen] = useState(false);
  const [savingUpstream, setSavingUpstream] = useState(false);
  const [upstreamForm] = Form.useForm();
  const upstreamModeWatch = Form.useWatch('upstream_mode', upstreamForm);
  const [selectedLog, setSelectedLog] = useState<UnifiedAppLog | null>(null);

  const m1 = app?.bindings.find((b) => b.module_code === 'm1_prompt_guard');
  const m2 = app?.bindings.find((b) => b.module_code === 'm2_tool_sqli');
  const m3 = app?.bindings.find((b) => b.module_code === 'm3_dlp_audit');

  const [blockThreshold, setBlockThreshold] = useState<number>(
    m1?.config_json.block_threshold ?? 0.75
  );
  const [sqlMode, setSqlMode] = useState<'readonly' | 'standard'>(
    m2?.config_json.strict_readonly_sql === false ? 'standard' : 'readonly'
  );
  const [dlpAction, setDlpAction] = useState<'aes' | 'mask' | 'block'>(
    m3?.config_json.dlp_action ?? (m3?.config_json.aes_reversible_enabled === false ? 'mask' : 'aes')
  );

  useEffect(() => {
    if (m1) setBlockThreshold(m1.config_json.block_threshold ?? 0.75);
    if (m2) setSqlMode(m2.config_json.strict_readonly_sql === false ? 'standard' : 'readonly');
    if (m3) {
      setDlpAction(
        m3.config_json.dlp_action ?? (m3.config_json.aes_reversible_enabled === false ? 'mask' : 'aes')
      );
    }
  }, [m1, m2, m3]);

  const recentAppLogs = useMemo<UnifiedAppLog[]>(() => {
    if (!app) return [];
    const pLogs: UnifiedAppLog[] = db.promptLogs
      .filter((l) => l.app_key === app.app_key)
      .map((l) => {
        const matchedRules = Array.isArray(l.matched_rules) ? l.matched_rules : [];
        const hitItems: UnifiedHitItem[] = matchedRules.map((r) => ({
          ruleName: r.name || 'Prompt 规则',
          ruleType: r.match_type || r.category || 'regex',
          pattern: r.pattern || '',
          location: r.offset ? `字符偏移 ${r.offset}` : '输入文本',
          snippet: r.matched_text || '',
          context: r.matched_context || '',
          score: typeof r.weight === 'number' ? r.weight : undefined,
        }));
        const ruleTags = matchedRules.map((r) => r.name);
        if (ruleTags.length === 0 && l.decision !== 'allow' && l.channel_name) {
          ruleTags.push(`${l.channel_name} 语义研判`);
        }
        const hitLocationSummary =
          matchedRules.length > 0
            ? matchedRules
                .map((r) =>
                  r.matched_text
                    ? `命中「${r.matched_text}」${r.offset ? ` (位置 ${r.offset})` : ''}`
                    : r.name
                )
                .join('；')
            : l.reason || '未命中风险规则';
        return {
          id: l.id,
          time: l.created_at,
          module: 'Prompt 注入防护',
          summary: l.clean_user_text || l.prompt_preview,
          fullText: l.clean_user_text || l.full_text || l.prompt_preview,
          responsePreview: l.response_preview || '',
          risk: `概率 ${l.final_prob.toFixed(2)}`,
          status: l.decision === 'block' ? '已拦截' : l.decision === 'warn' ? '预警' : '放行',
          statusColor:
            l.decision === 'block' ? 'error' : l.decision === 'warn' ? 'warning' : 'success',
          ruleTags,
          hitLocationSummary,
          reason: l.reason,
          channelInfo: `${l.channel_name || 'Local'} · 本地 ${l.local_score.toFixed(2)} / 云端 ${l.llm_prob.toFixed(2)} / 阈值 ${l.threshold_used.toFixed(2)}${l.latency_ms ? ` · ${l.latency_ms}ms` : ''}`,
          hitItems,
        };
      });

    const tLogs: UnifiedAppLog[] = db.toolLogs
      .filter((l) => l.app_key === app.app_key)
      .map((l) => {
        const findings = Array.isArray(l.findings) ? l.findings : [];
        const hitItems: UnifiedHitItem[] = findings.map((f) => ({
          ruleName: f.rule_name || '工具安全规则',
          ruleType: f.type || 'tool',
          location: f.field ? `参数字段 ${f.field}` : `工具 ${l.tool_name}`,
          snippet: f.detail || '',
          score: typeof f.risk_score === 'number' ? f.risk_score : undefined,
        }));
        const ruleTags = Array.from(
          new Set(findings.map((f) => f.rule_name).filter((x): x is string => Boolean(x)))
        );
        const hitLocationSummary =
          findings.length > 0
            ? findings
                .map((f) => `${f.field ? `[${f.field}] ` : ''}${f.detail || f.rule_name || ''}`)
                .join('；')
            : l.risk_feature || '白名单及参数检测通过';
        return {
          id: l.id,
          time: l.created_at,
          module: '工具防护',
          summary: `${l.tool_name} · ${l.args_preview || l.risk_feature}`,
          risk: `风险 ${l.risk_score.toFixed(2)}`,
          status:
            l.status === 'blocked'
              ? '已拦截'
              : l.status === 'pending'
              ? '待审批'
              : l.status === 'rejected'
              ? '已驳回'
              : '放行',
          statusColor:
            l.status === 'blocked' || l.status === 'rejected'
              ? 'error'
              : l.status === 'pending'
              ? 'purple'
              : 'success',
          ruleTags,
          hitLocationSummary,
          reason: l.risk_feature,
          argsPreview: l.args_preview,
          toolName: l.tool_name,
          hitItems,
        };
      });

    const dLogs: UnifiedAppLog[] = db.dlpLogs
      .filter((l) => l.app_key === app.app_key)
      .map((l) => {
        const hits = Array.isArray(l.hits) ? l.hits : [];
        const hitItems: UnifiedHitItem[] = hits.map((h) => ({
          ruleName: h.rule_name || h.entity_type || 'DLP 规则',
          ruleType: h.action || l.action,
          location: h.entity_type || l.entity_type,
          snippet: h.original ? `${h.original} → ${h.replacement || ''}` : h.replacement || '',
        }));
        const ruleTags =
          hits.length > 0
            ? Array.from(new Set(hits.map((h) => h.rule_name || h.entity_type || '敏感数据')))
            : l.entity_type && l.entity_type !== '无命中'
            ? [l.entity_type]
            : [];
        const hitLocationSummary =
          hits.length > 0
            ? hits.map((h) => `${h.entity_type || ''}: ${h.original || ''} → ${h.replacement || ''}`).join('；')
            : l.reason || (l.entity_type !== '无命中' ? `命中类型：${l.entity_type}` : '未命中敏感数据');
        return {
          id: l.id,
          time: l.created_at,
          module: '数据脱敏防护',
          summary: l.masked_preview,
          risk: l.entity_type,
          status:
            l.status === 'blocked'
              ? '已阻断'
              : l.status === 'encrypted'
              ? '加密替换'
              : l.status === 'masked'
              ? '已脱敏'
              : '放行',
          statusColor: l.status === 'blocked' ? 'error' : l.status === 'allowed' ? 'success' : 'blue',
          ruleTags,
          hitLocationSummary,
          reason: l.reason || '',
          hitItems,
        };
      });

    return [...pLogs, ...tLogs, ...dLogs].sort((a, b) => b.time.localeCompare(a.time)).slice(0, 20);
  }, [app, db.dlpLogs, db.promptLogs, db.toolLogs]);

  if (!app || !m1 || !m2 || !m3) {
    return (
      <div className="asg-card" style={{ padding: 48 }}>
        <Empty description="未找到该应用或无权访问" />
        <div style={{ textAlign: 'center', marginTop: 16 }}>
          <Button onClick={() => navigate('/apps')}>返回接入应用</Button>
        </div>
      </div>
    );
  }

  const gatewayOrigin = getGatewayOrigin();
  const gatewayCompatPrefix = getGatewayCompatBaseUrl(app.app_key);
  const displayKey = rotatedKey || app.gw_api_key_masked;
  const keyPlaceholder = rotatedKey || 'asg_live_<你的网关密钥>';

  const copyText = (text: string, label: string) => {
    navigator.clipboard?.writeText(text);
    message.success(`已复制 ${label}`);
  };

  const handleProbe = async () => {
    setProbing(true);
    try {
      const res = await probeApp(app.id);
      message.success(`连通性正常 (${res.latency_ms}ms)`);
    } catch (err) {
      message.error((err as Error).message || '探测失败');
    } finally {
      setProbing(false);
    }
  };

  const openUpstreamModal = () => {
    upstreamForm.setFieldsValue({
      upstream_mode: app.upstream_mode,
      upstream_base_url: app.upstream_mode === 'mock' ? 'https://api.deepseek.com/anthropic' : app.upstream_base_url,
      upstream_model: app.upstream_model,
      upstream_api_key: '',
    });
    setUpstreamModalOpen(true);
  };

  const handleSaveUpstream = async () => {
    const values = await upstreamForm.validateFields();
    setSavingUpstream(true);
    try {
      const patch: {
        upstream_mode: 'proxy' | 'mock';
        upstream_base_url?: string;
        upstream_model?: string;
        upstream_api_key?: string;
      } = {
        upstream_mode: values.upstream_mode,
        upstream_model: values.upstream_model || app.upstream_model,
      };
      if (values.upstream_mode !== 'mock') {
        patch.upstream_base_url = values.upstream_base_url;
        if (values.upstream_api_key && String(values.upstream_api_key).trim()) {
          patch.upstream_api_key = String(values.upstream_api_key).trim();
        }
      }
      await updateApp(app.id, patch);
      message.success('上游转发配置已更新');
      setUpstreamModalOpen(false);
    } catch (err) {
      message.error((err as Error).message || '保存失败');
    } finally {
      setSavingUpstream(false);
    }
  };

  const codeSnippets = {
    openaiDify: `# 方式一（推荐）：只换 Domain，保留原接口路径
# 1) OpenAI Python SDK
from openai import OpenAI

client = OpenAI(
    base_url="${gatewayOrigin}/v1",
    api_key="${keyPlaceholder}",
)
resp = client.chat.completions.create(
    model="${app.upstream_model}",
    messages=[{"role": "user", "content": "你好，帮我查询订单状态"}],
)

# 2) Dify → 设置 → 模型供应商 → OpenAI-API-compatible
# 模型名称:  ${app.upstream_model}
# Base URL: ${gatewayOrigin}/v1
# API Key:  ${keyPlaceholder}`,
    customCurl: `# 方式二：任意自定义接口（只换 Domain，保留原路径与任意 JSON 结构）
# 原接口：POST https://your-agent.internal/api/chat
# 接入后：将域名替换为 ${gatewayOrigin}，路径 /api/chat 原样保留
curl -X POST "${gatewayOrigin}/api/chat" \\
  -H "X-Gateway-Key: ${keyPlaceholder}" \\
  -H "Authorization: Bearer <可选：原上游业务Token>" \\
  -H "Content-Type: application/json" \\
  -d '{"question": "帮我查询手机号 13812345678 对应的工单"}'`,
    langchainCompat: `# LangChain（推荐纯换域名，也兼容 /gw/${app.app_key} 前缀）
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(
    model="${app.upstream_model}",
    base_url="${gatewayOrigin}/v1",
    api_key="${keyPlaceholder}",
)

# 兼容路径前缀（等价支持任意子路径透传）：
# ${gatewayCompatPrefix}/v1/chat/completions
# ${gatewayCompatPrefix}/api/chat`,
  };

  return (
    <div>
      <div style={{ marginBottom: 14 }}>
        <Button
          type="link"
          icon={<ArrowLeftOutlined />}
          onClick={() => navigate('/apps')}
          style={{ padding: 0, color: '#64748b' }}
        >
          返回接入应用
        </Button>
      </div>

      <div className="asg-card" style={{ padding: '20px 24px', marginBottom: 18 }}>
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
            marginBottom: 18,
          }}
        >
          <Space size={12} wrap>
            <span style={{ fontSize: 20, fontWeight: 750, color: '#0f172a' }}>{app.name}</span>
            <PlatformBadge type={app.platform_type} />
            <IntegrationStatusBadge status={app.integration_status} />
            {isAdmin && (
              <Tag icon={<UserOutlined />} color="geekblue" style={{ margin: 0 }}>
                {app.owner || app.owner_username || '平台'}
              </Tag>
            )}
          </Space>

          <Space size={10}>
            <Button icon={<ApiOutlined />} loading={probing} onClick={handleProbe}>
              探测连通
            </Button>
            <Button icon={<CodeOutlined />} onClick={() => setCodeModalOpen(true)}>
              接入代码示例
            </Button>
          </Space>
        </div>

        <Row gutter={[16, 12]}>
          <Col xs={24} lg={14}>
            <div
              style={{
                padding: '10px 14px',
                borderRadius: 9,
                background: '#f8fafc',
                border: '1px solid #e2e8f0',
                display: 'flex',
                flexDirection: 'column',
                gap: 8,
              }}
            >
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 10,
                }}
              >
                <div style={{ overflow: 'hidden' }}>
                  <div style={{ fontSize: 11.5, color: '#64748b', marginBottom: 2 }}>
                    透明代理网关域名（推荐 · 只换 Domain，保留原接口路径）
                  </div>
                  <div
                    className="mono"
                    style={{
                      fontSize: 13.5,
                      fontWeight: 650,
                      color: '#0f172a',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {gatewayOrigin}
                  </div>
                </div>
                <Tooltip title="复制网关根域名">
                  <Button
                    size="small"
                    type="primary"
                    ghost
                    icon={<CopyOutlined />}
                    onClick={() => copyText(gatewayOrigin, '网关根域名')}
                  >
                    复制
                  </Button>
                </Tooltip>
              </div>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 10,
                  paddingTop: 6,
                  borderTop: '1px dashed #e2e8f0',
                }}
              >
                <div style={{ overflow: 'hidden' }}>
                  <span style={{ fontSize: 11.5, color: '#94a3b8', marginRight: 8 }}>
                    兼容前缀:
                  </span>
                  <span className="mono" style={{ fontSize: 12, color: '#475569' }}>
                    {gatewayCompatPrefix}
                  </span>
                </div>
                <Tooltip title="复制兼容路径前缀">
                  <Button
                    size="small"
                    type="text"
                    icon={<CopyOutlined />}
                    onClick={() => copyText(gatewayCompatPrefix, '兼容路径前缀')}
                  />
                </Tooltip>
              </div>
            </div>
          </Col>

          <Col xs={24} lg={10}>
            <div
              style={{
                padding: '10px 14px',
                borderRadius: 9,
                background: '#f8fafc',
                border: '1px solid #e2e8f0',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
              }}
            >
              <div style={{ overflow: 'hidden' }}>
                <div style={{ fontSize: 11.5, color: '#64748b', marginBottom: 2 }}>网关密钥</div>
                <div className="mono" style={{ fontSize: 13.5, fontWeight: 600, color: '#334155' }}>
                  {displayKey}
                </div>
              </div>
              <Popconfirm
                title="重置后旧密钥立即失效，确认继续？"
                onConfirm={async () => {
                  try {
                    const res = await rotateAppKey(app.id);
                    setRotatedKey(res.rawGatewayKey);
                    message.success('已生成新密钥，请及时替换客户端配置');
                  } catch (err) {
                    message.error((err as Error).message || '重置失败');
                  }
                }}
              >
                <Button size="small" icon={<ReloadOutlined />}>
                  重置
                </Button>
              </Popconfirm>
            </div>
          </Col>

          <Col xs={24}>
            <div
              style={{
                padding: '12px 14px',
                borderRadius: 9,
                background: '#f8fafc',
                border: '1px solid #e2e8f0',
                display: 'flex',
                flexWrap: 'wrap',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 14,
              }}
            >
              <div
                style={{
                  display: 'flex',
                  flexWrap: 'wrap',
                  alignItems: 'center',
                  gap: '10px 24px',
                  flex: 1,
                  minWidth: 0,
                }}
              >
                <div>
                  <div style={{ fontSize: 11.5, color: '#64748b', marginBottom: 3 }}>
                    <CloudServerOutlined style={{ marginRight: 5 }} />
                    上游模式
                  </div>
                  <Tag
                    color={app.upstream_mode === 'proxy' ? 'blue' : 'default'}
                    style={{ margin: 0 }}
                  >
                    {app.upstream_mode === 'proxy' ? '代理真实模型' : 'Mock 调试模式'}
                  </Tag>
                </div>

                <div style={{ minWidth: 180, maxWidth: 360, overflow: 'hidden' }}>
                  <div style={{ fontSize: 11.5, color: '#64748b', marginBottom: 2 }}>
                    上游 Base URL
                  </div>
                  <Tooltip title={app.upstream_base_url}>
                    <div
                      className="mono"
                      style={{
                        fontSize: 13,
                        fontWeight: 600,
                        color: '#0f172a',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {app.upstream_base_url}
                    </div>
                  </Tooltip>
                </div>

                <div>
                  <div style={{ fontSize: 11.5, color: '#64748b', marginBottom: 2 }}>默认模型</div>
                  <div className="mono" style={{ fontSize: 13, fontWeight: 600, color: '#334155' }}>
                    {app.upstream_model}
                  </div>
                </div>

                <div>
                  <div style={{ fontSize: 11.5, color: '#64748b', marginBottom: 2 }}>
                    上游 API Key
                  </div>
                  <div className="mono" style={{ fontSize: 13, fontWeight: 600, color: '#334155' }}>
                    {app.upstream_mode === 'mock'
                      ? 'Mock 模式无需密钥'
                      : app.upstream_api_key_masked || '未配置（透传客户端 Token）'}
                  </div>
                </div>
              </div>

              <Button size="small" icon={<EditOutlined />} onClick={openUpstreamModal}>
                修改上游
              </Button>
            </div>
          </Col>
        </Row>
      </div>

      <Row gutter={[18, 18]} style={{ marginBottom: 18 }}>
        <Col xs={24} md={8}>
          <div className="asg-card" style={{ padding: '18px 20px', height: '100%' }}>
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                marginBottom: 18,
              }}
            >
              <Space size={9}>
                <SafetyCertificateOutlined style={{ fontSize: 18, color: '#1677ff' }} />
                <span style={{ fontWeight: 700, fontSize: 15, color: '#0f172a' }}>
                  Prompt 注入防护
                </span>
              </Space>
              <Switch
                checked={m1.enabled}
                onChange={async (checked) => {
                  try {
                    await updateAppModuleBinding(app.id, 'm1_prompt_guard', { enabled: checked });
                    message.success(`Prompt 注入防护已${checked ? '开启' : '关闭'}`);
                  } catch (err) {
                    message.error((err as Error).message);
                  }
                }}
              />
            </div>

            <div style={{ opacity: m1.enabled ? 1 : 0.45 }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  fontSize: 13,
                  color: '#475569',
                  marginBottom: 4,
                }}
              >
                <span>拦截概率阈值</span>
                <strong className="mono" style={{ color: '#ef4444' }}>
                  {blockThreshold.toFixed(2)}
                </strong>
              </div>
              <Slider
                min={0.5}
                max={0.95}
                step={0.05}
                disabled={!m1.enabled}
                value={blockThreshold}
                onChange={setBlockThreshold}
                onChangeComplete={async (v) => {
                  try {
                    await updateAppModuleBinding(app.id, 'm1_prompt_guard', {
                      config_json: { block_threshold: v },
                    });
                    message.success(`拦截阈值已更新为 ${v.toFixed(2)}`);
                  } catch (err) {
                    message.error((err as Error).message);
                  }
                }}
              />
              <div style={{ fontSize: 13, color: '#475569', marginTop: 10, marginBottom: 6 }}>
                检测模型
              </div>
              <Select
                style={{ width: '100%' }}
                disabled={!m1.enabled}
                value={m1.config_json.guard_channel_id || ''}
                onChange={async (v) => {
                  try {
                    await updateAppModuleBinding(app.id, 'm1_prompt_guard', {
                      config_json: { guard_channel_id: v },
                    });
                    message.success('已切换检测模型');
                  } catch (err) {
                    message.error((err as Error).message);
                  }
                }}
                options={[
                  { value: '', label: '自动（优先使用我的模型）' },
                  ...db.guardChannels
                    .filter((ch) => ch.enabled)
                    .map((ch) => ({
                      value: ch.id,
                      label: `${ch.name} (${ch.is_global ? '平台默认' : '自定义'})`,
                    })),
                ]}
              />
            </div>
          </div>
        </Col>

        <Col xs={24} md={8}>
          <div className="asg-card" style={{ padding: '18px 20px', height: '100%' }}>
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                marginBottom: 18,
              }}
            >
              <Space size={9}>
                <DatabaseOutlined style={{ fontSize: 18, color: '#0891b2' }} />
                <span style={{ fontWeight: 700, fontSize: 15, color: '#0f172a' }}>
                  工具防护
                </span>
              </Space>
              <Switch
                checked={m2.enabled}
                onChange={async (checked) => {
                  try {
                    await updateAppModuleBinding(app.id, 'm2_tool_sqli', { enabled: checked });
                    message.success(`工具防护已${checked ? '开启' : '关闭'}`);
                  } catch (err) {
                    message.error((err as Error).message);
                  }
                }}
              />
            </div>

            <div style={{ opacity: m2.enabled ? 1 : 0.45 }}>
              <div style={{ fontSize: 13, color: '#475569', marginBottom: 8 }}>参数防护策略</div>
              <Select
                style={{ width: '100%' }}
                disabled={!m2.enabled}
                value={sqlMode}
                onChange={async (v) => {
                  setSqlMode(v);
                  try {
                    await updateAppModuleBinding(app.id, 'm2_tool_sqli', {
                      config_json: { strict_readonly_sql: v === 'readonly' },
                    });
                    message.success('已更新参数防护策略');
                  } catch (err) {
                    message.error((err as Error).message);
                  }
                }}
                options={[
                  { value: 'readonly', label: '严格只读（禁止写删与注入）' },
                  { value: 'standard', label: '标准注入与高危审批拦截' },
                ]}
              />
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginTop: 14,
                  paddingTop: 12,
                  borderTop: '1px dashed #e2e8f0',
                }}
              >
                <span style={{ fontSize: 13, color: '#475569' }}>工具权限白名单校验</span>
                <Switch
                  size="small"
                  disabled={!m2.enabled}
                  checked={m2.config_json.whitelist_enabled !== false}
                  onChange={async (checked) => {
                    try {
                      await updateAppModuleBinding(app.id, 'm2_tool_sqli', {
                        config_json: { whitelist_enabled: checked },
                      });
                      message.success(`工具权限白名单已${checked ? '开启' : '关闭'}`);
                    } catch (err) {
                      message.error((err as Error).message);
                    }
                  }}
                />
              </div>
            </div>
          </div>
        </Col>

        <Col xs={24} md={8}>
          <div className="asg-card" style={{ padding: '18px 20px', height: '100%' }}>
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                marginBottom: 18,
              }}
            >
              <Space size={9}>
                <FileProtectOutlined style={{ fontSize: 18, color: '#7c3aed' }} />
                <span style={{ fontWeight: 700, fontSize: 15, color: '#0f172a' }}>
                  数据脱敏防护
                </span>
              </Space>
              <Switch
                checked={m3.enabled}
                onChange={async (checked) => {
                  try {
                    await updateAppModuleBinding(app.id, 'm3_dlp_audit', { enabled: checked });
                    message.success(`数据脱敏防护已${checked ? '开启' : '关闭'}`);
                  } catch (err) {
                    message.error((err as Error).message);
                  }
                }}
              />
            </div>

            <div style={{ opacity: m3.enabled ? 1 : 0.45 }}>
              <div style={{ fontSize: 13, color: '#475569', marginBottom: 8 }}>默认脱敏方式</div>
              <Select
                style={{ width: '100%' }}
                disabled={!m3.enabled}
                value={dlpAction}
                onChange={async (v) => {
                  setDlpAction(v);
                  try {
                    await updateAppModuleBinding(app.id, 'm3_dlp_audit', {
                      config_json: {
                        dlp_action: v,
                        aes_reversible_enabled: v === 'aes',
                      },
                    });
                    message.success('已更新脱敏处理方式');
                  } catch (err) {
                    message.error((err as Error).message);
                  }
                }}
                options={[
                  { value: 'aes', label: 'AES 加密替换（自动还原）' },
                  { value: 'mask', label: '掩码脱敏' },
                  { value: 'block', label: '发现敏感词直接阻断' },
                ]}
              />
            </div>
          </div>
        </Col>
      </Row>

      <div className="asg-card">
        <div className="asg-card-header" style={{ padding: '14px 20px' }}>
          <span style={{ fontWeight: 700, fontSize: 15, color: '#0f172a' }}>近期检测日志</span>
          <span style={{ fontSize: 12.5, color: '#64748b' }}>
            今日请求 {app.today_requests.toLocaleString()} · 拦截 {app.today_blocked}
          </span>
        </div>
        <div style={{ padding: '6px 20px 16px' }}>
          <Table
            size="middle"
            rowKey="id"
            dataSource={recentAppLogs}
            pagination={{ pageSize: 5 }}
            columns={[
              {
                title: '时间',
                dataIndex: 'time',
                width: 155,
                render: (v: string) => <span className="mono" style={{ color: '#64748b', fontSize: 12.5 }}>{v}</span>,
              },
              {
                title: '防护模块',
                dataIndex: 'module',
                width: 132,
                render: (v: string) => <Tag style={{ margin: 0 }}>{v}</Tag>,
              },
              {
                title: '命中规则与位置',
                key: 'hitDetail',
                width: 340,
                render: (_: unknown, row: UnifiedAppLog) => (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    {row.ruleTags.length > 0 && (
                      <Space size={[4, 4]} wrap>
                        {row.ruleTags.map((tag, idx) => (
                          <Tag
                            key={`${tag}-${idx}`}
                            color={row.statusColor === 'error' ? 'volcano' : 'blue'}
                            style={{ margin: 0, fontSize: 11.5 }}
                          >
                            {tag}
                          </Tag>
                        ))}
                      </Space>
                    )}
                    <Tooltip title={row.hitLocationSummary}>
                      <div
                        style={{
                          fontSize: 12.5,
                          color: row.statusColor === 'error' ? '#b91c1c' : '#475569',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                          maxWidth: 320,
                        }}
                      >
                        {row.hitLocationSummary}
                      </div>
                    </Tooltip>
                  </div>
                ),
              },
              {
                title: '内容摘要',
                dataIndex: 'summary',
                ellipsis: true,
              },
              {
                title: '风险判定',
                dataIndex: 'risk',
                width: 105,
                render: (v: string) => <span className="mono" style={{ fontSize: 12.5 }}>{v}</span>,
              },
              {
                title: '状态',
                dataIndex: 'status',
                width: 82,
                render: (s: string, row: UnifiedAppLog) => (
                  <Tag color={row.statusColor} style={{ margin: 0 }}>{s}</Tag>
                ),
              },
              {
                title: '操作',
                key: 'actions',
                width: 66,
                render: (_: unknown, row: UnifiedAppLog) => (
                  <Button
                    type="link"
                    size="small"
                    style={{ padding: 0 }}
                    onClick={() => setSelectedLog(row)}
                  >
                    详情
                  </Button>
                ),
              },
            ]}
          />
        </div>
      </div>

      <Modal
        open={Boolean(selectedLog)}
        title="检测日志详情（命中规则与具体位置）"
        onCancel={() => setSelectedLog(null)}
        footer={[
          <Button key="close" type="primary" onClick={() => setSelectedLog(null)}>
            关闭
          </Button>,
        ]}
        width={680}
      >
        {selectedLog && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14, marginTop: 10 }}>
            <div
              style={{
                display: 'flex',
                flexWrap: 'wrap',
                alignItems: 'center',
                gap: 10,
                padding: '10px 12px',
                borderRadius: 8,
                background: '#f8fafc',
                border: '1px solid #e2e8f0',
              }}
            >
              <Tag style={{ margin: 0 }}>{selectedLog.module}</Tag>
              <Tag color={selectedLog.statusColor} style={{ margin: 0 }}>
                {selectedLog.status}
              </Tag>
              <span className="mono" style={{ fontSize: 12.5, fontWeight: 600 }}>
                {selectedLog.risk}
              </span>
              <span className="mono" style={{ fontSize: 12, color: '#64748b' }}>
                {selectedLog.time}
              </span>
              {selectedLog.channelInfo && (
                <span style={{ fontSize: 12, color: '#475569' }}>{selectedLog.channelInfo}</span>
              )}
            </div>

            <div>
              <div style={{ fontSize: 13, fontWeight: 650, color: '#0f172a', marginBottom: 8 }}>
                命中规则与具体位置
              </div>
              {selectedLog.hitItems.length > 0 ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {selectedLog.hitItems.map((item, idx) => (
                    <div
                      key={idx}
                      style={{
                        padding: '10px 12px',
                        borderRadius: 8,
                        background: '#fff7ed',
                        border: '1px solid #fed7aa',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 6,
                      }}
                    >
                      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}>
                        <Tag color="volcano" style={{ margin: 0 }}>
                          {item.ruleName}
                        </Tag>
                        {item.ruleType && (
                          <Tag style={{ margin: 0, fontSize: 11 }}>{item.ruleType}</Tag>
                        )}
                        {item.location && (
                          <span className="mono" style={{ fontSize: 12, color: '#9a3412' }}>
                            位置：{item.location}
                          </span>
                        )}
                        {typeof item.score === 'number' && (
                          <span className="mono" style={{ fontSize: 12, color: '#c2410c' }}>
                            权重/风险：{item.score.toFixed(2)}
                          </span>
                        )}
                      </div>
                      {item.pattern && (
                        <div style={{ fontSize: 12, color: '#64748b' }}>
                          规则表达式：<code className="mono">{item.pattern}</code>
                        </div>
                      )}
                      {item.snippet && (
                        <div
                          style={{
                            fontSize: 12.5,
                            color: '#991b1b',
                            background: '#fee2e2',
                            padding: '5px 8px',
                            borderRadius: 6,
                            wordBreak: 'break-all',
                          }}
                        >
                          <strong>命中内容：</strong>
                          <span className="mono">{item.snippet}</span>
                        </div>
                      )}
                      {item.context && item.context !== item.snippet && (
                        <div
                          style={{
                            fontSize: 12,
                            color: '#475569',
                            background: '#ffffff',
                            padding: '5px 8px',
                            borderRadius: 6,
                            border: '1px dashed #fdba74',
                            wordBreak: 'break-all',
                          }}
                        >
                          <strong>原文上下文：</strong>
                          <span className="mono">{item.context}</span>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <div
                  style={{
                    padding: '10px 12px',
                    borderRadius: 8,
                    background: '#f8fafc',
                    border: '1px solid #e2e8f0',
                    fontSize: 12.5,
                    color: '#475569',
                  }}
                >
                  {selectedLog.hitLocationSummary}
                </div>
              )}
            </div>

            {selectedLog.reason && (
              <div>
                <div style={{ fontSize: 13, fontWeight: 650, color: '#0f172a', marginBottom: 6 }}>
                  判定理由
                </div>
                <div
                  style={{
                    padding: '9px 12px',
                    borderRadius: 8,
                    background: '#f8fafc',
                    border: '1px solid #e2e8f0',
                    fontSize: 12.5,
                    color: '#334155',
                    whiteSpace: 'pre-wrap',
                  }}
                >
                  {selectedLog.reason}
                </div>
              </div>
            )}

            {selectedLog.argsPreview && (
              <div>
                <div style={{ fontSize: 13, fontWeight: 650, color: '#0f172a', marginBottom: 6 }}>
                  工具调用参数（{selectedLog.toolName}）
                </div>
                <pre className="asg-code-block" style={{ margin: 0, maxHeight: 160, overflow: 'auto' }}>
                  {selectedLog.argsPreview}
                </pre>
              </div>
            )}

            <div>
              <div style={{ fontSize: 13, fontWeight: 650, color: '#0f172a', marginBottom: 6 }}>
                本次被检测内容
              </div>
              <pre
                className="asg-code-block"
                style={{
                  margin: 0,
                  maxHeight: 220,
                  overflow: 'auto',
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-word',
                }}
              >
                {selectedLog.fullText || selectedLog.summary}
              </pre>
            </div>

            {selectedLog.responsePreview && (
              <div>
                <div style={{ fontSize: 13, fontWeight: 650, color: '#0f172a', marginBottom: 6 }}>
                  模型输出 / 网关响应
                </div>
                <pre
                  className="asg-code-block"
                  style={{
                    margin: 0,
                    maxHeight: 220,
                    overflow: 'auto',
                    whiteSpace: 'pre-wrap',
                    wordBreak: 'break-word',
                  }}
                >
                  {selectedLog.responsePreview}
                </pre>
              </div>
            )}
          </div>
        )}
      </Modal>

      <Modal
        open={upstreamModalOpen}
        title="修改上游转发配置"
        onCancel={() => setUpstreamModalOpen(false)}
        onOk={handleSaveUpstream}
        confirmLoading={savingUpstream}
        okText="保存配置"
        cancelText="取消"
        width={520}
      >
        <Form form={upstreamForm} layout="vertical" style={{ marginTop: 14 }}>
          <Form.Item name="upstream_mode" label="上游模式" rules={[{ required: true }]}>
            <Radio.Group>
              <Radio.Button value="proxy">代理真实模型</Radio.Button>
              <Radio.Button value="mock">Mock 调试模式</Radio.Button>
            </Radio.Group>
          </Form.Item>

          {upstreamModeWatch !== 'mock' && (
            <>
              <Row gutter={12}>
                <Col span={15}>
                  <Form.Item
                    name="upstream_base_url"
                    label="上游 Base URL"
                    rules={[{ required: true, message: '请输入上游 Base URL' }]}
                  >
                    <Input className="mono" placeholder="https://api.deepseek.com/anthropic" />
                  </Form.Item>
                </Col>
                <Col span={9}>
                  <Form.Item name="upstream_model" label="默认模型">
                    <Input className="mono" placeholder="deepseek-chat" />
                  </Form.Item>
                </Col>
              </Row>

              <Form.Item
                name="upstream_api_key"
                label="上游 API Key"
                extra={`当前已配置：${app.upstream_api_key_masked || '未配置'}（留空保持不变）`}
              >
                <Input.Password placeholder="留空保持原上游密钥不变，填入新 Key 即替换" />
              </Form.Item>
            </>
          )}
        </Form>
      </Modal>

      <Modal
        open={codeModalOpen}
        title="透明代理接入代码示例（只换 Domain，保留原路径）"
        onCancel={() => setCodeModalOpen(false)}
        footer={null}
        width={680}
      >
        <Tabs
          items={[
            {
              key: 'openaiDify',
              label: 'OpenAI SDK / Dify（只换域名）',
              children: (
                <div>
                  <pre className="asg-code-block">{codeSnippets.openaiDify}</pre>
                  <Button
                    size="small"
                    icon={<CopyOutlined />}
                    onClick={() => copyText(codeSnippets.openaiDify, 'OpenAI SDK / Dify 配置')}
                  >
                    复制代码
                  </Button>
                </div>
              ),
            },
            {
              key: 'customCurl',
              label: '自定义接口 cURL（任意路径）',
              children: (
                <div>
                  <pre className="asg-code-block">{codeSnippets.customCurl}</pre>
                  <Button
                    size="small"
                    icon={<CopyOutlined />}
                    onClick={() => copyText(codeSnippets.customCurl, '自定义接口 cURL 命令')}
                  >
                    复制命令
                  </Button>
                </div>
              ),
            },
            {
              key: 'langchainCompat',
              label: 'LangChain / 兼容前缀',
              children: (
                <div>
                  <pre className="asg-code-block">{codeSnippets.langchainCompat}</pre>
                  <Button
                    size="small"
                    icon={<CopyOutlined />}
                    onClick={() => copyText(codeSnippets.langchainCompat, 'LangChain 代码')}
                  >
                    复制代码
                  </Button>
                </div>
              ),
            },
          ]}
        />
      </Modal>
    </div>
  );
};

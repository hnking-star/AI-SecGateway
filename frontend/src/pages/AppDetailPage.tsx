import React, { useMemo, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import {
  Button,
  Col,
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
import {
  ApiOutlined,
  ArrowLeftOutlined,
  CodeOutlined,
  CopyOutlined,
  DatabaseOutlined,
  FileProtectOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { IntegrationStatusBadge, PlatformBadge } from '../components/PlatformBadge';

export const AppDetailPage: React.FC = () => {
  const { appId } = useParams<{ appId: string }>();
  const navigate = useNavigate();
  const { db, rotateAppKey, testAppUpstream, sendAppTestTraffic, updateAppModuleBinding } =
    useAppStore();

  const app = db.applications.find((a) => a.id === appId) || db.applications[0];
  const [rotatedKey, setRotatedKey] = useState<string | null>(null);
  const [probing, setProbing] = useState(false);
  const [codeModalOpen, setCodeModalOpen] = useState(false);

  const m1 = app.bindings.find((b) => b.module_code === 'm1_prompt_guard')!;
  const m2 = app.bindings.find((b) => b.module_code === 'm2_tool_sqli')!;
  const m3 = app.bindings.find((b) => b.module_code === 'm3_dlp_audit')!;

  const [blockThreshold, setBlockThreshold] = useState<number>(
    m1.config_json.block_threshold ?? 0.75
  );
  const [sqlMode, setSqlMode] = useState<'readonly' | 'standard'>(
    m2.config_json.strict_readonly_sql === false ? 'standard' : 'readonly'
  );
  const [dlpAction, setDlpAction] = useState<'aes' | 'mask' | 'block'>(
    m3.config_json.aes_reversible_enabled ? 'aes' : 'mask'
  );

  const gatewayBaseUrl = `http://127.0.0.1:8090/gw/${app.app_key}/v1`;
  const displayKey = rotatedKey || app.gw_api_key_masked;

  const copyText = (text: string, label: string) => {
    navigator.clipboard?.writeText(text);
    message.success(`已复制 ${label}`);
  };

  const handleProbe = () => {
    setProbing(true);
    setTimeout(() => {
      const res = testAppUpstream(app.id);
      if (app.integration_status !== 'connected') {
        sendAppTestTraffic(app.id);
      }
      setProbing(false);
      message.success(`连通性正常 (${res.latency_ms}ms)`);
    }, 320);
  };

  // Combine recent logs belonging to this app across all 3 modules
  const recentAppLogs = useMemo(() => {
    const pLogs = db.promptLogs
      .filter((l) => l.app_key === app.app_key)
      .map((l) => ({
        id: l.id,
        time: l.created_at,
        module: 'Prompt 注入防护',
        summary: l.prompt_preview,
        risk: `概率 ${l.final_prob.toFixed(2)}`,
        status: l.decision === 'block' ? '已拦截' : l.decision === 'warn' ? '预警' : '放行',
        statusColor: l.decision === 'block' ? 'error' : l.decision === 'warn' ? 'warning' : 'success',
      }));

    const tLogs = db.toolLogs
      .filter((l) => l.app_key === app.app_key)
      .map((l) => ({
        id: l.id,
        time: l.created_at,
        module: 'SQL 与工具防护',
        summary: `${l.tool_name} · ${l.risk_feature}`,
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
      }));

    const dLogs = db.dlpLogs
      .filter((l) => l.app_key === app.app_key)
      .map((l) => ({
        id: l.id,
        time: l.created_at,
        module: '数据脱敏防护',
        summary: l.masked_preview,
        risk: l.entity_type,
        status:
          l.status === 'blocked' ? '已阻断' : l.status === 'encrypted' ? '加密替换' : '已脱敏',
        statusColor: l.status === 'blocked' ? 'error' : 'blue',
      }));

    return [...pLogs, ...tLogs, ...dLogs].sort((a, b) => b.time.localeCompare(a.time)).slice(0, 8);
  }, [app.app_key, db.dlpLogs, db.promptLogs, db.toolLogs]);

  const codeSnippets = {
    dify: `# Dify → 设置 → 模型供应商 → OpenAI-API-compatible
模型名称:   ${app.upstream_model}
Base URL:  ${gatewayBaseUrl}
API Key:   ${rotatedKey || 'asg_live_<你的网关密钥>'}`,
    langchain: `from langchain_openai import ChatOpenAI

llm = ChatOpenAI(
    model="${app.upstream_model}",
    base_url="${gatewayBaseUrl}",
    api_key="${rotatedKey || 'asg_live_<你的网关密钥>'}",
)`,
    curl: `curl -X POST "${gatewayBaseUrl}/chat/completions" \\
  -H "Authorization: Bearer ${rotatedKey || 'asg_live_<你的网关密钥>'}" \\
  -H "Content-Type: application/json" \\
  -d '{"model":"${app.upstream_model}","messages":[{"role":"user","content":"你好"}]}'`,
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

      {/* Top Clean Info Card */}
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

        {/* Gateway Base URL + Masked Key */}
        <Row gutter={[16, 12]}>
          <Col xs={24} lg={13}>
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
                <div style={{ fontSize: 11.5, color: '#64748b', marginBottom: 2 }}>
                  专属网关 Base URL
                </div>
                <div
                  className="mono"
                  style={{
                    fontSize: 13.5,
                    fontWeight: 600,
                    color: '#0f172a',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                >
                  {gatewayBaseUrl}
                </div>
              </div>
              <Tooltip title="复制">
                <Button
                  size="small"
                  icon={<CopyOutlined />}
                  onClick={() => copyText(gatewayBaseUrl, 'Base URL')}
                >
                  复制
                </Button>
              </Tooltip>
            </div>
          </Col>

          <Col xs={24} lg={11}>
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
                onConfirm={() => {
                  const res = rotateAppKey(app.id);
                  setRotatedKey(res.rawGatewayKey);
                  message.success('已生成新密钥，请及时替换客户端配置');
                }}
              >
                <Button size="small" icon={<ReloadOutlined />}>
                  重置
                </Button>
              </Popconfirm>
            </div>
          </Col>
        </Row>
      </div>

      {/* 3 Minimalist Protection Module Switch Cards */}
      <Row gutter={[18, 18]} style={{ marginBottom: 18 }}>
        {/* Card 1: Prompt Guard */}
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
                onChange={(checked) => {
                  updateAppModuleBinding(app.id, 'm1_prompt_guard', { enabled: checked });
                  message.success(`Prompt 注入防护已${checked ? '开启' : '关闭'}`);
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
                onChangeComplete={(v) => {
                  updateAppModuleBinding(app.id, 'm1_prompt_guard', {
                    config_json: { block_threshold: v },
                  });
                  message.success(`拦截阈值已更新为 ${v.toFixed(2)}`);
                }}
              />
            </div>
          </div>
        </Col>

        {/* Card 2: SQL & Tool Guard */}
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
                  SQL 与工具防护
                </span>
              </Space>
              <Switch
                checked={m2.enabled}
                onChange={(checked) => {
                  updateAppModuleBinding(app.id, 'm2_tool_sqli', { enabled: checked });
                  message.success(`SQL 与工具防护已${checked ? '开启' : '关闭'}`);
                }}
              />
            </div>

            <div style={{ opacity: m2.enabled ? 1 : 0.45 }}>
              <div style={{ fontSize: 13, color: '#475569', marginBottom: 8 }}>SQL 防护策略</div>
              <Select
                style={{ width: '100%' }}
                disabled={!m2.enabled}
                value={sqlMode}
                onChange={(v) => {
                  setSqlMode(v);
                  updateAppModuleBinding(app.id, 'm2_tool_sqli', {
                    config_json: { strict_readonly_sql: v === 'readonly' },
                  });
                  message.success('已更新 SQL 防护策略');
                }}
                options={[
                  { value: 'readonly', label: '严格只读（禁止写删与注入）' },
                  { value: 'standard', label: '标准注入与高危审批拦截' },
                ]}
              />
            </div>
          </div>
        </Col>

        {/* Card 3: DLP Guard */}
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
                onChange={(checked) => {
                  updateAppModuleBinding(app.id, 'm3_dlp_audit', { enabled: checked });
                  message.success(`数据脱敏防护已${checked ? '开启' : '关闭'}`);
                }}
              />
            </div>

            <div style={{ opacity: m3.enabled ? 1 : 0.45 }}>
              <div style={{ fontSize: 13, color: '#475569', marginBottom: 8 }}>默认脱敏方式</div>
              <Select
                style={{ width: '100%' }}
                disabled={!m3.enabled}
                value={dlpAction}
                onChange={(v) => {
                  setDlpAction(v);
                  updateAppModuleBinding(app.id, 'm3_dlp_audit', {
                    config_json: { aes_reversible_enabled: v === 'aes' },
                  });
                  message.success('已更新脱敏处理方式');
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

      {/* Bottom: Recent App Detection Logs */}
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
                width: 165,
                render: (v: string) => <span className="mono" style={{ color: '#64748b' }}>{v}</span>,
              },
              {
                title: '防护模块',
                dataIndex: 'module',
                width: 145,
                render: (v: string) => <Tag style={{ margin: 0 }}>{v}</Tag>,
              },
              {
                title: '内容摘要',
                dataIndex: 'summary',
                ellipsis: true,
              },
              {
                title: '风险判定',
                dataIndex: 'risk',
                width: 130,
                render: (v: string) => <span className="mono" style={{ fontSize: 12.5 }}>{v}</span>,
              },
              {
                title: '状态',
                dataIndex: 'status',
                width: 96,
                render: (s: string, row) => <Tag color={row.statusColor} style={{ margin: 0 }}>{s}</Tag>,
              },
            ]}
          />
        </div>
      </div>

      {/* Integration Code Modal */}
      <Modal
        open={codeModalOpen}
        title="接入代码示例"
        onCancel={() => setCodeModalOpen(false)}
        footer={null}
        width={640}
      >
        <Tabs
          items={[
            {
              key: 'dify',
              label: 'Dify',
              children: (
                <div>
                  <pre className="asg-code-block">{codeSnippets.dify}</pre>
                  <Button
                    size="small"
                    icon={<CopyOutlined />}
                    onClick={() => copyText(codeSnippets.dify, 'Dify 配置')}
                  >
                    复制配置
                  </Button>
                </div>
              ),
            },
            {
              key: 'langchain',
              label: 'LangChain',
              children: (
                <div>
                  <pre className="asg-code-block">{codeSnippets.langchain}</pre>
                  <Button
                    size="small"
                    icon={<CopyOutlined />}
                    onClick={() => copyText(codeSnippets.langchain, 'LangChain 代码')}
                  >
                    复制代码
                  </Button>
                </div>
              ),
            },
            {
              key: 'curl',
              label: 'cURL',
              children: (
                <div>
                  <pre className="asg-code-block">{codeSnippets.curl}</pre>
                  <Button
                    size="small"
                    icon={<CopyOutlined />}
                    onClick={() => copyText(codeSnippets.curl, 'cURL 命令')}
                  >
                    复制命令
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

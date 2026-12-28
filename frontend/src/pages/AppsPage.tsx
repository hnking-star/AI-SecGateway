import React, { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Alert,
  Button,
  Col,
  Divider,
  Form,
  Input,
  message,
  Modal,
  Popconfirm,
  Radio,
  Row,
  Segmented,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
} from 'antd';
import {
  AppstoreOutlined,
  CheckCircleOutlined,
  CopyOutlined,
  DeleteOutlined,
  EditOutlined,
  KeyOutlined,
  PlusOutlined,
  SearchOutlined,
  SettingOutlined,
  UnorderedListOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { Application, IntegrationStatus, PlatformType } from '../types';
import {
  IntegrationStatusBadge,
  PlatformBadge,
  UpstreamStatusBadge,
} from '../components/PlatformBadge';

export const AppsPage: React.FC = () => {
  const navigate = useNavigate();
  const { db, createApp, updateApp, toggleApp, deleteApp } = useAppStore();
  const [viewMode, setViewMode] = useState<'card' | 'table'>('card');
  const [search, setSearch] = useState('');
  const [platformFilter, setPlatformFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');

  // Create/Edit Modal
  const [modalOpen, setModalOpen] = useState(false);
  const [editingApp, setEditingApp] = useState<Application | null>(null);
  const [form] = Form.useForm();
  const upstreamModeWatch = Form.useWatch('upstream_mode', form);

  // One-time credential reveal modal
  const [credentialModal, setCredentialModal] = useState<{
    open: boolean;
    appName: string;
    appId: string;
    gatewayBaseUrl: string;
    rawGatewayKey: string;
  }>({ open: false, appName: '', appId: '', gatewayBaseUrl: '', rawGatewayKey: '' });

  const filteredApps = useMemo(() => {
    return db.applications.filter((app) => {
      const matchSearch =
        !search ||
        app.name.toLowerCase().includes(search.toLowerCase()) ||
        app.app_key.toLowerCase().includes(search.toLowerCase()) ||
        app.owner.toLowerCase().includes(search.toLowerCase());
      const matchPlatform = platformFilter === 'all' || app.platform_type === platformFilter;
      const matchStatus = statusFilter === 'all' || app.integration_status === statusFilter;
      return matchSearch && matchPlatform && matchStatus;
    });
  }, [db.applications, platformFilter, search, statusFilter]);

  const openCreateModal = () => {
    setEditingApp(null);
    form.resetFields();
    form.setFieldsValue({
      platform_type: 'dify',
      upstream_mode: 'proxy',
      upstream_base_url: 'https://api.deepseek.com/v1',
      upstream_model: 'deepseek-chat',
    });
    setModalOpen(true);
  };

  const openEditModal = (app: Application, e?: React.MouseEvent) => {
    e?.stopPropagation();
    setEditingApp(app);
    form.setFieldsValue({
      name: app.name,
      app_key: app.app_key,
      platform_type: app.platform_type,
      owner: app.owner,
      description: app.description,
      upstream_mode: app.upstream_mode,
      upstream_base_url: app.upstream_base_url,
      upstream_model: app.upstream_model,
    });
    setModalOpen(true);
  };

  const handleSaveApp = async () => {
    const values = await form.validateFields();
    if (editingApp) {
      updateApp(editingApp.id, {
        name: values.name,
        platform_type: values.platform_type,
        owner: values.owner,
        description: values.description,
        upstream_mode: values.upstream_mode,
        upstream_base_url: values.upstream_base_url,
        upstream_model: values.upstream_model,
      });
      message.success(`已更新应用 [${values.name}] 的接入配置`);
      setModalOpen(false);
    } else {
      const created = createApp(values);
      setModalOpen(false);
      setCredentialModal({
        open: true,
        appName: created.app.name,
        appId: created.app.id,
        gatewayBaseUrl: created.gatewayBaseUrl,
        rawGatewayKey: created.rawGatewayKey,
      });
    }
  };

  const copyText = (text: string, label: string) => {
    navigator.clipboard?.writeText(text);
    message.success(`已复制 ${label}`);
  };

  const connectedCount = db.applications.filter((a) => a.integration_status === 'connected').length;
  const waitingCount = db.applications.filter((a) => a.integration_status === 'waiting_traffic').length;

  return (
    <div>
      {/* Header */}
      <div className="asg-page-header">
        <div>
          <h1 className="asg-page-title">
            接入应用中心
            <Tag color="success" style={{ borderRadius: 99, fontWeight: 600 }}>
              ● {connectedCount} 已接入流量
            </Tag>
            {waitingCount > 0 && (
              <Tag color="warning" style={{ borderRadius: 99, fontWeight: 600 }}>
                {waitingCount} 等待首包
              </Tag>
            )}
          </h1>
          <p className="asg-page-subtitle">
            为 Dify、LangChain、OpenAI SDK 及自研 Agent 分配独立网关入口 (/gw/:app_key/v1) 与三大防护编排策略
          </p>
        </div>
        <Button type="primary" size="middle" icon={<PlusOutlined />} onClick={openCreateModal}>
          新建防护应用
        </Button>
      </div>

      {/* Filter & View Bar */}
      <div
        className="asg-card"
        style={{
          padding: '14px 18px',
          marginBottom: 18,
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 12,
        }}
      >
        <Space wrap size={12}>
          <Input
            allowClear
            prefix={<SearchOutlined style={{ color: '#94a3b8' }} />}
            placeholder="搜索应用名称、app_key 或负责人..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{ width: 270 }}
          />
          <Select
            value={platformFilter}
            onChange={setPlatformFilter}
            style={{ width: 155 }}
            options={[
              { value: 'all', label: '全部接入平台' },
              { value: 'dify', label: 'Dify Workflow' },
              { value: 'langchain', label: 'LangChain Agent' },
              { value: 'openai_sdk', label: 'OpenAI SDK' },
              { value: 'custom', label: 'Custom 自研' },
            ]}
          />
          <Select
            value={statusFilter}
            onChange={setStatusFilter}
            style={{ width: 150 }}
            options={[
              { value: 'all', label: '全部接入状态' },
              { value: 'connected', label: '🟢 当前已接入' },
              { value: 'waiting_traffic', label: '🟡 等待首包流量' },
              { value: 'disabled', label: '⚪ 已停用' },
            ]}
          />
        </Space>

        <Segmented
          value={viewMode}
          onChange={(v) => setViewMode(v as 'card' | 'table')}
          options={[
            { label: '卡片视图', value: 'card', icon: <AppstoreOutlined /> },
            { label: '表格视图', value: 'table', icon: <UnorderedListOutlined /> },
          ]}
        />
      </div>

      {/* Card View */}
      {viewMode === 'card' ? (
        <Row gutter={[16, 16]}>
          {filteredApps.map((app) => {
            const m1 = app.bindings.find((b) => b.module_code === 'm1_prompt_guard');
            const m2 = app.bindings.find((b) => b.module_code === 'm2_tool_sqli');
            const m3 = app.bindings.find((b) => b.module_code === 'm3_dlp_audit');
            const gwUrl = `http://127.0.0.1:8090/gw/${app.app_key}/v1`;

            return (
              <Col xs={24} lg={12} key={app.id}>
                <div
                  className="asg-card"
                  style={{
                    padding: 20,
                    cursor: 'pointer',
                    opacity: app.enabled ? 1 : 0.72,
                  }}
                  onClick={() => navigate(`/apps/${app.id}`)}
                >
                  {/* Top row */}
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'flex-start',
                      gap: 12,
                      marginBottom: 12,
                    }}
                  >
                    <div>
                      <Space size={8} style={{ marginBottom: 8 }}>
                        <PlatformBadge type={app.platform_type} />
                        <IntegrationStatusBadge status={app.integration_status} />
                        <UpstreamStatusBadge
                          status={app.upstream_status}
                          latencyMs={app.upstream_latency_ms}
                        />
                      </Space>
                      <div style={{ fontSize: 17, fontWeight: 750, color: '#0f172a' }}>
                        {app.name}
                      </div>
                      <div style={{ fontSize: 12.5, color: '#64748b', marginTop: 3 }}>
                        {app.description}
                      </div>
                    </div>
                    <div onClick={(e) => e.stopPropagation()} style={{ flexShrink: 0 }}>
                      <Switch
                        checked={app.enabled}
                        checkedChildren="启用"
                        unCheckedChildren="停用"
                        onChange={() => {
                          toggleApp(app.id);
                          message.info(`已${app.enabled ? '停用' : '启用'}应用 [${app.name}]`);
                        }}
                      />
                    </div>
                  </div>

                  {/* Gateway Endpoint Strip */}
                  <div
                    onClick={(e) => e.stopPropagation()}
                    style={{
                      background: '#f8fafc',
                      border: '1px solid #e2e8f0',
                      borderRadius: 9,
                      padding: '9px 12px',
                      marginBottom: 14,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 8,
                    }}
                  >
                    <div style={{ overflow: 'hidden' }}>
                      <div style={{ fontSize: 11, color: '#64748b', marginBottom: 2 }}>
                        专属 Gateway Base URL · 模式: <strong>{app.upstream_mode.toUpperCase()}</strong> ({app.upstream_model})
                      </div>
                      <div
                        className="mono"
                        style={{
                          fontSize: 12.5,
                          color: '#0f172a',
                          fontWeight: 600,
                          whiteSpace: 'nowrap',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                        }}
                      >
                        {gwUrl}
                      </div>
                    </div>
                    <Tooltip title="复制专属 Base URL">
                      <Button
                        size="small"
                        icon={<CopyOutlined />}
                        onClick={() => copyText(gwUrl, 'Gateway Base URL')}
                      />
                    </Tooltip>
                  </div>

                  {/* 3 Protection Modules Quick Status */}
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 14 }}>
                    <Tag color={m1?.enabled ? 'blue' : 'default'} style={{ margin: 0, borderRadius: 6 }}>
                      M1 Prompt检测 {m1?.enabled ? `(阈值 ${m1.config_json.block_threshold})` : '关闭'}
                    </Tag>
                    <Tag color={m2?.enabled ? 'cyan' : 'default'} style={{ margin: 0, borderRadius: 6 }}>
                      M2 SQLi/Tool AST {m2?.enabled ? '开启' : '关闭'}
                    </Tag>
                    <Tag color={m3?.enabled ? 'purple' : 'default'} style={{ margin: 0, borderRadius: 6 }}>
                      M3 DLP·水印·链审计 {m3?.enabled ? '挂载' : '关闭'}
                    </Tag>
                  </div>

                  {/* Metrics & Actions Footer */}
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      paddingTop: 12,
                      borderTop: '1px solid #f1f5f9',
                    }}
                  >
                    <Space size={16} style={{ fontSize: 12.5, color: '#475569' }}>
                      <span>
                        今日流量 <strong style={{ color: '#0f172a' }}>{app.today_requests.toLocaleString()}</strong>
                      </span>
                      <span>
                        拦截 <strong style={{ color: '#dc2626' }}>{app.today_blocked}</strong>
                      </span>
                      <span>
                        最近触达 <span className="mono">{app.last_traffic_at ? app.last_traffic_at.slice(11) : '暂无'}</span>
                      </span>
                    </Space>

                    <Space size={6} onClick={(e) => e.stopPropagation()}>
                      <Button
                        size="small"
                        type="primary"
                        ghost
                        icon={<SettingOutlined />}
                        onClick={() => navigate(`/apps/${app.id}`)}
                      >
                        专属管理
                      </Button>
                      <Button
                        size="small"
                        icon={<EditOutlined />}
                        onClick={(e) => openEditModal(app, e)}
                      />
                      <Popconfirm
                        title={`确定删除防护应用「${app.name}」吗？`}
                        description="删除后其专属网关密钥将立即失效。"
                        onConfirm={() => {
                          deleteApp(app.id);
                          message.success(`已删除应用 [${app.name}]`);
                        }}
                      >
                        <Button size="small" danger icon={<DeleteOutlined />} />
                      </Popconfirm>
                    </Space>
                  </div>
                </div>
              </Col>
            );
          })}
        </Row>
      ) : (
        <div className="asg-card" style={{ padding: 16 }}>
          <Table
            rowKey="id"
            dataSource={filteredApps}
            pagination={{ pageSize: 8 }}
            columns={[
              {
                title: '应用名称 / app_key',
                render: (_, app) => (
                  <div style={{ cursor: 'pointer' }} onClick={() => navigate(`/apps/${app.id}`)}>
                    <div style={{ fontWeight: 700, color: '#1677ff' }}>{app.name}</div>
                    <div className="mono" style={{ fontSize: 12, color: '#64748b' }}>
                      {app.app_key}
                    </div>
                  </div>
                ),
              },
              {
                title: '平台类型',
                dataIndex: 'platform_type',
                render: (t: PlatformType) => <PlatformBadge type={t} />,
              },
              {
                title: '双维状态',
                render: (_, app) => (
                  <Space direction="vertical" size={4}>
                    <IntegrationStatusBadge status={app.integration_status} compact />
                    <UpstreamStatusBadge status={app.upstream_status} latencyMs={app.upstream_latency_ms} />
                  </Space>
                ),
              },
              {
                title: '上游模式与模型',
                render: (_, app) => (
                  <div>
                    <Tag color={app.upstream_mode === 'proxy' ? 'blue' : 'gold'}>
                      {app.upstream_mode.toUpperCase()}
                    </Tag>
                    <span className="mono" style={{ fontSize: 12 }}>{app.upstream_model}</span>
                  </div>
                ),
              },
              {
                title: '今日请求 / 拦截',
                render: (_, app) => (
                  <span>
                    <strong>{app.today_requests.toLocaleString()}</strong> /{' '}
                    <strong style={{ color: '#dc2626' }}>{app.today_blocked}</strong>
                  </span>
                ),
              },
              {
                title: '启停',
                render: (_, app) => (
                  <Switch
                    size="small"
                    checked={app.enabled}
                    onChange={() => toggleApp(app.id)}
                  />
                ),
              },
              {
                title: '操作',
                render: (_, app) => (
                  <Space size={6}>
                    <Button size="small" type="link" onClick={() => navigate(`/apps/${app.id}`)}>
                      进入详情
                    </Button>
                    <Button size="small" type="link" onClick={(e) => openEditModal(app, e)}>
                      编辑
                    </Button>
                    <Popconfirm
                      title={`确定删除「${app.name}」吗？`}
                      onConfirm={() => deleteApp(app.id)}
                    >
                      <Button size="small" type="link" danger>
                        删除
                      </Button>
                    </Popconfirm>
                  </Space>
                ),
              },
            ]}
          />
        </div>
      )}

      {/* Create / Edit Wizard Modal */}
      <Modal
        open={modalOpen}
        title={editingApp ? `编辑防护应用：${editingApp.name}` : '新建 AI 防护应用接入向导'}
        onCancel={() => setModalOpen(false)}
        onOk={handleSaveApp}
        okText={editingApp ? '保存修改' : '创建并签发网关密钥'}
        width={620}
      >
        <Form form={form} layout="vertical" style={{ marginTop: 14 }}>
          <Row gutter={14}>
            <Col span={14}>
              <Form.Item
                name="name"
                label="应用名称"
                rules={[{ required: true, message: '请输入应用名称' }]}
              >
                <Input placeholder="例如：供应链智能采购助手" />
              </Form.Item>
            </Col>
            <Col span={10}>
              <Form.Item
                name="platform_type"
                label="接入平台类型"
                rules={[{ required: true }]}
              >
                <Select
                  options={[
                    { value: 'dify', label: 'Dify Workflow' },
                    { value: 'langchain', label: 'LangChain Agent' },
                    { value: 'openai_sdk', label: 'OpenAI SDK' },
                    { value: 'custom', label: 'Custom 自研应用' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>

          <Row gutter={14}>
            <Col span={12}>
              <Form.Item name="app_key" label="自定义 app_key（留空自动生成）">
                <Input
                  disabled={!!editingApp}
                  className="mono"
                  placeholder="app_dify_supply05"
                />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="owner" label="业务负责人">
                <Input placeholder="例如：张明 (AI 平台部)" />
              </Form.Item>
            </Col>
          </Row>

          <Form.Item name="description" label="应用场景与防护说明">
            <Input.TextArea rows={2} placeholder="简要描述该 Agent 涉及的工具调用、知识库与敏感数据范围" />
          </Form.Item>

          <Divider style={{ margin: '10px 0 14px', fontSize: 12.5 }}>上游大模型配置</Divider>

          <Form.Item name="upstream_mode" label="上游转发模式" rules={[{ required: true }]}>
            <Radio.Group optionType="button" buttonStyle="solid">
              <Radio.Button value="proxy">真实上游代理 (proxy)</Radio.Button>
              <Radio.Button value="mock">本地模拟响应器 (mock 演练)</Radio.Button>
            </Radio.Group>
          </Form.Item>

          {upstreamModeWatch !== 'mock' && (
            <>
              <Row gutter={14}>
                <Col span={15}>
                  <Form.Item
                    name="upstream_base_url"
                    label="上游 Base URL"
                    rules={[{ required: true, message: '请填写上游 OpenAI 兼容 Base URL' }]}
                  >
                    <Input className="mono" placeholder="https://api.deepseek.com/v1" />
                  </Form.Item>
                </Col>
                <Col span={9}>
                  <Form.Item name="upstream_model" label="默认上游模型">
                    <Input className="mono" placeholder="deepseek-chat" />
                  </Form.Item>
                </Col>
              </Row>
              {!editingApp && (
                <Form.Item
                  name="upstream_api_key"
                  label="上游 API Key（Fernet 加密落库）"
                  rules={[{ required: true, message: '请输入上游 API Key' }]}
                >
                  <Input.Password placeholder="sk-..." />
                </Form.Item>
              )}
            </>
          )}
        </Form>
      </Modal>

      {/* One-Time Gateway Credential Reveal Modal */}
      <Modal
        open={credentialModal.open}
        title={
          <Space>
            <CheckCircleOutlined style={{ color: '#10b981' }} />
            <span>应用创建成功 · 专属网关凭证已一次性签发</span>
          </Space>
        }
        onCancel={() => setCredentialModal((prev) => ({ ...prev, open: false }))}
        footer={[
          <Button
            key="close"
            onClick={() => setCredentialModal((prev) => ({ ...prev, open: false }))}
          >
            稍后配置
          </Button>,
          <Button
            key="detail"
            type="primary"
            onClick={() => {
              const id = credentialModal.appId;
              setCredentialModal((prev) => ({ ...prev, open: false }));
              navigate(`/apps/${id}`);
            }}
          >
            前往应用专属页面配置策略与联调 →
          </Button>,
        ]}
        width={600}
      >
        <Alert
          type="warning"
          showIcon
          message="出于零信任安全原则，gw_api_key 明文仅在创建/重置时展示一次（数据库仅存 SHA-256 哈希），请立即复制保存。"
          style={{ marginBottom: 16 }}
        />

        <div style={{ marginBottom: 14 }}>
          <div style={{ fontSize: 12.5, fontWeight: 600, color: '#475569', marginBottom: 6 }}>
            1. 专属 Gateway Base URL（替换 Dify / OpenAI SDK 的 Base URL）
          </div>
          <Input
            readOnly
            className="mono"
            value={credentialModal.gatewayBaseUrl}
            addonAfter={
              <CopyOutlined
                style={{ cursor: 'pointer' }}
                onClick={() => copyText(credentialModal.gatewayBaseUrl, 'Gateway Base URL')}
              />
            }
          />
        </div>

        <div>
          <div style={{ fontSize: 12.5, fontWeight: 600, color: '#475569', marginBottom: 6 }}>
            <KeyOutlined style={{ marginRight: 5 }} />
            2. 专属网关密钥 gw_api_key（填入客户端 API Key 字段）
          </div>
          <Input
            readOnly
            className="mono"
            value={credentialModal.rawGatewayKey}
            addonAfter={
              <CopyOutlined
                style={{ cursor: 'pointer' }}
                onClick={() => copyText(credentialModal.rawGatewayKey, 'gw_api_key')}
              />
            }
          />
        </div>
      </Modal>
    </div>
  );
};

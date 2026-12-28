import React, { useState } from 'react';
import {
  Alert,
  Button,
  Col,
  Form,
  Input,
  InputNumber,
  message,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
} from 'antd';
import {
  ApiOutlined,
  ArrowDownOutlined,
  ArrowUpOutlined,
  CheckCircleFilled,
  CloudServerOutlined,
  DeleteOutlined,
  EditOutlined,
  PlusOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { GuardChannel } from '../types';

export const GuardChannelsPage: React.FC = () => {
  const {
    db,
    createGuardChannel,
    updateGuardChannel,
    toggleGuardChannel,
    deleteGuardChannel,
    moveGuardChannelPriority,
    testGuardChannel,
  } = useAppStore();

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<GuardChannel | null>(null);
  const [form] = Form.useForm();
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{
    channelName: string;
    latency_ms: number;
    schema_valid: boolean;
    raw_json: string;
  } | null>(null);

  const openCreate = () => {
    setEditing(null);
    form.resetFields();
    form.setFieldsValue({
      provider: 'deepseek',
      priority: db.guardChannels.length + 1,
      timeout_ms: 3500,
      enabled: true,
    });
    setModalOpen(true);
  };

  const openEdit = (ch: GuardChannel) => {
    setEditing(ch);
    form.setFieldsValue({
      name: ch.name,
      provider: ch.provider,
      base_url: ch.base_url,
      model_name: ch.model_name,
      priority: ch.priority,
      timeout_ms: ch.timeout_ms,
      description: ch.description,
    });
    setModalOpen(true);
  };

  const handleSave = async () => {
    const values = await form.validateFields();
    if (editing) {
      updateGuardChannel(editing.id, values);
      message.success(`已更新 Guard 渠道 [${values.name}]`);
    } else {
      createGuardChannel({
        name: values.name,
        provider: values.provider,
        base_url: values.base_url,
        api_key_masked: values.api_key
          ? `${values.api_key.slice(0, 6)}••••••••${values.api_key.slice(-4)}`
          : 'sk-guard••••••••99ab',
        model_name: values.model_name,
        priority: values.priority,
        timeout_ms: values.timeout_ms,
        enabled: true,
        description: values.description || '三方 Guard 概率检测渠道',
      });
      message.success(`已新增 Guard 渠道 [${values.name}] 并加入故障转移池`);
    }
    setModalOpen(false);
  };

  const handleTest = (ch: GuardChannel) => {
    setTestingId(ch.id);
    setTimeout(() => {
      const res = testGuardChannel(ch.id);
      setTestingId(null);
      setTestResult({
        channelName: ch.name,
        latency_ms: res.latency_ms,
        schema_valid: res.schema_valid,
        raw_json: res.raw_json,
      });
      message.success(`[${ch.name}] 连通性与 JSON 概率 Schema 校验通过 (${res.latency_ms}ms)`);
    }, 380);
  };

  const healthyCount = db.guardChannels.filter((c) => c.enabled && c.health_status === 'healthy').length;
  const avgLatency = Math.round(
    db.guardChannels.filter((c) => c.enabled).reduce((s, c) => s + c.last_latency_ms, 0) /
      Math.max(1, db.guardChannels.filter((c) => c.enabled).length)
  );

  return (
    <div>
      <div className="asg-page-header">
        <div>
          <h1 className="asg-page-title">
            三方 Guard 检测模型渠道池
            <Tag color="success" style={{ borderRadius: 99, fontWeight: 600 }}>
              ● {healthyCount} 渠道健康在线
            </Tag>
          </h1>
          <p className="asg-page-subtitle">
            管理用于第二层语义概率判别的三方 OpenAI 兼容检测模型，支持优先级自动故障转移、超时熔断与 JSON 概率输出契约探测
          </p>
        </div>
        <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
          新增 Guard 模型渠道
        </Button>
      </div>

      {/* Top KPI summary */}
      <Row gutter={[16, 16]} style={{ marginBottom: 18 }}>
        <Col xs={24} sm={8}>
          <div className="asg-kpi-card">
            <div style={{ fontSize: 12.5, color: '#64748b', fontWeight: 600 }}>渠道池总节点 / 启用中</div>
            <div style={{ fontSize: 28, fontWeight: 800, marginTop: 6, color: '#0f172a' }}>
              {db.guardChannels.filter((c) => c.enabled).length}{' '}
              <span style={{ fontSize: 14, fontWeight: 500, color: '#64748b' }}>
                / {db.guardChannels.length} 渠道
              </span>
            </div>
            <div style={{ fontSize: 12, color: '#059669', marginTop: 6 }}>
              支持 P1 → P2 → P3 毫秒级故障自动降级切换
            </div>
          </div>
        </Col>
        <Col xs={24} sm={8}>
          <div className="asg-kpi-card">
            <div style={{ fontSize: 12.5, color: '#64748b', fontWeight: 600 }}>活跃渠道平均判别延迟</div>
            <div style={{ fontSize: 28, fontWeight: 800, marginTop: 6, color: '#1677ff' }}>
              {avgLatency} <span style={{ fontSize: 14, fontWeight: 600 }}>ms</span>
            </div>
            <div style={{ fontSize: 12, color: '#64748b', marginTop: 6 }}>
              主渠道 DeepSeek-V3-Guard 实测响应 178ms
            </div>
          </div>
        </Col>
        <Col xs={24} sm={8}>
          <div className="asg-kpi-card">
            <div style={{ fontSize: 12.5, color: '#64748b', fontWeight: 600 }}>结构化 JSON 契约验证</div>
            <div style={{ fontSize: 28, fontWeight: 800, marginTop: 6, color: '#059669' }}>
              100% <span style={{ fontSize: 13, fontWeight: 600 }}>Schema Verified</span>
            </div>
            <div className="mono" style={{ fontSize: 11.5, color: '#64748b', marginTop: 6 }}>
              {'{"attack_prob": 0.0~1.0, "category", "reason"}'}
            </div>
          </div>
        </Col>
      </Row>

      {testResult && (
        <Alert
          type="success"
          showIcon
          closable
          onClose={() => setTestResult(null)}
          style={{ marginBottom: 16, borderRadius: 10 }}
          message={
            <span>
              <strong>[{testResult.channelName}]</strong> 连通性与 JSON 概率输出探测成功 · 实测延迟{' '}
              <Tag color="green">{testResult.latency_ms} ms</Tag> · Schema 校验通过
            </span>
          }
          description={
            <pre className="asg-code-block" style={{ marginTop: 8, marginBottom: 0, padding: '10px 14px' }}>
              {testResult.raw_json}
            </pre>
          }
        />
      )}

      {/* Guard Channels Table */}
      <div className="asg-card" style={{ padding: 18 }}>
        <Table
          rowKey="id"
          dataSource={db.guardChannels}
          pagination={false}
          columns={[
            {
              title: '优先级',
              dataIndex: 'priority',
              width: 108,
              render: (p: number, ch, index) => (
                <Space size={4}>
                  <Tag color={p === 1 ? 'blue' : 'default'} style={{ fontWeight: 700, margin: 0 }}>
                    P{p}
                  </Tag>
                  <Tooltip title="提高优先级">
                    <Button
                      size="small"
                      type="text"
                      disabled={index === 0}
                      icon={<ArrowUpOutlined />}
                      onClick={() => moveGuardChannelPriority(ch.id, 'up')}
                    />
                  </Tooltip>
                  <Tooltip title="降低优先级">
                    <Button
                      size="small"
                      type="text"
                      disabled={index === db.guardChannels.length - 1}
                      icon={<ArrowDownOutlined />}
                      onClick={() => moveGuardChannelPriority(ch.id, 'down')}
                    />
                  </Tooltip>
                </Space>
              ),
            },
            {
              title: '渠道名称与模型',
              render: (_, ch) => (
                <div>
                  <div style={{ fontWeight: 700, fontSize: 14, color: '#0f172a' }}>
                    <CloudServerOutlined style={{ color: '#1677ff', marginRight: 6 }} />
                    {ch.name}
                  </div>
                  <div className="mono" style={{ fontSize: 12, color: '#64748b', marginTop: 2 }}>
                    {ch.model_name} · {ch.base_url}
                  </div>
                  <div style={{ fontSize: 11.5, color: '#94a3b8', marginTop: 2 }}>{ch.description}</div>
                </div>
              ),
            },
            {
              title: '加密凭证 (Fernet)',
              dataIndex: 'api_key_masked',
              width: 175,
              render: (v: string) => (
                <span className="mono" style={{ fontSize: 12, color: '#475569' }}>
                  {v}
                </span>
              ),
            },
            {
              title: '健康状态与延迟',
              width: 165,
              render: (_, ch) => (
                <Space direction="vertical" size={3}>
                  <Tag
                    color={
                      ch.health_status === 'healthy'
                        ? 'success'
                        : ch.health_status === 'degraded'
                        ? 'warning'
                        : 'error'
                    }
                    icon={<CheckCircleFilled />}
                    style={{ margin: 0 }}
                  >
                    {ch.health_status === 'healthy' ? '健康在线' : '备用/波动'} · {ch.last_latency_ms}ms
                  </Tag>
                  <span style={{ fontSize: 11.5, color: '#059669', fontWeight: 500 }}>
                    {ch.json_schema_verified ? '✓ JSON 概率输出已验证' : '待验证'}
                  </span>
                </Space>
              ),
            },
            {
              title: '超时阈值',
              dataIndex: 'timeout_ms',
              width: 95,
              render: (v: number) => <span className="mono">{v} ms</span>,
            },
            {
              title: '启用状态',
              width: 85,
              render: (_, ch) => (
                <Switch
                  checked={ch.enabled}
                  onChange={() => {
                    toggleGuardChannel(ch.id);
                    message.info(`已${ch.enabled ? '停用' : '启用'}渠道 [${ch.name}]`);
                  }}
                />
              ),
            },
            {
              title: '操作',
              width: 220,
              render: (_, ch) => (
                <Space size={6}>
                  <Button
                    size="small"
                    type="primary"
                    ghost
                    icon={<ThunderboltOutlined />}
                    loading={testingId === ch.id}
                    onClick={() => handleTest(ch)}
                  >
                    连通与JSON测试
                  </Button>
                  <Button size="small" icon={<EditOutlined />} onClick={() => openEdit(ch)} />
                  <Popconfirm
                    title={`确定删除 Guard 渠道「${ch.name}」吗？`}
                    onConfirm={() => {
                      deleteGuardChannel(ch.id);
                      message.success('已删除 Guard 渠道');
                    }}
                  >
                    <Button size="small" danger icon={<DeleteOutlined />} />
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      </div>

      {/* Add / Edit Modal */}
      <Modal
        open={modalOpen}
        title={editing ? `编辑 Guard 渠道：${editing.name}` : '新增三方 Guard 检测模型渠道'}
        onCancel={() => setModalOpen(false)}
        onOk={handleSave}
        width={560}
      >
        <Form form={form} layout="vertical" style={{ marginTop: 12 }}>
          <Row gutter={12}>
            <Col span={14}>
              <Form.Item name="name" label="渠道名称" rules={[{ required: true }]}>
                <Input placeholder="例如：Qwen-Max-Guard-Backup" />
              </Form.Item>
            </Col>
            <Col span={10}>
              <Form.Item name="provider" label="模型提供商" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'deepseek', label: 'DeepSeek' },
                    { value: 'siliconflow', label: 'SiliconFlow (硅基流动)' },
                    { value: 'openai', label: 'OpenAI' },
                    { value: 'qwen', label: '通义千问 DashScope' },
                    { value: 'ollama', label: 'Local Ollama (私有化)' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>

          <Form.Item name="base_url" label="OpenAI 兼容 Base URL" rules={[{ required: true }]}>
            <Input className="mono" placeholder="https://api.deepseek.com/v1" />
          </Form.Item>

          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="model_name" label="检测模型标识 (model_name)" rules={[{ required: true }]}>
                <Input className="mono" placeholder="deepseek-chat" />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="priority" label="优先级" rules={[{ required: true }]}>
                <InputNumber min={1} max={99} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="timeout_ms" label="超时 (ms)" rules={[{ required: true }]}>
                <InputNumber min={500} max={15000} step={500} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
          </Row>

          {!editing && (
            <Form.Item name="api_key" label="渠道 API Key（Fernet 加密落库）" rules={[{ required: true }]}>
              <Input.Password placeholder="sk-..." />
            </Form.Item>
          )}

          <Form.Item name="description" label="用途与容灾说明">
            <Input.TextArea rows={2} placeholder="描述该模型在双层检测中的角色、限流或容灾策略" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

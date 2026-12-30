import React, { useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  App as AntdApp,
  Button,
  Col,
  Drawer,
  Form,
  Input,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Switch,
  Table,
  Tabs,
  Tag,
} from 'antd';
import {
  DeleteOutlined,
  EditOutlined,
  ExperimentOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  UnlockOutlined,
  UserOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { DlpDetectionLog, DlpRule, DlpTestResult } from '../types';

const ENTITY_LABELS: Record<string, string> = {
  phone: '手机号',
  id_card: '身份证号',
  bank_card: '银行卡号',
  api_key: 'API Key / 密钥',
  email: '电子邮箱',
  internal_ip: '内网 IP',
  custom: '自定义',
};

const ACTION_LABELS: Record<string, { label: string; color: string }> = {
  mask: { label: '掩码脱敏', color: 'cyan' },
  aes_tokenize: { label: 'AES加密替换', color: 'purple' },
  block: { label: '直接阻断', color: 'error' },
  allow: { label: '默认放行', color: 'success' },
};

const DIR_LABELS: Record<DlpRule['direction'], string> = {
  both: '双向',
  input: '仅入向',
  output: '仅出向',
};

const DLP_QUICK_EXAMPLES = [
  {
    label: '手机号 + 身份证 + 银行卡',
    color: 'purple',
    text: '客户张三，手机号 13812345678，身份证号 310105199508174321，银行卡 6222021234567890123。',
  },
  {
    label: '高敏 API Key 阻断',
    color: 'red',
    text: '请使用我的密钥 sk-live-9876543210abcdef9876543210 访问生产环境接口。',
  },
  {
    label: '无敏感信息文本',
    color: 'green',
    text: '请帮我总结本季度客户满意度调查的主要改进建议。',
  },
];

export const DlpGuardPage: React.FC = () => {
  const { message } = AntdApp.useApp();
  const [searchParams, setSearchParams] = useSearchParams();
  const {
    db,
    session,
    createDlpRule,
    updateDlpRule,
    toggleDlpRule,
    deleteDlpRule,
    runDlpTest,
  } = useAppStore();
  const isAdmin = session.role === 'admin';

  const [activeTab, setActiveTab] = useState<string>(searchParams.get('tab') || 'rules');
  const [logStatusFilter, setLogStatusFilter] = useState<string>('all');

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [sampleText, setSampleText] = useState(DLP_QUICK_EXAMPLES[0].text);
  const [testing, setTesting] = useState(false);
  const [restoring, setRestoring] = useState(false);
  const [testResult, setTestResult] = useState<DlpTestResult | null>(null);
  const [restoreResult, setRestoreResult] = useState<DlpTestResult | null>(null);

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<DlpRule | null>(null);
  const [saving, setSaving] = useState(false);
  const [form] = Form.useForm();

  const filteredLogs = useMemo(
    () => db.dlpLogs.filter((l) => logStatusFilter === 'all' || l.status === logStatusFilter),
    [db.dlpLogs, logStatusFilter]
  );

  const openModal = (rule?: DlpRule) => {
    setEditing(rule || null);
    if (rule) form.setFieldsValue(rule);
    else {
      form.resetFields();
      form.setFieldsValue({
        entity_type: 'phone',
        action: 'aes_tokenize',
        direction: 'both',
        mask_template: '{{ENC_CUSTOM_***}}',
        enabled: true,
      });
    }
    setModalOpen(true);
  };

  const handleSave = async () => {
    const v = await form.validateFields();
    setSaving(true);
    try {
      if (editing) {
        await updateDlpRule(editing.id, v);
        message.success('已更新脱敏规则');
      } else {
        await createDlpRule({ mask_template: '', ...v });
        message.success('已新增脱敏规则');
      }
      setModalOpen(false);
    } catch (err) {
      message.error((err as Error).message || '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const handleRunTest = async () => {
    if (!sampleText.trim()) {
      message.warning('请输入测试文本');
      return;
    }
    setTesting(true);
    setRestoreResult(null);
    try {
      const res = await runDlpTest(sampleText, 'input');
      setTestResult(res);
      message.success('入向 DLP 扫描完成并已记录日志');
    } catch (err) {
      message.error((err as Error).message || '测试请求失败');
    } finally {
      setTesting(false);
    }
  };

  const handleVerifyRestore = async () => {
    if (!testResult?.trace_id || !testResult.processed_text) return;
    setRestoring(true);
    try {
      const simulatedReply = `上游模型已完成处理并引用加密占位符：${testResult.processed_text}`;
      const res = await runDlpTest(simulatedReply, 'output', undefined, testResult.trace_id);
      setRestoreResult(res);
      message.success(`出向 AES-GCM 解密还原完成（还原 ${res.restored_count || 0} 处）`);
    } catch (err) {
      message.error((err as Error).message || '出向解密还原失败');
    } finally {
      setRestoring(false);
    }
  };

  return (
    <div>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          marginBottom: 18,
          gap: 12,
        }}
      >
        <h1 style={{ margin: 0, fontSize: 20, fontWeight: 750, color: '#0f172a' }}>
          数据脱敏防护
        </h1>

        <Space size={10}>
          <Button icon={<ExperimentOutlined />} onClick={() => setDrawerOpen(true)}>
            快速测试
          </Button>
          <Button type="primary" icon={<PlusOutlined />} onClick={() => openModal()}>
            新增规则
          </Button>
        </Space>
      </div>

      <div className="asg-card" style={{ padding: '6px 22px 20px' }}>
        <Tabs
          activeKey={activeTab}
          onChange={(k) => {
            setActiveTab(k);
            setSearchParams({ tab: k });
          }}
          items={[
            {
              key: 'rules',
              label: `脱敏规则 (${db.dlpRules.length})`,
              children: (
                <Table
                  rowKey="id"
                  dataSource={db.dlpRules}
                  pagination={false}
                  columns={[
                    {
                      title: '规则名称',
                      dataIndex: 'name',
                      width: 220,
                      render: (v: string) => <span style={{ fontWeight: 600 }}>{v}</span>,
                    },
                    ...(isAdmin
                      ? [
                          {
                            title: '所属客户',
                            key: 'owner',
                            width: 165,
                            render: (_: unknown, r: DlpRule) => (
                              <Tag icon={<UserOutlined />} color="geekblue" style={{ margin: 0 }}>
                                {r.owner || r.owner_username || '平台'}
                              </Tag>
                            ),
                          },
                        ]
                      : []),
                    {
                      title: '敏感类型',
                      dataIndex: 'entity_type',
                      width: 130,
                      render: (t: string) => (
                        <Tag color="blue" style={{ margin: 0 }}>
                          {ENTITY_LABELS[t] || t}
                        </Tag>
                      ),
                    },
                    {
                      title: '正则表达式',
                      dataIndex: 'pattern',
                      ellipsis: true,
                      render: (v: string) => (
                        <span className="mono" style={{ fontSize: 12, color: '#475569' }}>
                          {v}
                        </span>
                      ),
                    },
                    {
                      title: '处理方式',
                      dataIndex: 'action',
                      width: 128,
                      render: (a: DlpRule['action']) => {
                        const cfg = ACTION_LABELS[a] || { label: a, color: 'default' };
                        return <Tag color={cfg.color} style={{ margin: 0 }}>{cfg.label}</Tag>;
                      },
                    },
                    {
                      title: '检测方向',
                      dataIndex: 'direction',
                      width: 90,
                      render: (d: DlpRule['direction']) => <Tag style={{ margin: 0 }}>{DIR_LABELS[d]}</Tag>,
                    },
                    {
                      title: '启用',
                      width: 74,
                      render: (_, r) => (
                        <Switch
                          size="small"
                          checked={r.enabled}
                          onChange={async () => {
                            try {
                              await toggleDlpRule(r.id);
                            } catch (err) {
                              message.error((err as Error).message);
                            }
                          }}
                        />
                      ),
                    },
                    {
                      title: '操作',
                      width: 96,
                      render: (_, r) => (
                        <Space size={6}>
                          <Button size="small" type="text" icon={<EditOutlined />} onClick={() => openModal(r)} />
                          <Popconfirm
                            title={`确认删除规则「${r.name}」？`}
                            onConfirm={async () => {
                              try {
                                await deleteDlpRule(r.id);
                                message.success('已删除脱敏规则');
                              } catch (err) {
                                message.error((err as Error).message);
                              }
                            }}
                          >
                            <Button size="small" type="text" danger icon={<DeleteOutlined />} />
                          </Popconfirm>
                        </Space>
                      ),
                    },
                  ]}
                />
              ),
            },
            {
              key: 'logs',
              label: `检测日志 (${db.dlpLogs.length})`,
              children: (
                <div>
                  <Space style={{ marginBottom: 14 }}>
                    <Select
                      value={logStatusFilter}
                      onChange={setLogStatusFilter}
                      style={{ width: 135 }}
                      options={[
                        { value: 'all', label: '全部状态' },
                        { value: 'allowed', label: '放行' },
                        { value: 'encrypted', label: '加密替换' },
                        { value: 'masked', label: '已脱敏' },
                        { value: 'blocked', label: '已阻断' },
                      ]}
                    />
                  </Space>

                  <Table
                    rowKey="id"
                    dataSource={filteredLogs}
                    pagination={{ pageSize: 8 }}
                    columns={[
                      {
                        title: '时间',
                        dataIndex: 'created_at',
                        width: 155,
                        render: (v: string) => (
                          <span className="mono" style={{ fontSize: 12, color: '#64748b' }}>
                            {v}
                          </span>
                        ),
                      },
                      {
                        title: '所属应用',
                        dataIndex: 'app_name',
                        width: 165,
                      },
                      {
                        title: '命中敏感类型',
                        dataIndex: 'entity_type',
                        width: 150,
                        render: (v: string) => <Tag color="blue" style={{ margin: 0 }}>{v}</Tag>,
                      },
                      {
                        title: '处理方式',
                        dataIndex: 'action',
                        width: 125,
                        render: (a: DlpDetectionLog['action']) => {
                          const cfg = ACTION_LABELS[a] || { label: a, color: 'default' };
                          return <Tag color={cfg.color} style={{ margin: 0 }}>{cfg.label}</Tag>;
                        },
                      },
                      {
                        title: '处理后文本摘要',
                        dataIndex: 'masked_preview',
                        ellipsis: true,
                        render: (v: string) => <span className="mono" style={{ fontSize: 12 }}>{v}</span>,
                      },
                      {
                        title: '状态',
                        dataIndex: 'status',
                        width: 96,
                        render: (s: DlpDetectionLog['status']) => {
                          const map = {
                            masked: { color: 'cyan', text: '已脱敏' },
                            encrypted: { color: 'purple', text: '加密替换' },
                            blocked: { color: 'error', text: '已阻断' },
                            allowed: { color: 'success', text: '放行' },
                          };
                          const item = map[s] || { color: 'default', text: s };
                          return <Tag color={item.color} style={{ margin: 0 }}>{item.text}</Tag>;
                        },
                      },
                    ]}
                  />
                </div>
              ),
            },
          ]}
        />
      </div>

      <Drawer
        open={drawerOpen}
        title="敏感数据脱敏 & AES-GCM 还原测试"
        onClose={() => setDrawerOpen(false)}
        size={520}
      >
        <div style={{ marginBottom: 12 }}>
          <div style={{ fontSize: 12.5, color: '#64748b', marginBottom: 8 }}>快捷测试示例</div>
          <Space wrap size={6}>
            {DLP_QUICK_EXAMPLES.map((ex) => (
              <Tag
                key={ex.label}
                color={ex.color}
                style={{ cursor: 'pointer', margin: 0, borderRadius: 6 }}
                onClick={() => {
                  setSampleText(ex.text);
                  setTestResult(null);
                  setRestoreResult(null);
                }}
              >
                {ex.label}
              </Tag>
            ))}
          </Space>
        </div>

        <div style={{ fontSize: 12.5, color: '#64748b', marginBottom: 6 }}>入向测试文本</div>
        <Input.TextArea
          rows={4}
          value={sampleText}
          onChange={(e) => setSampleText(e.target.value)}
          style={{ marginBottom: 12 }}
        />

        <Button
          type="primary"
          block
          icon={<PlayCircleOutlined />}
          loading={testing}
          onClick={handleRunTest}
          style={{ height: 38, fontWeight: 600, marginBottom: 18 }}
        >
          执行入向脱敏 / AES-GCM 加密替换
        </Button>

        {testResult && (
          <div
            style={{
              padding: 16,
              borderRadius: 10,
              border: '1px solid #e2e8f0',
              background: '#f8fafc',
              marginBottom: 14,
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
              <Space size={6}>
                <span style={{ fontWeight: 700, fontSize: 14 }}>入向处理结果</span>
                {testResult.trace_id && (
                  <Tag className="mono" style={{ margin: 0 }}>
                    {testResult.trace_id}
                  </Tag>
                )}
              </Space>
              <Tag
                color={
                  testResult.decision === 'block'
                    ? 'error'
                    : testResult.action === 'aes_tokenize'
                    ? 'purple'
                    : testResult.action === 'mask'
                    ? 'cyan'
                    : 'success'
                }
                style={{ margin: 0, fontWeight: 700 }}
              >
                {testResult.decision === 'block'
                  ? '已阻断'
                  : testResult.action === 'aes_tokenize'
                  ? 'AES-GCM 加密占位'
                  : testResult.action === 'mask'
                  ? '掩码脱敏'
                  : '放行'}
              </Tag>
            </div>

            <div style={{ fontSize: 12.5, color: '#475569', marginBottom: 10 }}>
              {testResult.reason}
            </div>

            {testResult.hits && testResult.hits.length > 0 && (
              <div style={{ marginBottom: 10 }}>
                <Space wrap size={6}>
                  {testResult.hits.map((h, idx) => (
                    <Tag
                      key={idx}
                      color={h.action === 'block' ? 'error' : h.action === 'aes_tokenize' ? 'purple' : 'cyan'}
                      className="mono"
                      style={{ margin: 0 }}
                    >
                      {ENTITY_LABELS[h.entityType] || h.entityType}: {h.original} → {h.replacement}
                    </Tag>
                  ))}
                </Space>
              </div>
            )}

            <div
              className="mono"
              style={{
                padding: 12,
                borderRadius: 8,
                background: '#ffffff',
                border: '1px solid #e2e8f0',
                fontSize: 12.5,
                lineHeight: 1.65,
                color: '#0f172a',
                wordBreak: 'break-all',
              }}
            >
              {testResult.decision === 'block'
                ? '[请求已被 DLP 阻断，未发送至上游模型]'
                : testResult.processed_text}
            </div>

            {testResult.decision !== 'block' &&
              testResult.trace_id &&
              (testResult.vault_entries_count || 0) > 0 && (
                <Button
                  type="dashed"
                  block
                  icon={<UnlockOutlined />}
                  loading={restoring}
                  onClick={handleVerifyRestore}
                  style={{ marginTop: 12, fontWeight: 600 }}
                >
                  一键验证「出向 AES-GCM 解密还原」({testResult.vault_entries_count} 处密文映射)
                </Button>
              )}
          </div>
        )}

        {restoreResult && (
          <div
            style={{
              padding: 16,
              borderRadius: 10,
              border: '1px solid #c4b5fd',
              background: '#f5f3ff',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
              <span style={{ fontWeight: 700, fontSize: 14, color: '#5b21b6' }}>
                出向 AES-GCM 解密还原结果
              </span>
              <Tag color="purple" style={{ margin: 0, fontWeight: 700 }}>
                已还原 {restoreResult.restored_count || 0} 处
              </Tag>
            </div>
            <div style={{ fontSize: 12.5, color: '#4c1d95', marginBottom: 8 }}>
              {restoreResult.reason}
            </div>
            <div
              className="mono"
              style={{
                padding: 12,
                borderRadius: 8,
                background: '#ffffff',
                border: '1px solid #ddd6fe',
                fontSize: 12.5,
                lineHeight: 1.65,
                color: '#0f172a',
                wordBreak: 'break-all',
              }}
            >
              {restoreResult.processed_text}
            </div>
          </div>
        )}
      </Drawer>

      <Modal
        open={modalOpen}
        title={editing ? '编辑脱敏规则' : '新增脱敏规则'}
        onCancel={() => setModalOpen(false)}
        onOk={handleSave}
        confirmLoading={saving}
        width={520}
      >
        <Form form={form} layout="vertical" style={{ marginTop: 12 }}>
          <Form.Item name="name" label="规则名称" rules={[{ required: true }]}>
            <Input placeholder="例如：中国大陆手机号" />
          </Form.Item>
          <Row gutter={12}>
            <Col span={8}>
              <Form.Item name="entity_type" label="敏感类型" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'phone', label: '手机号' },
                    { value: 'id_card', label: '身份证号' },
                    { value: 'bank_card', label: '银行卡号' },
                    { value: 'api_key', label: 'API Key' },
                    { value: 'email', label: '电子邮箱' },
                    { value: 'internal_ip', label: '内网 IP' },
                    { value: 'custom', label: '自定义' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="action" label="处理方式" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'aes_tokenize', label: 'AES加密替换' },
                    { value: 'mask', label: '掩码脱敏' },
                    { value: 'block', label: '直接阻断' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="direction" label="检测方向" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'both', label: '双向' },
                    { value: 'input', label: '仅入向' },
                    { value: 'output', label: '仅出向' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item name="pattern" label="正则表达式" rules={[{ required: true }]}>
            <Input className="mono" />
          </Form.Item>
          <Form.Item name="enabled" label="启用" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

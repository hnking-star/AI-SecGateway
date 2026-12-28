import React, { useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Button,
  Col,
  Drawer,
  Form,
  Input,
  message,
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
  LockOutlined,
  PlusOutlined,
  UnlockOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { DlpDetectionLog, DlpRule } from '../types';

const ENTITY_LABELS: Record<string, string> = {
  phone: '手机号',
  id_card: '身份证号',
  bank_card: '银行卡号',
  api_key: 'API Key / 密钥',
  email: '电子邮箱',
  internal_ip: '内网 IP',
  custom: '自定义',
};

const ACTION_LABELS: Record<DlpRule['action'], { label: string; color: string }> = {
  mask: { label: '掩码脱敏', color: 'cyan' },
  aes_tokenize: { label: 'AES加密替换', color: 'purple' },
  block: { label: '直接阻断', color: 'error' },
};

const DIR_LABELS: Record<DlpRule['direction'], string> = {
  both: '双向',
  input: '仅入向',
  output: '仅出向',
};

export const DlpGuardPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const {
    db,
    createDlpRule,
    updateDlpRule,
    toggleDlpRule,
    deleteDlpRule,
    runDlpMask,
    runDlpDecrypt,
  } = useAppStore();

  const [activeTab, setActiveTab] = useState<string>(searchParams.get('tab') || 'rules');
  const [logStatusFilter, setLogStatusFilter] = useState<string>('all');

  // Lightweight Quick Test Drawer
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [sampleText, setSampleText] = useState(
    '客户张三，手机号 13812345678，身份证号 310105199508174321，邮箱 zhangsan@corp.cn。'
  );
  const [maskedPreview, setMaskedPreview] = useState(
    '客户张三，手机号 {{ENC_PHONE_8F2A1C}}，身份证号 {{ENC_IDCARD_3D9E7B}}，邮箱 zha****.cn。'
  );
  const [restoredText, setRestoredText] = useState('');
  const [hits, setHits] = useState<{ entityType: string; original: string; replacement: string }[]>(
    []
  );

  // Rule Modal
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<DlpRule | null>(null);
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
    if (editing) {
      updateDlpRule(editing.id, v);
      message.success('已更新脱敏规则');
    } else {
      createDlpRule(v);
      message.success('已新增脱敏规则');
    }
    setModalOpen(false);
  };

  const handleRunTest = () => {
    const res = runDlpMask(sampleText);
    setMaskedPreview(res.processed);
    setHits(res.hits);
    setRestoredText('');
    message.success(`检测完成，命中 ${res.hits.length} 处敏感信息`);
  };

  const handleDecrypt = () => {
    const res = runDlpDecrypt(maskedPreview);
    setRestoredText(res.restored);
    message.success(`已还原 ${res.restoredCount} 处 AES 加密字段`);
  };

  return (
    <div>
      {/* Clean Page Action Bar */}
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

      {/* Main 2-Tab Card */}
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
                      width: 240,
                      render: (v: string) => <span style={{ fontWeight: 600 }}>{v}</span>,
                    },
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
                      render: (a: DlpRule['action']) => (
                        <Tag color={ACTION_LABELS[a].color} style={{ margin: 0 }}>
                          {ACTION_LABELS[a].label}
                        </Tag>
                      ),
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
                          onChange={() => toggleDlpRule(r.id)}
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
                            onConfirm={() => {
                              deleteDlpRule(r.id);
                              message.success('已删除脱敏规则');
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
                        render: (a: DlpDetectionLog['action']) => (
                          <Tag color={ACTION_LABELS[a].color} style={{ margin: 0 }}>
                            {ACTION_LABELS[a].label}
                          </Tag>
                        ),
                      },
                      {
                        title: '脱敏后文本摘要',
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
                          };
                          return <Tag color={map[s].color} style={{ margin: 0 }}>{map[s].text}</Tag>;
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

      {/* Lightweight Quick Test Drawer */}
      <Drawer
        open={drawerOpen}
        title="敏感数据脱敏快速测试"
        onClose={() => setDrawerOpen(false)}
        width={480}
      >
        <div style={{ fontSize: 12.5, color: '#64748b', marginBottom: 6 }}>测试文本</div>
        <Input.TextArea
          rows={4}
          value={sampleText}
          onChange={(e) => setSampleText(e.target.value)}
          style={{ marginBottom: 12 }}
        />

        <Space style={{ width: '100%', marginBottom: 18 }}>
          <Button type="primary" icon={<LockOutlined />} onClick={handleRunTest}>
            预览脱敏结果
          </Button>
          <Button icon={<UnlockOutlined />} onClick={handleDecrypt}>
            AES 还原验证
          </Button>
        </Space>

        <div style={{ fontSize: 12.5, color: '#64748b', marginBottom: 6 }}>脱敏处理结果</div>
        <div
          className="mono"
          style={{
            padding: 14,
            borderRadius: 9,
            background: '#f8fafc',
            border: '1px solid #e2e8f0',
            fontSize: 12.5,
            lineHeight: 1.65,
            color: '#0f172a',
            marginBottom: 14,
          }}
        >
          {maskedPreview}
        </div>

        {restoredText && (
          <div style={{ marginBottom: 14 }}>
            <div style={{ fontSize: 12.5, color: '#047857', marginBottom: 6 }}>还原明文</div>
            <div
              style={{
                padding: 12,
                borderRadius: 9,
                background: '#ecfdf5',
                border: '1px solid #a7f3d0',
                fontSize: 12.5,
              }}
            >
              {restoredText}
            </div>
          </div>
        )}

        {hits.length > 0 && (
          <Space wrap size={6}>
            {hits.map((h, i) => (
              <Tag key={i} color="purple" style={{ margin: 0 }}>
                {ENTITY_LABELS[h.entityType] || h.entityType}: {h.original} → {h.replacement}
              </Tag>
            ))}
          </Space>
        )}
      </Drawer>

      {/* DLP Rule Modal */}
      <Modal
        open={modalOpen}
        title={editing ? '编辑脱敏规则' : '新增脱敏规则'}
        onCancel={() => setModalOpen(false)}
        onOk={handleSave}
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

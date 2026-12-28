import React, { useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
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
  Tabs,
  Tag,
} from 'antd';
import {
  ArrowDownOutlined,
  ArrowUpOutlined,
  CheckCircleFilled,
  DeleteOutlined,
  EditOutlined,
  PlusOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { GuardChannel, User, UserRole } from '../types';
import { RoleBadge } from '../components/PlatformBadge';

export const SettingsPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const {
    db,
    createGuardChannel,
    updateGuardChannel,
    toggleGuardChannel,
    deleteGuardChannel,
    moveGuardChannelPriority,
    testGuardChannel,
    createUser,
    updateUser,
    toggleUser,
    deleteUser,
  } = useAppStore();

  const [activeTab, setActiveTab] = useState<string>(searchParams.get('tab') || 'models');
  const [testingId, setTestingId] = useState<string | null>(null);

  // Guard Channel modal
  const [channelModalOpen, setChannelModalOpen] = useState(false);
  const [editingChannel, setEditingChannel] = useState<GuardChannel | null>(null);
  const [channelForm] = Form.useForm();

  // User modal
  const [userModalOpen, setUserModalOpen] = useState(false);
  const [editingUser, setEditingUser] = useState<User | null>(null);
  const [userForm] = Form.useForm();

  const openChannelModal = (ch?: GuardChannel) => {
    setEditingChannel(ch || null);
    if (ch) {
      channelForm.setFieldsValue(ch);
    } else {
      channelForm.resetFields();
      channelForm.setFieldsValue({
        provider: 'deepseek',
        priority: db.guardChannels.length + 1,
        timeout_ms: 3500,
      });
    }
    setChannelModalOpen(true);
  };

  const handleSaveChannel = async () => {
    const v = await channelForm.validateFields();
    if (editingChannel) {
      updateGuardChannel(editingChannel.id, v);
      message.success(`已更新模型渠道「${v.name}」`);
    } else {
      createGuardChannel({
        name: v.name,
        provider: v.provider,
        base_url: v.base_url,
        api_key_masked: v.api_key
          ? `${v.api_key.slice(0, 6)}••••••••${v.api_key.slice(-4)}`
          : 'sk-guard••••••••99ab',
        model_name: v.model_name,
        priority: v.priority,
        timeout_ms: v.timeout_ms,
        enabled: true,
        description: '',
      });
      message.success(`已新增模型渠道「${v.name}」`);
    }
    setChannelModalOpen(false);
  };

  const handleTestChannel = (ch: GuardChannel) => {
    setTestingId(ch.id);
    setTimeout(() => {
      const res = testGuardChannel(ch.id);
      setTestingId(null);
      message.success(`「${ch.name}」连接正常 (${res.latency_ms}ms)`);
    }, 320);
  };

  const openUserModal = (u?: User) => {
    setEditingUser(u || null);
    if (u) userForm.setFieldsValue(u);
    else {
      userForm.resetFields();
      userForm.setFieldsValue({ role: 'employee', enabled: true });
    }
    setUserModalOpen(true);
  };

  const handleSaveUser = async () => {
    const v = await userForm.validateFields();
    if (editingUser) {
      updateUser(editingUser.id, v);
      message.success(`已更新账号「${v.username}」`);
    } else {
      createUser({
        username: v.username,
        display_name: v.display_name,
        email: v.email,
        department: v.department || '研发部',
        role: v.role,
        enabled: v.enabled ?? true,
      });
      message.success(`已创建账号「${v.username}」`);
    }
    setUserModalOpen(false);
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
        <h1 style={{ margin: 0, fontSize: 20, fontWeight: 750, color: '#0f172a' }}>系统设置</h1>

        <Button
          type="primary"
          icon={<PlusOutlined />}
          onClick={() => (activeTab === 'models' ? openChannelModal() : openUserModal())}
        >
          {activeTab === 'models' ? '新增检测模型' : '新建账号'}
        </Button>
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
              key: 'models',
              label: `三方检测模型配置 (${db.guardChannels.length})`,
              children: (
                <Table
                  rowKey="id"
                  dataSource={db.guardChannels}
                  pagination={false}
                  columns={[
                    {
                      title: '优先级',
                      width: 110,
                      render: (_, ch, idx) => (
                        <Space size={4}>
                          <Tag color={ch.priority === 1 ? 'blue' : 'default'} style={{ margin: 0, fontWeight: 700 }}>
                            P{ch.priority}
                          </Tag>
                          <Button
                            size="small"
                            type="text"
                            disabled={idx === 0}
                            icon={<ArrowUpOutlined />}
                            onClick={() => moveGuardChannelPriority(ch.id, 'up')}
                          />
                          <Button
                            size="small"
                            type="text"
                            disabled={idx === db.guardChannels.length - 1}
                            icon={<ArrowDownOutlined />}
                            onClick={() => moveGuardChannelPriority(ch.id, 'down')}
                          />
                        </Space>
                      ),
                    },
                    {
                      title: '渠道名称',
                      dataIndex: 'name',
                      width: 215,
                      render: (v: string, ch) => (
                        <div>
                          <div style={{ fontWeight: 650, color: '#0f172a' }}>{v}</div>
                          <div className="mono" style={{ fontSize: 12, color: '#64748b' }}>
                            {ch.model_name}
                          </div>
                        </div>
                      ),
                    },
                    {
                      title: 'API Base URL',
                      dataIndex: 'base_url',
                      ellipsis: true,
                      render: (v: string) => (
                        <span className="mono" style={{ fontSize: 12, color: '#475569' }}>
                          {v}
                        </span>
                      ),
                    },
                    {
                      title: 'API Key',
                      dataIndex: 'api_key_masked',
                      width: 175,
                      render: (v: string) => (
                        <span className="mono" style={{ fontSize: 12, color: '#64748b' }}>
                          {v}
                        </span>
                      ),
                    },
                    {
                      title: '状态与延迟',
                      width: 138,
                      render: (_, ch) => (
                        <Tag
                          color={ch.health_status === 'healthy' ? 'success' : 'warning'}
                          icon={<CheckCircleFilled />}
                          style={{ margin: 0 }}
                        >
                          {ch.health_status === 'healthy' ? '正常' : '备用'} · {ch.last_latency_ms}ms
                        </Tag>
                      ),
                    },
                    {
                      title: '启用',
                      width: 72,
                      render: (_, ch) => (
                        <Switch
                          size="small"
                          checked={ch.enabled}
                          onChange={() => toggleGuardChannel(ch.id)}
                        />
                      ),
                    },
                    {
                      title: '操作',
                      width: 175,
                      render: (_, ch) => (
                        <Space size={6}>
                          <Button
                            size="small"
                            icon={<ThunderboltOutlined />}
                            loading={testingId === ch.id}
                            onClick={() => handleTestChannel(ch)}
                          >
                            测试
                          </Button>
                          <Button
                            size="small"
                            type="text"
                            icon={<EditOutlined />}
                            onClick={() => openChannelModal(ch)}
                          />
                          <Popconfirm
                            title={`确认删除渠道「${ch.name}」？`}
                            onConfirm={() => {
                              deleteGuardChannel(ch.id);
                              message.success('已删除渠道');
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
              key: 'users',
              label: `账号角色管理 (${db.users.length})`,
              children: (
                <Table
                  rowKey="id"
                  dataSource={db.users}
                  pagination={false}
                  columns={[
                    {
                      title: '账号',
                      dataIndex: 'username',
                      width: 150,
                      render: (v: string) => <span className="mono" style={{ fontWeight: 600 }}>{v}</span>,
                    },
                    {
                      title: '姓名',
                      dataIndex: 'display_name',
                      width: 190,
                    },
                    {
                      title: '部门',
                      dataIndex: 'department',
                      width: 150,
                    },
                    {
                      title: '邮箱',
                      dataIndex: 'email',
                      ellipsis: true,
                      render: (v: string) => <span style={{ color: '#64748b' }}>{v}</span>,
                    },
                    {
                      title: '角色',
                      dataIndex: 'role',
                      width: 100,
                      render: (r: UserRole) => <RoleBadge role={r} />,
                    },
                    {
                      title: '启用',
                      width: 74,
                      render: (_, u) => (
                        <Switch size="small" checked={u.enabled} onChange={() => toggleUser(u.id)} />
                      ),
                    },
                    {
                      title: '操作',
                      width: 96,
                      render: (_, u) => (
                        <Space size={6}>
                          <Button
                            size="small"
                            type="text"
                            icon={<EditOutlined />}
                            onClick={() => openUserModal(u)}
                          />
                          <Popconfirm
                            title={`确认删除账号「${u.username}」？`}
                            onConfirm={() => {
                              deleteUser(u.id);
                              message.success('已删除账号');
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
          ]}
        />
      </div>

      {/* Model Channel Modal */}
      <Modal
        open={channelModalOpen}
        title={editingChannel ? '编辑检测模型渠道' : '新增三方检测模型'}
        onCancel={() => setChannelModalOpen(false)}
        onOk={handleSaveChannel}
        width={520}
      >
        <Form form={channelForm} layout="vertical" style={{ marginTop: 12 }}>
          <Row gutter={12}>
            <Col span={14}>
              <Form.Item name="name" label="渠道名称" rules={[{ required: true }]}>
                <Input placeholder="例如：DeepSeek-V3-Guard" />
              </Form.Item>
            </Col>
            <Col span={10}>
              <Form.Item name="provider" label="服务商" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'deepseek', label: 'DeepSeek' },
                    { value: 'siliconflow', label: 'SiliconFlow' },
                    { value: 'openai', label: 'OpenAI' },
                    { value: 'qwen', label: '通义千问' },
                    { value: 'ollama', label: 'Ollama 本地' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item name="base_url" label="API Base URL" rules={[{ required: true }]}>
            <Input className="mono" placeholder="https://api.deepseek.com/v1" />
          </Form.Item>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="model_name" label="模型名称" rules={[{ required: true }]}>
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
          {!editingChannel && (
            <Form.Item name="api_key" label="API Key" rules={[{ required: true }]}>
              <Input.Password placeholder="sk-..." />
            </Form.Item>
          )}
        </Form>
      </Modal>

      {/* User Modal */}
      <Modal
        open={userModalOpen}
        title={editingUser ? '编辑账号' : '新建账号'}
        onCancel={() => setUserModalOpen(false)}
        onOk={handleSaveUser}
        width={480}
      >
        <Form form={userForm} layout="vertical" style={{ marginTop: 12 }}>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="username" label="登录账号" rules={[{ required: true }]}>
                <Input className="mono" disabled={!!editingUser} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="display_name" label="姓名" rules={[{ required: true }]}>
                <Input />
              </Form.Item>
            </Col>
          </Row>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="department" label="部门">
                <Input />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="role" label="角色" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'admin', label: '管理员 (admin)' },
                    { value: 'employee', label: '研发 (employee)' },
                    { value: 'guest', label: '访客 (guest)' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item name="email" label="邮箱" rules={[{ required: true }]}>
            <Input />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

import React, { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Alert,
  App as AntdApp,
  Button,
  Col,
  Form,
  Input,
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
  PlusOutlined,
  SearchOutlined,
  SettingOutlined,
  UnorderedListOutlined,
  UserOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { getGatewayBaseUrl } from '../api/client';
import { Application, PlatformType } from '../types';
import { IntegrationStatusBadge, PlatformBadge } from '../components/PlatformBadge';

export const AppsPage: React.FC = () => {
  const { message } = AntdApp.useApp();
  const navigate = useNavigate();
  const { db, session, createApp, updateApp, toggleApp, deleteApp } = useAppStore();
  const isAdmin = session.role === 'admin';
  const [viewMode, setViewMode] = useState<'card' | 'table'>('card');
  const [search, setSearch] = useState('');
  const [platformFilter, setPlatformFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [saving, setSaving] = useState(false);

  const [modalOpen, setModalOpen] = useState(false);
  const [editingApp, setEditingApp] = useState<Application | null>(null);
  const [form] = Form.useForm();
  const upstreamModeWatch = Form.useWatch('upstream_mode', form);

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
        app.app_key.toLowerCase().includes(search.toLowerCase());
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
      upstream_mode: app.upstream_mode,
      upstream_base_url: app.upstream_base_url,
      upstream_model: app.upstream_model,
      upstream_api_key: '',
    });
    setModalOpen(true);
  };

  const handleSaveApp = async () => {
    const values = await form.validateFields();
    setSaving(true);
    try {
      if (editingApp) {
        const patch: Partial<Application> & { upstream_api_key?: string } = {
          name: values.name,
          platform_type: values.platform_type,
          upstream_mode: values.upstream_mode,
          upstream_base_url: values.upstream_base_url,
          upstream_model: values.upstream_model,
        };
        if (values.upstream_api_key && String(values.upstream_api_key).trim()) {
          patch.upstream_api_key = String(values.upstream_api_key).trim();
        }
        await updateApp(editingApp.id, patch);
        message.success(`已保存应用「${values.name}」`);
        setModalOpen(false);
      } else {
        const created = await createApp({
          name: values.name,
          platform_type: values.platform_type,
          upstream_mode: values.upstream_mode,
          upstream_base_url: values.upstream_base_url || 'https://api.deepseek.com/v1',
          upstream_api_key: values.upstream_api_key || '',
          upstream_model: values.upstream_model || 'deepseek-chat',
        });
        setModalOpen(false);
        setCredentialModal({
          open: true,
          appName: created.app.name,
          appId: created.app.id,
          gatewayBaseUrl: getGatewayBaseUrl(created.app.app_key),
          rawGatewayKey: created.rawGatewayKey,
        });
      }
    } catch (err) {
      message.error((err as Error).message || '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = async (app: Application) => {
    try {
      await toggleApp(app.id);
      message.info(`已${app.enabled ? '停用' : '启用'}「${app.name}」`);
    } catch (err) {
      message.error((err as Error).message || '操作失败');
    }
  };

  const handleDelete = async (app: Application) => {
    try {
      await deleteApp(app.id);
      message.success(`已删除「${app.name}」`);
    } catch (err) {
      message.error((err as Error).message || '删除失败');
    }
  };

  const copyText = (text: string, label: string) => {
    navigator.clipboard?.writeText(text);
    message.success(`已复制 ${label}`);
  };

  return (
    <div>
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 12,
          marginBottom: 20,
        }}
      >
        <Space wrap size={10}>
          <Input
            allowClear
            prefix={<SearchOutlined style={{ color: '#94a3b8' }} />}
            placeholder="搜索应用名称或标识"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{ width: 240 }}
          />
          <Select
            value={platformFilter}
            onChange={setPlatformFilter}
            style={{ width: 136 }}
            options={[
              { value: 'all', label: '全部平台' },
              { value: 'dify', label: 'Dify' },
              { value: 'langchain', label: 'LangChain' },
              { value: 'openai_sdk', label: 'OpenAI SDK' },
              { value: 'custom', label: 'Custom' },
            ]}
          />
          <Select
            value={statusFilter}
            onChange={setStatusFilter}
            style={{ width: 128 }}
            options={[
              { value: 'all', label: '全部状态' },
              { value: 'connected', label: '已接入' },
              { value: 'waiting_traffic', label: '待接入' },
              { value: 'disabled', label: '已停用' },
            ]}
          />
        </Space>

        <Space size={12}>
          <Segmented
            value={viewMode}
            onChange={(v) => setViewMode(v as 'card' | 'table')}
            options={[
              { value: 'card', icon: <AppstoreOutlined /> },
              { value: 'table', icon: <UnorderedListOutlined /> },
            ]}
          />
          <Button type="primary" icon={<PlusOutlined />} onClick={openCreateModal}>
            新建应用
          </Button>
        </Space>
      </div>

      {viewMode === 'card' ? (
        <Row gutter={[18, 18]}>
          {filteredApps.map((app) => {
            const gwUrl = getGatewayBaseUrl(app.app_key);
            return (
              <Col xs={24} lg={12} key={app.id}>
                <div
                  className="asg-card"
                  style={{
                    padding: '20px 22px',
                    cursor: 'pointer',
                    opacity: app.enabled ? 1 : 0.65,
                  }}
                  onClick={() => navigate(`/apps/${app.id}`)}
                >
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: 12,
                      marginBottom: 14,
                    }}
                  >
                    <Space size={10} wrap>
                      <span style={{ fontSize: 16.5, fontWeight: 700, color: '#0f172a' }}>
                        {app.name}
                      </span>
                      <PlatformBadge type={app.platform_type} />
                      <IntegrationStatusBadge status={app.integration_status} />
                      {isAdmin && (
                        <Tag icon={<UserOutlined />} color="geekblue" style={{ margin: 0 }}>
                          {app.owner || app.owner_username || '平台'}
                        </Tag>
                      )}
                    </Space>
                    <div onClick={(e) => e.stopPropagation()} style={{ flexShrink: 0 }}>
                      <Switch checked={app.enabled} onChange={() => handleToggle(app)} />
                    </div>
                  </div>

                  <div
                    onClick={(e) => e.stopPropagation()}
                    style={{
                      background: '#f8fafc',
                      border: '1px solid #e2e8f0',
                      borderRadius: 8,
                      padding: '9px 12px',
                      marginBottom: 16,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 8,
                    }}
                  >
                    <span
                      className="mono"
                      style={{
                        fontSize: 12.5,
                        color: '#334155',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {gwUrl}
                    </span>
                    <Tooltip title="复制网关地址">
                      <Button
                        size="small"
                        type="text"
                        icon={<CopyOutlined />}
                        onClick={() => copyText(gwUrl, '网关地址')}
                      />
                    </Tooltip>
                  </div>

                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                    }}
                  >
                    <Space size={24}>
                      <div>
                        <div style={{ fontSize: 11.5, color: '#94a3b8' }}>今日请求</div>
                        <div style={{ fontSize: 17, fontWeight: 700, color: '#0f172a' }}>
                          {app.today_requests.toLocaleString()}
                        </div>
                      </div>
                      <div>
                        <div style={{ fontSize: 11.5, color: '#94a3b8' }}>今日拦截</div>
                        <div
                          style={{
                            fontSize: 17,
                            fontWeight: 700,
                            color: app.today_blocked > 0 ? '#ef4444' : '#0f172a',
                          }}
                        >
                          {app.today_blocked}
                        </div>
                      </div>
                    </Space>

                    <Space size={8} onClick={(e) => e.stopPropagation()}>
                      <Button
                        type="primary"
                        ghost
                        size="small"
                        icon={<SettingOutlined />}
                        onClick={() => navigate(`/apps/${app.id}`)}
                      >
                        进入管理
                      </Button>
                      <Button
                        size="small"
                        icon={<EditOutlined />}
                        onClick={(e) => openEditModal(app, e)}
                      />
                      <Popconfirm
                        title={`确定删除应用「${app.name}」？`}
                        onConfirm={() => handleDelete(app)}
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
                title: '应用名称',
                render: (_, app) => (
                  <a style={{ fontWeight: 600 }} onClick={() => navigate(`/apps/${app.id}`)}>
                    {app.name}
                  </a>
                ),
              },
              {
                title: '平台',
                dataIndex: 'platform_type',
                render: (t: PlatformType) => <PlatformBadge type={t} />,
              },
              ...(isAdmin
                ? [
                    {
                      title: '所属客户',
                      key: 'owner',
                      render: (_: unknown, app: Application) => (
                        <Tag icon={<UserOutlined />} color="geekblue" style={{ margin: 0 }}>
                          {app.owner || app.owner_username || '平台'}
                        </Tag>
                      ),
                    },
                  ]
                : []),
              {
                title: '接入状态',
                dataIndex: 'integration_status',
                render: (s: Application['integration_status']) => (
                  <IntegrationStatusBadge status={s} compact />
                ),
              },
              {
                title: '今日请求 / 拦截',
                render: (_, app) => (
                  <span>
                    {app.today_requests.toLocaleString()} /{' '}
                    <span style={{ color: '#ef4444', fontWeight: 600 }}>{app.today_blocked}</span>
                  </span>
                ),
              },
              {
                title: '启用',
                render: (_, app) => (
                  <Switch size="small" checked={app.enabled} onChange={() => handleToggle(app)} />
                ),
              },
              {
                title: '操作',
                render: (_, app) => (
                  <Space size={8}>
                    <a onClick={() => navigate(`/apps/${app.id}`)}>进入管理</a>
                    <a onClick={(e) => openEditModal(app, e)}>编辑</a>
                    <Popconfirm
                      title={`确定删除「${app.name}」？`}
                      onConfirm={() => handleDelete(app)}
                    >
                      <a style={{ color: '#ef4444' }}>删除</a>
                    </Popconfirm>
                  </Space>
                ),
              },
            ]}
          />
        </div>
      )}

      <Modal
        open={modalOpen}
        title={editingApp ? '编辑应用' : '新建应用'}
        onCancel={() => setModalOpen(false)}
        onOk={handleSaveApp}
        confirmLoading={saving}
        okText={editingApp ? '保存' : '创建并生成密钥'}
        width={520}
      >
        <Form form={form} layout="vertical" style={{ marginTop: 14 }}>
          <Row gutter={12}>
            <Col span={14}>
              <Form.Item name="name" label="应用名称" rules={[{ required: true, message: '请输入应用名称' }]}>
                <Input placeholder="例如：智能客服助手" />
              </Form.Item>
            </Col>
            <Col span={10}>
              <Form.Item name="platform_type" label="接入平台" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'dify', label: 'Dify' },
                    { value: 'langchain', label: 'LangChain' },
                    { value: 'openai_sdk', label: 'OpenAI SDK' },
                    { value: 'custom', label: 'Custom' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>

          <Form.Item name="upstream_mode" label="上游模式" rules={[{ required: true }]}>
            <Radio.Group optionType="button" buttonStyle="solid">
              <Radio.Button value="proxy">代理真实模型</Radio.Button>
              <Radio.Button value="mock">Mock 调试模式</Radio.Button>
            </Radio.Group>
          </Form.Item>

          {upstreamModeWatch !== 'mock' && (
            <>
              <Row gutter={12}>
                <Col span={15}>
                  <Form.Item name="upstream_base_url" label="上游 Base URL" rules={[{ required: true }]}>
                    <Input className="mono" placeholder="https://api.deepseek.com/v1" />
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
                rules={editingApp ? [] : [{ required: true }]}
                extra={
                  editingApp
                    ? `当前已配置：${editingApp.upstream_api_key_masked || '未配置'}（留空保持不变）`
                    : undefined
                }
              >
                <Input.Password
                  placeholder={editingApp ? '留空保持原上游密钥不变，填入新 Key 即替换' : 'sk-...'}
                />
              </Form.Item>
            </>
          )}
        </Form>
      </Modal>

      <Modal
        open={credentialModal.open}
        title={
          <Space>
            <CheckCircleOutlined style={{ color: '#10b981' }} />
            <span>应用创建成功</span>
          </Space>
        }
        onCancel={() => setCredentialModal((prev) => ({ ...prev, open: false }))}
        footer={[
          <Button
            key="close"
            onClick={() => setCredentialModal((prev) => ({ ...prev, open: false }))}
          >
            关闭
          </Button>,
          <Button
            key="go"
            type="primary"
            onClick={() => {
              const id = credentialModal.appId;
              setCredentialModal((prev) => ({ ...prev, open: false }));
              navigate(`/apps/${id}`);
            }}
          >
            进入应用配置
          </Button>,
        ]}
        width={540}
      >
        <Alert
          type="warning"
          showIcon
          title="网关密钥仅展示一次，请立即复制保存。"
          style={{ marginBottom: 14 }}
        />
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          <div>
            <div style={{ fontSize: 12.5, color: '#475569', marginBottom: 4 }}>网关 Base URL</div>
            <Space.Compact style={{ width: '100%' }}>
              <Input readOnly className="mono" value={credentialModal.gatewayBaseUrl} />
              <Button
                icon={<CopyOutlined />}
                onClick={() => copyText(credentialModal.gatewayBaseUrl, 'Base URL')}
              />
            </Space.Compact>
          </div>
          <div>
            <div style={{ fontSize: 12.5, color: '#475569', marginBottom: 4 }}>网关密钥 (API Key)</div>
            <Space.Compact style={{ width: '100%' }}>
              <Input readOnly className="mono" value={credentialModal.rawGatewayKey} />
              <Button
                icon={<CopyOutlined />}
                onClick={() => copyText(credentialModal.rawGatewayKey, '网关密钥')}
              />
            </Space.Compact>
          </div>
        </Space>
      </Modal>
    </div>
  );
};

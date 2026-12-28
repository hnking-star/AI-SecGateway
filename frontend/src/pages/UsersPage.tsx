import React, { useState } from 'react';
import {
  Button,
  Col,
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
  Tag,
} from 'antd';
import {
  DeleteOutlined,
  EditOutlined,
  KeyOutlined,
  PlusOutlined,
  TeamOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { User, UserRole } from '../types';
import { RoleBadge } from '../components/PlatformBadge';

export const UsersPage: React.FC = () => {
  const { db, createUser, updateUser, toggleUser, deleteUser } = useAppStore();
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<User | null>(null);
  const [form] = Form.useForm();

  const openCreate = () => {
    setEditing(null);
    form.resetFields();
    form.setFieldsValue({ role: 'employee', enabled: true });
    setModalOpen(true);
  };

  const openEdit = (u: User) => {
    setEditing(u);
    form.setFieldsValue(u);
    setModalOpen(true);
  };

  const handleSave = async () => {
    const v = await form.validateFields();
    if (editing) {
      updateUser(editing.id, v);
      message.success(`已更新用户 [${v.username}] 权限角色`);
    } else {
      createUser({
        username: v.username,
        display_name: v.display_name,
        email: v.email,
        department: v.department || '研发部',
        role: v.role,
        enabled: v.enabled ?? true,
      });
      message.success(`已创建控制台用户 [${v.username}]`);
    }
    setModalOpen(false);
  };

  return (
    <div>
      <div className="asg-page-header">
        <div>
          <h1 className="asg-page-title">
            <TeamOutlined style={{ color: '#1677ff' }} />
            用户与 RBAC 角色管理
          </h1>
          <p className="asg-page-subtitle">
            管理控制台登录账号与三类 RBAC 权限角色（admin 安全管理员 / employee 普通研发 / guest 只读访客），联动数据面工具调用鉴权
          </p>
        </div>
        <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
          新建用户账号
        </Button>
      </div>

      {/* Role Permissions Overview */}
      <Row gutter={[16, 16]} style={{ marginBottom: 18 }}>
        {[
          {
            role: 'admin' as UserRole,
            title: '安全管理员 (admin)',
            count: db.users.filter((u) => u.role === 'admin').length,
            perms: '全量应用与规则 CRUD · 高危工具人工审批 · 密钥旋转 · 哈希链维护',
            color: '#1677ff',
          },
          {
            role: 'employee' as UserRole,
            title: '普通研发 (employee)',
            count: db.users.filter((u) => u.role === 'employee').length,
            perms: '应用联调接入 · 演练沙盒自测 · 受限只读工具调用（自动覆写 user_id）',
            color: '#0891b2',
          },
          {
            role: 'guest' as UserRole,
            title: '外部合规访客 (guest)',
            count: db.users.filter((u) => u.role === 'guest').length,
            perms: '只读态势大盘 · 审计日志查阅与哈希链核验 · 禁止修改策略与调用高危工具',
            color: '#64748b',
          },
        ].map((card) => (
          <Col xs={24} md={8} key={card.role}>
            <div className="asg-kpi-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontWeight: 700, fontSize: 14.5, color: card.color }}>{card.title}</span>
                <Tag color="blue" style={{ margin: 0, fontWeight: 700 }}>
                  {card.count} 人
                </Tag>
              </div>
              <div style={{ fontSize: 12, color: '#64748b', marginTop: 8, lineHeight: 1.55 }}>
                {card.perms}
              </div>
            </div>
          </Col>
        ))}
      </Row>

      <div className="asg-card" style={{ padding: 16 }}>
        <Table
          rowKey="id"
          dataSource={db.users}
          pagination={{ pageSize: 8 }}
          columns={[
            {
              title: '账号 / 姓名',
              render: (_, u) => (
                <div>
                  <span className="mono" style={{ fontWeight: 700, color: '#0f172a' }}>
                    {u.username}
                  </span>
                  <span style={{ marginLeft: 8, color: '#475569' }}>{u.display_name}</span>
                  <div style={{ fontSize: 11.5, color: '#94a3b8' }}>{u.email}</div>
                </div>
              ),
            },
            {
              title: '所属部门',
              dataIndex: 'department',
            },
            {
              title: 'RBAC 角色',
              dataIndex: 'role',
              render: (r: UserRole) => <RoleBadge role={r} />,
            },
            {
              title: '最近登录时间',
              dataIndex: 'last_login_at',
              render: (v: string) => <span className="mono" style={{ fontSize: 12 }}>{v}</span>,
            },
            {
              title: '账号状态',
              width: 90,
              render: (_, u) => (
                <Switch
                  size="small"
                  checked={u.enabled}
                  onChange={() => {
                    toggleUser(u.id);
                    message.info(`已${u.enabled ? '禁用' : '启用'}用户 [${u.username}]`);
                  }}
                />
              ),
            },
            {
              title: '操作',
              width: 185,
              render: (_, u) => (
                <Space size={6}>
                  <Button
                    size="small"
                    icon={<KeyOutlined />}
                    onClick={() => message.success(`已为 [${u.username}] 重置临时密码并下发邮件`)}
                  >
                    重置密码
                  </Button>
                  <Button size="small" icon={<EditOutlined />} onClick={() => openEdit(u)} />
                  <Popconfirm
                    title={`确定删除账号「${u.username}」吗？`}
                    onConfirm={() => {
                      deleteUser(u.id);
                      message.success('已删除用户账号');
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

      <Modal
        open={modalOpen}
        title={editing ? `编辑用户：${editing.username}` : '新建控制台用户'}
        onCancel={() => setModalOpen(false)}
        onOk={handleSave}
        width={520}
      >
        <Form form={form} layout="vertical" style={{ marginTop: 12 }}>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="username" label="登录账号" rules={[{ required: true }]}>
                <Input className="mono" disabled={!!editing} placeholder="emp_liwei" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="display_name" label="显示姓名" rules={[{ required: true }]}>
                <Input placeholder="李伟 (算法工程师)" />
              </Form.Item>
            </Col>
          </Row>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="email" label="企业邮箱" rules={[{ required: true }]}>
                <Input placeholder="liwei@aisecgateway.io" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="department" label="所属部门">
                <Input placeholder="安全攻防与架构部" />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item name="role" label="RBAC 角色" rules={[{ required: true }]}>
            <Select
              options={[
                { value: 'admin', label: '安全管理员 (admin)' },
                { value: 'employee', label: '普通研发 (employee)' },
                { value: 'guest', label: '只读访客 (guest)' },
              ]}
            />
          </Form.Item>
          <Form.Item name="enabled" label="启用状态" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

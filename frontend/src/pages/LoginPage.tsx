import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button, Card, Divider, Form, Input, message } from 'antd';
import { LockOutlined, UserOutlined } from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { UserRole } from '../types';

const DEMO_ACCOUNTS: { role: UserRole; label: string; username: string; password: string }[] = [
  { role: 'admin', label: '管理员', username: 'sec_admin', password: 'Admin@2026' },
  { role: 'employee', label: '研发', username: 'emp_chenhao', password: 'Dev@2026' },
  { role: 'guest', label: '访客', username: 'guest_auditor', password: 'Guest@2026' },
];

export const LoginPage: React.FC = () => {
  const navigate = useNavigate();
  const { loginAsRole } = useAppStore();
  const [form] = Form.useForm();
  const [loading, setLoading] = useState(false);
  const [selectedRole, setSelectedRole] = useState<UserRole>('admin');

  const handleSubmit = (values: { username: string; password: string }) => {
    setLoading(true);
    setTimeout(() => {
      const role: UserRole = values.username.includes('guest')
        ? 'guest'
        : values.username.includes('emp')
        ? 'employee'
        : 'admin';
      loginAsRole(role, values.username);
      setLoading(false);
      message.success(`登录成功，欢迎 ${values.username}`);
      navigate('/apps', { replace: true });
    }, 220);
  };

  const handleQuickFill = (acc: (typeof DEMO_ACCOUNTS)[number]) => {
    setSelectedRole(acc.role);
    form.setFieldsValue({ username: acc.username, password: acc.password });
    message.info(`已填入${acc.label}体验账号 (${acc.username})`);
  };

  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        background:
          'radial-gradient(circle at 50% 0%, rgba(22, 119, 255, 0.08) 0%, transparent 55%), #f4f7fb',
        padding: 24,
      }}
    >
      <Card
        style={{
          width: 400,
          borderRadius: 16,
          border: '1px solid #e5eaf3',
          boxShadow: '0 12px 36px rgba(15, 23, 42, 0.07)',
        }}
        styles={{ body: { padding: '34px 32px 28px' } }}
      >
        {/* Clean Brand Header */}
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            marginBottom: 26,
          }}
        >
          <div
            style={{
              width: 44,
              height: 44,
              borderRadius: 12,
              background: 'linear-gradient(135deg, #1677ff 0%, #06b6d4 100%)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              boxShadow: '0 6px 16px rgba(22, 119, 255, 0.28)',
              marginBottom: 14,
            }}
          >
            <LockOutlined style={{ color: '#fff', fontSize: 20 }} />
          </div>
          <div
            style={{
              fontSize: 21,
              fontWeight: 800,
              color: '#0f172a',
              letterSpacing: '-0.02em',
              lineHeight: 1.25,
            }}
          >
            AI-SecGateway
          </div>
          <div style={{ fontSize: 13, color: '#64748b', marginTop: 4 }}>
            登录安全管理控制台
          </div>
        </div>

        {/* Credentials Form */}
        <Form
          form={form}
          layout="vertical"
          requiredMark={false}
          initialValues={{ username: 'sec_admin', password: 'Admin@2026' }}
          onFinish={handleSubmit}
        >
          <Form.Item name="username" label="账号" rules={[{ required: true, message: '请输入账号' }]}>
            <Input
              size="large"
              prefix={<UserOutlined style={{ color: '#94a3b8' }} />}
              placeholder="请输入账号"
            />
          </Form.Item>
          <Form.Item name="password" label="密码" rules={[{ required: true, message: '请输入密码' }]}>
            <Input.Password
              size="large"
              prefix={<LockOutlined style={{ color: '#94a3b8' }} />}
              placeholder="请输入密码"
            />
          </Form.Item>
          <Button
            type="primary"
            htmlType="submit"
            size="large"
            block
            loading={loading}
            style={{ height: 42, fontWeight: 600, borderRadius: 8, marginTop: 6 }}
          >
            登录
          </Button>
        </Form>

        {/* Lightweight Demo Account Quick Fill */}
        <Divider style={{ margin: '22px 0 14px', fontSize: 12, color: '#94a3b8', fontWeight: 400 }}>
          体验账号快捷填入
        </Divider>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8 }}>
          {DEMO_ACCOUNTS.map((acc) => {
            const active = selectedRole === acc.role;
            return (
              <Button
                key={acc.role}
                size="middle"
                onClick={() => handleQuickFill(acc)}
                style={{
                  borderRadius: 8,
                  fontSize: 12.5,
                  fontWeight: active ? 600 : 500,
                  borderColor: active ? '#93c5fd' : '#e2e8f0',
                  background: active ? '#eff6ff' : '#ffffff',
                  color: active ? '#1677ff' : '#475569',
                }}
              >
                {acc.label}
              </Button>
            );
          })}
        </div>
      </Card>
    </div>
  );
};

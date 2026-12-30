import React, { useState } from 'react';
import { Navigate, useNavigate } from 'react-router-dom';
import { App as AntdApp, Button, Card, Form, Input } from 'antd';
import { LockOutlined, UserOutlined } from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';

export const LoginPage: React.FC = () => {
  const { message } = AntdApp.useApp();
  const navigate = useNavigate();
  const { session, authReady, login } = useAppStore();
  const [form] = Form.useForm();
  const [loading, setLoading] = useState(false);

  if (authReady && session.loggedIn) {
    return <Navigate to="/apps" replace />;
  }

  const handleSubmit = async (values: { username: string; password: string }) => {
    setLoading(true);
    try {
      const user = await login(values.username.trim(), values.password);
      message.success(`登录成功，欢迎 ${user.display_name}`);
      navigate('/apps', { replace: true });
    } catch (err) {
      message.error((err as Error).message || '登录失败');
    } finally {
      setLoading(false);
    }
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
        styles={{ body: { padding: '34px 32px 30px' } }}
      >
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

        <Form form={form} layout="vertical" requiredMark={false} onFinish={handleSubmit}>
          <Form.Item name="username" label="账号" rules={[{ required: true, message: '请输入账号' }]}>
            <Input
              size="large"
              autoComplete="username"
              prefix={<UserOutlined style={{ color: '#94a3b8' }} />}
              placeholder="请输入账号"
            />
          </Form.Item>
          <Form.Item name="password" label="密码" rules={[{ required: true, message: '请输入密码' }]}>
            <Input.Password
              size="large"
              autoComplete="current-password"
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
      </Card>
    </div>
  );
};

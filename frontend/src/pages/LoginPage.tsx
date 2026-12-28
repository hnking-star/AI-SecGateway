import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button, Card, Divider, Form, Input, message, Space, Tag } from 'antd';
import { LockOutlined, UserOutlined } from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { UserRole } from '../types';

export const LoginPage: React.FC = () => {
  const navigate = useNavigate();
  const { loginAsRole } = useAppStore();
  const [loading, setLoading] = useState(false);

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
      message.success(`欢迎登录 (${values.username})`);
      navigate('/apps');
    }, 250);
  };

  const quickLogin = (role: UserRole) => {
    loginAsRole(role);
    navigate('/apps');
  };

  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        background: 'linear-gradient(150deg, #0b1221 0%, #15233d 100%)',
        padding: 24,
      }}
    >
      <Card
        style={{
          width: 410,
          borderRadius: 16,
          border: '1px solid rgba(148,163,184,0.2)',
          boxShadow: '0 24px 60px rgba(0, 0, 0, 0.32)',
        }}
        styles={{ body: { padding: '32px 30px 26px' } }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 11, marginBottom: 22 }}>
          <div
            style={{
              width: 38,
              height: 38,
              borderRadius: 10,
              background: 'linear-gradient(135deg, #1677ff 0%, #06b6d4 100%)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >
            <LockOutlined style={{ color: '#fff', fontSize: 18 }} />
          </div>
          <div>
            <div style={{ fontSize: 19, fontWeight: 800, color: '#0f172a', lineHeight: 1.2 }}>
              AI-SecGateway
            </div>
            <div style={{ fontSize: 12, color: '#64748b' }}>大模型安全网关控制台</div>
          </div>
        </div>

        <Form
          layout="vertical"
          initialValues={{ username: 'sec_admin', password: '••••••••••••' }}
          onFinish={handleSubmit}
        >
          <Form.Item name="username" label="账号" rules={[{ required: true, message: '请输入账号' }]}>
            <Input
              size="large"
              prefix={<UserOutlined style={{ color: '#94a3b8' }} />}
              placeholder="输入账号"
            />
          </Form.Item>
          <Form.Item name="password" label="密码" rules={[{ required: true, message: '请输入密码' }]}>
            <Input.Password
              size="large"
              prefix={<LockOutlined style={{ color: '#94a3b8' }} />}
              placeholder="输入密码"
            />
          </Form.Item>
          <Button
            type="primary"
            htmlType="submit"
            size="large"
            block
            loading={loading}
            style={{ height: 42, fontWeight: 600, borderRadius: 8 }}
          >
            登录
          </Button>
        </Form>

        <Divider style={{ margin: '20px 0 14px', fontSize: 12, color: '#94a3b8' }}>
          快速体验角色
        </Divider>

        <Space direction="vertical" size={8} style={{ width: '100%' }}>
          <Button
            block
            onClick={() => quickLogin('admin')}
            style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}
          >
            <span>安全管理员</span>
            <Tag color="blue" style={{ margin: 0 }}>admin</Tag>
          </Button>
          <Button
            block
            onClick={() => quickLogin('employee')}
            style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}
          >
            <span>普通研发</span>
            <Tag color="cyan" style={{ margin: 0 }}>employee</Tag>
          </Button>
          <Button
            block
            onClick={() => quickLogin('guest')}
            style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}
          >
            <span>只读访客</span>
            <Tag style={{ margin: 0 }}>guest</Tag>
          </Button>
        </Space>
      </Card>
    </div>
  );
};

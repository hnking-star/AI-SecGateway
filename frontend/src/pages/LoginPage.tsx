import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button, Card, Divider, Form, Input, message, Space, Tag } from 'antd';
import {
  CheckCircleOutlined,
  DatabaseOutlined,
  FileProtectOutlined,
  LockOutlined,
  SafetyCertificateOutlined,
  UserOutlined,
} from '@ant-design/icons';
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
      message.success(`欢迎登录 AI-SecGateway 控制台 (${values.username})`);
      navigate('/dashboard');
    }, 300);
  };

  const quickLogin = (role: UserRole) => {
    loginAsRole(role);
    message.success(`已以 ${role} 角色一键进入控制台`);
    navigate('/dashboard');
  };

  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'grid',
        gridTemplateColumns: '1.15fr 1fr',
        background: '#09101f',
      }}
    >
      {/* Left Security Brand Showcase */}
      <div
        style={{
          padding: '56px 64px',
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'space-between',
          background:
            'radial-gradient(circle at 20% 20%, rgba(22, 119, 255, 0.25) 0%, transparent 45%), radial-gradient(circle at 80% 75%, rgba(6, 182, 212, 0.22) 0%, transparent 48%), linear-gradient(160deg, #09101f 0%, #0f172a 100%)',
          color: '#f8fafc',
          borderRight: '1px solid rgba(148,163,184,0.12)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <div
            style={{
              width: 40,
              height: 40,
              borderRadius: 11,
              background: 'linear-gradient(135deg, #1677ff 0%, #06b6d4 100%)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              boxShadow: '0 6px 20px rgba(22, 119, 255, 0.45)',
            }}
          >
            <LockOutlined style={{ color: '#fff', fontSize: 20 }} />
          </div>
          <div>
            <div style={{ fontSize: 20, fontWeight: 800, letterSpacing: '-0.02em' }}>
              AI-SecGateway
            </div>
            <div style={{ fontSize: 12, color: '#94a3b8' }}>
              Enterprise LLM & Agent Runtime Security Gateway
            </div>
          </div>
        </div>

        <div style={{ maxWidth: 540 }}>
          <Tag
            color="blue"
            style={{
              background: 'rgba(22, 119, 255, 0.16)',
              border: '1px solid rgba(56, 189, 248, 0.35)',
              color: '#7dd3fc',
              padding: '3px 12px',
              borderRadius: 99,
              marginBottom: 18,
            }}
          >
            v2.4 · 全链路零信任大模型防护中台
          </Tag>
          <h1
            style={{
              fontSize: 36,
              lineHeight: 1.25,
              fontWeight: 800,
              margin: '0 0 18px',
              color: '#ffffff',
            }}
          >
            一行 Base URL 接入，
            <br />
            全面守护企业 AI Agent 资产安全
          </h1>
          <p style={{ fontSize: 15, lineHeight: 1.7, color: '#94a3b8', marginBottom: 30 }}>
            无缝兼容 Dify、LangChain、OpenAI SDK 等多平台应用，在数据面提供毫秒级 Prompt
            双层概率检测、sqlglot SQLi AST 工具防火墙、可逆 DLP 脱敏、零宽隐形数字水印与 SHA-256
            链式防篡改审计。
          </p>

          <Space direction="vertical" size={14} style={{ width: '100%' }}>
            {[
              {
                icon: <SafetyCertificateOutlined style={{ color: '#38bdf8', fontSize: 18 }} />,
                title: '模块一 · Prompt 注入双层概率检测',
                desc: '本地正则并集打分 + 云端 Guard 模型概率融合，支持高危短路与平滑降级',
              },
              {
                icon: <DatabaseOutlined style={{ color: '#34d399', fontSize: 18 }} />,
                title: '模块二 · 防 SQL 注入 AST 与 Tool RBAC 审批流',
                desc: 'sqlglot 语法树识别堆叠/UNION/恒真注入 + SSRF DNS 二次解析 + 高危人工审批',
              },
              {
                icon: <FileProtectOutlined style={{ color: '#a78bfa', fontSize: 18 }} />,
                title: '模块三 · 插件化 DLP · 零宽水印 · SHA-256 链式审计',
                desc: 'AES-GCM 可逆脱敏还原、外泄文本一键溯源与防篡改哈希链全链核验',
              },
            ].map((item) => (
              <div
                key={item.title}
                style={{
                  display: 'flex',
                  gap: 14,
                  padding: '13px 16px',
                  borderRadius: 12,
                  background: 'rgba(15, 23, 42, 0.72)',
                  border: '1px solid rgba(148, 163, 184, 0.16)',
                }}
              >
                <div style={{ marginTop: 2 }}>{item.icon}</div>
                <div>
                  <div style={{ fontWeight: 650, fontSize: 14, color: '#f1f5f9' }}>{item.title}</div>
                  <div style={{ fontSize: 12.5, color: '#94a3b8', marginTop: 3 }}>{item.desc}</div>
                </div>
              </div>
            ))}
          </Space>
        </div>

        <div style={{ fontSize: 12, color: '#64748b', display: 'flex', gap: 18 }}>
          <span>
            <CheckCircleOutlined style={{ color: '#10b981', marginRight: 5 }} />
            Fernet 加密凭证存储
          </span>
          <span>
            <CheckCircleOutlined style={{ color: '#10b981', marginRight: 5 }} />
            PolicyCache 毫秒热同步
          </span>
          <span>
            <CheckCircleOutlined style={{ color: '#10b981', marginRight: 5 }} />
            控制面/数据面严格解耦
          </span>
        </div>
      </div>

      {/* Right Login Card */}
      <div
        style={{
          background: '#f4f7fb',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          padding: 40,
        }}
      >
        <Card
          style={{
            width: 430,
            borderRadius: 16,
            border: '1px solid #e2e8f0',
            boxShadow: '0 18px 48px rgba(15, 23, 42, 0.08)',
          }}
          styles={{ body: { padding: '32px 32px 26px' } }}
        >
          <div style={{ marginBottom: 24 }}>
            <h2 style={{ margin: 0, fontSize: 22, fontWeight: 750, color: '#0f172a' }}>
              登录安全管理控制台
            </h2>
            <p style={{ margin: '6px 0 0', fontSize: 13, color: '#64748b' }}>
              签发 JWT 令牌访问控制面 API（支持下方一键体验三种 RBAC 角色）
            </p>
          </div>

          <Form
            layout="vertical"
            initialValues={{ username: 'sec_admin', password: '••••••••••••' }}
            onFinish={handleSubmit}
          >
            <Form.Item
              name="username"
              label="管理员 / 研发账号"
              rules={[{ required: true, message: '请输入账号' }]}
            >
              <Input
                size="large"
                prefix={<UserOutlined style={{ color: '#94a3b8' }} />}
                placeholder="sec_admin / emp_chenhao / guest_auditor"
              />
            </Form.Item>
            <Form.Item
              name="password"
              label="登录密码"
              rules={[{ required: true, message: '请输入密码' }]}
            >
              <Input.Password
                size="large"
                prefix={<LockOutlined style={{ color: '#94a3b8' }} />}
                placeholder="输入控制台密码"
              />
            </Form.Item>
            <Button
              type="primary"
              htmlType="submit"
              size="large"
              block
              loading={loading}
              style={{ height: 44, fontWeight: 600, borderRadius: 9, marginTop: 4 }}
            >
              登录控制台
            </Button>
          </Form>

          <Divider style={{ margin: '22px 0 16px', fontSize: 12, color: '#64748b' }}>
            一键切换角色快速体验
          </Divider>

          <Space direction="vertical" size={10} style={{ width: '100%' }}>
            <Button
              block
              onClick={() => quickLogin('admin')}
              style={{
                height: 40,
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                borderRadius: 8,
              }}
            >
              <span>
                <strong>安全管理员</strong> (sec_admin)
              </span>
              <Tag color="blue" style={{ margin: 0 }}>
                全量读写 · 审批权限
              </Tag>
            </Button>
            <Button
              block
              onClick={() => quickLogin('employee')}
              style={{
                height: 40,
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                borderRadius: 8,
              }}
            >
              <span>
                <strong>普通研发</strong> (emp_chenhao)
              </span>
              <Tag color="cyan" style={{ margin: 0 }}>
                应用联调 · 受限工具
              </Tag>
            </Button>
            <Button
              block
              onClick={() => quickLogin('guest')}
              style={{
                height: 40,
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                borderRadius: 8,
              }}
            >
              <span>
                <strong>外部审计访客</strong> (guest_auditor)
              </span>
              <Tag style={{ margin: 0 }}>只读态势 · 审计校验</Tag>
            </Button>
          </Space>
        </Card>
      </div>
    </div>
  );
};

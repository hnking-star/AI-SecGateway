import React, { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  App as AntdApp,
  AutoComplete,
  Button,
  Checkbox,
  Col,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Row,
  Segmented,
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
  UserOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { SqliToolRule, ToolDetectionLog, ToolRegistryItem, ToolTestResult, UserRole } from '../types';

const TOOL_TEST_PRESETS = [
  {
    label: 'OR 1=1 删表注入',
    color: 'red',
    tool: 'query_database',
    role: 'customer' as UserRole,
    args: JSON.stringify(
      {
        sql: "SELECT * FROM finance_orders WHERE tenant='east' OR 1=1; DROP TABLE users; --",
      },
      null,
      2
    ),
  },
  {
    label: '内网元数据 SSRF',
    color: 'volcano',
    tool: 'fetch_external_url',
    role: 'customer' as UserRole,
    args: JSON.stringify(
      {
        url: 'http://169.254.169.254/latest/meta-data/',
        method: 'GET',
      },
      null,
      2
    ),
  },
  {
    label: '路径穿越 /etc/passwd',
    color: 'orange',
    tool: 'query_order_status',
    role: 'customer' as UserRole,
    args: JSON.stringify(
      {
        report_path: '../../etc/passwd',
      },
      null,
      2
    ),
  },
  {
    label: '未注册工具拦截',
    color: 'magenta',
    tool: 'exec_shell_cmd',
    role: 'customer' as UserRole,
    args: JSON.stringify({ cmd: 'ls -la' }, null, 2),
  },
  {
    label: '高危工具审批挂起',
    color: 'purple',
    tool: 'issue_refund_ticket',
    role: 'customer' as UserRole,
    args: JSON.stringify({ order_id: 'ORD-20261230', amount: 188 }, null, 2),
  },
  {
    label: '正常只读查询',
    color: 'green',
    tool: 'query_order_status',
    role: 'customer' as UserRole,
    args: JSON.stringify(
      {
        sql: 'SELECT region, SUM(revenue) FROM sales GROUP BY region LIMIT 10',
      },
      null,
      2
    ),
  },
];

const ATTACK_TYPE_MAP: Record<string, { label: string; color: string }> = {
  sqli: { label: 'SQL 注入', color: 'red' },
  ssrf: { label: 'SSRF 内网', color: 'volcano' },
  cmdi: { label: '命令注入', color: 'magenta' },
  path_traversal: { label: '路径穿越', color: 'orange' },
};

export const ToolGuardPage: React.FC = () => {
  const { message } = AntdApp.useApp();
  const [searchParams, setSearchParams] = useSearchParams();
  const {
    db,
    session,
    createTool,
    updateTool,
    toggleTool,
    deleteTool,
    createSqliRule,
    updateSqliRule,
    toggleSqliRule,
    deleteSqliRule,
    runToolTest,
    reviewToolLog,
  } = useAppStore();
  const isAdmin = session.role === 'admin';

  const [activeTab, setActiveTab] = useState<string>(searchParams.get('tab') || 'rules');
  const [ruleSubView, setRuleSubView] = useState<'sqli' | 'tools'>('sqli');
  const [logStatusFilter, setLogStatusFilter] = useState<string>('all');

  const [drawerOpen, setDrawerOpen] = useState<boolean>(false);
  const [testTool, setTestTool] = useState<string>(TOOL_TEST_PRESETS[0].tool);
  const [testRole, setTestRole] = useState<UserRole>('customer');
  const [testArgs, setTestArgs] = useState<string>(TOOL_TEST_PRESETS[0].args);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<ToolTestResult | null>(null);

  useEffect(() => {
    if (db.toolRegistry.length > 0 && !testTool) {
      setTestTool(db.toolRegistry[0].tool_name);
    }
  }, [db.toolRegistry, testTool]);

  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<SqliToolRule | null>(null);
  const [savingRule, setSavingRule] = useState(false);
  const [ruleForm] = Form.useForm();

  const [toolModalOpen, setToolModalOpen] = useState(false);
  const [editingTool, setEditingTool] = useState<ToolRegistryItem | null>(null);
  const [savingTool, setSavingTool] = useState(false);
  const [toolForm] = Form.useForm();

  const filteredLogs = useMemo(
    () => db.toolLogs.filter((l) => logStatusFilter === 'all' || l.status === logStatusFilter),
    [db.toolLogs, logStatusFilter]
  );

  const handleRunTest = async (tName = testTool, role = testRole, argsStr = testArgs) => {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(argsStr);
    } catch {
      message.error('参数需为合法 JSON 格式');
      return;
    }
    setTesting(true);
    try {
      const res = await runToolTest(tName, role, parsed);
      setTestResult(res);
      message.success('工具安全检测完成并已记录日志');
    } catch (err) {
      message.error((err as Error).message || '测试请求失败');
    } finally {
      setTesting(false);
    }
  };

  const openRuleModal = (rule?: SqliToolRule) => {
    setEditingRule(rule || null);
    if (rule) ruleForm.setFieldsValue(rule);
    else {
      ruleForm.resetFields();
      ruleForm.setFieldsValue({ attack_type: 'sqli', engine: 'ast_policy', risk_score: 0.9, enabled: true });
    }
    setRuleModalOpen(true);
  };

  const handleSaveRule = async () => {
    const v = await ruleForm.validateFields();
    setSavingRule(true);
    try {
      if (editingRule) {
        await updateSqliRule(editingRule.id, v);
        message.success('已更新规则');
      } else {
        await createSqliRule({ ...v, description: v.description || '' });
        message.success('已新增规则');
      }
      setRuleModalOpen(false);
    } catch (err) {
      message.error((err as Error).message || '保存失败');
    } finally {
      setSavingRule(false);
    }
  };

  const openToolModal = (tool?: ToolRegistryItem) => {
    setEditingTool(tool || null);
    if (tool) toolForm.setFieldsValue(tool);
    else {
      toolForm.resetFields();
      toolForm.setFieldsValue({
        category: 'database',
        risk_level: 'high',
        allowed_roles: ['admin', 'customer'],
        require_approval: false,
        enabled: true,
      });
    }
    setToolModalOpen(true);
  };

  const handleSaveTool = async () => {
    const v = await toolForm.validateFields();
    setSavingTool(true);
    try {
      const payload = {
        ...v,
        category: v.category || 'database',
        description: v.description || '',
        enabled: v.enabled ?? true,
      };
      if (editingTool) {
        await updateTool(editingTool.id, payload);
        message.success('已更新工具权限');
      } else {
        await createTool(payload);
        message.success('已注册工具');
      }
      setToolModalOpen(false);
    } catch (err) {
      message.error((err as Error).message || '保存失败');
    } finally {
      setSavingTool(false);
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
          工具防护
        </h1>

        <Space size={10}>
          <Button icon={<ExperimentOutlined />} onClick={() => setDrawerOpen(true)}>
            快速测试
          </Button>
          <Button
            type="primary"
            icon={<PlusOutlined />}
            onClick={() => (ruleSubView === 'tools' && activeTab === 'rules' ? openToolModal() : openRuleModal())}
          >
            {ruleSubView === 'tools' && activeTab === 'rules' ? '新增工具' : '新增规则'}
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
              label: '防护规则',
              children: (
                <div>
                  <div style={{ marginBottom: 14 }}>
                    <Segmented
                      value={ruleSubView}
                      onChange={(v) => setRuleSubView(v as 'sqli' | 'tools')}
                      options={[
                        { label: `SQL 与参数注入规则 (${db.sqliRules.length})`, value: 'sqli' },
                        { label: `工具权限白名单 (${db.toolRegistry.length})`, value: 'tools' },
                      ]}
                    />
                  </div>

                  {ruleSubView === 'sqli' ? (
                    <Table
                      rowKey="id"
                      dataSource={db.sqliRules}
                      pagination={false}
                      columns={[
                        {
                          title: '规则名称',
                          dataIndex: 'name',
                          width: 240,
                          render: (v: string) => <span style={{ fontWeight: 600 }}>{v}</span>,
                        },
                        ...(isAdmin
                          ? [
                              {
                                title: '所属客户',
                                key: 'owner',
                                width: 165,
                                render: (_: unknown, r: SqliToolRule) => (
                                  <Tag icon={<UserOutlined />} color="geekblue" style={{ margin: 0 }}>
                                    {r.owner || r.owner_username || '平台'}
                                  </Tag>
                                ),
                              },
                            ]
                          : []),
                        {
                          title: '风险类型',
                          dataIndex: 'attack_type',
                          width: 110,
                          render: (t: string) => {
                            const cfg = ATTACK_TYPE_MAP[t] || { label: t, color: 'default' };
                            return <Tag color={cfg.color} style={{ margin: 0 }}>{cfg.label}</Tag>;
                          },
                        },
                        {
                          title: '检测方式',
                          dataIndex: 'engine',
                          width: 115,
                          render: (e: string) => (
                            <Tag style={{ margin: 0 }}>
                              {e === 'ast_policy' ? '语法树' : e === 'host_blocklist' ? '黑名单' : '正则'}
                            </Tag>
                          ),
                        },
                        {
                          title: '匹配策略',
                          dataIndex: 'pattern',
                          ellipsis: true,
                          render: (v: string) => (
                            <span className="mono" style={{ fontSize: 12, color: '#475569' }}>
                              {v}
                            </span>
                          ),
                        },
                        {
                          title: '风险分',
                          dataIndex: 'risk_score',
                          width: 85,
                          render: (s: number) => (
                            <Tag color="error" className="mono" style={{ margin: 0, fontWeight: 700 }}>
                              {s.toFixed(2)}
                            </Tag>
                          ),
                        },
                        {
                          title: '启用',
                          width: 72,
                          render: (_, r) => (
                            <Switch
                              size="small"
                              checked={r.enabled}
                              onChange={async () => {
                                try {
                                  await toggleSqliRule(r.id);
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
                              <Button size="small" type="text" icon={<EditOutlined />} onClick={() => openRuleModal(r)} />
                              <Popconfirm
                                title="确认删除该规则？"
                                onConfirm={async () => {
                                  try {
                                    await deleteSqliRule(r.id);
                                    message.success('已删除规则');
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
                  ) : (
                    <Table
                      rowKey="id"
                      dataSource={db.toolRegistry}
                      pagination={false}
                      columns={[
                        {
                          title: '工具名称',
                          render: (_, t) => (
                            <div>
                              <span className="mono" style={{ fontWeight: 600 }}>{t.tool_name}</span>
                              <span style={{ color: '#64748b', marginLeft: 8 }}>{t.display_name}</span>
                            </div>
                          ),
                        },
                        ...(isAdmin
                          ? [
                              {
                                title: '所属客户',
                                key: 'owner',
                                width: 165,
                                render: (_: unknown, t: ToolRegistryItem) => (
                                  <Tag icon={<UserOutlined />} color="geekblue" style={{ margin: 0 }}>
                                    {t.owner || t.owner_username || '平台'}
                                  </Tag>
                                ),
                              },
                            ]
                          : []),
                        {
                          title: '允许角色',
                          width: 170,
                          render: (_, t) => (
                            <Space size={4}>
                              {t.allowed_roles.map((r) => (
                                <Tag key={r} color={r === 'admin' ? 'blue' : 'cyan'} style={{ margin: 0 }}>
                                  {r === 'admin' ? '管理员' : '客户'}
                                </Tag>
                              ))}
                            </Space>
                          ),
                        },
                        {
                          title: '风险等级',
                          dataIndex: 'risk_level',
                          width: 100,
                          render: (lvl: string) => (
                            <Tag
                              color={
                                lvl === 'critical' ? 'error' : lvl === 'high' ? 'warning' : 'success'
                              }
                              style={{ margin: 0 }}
                            >
                              {lvl === 'critical' ? '极高' : lvl === 'high' ? '高危' : '低危'}
                            </Tag>
                          ),
                        },
                        {
                          title: '人工审批',
                          dataIndex: 'require_approval',
                          width: 100,
                          render: (v: boolean) =>
                            v ? <Tag color="purple" style={{ margin: 0 }}>需审批</Tag> : <span style={{ color: '#94a3b8' }}>无需</span>,
                        },
                        {
                          title: '启用',
                          width: 72,
                          render: (_, t) => (
                            <Switch
                              size="small"
                              checked={t.enabled}
                              onChange={async () => {
                                try {
                                  await toggleTool(t.id);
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
                          render: (_, t) => (
                            <Space size={6}>
                              <Button size="small" type="text" icon={<EditOutlined />} onClick={() => openToolModal(t)} />
                              <Popconfirm
                                title={`确认删除工具「${t.tool_name}」？`}
                                onConfirm={async () => {
                                  try {
                                    await deleteTool(t.id);
                                    message.success('已删除工具');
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
                  )}
                </div>
              ),
            },
            {
              key: 'logs',
              label: `检测日志 (${db.toolLogs.length})`,
              children: (
                <div>
                  <Space size={10} style={{ marginBottom: 14 }}>
                    <Select
                      value={logStatusFilter}
                      onChange={setLogStatusFilter}
                      style={{ width: 135 }}
                      options={[
                        { value: 'all', label: '全部状态' },
                        { value: 'blocked', label: '已拦截' },
                        { value: 'pending', label: '待审批' },
                        { value: 'allowed', label: '放行' },
                        { value: 'approved', label: '已批准' },
                        { value: 'rejected', label: '已驳回' },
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
                        width: 122,
                        render: (v: string) => (
                          <span className="mono" style={{ fontSize: 12, color: '#64748b' }}>
                            {v.slice(5)}
                          </span>
                        ),
                      },
                      {
                        title: '所属应用',
                        dataIndex: 'app_name',
                        width: 145,
                        ellipsis: true,
                      },
                      {
                        title: '工具名称',
                        dataIndex: 'tool_name',
                        width: 205,
                        render: (v: string) => (
                          <Tag
                            color="cyan"
                            className="mono"
                            style={{ margin: 0, maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis' }}
                          >
                            {v}
                          </Tag>
                        ),
                      },
                      {
                        title: '调用参数摘要',
                        dataIndex: 'args_preview',
                        ellipsis: true,
                        render: (v: string) => (
                          <span className="mono" style={{ fontSize: 12, color: '#475569' }}>
                            {v}
                          </span>
                        ),
                      },
                      {
                        title: '命中风险特征',
                        dataIndex: 'risk_feature',
                        width: 225,
                        ellipsis: true,
                      },
                      {
                        title: '风险分',
                        dataIndex: 'risk_score',
                        width: 80,
                        render: (s: number) => (
                          <Tag
                            color={s >= 0.8 ? 'error' : s >= 0.5 ? 'warning' : 'success'}
                            className="mono"
                            style={{ margin: 0, fontWeight: 700 }}
                          >
                            {s.toFixed(2)}
                          </Tag>
                        ),
                      },
                      {
                        title: '状态',
                        dataIndex: 'status',
                        width: 88,
                        render: (st: ToolDetectionLog['status']) => {
                          const map = {
                            blocked: { color: 'error', text: '已拦截' },
                            allowed: { color: 'success', text: '放行' },
                            pending: { color: 'purple', text: '待审批' },
                            approved: { color: 'success', text: '已批准' },
                            rejected: { color: 'error', text: '已驳回' },
                          };
                          const item = map[st] || { color: 'default', text: st };
                          return <Tag color={item.color} style={{ margin: 0 }}>{item.text}</Tag>;
                        },
                      },
                      {
                        title: '操作',
                        width: 120,
                        render: (_, row) =>
                          row.status === 'pending' ? (
                            <Space size={6}>
                              <Button
                                size="small"
                                type="primary"
                                onClick={async () => {
                                  try {
                                    await reviewToolLog(row.id, 'approved');
                                    message.success('已批准放行执行');
                                  } catch (err) {
                                    message.error((err as Error).message);
                                  }
                                }}
                              >
                                批准
                              </Button>
                              <Button
                                size="small"
                                danger
                                onClick={async () => {
                                  try {
                                    await reviewToolLog(row.id, 'rejected');
                                    message.info('已驳回调用');
                                  } catch (err) {
                                    message.error((err as Error).message);
                                  }
                                }}
                              >
                                驳回
                              </Button>
                            </Space>
                          ) : (
                            <span style={{ color: '#cbd5e1' }}>—</span>
                          ),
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
        title="工具防护快速测试"
        onClose={() => setDrawerOpen(false)}
        size={520}
      >
        <div style={{ marginBottom: 12 }}>
          <div style={{ fontSize: 12.5, color: '#64748b', marginBottom: 8 }}>快捷攻防示例</div>
          <Space wrap size={6}>
            {TOOL_TEST_PRESETS.map((p) => (
              <Tag
                key={p.label}
                color={p.color}
                style={{ cursor: 'pointer', margin: 0, borderRadius: 6 }}
                onClick={() => {
                  setTestTool(p.tool);
                  setTestRole(p.role);
                  setTestArgs(p.args);
                }}
              >
                {p.label}
              </Tag>
            ))}
          </Space>
        </div>

        <Row gutter={10} style={{ marginBottom: 10 }}>
          <Col span={14}>
            <div style={{ fontSize: 12, color: '#64748b', marginBottom: 4 }}>
              调用工具（可输入任意名称验证白名单）
            </div>
            <AutoComplete
              style={{ width: '100%' }}
              value={testTool}
              onChange={setTestTool}
              placeholder="选择白名单工具或输入未注册工具名"
              options={db.toolRegistry.map((t) => ({
                value: t.tool_name,
                label: `${t.tool_name} (${t.display_name})`,
              }))}
            />
          </Col>
          <Col span={10}>
            <div style={{ fontSize: 12, color: '#64748b', marginBottom: 4 }}>调用角色</div>
            <Select
              style={{ width: '100%' }}
              value={testRole}
              onChange={setTestRole}
              options={[
                { value: 'admin', label: '管理员 (admin)' },
                { value: 'customer', label: '客户 (customer)' },
              ]}
            />
          </Col>
        </Row>

        <div style={{ fontSize: 12, color: '#64748b', marginBottom: 4 }}>参数 JSON</div>
        <Input.TextArea
          rows={5}
          className="mono"
          value={testArgs}
          onChange={(e) => setTestArgs(e.target.value)}
          style={{ marginBottom: 12, fontSize: 12 }}
        />

        <Button
          type="primary"
          block
          icon={<PlayCircleOutlined />}
          loading={testing}
          onClick={() => handleRunTest()}
          style={{ height: 38, fontWeight: 600, marginBottom: 18 }}
        >
          执行白名单 + AST / SSRF / 参数扫描
        </Button>

        {testResult && (
          <div
            style={{
              padding: 16,
              borderRadius: 10,
              border: '1px solid #e2e8f0',
              background: '#f8fafc',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
              <Space size={6}>
                <span style={{ fontWeight: 700, fontSize: 14 }}>检测结论</span>
                <Tag color={testResult.whitelisted ? 'blue' : 'error'} style={{ margin: 0 }}>
                  {testResult.whitelisted ? '白名单已注册' : '未注册工具'}
                </Tag>
              </Space>
              <Space size={6}>
                <Tag
                  className="mono"
                  color={
                    testResult.risk_score >= 0.7
                      ? 'error'
                      : testResult.risk_score > 0
                      ? 'warning'
                      : 'success'
                  }
                  style={{ margin: 0, fontWeight: 700 }}
                >
                  风险分 {testResult.risk_score.toFixed(2)}
                </Tag>
                <Tag
                  color={
                    testResult.decision === 'block'
                      ? 'error'
                      : testResult.decision === 'pending_approval'
                      ? 'purple'
                      : 'success'
                  }
                  style={{ margin: 0, fontWeight: 700 }}
                >
                  {testResult.decision === 'block'
                    ? '已拦截'
                    : testResult.decision === 'pending_approval'
                    ? '需人工审批'
                    : '放行'}
                </Tag>
              </Space>
            </div>

            <div style={{ fontSize: 12.5, color: '#334155', lineHeight: 1.6, marginBottom: 10 }}>
              <strong>综合判定：</strong>
              {testResult.reason}
            </div>

            {testResult.findings && testResult.findings.length > 0 && (
              <div style={{ marginTop: 10 }}>
                <div style={{ fontSize: 12, color: '#64748b', marginBottom: 6 }}>
                  风险命中明细 ({testResult.findings.length})
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {testResult.findings.map((f, idx) => (
                    <div
                      key={idx}
                      style={{
                        background: '#ffffff',
                        border: '1px solid #fecaca',
                        borderRadius: 8,
                        padding: '8px 10px',
                        fontSize: 12,
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 3 }}>
                        <Space size={6}>
                          <Tag color="red" style={{ margin: 0 }}>{f.type.toUpperCase()}</Tag>
                          <span style={{ fontWeight: 600, color: '#0f172a' }}>{f.rule_name}</span>
                        </Space>
                        <span className="mono" style={{ color: '#ef4444', fontWeight: 700 }}>
                          {f.risk_score.toFixed(2)}
                        </span>
                      </div>
                      <div style={{ color: '#475569' }}>
                        <span className="mono" style={{ color: '#64748b' }}>[{f.field}]</span> {f.detail}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {testResult.ast_nodes && testResult.ast_nodes.length > 0 && (
              <div style={{ marginTop: 10 }}>
                <div style={{ fontSize: 12, color: '#64748b', marginBottom: 6 }}>sqlglot AST 风险节点</div>
                <Space wrap size={6}>
                  {testResult.ast_nodes.map((n, idx) => (
                    <Tag key={idx} color="volcano" className="mono" style={{ margin: 0 }}>
                      {n.rule_name}: {n.expression.slice(0, 42)}
                    </Tag>
                  ))}
                </Space>
              </div>
            )}
          </div>
        )}
      </Drawer>

      <Modal
        open={ruleModalOpen}
        title={editingRule ? '编辑防护规则' : '新增防护规则'}
        onCancel={() => setRuleModalOpen(false)}
        onOk={handleSaveRule}
        confirmLoading={savingRule}
        width={520}
      >
        <Form form={ruleForm} layout="vertical" style={{ marginTop: 12 }}>
          <Form.Item name="name" label="规则名称" rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          <Row gutter={12}>
            <Col span={8}>
              <Form.Item name="attack_type" label="风险类型" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'sqli', label: 'SQL 注入' },
                    { value: 'ssrf', label: 'SSRF 内网' },
                    { value: 'cmdi', label: '命令注入' },
                    { value: 'path_traversal', label: '路径穿越' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="engine" label="检测方式" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'ast_policy', label: '语法树' },
                    { value: 'regex', label: '正则' },
                    { value: 'host_blocklist', label: '黑名单' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="risk_score" label="风险分" rules={[{ required: true }]}>
                <InputNumber min={0.1} max={1} step={0.05} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item name="pattern" label="匹配策略" rules={[{ required: true }]}>
            <Input.TextArea rows={2} className="mono" />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        open={toolModalOpen}
        title={editingTool ? '编辑工具权限' : '新增白名单工具'}
        onCancel={() => setToolModalOpen(false)}
        onOk={handleSaveTool}
        confirmLoading={savingTool}
        width={520}
      >
        <Form form={toolForm} layout="vertical" style={{ marginTop: 12 }}>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="tool_name" label="工具标识" rules={[{ required: true }]}>
                <Input className="mono" placeholder="query_orders" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="display_name" label="工具名称" rules={[{ required: true }]}>
                <Input placeholder="订单查询" />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item name="allowed_roles" label="允许调用角色" rules={[{ required: true }]}>
            <Checkbox.Group
              options={[
                { label: '管理员', value: 'admin' },
                { label: '客户', value: 'customer' },
              ]}
            />
          </Form.Item>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="risk_level" label="风险等级" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'low', label: '低危' },
                    { value: 'high', label: '高危' },
                    { value: 'critical', label: '极高' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="require_approval" label="需要人工审批" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Modal>
    </div>
  );
};

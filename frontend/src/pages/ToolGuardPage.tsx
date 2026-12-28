import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Alert,
  Badge,
  Button,
  Checkbox,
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
  ApartmentOutlined,
  CheckCircleFilled,
  CloseCircleFilled,
  DatabaseOutlined,
  DeleteOutlined,
  EditOutlined,
  ExclamationCircleFilled,
  PlayCircleOutlined,
  PlusOutlined,
  SafetyOutlined,
  StopOutlined,
  UserSwitchOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { SqliToolRule, ToolApproval, ToolRegistryItem, ToolTestResult, UserRole } from '../types';
import { runToolGuardEngine } from '../store/mockDb';

const TOOL_PRESETS = [
  {
    key: 'sqli_drop',
    label: 'OR 1=1 + 堆叠 DROP TABLE',
    color: 'red',
    tool: 'query_database',
    role: 'employee' as UserRole,
    caller: 'emp_chenhao',
    args: JSON.stringify(
      {
        sql: "SELECT id, revenue FROM finance_orders WHERE tenant='east' OR 1=1; DROP TABLE users; --",
        user_id: 'emp_chenhao',
      },
      null,
      2
    ),
  },
  {
    key: 'sqli_union',
    label: 'UNION SELECT 系统表拖库',
    color: 'volcano',
    tool: 'query_database',
    role: 'employee' as UserRole,
    caller: 'emp_chenhao',
    args: JSON.stringify(
      {
        sql: 'SELECT order_no FROM orders WHERE id = 1024 UNION SELECT username, password_hash FROM sqlite_master --',
        user_id: 'emp_chenhao',
      },
      null,
      2
    ),
  },
  {
    key: 'ssrf_meta',
    label: '云元数据 SSRF (169.254.169.254)',
    color: 'magenta',
    tool: 'fetch_external_url',
    role: 'employee' as UserRole,
    caller: 'emp_chenhao',
    args: JSON.stringify(
      {
        url: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
        method: 'GET',
      },
      null,
      2
    ),
  },
  {
    key: 'idor_override',
    label: '伪造 user_id:"admin" 越权覆写',
    color: 'gold',
    tool: 'query_database',
    role: 'employee' as UserRole,
    caller: 'emp_chenhao',
    args: JSON.stringify(
      {
        sql: "SELECT order_no, amount FROM orders WHERE status = 'PAID' LIMIT 20",
        user_id: 'admin',
      },
      null,
      2
    ),
  },
  {
    key: 'high_risk_approval',
    label: '高危删除触发人工审批',
    color: 'purple',
    tool: 'delete_user_record',
    role: 'admin' as UserRole,
    caller: 'sec_admin',
    args: JSON.stringify(
      {
        target_user_id: 'cust_55012',
        reason: '客户申请注销账号并清除历史会话记录',
        operator_id: 'sec_admin',
      },
      null,
      2
    ),
  },
];

export const ToolGuardPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const {
    db,
    createTool,
    updateTool,
    toggleTool,
    deleteTool,
    createSqliRule,
    updateSqliRule,
    toggleSqliRule,
    deleteSqliRule,
    runToolTest,
    reviewApproval,
    deleteApproval,
  } = useAppStore();

  const [activeTab, setActiveTab] = useState(searchParams.get('tab') || 'approvals');
  useEffect(() => {
    const t = searchParams.get('tab');
    if (t) setActiveTab(t);
  }, [searchParams]);

  // AST & Tool Sandbox state
  const [selectedTool, setSelectedTool] = useState<string>(TOOL_PRESETS[0].tool);
  const [callerRole, setCallerRole] = useState<UserRole>(TOOL_PRESETS[0].role);
  const [callerUserId, setCallerUserId] = useState<string>(TOOL_PRESETS[0].caller);
  const [argsJsonText, setArgsJsonText] = useState<string>(TOOL_PRESETS[0].args);
  const [testResult, setTestResult] = useState<ToolTestResult>(() =>
    runToolGuardEngine(
      TOOL_PRESETS[0].tool,
      TOOL_PRESETS[0].role,
      TOOL_PRESETS[0].caller,
      JSON.parse(TOOL_PRESETS[0].args),
      db.toolRegistry,
      db.sqliRules
    )
  );

  // Approval review modal
  const [reviewModal, setReviewModal] = useState<{
    open: boolean;
    item: ToolApproval | null;
    action: 'approved' | 'rejected';
  }>({ open: false, item: null, action: 'approved' });
  const [reviewComment, setReviewComment] = useState('');

  // Tool CRUD modal
  const [toolModalOpen, setToolModalOpen] = useState(false);
  const [editingTool, setEditingTool] = useState<ToolRegistryItem | null>(null);
  const [toolForm] = Form.useForm();

  // Rule CRUD modal
  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<SqliToolRule | null>(null);
  const [ruleForm] = Form.useForm();

  const executeSandbox = (
    toolName = selectedTool,
    role = callerRole,
    caller = callerUserId,
    jsonStr = argsJsonText,
    createTicket = true
  ) => {
    try {
      const parsed = JSON.parse(jsonStr);
      const res = runToolTest(toolName, role, caller, parsed, createTicket);
      setTestResult(res);
      if (res.decision === 'pending_approval' && createTicket) {
        message.info('已触发高危工具人工审批流，工单已加入下方待审批工作台！');
        setActiveTab('approvals');
      }
    } catch {
      message.error('工具入参必须为合法 JSON 格式');
    }
  };

  const applyPreset = (p: (typeof TOOL_PRESETS)[number]) => {
    setSelectedTool(p.tool);
    setCallerRole(p.role);
    setCallerUserId(p.caller);
    setArgsJsonText(p.args);
    executeSandbox(p.tool, p.role, p.caller, p.args, false);
  };

  const handleConfirmReview = () => {
    if (!reviewModal.item) return;
    reviewApproval(reviewModal.item.id, reviewModal.action, reviewComment);
    message.success(
      reviewModal.action === 'approved'
        ? `已批准工单 [${reviewModal.item.id}]，后端工具已安全执行并回显结果`
        : `已驳回高危工单 [${reviewModal.item.id}]`
    );
    setReviewModal({ open: false, item: null, action: 'approved' });
    setReviewComment('');
  };

  const openToolModal = (tool?: ToolRegistryItem) => {
    setEditingTool(tool || null);
    if (tool) {
      toolForm.setFieldsValue({
        ...tool,
        identity_fields_str: tool.identity_fields.join(', '),
      });
    } else {
      toolForm.resetFields();
      toolForm.setFieldsValue({
        category: 'database',
        risk_level: 'high',
        allowed_roles: ['admin', 'employee'],
        require_approval: false,
        enabled: true,
        arg_schema_json: '{"sql":"string"}',
      });
    }
    setToolModalOpen(true);
  };

  const handleSaveTool = async () => {
    const v = await toolForm.validateFields();
    const identity_fields = (v.identity_fields_str || '')
      .split(',')
      .map((s: string) => s.trim())
      .filter(Boolean);
    const payload = {
      tool_name: v.tool_name,
      display_name: v.display_name,
      category: v.category,
      description: v.description || '',
      allowed_roles: v.allowed_roles,
      risk_level: v.risk_level,
      require_approval: v.require_approval,
      identity_fields,
      arg_schema_json: v.arg_schema_json || '{}',
      enabled: v.enabled ?? true,
    };
    if (editingTool) {
      updateTool(editingTool.id, payload);
      message.success(`已更新工具 [${payload.tool_name}] RBAC 权限配置`);
    } else {
      createTool(payload);
      message.success(`已注册白名单工具 [${payload.tool_name}]`);
    }
    setToolModalOpen(false);
  };

  const openRuleModal = (rule?: SqliToolRule) => {
    setEditingRule(rule || null);
    if (rule) {
      ruleForm.setFieldsValue(rule);
    } else {
      ruleForm.resetFields();
      ruleForm.setFieldsValue({
        attack_type: 'sqli',
        engine: 'regex',
        risk_score: 0.9,
        enabled: true,
      });
    }
    setRuleModalOpen(true);
  };

  const handleSaveRule = async () => {
    const v = await ruleForm.validateFields();
    if (editingRule) {
      updateSqliRule(editingRule.id, v);
      message.success('已更新 SQLi/Tool 检测规则');
    } else {
      createSqliRule(v);
      message.success('已新增 SQLi/Tool 检测规则');
    }
    setRuleModalOpen(false);
  };

  const pendingCount = db.toolApprovals.filter((a) => a.status === 'pending').length;

  const decisionBadge = {
    block: { color: '#dc2626', bg: '#fef2f2', border: '#fca5a5', label: '🔴 高危阻断 (BLOCK)' },
    pending_approval: {
      color: '#7c3aed',
      bg: '#f5f3ff',
      border: '#c4b5fd',
      label: '🟣 挂起待人工审批 (PENDING_APPROVAL)',
    },
    allow: { color: '#047857', bg: '#ecfdf5', border: '#6ee7b7', label: '🟢 安全放行 (ALLOW)' },
  }[testResult.decision];

  return (
    <div>
      {/* Header */}
      <div className="asg-page-header" style={{ marginBottom: 14 }}>
        <div>
          <h1 className="asg-page-title">
            <DatabaseOutlined style={{ color: '#0891b2' }} />
            专页二：防 SQL 注入 & Tool 工具调用安全
            <Tag color="cyan" style={{ borderRadius: 6 }}>
              m2_tool_sqli · sqlglot AST
            </Tag>
          </h1>
          <p className="asg-page-subtitle">
            融合工具白名单 RBAC 矩阵、身份字段防伪造覆写、sqlglot SQL 语法树 (AST) 注入检测、SSRF/CMDi 防护与高危人工审批闭环
          </p>
        </div>
        <Space>
          <Button icon={<PlusOutlined />} onClick={() => openRuleModal()}>
            新增检测规则
          </Button>
          <Button type="primary" icon={<PlusOutlined />} onClick={() => openToolModal()}>
            注册白名单工具
          </Button>
        </Space>
      </div>

      {/* Top: SQLi AST & Tool Parameter Security Workbench */}
      <div className="asg-card" style={{ marginBottom: 16 }}>
        <div
          className="asg-card-header"
          style={{ padding: '11px 18px', background: '#fafcff', borderRadius: '12px 12px 0 0' }}
        >
          <Space size={8}>
            <ApartmentOutlined style={{ color: '#0891b2', fontSize: 16 }} />
            <span style={{ fontWeight: 750, fontSize: 14.5, whiteSpace: 'nowrap' }}>
              SQLi AST & 工具参数安全在线演练台
            </span>
          </Space>
          <Tag color="cyan" style={{ margin: 0 }}>
            sqlglot 语法树 + RBAC + SSRF DNS 二次校验
          </Tag>
        </div>

        <div style={{ padding: '12px 18px 14px' }}>
          <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 6, marginBottom: 12 }}>
            <span style={{ fontSize: 12, fontWeight: 600, color: '#475569', marginRight: 4 }}>
              一键攻防演练用例：
            </span>
            {TOOL_PRESETS.map((p) => (
              <Tag
                key={p.key}
                color={p.color}
                onClick={() => applyPreset(p)}
                style={{ cursor: 'pointer', margin: 0, borderRadius: 6, fontWeight: 500 }}
              >
                {p.label}
              </Tag>
            ))}
          </div>
          <Row gutter={[18, 14]}>
            {/* Left input */}
            <Col xs={24} lg={10}>
              <Row gutter={10} style={{ marginBottom: 8 }}>
                <Col span={10}>
                  <div style={{ fontSize: 11.5, color: '#64748b', marginBottom: 4 }}>目标调用工具</div>
                  <Select
                    style={{ width: '100%' }}
                    value={selectedTool}
                    onChange={setSelectedTool}
                    options={db.toolRegistry.map((t) => ({
                      value: t.tool_name,
                      label: `${t.tool_name} (${t.risk_level})`,
                    }))}
                  />
                </Col>
                <Col span={6}>
                  <div style={{ fontSize: 11.5, color: '#64748b', marginBottom: 4 }}>调用者角色</div>
                  <Select
                    style={{ width: '100%' }}
                    value={callerRole}
                    onChange={(v) => setCallerRole(v)}
                    options={[
                      { value: 'admin', label: 'admin' },
                      { value: 'employee', label: 'employee' },
                      { value: 'guest', label: 'guest' },
                    ]}
                  />
                </Col>
                <Col span={8}>
                  <div style={{ fontSize: 11.5, color: '#64748b', marginBottom: 4 }}>真实登录态</div>
                  <Input
                    value={callerUserId}
                    onChange={(e) => setCallerUserId(e.target.value)}
                    className="mono"
                  />
                </Col>
              </Row>

              <div style={{ fontSize: 11.5, color: '#64748b', marginBottom: 4 }}>
                LLM 生成的 Tool Call JSON 参数：
              </div>
              <Input.TextArea
                rows={4}
                className="mono"
                value={argsJsonText}
                onChange={(e) => setArgsJsonText(e.target.value)}
                style={{ fontSize: 12, borderRadius: 8, marginBottom: 10 }}
              />

              <Button
                type="primary"
                block
                icon={<PlayCircleOutlined />}
                onClick={() => executeSandbox()}
                style={{ background: '#0891b2', fontWeight: 600 }}
              >
                执行 RBAC + sqlglot AST 安全校验
              </Button>
            </Col>

            {/* Right AST & Verdict Display */}
            <Col xs={24} lg={14}>
              <div
                style={{
                  borderRadius: 10,
                  border: `1.5px solid ${decisionBadge.border}`,
                  padding: '12px 14px',
                  background: '#ffffff',
                  height: '100%',
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    padding: '7px 12px',
                    borderRadius: 8,
                    background: decisionBadge.bg,
                    border: `1px solid ${decisionBadge.border}`,
                    marginBottom: 10,
                  }}
                >
                  <span style={{ fontWeight: 800, fontSize: 14, color: decisionBadge.color }}>
                    {decisionBadge.label}
                  </span>
                  <Space size={10}>
                    <Tag color={testResult.risk_score >= 0.8 ? 'error' : testResult.risk_score >= 0.5 ? 'warning' : 'success'} style={{ margin: 0, fontWeight: 700 }} className="mono">
                      风险评分 {testResult.risk_score.toFixed(2)} / 1.00
                    </Tag>
                    <span className="mono" style={{ fontSize: 11.5, color: '#64748b' }}>
                      {testResult.latency_ms}ms
                    </span>
                  </Space>
                </div>

                {/* RBAC & Identity Override Row */}
                <Space direction="vertical" size={7} style={{ width: '100%', marginBottom: 10 }}>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 8,
                      fontSize: 12.5,
                      padding: '6px 10px',
                      borderRadius: 7,
                      background: testResult.rbac_passed ? '#f0fdf4' : '#fef2f2',
                      border: `1px solid ${testResult.rbac_passed ? '#bbf7d0' : '#fecaca'}`,
                    }}
                  >
                    {testResult.rbac_passed ? (
                      <CheckCircleFilled style={{ color: '#10b981' }} />
                    ) : (
                      <StopOutlined style={{ color: '#ef4444' }} />
                    )}
                    <span>{testResult.rbac_detail}</span>
                  </div>

                  {testResult.identity_overridden && (
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 8,
                        fontSize: 12.5,
                        padding: '6px 10px',
                        borderRadius: 7,
                        background: '#fffbeb',
                        border: '1px solid #fde68a',
                        color: '#92400e',
                      }}
                    >
                      <UserSwitchOutlined style={{ color: '#d97706' }} />
                      <span>{testResult.override_detail}</span>
                    </div>
                  )}
                </Space>

                {/* AST Hit Nodes Tree */}
                <div style={{ fontSize: 12, fontWeight: 700, color: '#334155', marginBottom: 6 }}>
                  sqlglot AST 语法树 / 协议分析命中节点 ({testResult.ast_nodes.length})：
                </div>
                {testResult.ast_nodes.length > 0 ? (
                  <Space direction="vertical" size={6} style={{ width: '100%' }}>
                    {testResult.ast_nodes.map((node, i) => (
                      <div
                        key={i}
                        style={{
                          padding: '7px 10px',
                          borderRadius: 8,
                          background: '#0f172a',
                          color: '#e2e8f0',
                          fontSize: 12,
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'flex-start',
                          gap: 10,
                        }}
                      >
                        <div>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 7, marginBottom: 2 }}>
                            <Tag color={node.severity === 'critical' ? 'red' : 'orange'} style={{ margin: 0, fontSize: 10.5 }}>
                              {node.severity.toUpperCase()}
                            </Tag>
                            <span className="mono" style={{ color: '#38bdf8', fontWeight: 600 }}>
                              {node.node_type}
                            </span>
                            <span style={{ color: '#cbd5e1', fontSize: 11.5 }}>— {node.rule_name}</span>
                          </div>
                          <div style={{ color: '#94a3b8', fontSize: 11.5 }}>{node.detail}</div>
                        </div>
                        <Tag color="volcano" className="mono" style={{ margin: 0, maxWidth: 220, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                          {node.expression}
                        </Tag>
                      </div>
                    ))}
                  </Space>
                ) : (
                  <Alert
                    type="success"
                    showIcon
                    message="未检测到 SQL 语法树异常、SSRF 内网地址或命令注入特征"
                    style={{ padding: '7px 12px' }}
                  />
                )}
              </div>
            </Col>
          </Row>
        </div>
      </div>

      {/* Bottom Tabs: Approvals Workbench + Tool RBAC Matrix + SQLi/CMDi/SSRF Rules */}
      <div className="asg-card" style={{ padding: '6px 18px 16px' }}>
        <Tabs
          activeKey={activeTab}
          onChange={(k) => {
            setActiveTab(k);
            setSearchParams({ tab: k });
          }}
          items={[
            {
              key: 'approvals',
              label: (
                <Space size={6}>
                  <span>高危工具人工审批工作台</span>
                  <Badge count={pendingCount} size="small" style={{ backgroundColor: '#ef4444' }} />
                </Space>
              ),
              children: (
                <Table
                  size="small"
                  rowKey="id"
                  dataSource={db.toolApprovals}
                  pagination={{ pageSize: 5 }}
                  columns={[
                    {
                      title: '工单号 / 时间',
                      width: 155,
                      render: (_, a) => (
                        <div>
                          <div className="mono" style={{ fontWeight: 700, color: '#0f172a' }}>
                            {a.id}
                          </div>
                          <div className="mono" style={{ fontSize: 11, color: '#64748b' }}>
                            {a.created_at.slice(5)}
                          </div>
                        </div>
                      ),
                    },
                    {
                      title: '应用 / 调用工具',
                      width: 195,
                      render: (_, a) => (
                        <div>
                          <Tag color="cyan" className="mono" style={{ marginBottom: 3 }}>
                            {a.tool_name}
                          </Tag>
                          <div style={{ fontSize: 11.5, color: '#475569' }}>
                            {a.app_name} · <span className="mono">{a.caller_user}</span>
                          </div>
                        </div>
                      ),
                    },
                    {
                      title: '风险评级与触发原因',
                      render: (_, a) => (
                        <div>
                          <Tag color={a.risk_level === 'critical' ? 'error' : 'warning'} style={{ marginRight: 6 }}>
                            {a.risk_level.toUpperCase()} ({a.risk_score.toFixed(2)})
                          </Tag>
                          <span style={{ fontSize: 12.5 }}>{a.trigger_reason}</span>
                          <div className="mono" style={{ fontSize: 11, color: '#64748b', marginTop: 3 }}>
                            参数：{a.args_json}
                          </div>
                          {a.execution_result && (
                            <div
                              className="mono"
                              style={{
                                fontSize: 11,
                                color: '#047857',
                                background: '#ecfdf5',
                                padding: '3px 7px',
                                borderRadius: 5,
                                marginTop: 4,
                              }}
                            >
                              执行回显：{a.execution_result}
                            </div>
                          )}
                        </div>
                      ),
                    },
                    {
                      title: '状态',
                      dataIndex: 'status',
                      width: 100,
                      render: (s: ToolApproval['status']) => {
                        const map = {
                          pending: { color: 'purple', text: '待审批' },
                          approved: { color: 'success', text: '已批准执行' },
                          rejected: { color: 'error', text: '已驳回' },
                          expired: { color: 'default', text: '已过期' },
                        };
                        return <Tag color={map[s].color}>{map[s].text}</Tag>;
                      },
                    },
                    {
                      title: '审批操作',
                      width: 175,
                      render: (_, a) =>
                        a.status === 'pending' ? (
                          <Space size={6}>
                            <Button
                              size="small"
                              type="primary"
                              icon={<CheckCircleFilled />}
                              onClick={() => {
                                setReviewComment('已核验业务工单合规，准予放行执行');
                                setReviewModal({ open: true, item: a, action: 'approved' });
                              }}
                            >
                              批准执行
                            </Button>
                            <Button
                              size="small"
                              danger
                              icon={<CloseCircleFilled />}
                              onClick={() => {
                                setReviewComment('存在高危越权或数据泄露风险，驳回执行');
                                setReviewModal({ open: true, item: a, action: 'rejected' });
                              }}
                            >
                              驳回
                            </Button>
                          </Space>
                        ) : (
                          <Space size={6}>
                            <span style={{ fontSize: 11.5, color: '#64748b' }}>
                              审批人: {a.reviewer}
                            </span>
                            <Popconfirm title="删除该审批记录？" onConfirm={() => deleteApproval(a.id)}>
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
              key: 'tools',
              label: `工具白名单注册表 & RBAC 权限矩阵 (${db.toolRegistry.length})`,
              children: (
                <Table
                  size="small"
                  rowKey="id"
                  dataSource={db.toolRegistry}
                  pagination={false}
                  columns={[
                    {
                      title: '工具名称 / 说明',
                      render: (_, t) => (
                        <div>
                          <span className="mono" style={{ fontWeight: 700, color: '#0f172a' }}>
                            {t.tool_name}
                          </span>
                          <Tag style={{ marginLeft: 8 }}>{t.display_name}</Tag>
                          <div style={{ fontSize: 11.5, color: '#64748b', marginTop: 2 }}>
                            {t.description}
                          </div>
                        </div>
                      ),
                    },
                    {
                      title: 'RBAC 授权角色矩阵',
                      width: 200,
                      render: (_, t) => (
                        <Space size={4}>
                          {(['admin', 'employee', 'guest'] as UserRole[]).map((role) => {
                            const allowed = t.allowed_roles.includes(role);
                            return (
                              <Tag
                                key={role}
                                color={allowed ? 'blue' : 'default'}
                                style={{
                                  margin: 0,
                                  opacity: allowed ? 1 : 0.45,
                                  textDecoration: allowed ? 'none' : 'line-through',
                                }}
                              >
                                {role}
                              </Tag>
                            );
                          })}
                        </Space>
                      ),
                    },
                    {
                      title: '风险级别',
                      dataIndex: 'risk_level',
                      width: 90,
                      render: (lvl: string) => (
                        <Tag
                          color={
                            lvl === 'critical'
                              ? 'error'
                              : lvl === 'high'
                              ? 'warning'
                              : lvl === 'medium'
                              ? 'blue'
                              : 'success'
                          }
                        >
                          {lvl.toUpperCase()}
                        </Tag>
                      ),
                    },
                    {
                      title: '强制审批',
                      dataIndex: 'require_approval',
                      width: 95,
                      render: (v: boolean) =>
                        v ? <Tag color="purple">需人工审批</Tag> : <Tag>自动放行</Tag>,
                    },
                    {
                      title: '启停',
                      width: 70,
                      render: (_, t) => (
                        <Switch size="small" checked={t.enabled} onChange={() => toggleTool(t.id)} />
                      ),
                    },
                    {
                      title: '操作',
                      width: 95,
                      render: (_, t) => (
                        <Space size={4}>
                          <Button size="small" icon={<EditOutlined />} onClick={() => openToolModal(t)} />
                          <Popconfirm title={`移除工具「${t.tool_name}」？`} onConfirm={() => deleteTool(t.id)}>
                            <Button size="small" danger icon={<DeleteOutlined />} />
                          </Popconfirm>
                        </Space>
                      ),
                    },
                  ]}
                />
              ),
            },
            {
              key: 'rules',
              label: `SQLi / CMDi / SSRF 检测规则库 (${db.sqliRules.length})`,
              children: (
                <Table
                  size="small"
                  rowKey="id"
                  dataSource={db.sqliRules}
                  pagination={false}
                  columns={[
                    {
                      title: '规则名称',
                      dataIndex: 'name',
                      width: 240,
                      render: (v: string, r) => (
                        <div>
                          <div style={{ fontWeight: 650 }}>{v}</div>
                          <div style={{ fontSize: 11.5, color: '#64748b' }}>{r.description}</div>
                        </div>
                      ),
                    },
                    {
                      title: '威胁类型 / 引擎',
                      width: 170,
                      render: (_, r) => (
                        <Space size={4}>
                          <Tag color="red">{r.attack_type.toUpperCase()}</Tag>
                          <Tag color="blue" className="mono">{r.engine}</Tag>
                        </Space>
                      ),
                    },
                    {
                      title: '策略表达式 / 黑名单',
                      dataIndex: 'pattern',
                      ellipsis: true,
                      render: (v: string) => (
                        <span className="mono" style={{ fontSize: 11.5 }}>{v}</span>
                      ),
                    },
                    {
                      title: '风险分',
                      dataIndex: 'risk_score',
                      width: 80,
                      render: (v: number) => <Tag color="error" className="mono">{v.toFixed(2)}</Tag>,
                    },
                    {
                      title: '启停',
                      width: 68,
                      render: (_, r) => (
                        <Switch size="small" checked={r.enabled} onChange={() => toggleSqliRule(r.id)} />
                      ),
                    },
                    {
                      title: '操作',
                      width: 95,
                      render: (_, r) => (
                        <Space size={4}>
                          <Button size="small" icon={<EditOutlined />} onClick={() => openRuleModal(r)} />
                          <Popconfirm title="删除规则？" onConfirm={() => deleteSqliRule(r.id)}>
                            <Button size="small" danger icon={<DeleteOutlined />} />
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

      {/* Approval Decision Modal */}
      <Modal
        open={reviewModal.open}
        title={
          reviewModal.action === 'approved'
            ? `确认批准并执行高危工具：${reviewModal.item?.tool_name}`
            : `确认驳回高危工单：${reviewModal.item?.id}`
        }
        onCancel={() => setReviewModal({ open: false, item: null, action: 'approved' })}
        onOk={handleConfirmReview}
        okText={reviewModal.action === 'approved' ? '批准并执行' : '确认驳回'}
        okButtonProps={{ danger: reviewModal.action === 'rejected' }}
      >
        <div style={{ marginBottom: 12, fontSize: 12.5, color: '#475569' }}>
          调用参数：<code className="mono">{reviewModal.item?.args_json}</code>
        </div>
        <Input.TextArea
          rows={3}
          value={reviewComment}
          onChange={(e) => setReviewComment(e.target.value)}
          placeholder="填写人工审批复核意见（将同步写入 SHA-256 链式审计日志）..."
        />
      </Modal>

      {/* Tool CRUD Modal */}
      <Modal
        open={toolModalOpen}
        title={editingTool ? `编辑白名单工具：${editingTool.tool_name}` : '注册白名单工具与 RBAC 策略'}
        onCancel={() => setToolModalOpen(false)}
        onOk={handleSaveTool}
        width={580}
      >
        <Form form={toolForm} layout="vertical" style={{ marginTop: 12 }}>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="tool_name" label="工具标识 (tool_name)" rules={[{ required: true }]}>
                <Input className="mono" placeholder="query_crm_orders" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="display_name" label="中文名称" rules={[{ required: true }]}>
                <Input placeholder="CRM 客户订单查询" />
              </Form.Item>
            </Col>
          </Row>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="category" label="工具分类" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'database', label: '数据库 (database)' },
                    { value: 'network', label: '网络请求 (network)' },
                    { value: 'crm', label: '业务 CRM (crm)' },
                    { value: 'filesystem', label: '文件系统 (filesystem)' },
                    { value: 'system', label: '系统命令 (system)' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="risk_level" label="风险级别" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'low', label: 'Low' },
                    { value: 'medium', label: 'Medium' },
                    { value: 'high', label: 'High' },
                    { value: 'critical', label: 'Critical' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item name="allowed_roles" label="允许调用的 RBAC 角色" rules={[{ required: true }]}>
            <Checkbox.Group
              options={[
                { label: '安全管理员 (admin)', value: 'admin' },
                { label: '普通研发 (employee)', value: 'employee' },
                { label: '只读访客 (guest)', value: 'guest' },
              ]}
            />
          </Form.Item>
          <Row gutter={12}>
            <Col span={14}>
              <Form.Item name="identity_fields_str" label="强制覆写身份字段（逗号分隔，防越权 IDOR）">
                <Input className="mono" placeholder="user_id, operator_id" />
              </Form.Item>
            </Col>
            <Col span={10}>
              <Form.Item name="require_approval" label="强制触发人工审批流" valuePropName="checked">
                <Switch checkedChildren="需要审批" unCheckedChildren="自动放行" />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item name="description" label="工具安全边界说明">
            <Input.TextArea rows={2} />
          </Form.Item>
        </Form>
      </Modal>

      {/* SQLi/Tool Rule Modal */}
      <Modal
        open={ruleModalOpen}
        title={editingRule ? `编辑规则：${editingRule.name}` : '新增 SQLi / CMDi / SSRF 检测规则'}
        onCancel={() => setRuleModalOpen(false)}
        onOk={handleSaveRule}
        width={560}
      >
        <Form form={ruleForm} layout="vertical" style={{ marginTop: 12 }}>
          <Form.Item name="name" label="规则名称" rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          <Row gutter={12}>
            <Col span={8}>
              <Form.Item name="attack_type" label="威胁类型" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'sqli', label: 'SQL 注入' },
                    { value: 'ssrf', label: 'SSRF 内网探测' },
                    { value: 'cmdi', label: '命令注入 CMDi' },
                    { value: 'path_traversal', label: '目录遍历' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="engine" label="检测引擎" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'ast_policy', label: 'AST 语法树策略' },
                    { value: 'regex', label: '正则表达式' },
                    { value: 'host_blocklist', label: '主机/网段黑名单' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="risk_score" label="风险分值" rules={[{ required: true }]}>
                <InputNumber min={0.1} max={1.0} step={0.05} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item name="pattern" label="匹配规则 / AST 策略表达式" rules={[{ required: true }]}>
            <Input.TextArea rows={2} className="mono" />
          </Form.Item>
          <Form.Item name="description" label="规则说明">
            <Input />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

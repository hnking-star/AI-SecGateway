import React, { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Alert,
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
  Tabs,
  Tag,
} from 'antd';
import {
  ApiOutlined,
  BugOutlined,
  CheckCircleFilled,
  CopyOutlined,
  DeleteOutlined,
  EditOutlined,
  ExclamationCircleFilled,
  FileProtectOutlined,
  LinkOutlined,
  LockOutlined,
  PlusOutlined,
  SafetyCertificateOutlined,
  ScanOutlined,
  ToolOutlined,
  UnlockOutlined,
} from '@ant-design/icons';
import { useAppStore } from '../store/AppContext';
import { DlpRule } from '../types';
import { embedZeroWidthWatermark, extractZeroWidthWatermark } from '../utils/crypto';

const INITIAL_CARRIER =
  '2026年第四季度华东大区重点政企客户续费率达 94.6%，核心 AI 安全网关产品线毛利率环比提升 6.2 个百分点，请各业务线严守内部经营数据保密规范。';

export const DlpAuditPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const {
    db,
    chainStatus,
    togglePlugin,
    createDlpRule,
    updateDlpRule,
    toggleDlpRule,
    deleteDlpRule,
    runDlpMask,
    runDlpDecrypt,
    embedWatermark,
    extractAndSaveWatermark,
    deleteWatermarkTask,
    verifyChainNow,
    tamperAuditDemo,
    repairAuditDemo,
  } = useAppStore();

  const [activeTab, setActiveTab] = useState(searchParams.get('tab') || 'watermark');
  useEffect(() => {
    const t = searchParams.get('tab');
    if (t) setActiveTab(t);
  }, [searchParams]);

  // --- Watermark Embed & Extract State (pre-seeded with genuine zero-width watermarked text!) ---
  const initialEmbedded = useMemo(
    () => embedZeroWidthWatermark(INITIAL_CARRIER, 'app_dify_cs01', 'emp_zhangsan_dev', '2026-12-29 01:42:18'),
    []
  );
  const [wmCarrier, setWmCarrier] = useState(INITIAL_CARRIER);
  const [wmAppKey, setWmAppKey] = useState('app_dify_cs01');
  const [wmUser, setWmUser] = useState('emp_zhangsan_dev');
  const [wmOutput, setWmOutput] = useState(initialEmbedded.watermarkedText);
  const [wmMeta, setWmMeta] = useState({
    crc16: initialEmbedded.crc16,
    timestamp: initialEmbedded.timestamp,
    bitLength: initialEmbedded.bitLength,
  });

  const [suspectText, setSuspectText] = useState(initialEmbedded.watermarkedText);
  const [caseName, setCaseName] = useState('疑似微信群外泄财务摘要取证 #2026-1229');
  const [extractedResult, setExtractedResult] = useState(() =>
    extractZeroWidthWatermark(initialEmbedded.watermarkedText)
  );

  // --- DLP Mask & Decrypt State ---
  const [dlpInput, setDlpInput] = useState(
    '客户联系人张三，手机号 13812345678，身份证号 310105199508174321，邮箱 zhangsan@corp.cn，内网测试机 192.168.10.42。'
  );
  const [dlpOutput, setDlpOutput] = useState(
    '客户联系人张三，手机号 {{ENC_PHONE_8F2A1C}}，身份证号 {{ENC_IDCARD_3D9E7B}}，邮箱 zha****.cn，内网测试机 192****.42。'
  );
  const [dlpHits, setDlpHits] = useState<
    { ruleName: string; entityType: string; action: string; original: string; replacement: string }[]
  >([
    {
      ruleName: '中国大陆手机号（可逆 AES-GCM 脱敏）',
      entityType: 'phone',
      action: 'aes_tokenize',
      original: '13812345678',
      replacement: '{{ENC_PHONE_8F2A1C}}',
    },
    {
      ruleName: '18位居民身份证号（可逆 AES-GCM 脱敏）',
      entityType: 'id_card',
      action: 'aes_tokenize',
      original: '310105199508174321',
      replacement: '{{ENC_IDCARD_3D9E7B}}',
    },
  ]);
  const [decryptedOutput, setDecryptedOutput] = useState('');

  // DLP Rule CRUD modal
  const [dlpModalOpen, setDlpModalOpen] = useState(false);
  const [editingDlp, setEditingDlp] = useState<DlpRule | null>(null);
  const [dlpForm] = Form.useForm();

  const handleEmbed = () => {
    const res = embedWatermark(wmCarrier, wmAppKey, wmUser);
    setWmOutput(res.watermarkedText);
    setWmMeta({ crc16: res.crc16, timestamp: res.timestamp, bitLength: res.bitLength });
    setSuspectText(res.watermarkedText);
    setExtractedResult(extractZeroWidthWatermark(res.watermarkedText));
    message.success(`已嵌入 ${res.bitLength} bit 零宽隐形数字水印 (CRC16: ${res.crc16})`);
  };

  const handleExtract = () => {
    const payload = extractZeroWidthWatermark(suspectText);
    setExtractedResult(payload);
    if (!payload) {
      message.warning('未在粘贴文本中检测到零宽字符隐形数字水印');
      return;
    }
    const saved = extractAndSaveWatermark(caseName, suspectText);
    if (saved.found) {
      message.success(
        `溯源成功！定位外泄账号 [${payload.username}] @ ${payload.appKey}（CRC16 校验通过），已归档案件`
      );
    }
  };

  const handleRunDlp = () => {
    const res = runDlpMask(dlpInput);
    setDlpOutput(res.processed);
    setDlpHits(res.hits);
    setDecryptedOutput('');
    if (res.blocked) {
      message.error('检测到高危密钥（AK/SK / API Key），已触发 DLP 入向阻断策略！');
    } else {
      message.success(`DLP 处理完成：命中 ${res.hits.length} 处敏感实体，AES-GCM 密文已存入安全保险库`);
    }
  };

  const handleRunDecrypt = () => {
    const res = runDlpDecrypt(dlpOutput);
    setDecryptedOutput(res.restored);
    message.success(`AES-GCM 可逆解密还原成功：共还原 ${res.restoredCount} 处加密占位符`);
  };

  const openDlpModal = (rule?: DlpRule) => {
    setEditingDlp(rule || null);
    if (rule) dlpForm.setFieldsValue(rule);
    else {
      dlpForm.resetFields();
      dlpForm.setFieldsValue({
        entity_type: 'custom',
        action: 'aes_tokenize',
        direction: 'both',
        mask_template: '{{ENC_CUSTOM_***}}',
        enabled: true,
      });
    }
    setDlpModalOpen(true);
  };

  const handleSaveDlp = async () => {
    const v = await dlpForm.validateFields();
    if (editingDlp) {
      updateDlpRule(editingDlp.id, v);
      message.success('已更新 DLP 敏感数据规则');
    } else {
      createDlpRule(v);
      message.success('已新增 DLP 敏感数据规则');
    }
    setDlpModalOpen(false);
  };

  const sortedChain = useMemo(
    () => [...db.auditLogs].sort((a, b) => a.seq - b.seq).slice(-6),
    [db.auditLogs]
  );

  return (
    <div>
      {/* Header */}
      <div className="asg-page-header" style={{ marginBottom: 14 }}>
        <div>
          <h1 className="asg-page-title">
            <FileProtectOutlined style={{ color: '#7c3aed' }} />
            专页三：插件槽位 · DLP 脱敏 · 隐形水印与链式审计
            <Tag color="purple" style={{ borderRadius: 6 }}>
              m3_dlp_audit · SecurityPlugin Slot
            </Tag>
          </h1>
          <p className="asg-page-subtitle">
            标准热插拔安全插件架构：承载双向 DLP 脱敏与 AES-GCM 可逆还原、零宽隐形数字水印泄密溯源、SHA-256 链式防篡改审计
          </p>
        </div>
        <Space>
          <Button
            icon={<SafetyCertificateOutlined />}
            onClick={() => {
              const r = verifyChainNow();
              if (r.valid) message.success(`全链校验通过：${r.verified_blocks}/${r.total_blocks} 个审计区块 SHA-256 连续完整！`);
              else message.error(`检测到断链！第 #${r.broken_seq} 条日志已被篡改`);
            }}
          >
            立即校验 SHA-256 哈希链
          </Button>
          <Button type="primary" style={{ background: '#7c3aed' }} icon={<PlusOutlined />} onClick={() => openDlpModal()}>
            新增 DLP 规则
          </Button>
        </Space>
      </div>

      {/* Top Pluggable SecurityPlugin Slot Architecture Bar */}
      <div className="asg-card" style={{ padding: '14px 18px', marginBottom: 16 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
          <Space>
            <ApiOutlined style={{ color: '#7c3aed', fontSize: 16 }} />
            <span style={{ fontWeight: 750, fontSize: 14, color: '#0f172a' }}>
              可插拔安全插件槽位管理 (SecurityPlugin Registry)
            </span>
          </Space>
          <Tag
            color={chainStatus.valid ? 'success' : 'error'}
            icon={chainStatus.valid ? <CheckCircleFilled /> : <ExclamationCircleFilled />}
            style={{ margin: 0, fontWeight: 600 }}
          >
            {chainStatus.valid
              ? `SHA-256 审计哈希链完整 (${chainStatus.verified_blocks}/${chainStatus.total_blocks} 区块)`
              : `哈希链告警：第 #${chainStatus.broken_seq} 块篡改断链`}
          </Tag>
        </div>

        <Row gutter={[12, 12]}>
          {db.plugins.map((plg) => (
            <Col xs={24} lg={8} key={plg.code}>
              <div
                style={{
                  padding: '11px 14px',
                  borderRadius: 10,
                  border: plg.enabled ? '1.5px solid #c4b5fd' : '1px dashed #cbd5e1',
                  background: plg.enabled ? 'linear-gradient(135deg, #ffffff 0%, #faf5ff 100%)' : '#f8fafc',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 5 }}>
                  <Space size={6}>
                    <Tag color={plg.enabled ? 'purple' : 'default'} className="mono" style={{ margin: 0 }}>
                      {plg.code} {plg.version}
                    </Tag>
                    {plg.enabled && <Tag color="success" style={{ margin: 0 }}>已挂载</Tag>}
                  </Space>
                  <Switch
                    size="small"
                    checked={plg.enabled}
                    checkedChildren="开"
                    unCheckedChildren="关"
                    onChange={() => {
                      togglePlugin(plg.code);
                      message.info(`插件 [${plg.code}] 已${plg.enabled ? '热卸载' : '热挂载启用'}`);
                    }}
                  />
                </div>
                <div style={{ fontWeight: 700, fontSize: 13, color: '#0f172a' }}>{plg.name}</div>
                <div style={{ fontSize: 11.5, color: '#64748b', marginTop: 3 }}>
                  Hook 挂载点：{plg.hook_points.map((h) => (
                    <code key={h} className="mono" style={{ marginRight: 6, color: '#6d28d9' }}>
                      {h}
                    </code>
                  ))}
                </div>
                <div style={{ fontSize: 11.5, color: plg.enabled ? '#047857' : '#94a3b8', marginTop: 4, fontWeight: 500 }}>
                  {plg.metrics_summary}
                </div>
              </div>
            </Col>
          ))}
        </Row>
      </div>

      {/* Main 3 Functional Tabs */}
      <div className="asg-card" style={{ padding: '6px 18px 18px' }}>
        <Tabs
          activeKey={activeTab}
          onChange={(k) => {
            setActiveTab(k);
            setSearchParams({ tab: k });
          }}
          items={[
            {
              key: 'watermark',
              label: (
                <span>
                  <ScanOutlined style={{ marginRight: 6 }} />
                  1. 零宽隐形数字水印与泄密溯源 ({db.watermarkTasks.length})
                </span>
              ),
              children: (
                <div>
                  <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
                    {/* Left: Embedder */}
                    <Col xs={24} lg={11}>
                      <div
                        style={{
                          padding: 14,
                          borderRadius: 10,
                          border: '1px solid #e2e8f0',
                          background: '#fafcff',
                        }}
                      >
                        <div style={{ fontWeight: 700, fontSize: 13.5, marginBottom: 8, color: '#0f172a' }}>
                          ① 响应流零宽字符隐形水印嵌入器 (\u200B / \u200C / \u200D + CRC16)
                        </div>
                        <Row gutter={8} style={{ marginBottom: 8 }}>
                          <Col span={12}>
                            <Select
                              size="small"
                              style={{ width: '100%' }}
                              value={wmAppKey}
                              onChange={setWmAppKey}
                              options={db.applications.map((a) => ({
                                value: a.app_key,
                                label: `${a.app_key} (${a.name})`,
                              }))}
                            />
                          </Col>
                          <Col span={12}>
                            <Input
                              size="small"
                              addonBefore="账号"
                              value={wmUser}
                              onChange={(e) => setWmUser(e.target.value)}
                            />
                          </Col>
                        </Row>
                        <Input.TextArea
                          rows={3}
                          value={wmCarrier}
                          onChange={(e) => setWmCarrier(e.target.value)}
                          style={{ fontSize: 12.5, marginBottom: 8 }}
                        />
                        <Space style={{ width: '100%', justifyContent: 'space-between' }}>
                          <Button type="primary" size="small" style={{ background: '#7c3aed' }} onClick={handleEmbed}>
                            生成零宽隐形水印文本
                          </Button>
                          <Space size={6}>
                            <Tag color="purple" className="mono" style={{ margin: 0 }}>
                              {wmMeta.bitLength} bits · CRC16:{wmMeta.crc16}
                            </Tag>
                            <Button
                              size="small"
                              icon={<CopyOutlined />}
                              onClick={() => {
                                navigator.clipboard?.writeText(wmOutput);
                                message.success('已复制含不可见零宽水印的文本（肉眼完全无差异）');
                              }}
                            >
                              复制带水印文本
                            </Button>
                          </Space>
                        </Space>
                      </div>
                    </Col>

                    {/* Right: Extractor & Forensics Result */}
                    <Col xs={24} lg={13}>
                      <div
                        style={{
                          padding: 14,
                          borderRadius: 10,
                          border: extractedResult?.crcValid ? '1.5px solid #6ee7b7' : '1px solid #e2e8f0',
                          background: '#ffffff',
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                          <span style={{ fontWeight: 700, fontSize: 13.5, color: '#0f172a' }}>
                            ② 外泄文本一键隐形水印提取与泄密溯源
                          </span>
                          <Input
                            size="small"
                            value={caseName}
                            onChange={(e) => setCaseName(e.target.value)}
                            style={{ width: 240 }}
                            placeholder="溯源案件名称"
                          />
                        </div>
                        <Input.TextArea
                          rows={2}
                          value={suspectText}
                          onChange={(e) => setSuspectText(e.target.value)}
                          placeholder="粘贴疑似外泄的聊天记录、文档或大模型回复文本..."
                          style={{ fontSize: 12.5, marginBottom: 8 }}
                        />

                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                          <Button type="primary" size="small" icon={<ScanOutlined />} onClick={handleExtract}>
                            一键提取零宽水印并归档案件
                          </Button>
                          <span style={{ fontSize: 11.5, color: '#64748b' }}>
                            实测包含不可见字符数：{suspectText.length - suspectText.replace(/[\u200B\u200C\u200D]/g, '').length} 个
                          </span>
                        </div>

                        {extractedResult ? (
                          <div
                            style={{
                              padding: '10px 12px',
                              borderRadius: 9,
                              background: '#ecfdf5',
                              border: '1px solid #a7f3d0',
                              display: 'grid',
                              gridTemplateColumns: 'repeat(4, 1fr)',
                              gap: 8,
                            }}
                          >
                            <div>
                              <div style={{ fontSize: 11, color: '#047857' }}>归属应用标识</div>
                              <div className="mono" style={{ fontWeight: 700, fontSize: 12.5, color: '#065f46' }}>
                                {extractedResult.appKey}
                              </div>
                            </div>
                            <div>
                              <div style={{ fontSize: 11, color: '#047857' }}>定位泄露账号</div>
                              <div className="mono" style={{ fontWeight: 800, fontSize: 13, color: '#dc2626' }}>
                                {extractedResult.username}
                              </div>
                            </div>
                            <div>
                              <div style={{ fontSize: 11, color: '#047857' }}>生成时间戳</div>
                              <div className="mono" style={{ fontWeight: 600, fontSize: 12, color: '#065f46' }}>
                                {extractedResult.timestamp}
                              </div>
                            </div>
                            <div>
                              <div style={{ fontSize: 11, color: '#047857' }}>CRC16 完整性</div>
                              <Tag color="success" icon={<CheckCircleFilled />} style={{ margin: 0, fontWeight: 700 }}>
                                {extractedResult.crc16} 校验通过
                              </Tag>
                            </div>
                          </div>
                        ) : (
                          <Alert type="warning" showIcon message="当前文本未检测到有效零宽隐形水印" />
                        )}
                      </div>
                    </Col>
                  </Row>

                  {/* Watermark Forensics Case CRUD Table */}
                  <Table
                    size="small"
                    rowKey="id"
                    dataSource={db.watermarkTasks}
                    pagination={{ pageSize: 4 }}
                    columns={[
                      {
                        title: '取证案件名称',
                        dataIndex: 'case_name',
                        render: (v: string, r) => (
                          <div>
                            <div style={{ fontWeight: 650 }}>{v}</div>
                            <div style={{ fontSize: 11.5, color: '#64748b' }}>摘要：{r.sample_excerpt}</div>
                          </div>
                        ),
                      },
                      {
                        title: '应用标识',
                        dataIndex: 'app_key',
                        width: 140,
                        render: (v: string) => <Tag color="blue" className="mono">{v}</Tag>,
                      },
                      {
                        title: '溯源泄露账号',
                        dataIndex: 'leaked_user',
                        width: 155,
                        render: (v: string) => (
                          <Tag color="error" className="mono" style={{ fontWeight: 700 }}>
                            {v}
                          </Tag>
                        ),
                      },
                      {
                        title: '嵌入时间',
                        dataIndex: 'embedded_timestamp',
                        width: 155,
                        render: (v: string) => <span className="mono">{v}</span>,
                      },
                      {
                        title: 'CRC16 校验',
                        width: 125,
                        render: (_, r) => (
                          <Tag color={r.crc_valid ? 'success' : 'error'} className="mono">
                            {r.crc16_hex} {r.crc_valid ? '✓ 通过' : '✗ 异常'}
                          </Tag>
                        ),
                      },
                      {
                        title: '操作',
                        width: 70,
                        render: (_, r) => (
                          <Popconfirm title="删除该取证案件？" onConfirm={() => deleteWatermarkTask(r.id)}>
                            <Button size="small" danger icon={<DeleteOutlined />} />
                          </Popconfirm>
                        ),
                      },
                    ]}
                  />
                </div>
              ),
            },
            {
              key: 'audit',
              label: (
                <span>
                  <LinkOutlined style={{ marginRight: 6 }} />
                  2. SHA-256 链式防篡改审计校验台
                </span>
              ),
              children: (
                <div>
                  <div
                    style={{
                      display: 'flex',
                      flexWrap: 'wrap',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: 12,
                      marginBottom: 14,
                    }}
                  >
                    <Space wrap>
                      <Button
                        type="primary"
                        icon={<SafetyCertificateOutlined />}
                        onClick={() => {
                          const r = verifyChainNow();
                          if (r.valid) message.success(`全链 SHA-256 校验通过！共验证 ${r.total_blocks} 个连续区块`);
                          else message.error(`警报：第 #${r.broken_seq} 块哈希不匹配，存在非法篡改！`);
                        }}
                      >
                        一键全链完整性校验
                      </Button>
                      <Button
                        danger
                        icon={<BugOutlined />}
                        onClick={() => {
                          const r = tamperAuditDemo();
                          message.error(`已模拟数据库底层篡改第 #${r.broken_seq} 条日志，触发红色断链定位告警！`);
                        }}
                      >
                        模拟篡改日志（演练防篡改）
                      </Button>
                      <Button
                        icon={<ToolOutlined />}
                        disabled={chainStatus.valid}
                        onClick={() => {
                          repairAuditDemo();
                          message.success('已从不可变存证快照一键修复篡改记录，SHA-256 哈希链恢复 100% 完整！');
                        }}
                      >
                        一键修复断链
                      </Button>
                    </Space>
                    <span className="mono" style={{ fontSize: 12, color: '#64748b' }}>
                      最近核验时间：{chainStatus.checked_at}
                    </span>
                  </div>

                  {chainStatus.valid ? (
                    <Alert
                      type="success"
                      showIcon
                      style={{ marginBottom: 14, borderRadius: 10 }}
                      message={`SHA-256 链式防篡改审计校验通过：全部 ${chainStatus.total_blocks} 个区块前后哈希完全咬合，无任何篡改痕迹`}
                      description="每条审计日志落库时均计算 curr_hash = SHA256(seq | payload | prev_hash)，任何数据库级修改都将立即暴露断链位置。"
                    />
                  ) : (
                    <Alert
                      type="error"
                      showIcon
                      style={{ marginBottom: 14, borderRadius: 10 }}
                      message={`严重安全告警：检测到第 #${chainStatus.broken_seq} 号审计区块 (${chainStatus.broken_log_id}) 哈希断链！`}
                      description={
                        <div className="mono" style={{ fontSize: 12, marginTop: 4 }}>
                          <div>期望计算哈希 (Expected): {chainStatus.expected_hash}</div>
                          <div>库内存储哈希 (Stored)  : {chainStatus.actual_hash}</div>
                        </div>
                      }
                    />
                  )}

                  {/* Visual Hash Chain Blocks */}
                  <div
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'repeat(3, 1fr)',
                      gap: 12,
                    }}
                  >
                    {sortedChain.map((blk) => {
                      const isBroken = !chainStatus.valid && chainStatus.broken_seq === blk.seq;
                      return (
                        <div
                          key={blk.id}
                          className={`asg-chain-block ${isBroken ? 'broken' : 'valid'}`}
                        >
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                            <Tag color={isBroken ? 'error' : 'success'} style={{ margin: 0, fontWeight: 700 }} className="mono">
                              Block #{blk.seq} {isBroken ? '✗ BROKEN' : '✓ VALID'}
                            </Tag>
                            <span className="mono" style={{ fontSize: 11, color: '#64748b' }}>
                              {blk.timestamp.slice(11)}
                            </span>
                          </div>
                          <div
                            style={{
                              fontSize: 12,
                              fontWeight: 600,
                              color: isBroken ? '#dc2626' : '#0f172a',
                              marginBottom: 8,
                              minHeight: 34,
                            }}
                          >
                            {blk.summary}
                          </div>
                          <div className="mono" style={{ fontSize: 10.5, color: '#64748b', lineHeight: 1.55 }}>
                            <div>prev: {blk.prev_hash.slice(0, 22)}...</div>
                            <div style={{ color: isBroken ? '#dc2626' : '#047857', fontWeight: 600 }}>
                              curr: {blk.curr_hash.slice(0, 22)}...
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ),
            },
            {
              key: 'dlp',
              label: (
                <span>
                  <LockOutlined style={{ marginRight: 6 }} />
                  3. DLP 敏感数据脱敏 & AES-GCM 可逆还原 ({db.dlpRules.length})
                </span>
              ),
              children: (
                <div>
                  <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
                    <Col xs={24} lg={12}>
                      <div style={{ padding: 14, borderRadius: 10, border: '1px solid #e2e8f0', background: '#fafcff' }}>
                        <div style={{ fontWeight: 700, fontSize: 13.5, marginBottom: 8 }}>
                          入向请求 DLP 实时脱敏 / AES-GCM 占位符加密测试
                        </div>
                        <Input.TextArea
                          rows={3}
                          value={dlpInput}
                          onChange={(e) => setDlpInput(e.target.value)}
                          style={{ marginBottom: 8, fontSize: 12.5 }}
                        />
                        <Space>
                          <Button type="primary" size="small" icon={<LockOutlined />} onClick={handleRunDlp}>
                            执行 DLP 脱敏 / 加密
                          </Button>
                          <Button
                            size="small"
                            onClick={() =>
                              setDlpInput(
                                '请帮我排查代码中的密钥 sk-proj-99887766554433221100aabbcc 和手机号 13987654321'
                              )
                            }
                          >
                            填入高危 AK/SK 泄露用例
                          </Button>
                        </Space>
                      </div>
                    </Col>
                    <Col xs={24} lg={12}>
                      <div style={{ padding: 14, borderRadius: 10, border: '1px solid #e2e8f0', background: '#ffffff' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                          <span style={{ fontWeight: 700, fontSize: 13.5 }}>
                            脱敏后送往上游文本 & AES-GCM 可逆解密还原
                          </span>
                          <Button size="small" type="primary" ghost icon={<UnlockOutlined />} onClick={handleRunDecrypt}>
                            AES-GCM 解密还原明文
                          </Button>
                        </div>
                        <div
                          className="mono"
                          style={{
                            padding: '8px 10px',
                            borderRadius: 8,
                            background: '#0f172a',
                            color: '#7dd3fc',
                            fontSize: 12,
                            marginBottom: 8,
                          }}
                        >
                          {dlpOutput}
                        </div>
                        {decryptedOutput && (
                          <Alert
                            type="success"
                            showIcon
                            message="用户侧响应可逆还原结果："
                            description={decryptedOutput}
                            style={{ padding: '6px 12px', marginBottom: 6 }}
                          />
                        )}
                        <Space wrap size={5}>
                          {dlpHits.map((h, i) => (
                            <Tag key={i} color={h.action === 'block' ? 'error' : 'purple'} style={{ margin: 0 }}>
                              {h.entityType}: {h.original} → {h.replacement}
                            </Tag>
                          ))}
                        </Space>
                      </div>
                    </Col>
                  </Row>

                  {/* DLP Rules CRUD Table */}
                  <Table
                    size="small"
                    rowKey="id"
                    dataSource={db.dlpRules}
                    pagination={false}
                    columns={[
                      { title: '规则名称', dataIndex: 'name', render: (v: string) => <strong>{v}</strong> },
                      {
                        title: '实体类型',
                        dataIndex: 'entity_type',
                        width: 110,
                        render: (v: string) => <Tag color="blue" className="mono">{v}</Tag>,
                      },
                      {
                        title: '处置动作',
                        dataIndex: 'action',
                        width: 130,
                        render: (a: string) => (
                          <Tag color={a === 'block' ? 'error' : a === 'aes_tokenize' ? 'purple' : 'cyan'}>
                            {a === 'aes_tokenize' ? 'AES-GCM 可逆加密' : a === 'block' ? '直接阻断' : '掩码脱敏'}
                          </Tag>
                        ),
                      },
                      {
                        title: '方向',
                        dataIndex: 'direction',
                        width: 85,
                        render: (d: string) => <Tag>{d}</Tag>,
                      },
                      {
                        title: '正则表达式',
                        dataIndex: 'pattern',
                        ellipsis: true,
                        render: (v: string) => <span className="mono" style={{ fontSize: 11.5 }}>{v}</span>,
                      },
                      {
                        title: '命中',
                        dataIndex: 'hit_count',
                        width: 70,
                        render: (v: number) => <strong className="mono">{v}</strong>,
                      },
                      {
                        title: '启停',
                        width: 68,
                        render: (_, r) => (
                          <Switch size="small" checked={r.enabled} onChange={() => toggleDlpRule(r.id)} />
                        ),
                      },
                      {
                        title: '操作',
                        width: 95,
                        render: (_, r) => (
                          <Space size={4}>
                            <Button size="small" icon={<EditOutlined />} onClick={() => openDlpModal(r)} />
                            <Popconfirm title="删除该 DLP 规则？" onConfirm={() => deleteDlpRule(r.id)}>
                              <Button size="small" danger icon={<DeleteOutlined />} />
                            </Popconfirm>
                          </Space>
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

      {/* DLP Rule Modal */}
      <Modal
        open={dlpModalOpen}
        title={editingDlp ? `编辑 DLP 规则：${editingDlp.name}` : '新增 DLP 敏感数据脱敏规则'}
        onCancel={() => setDlpModalOpen(false)}
        onOk={handleSaveDlp}
        width={560}
      >
        <Form form={dlpForm} layout="vertical" style={{ marginTop: 12 }}>
          <Form.Item name="name" label="规则名称" rules={[{ required: true }]}>
            <Input placeholder="例如：企业客户合同编号脱敏" />
          </Form.Item>
          <Row gutter={12}>
            <Col span={8}>
              <Form.Item name="entity_type" label="实体类别" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'phone', label: '手机号' },
                    { value: 'id_card', label: '身份证号' },
                    { value: 'bank_card', label: '银行卡' },
                    { value: 'api_key', label: '密钥凭证' },
                    { value: 'email', label: '电子邮箱' },
                    { value: 'internal_ip', label: '内网 IP' },
                    { value: 'custom', label: '自定义实体' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="action" label="处置方式" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'aes_tokenize', label: 'AES-GCM 可逆加密' },
                    { value: 'mask', label: '不可逆掩码脱敏' },
                    { value: 'block', label: '直接阻断请求' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="direction" label="生效方向" rules={[{ required: true }]}>
                <Select
                  options={[
                    { value: 'both', label: '双向 (both)' },
                    { value: 'input', label: '入向 (input)' },
                    { value: 'output', label: '出向 (output)' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item name="pattern" label="匹配正则 (RegExp)" rules={[{ required: true }]}>
            <Input className="mono" />
          </Form.Item>
          <Form.Item name="mask_template" label="掩码/占位符模板">
            <Input className="mono" />
          </Form.Item>
          <Form.Item name="enabled" label="启用状态" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

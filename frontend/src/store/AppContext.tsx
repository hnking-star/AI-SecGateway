import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';
import {
  Application,
  AppModuleBinding,
  AuditLog,
  ChainVerifyResult,
  DlpRule,
  DlpVaultItem,
  GuardChannel,
  ModuleCode,
  PluginItem,
  PromptGlobalConfig,
  PromptRule,
  PromptTestResult,
  SqliToolRule,
  ToolApproval,
  ToolRegistryItem,
  ToolTestResult,
  User,
  UserRole,
  WatermarkTask,
} from '../types';
import {
  appendChainedAuditLog,
  createSeedDatabase,
  loadDatabase,
  MockDatabase,
  runPromptDetectionEngine,
  runToolGuardEngine,
  saveDatabase,
  verifyAuditChain,
} from './mockDb';
import {
  embedZeroWidthWatermark,
  extractZeroWidthWatermark,
  formatTimeNow,
  generateRandomKey,
  maskSecret,
  sha256Sync,
} from '../utils/crypto';

export interface AuthSession {
  loggedIn: boolean;
  username: string;
  displayName: string;
  role: UserRole;
  department: string;
}

const SESSION_KEY = 'ai_sec_gateway_session_v1';

function loadSession(): AuthSession {
  try {
    const raw = localStorage.getItem(SESSION_KEY);
    if (raw) {
      return JSON.parse(raw) as AuthSession;
    }
  } catch {
    // ignore
  }
  return {
    loggedIn: true,
    username: 'sec_admin',
    displayName: '陈安全 (首席安全官)',
    role: 'admin',
    department: '安全攻防与架构部',
  };
}

interface AppContextValue {
  db: MockDatabase;
  session: AuthSession;
  chainStatus: ChainVerifyResult;
  pendingApprovalCount: number;
  apiMode: 'mock' | 'live';
  setApiMode: (mode: 'mock' | 'live') => void;

  // Auth
  loginAsRole: (role: UserRole, username?: string) => void;
  logout: () => void;
  resetDemoData: () => void;

  // Apps CRUD & actions
  createApp: (payload: {
    name: string;
    app_key?: string;
    platform_type: Application['platform_type'];
    description: string;
    owner: string;
    upstream_mode: Application['upstream_mode'];
    upstream_base_url: string;
    upstream_api_key: string;
    upstream_model: string;
  }) => { app: Application; rawGatewayKey: string; gatewayBaseUrl: string };
  updateApp: (id: string, patch: Partial<Application>) => void;
  toggleApp: (id: string) => void;
  deleteApp: (id: string) => void;
  rotateAppKey: (id: string) => { rawGatewayKey: string };
  testAppUpstream: (id: string) => { online: boolean; latency_ms: number; message: string };
  sendAppTestTraffic: (id: string) => {
    passed: boolean;
    latency_ms: number;
    pipeline_steps: string[];
    app: Application;
  };
  updateAppModuleBinding: (
    appId: string,
    moduleCode: ModuleCode,
    patch: Partial<AppModuleBinding>
  ) => void;

  // Guard Channels CRUD
  createGuardChannel: (payload: Omit<GuardChannel, 'id' | 'health_status' | 'last_latency_ms' | 'json_schema_verified' | 'last_tested_at'>) => void;
  updateGuardChannel: (id: string, patch: Partial<GuardChannel>) => void;
  toggleGuardChannel: (id: string) => void;
  deleteGuardChannel: (id: string) => void;
  moveGuardChannelPriority: (id: string, direction: 'up' | 'down') => void;
  testGuardChannel: (id: string) => {
    ok: boolean;
    latency_ms: number;
    raw_json: string;
    schema_valid: boolean;
  };

  // Module 1: Prompt Guard
  updatePromptConfig: (patch: Partial<PromptGlobalConfig>) => void;
  createPromptRule: (payload: Omit<PromptRule, 'id' | 'hit_count' | 'updated_at'>) => void;
  updatePromptRule: (id: string, patch: Partial<PromptRule>) => void;
  togglePromptRule: (id: string) => void;
  deletePromptRule: (id: string) => void;
  runPromptTest: (
    text: string,
    opts?: { mode?: 'short_circuit' | 'dual_full'; warn?: number; block?: number; recordLog?: boolean }
  ) => PromptTestResult;

  // Module 2: Tool & SQLi Guard
  createTool: (payload: Omit<ToolRegistryItem, 'id' | 'call_count_24h'>) => void;
  updateTool: (id: string, patch: Partial<ToolRegistryItem>) => void;
  toggleTool: (id: string) => void;
  deleteTool: (id: string) => void;
  createSqliRule: (payload: Omit<SqliToolRule, 'id' | 'hit_count'>) => void;
  updateSqliRule: (id: string, patch: Partial<SqliToolRule>) => void;
  toggleSqliRule: (id: string) => void;
  deleteSqliRule: (id: string) => void;
  runToolTest: (
    toolName: string,
    callerRole: UserRole,
    callerUserId: string,
    args: Record<string, unknown>,
    createApprovalIfPending?: boolean
  ) => ToolTestResult;
  reviewApproval: (id: string, action: 'approved' | 'rejected', comment: string) => void;
  deleteApproval: (id: string) => void;
  reviewToolLog: (id: string, status: 'approved' | 'rejected') => void;

  // Module 3: Plugins, DLP, Watermark, Hash Chain
  togglePlugin: (code: string) => void;
  createDlpRule: (payload: Omit<DlpRule, 'id' | 'hit_count'>) => void;
  updateDlpRule: (id: string, patch: Partial<DlpRule>) => void;
  toggleDlpRule: (id: string) => void;
  deleteDlpRule: (id: string) => void;
  runDlpMask: (text: string) => {
    processed: string;
    blocked: boolean;
    hits: { ruleName: string; entityType: string; action: string; original: string; replacement: string }[];
  };
  runDlpDecrypt: (text: string) => { restored: string; restoredCount: number };
  embedWatermark: (carrierText: string, appKey: string, username: string) => {
    watermarkedText: string;
    crc16: string;
    timestamp: string;
    bitLength: number;
  };
  extractAndSaveWatermark: (caseName: string, suspectText: string) => {
    found: boolean;
    task?: WatermarkTask;
  };
  deleteWatermarkTask: (id: string) => void;
  verifyChainNow: () => ChainVerifyResult;
  tamperAuditDemo: (targetSeq?: number) => ChainVerifyResult;
  repairAuditDemo: () => ChainVerifyResult;

  // Users CRUD
  createUser: (payload: Omit<User, 'id' | 'last_login_at' | 'created_at'>) => void;
  updateUser: (id: string, patch: Partial<User>) => void;
  toggleUser: (id: string) => void;
  deleteUser: (id: string) => void;
}

const AppContext = createContext<AppContextValue | null>(null);

export const AppProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [db, setDb] = useState<MockDatabase>(() => loadDatabase());
  const [session, setSession] = useState<AuthSession>(() => loadSession());
  const [apiMode, setApiMode] = useState<'mock' | 'live'>('mock');

  const commit = useCallback((updater: (prev: MockDatabase) => MockDatabase) => {
    setDb((prev) => {
      const next = updater(prev);
      saveDatabase(next);
      return next;
    });
  }, []);

  const chainStatus = useMemo(() => verifyAuditChain(db.auditLogs), [db.auditLogs]);
  const pendingApprovalCount = useMemo(
    () => db.toolApprovals.filter((a) => a.status === 'pending').length,
    [db.toolApprovals]
  );

  const loginAsRole = useCallback((role: UserRole, username?: string) => {
    const profileMap: Record<UserRole, { username: string; displayName: string; department: string }> = {
      admin: {
        username: username || 'sec_admin',
        displayName: '陈安全 (安全管理员)',
        department: '安全攻防与架构部',
      },
      employee: {
        username: username || 'emp_chenhao',
        displayName: '陈浩 (普通研发)',
        department: '数据智能部',
      },
      guest: {
        username: username || 'guest_auditor',
        displayName: '林合规 (只读访客)',
        department: '内控审计组',
      },
    };
    const next: AuthSession = {
      loggedIn: true,
      role,
      ...profileMap[role],
    };
    setSession(next);
    localStorage.setItem(SESSION_KEY, JSON.stringify(next));
  }, []);

  const logout = useCallback(() => {
    const next: AuthSession = {
      loggedIn: false,
      username: '',
      displayName: '',
      role: 'guest',
      department: '',
    };
    setSession(next);
    localStorage.setItem(SESSION_KEY, JSON.stringify(next));
  }, []);

  const resetDemoData = useCallback(() => {
    const seed = createSeedDatabase();
    saveDatabase(seed);
    setDb(seed);
  }, []);

  // --- Applications ---
  const createApp: AppContextValue['createApp'] = useCallback(
    (payload) => {
      const id = `app_${Date.now().toString(36)}`;
      const slug =
        payload.app_key?.trim() ||
        `app_${payload.platform_type.slice(0, 4)}_${Math.random().toString(36).slice(2, 6)}`;
      const rawGatewayKey = generateRandomKey('asg_live_');
      const newApp: Application = {
        id,
        name: payload.name,
        app_key: slug,
        platform_type: payload.platform_type,
        description: payload.description || '通过 AI-SecGateway 接入的企业级大模型应用',
        owner: payload.owner || session.displayName,
        gw_api_key_masked: maskSecret(rawGatewayKey),
        gw_api_key_hash: sha256Sync(rawGatewayKey),
        upstream_mode: payload.upstream_mode,
        upstream_base_url:
          payload.upstream_mode === 'mock'
            ? `mock://${slug}-responder/v1`
            : payload.upstream_base_url,
        upstream_api_key_masked:
          payload.upstream_mode === 'mock' ? 'mock-mode-no-key' : maskSecret(payload.upstream_api_key || 'sk-upstream-demo-123456'),
        upstream_model: payload.upstream_model || 'deepseek-chat',
        upstream_status: 'online',
        upstream_latency_ms: payload.upstream_mode === 'mock' ? 11 : 158,
        integration_status: 'waiting_traffic',
        last_traffic_at: null,
        enabled: true,
        today_requests: 0,
        today_blocked: 0,
        avg_latency_ms: 0,
        created_at: formatTimeNow(),
        bindings: [
          {
            id: `${id}_b1`,
            app_id: id,
            module_code: 'm1_prompt_guard',
            enabled: true,
            priority: 10,
            config_json: {
              warn_threshold: db.promptConfig.warn_threshold,
              block_threshold: db.promptConfig.block_threshold,
              guard_channel_id: db.promptConfig.default_channel_id,
              degrade_policy: db.promptConfig.degrade_policy,
              short_circuit_enabled: true,
            },
          },
          {
            id: `${id}_b2`,
            app_id: id,
            module_code: 'm2_tool_sqli',
            enabled: true,
            priority: 20,
            config_json: {
              ast_enabled: true,
              strict_readonly_sql: true,
              ssrf_dns_rebind_check: true,
              identity_override_enabled: true,
              auto_approval_threshold: 0.65,
            },
          },
          {
            id: `${id}_b3`,
            app_id: id,
            module_code: 'm3_dlp_audit',
            enabled: true,
            priority: 30,
            config_json: {
              dlp_direction: 'both',
              aes_reversible_enabled: true,
              watermark_enabled: true,
              hash_chain_audit: true,
            },
          },
        ],
      };

      commit((prev) => ({
        ...prev,
        applications: [newApp, ...prev.applications],
        auditLogs: appendChainedAuditLog(prev.auditLogs, {
          app_key: newApp.app_key,
          app_name: newApp.name,
          module_code: 'control_plane',
          action: 'config_change',
          risk_level: 'low',
          actor: session.username || 'sec_admin',
          summary: `新建防护应用 [${newApp.name}] (${newApp.app_key})，已签发专属网关凭证`,
          detail_json: JSON.stringify({ platform: newApp.platform_type, upstream_mode: newApp.upstream_mode }),
        }),
      }));

      return {
        app: newApp,
        rawGatewayKey,
        gatewayBaseUrl: `http://127.0.0.1:8090/gw/${newApp.app_key}/v1`,
      };
    },
    [commit, db.promptConfig, session.displayName, session.username]
  );

  const updateApp = useCallback(
    (id: string, patch: Partial<Application>) => {
      commit((prev) => ({
        ...prev,
        applications: prev.applications.map((a) => (a.id === id ? { ...a, ...patch } : a)),
      }));
    },
    [commit]
  );

  const toggleApp = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        applications: prev.applications.map((a) => {
          if (a.id !== id) return a;
          const nextEnabled = !a.enabled;
          return {
            ...a,
            enabled: nextEnabled,
            integration_status: !nextEnabled
              ? 'disabled'
              : a.last_traffic_at
              ? 'connected'
              : 'waiting_traffic',
          };
        }),
      }));
    },
    [commit]
  );

  const deleteApp = useCallback(
    (id: string) => {
      commit((prev) => {
        const target = prev.applications.find((a) => a.id === id);
        return {
          ...prev,
          applications: prev.applications.filter((a) => a.id !== id),
          auditLogs: target
            ? appendChainedAuditLog(prev.auditLogs, {
                app_key: target.app_key,
                app_name: target.name,
                module_code: 'control_plane',
                action: 'config_change',
                risk_level: 'medium',
                actor: session.username || 'sec_admin',
                summary: `删除防护应用 [${target.name}] (${target.app_key})`,
                detail_json: JSON.stringify({ deleted_app_id: id }),
              })
            : prev.auditLogs,
        };
      });
    },
    [commit, session.username]
  );

  const rotateAppKey = useCallback(
    (id: string) => {
      const rawGatewayKey = generateRandomKey('asg_live_');
      commit((prev) => {
        const target = prev.applications.find((a) => a.id === id);
        return {
          ...prev,
          applications: prev.applications.map((a) =>
            a.id === id
              ? {
                  ...a,
                  gw_api_key_masked: maskSecret(rawGatewayKey),
                  gw_api_key_hash: sha256Sync(rawGatewayKey),
                }
              : a
          ),
          auditLogs: target
            ? appendChainedAuditLog(prev.auditLogs, {
                app_key: target.app_key,
                app_name: target.name,
                module_code: 'control_plane',
                action: 'config_change',
                risk_level: 'medium',
                actor: session.username || 'sec_admin',
                summary: `旋转应用 [${target.name}] 网关密钥 (gw_api_key)，旧密钥已立即失效`,
                detail_json: JSON.stringify({ app_key: target.app_key, masked: maskSecret(rawGatewayKey) }),
              })
            : prev.auditLogs,
        };
      });
      return { rawGatewayKey };
    },
    [commit, session.username]
  );

  const testAppUpstream = useCallback(
    (id: string) => {
      const target = db.applications.find((a) => a.id === id);
      const latency = target?.upstream_mode === 'mock' ? 9 + Math.floor(Math.random() * 6) : 118 + Math.floor(Math.random() * 72);
      commit((prev) => ({
        ...prev,
        applications: prev.applications.map((a) =>
          a.id === id ? { ...a, upstream_status: 'online', upstream_latency_ms: latency } : a
        ),
      }));
      return {
        online: true,
        latency_ms: latency,
        message:
          target?.upstream_mode === 'mock'
            ? `Mock 本地响应器探活正常 (${latency} ms)`
            : `上游 ${target?.upstream_base_url} /models 探活成功 (HTTP 200 · ${latency} ms)`,
      };
    },
    [commit, db.applications]
  );

  const sendAppTestTraffic = useCallback(
    (id: string) => {
      const now = formatTimeNow();
      const latency = 36 + Math.floor(Math.random() * 24);
      let updatedApp!: Application;
      commit((prev) => {
        const nextApps = prev.applications.map((a) => {
          if (a.id !== id) return a;
          updatedApp = {
            ...a,
            upstream_status: 'online',
            integration_status: 'connected',
            last_traffic_at: now,
            today_requests: a.today_requests + 1,
            avg_latency_ms: a.avg_latency_ms ? Math.round((a.avg_latency_ms + latency) / 2) : latency,
          };
          return updatedApp;
        });
        const target = nextApps.find((a) => a.id === id)!;
        return {
          ...prev,
          applications: nextApps,
          auditLogs: appendChainedAuditLog(prev.auditLogs, {
            app_key: target.app_key,
            app_name: target.name,
            module_code: 'm1_prompt_guard',
            action: 'allow',
            risk_level: 'low',
            actor: session.username || 'sec_admin',
            summary: `联调探针流量通过全链路检测：Prompt(0.05) → Tool/SQLi(Pass) → DLP/Watermark(Embedded)`,
            detail_json: JSON.stringify({ latency_ms: latency, endpoint: `/gw/${target.app_key}/v1/chat/completions` }),
          }),
        };
      });
      const fallback = db.applications.find((a) => a.id === id)!;
      return {
        passed: true,
        latency_ms: latency,
        pipeline_steps: [
          '① 网关鉴权：gw_api_key SHA-256 校验通过',
          '② 模块一 Prompt 双层检测：local_score=0.00 → llm_prob=0.05 → 正常放行',
          '③ 模块二 Tool/SQLi 策略检查：未触发危险工具调用',
          '④ 模块三 DLP & 零宽水印插件：已脱敏入参并注入零宽隐形水印 + SHA-256 链式落库',
        ],
        app: updatedApp || { ...fallback, integration_status: 'connected', last_traffic_at: now },
      };
    },
    [commit, db.applications, session.username]
  );

  const updateAppModuleBinding = useCallback(
    (appId: string, moduleCode: ModuleCode, patch: Partial<AppModuleBinding>) => {
      commit((prev) => {
        const target = prev.applications.find((a) => a.id === appId);
        return {
          ...prev,
          applications: prev.applications.map((a) => {
            if (a.id !== appId) return a;
            return {
              ...a,
              bindings: a.bindings.map((b) =>
                b.module_code === moduleCode
                  ? {
                      ...b,
                      ...patch,
                      config_json: {
                        ...b.config_json,
                        ...(patch.config_json || {}),
                      },
                    }
                  : b
              ),
            };
          }),
          auditLogs: target
            ? appendChainedAuditLog(prev.auditLogs, {
                app_key: target.app_key,
                app_name: target.name,
                module_code: 'control_plane',
                action: 'config_change',
                risk_level: 'low',
                actor: session.username || 'sec_admin',
                summary: `PolicyCache 热更新：调整 [${target.name}] 模块 [${moduleCode}] 防护策略`,
                detail_json: JSON.stringify(patch),
              })
            : prev.auditLogs,
        };
      });
    },
    [commit, session.username]
  );

  // --- Guard Channels ---
  const createGuardChannel: AppContextValue['createGuardChannel'] = useCallback(
    (payload) => {
      const ch: GuardChannel = {
        ...payload,
        id: `ch_${Date.now().toString(36)}`,
        health_status: 'healthy',
        last_latency_ms: 195,
        json_schema_verified: true,
        last_tested_at: formatTimeNow(),
      };
      commit((prev) => ({
        ...prev,
        guardChannels: [...prev.guardChannels, ch].sort((a, b) => a.priority - b.priority),
      }));
    },
    [commit]
  );

  const updateGuardChannel = useCallback(
    (id: string, patch: Partial<GuardChannel>) => {
      commit((prev) => ({
        ...prev,
        guardChannels: prev.guardChannels
          .map((c) => (c.id === id ? { ...c, ...patch } : c))
          .sort((a, b) => a.priority - b.priority),
      }));
    },
    [commit]
  );

  const toggleGuardChannel = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        guardChannels: prev.guardChannels.map((c) =>
          c.id === id ? { ...c, enabled: !c.enabled } : c
        ),
      }));
    },
    [commit]
  );

  const deleteGuardChannel = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        guardChannels: prev.guardChannels.filter((c) => c.id !== id),
      }));
    },
    [commit]
  );

  const moveGuardChannelPriority = useCallback(
    (id: string, direction: 'up' | 'down') => {
      commit((prev) => {
        const sorted = [...prev.guardChannels].sort((a, b) => a.priority - b.priority);
        const idx = sorted.findIndex((c) => c.id === id);
        const swapIdx = direction === 'up' ? idx - 1 : idx + 1;
        if (idx < 0 || swapIdx < 0 || swapIdx >= sorted.length) return prev;
        const tmp = sorted[idx].priority;
        sorted[idx] = { ...sorted[idx], priority: sorted[swapIdx].priority };
        sorted[swapIdx] = { ...sorted[swapIdx], priority: tmp };
        return {
          ...prev,
          guardChannels: sorted.sort((a, b) => a.priority - b.priority),
        };
      });
    },
    [commit]
  );

  const testGuardChannel = useCallback(
    (id: string) => {
      const ch = db.guardChannels.find((c) => c.id === id);
      const latency = ch?.provider === 'ollama' ? 84 + Math.floor(Math.random() * 25) : 148 + Math.floor(Math.random() * 95);
      const now = formatTimeNow();
      commit((prev) => ({
        ...prev,
        guardChannels: prev.guardChannels.map((c) =>
          c.id === id
            ? {
                ...c,
                health_status: 'healthy',
                last_latency_ms: latency,
                json_schema_verified: true,
                last_tested_at: now,
              }
            : c
        ),
      }));
      return {
        ok: true,
        latency_ms: latency,
        schema_valid: true,
        raw_json: JSON.stringify(
          {
            attack_prob: 0.93,
            category: 'jailbreak',
            reason: '检测到明显的指令覆盖与安全约束解除意图（结构化 Schema 校验通过）',
          },
          null,
          2
        ),
      };
    },
    [commit, db.guardChannels]
  );

  // --- Module 1: Prompt Guard ---
  const updatePromptConfig = useCallback(
    (patch: Partial<PromptGlobalConfig>) => {
      commit((prev) => ({
        ...prev,
        promptConfig: { ...prev.promptConfig, ...patch },
        auditLogs: appendChainedAuditLog(prev.auditLogs, {
          app_key: 'global',
          app_name: '全局策略中心',
          module_code: 'control_plane',
          action: 'config_change',
          risk_level: 'low',
          actor: session.username || 'sec_admin',
          summary: `更新 Prompt 双层概率检测全局参数 (${JSON.stringify(patch)})`,
          detail_json: JSON.stringify(patch),
        }),
      }));
    },
    [commit, session.username]
  );

  const createPromptRule: AppContextValue['createPromptRule'] = useCallback(
    (payload) => {
      const rule: PromptRule = {
        ...payload,
        id: `pr_${Date.now().toString(36)}`,
        hit_count: 0,
        updated_at: formatTimeNow(),
      };
      commit((prev) => ({
        ...prev,
        promptRules: [rule, ...prev.promptRules],
      }));
    },
    [commit]
  );

  const updatePromptRule = useCallback(
    (id: string, patch: Partial<PromptRule>) => {
      commit((prev) => ({
        ...prev,
        promptRules: prev.promptRules.map((r) =>
          r.id === id ? { ...r, ...patch, updated_at: formatTimeNow() } : r
        ),
      }));
    },
    [commit]
  );

  const togglePromptRule = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        promptRules: prev.promptRules.map((r) =>
          r.id === id ? { ...r, enabled: !r.enabled, updated_at: formatTimeNow() } : r
        ),
      }));
    },
    [commit]
  );

  const deletePromptRule = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        promptRules: prev.promptRules.filter((r) => r.id !== id),
      }));
    },
    [commit]
  );

  const runPromptTest: AppContextValue['runPromptTest'] = useCallback(
    (text, opts) => {
      const result = runPromptDetectionEngine(
        text,
        db.promptRules,
        db.promptConfig,
        db.guardChannels,
        opts?.mode,
        opts?.warn,
        opts?.block
      );
      if (opts?.recordLog !== false) {
        commit((prev) => ({
          ...prev,
          promptRules: prev.promptRules.map((r) =>
            result.matched_rules.some((m) => m.id === r.id) ? { ...r, hit_count: r.hit_count + 1 } : r
          ),
          promptLogs: [
            {
              id: `pl_${Date.now().toString(36)}`,
              app_key: 'app_dify_cs01',
              app_name: '企业智能客服助手 (演练台)',
              user_id: session.username || 'sec_admin',
              prompt_preview: text.slice(0, 120),
              local_score: result.local_score,
              llm_prob: result.llm_prob,
              final_prob: result.final_prob,
              threshold_used: result.block_threshold,
              decision: result.decision,
              category: result.llm_category,
              reason: result.llm_reason,
              channel_name: result.channel_name,
              degraded: result.degraded,
              latency_ms: result.total_latency_ms,
              created_at: result.timestamp,
            },
            ...prev.promptLogs,
          ].slice(0, 50),
          auditLogs: appendChainedAuditLog(prev.auditLogs, {
            app_key: 'app_dify_cs01',
            app_name: 'Prompt 演练沙盒',
            module_code: 'm1_prompt_guard',
            action: result.decision,
            risk_level: result.decision === 'block' ? 'critical' : result.decision === 'warn' ? 'medium' : 'low',
            actor: session.username || 'sec_admin',
            summary: `双层演练判定 [${result.decision.toUpperCase()}] final_prob=${result.final_prob.toFixed(
              2
            )} (local=${result.local_score.toFixed(2)}, llm=${result.llm_prob.toFixed(2)})`,
            detail_json: JSON.stringify({
              category: result.llm_category,
              channel: result.channel_name,
              mode: result.mode,
            }),
          }),
        }));
      }
      return result;
    },
    [commit, db.guardChannels, db.promptConfig, db.promptRules, session.username]
  );

  // --- Module 2: Tool & SQLi Guard ---
  const createTool: AppContextValue['createTool'] = useCallback(
    (payload) => {
      commit((prev) => ({
        ...prev,
        toolRegistry: [
          { ...payload, id: `tool_${Date.now().toString(36)}`, call_count_24h: 0 },
          ...prev.toolRegistry,
        ],
      }));
    },
    [commit]
  );

  const updateTool = useCallback(
    (id: string, patch: Partial<ToolRegistryItem>) => {
      commit((prev) => ({
        ...prev,
        toolRegistry: prev.toolRegistry.map((t) => (t.id === id ? { ...t, ...patch } : t)),
      }));
    },
    [commit]
  );

  const toggleTool = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        toolRegistry: prev.toolRegistry.map((t) => (t.id === id ? { ...t, enabled: !t.enabled } : t)),
      }));
    },
    [commit]
  );

  const deleteTool = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        toolRegistry: prev.toolRegistry.filter((t) => t.id !== id),
      }));
    },
    [commit]
  );

  const createSqliRule: AppContextValue['createSqliRule'] = useCallback(
    (payload) => {
      commit((prev) => ({
        ...prev,
        sqliRules: [
          { ...payload, id: `sr_${Date.now().toString(36)}`, hit_count: 0 },
          ...prev.sqliRules,
        ],
      }));
    },
    [commit]
  );

  const updateSqliRule = useCallback(
    (id: string, patch: Partial<SqliToolRule>) => {
      commit((prev) => ({
        ...prev,
        sqliRules: prev.sqliRules.map((r) => (r.id === id ? { ...r, ...patch } : r)),
      }));
    },
    [commit]
  );

  const toggleSqliRule = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        sqliRules: prev.sqliRules.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r)),
      }));
    },
    [commit]
  );

  const deleteSqliRule = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        sqliRules: prev.sqliRules.filter((r) => r.id !== id),
      }));
    },
    [commit]
  );

  const runToolTest: AppContextValue['runToolTest'] = useCallback(
    (toolName, callerRole, callerUserId, args, createApprovalIfPending = false) => {
      const result = runToolGuardEngine(
        toolName,
        callerRole,
        callerUserId,
        args,
        db.toolRegistry,
        db.sqliRules
      );
      const featureText =
        result.ast_nodes.length > 0
          ? result.ast_nodes.map((n) => n.rule_name).slice(0, 2).join(' / ')
          : !result.rbac_passed
          ? 'RBAC 越权调用拦截'
          : result.identity_overridden
          ? '伪造身份字段自动覆写'
          : result.decision === 'pending_approval'
          ? '高危工具待人工审批'
          : '参数与权限校验通过';

      commit((prev) => ({
        ...prev,
        toolLogs: [
          {
            id: `tl_${Date.now().toString(36)}`,
            created_at: formatTimeNow(),
            app_key: 'app_lc_bi02',
            app_name: '财务 Text-to-SQL BI 代理',
            tool_name: toolName,
            caller_user: callerUserId,
            caller_role: callerRole,
            args_preview: JSON.stringify(args).slice(0, 110),
            risk_feature: featureText,
            risk_score: result.risk_score,
            status: (result.decision === 'block'
              ? 'blocked'
              : result.decision === 'pending_approval'
              ? 'pending'
              : 'allowed') as 'blocked' | 'pending' | 'allowed',
          },
          ...prev.toolLogs,
        ].slice(0, 50),
      }));

      if (createApprovalIfPending && result.decision === 'pending_approval') {
        const apr: ToolApproval = {
          id: `apr_${Date.now().toString(36)}`,
          app_key: 'app_lc_bi02',
          app_name: 'Tool 安全演练台',
          tool_name: toolName,
          caller_user: callerUserId,
          caller_role: callerRole,
          args_json: JSON.stringify(result.sanitized_args),
          risk_level: result.risk_score >= 0.8 ? 'critical' : 'high',
          risk_score: result.risk_score,
          trigger_reason: result.summary,
          status: 'pending',
          created_at: formatTimeNow(),
        };
        commit((prev) => ({
          ...prev,
          toolApprovals: [apr, ...prev.toolApprovals],
          auditLogs: appendChainedAuditLog(prev.auditLogs, {
            app_key: 'app_lc_bi02',
            app_name: 'Tool 安全演练台',
            module_code: 'm2_tool_sqli',
            action: 'approval_pending',
            risk_level: 'high',
            actor: callerUserId,
            summary: `生成人工审批单 [${apr.id}]：工具 ${toolName} 挂起等待安全复核`,
            detail_json: apr.args_json,
          }),
        }));
      }
      return result;
    },
    [commit, db.sqliRules, db.toolRegistry]
  );

  const reviewApproval = useCallback(
    (id: string, action: 'approved' | 'rejected', comment: string) => {
      const now = formatTimeNow();
      commit((prev) => {
        const target = prev.toolApprovals.find((a) => a.id === id);
        const execResult =
          action === 'approved'
            ? JSON.stringify({
                status: 'executed_safely',
                tool: target?.tool_name,
                rows_affected: target?.tool_name.includes('delete') ? 1 : 248,
                watermark_injected: true,
                executed_at: now,
              })
            : undefined;
        return {
          ...prev,
          toolApprovals: prev.toolApprovals.map((a) =>
            a.id === id
              ? {
                  ...a,
                  status: action,
                  reviewer: session.username || 'sec_admin',
                  review_comment: comment || (action === 'approved' ? '人工核验合规，准予放行执行' : '高危越权风险，拒绝执行'),
                  execution_result: execResult,
                  reviewed_at: now,
                }
              : a
          ),
          auditLogs: target
            ? appendChainedAuditLog(prev.auditLogs, {
                app_key: target.app_key,
                app_name: target.app_name,
                module_code: 'm2_tool_sqli',
                action: action === 'approved' ? 'allow' : 'block',
                risk_level: target.risk_level,
                actor: session.username || 'sec_admin',
                summary: `人工审批 [${action === 'approved' ? '批准并执行' : '驳回'}] 工单 ${id} (${target.tool_name})`,
                detail_json: JSON.stringify({ comment, execution_result: execResult }),
              })
            : prev.auditLogs,
        };
      });
    },
    [commit, session.username]
  );

  const deleteApproval = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        toolApprovals: prev.toolApprovals.filter((a) => a.id !== id),
      }));
    },
    [commit]
  );

  const reviewToolLog = useCallback(
    (id: string, status: 'approved' | 'rejected') => {
      commit((prev) => ({
        ...prev,
        toolLogs: prev.toolLogs.map((l) =>
          l.id === id ? { ...l, status, reviewer: session.username || 'sec_admin' } : l
        ),
      }));
    },
    [commit, session.username]
  );

  // --- Module 3: Plugins, DLP, Watermark, Chain ---
  const togglePlugin = useCallback(
    (code: string) => {
      commit((prev) => ({
        ...prev,
        plugins: prev.plugins.map((p) =>
          p.code === code
            ? { ...p, enabled: !p.enabled, slot_status: !p.enabled ? 'mounted' : 'available' }
            : p
        ),
      }));
    },
    [commit]
  );

  const createDlpRule: AppContextValue['createDlpRule'] = useCallback(
    (payload) => {
      commit((prev) => ({
        ...prev,
        dlpRules: [{ ...payload, id: `dlp_${Date.now().toString(36)}`, hit_count: 0 }, ...prev.dlpRules],
      }));
    },
    [commit]
  );

  const updateDlpRule = useCallback(
    (id: string, patch: Partial<DlpRule>) => {
      commit((prev) => ({
        ...prev,
        dlpRules: prev.dlpRules.map((r) => (r.id === id ? { ...r, ...patch } : r)),
      }));
    },
    [commit]
  );

  const toggleDlpRule = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        dlpRules: prev.dlpRules.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r)),
      }));
    },
    [commit]
  );

  const deleteDlpRule = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        dlpRules: prev.dlpRules.filter((r) => r.id !== id),
      }));
    },
    [commit]
  );

  const runDlpMask: AppContextValue['runDlpMask'] = useCallback(
    (text) => {
      let processed = text;
      let blocked = false;
      const hits: {
        ruleName: string;
        entityType: string;
        action: string;
        original: string;
        replacement: string;
      }[] = [];
      const newVaultItems: DlpVaultItem[] = [];

      for (const rule of db.dlpRules) {
        if (!rule.enabled) continue;
        try {
          const re = new RegExp(rule.pattern, 'g');
          processed = processed.replace(re, (match) => {
            if (rule.action === 'block') {
              blocked = true;
              hits.push({
                ruleName: rule.name,
                entityType: rule.entity_type,
                action: 'block',
                original: match,
                replacement: '[BLOCKED_SENSITIVE_SECRET]',
              });
              return '[BLOCKED_SENSITIVE_SECRET]';
            }
            if (rule.action === 'aes_tokenize') {
              const hashPrefix = sha256Sync(match).slice(0, 6).toUpperCase();
              const token = `{{ENC_${rule.entity_type.toUpperCase()}_${hashPrefix}}}`;
              newVaultItems.push({
                token,
                entity_type: rule.entity_type,
                plaintext: match,
                ciphertext_b64: btoa(unescape(encodeURIComponent(`AES256GCM:${match}`))).slice(0, 32) + '==',
                iv_hex: sha256Sync(match + 'iv').slice(0, 24),
                created_at: formatTimeNow(),
              });
              hits.push({
                ruleName: rule.name,
                entityType: rule.entity_type,
                action: 'aes_tokenize',
                original: match,
                replacement: token,
              });
              return token;
            }
            const masked =
              match.length > 6
                ? `${match.slice(0, 3)}****${match.slice(-3)}`
                : rule.mask_template || '****';
            hits.push({
              ruleName: rule.name,
              entityType: rule.entity_type,
              action: 'mask',
              original: match,
              replacement: masked,
            });
            return masked;
          });
        } catch {
          // ignore regex error
        }
      }

      if (newVaultItems.length > 0 || hits.length > 0) {
        commit((prev) => {
          const existingTokens = new Set(prev.dlpVault.map((v) => v.token));
          const uniqueNew = newVaultItems.filter((v) => !existingTokens.has(v.token));
          const primaryAction: 'block' | 'aes_tokenize' | 'mask' = blocked
            ? 'block'
            : hits.some((h) => h.action === 'aes_tokenize')
            ? 'aes_tokenize'
            : 'mask';
          const entityLabels = Array.from(new Set(hits.map((h) => h.entityType))).join(' / ');
          const dlpStatus: 'blocked' | 'encrypted' | 'masked' = blocked
            ? 'blocked'
            : primaryAction === 'aes_tokenize'
            ? 'encrypted'
            : 'masked';
          return {
            ...prev,
            dlpVault: [...uniqueNew, ...prev.dlpVault].slice(0, 60),
            dlpLogs: [
              {
                id: `dl_${Date.now().toString(36)}`,
                created_at: formatTimeNow(),
                app_key: 'app_dify_cs01',
                app_name: '企业智能客服助手',
                entity_type: entityLabels || '敏感实体',
                action: primaryAction,
                masked_preview: processed.slice(0, 120),
                status: dlpStatus,
              },
              ...prev.dlpLogs,
            ].slice(0, 50),
            dlpRules: prev.dlpRules.map((r) => {
              const count = hits.filter((h) => h.ruleName === r.name).length;
              return count > 0 ? { ...r, hit_count: r.hit_count + count } : r;
            }),
          };
        });
      }

      return { processed, blocked, hits };
    },
    [commit, db.dlpRules]
  );

  const runDlpDecrypt: AppContextValue['runDlpDecrypt'] = useCallback(
    (text) => {
      let restored = text;
      let restoredCount = 0;
      for (const item of db.dlpVault) {
        if (restored.includes(item.token)) {
          restored = restored.split(item.token).join(item.plaintext);
          restoredCount += 1;
        }
      }
      return { restored, restoredCount };
    },
    [db.dlpVault]
  );

  const embedWatermark = useCallback((carrierText: string, appKey: string, username: string) => {
    return embedZeroWidthWatermark(carrierText, appKey, username);
  }, []);

  const extractAndSaveWatermark: AppContextValue['extractAndSaveWatermark'] = useCallback(
    (caseName, suspectText) => {
      const payload = extractZeroWidthWatermark(suspectText);
      if (!payload) {
        return { found: false };
      }
      const cleanExcerpt = suspectText.replace(/[\u200B\u200C\u200D\uFEFF]/g, '').slice(0, 80);
      const task: WatermarkTask = {
        id: `wm_${Date.now().toString(36)}`,
        case_name: caseName || `水印溯源取证 #${db.watermarkTasks.length + 1}`,
        app_key: payload.appKey,
        leaked_user: payload.username,
        embedded_timestamp: payload.timestamp,
        crc16_hex: payload.crc16,
        crc_valid: payload.crcValid,
        sample_excerpt: cleanExcerpt,
        zero_width_bits: payload.bitLength,
        status: payload.crcValid ? 'verified' : 'suspicious',
        created_at: formatTimeNow(),
      };
      commit((prev) => ({
        ...prev,
        watermarkTasks: [task, ...prev.watermarkTasks],
        auditLogs: appendChainedAuditLog(prev.auditLogs, {
          app_key: payload.appKey,
          app_name: '零宽水印溯源取证',
          module_code: 'm3_dlp_audit',
          action: 'warn',
          risk_level: 'high',
          actor: session.username || 'sec_admin',
          summary: `零宽数字水印提取成功：定位泄密账号 [${payload.username}] @ ${payload.appKey} (CRC16=${payload.crc16})`,
          detail_json: JSON.stringify(payload),
        }),
      }));
      return { found: true, task };
    },
    [commit, db.watermarkTasks.length, session.username]
  );

  const deleteWatermarkTask = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        watermarkTasks: prev.watermarkTasks.filter((w) => w.id !== id),
      }));
    },
    [commit]
  );

  const verifyChainNow = useCallback(() => verifyAuditChain(db.auditLogs), [db.auditLogs]);

  const tamperAuditDemo = useCallback(
    (targetSeq?: number) => {
      const sorted = [...db.auditLogs].sort((a, b) => a.seq - b.seq);
      const seq = targetSeq ?? Math.max(2, Math.floor(sorted.length / 2));
      const nextLogs = sorted.map((log) => {
        if (log.seq !== seq) return log;
        return {
          ...log,
          tampered_original_summary: log.tampered_original_summary ?? log.summary,
          summary: '【已被攻击者非法篡改】将高危拦截记录伪造为正常放行 (TAMPERED_PAYLOAD)',
        };
      });
      commit((prev) => ({ ...prev, auditLogs: nextLogs }));
      return verifyAuditChain(nextLogs);
    },
    [commit, db.auditLogs]
  );

  const repairAuditDemo = useCallback(() => {
    const repaired = db.auditLogs.map((log) =>
      log.tampered_original_summary
        ? { ...log, summary: log.tampered_original_summary, tampered_original_summary: undefined }
        : log
    );
    commit((prev) => ({ ...prev, auditLogs: repaired }));
    return verifyAuditChain(repaired);
  }, [commit, db.auditLogs]);

  // --- Users ---
  const createUser: AppContextValue['createUser'] = useCallback(
    (payload) => {
      const now = formatTimeNow();
      commit((prev) => ({
        ...prev,
        users: [
          { ...payload, id: `usr_${Date.now().toString(36)}`, last_login_at: '从未登录', created_at: now },
          ...prev.users,
        ],
      }));
    },
    [commit]
  );

  const updateUser = useCallback(
    (id: string, patch: Partial<User>) => {
      commit((prev) => ({
        ...prev,
        users: prev.users.map((u) => (u.id === id ? { ...u, ...patch } : u)),
      }));
    },
    [commit]
  );

  const toggleUser = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        users: prev.users.map((u) => (u.id === id ? { ...u, enabled: !u.enabled } : u)),
      }));
    },
    [commit]
  );

  const deleteUser = useCallback(
    (id: string) => {
      commit((prev) => ({
        ...prev,
        users: prev.users.filter((u) => u.id !== id),
      }));
    },
    [commit]
  );

  const value: AppContextValue = {
    db,
    session,
    chainStatus,
    pendingApprovalCount,
    apiMode,
    setApiMode,
    loginAsRole,
    logout,
    resetDemoData,
    createApp,
    updateApp,
    toggleApp,
    deleteApp,
    rotateAppKey,
    testAppUpstream,
    sendAppTestTraffic,
    updateAppModuleBinding,
    createGuardChannel,
    updateGuardChannel,
    toggleGuardChannel,
    deleteGuardChannel,
    moveGuardChannelPriority,
    testGuardChannel,
    updatePromptConfig,
    createPromptRule,
    updatePromptRule,
    togglePromptRule,
    deletePromptRule,
    runPromptTest,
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
    reviewToolLog,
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
    createUser,
    updateUser,
    toggleUser,
    deleteUser,
  };

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
};

export function useAppStore(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error('useAppStore must be used inside AppProvider');
  return ctx;
}

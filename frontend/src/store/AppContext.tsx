import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import {
  Application,
  AppModuleBinding,
  DlpDetectionLog,
  DlpRule,
  DlpTestResult,
  GuardChannel,
  ModuleCode,
  PromptDetectionLog,
  PromptGlobalConfig,
  PromptRule,
  PromptTestResult,
  SqliToolRule,
  ToolDetectionLog,
  ToolRegistryItem,
  ToolTestResult,
  User,
  UserRole,
} from '../types';
import {
  ApiError,
  apiFetch,
  clearAuthToken,
  getAuthToken,
  PaginatedResult,
  setAuthToken,
} from '../api/client';

export interface AuthSession {
  loggedIn: boolean;
  id: string;
  username: string;
  displayName: string;
  role: UserRole;
  department: string;
}

export interface ConsoleData {
  applications: Application[];
  guardChannels: GuardChannel[];
  users: User[];
  promptConfig: PromptGlobalConfig;
  promptRules: PromptRule[];
  promptLogs: PromptDetectionLog[];
  sqliRules: SqliToolRule[];
  toolRegistry: ToolRegistryItem[];
  toolLogs: ToolDetectionLog[];
  dlpRules: DlpRule[];
  dlpLogs: DlpDetectionLog[];
}

const EMPTY_SESSION: AuthSession = {
  loggedIn: false,
  id: '',
  username: '',
  displayName: '',
  role: 'customer',
  department: '',
};

const EMPTY_DATA: ConsoleData = {
  applications: [],
  guardChannels: [],
  users: [],
  promptConfig: {
    warn_threshold: 0.45,
    block_threshold: 0.75,
  },
  promptRules: [],
  promptLogs: [],
  sqliRules: [],
  toolRegistry: [],
  toolLogs: [],
  dlpRules: [],
  dlpLogs: [],
};

interface ModuleConfigResp extends PromptGlobalConfig {
  module: string;
  config: PromptGlobalConfig;
}

interface AppContextValue {
  db: ConsoleData;
  session: AuthSession;
  authReady: boolean;
  loadingData: boolean;

  // Auth
  login: (username: string, password: string) => Promise<User>;
  logout: () => void;
  refreshAll: () => Promise<void>;

  // Apps CRUD & actions
  createApp: (payload: {
    name: string;
    app_key?: string;
    platform_type: Application['platform_type'];
    description?: string;
    owner?: string;
    upstream_mode: Application['upstream_mode'];
    upstream_base_url: string;
    upstream_api_key?: string;
    upstream_model?: string;
  }) => Promise<{ app: Application; rawGatewayKey: string; gatewayBaseUrl: string }>;
  updateApp: (id: string, patch: Partial<Application> & { upstream_api_key?: string }) => Promise<void>;
  toggleApp: (id: string, enabled?: boolean) => Promise<void>;
  deleteApp: (id: string) => Promise<void>;
  rotateAppKey: (id: string) => Promise<{ rawGatewayKey: string }>;
  probeApp: (id: string) => Promise<{ online: boolean; latency_ms: number; app: Application }>;
  updateAppModuleBinding: (
    appId: string,
    moduleCode: ModuleCode,
    patch: Partial<AppModuleBinding>
  ) => Promise<void>;

  // Module 1: Prompt Guard
  updatePromptConfig: (patch: Partial<PromptGlobalConfig>) => Promise<void>;
  createPromptRule: (payload: Omit<PromptRule, 'id' | 'hit_count' | 'updated_at'>) => Promise<void>;
  updatePromptRule: (id: string, patch: Partial<PromptRule>) => Promise<void>;
  togglePromptRule: (id: string, enabled?: boolean) => Promise<void>;
  deletePromptRule: (id: string) => Promise<void>;
  runPromptTest: (
    text: string,
    direction?: 'input' | 'output',
    appKey?: string
  ) => Promise<PromptTestResult>;

  // Module 2: Tool & SQL Guard
  createSqliRule: (payload: Omit<SqliToolRule, 'id' | 'hit_count'>) => Promise<void>;
  updateSqliRule: (id: string, patch: Partial<SqliToolRule>) => Promise<void>;
  toggleSqliRule: (id: string, enabled?: boolean) => Promise<void>;
  deleteSqliRule: (id: string) => Promise<void>;
  createTool: (payload: Omit<ToolRegistryItem, 'id' | 'call_count_24h'>) => Promise<void>;
  updateTool: (id: string, patch: Partial<ToolRegistryItem>) => Promise<void>;
  toggleTool: (id: string, enabled?: boolean) => Promise<void>;
  deleteTool: (id: string) => Promise<void>;
  runToolTest: (
    toolName: string,
    callerRole: UserRole,
    args: Record<string, unknown>,
    appKey?: string
  ) => Promise<ToolTestResult>;
  reviewToolLog: (id: string, status: 'approved' | 'rejected') => Promise<void>;

  // Module 3: DLP Guard
  createDlpRule: (payload: Omit<DlpRule, 'id' | 'hit_count'>) => Promise<void>;
  updateDlpRule: (id: string, patch: Partial<DlpRule>) => Promise<void>;
  toggleDlpRule: (id: string, enabled?: boolean) => Promise<void>;
  deleteDlpRule: (id: string) => Promise<void>;
  runDlpTest: (
    text: string,
    direction?: string,
    appKey?: string,
    traceId?: string
  ) => Promise<DlpTestResult>;

  // Settings: Guard Channels & Users
  createGuardChannel: (payload: {
    name: string;
    provider: GuardChannel['provider'];
    base_url: string;
    api_key?: string;
    model_name: string;
    priority: number;
    timeout_ms: number;
    enabled?: boolean;
    description?: string;
    system_prompt?: string;
  }) => Promise<void>;
  updateGuardChannel: (id: string, patch: Partial<GuardChannel> & { api_key?: string }) => Promise<void>;
  toggleGuardChannel: (id: string, enabled?: boolean) => Promise<void>;
  deleteGuardChannel: (id: string) => Promise<void>;
  moveGuardChannelPriority: (id: string, direction: 'up' | 'down') => Promise<void>;
  testGuardChannel: (id: string) => Promise<{ ok: boolean; latency_ms: number; message: string }>;

  createUser: (payload: {
    username: string;
    password?: string;
    display_name: string;
    email: string;
    department: string;
    role: UserRole;
    enabled?: boolean;
  }) => Promise<void>;
  updateUser: (id: string, patch: Partial<User> & { password?: string }) => Promise<void>;
  toggleUser: (id: string, enabled?: boolean) => Promise<void>;
  deleteUser: (id: string) => Promise<void>;
}

const AppContext = createContext<AppContextValue | null>(null);

function userToSession(user: User): AuthSession {
  return {
    loggedIn: true,
    id: user.id,
    username: user.username,
    displayName: user.display_name,
    role: user.role,
    department: user.department,
  };
}

export const AppProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [db, setDb] = useState<ConsoleData>(EMPTY_DATA);
  const [session, setSession] = useState<AuthSession>(EMPTY_SESSION);
  const [authReady, setAuthReady] = useState(false);
  const [loadingData, setLoadingData] = useState(false);

  const loadAllData = useCallback(async (tokenOverride?: string, roleOverride?: UserRole) => {
    setLoadingData(true);
    try {
      const opts = tokenOverride ? { token: tokenOverride } : {};
      const isAdmin = roleOverride === 'admin';
      const [
        appsRes,
        promptCfgRes,
        promptRulesRes,
        promptLogsRes,
        toolRulesRes,
        toolsRes,
        toolLogsRes,
        dlpRulesRes,
        dlpLogsRes,
        channelsRes,
        usersRes,
      ] = await Promise.all([
        apiFetch<PaginatedResult<Application>>('/apps', opts),
        apiFetch<ModuleConfigResp>('/modules/prompt/config', opts),
        apiFetch<PaginatedResult<PromptRule>>('/rules?module=prompt', opts),
        apiFetch<PaginatedResult<PromptDetectionLog>>('/logs?module=prompt', opts),
        apiFetch<PaginatedResult<SqliToolRule>>('/rules?module=tool', opts),
        apiFetch<PaginatedResult<ToolRegistryItem>>('/tools', opts),
        apiFetch<PaginatedResult<ToolDetectionLog>>('/logs?module=tool', opts),
        apiFetch<PaginatedResult<DlpRule>>('/rules?module=dlp', opts),
        apiFetch<PaginatedResult<DlpDetectionLog>>('/logs?module=dlp', opts),
        apiFetch<PaginatedResult<GuardChannel>>('/channels', opts),
        isAdmin
          ? apiFetch<PaginatedResult<User>>('/users', opts)
          : Promise.resolve({ items: [], total: 0, page: 1, page_size: 50 }),
      ]);

      setDb({
        applications: appsRes.items,
        promptConfig: promptCfgRes.config ?? promptCfgRes,
        promptRules: promptRulesRes.items,
        promptLogs: promptLogsRes.items,
        sqliRules: toolRulesRes.items,
        toolRegistry: toolsRes.items,
        toolLogs: toolLogsRes.items,
        dlpRules: dlpRulesRes.items,
        dlpLogs: dlpLogsRes.items,
        guardChannels: channelsRes.items,
        users: usersRes.items,
      });
    } finally {
      setLoadingData(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    const bootstrap = async () => {
      const token = getAuthToken();
      if (!token) {
        if (active) setAuthReady(true);
        return;
      }
      try {
        const me = await apiFetch<{ user: User }>('/auth/me', { token });
        if (!active) return;
        setSession(userToSession(me.user));
        await loadAllData(token, me.user.role);
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          clearAuthToken();
        }
        if (active) {
          setSession(EMPTY_SESSION);
          setDb(EMPTY_DATA);
        }
      } finally {
        if (active) setAuthReady(true);
      }
    };
    bootstrap();
    return () => {
      active = false;
    };
  }, [loadAllData]);

  // 静默轮询：登录后每 3 秒自动同步最新日志与应用请求计数（页面切到后台时自动暂停）
  useEffect(() => {
    if (!session.loggedIn) return;
    let active = true;
    let inFlight = false;

    const pollLiveTraffic = async () => {
      if (!active || inFlight || document.visibilityState !== 'visible') return;
      const token = getAuthToken();
      if (!token) return;
      inFlight = true;
      try {
        const [appsRes, promptLogsRes, toolLogsRes, dlpLogsRes] = await Promise.all([
          apiFetch<PaginatedResult<Application>>('/apps'),
          apiFetch<PaginatedResult<PromptDetectionLog>>('/logs?module=prompt'),
          apiFetch<PaginatedResult<ToolDetectionLog>>('/logs?module=tool'),
          apiFetch<PaginatedResult<DlpDetectionLog>>('/logs?module=dlp'),
        ]);
        if (!active) return;
        setDb((prev) => ({
          ...prev,
          applications: appsRes.items,
          promptLogs: promptLogsRes.items,
          toolLogs: toolLogsRes.items,
          dlpLogs: dlpLogsRes.items,
        }));
      } catch {
        // 静默忽略单次轮询网络抖动，不打断用户当前页面操作
      } finally {
        inFlight = false;
      }
    };

    const timer = window.setInterval(pollLiveTraffic, 3000);
    const onVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        void pollLiveTraffic();
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);

    return () => {
      active = false;
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [session.loggedIn]);

  const login = useCallback(
    async (username: string, password: string) => {
      const res = await apiFetch<{ access_token: string; user: User }>('/auth/login', {
        method: 'POST',
        token: '',
        body: JSON.stringify({ username, password }),
      });
      setAuthToken(res.access_token);
      setSession(userToSession(res.user));
      await loadAllData(res.access_token, res.user.role);
      return res.user;
    },
    [loadAllData]
  );

  const logout = useCallback(() => {
    clearAuthToken();
    setSession(EMPTY_SESSION);
    setDb(EMPTY_DATA);
  }, []);

  const refreshAll = useCallback(async () => {
    await loadAllData(undefined, session.role);
  }, [loadAllData, session.role]);

  // --- Applications (/api/v1/apps) ---
  const createApp: AppContextValue['createApp'] = useCallback(async (payload) => {
    const res = await apiFetch<{
      app: Application;
      raw_gateway_key: string;
      gateway_base_url: string;
    }>('/apps', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setDb((prev) => ({
      ...prev,
      applications: [res.app, ...prev.applications],
    }));
    return {
      app: res.app,
      rawGatewayKey: res.raw_gateway_key,
      gatewayBaseUrl: res.gateway_base_url,
    };
  }, []);

  const updateApp: AppContextValue['updateApp'] = useCallback(async (id, patch) => {
    const updated = await apiFetch<Application>(`/apps/${id}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({
      ...prev,
      applications: prev.applications.map((a) => (a.id === id ? updated : a)),
    }));
  }, []);

  const toggleApp: AppContextValue['toggleApp'] = useCallback(async (id, enabled) => {
    const updated = await apiFetch<Application>(`/apps/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify(enabled === undefined ? {} : { enabled }),
    });
    setDb((prev) => ({
      ...prev,
      applications: prev.applications.map((a) => (a.id === id ? updated : a)),
    }));
  }, []);

  const deleteApp: AppContextValue['deleteApp'] = useCallback(async (id) => {
    await apiFetch<void>(`/apps/${id}`, { method: 'DELETE' });
    setDb((prev) => ({
      ...prev,
      applications: prev.applications.filter((a) => a.id !== id),
    }));
  }, []);

  const rotateAppKey: AppContextValue['rotateAppKey'] = useCallback(async (id) => {
    const res = await apiFetch<{ app: Application; raw_gateway_key: string }>(
      `/apps/${id}/rotate-key`,
      { method: 'POST' }
    );
    setDb((prev) => ({
      ...prev,
      applications: prev.applications.map((a) => (a.id === id ? res.app : a)),
    }));
    return { rawGatewayKey: res.raw_gateway_key };
  }, []);

  const probeApp: AppContextValue['probeApp'] = useCallback(async (id) => {
    const res = await apiFetch<{ online: boolean; latency_ms: number; app: Application }>(
      `/apps/${id}/probe`,
      { method: 'POST' }
    );
    const logsRes = await apiFetch<PaginatedResult<PromptDetectionLog>>('/logs?module=prompt');
    setDb((prev) => ({
      ...prev,
      applications: prev.applications.map((a) => (a.id === id ? res.app : a)),
      promptLogs: logsRes.items,
    }));
    return res;
  }, []);

  const updateAppModuleBinding: AppContextValue['updateAppModuleBinding'] = useCallback(
    async (appId, moduleCode, patch) => {
      const updated = await apiFetch<Application>(`/apps/${appId}`, {
        method: 'PUT',
        body: JSON.stringify({
          modules: [
            {
              module_code: moduleCode,
              enabled: patch.enabled,
              config_json: patch.config_json,
            },
          ],
        }),
      });
      setDb((prev) => ({
        ...prev,
        applications: prev.applications.map((a) => (a.id === appId ? updated : a)),
      }));
    },
    []
  );

  // --- Module 1: Prompt Guard (/api/v1/rules?module=prompt, /api/v1/modules/prompt/*) ---
  const updatePromptConfig: AppContextValue['updatePromptConfig'] = useCallback(async (patch) => {
    const res = await apiFetch<ModuleConfigResp>('/modules/prompt/config', {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({ ...prev, promptConfig: res.config ?? res }));
  }, []);

  const createPromptRule: AppContextValue['createPromptRule'] = useCallback(async (payload) => {
    const created = await apiFetch<PromptRule>('/rules', {
      method: 'POST',
      body: JSON.stringify({ module: 'prompt', ...payload }),
    });
    setDb((prev) => ({ ...prev, promptRules: [created, ...prev.promptRules] }));
  }, []);

  const updatePromptRule: AppContextValue['updatePromptRule'] = useCallback(async (id, patch) => {
    const updated = await apiFetch<PromptRule>(`/rules/${id}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({
      ...prev,
      promptRules: prev.promptRules.map((r) => (r.id === id ? updated : r)),
    }));
  }, []);

  const togglePromptRule: AppContextValue['togglePromptRule'] = useCallback(async (id, enabled) => {
    const updated = await apiFetch<PromptRule>(`/rules/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify(enabled === undefined ? {} : { enabled }),
    });
    setDb((prev) => ({
      ...prev,
      promptRules: prev.promptRules.map((r) => (r.id === id ? updated : r)),
    }));
  }, []);

  const deletePromptRule: AppContextValue['deletePromptRule'] = useCallback(async (id) => {
    await apiFetch<void>(`/rules/${id}`, { method: 'DELETE' });
    setDb((prev) => ({
      ...prev,
      promptRules: prev.promptRules.filter((r) => r.id !== id),
    }));
  }, []);

  const runPromptTest: AppContextValue['runPromptTest'] = useCallback(
    async (text, direction = 'input', appKey) => {
      const res = await apiFetch<{ result: PromptTestResult; log: PromptDetectionLog }>(
        '/modules/prompt/test',
        {
          method: 'POST',
          body: JSON.stringify({
            text,
            direction,
            ...(appKey ? { app_key: appKey } : {}),
          }),
        }
      );
      setDb((prev) => ({ ...prev, promptLogs: [res.log, ...prev.promptLogs] }));
      return res.result;
    },
    []
  );

  // --- Module 2: Tool & SQL Guard (/api/v1/rules?module=tool, /api/v1/tools, /api/v1/logs) ---
  const createSqliRule: AppContextValue['createSqliRule'] = useCallback(async (payload) => {
    const created = await apiFetch<SqliToolRule>('/rules', {
      method: 'POST',
      body: JSON.stringify({ module: 'tool', ...payload }),
    });
    setDb((prev) => ({ ...prev, sqliRules: [created, ...prev.sqliRules] }));
  }, []);

  const updateSqliRule: AppContextValue['updateSqliRule'] = useCallback(async (id, patch) => {
    const updated = await apiFetch<SqliToolRule>(`/rules/${id}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({
      ...prev,
      sqliRules: prev.sqliRules.map((r) => (r.id === id ? updated : r)),
    }));
  }, []);

  const toggleSqliRule: AppContextValue['toggleSqliRule'] = useCallback(async (id, enabled) => {
    const updated = await apiFetch<SqliToolRule>(`/rules/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify(enabled === undefined ? {} : { enabled }),
    });
    setDb((prev) => ({
      ...prev,
      sqliRules: prev.sqliRules.map((r) => (r.id === id ? updated : r)),
    }));
  }, []);

  const deleteSqliRule: AppContextValue['deleteSqliRule'] = useCallback(async (id) => {
    await apiFetch<void>(`/rules/${id}`, { method: 'DELETE' });
    setDb((prev) => ({
      ...prev,
      sqliRules: prev.sqliRules.filter((r) => r.id !== id),
    }));
  }, []);

  const createTool: AppContextValue['createTool'] = useCallback(async (payload) => {
    const created = await apiFetch<ToolRegistryItem>('/tools', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setDb((prev) => ({ ...prev, toolRegistry: [created, ...prev.toolRegistry] }));
  }, []);

  const updateTool: AppContextValue['updateTool'] = useCallback(async (id, patch) => {
    const updated = await apiFetch<ToolRegistryItem>(`/tools/${id}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({
      ...prev,
      toolRegistry: prev.toolRegistry.map((t) => (t.id === id ? updated : t)),
    }));
  }, []);

  const toggleTool: AppContextValue['toggleTool'] = useCallback(async (id, enabled) => {
    const updated = await apiFetch<ToolRegistryItem>(`/tools/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify(enabled === undefined ? {} : { enabled }),
    });
    setDb((prev) => ({
      ...prev,
      toolRegistry: prev.toolRegistry.map((t) => (t.id === id ? updated : t)),
    }));
  }, []);

  const deleteTool: AppContextValue['deleteTool'] = useCallback(async (id) => {
    await apiFetch<void>(`/tools/${id}`, { method: 'DELETE' });
    setDb((prev) => ({
      ...prev,
      toolRegistry: prev.toolRegistry.filter((t) => t.id !== id),
    }));
  }, []);

  const runToolTest: AppContextValue['runToolTest'] = useCallback(
    async (toolName, callerRole, args, appKey) => {
      const res = await apiFetch<{ result: ToolTestResult; log: ToolDetectionLog }>(
        '/modules/tool/test',
        {
          method: 'POST',
          body: JSON.stringify({
            tool_name: toolName,
            caller_role: callerRole,
            arguments: args,
            ...(appKey ? { app_key: appKey } : {}),
          }),
        }
      );
      setDb((prev) => ({ ...prev, toolLogs: [res.log, ...prev.toolLogs] }));
      return res.result;
    },
    []
  );

  const reviewToolLog: AppContextValue['reviewToolLog'] = useCallback(async (id, status) => {
    const updated = await apiFetch<ToolDetectionLog>(`/logs/${id}/review`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    });
    setDb((prev) => ({
      ...prev,
      toolLogs: prev.toolLogs.map((l) => (l.id === id ? updated : l)),
    }));
  }, []);

  // --- Module 3: DLP Guard (/api/v1/rules?module=dlp, /api/v1/modules/dlp/test) ---
  const createDlpRule: AppContextValue['createDlpRule'] = useCallback(async (payload) => {
    const created = await apiFetch<DlpRule>('/rules', {
      method: 'POST',
      body: JSON.stringify({ module: 'dlp', ...payload }),
    });
    setDb((prev) => ({ ...prev, dlpRules: [created, ...prev.dlpRules] }));
  }, []);

  const updateDlpRule: AppContextValue['updateDlpRule'] = useCallback(async (id, patch) => {
    const updated = await apiFetch<DlpRule>(`/rules/${id}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({
      ...prev,
      dlpRules: prev.dlpRules.map((r) => (r.id === id ? updated : r)),
    }));
  }, []);

  const toggleDlpRule: AppContextValue['toggleDlpRule'] = useCallback(async (id, enabled) => {
    const updated = await apiFetch<DlpRule>(`/rules/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify(enabled === undefined ? {} : { enabled }),
    });
    setDb((prev) => ({
      ...prev,
      dlpRules: prev.dlpRules.map((r) => (r.id === id ? updated : r)),
    }));
  }, []);

  const deleteDlpRule: AppContextValue['deleteDlpRule'] = useCallback(async (id) => {
    await apiFetch<void>(`/rules/${id}`, { method: 'DELETE' });
    setDb((prev) => ({
      ...prev,
      dlpRules: prev.dlpRules.filter((r) => r.id !== id),
    }));
  }, []);

  const runDlpTest: AppContextValue['runDlpTest'] = useCallback(
    async (text, direction = 'input', appKey, traceId) => {
      const res = await apiFetch<{ result: DlpTestResult; log: DlpDetectionLog }>(
        '/modules/dlp/test',
        {
          method: 'POST',
          body: JSON.stringify({
            text,
            direction,
            ...(appKey ? { app_key: appKey } : {}),
            ...(traceId ? { trace_id: traceId } : {}),
          }),
        }
      );
      setDb((prev) => ({ ...prev, dlpLogs: [res.log, ...prev.dlpLogs] }));
      return res.result;
    },
    []
  );

  // --- Settings: Channels (/api/v1/channels) & Users (/api/v1/users) ---
  const createGuardChannel: AppContextValue['createGuardChannel'] = useCallback(async (payload) => {
    const created = await apiFetch<GuardChannel>('/channels', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setDb((prev) => ({
      ...prev,
      guardChannels: [...prev.guardChannels, created].sort((a, b) => a.priority - b.priority),
    }));
  }, []);

  const updateGuardChannel: AppContextValue['updateGuardChannel'] = useCallback(async (id, patch) => {
    const updated = await apiFetch<GuardChannel>(`/channels/${id}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({
      ...prev,
      guardChannels: prev.guardChannels
        .map((c) => (c.id === id ? updated : c))
        .sort((a, b) => a.priority - b.priority),
    }));
  }, []);

  const toggleGuardChannel: AppContextValue['toggleGuardChannel'] = useCallback(async (id, enabled) => {
    const updated = await apiFetch<GuardChannel>(`/channels/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify(enabled === undefined ? {} : { enabled }),
    });
    setDb((prev) => ({
      ...prev,
      guardChannels: prev.guardChannels.map((c) => (c.id === id ? updated : c)),
    }));
  }, []);

  const deleteGuardChannel: AppContextValue['deleteGuardChannel'] = useCallback(async (id) => {
    await apiFetch<void>(`/channels/${id}`, { method: 'DELETE' });
    setDb((prev) => ({
      ...prev,
      guardChannels: prev.guardChannels.filter((c) => c.id !== id),
    }));
  }, []);

  const moveGuardChannelPriority: AppContextValue['moveGuardChannelPriority'] = useCallback(
    async (id, direction) => {
      const res = await apiFetch<PaginatedResult<GuardChannel>>(`/channels/${id}/priority`, {
        method: 'PATCH',
        body: JSON.stringify({ direction }),
      });
      setDb((prev) => ({ ...prev, guardChannels: res.items }));
    },
    []
  );

  const testGuardChannel: AppContextValue['testGuardChannel'] = useCallback(async (id) => {
    const res = await apiFetch<{
      ok: boolean;
      latency_ms: number;
      message: string;
      channel: GuardChannel;
    }>(`/channels/${id}/probe`, { method: 'POST' });
    setDb((prev) => ({
      ...prev,
      guardChannels: prev.guardChannels.map((c) => (c.id === id ? res.channel : c)),
    }));
    return { ok: res.ok, latency_ms: res.latency_ms, message: res.message };
  }, []);

  const createUser: AppContextValue['createUser'] = useCallback(async (payload) => {
    const created = await apiFetch<User>('/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setDb((prev) => ({ ...prev, users: [...prev.users, created] }));
  }, []);

  const updateUser: AppContextValue['updateUser'] = useCallback(async (id, patch) => {
    const updated = await apiFetch<User>(`/users/${id}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({
      ...prev,
      users: prev.users.map((u) => (u.id === id ? updated : u)),
    }));
  }, []);

  const toggleUser: AppContextValue['toggleUser'] = useCallback(async (id, enabled) => {
    const updated = await apiFetch<User>(`/users/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify(enabled === undefined ? {} : { enabled }),
    });
    setDb((prev) => ({
      ...prev,
      users: prev.users.map((u) => (u.id === id ? updated : u)),
    }));
  }, []);

  const deleteUser: AppContextValue['deleteUser'] = useCallback(async (id) => {
    await apiFetch<void>(`/users/${id}`, { method: 'DELETE' });
    setDb((prev) => ({
      ...prev,
      users: prev.users.filter((u) => u.id !== id),
    }));
  }, []);

  return (
    <AppContext.Provider
      value={{
        db,
        session,
        authReady,
        loadingData,
        login,
        logout,
        refreshAll,
        createApp,
        updateApp,
        toggleApp,
        deleteApp,
        rotateAppKey,
        probeApp,
        updateAppModuleBinding,
        updatePromptConfig,
        createPromptRule,
        updatePromptRule,
        togglePromptRule,
        deletePromptRule,
        runPromptTest,
        createSqliRule,
        updateSqliRule,
        toggleSqliRule,
        deleteSqliRule,
        createTool,
        updateTool,
        toggleTool,
        deleteTool,
        runToolTest,
        reviewToolLog,
        createDlpRule,
        updateDlpRule,
        toggleDlpRule,
        deleteDlpRule,
        runDlpTest,
        createGuardChannel,
        updateGuardChannel,
        toggleGuardChannel,
        deleteGuardChannel,
        moveGuardChannelPriority,
        testGuardChannel,
        createUser,
        updateUser,
        toggleUser,
        deleteUser,
      }}
    >
      {children}
    </AppContext.Provider>
  );
};

export function useAppStore(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) {
    throw new Error('useAppStore must be used inside AppProvider');
  }
  return ctx;
}

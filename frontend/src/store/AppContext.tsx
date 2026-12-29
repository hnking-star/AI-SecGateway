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
import { adminFetch, ApiError, clearAuthToken, getAuthToken, setAuthToken } from '../api/client';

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
  role: 'guest',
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
  updateApp: (id: string, patch: Partial<Application>) => Promise<void>;
  toggleApp: (id: string) => Promise<void>;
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
  togglePromptRule: (id: string) => Promise<void>;
  deletePromptRule: (id: string) => Promise<void>;
  runPromptTest: (text: string, appKey?: string) => Promise<PromptTestResult>;

  // Module 2: Tool & SQL Guard
  createSqliRule: (payload: Omit<SqliToolRule, 'id' | 'hit_count'>) => Promise<void>;
  updateSqliRule: (id: string, patch: Partial<SqliToolRule>) => Promise<void>;
  toggleSqliRule: (id: string) => Promise<void>;
  deleteSqliRule: (id: string) => Promise<void>;
  createTool: (payload: Omit<ToolRegistryItem, 'id' | 'call_count_24h'>) => Promise<void>;
  updateTool: (id: string, patch: Partial<ToolRegistryItem>) => Promise<void>;
  toggleTool: (id: string) => Promise<void>;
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
  toggleDlpRule: (id: string) => Promise<void>;
  deleteDlpRule: (id: string) => Promise<void>;
  runDlpTest: (text: string, direction?: string, appKey?: string) => Promise<DlpTestResult>;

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
  }) => Promise<void>;
  updateGuardChannel: (id: string, patch: Partial<GuardChannel> & { api_key?: string }) => Promise<void>;
  toggleGuardChannel: (id: string) => Promise<void>;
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
  toggleUser: (id: string) => Promise<void>;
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

  const loadAllData = useCallback(async (tokenOverride?: string) => {
    setLoadingData(true);
    try {
      const opts = tokenOverride ? { token: tokenOverride } : {};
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
        adminFetch<{ items: Application[] }>('/apps', opts),
        adminFetch<PromptGlobalConfig>('/prompt-guard/config', opts),
        adminFetch<{ items: PromptRule[] }>('/prompt-guard/rules', opts),
        adminFetch<{ items: PromptDetectionLog[] }>('/prompt-guard/logs', opts),
        adminFetch<{ items: SqliToolRule[] }>('/tool-guard/rules', opts),
        adminFetch<{ items: ToolRegistryItem[] }>('/tool-guard/tools', opts),
        adminFetch<{ items: ToolDetectionLog[] }>('/tool-guard/logs', opts),
        adminFetch<{ items: DlpRule[] }>('/dlp-guard/rules', opts),
        adminFetch<{ items: DlpDetectionLog[] }>('/dlp-guard/logs', opts),
        adminFetch<{ items: GuardChannel[] }>('/settings/channels', opts),
        adminFetch<{ items: User[] }>('/settings/users', opts),
      ]);

      setDb({
        applications: appsRes.items,
        promptConfig: promptCfgRes,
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
        const me = await adminFetch<{ user: User }>('/auth/me', { token });
        if (!active) return;
        setSession(userToSession(me.user));
        await loadAllData(token);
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

  const login = useCallback(
    async (username: string, password: string) => {
      const res = await adminFetch<{ access_token: string; user: User }>('/auth/login', {
        method: 'POST',
        token: '',
        body: JSON.stringify({ username, password }),
      });
      setAuthToken(res.access_token);
      setSession(userToSession(res.user));
      await loadAllData(res.access_token);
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
    await loadAllData();
  }, [loadAllData]);

  // --- Applications ---
  const createApp: AppContextValue['createApp'] = useCallback(async (payload) => {
    const res = await adminFetch<{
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
    const res = await adminFetch<{ app: Application }>(`/apps/${id}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({
      ...prev,
      applications: prev.applications.map((a) => (a.id === id ? res.app : a)),
    }));
  }, []);

  const toggleApp: AppContextValue['toggleApp'] = useCallback(async (id) => {
    const res = await adminFetch<{ app: Application }>(`/apps/${id}/toggle`, {
      method: 'PATCH',
    });
    setDb((prev) => ({
      ...prev,
      applications: prev.applications.map((a) => (a.id === id ? res.app : a)),
    }));
  }, []);

  const deleteApp: AppContextValue['deleteApp'] = useCallback(async (id) => {
    await adminFetch(`/apps/${id}`, { method: 'DELETE' });
    setDb((prev) => ({
      ...prev,
      applications: prev.applications.filter((a) => a.id !== id),
    }));
  }, []);

  const rotateAppKey: AppContextValue['rotateAppKey'] = useCallback(async (id) => {
    const res = await adminFetch<{ app: Application; raw_gateway_key: string }>(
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
    const res = await adminFetch<{ online: boolean; latency_ms: number; app: Application }>(
      `/apps/${id}/probe`,
      { method: 'POST' }
    );
    const logsRes = await adminFetch<{ items: PromptDetectionLog[] }>('/prompt-guard/logs');
    setDb((prev) => ({
      ...prev,
      applications: prev.applications.map((a) => (a.id === id ? res.app : a)),
      promptLogs: logsRes.items,
    }));
    return res;
  }, []);

  const updateAppModuleBinding: AppContextValue['updateAppModuleBinding'] = useCallback(
    async (appId, moduleCode, patch) => {
      const res = await adminFetch<{ app: Application }>(`/apps/${appId}/modules/${moduleCode}`, {
        method: 'PUT',
        body: JSON.stringify({
          enabled: patch.enabled,
          config_json: patch.config_json,
        }),
      });
      setDb((prev) => ({
        ...prev,
        applications: prev.applications.map((a) => (a.id === appId ? res.app : a)),
      }));
    },
    []
  );

  // --- Module 1: Prompt Guard ---
  const updatePromptConfig: AppContextValue['updatePromptConfig'] = useCallback(async (patch) => {
    const res = await adminFetch<PromptGlobalConfig>('/prompt-guard/config', {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({ ...prev, promptConfig: res }));
  }, []);

  const createPromptRule: AppContextValue['createPromptRule'] = useCallback(async (payload) => {
    const res = await adminFetch<{ rule: PromptRule }>('/prompt-guard/rules', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setDb((prev) => ({ ...prev, promptRules: [res.rule, ...prev.promptRules] }));
  }, []);

  const updatePromptRule: AppContextValue['updatePromptRule'] = useCallback(async (id, patch) => {
    const res = await adminFetch<{ rule: PromptRule }>(`/prompt-guard/rules/${id}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({
      ...prev,
      promptRules: prev.promptRules.map((r) => (r.id === id ? res.rule : r)),
    }));
  }, []);

  const togglePromptRule: AppContextValue['togglePromptRule'] = useCallback(async (id) => {
    const res = await adminFetch<{ rule: PromptRule }>(`/prompt-guard/rules/${id}/toggle`, {
      method: 'PATCH',
    });
    setDb((prev) => ({
      ...prev,
      promptRules: prev.promptRules.map((r) => (r.id === id ? res.rule : r)),
    }));
  }, []);

  const deletePromptRule: AppContextValue['deletePromptRule'] = useCallback(async (id) => {
    await adminFetch(`/prompt-guard/rules/${id}`, { method: 'DELETE' });
    setDb((prev) => ({
      ...prev,
      promptRules: prev.promptRules.filter((r) => r.id !== id),
    }));
  }, []);

  const runPromptTest: AppContextValue['runPromptTest'] = useCallback(async (text, appKey) => {
    const res = await adminFetch<{ result: PromptTestResult; log: PromptDetectionLog }>(
      '/prompt-guard/test',
      {
        method: 'POST',
        body: JSON.stringify({ text, app_key: appKey || 'app_dify_cs01' }),
      }
    );
    setDb((prev) => ({ ...prev, promptLogs: [res.log, ...prev.promptLogs] }));
    return res.result;
  }, []);

  // --- Module 2: Tool & SQL Guard ---
  const createSqliRule: AppContextValue['createSqliRule'] = useCallback(async (payload) => {
    const res = await adminFetch<{ rule: SqliToolRule }>('/tool-guard/rules', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setDb((prev) => ({ ...prev, sqliRules: [res.rule, ...prev.sqliRules] }));
  }, []);

  const updateSqliRule: AppContextValue['updateSqliRule'] = useCallback(async (id, patch) => {
    const res = await adminFetch<{ rule: SqliToolRule }>(`/tool-guard/rules/${id}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({
      ...prev,
      sqliRules: prev.sqliRules.map((r) => (r.id === id ? res.rule : r)),
    }));
  }, []);

  const toggleSqliRule: AppContextValue['toggleSqliRule'] = useCallback(async (id) => {
    const res = await adminFetch<{ rule: SqliToolRule }>(`/tool-guard/rules/${id}/toggle`, {
      method: 'PATCH',
    });
    setDb((prev) => ({
      ...prev,
      sqliRules: prev.sqliRules.map((r) => (r.id === id ? res.rule : r)),
    }));
  }, []);

  const deleteSqliRule: AppContextValue['deleteSqliRule'] = useCallback(async (id) => {
    await adminFetch(`/tool-guard/rules/${id}`, { method: 'DELETE' });
    setDb((prev) => ({
      ...prev,
      sqliRules: prev.sqliRules.filter((r) => r.id !== id),
    }));
  }, []);

  const createTool: AppContextValue['createTool'] = useCallback(async (payload) => {
    const res = await adminFetch<{ tool: ToolRegistryItem }>('/tool-guard/tools', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setDb((prev) => ({ ...prev, toolRegistry: [res.tool, ...prev.toolRegistry] }));
  }, []);

  const updateTool: AppContextValue['updateTool'] = useCallback(async (id, patch) => {
    const res = await adminFetch<{ tool: ToolRegistryItem }>(`/tool-guard/tools/${id}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({
      ...prev,
      toolRegistry: prev.toolRegistry.map((t) => (t.id === id ? res.tool : t)),
    }));
  }, []);

  const toggleTool: AppContextValue['toggleTool'] = useCallback(async (id) => {
    const res = await adminFetch<{ tool: ToolRegistryItem }>(`/tool-guard/tools/${id}/toggle`, {
      method: 'PATCH',
    });
    setDb((prev) => ({
      ...prev,
      toolRegistry: prev.toolRegistry.map((t) => (t.id === id ? res.tool : t)),
    }));
  }, []);

  const deleteTool: AppContextValue['deleteTool'] = useCallback(async (id) => {
    await adminFetch(`/tool-guard/tools/${id}`, { method: 'DELETE' });
    setDb((prev) => ({
      ...prev,
      toolRegistry: prev.toolRegistry.filter((t) => t.id !== id),
    }));
  }, []);

  const runToolTest: AppContextValue['runToolTest'] = useCallback(
    async (toolName, callerRole, args, appKey) => {
      const res = await adminFetch<{ result: ToolTestResult; log: ToolDetectionLog }>(
        '/tool-guard/test',
        {
          method: 'POST',
          body: JSON.stringify({
            tool_name: toolName,
            caller_role: callerRole,
            arguments: args,
            app_key: appKey || 'app_lc_bi02',
          }),
        }
      );
      setDb((prev) => ({ ...prev, toolLogs: [res.log, ...prev.toolLogs] }));
      return res.result;
    },
    []
  );

  const reviewToolLog: AppContextValue['reviewToolLog'] = useCallback(async (id, status) => {
    const res = await adminFetch<{ log: ToolDetectionLog }>(`/tool-guard/logs/${id}/review`, {
      method: 'POST',
      body: JSON.stringify({ status }),
    });
    setDb((prev) => ({
      ...prev,
      toolLogs: prev.toolLogs.map((l) => (l.id === id ? res.log : l)),
    }));
  }, []);

  // --- Module 3: DLP Guard ---
  const createDlpRule: AppContextValue['createDlpRule'] = useCallback(async (payload) => {
    const res = await adminFetch<{ rule: DlpRule }>('/dlp-guard/rules', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setDb((prev) => ({ ...prev, dlpRules: [res.rule, ...prev.dlpRules] }));
  }, []);

  const updateDlpRule: AppContextValue['updateDlpRule'] = useCallback(async (id, patch) => {
    const res = await adminFetch<{ rule: DlpRule }>(`/dlp-guard/rules/${id}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({
      ...prev,
      dlpRules: prev.dlpRules.map((r) => (r.id === id ? res.rule : r)),
    }));
  }, []);

  const toggleDlpRule: AppContextValue['toggleDlpRule'] = useCallback(async (id) => {
    const res = await adminFetch<{ rule: DlpRule }>(`/dlp-guard/rules/${id}/toggle`, {
      method: 'PATCH',
    });
    setDb((prev) => ({
      ...prev,
      dlpRules: prev.dlpRules.map((r) => (r.id === id ? res.rule : r)),
    }));
  }, []);

  const deleteDlpRule: AppContextValue['deleteDlpRule'] = useCallback(async (id) => {
    await adminFetch(`/dlp-guard/rules/${id}`, { method: 'DELETE' });
    setDb((prev) => ({
      ...prev,
      dlpRules: prev.dlpRules.filter((r) => r.id !== id),
    }));
  }, []);

  const runDlpTest: AppContextValue['runDlpTest'] = useCallback(
    async (text, direction = 'both', appKey = 'app_dify_cs01') => {
      const res = await adminFetch<{ result: DlpTestResult; log: DlpDetectionLog }>(
        '/dlp-guard/test',
        {
          method: 'POST',
          body: JSON.stringify({ text, direction, app_key: appKey }),
        }
      );
      setDb((prev) => ({ ...prev, dlpLogs: [res.log, ...prev.dlpLogs] }));
      return res.result;
    },
    []
  );

  // --- Settings: Channels & Users ---
  const createGuardChannel: AppContextValue['createGuardChannel'] = useCallback(async (payload) => {
    const res = await adminFetch<{ channel: GuardChannel }>('/settings/channels', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setDb((prev) => ({
      ...prev,
      guardChannels: [...prev.guardChannels, res.channel].sort((a, b) => a.priority - b.priority),
    }));
  }, []);

  const updateGuardChannel: AppContextValue['updateGuardChannel'] = useCallback(async (id, patch) => {
    const res = await adminFetch<{ channel: GuardChannel }>(`/settings/channels/${id}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({
      ...prev,
      guardChannels: prev.guardChannels
        .map((c) => (c.id === id ? res.channel : c))
        .sort((a, b) => a.priority - b.priority),
    }));
  }, []);

  const toggleGuardChannel: AppContextValue['toggleGuardChannel'] = useCallback(async (id) => {
    const res = await adminFetch<{ channel: GuardChannel }>(`/settings/channels/${id}/toggle`, {
      method: 'PATCH',
    });
    setDb((prev) => ({
      ...prev,
      guardChannels: prev.guardChannels.map((c) => (c.id === id ? res.channel : c)),
    }));
  }, []);

  const deleteGuardChannel: AppContextValue['deleteGuardChannel'] = useCallback(async (id) => {
    await adminFetch(`/settings/channels/${id}`, { method: 'DELETE' });
    setDb((prev) => ({
      ...prev,
      guardChannels: prev.guardChannels.filter((c) => c.id !== id),
    }));
  }, []);

  const moveGuardChannelPriority: AppContextValue['moveGuardChannelPriority'] = useCallback(
    async (id, direction) => {
      const res = await adminFetch<{ items: GuardChannel[] }>(`/settings/channels/${id}/priority`, {
        method: 'POST',
        body: JSON.stringify({ direction }),
      });
      setDb((prev) => ({ ...prev, guardChannels: res.items }));
    },
    []
  );

  const testGuardChannel: AppContextValue['testGuardChannel'] = useCallback(async (id) => {
    const res = await adminFetch<{
      ok: boolean;
      latency_ms: number;
      message: string;
      channel: GuardChannel;
    }>(`/settings/channels/${id}/test`, { method: 'POST' });
    setDb((prev) => ({
      ...prev,
      guardChannels: prev.guardChannels.map((c) => (c.id === id ? res.channel : c)),
    }));
    return { ok: res.ok, latency_ms: res.latency_ms, message: res.message };
  }, []);

  const createUser: AppContextValue['createUser'] = useCallback(async (payload) => {
    const res = await adminFetch<{ user: User }>('/settings/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setDb((prev) => ({ ...prev, users: [...prev.users, res.user] }));
  }, []);

  const updateUser: AppContextValue['updateUser'] = useCallback(async (id, patch) => {
    const res = await adminFetch<{ user: User }>(`/settings/users/${id}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
    setDb((prev) => ({
      ...prev,
      users: prev.users.map((u) => (u.id === id ? res.user : u)),
    }));
  }, []);

  const toggleUser: AppContextValue['toggleUser'] = useCallback(async (id) => {
    const res = await adminFetch<{ user: User }>(`/settings/users/${id}/toggle`, {
      method: 'PATCH',
    });
    setDb((prev) => ({
      ...prev,
      users: prev.users.map((u) => (u.id === id ? res.user : u)),
    }));
  }, []);

  const deleteUser: AppContextValue['deleteUser'] = useCallback(async (id) => {
    await adminFetch(`/settings/users/${id}`, { method: 'DELETE' });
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

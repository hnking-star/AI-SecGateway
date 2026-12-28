/**
 * Standard Control Plane API Client (`/api/v1/admin/*`)
 * Supports live backend mode when backend is available, and seamlessly operates
 * against the persistent localStorage Mock Service layer in sandbox mode.
 */

const API_BASE = '/api/v1/admin';

export interface ApiRequestOptions extends RequestInit {
  token?: string;
}

export async function adminFetch<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
  const token = options.token || localStorage.getItem('asg_jwt_token') || '';
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const resp = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`HTTP ${resp.status}: ${text}`);
  }
  return (await resp.json()) as T;
}

export const ADMIN_ENDPOINTS = {
  login: '/auth/login',
  me: '/auth/me',
  users: '/users',
  apps: '/apps',
  guardChannels: '/guard-channels',
  promptRules: '/prompt-guard/rules',
  promptConfig: '/prompt-guard/config',
  promptTest: '/prompt-guard/test',
  promptLogs: '/prompt-guard/logs',
  tools: '/tool-guard/tools',
  sqliRules: '/tool-guard/rules',
  toolTest: '/tool-guard/test',
  approvals: '/tool-guard/approvals',
  plugins: '/plugins',
  dlpRules: '/dlp-audit/rules',
  dlpTest: '/dlp-audit/dlp/test',
  dlpDecrypt: '/dlp-audit/dlp/decrypt',
  watermarks: '/dlp-audit/watermarks',
  watermarkEmbed: '/dlp-audit/watermarks/embed',
  auditLogs: '/audit/logs',
  auditVerify: '/audit/verify',
  auditTamper: '/audit/demo-tamper',
  auditRepair: '/audit/demo-repair',
  dashboardOverview: '/dashboard/overview',
} as const;

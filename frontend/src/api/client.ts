/**
 * AI-SecGateway 控制面 API 客户端 (/api/v1/admin/*)
 */

const API_BASE = '/api/v1/admin';
const TOKEN_KEY = 'asg_jwt_token';

export function getAuthToken(): string {
  return localStorage.getItem(TOKEN_KEY) || '';
}

export function setAuthToken(token: string): void {
  localStorage.setItem(TOKEN_KEY, token);
}

export function clearAuthToken(): void {
  localStorage.removeItem(TOKEN_KEY);
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export interface ApiRequestOptions extends RequestInit {
  token?: string;
}

export async function adminFetch<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
  const token = options.token ?? getAuthToken();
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
    let detail = `请求失败 (HTTP ${resp.status})`;
    try {
      const data = await resp.json();
      if (typeof data?.detail === 'string') {
        detail = data.detail;
      }
    } catch {
      const text = await resp.text();
      if (text) detail = text;
    }
    throw new ApiError(resp.status, detail);
  }

  return (await resp.json()) as T;
}

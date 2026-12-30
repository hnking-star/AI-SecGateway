/**
 * AI-SecGateway 标准 RESTful API 客户端 (/api/v1/*)
 */

const API_BASE = '/api/v1';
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

export function getGatewayOrigin(): string {
  const host = typeof window !== 'undefined' ? window.location.hostname : '127.0.0.1';
  const proto = typeof window !== 'undefined' ? window.location.protocol : 'http:';
  return `${proto}//${host}:8090`;
}

export function getGatewayCompatBaseUrl(appKey: string): string {
  return `${getGatewayOrigin()}/gw/${appKey}`;
}

export function getGatewayBaseUrl(appKey: string): string {
  return `${getGatewayOrigin()}/gw/${appKey}/v1`;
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

export interface PaginatedResult<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export async function apiFetch<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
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

  if (resp.status === 204) {
    return undefined as T;
  }

  // Read body stream exactly once to avoid iOS WebKit "Body is disturbed or locked"
  const rawText = await resp.text();
  let parsed: unknown = null;
  if (rawText) {
    try {
      parsed = JSON.parse(rawText);
    } catch {
      parsed = null;
    }
  }

  if (!resp.ok) {
    let detail = `请求失败 (HTTP ${resp.status})`;
    if (
      parsed &&
      typeof parsed === 'object' &&
      'detail' in parsed &&
      typeof (parsed as { detail?: unknown }).detail === 'string'
    ) {
      detail = (parsed as { detail: string }).detail;
    } else if (rawText.trim()) {
      detail = rawText.trim().slice(0, 200);
    } else if (resp.status >= 500) {
      detail = `后端服务暂不可用 (HTTP ${resp.status})，请检查网关后端是否已启动`;
    }
    throw new ApiError(resp.status, detail);
  }

  if (parsed !== null) {
    return parsed as T;
  }
  if (!rawText.trim()) {
    return {} as T;
  }
  throw new ApiError(resp.status, '后端返回了非法的 JSON 响应');
}

export const adminFetch = apiFetch;

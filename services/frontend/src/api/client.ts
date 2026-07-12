// Typed API client. One place that knows how to talk to the gateway: attaches
// the JWT, throws typed errors, and returns typed payloads. Components never
// touch fetch directly.

import type { Asset, Dashboard, Incident, AnalystReport } from './types';

const TOKEN_KEY = 'sentinel_token';

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}
export function setToken(token: string): void {
  localStorage.setItem(TOKEN_KEY, token);
}
export function clearToken(): void {
  localStorage.removeItem(TOKEN_KEY);
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(init.headers as Record<string, string>),
  };
  if (token) headers.Authorization = `Bearer ${token}`;

  const resp = await fetch(`/api/v1${path}`, { ...init, headers });
  if (resp.status === 401) {
    // A stale or expired token: drop it and bounce to login rather than leaving
    // the user stuck on a "failed to load" screen with a dead session.
    clearToken();
    if (window.location.pathname !== '/login') window.location.assign('/login');
    throw new ApiError(401, 'session expired');
  }
  if (!resp.ok) {
    throw new ApiError(resp.status, `${resp.status} ${resp.statusText}`);
  }
  return (await resp.json()) as T;
}

export async function login(username: string, password: string): Promise<string> {
  const body = new URLSearchParams({ username, password });
  const resp = await fetch('/api/v1/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });
  if (!resp.ok) throw new ApiError(resp.status, 'invalid credentials');
  const data = (await resp.json()) as { access_token: string };
  setToken(data.access_token);
  return data.access_token;
}

export const api = {
  dashboard: () => request<Dashboard>('/dashboard'),
  incidents: () => request<Incident[]>('/incidents'),
  incident: (id: string) =>
    request<{ incident: Incident; analysis: AnalystReport }>(`/incidents/${id}`),
  assets: () => request<Asset[]>('/assets'),
};

// WebSocket URL for the live incident feed (token in query — WS can't set headers).
export function incidentsSocketUrl(): string {
  const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
  return `${proto}://${window.location.host}/api/v1/ws/incidents?token=${getToken() ?? ''}`;
}

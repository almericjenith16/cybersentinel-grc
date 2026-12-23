import type { RoleName, UserProfile } from './types';

const API_BASE = '/api';

export function getStoredToken(): string {
  return window.localStorage.getItem('cs_token') || '';
}

export function getStoredRole(): RoleName {
  return (window.localStorage.getItem('cs_demo_role') as RoleName) || 'admin';
}

export function getSessionSarvamKey(): string {
  return window.sessionStorage.getItem('cs_sarvam_key') || '';
}

export function setSessionSarvamKey(key: string): void {
  if (key.trim()) {
    window.sessionStorage.setItem('cs_sarvam_key', key.trim());
  } else {
    window.sessionStorage.removeItem('cs_sarvam_key');
  }
}

export function setAuthSession(token: string, user: UserProfile): void {
  if (token) window.localStorage.setItem('cs_token', token);
  if (user) {
    window.localStorage.setItem('cs_user', JSON.stringify(user));
    window.localStorage.setItem('cs_demo_role', user.role);
  }
}

export function clearAuthSession(): void {
  window.localStorage.removeItem('cs_token');
  window.localStorage.removeItem('cs_user');
}

export async function apiRequest<T = any>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  const token = getStoredToken();
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  } else {
    headers.set('X-Demo-Role', getStoredRole());
  }
  const sarvamKey = getSessionSarvamKey();
  if (sarvamKey) {
    headers.set('X-Sarvam-Api-Key', sarvamKey);
  }
  if (!(options.body instanceof FormData) && options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const resp = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (!resp.ok) {
    let msg = `Request failed (${resp.status})`;
    try {
      const err = (await resp.json()) as { detail?: string };
      msg = err.detail || msg;
    } catch {
      // keep HTTP error message
    }
    throw new Error(msg);
  }

  const contentType = resp.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    return (await resp.json()) as T;
  }
  return (await resp.text()) as unknown as T;
}

export const SEVERITY_STYLES: Record<string, { pill: string; text: string; bar: string; icon: string }> = {
  Critical: {
    pill: 'bg-rose-500/15 text-rose-300 border border-rose-500/40',
    text: 'text-rose-400',
    bar: '#f43f5e',
    icon: '▲',
  },
  High: {
    pill: 'bg-orange-500/15 text-orange-300 border border-orange-500/40',
    text: 'text-orange-400',
    bar: '#fb923c',
    icon: '◆',
  },
  Medium: {
    pill: 'bg-amber-500/15 text-amber-300 border border-amber-500/40',
    text: 'text-amber-300',
    bar: '#fbbf24',
    icon: '●',
  },
  Low: {
    pill: 'bg-sky-500/15 text-sky-300 border border-sky-500/40',
    text: 'text-sky-400',
    bar: '#38bdf8',
    icon: '▪',
  },
  Verified: {
    pill: 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40',
    text: 'text-emerald-400',
    bar: '#10b981',
    icon: '✓',
  },
};

export function provenanceBadge(evidenceType: string): { label: string; cls: string } {
  if (evidenceType === 'ACTUAL_SCAN_EVIDENCE' || evidenceType === 'ACTUAL_SCAN') {
    return {
      label: 'ACTUAL SCAN EVIDENCE',
      cls: 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40',
    };
  }
  if (evidenceType === 'USER_REGISTERED') {
    return {
      label: 'USER REGISTERED',
      cls: 'bg-sky-500/15 text-sky-300 border border-sky-500/40',
    };
  }
  return {
    label: 'SAMPLE / LAB SIMULATION',
    cls: 'bg-indigo-500/15 text-indigo-300 border border-indigo-500/40',
  };
}

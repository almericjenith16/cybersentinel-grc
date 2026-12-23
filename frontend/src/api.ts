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
    pill: 'bg-[#e11d48] text-white border-[#9f1239]',
    text: 'text-[#be123c]',
    bar: '#e11d48',
    icon: '▲',
  },
  High: {
    pill: 'bg-[#ea580c] text-white border-[#9a3412]',
    text: 'text-[#c2410c]',
    bar: '#ea580c',
    icon: '◆',
  },
  Medium: {
    pill: 'bg-[#d97706] text-white border-[#92400e]',
    text: 'text-[#b45309]',
    bar: '#d97706',
    icon: '●',
  },
  Low: {
    pill: 'bg-[#2563eb] text-white border-[#1e40af]',
    text: 'text-[#1d4ed8]',
    bar: '#2563eb',
    icon: '▪',
  },
  Verified: {
    pill: 'bg-[#059669] text-white border-[#065f46]',
    text: 'text-[#047857]',
    bar: '#059669',
    icon: '✓',
  },
};

export function provenanceBadge(evidenceType: string): { label: string; cls: string } {
  if (evidenceType === 'ACTUAL_SCAN_EVIDENCE' || evidenceType === 'ACTUAL_SCAN') {
    return {
      label: 'ACTUAL SCAN EVIDENCE',
      cls: 'bg-[#059669] text-white',
    };
  }
  if (evidenceType === 'USER_REGISTERED') {
    return {
      label: 'USER REGISTERED',
      cls: 'bg-[#0891b2] text-white',
    };
  }
  return {
    label: 'SAMPLE / LAB SIMULATION',
    cls: 'bg-[#7c3aed] text-white',
  };
}

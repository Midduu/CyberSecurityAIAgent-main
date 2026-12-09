const TOKEN_KEY = 'cyberguard_token';

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

async function request<T>(url: string, options: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (!(options.body instanceof FormData) && options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(url, {
    ...options,
    headers,
    credentials: 'include',
  });

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const errJson = await res.json();
      detail = errJson.detail || errJson.message || detail;
    } catch {
      // ignore parse failure
    }
    throw new Error(detail);
  }
  return res.json();
}

export const api = {
  systemStatus: () => request<import('../types').SystemStatus>('/api/system/status'),

  signup: (data: {
    full_name: string;
    email: string;
    password: string;
    role: string;
    organization: string;
  }) => request<{ token: string; user: import('../types').User; settings: import('../types').UserSettings }>('/api/auth/signup', {
    method: 'POST',
    body: JSON.stringify(data),
  }),

  login: (data: { email: string; password: string }) =>
    request<{ token: string; user: import('../types').User; settings: import('../types').UserSettings }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  logout: () => request<{ status: string }>('/api/auth/logout', { method: 'POST' }),

  me: () => request<{ user: import('../types').User; settings: import('../types').UserSettings }>('/api/auth/me'),

  updateProfile: (data: { full_name: string; role: string; organization: string }) =>
    request<{ user: import('../types').User }>('/api/auth/profile', {
      method: 'PUT',
      body: JSON.stringify(data),
    }),

  updateSettings: (data: {
    preferred_mode: 'demo' | 'live';
    default_standards: string[];
    include_ml_detection: boolean;
  }) =>
    request<{ settings: import('../types').UserSettings }>('/api/auth/settings', {
      method: 'PUT',
      body: JSON.stringify(data),
    }),

  dashboardSummary: () => request<import('../types').DashboardSummary>('/api/dashboard/summary'),
  analytics: () => request<import('../types').AnalyticsData>('/api/analytics'),
  scans: (limit = 25) => request<{ scans: import('../types').ScanSummaryItem[] }>(`/api/scans?limit=${limit}`),
  scanDetail: (scanId: number) => request<{ scan: any }>(`/api/scans/${scanId}`),

  reports: () => request<{ reports: import('../types').ReportItem[] }>('/api/reports'),
  generateReport: (scanId: number) =>
    request<{ report: import('../types').ReportItem }>(`/api/reports/generate/${scanId}`, { method: 'POST' }),

  downloadReportBlob: async (reportId: number, fallbackName = `cyberguard_report_${reportId}.pdf`) => {
    const token = getStoredToken();
    const res = await fetch(`/api/reports/${reportId}/download`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      credentials: 'include',
    });
    if (!res.ok) {
      throw new Error('Failed to download PDF report.');
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fallbackName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },

  runLogMonitoring: (formData: FormData) =>
    request<any>('/api/agents/log-monitoring', { method: 'POST', body: formData }),

  runVulnScanner: (formData: FormData) =>
    request<any>('/api/agents/vulnerability-scanner', { method: 'POST', body: formData }),

  runThreatIntel: (payload: {
    query_text?: string;
    cve_id?: string;
    suspicious_ip?: string;
    scan_id?: number | null;
    mode?: string;
  }) =>
    request<any>('/api/agents/threat-intelligence', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  runPolicyChecker: (payload: {
    standards: string[];
    findings?: any[];
    scan_id?: number | null;
    use_sample_findings?: boolean;
    mode?: string;
  }) =>
    request<any>('/api/agents/policy-checker', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  runIncidentResponse: (payload: {
    events?: any[];
    findings?: any[];
    scan_id?: number | null;
    use_sample_data?: boolean;
    mode?: string;
  }) =>
    request<any>('/api/agents/incident-response', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  runOrchestration: (formData: FormData) =>
    request<any>('/api/orchestrate', { method: 'POST', body: formData }),
};

const API_BASE =
  import.meta.env.VITE_API_URL ||
  (typeof window !== 'undefined' && window.location.port !== '5173'
    ? window.location.origin
    : 'http://127.0.0.1:8000');

const TOKEN_KEY = 'secret_shield_jwt';

export function getStoredToken() {
  return localStorage.getItem(TOKEN_KEY) || '';
}

export function setStoredToken(token) {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

async function fetchJSON(url, options = {}) {
  const token = getStoredToken();
  const authHeader = token ? { Authorization: `Bearer ${token}` } : {};
  const res = await fetch(url, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...authHeader,
      ...(options.headers || {}),
    },
  });
  if (!res.ok) {
    let errorDetail = `Request failed: HTTP ${res.status}`;
    try {
      const err = await res.json();
      if (typeof err.detail === 'string') {
        errorDetail = err.detail;
      } else if (Array.isArray(err.detail)) {
        errorDetail = err.detail
          .map((d) => {
            const loc = Array.isArray(d.loc) ? d.loc.filter((p) => p !== 'body').join('.') : '';
            return loc ? `${loc}: ${d.msg}` : d.msg;
          })
          .join(' | ');
      } else if (err.detail && typeof err.detail === 'object') {
        errorDetail = err.detail.message || JSON.stringify(err.detail);
      }
    } catch {
      // ignore
    }
    throw new Error(errorDetail);
  }
  return res.json();
}

export const api = {
  getBaseUrl() {
    return API_BASE;
  },

  // Auth (Phase 2/3)
  async login(username, password) {
    const body = new URLSearchParams({ username, password });
    const res = await fetch(`${API_BASE}/api/v1/auth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `Login failed: HTTP ${res.status}`);
    }
    const data = await res.json();
    setStoredToken(data.access_token);
    return data;
  },

  logout() {
    setStoredToken('');
  },

  async getCaptcha() {
    return fetchJSON(`${API_BASE}/api/v1/auth/captcha`);
  },

  async signupRequestOtp(payload) {
    return fetchJSON(`${API_BASE}/api/v1/auth/signup/request-otp`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async signupVerifyOtp(payload) {
    const data = await fetchJSON(`${API_BASE}/api/v1/auth/signup/verify-otp`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setStoredToken(data.access_token);
    return data;
  },

  async loginWithCaptcha(payload) {
    const data = await fetchJSON(`${API_BASE}/api/v1/auth/login`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setStoredToken(data.access_token);
    return data;
  },

  async loginRequestOtp(payload) {
    return fetchJSON(`${API_BASE}/api/v1/auth/login/request-otp`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async loginVerifyOtp(payload) {
    const data = await fetchJSON(`${API_BASE}/api/v1/auth/login/verify-otp`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setStoredToken(data.access_token);
    return data;
  },

  async getMe() {
    return fetchJSON(`${API_BASE}/api/v1/auth/me`);
  },

  // Phase 1 & 2
  async getBackendHealth() {
    return fetchJSON(`${API_BASE}/health`);
  },

  async getVaultHealth() {
    return fetchJSON(`${API_BASE}/api/v1/vault/health`);
  },

  async getStats() {
    return fetchJSON(`${API_BASE}/api/v1/incidents/stats`);
  },

  async getIncidents(params = {}) {
    const query = new URLSearchParams();
    if (params.skip !== undefined) query.set('skip', params.skip);
    if (params.limit !== undefined) query.set('limit', params.limit);
    if (params.status) query.set('status', params.status);
    if (params.severity) query.set('severity', params.severity);
    if (params.repository) query.set('repository', params.repository);

    return fetchJSON(`${API_BASE}/api/v1/incidents?${query.toString()}`);
  },

  async getIncident(incidentId) {
    return fetchJSON(`${API_BASE}/api/v1/incidents/${incidentId}`);
  },

  async updateIncident(incidentId, data) {
    return fetchJSON(`${API_BASE}/api/v1/incidents/${incidentId}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    });
  },

  async rotateCredential(incidentId, payload = {}) {
    return fetchJSON(`${API_BASE}/api/v1/incidents/${incidentId}/rotate`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async getVaultSecret(incidentId) {
    return fetchJSON(`${API_BASE}/api/v1/incidents/${incidentId}/vault`);
  },

  // Phase 3 – Intelligence, Correlation, Remediation & False Positives
  async getCorrelatedIncidents(incidentId) {
    return fetchJSON(`${API_BASE}/api/v1/incidents/${incidentId}/correlated`);
  },

  async getCorrelationGroups() {
    return fetchJSON(`${API_BASE}/api/v1/correlations`);
  },

  async scanGitHistory(payload = { max_commits: 25 }) {
    return fetchJSON(`${API_BASE}/api/v1/git-history/scan`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async getGitHistoryFindings() {
    return fetchJSON(`${API_BASE}/api/v1/git-history/findings`);
  },

  async getRemediationPlan(incidentId) {
    return fetchJSON(`${API_BASE}/api/v1/incidents/${incidentId}/remediation/plan`);
  },

  async executeRemediation(incidentId, payload) {
    return fetchJSON(`${API_BASE}/api/v1/incidents/${incidentId}/remediation/execute`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async getRemediationAudit(incidentId) {
    return fetchJSON(`${API_BASE}/api/v1/incidents/${incidentId}/remediation/audit`);
  },

  async getFalsePositives(includeInactive = false) {
    return fetchJSON(`${API_BASE}/api/v1/false-positives?include_inactive=${includeInactive}`);
  },

  async createFalsePositiveRule(payload) {
    return fetchJSON(`${API_BASE}/api/v1/false-positives`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async deactivateFalsePositiveRule(ruleId) {
    return fetchJSON(`${API_BASE}/api/v1/false-positives/${ruleId}`, {
      method: 'DELETE',
    });
  },

  async markIncidentFalsePositive(incidentId, payload) {
    return fetchJSON(`${API_BASE}/api/v1/incidents/${incidentId}/false-positive`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },

  // Phase 4 – Monitoring & Reliability
  async getHealthLive() {
    return fetchJSON(`${API_BASE}/health/live`);
  },

  async getHealthReady() {
    return fetchJSON(`${API_BASE}/health/ready`);
  },

  async getMonitoringSummary() {
    return fetchJSON(`${API_BASE}/api/v1/monitoring/summary`);
  },

  // Phase 5 – Multi-User, Repositories, Scans & Analytics
  async register(username, email, password) {
    const data = await fetchJSON(`${API_BASE}/api/v1/auth/register`, {
      method: 'POST',
      body: JSON.stringify({ username, email: email || null, password }),
    });
    setStoredToken(data.access_token);
    return data;
  },

  async getAnalyticsOverview() {
    return fetchJSON(`${API_BASE}/api/v1/analytics/overview`);
  },

  async getRepositories() {
    return fetchJSON(`${API_BASE}/api/v1/repositories`);
  },

  async registerRepository(payload) {
    return fetchJSON(`${API_BASE}/api/v1/repositories`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async updateRepositoryConfig(repoId, payload) {
    return fetchJSON(`${API_BASE}/api/v1/repositories/${repoId}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    });
  },

  async disconnectRepository(repoId) {
    return fetchJSON(`${API_BASE}/api/v1/repositories/${repoId}`, {
      method: 'DELETE',
    });
  },

  async getScans(repositoryId = null) {
    const q = repositoryId ? `?repository_id=${repositoryId}` : '';
    return fetchJSON(`${API_BASE}/api/v1/scans${q}`);
  },

  async getScanDetail(scanId) {
    return fetchJSON(`${API_BASE}/api/v1/scans/${scanId}`);
  },

  async runScan(payload) {
    return fetchJSON(`${API_BASE}/api/v1/scans/run`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async scanGithubRepository(repoId, payload = {}) {
    return fetchJSON(`${API_BASE}/api/v1/repositories/${repoId}/scan-github`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async getRepoTree(repoId, path = '', ref = '', githubToken = '', refresh = false) {
    const q = new URLSearchParams();
    if (path) q.set('path', path);
    if (ref) q.set('ref', ref);
    if (refresh) q.set('refresh', 'true');
    const qs = q.toString() ? `?${q.toString()}` : '';
    const headers = githubToken ? { 'X-GitHub-Token': githubToken } : {};
    return fetchJSON(`${API_BASE}/api/v1/repositories/${repoId}/tree${qs}`, { headers });
  },

  async getRepoFile(repoId, path, ref = '', githubToken = '', refresh = false) {
    const q = new URLSearchParams({ path });
    if (ref) q.set('ref', ref);
    if (refresh) q.set('refresh', 'true');
    const headers = githubToken ? { 'X-GitHub-Token': githubToken } : {};
    return fetchJSON(`${API_BASE}/api/v1/repositories/${repoId}/file?${q.toString()}`, { headers });
  },

  async getEditableRepoFile(repoId, path, ref = '', githubToken = '') {
    const q = new URLSearchParams({ path });
    if (ref) q.set('ref', ref);
    const headers = githubToken ? { 'X-GitHub-Token': githubToken } : {};
    return fetchJSON(`${API_BASE}/api/v1/repositories/${repoId}/file/editable?${q.toString()}`, { headers });
  },

  async scanRepoFilePreview(repoId, payload) {
    return fetchJSON(`${API_BASE}/api/v1/repositories/${repoId}/file/scan-preview`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async commitRepoFile(repoId, payload, githubToken = '') {
    const headers = githubToken ? { 'X-GitHub-Token': githubToken } : {};
    return fetchJSON(`${API_BASE}/api/v1/repositories/${repoId}/file/commit`, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });
  },

  async getRepoCommits(repoId, branch = '', githubToken = '') {
    const q = branch ? `?branch=${encodeURIComponent(branch)}` : '';
    const headers = githubToken ? { 'X-GitHub-Token': githubToken } : {};
    return fetchJSON(`${API_BASE}/api/v1/repositories/${repoId}/commits${q}`, { headers });
  },

  async getRepoPulls(repoId, state = 'all', githubToken = '') {
    const q = `?state=${encodeURIComponent(state)}`;
    const headers = githubToken ? { 'X-GitHub-Token': githubToken } : {};
    return fetchJSON(`${API_BASE}/api/v1/repositories/${repoId}/pulls${q}`, { headers });
  },

  async createRemediationPR(repoId, payload) {
    return fetchJSON(`${API_BASE}/api/v1/repositories/${repoId}/remediate-pr`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async getGitHubAppStatus() {
    return fetchJSON(`${API_BASE}/api/v1/github-app/status`);
  },
};

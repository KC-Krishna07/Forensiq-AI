const API = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000';
export const TOKEN_STORAGE_KEY = 'forensiq_token';

async function request(path, options = {}) {
  const headers = new Headers(options.headers || {});
  const token = localStorage.getItem(TOKEN_STORAGE_KEY);
  if (token) headers.set('Authorization', `Bearer ${token}`);
  const response = await fetch(`${API}${path}`, { ...options, headers });
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const data = await response.json();
      if (typeof data.detail === 'string') message = data.detail;
      else if (Array.isArray(data.detail)) {
        message = data.detail.map(issue => issue.msg).filter(Boolean).join(' ') || message;
      }
    } catch {}
    if (response.status === 401 && token) {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
      window.dispatchEvent(new Event('forensiq:unauthorized'));
    }
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }
  return response;
}
export async function get(path) { return (await request(path)).json(); }
export async function post(path, body) {
  const options = { method: 'POST' };
  if (body !== undefined) {
    options.headers = { 'Content-Type': 'application/json' };
    options.body = JSON.stringify(body);
  }
  return (await request(path, options)).json();
}
export async function del(path) {
  return (await request(path, { method: 'DELETE' })).json();
}
export async function upload(file, caseId = 1) {
  const form = new FormData(); form.append('file', file); form.append('case_id', String(caseId));
  return (await request('/api/evidence/upload', { method: 'POST', body: form })).json();
}
export async function download(path) {
  const response = await request(path); return response.blob();
}
export { API };

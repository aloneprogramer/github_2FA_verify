/**
 * 后端 API 客户端（前后端分离：跨源访问独立 Java 8 后端）。
 *
 * API_BASE 来自 /config.js 的 window.GITHUB_2FA_CONFIG.apiBase：
 *   - 独立前端静态服务（frontend/server.js）按 --api-base 动态生成 /config.js；
 *   - 静态托管时可修改 frontend/config.js。
 * 后端通过 CORS 白名单允许当前前端来源，POST 请求由浏览器自动发起 OPTIONS 预检。
 */

const DEFAULT_API_BASE = 'http://127.0.0.1:8080';

function resolveApiBase() {
  const config = window.GITHUB_2FA_CONFIG;
  const raw = config && typeof config.apiBase === 'string' ? config.apiBase.trim() : '';
  const base = raw || DEFAULT_API_BASE;
  return base.replace(/\/+$/, '');
}

export const API_BASE = resolveApiBase();

export function apiUrl(path) {
  return API_BASE + path;
}

export class ApiError extends Error {
  constructor(message, code, status) {
    super(message);
    this.name = 'ApiError';
    this.code = code || 'UNKNOWN_ERROR';
    this.status = typeof status === 'number' ? status : 0;
  }
}

async function request(path, options) {
  const opts = options || {};
  const method = opts.method || 'GET';
  const hasBody = opts.body !== undefined;
  const controller = new AbortController();
  const timeoutMs = typeof opts.timeoutMs === 'number' ? opts.timeoutMs : 8000;
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let response;
  try {
    response = await fetch(apiUrl(path), {
      method,
      mode: 'cors',
      headers: hasBody
        ? { 'Content-Type': 'application/json', 'Accept': 'application/json' }
        : { 'Accept': 'application/json' },
      body: hasBody ? JSON.stringify(opts.body) : undefined,
      cache: 'no-store',
      signal: controller.signal
    });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw new ApiError('后端服务响应超时，请确认 Java 8 后端正在运行（' + API_BASE + '）。', 'TIMEOUT', 0);
    }
    throw new ApiError('无法连接后端 Java 服务（' + API_BASE + '），请确认前后端服务均已启动（scripts/run.sh 或 scripts/run-backend.sh）。', 'NETWORK_ERROR', 0);
  } finally {
    clearTimeout(timer);
  }

  let text = '';
  try {
    text = await response.text();
  } catch (err) {
    throw new ApiError('读取后端服务响应失败。', 'NETWORK_ERROR', 0);
  }

  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch (err) {
      data = null;
    }
  }

  if (!response.ok) {
    const apiError = data && data.error ? data.error : null;
    throw new ApiError(
      apiError && apiError.message ? apiError.message : '请求失败（HTTP ' + response.status + '）',
      apiError && apiError.code ? apiError.code : 'HTTP_ERROR',
      response.status
    );
  }
  if (data === null || typeof data !== 'object') {
    throw new ApiError('后端服务返回了无法解析的数据。', 'INVALID_RESPONSE', response.status);
  }
  return data;
}

export const Api = {
  health() {
    return request('/api/health');
  },
  generate(secret, timestamp) {
    const body = timestamp === undefined ? { secret } : { secret, timestamp };
    return request('/api/totp/generate', { method: 'POST', body });
  },
  verify(payload) {
    return request('/api/github/verify', {
      method: 'POST',
      body: { secret: payload.secret, code: payload.code, window: payload.window }
    });
  },
  parseUri(uri) {
    return request('/api/totp/parse', { method: 'POST', body: { uri } });
  }
};

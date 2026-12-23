/**
 * 浏览器本地存储、数据校验与备份加解密。
 * 所有账号密钥仅保存在 localStorage；本模块不会发起任何网络请求。
 */

export const KEYS = Object.freeze({
  apps: 'gh2fa:apps:v1',
  history: 'gh2fa:history:v1',
  theme: 'gh2fa:theme'
});

export const COLORS = Object.freeze([
  '#1f883d', '#0969da', '#8250df', '#bf3989',
  '#cf222e', '#bc4c00', '#9a6700', '#1b7c83'
]);

export const DEMO_SECRET = 'JBSWY3DPEHPK3PXP';
export const MAX_APPS = 100;
export const MAX_HISTORY = 6;
export const MAX_IMPORT_APPS = 200;
export const BACKUP_FORMAT = 'github-2fa-backup';
export const BACKUP_VERSION = 1;
export const PBKDF2_ITERATIONS = 150000;
export const MIN_EXPORT_PASSWORD = 8;

const BASE32_RE = /^[A-Z2-7]+$/;
const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

export function normalizeName(raw, fallback) {
  const fb = fallback === undefined ? 'GitHub' : fallback;
  let value = raw === null || raw === undefined ? '' : String(raw);
  value = value.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/[\s\u00a0]+/g, ' ').trim();
  if (!value) {
    value = fb;
  }
  const points = Array.from(value);
  if (points.length > 80) {
    value = points.slice(0, 80).join('');
  }
  return value;
}

export function newId() {
  return 'a_' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
}

function normalizeSecretShallow(raw) {
  if (typeof raw !== 'string') {
    return '';
  }
  return raw.replace(/[\s\u00a0-]+/g, '').toUpperCase().replace(/=+$/, '');
}

function isPlausibleBase32(secret) {
  if (!secret || secret.length > 512 || !BASE32_RE.test(secret)) {
    return false;
  }
  const remainder = secret.length % 8;
  return remainder === 0 || remainder === 2 || remainder === 4 || remainder === 5 || remainder === 7;
}

export function loadApps() {
  let parsed;
  try {
    const raw = window.localStorage.getItem(KEYS.apps);
    if (!raw) {
      return [];
    }
    parsed = JSON.parse(raw);
  } catch (err) {
    return [];
  }
  if (!Array.isArray(parsed)) {
    return [];
  }
  const apps = [];
  const seenIds = new Set();
  for (let i = 0; i < parsed.length && apps.length < MAX_APPS; i++) {
    const item = parsed[i];
    if (!item || typeof item !== 'object') {
      continue;
    }
    const secret = normalizeSecretShallow(item.secret);
    if (!isPlausibleBase32(secret)) {
      continue;
    }
    let id = typeof item.id === 'string' && item.id.trim() ? item.id.trim().slice(0, 64) : newId();
    if (seenIds.has(id)) {
      id = newId();
    }
    seenIds.add(id);
    const color = typeof item.color === 'string' && HEX_COLOR_RE.test(item.color)
      ? item.color.toLowerCase()
      : COLORS[apps.length % COLORS.length];
    apps.push({
      id,
      name: normalizeName(item.name, 'GitHub'),
      secret,
      color,
      createdAt: typeof item.createdAt === 'number' && Number.isFinite(item.createdAt) && item.createdAt > 0
        ? item.createdAt
        : Date.now()
    });
  }
  return apps;
}

export function saveApps(apps) {
  try {
    window.localStorage.setItem(KEYS.apps, JSON.stringify(apps));
    return true;
  } catch (err) {
    return false;
  }
}

export function loadHistory() {
  let parsed;
  try {
    const raw = window.localStorage.getItem(KEYS.history);
    if (!raw) {
      return [];
    }
    parsed = JSON.parse(raw);
  } catch (err) {
    return [];
  }
  if (!Array.isArray(parsed)) {
    return [];
  }
  const items = [];
  for (let i = 0; i < parsed.length && items.length < MAX_HISTORY; i++) {
    const item = parsed[i];
    if (!item || typeof item !== 'object') {
      continue;
    }
    if (typeof item.valid !== 'boolean' || typeof item.checkedAt !== 'number' || !Number.isFinite(item.checkedAt)) {
      continue;
    }
    const windowValue = item.window === 0 || item.window === 1 || item.window === 2 ? item.window : 1;
    const offset = typeof item.matchedOffset === 'number' && Number.isInteger(item.matchedOffset)
      ? item.matchedOffset
      : null;
    items.push({
      name: normalizeName(item.name, 'GitHub'),
      valid: item.valid,
      matchedOffset: offset,
      window: windowValue,
      checkedAt: item.checkedAt
    });
  }
  return items;
}

export function saveHistory(items) {
  try {
    window.localStorage.setItem(KEYS.history, JSON.stringify(items));
    return true;
  } catch (err) {
    return false;
  }
}

// ------------------------------------------------------------------ 备份

function serializeApps(apps) {
  return apps.map((app) => ({
    name: app.name,
    secret: app.secret,
    color: app.color,
    createdAt: app.createdAt
  }));
}

export function buildPlainBackup(apps) {
  return {
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION,
    encrypted: false,
    exportedAt: new Date().toISOString(),
    apps: serializeApps(apps)
  };
}

function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + chunk, bytes.length)));
  }
  return btoa(binary);
}

function base64ToBytes(text) {
  if (typeof text !== 'string' || !text) {
    throw new Error('empty base64');
  }
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function webCryptoAvailable() {
  return !!(window.crypto && window.crypto.subtle && window.TextEncoder && window.TextDecoder);
}

export async function encryptBackup(apps, password) {
  if (!webCryptoAvailable()) {
    throw new Error('当前页面环境不支持浏览器加密（Web Crypto 不可用），请通过 http://127.0.0.1 或 http://localhost 访问。');
  }
  if (typeof password !== 'string' || password.length < MIN_EXPORT_PASSWORD) {
    throw new Error('加密密码至少需要 ' + MIN_EXPORT_PASSWORD + ' 位字符。');
  }
  const encoder = new TextEncoder();
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const baseKey = await window.crypto.subtle.importKey(
    'raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']
  );
  const key = await window.crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const inner = {
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION,
    exportedAt: new Date().toISOString(),
    apps: serializeApps(apps)
  };
  const cipherBuffer = await window.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    encoder.encode(JSON.stringify(inner))
  );
  return {
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION,
    encrypted: true,
    kdf: 'PBKDF2-SHA256',
    iterations: PBKDF2_ITERATIONS,
    cipher: 'AES-256-GCM',
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(cipherBuffer))
  };
}

export function inspectBackupText(text) {
  let obj;
  try {
    obj = JSON.parse(text);
  } catch (err) {
    throw new Error('备份文件不是有效的 JSON。');
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new Error('备份文件格式无效。');
  }
  if (obj.format !== BACKUP_FORMAT || obj.version !== BACKUP_VERSION) {
    throw new Error('不支持的备份文件格式或版本。');
  }
  if (obj.encrypted === true) {
    if (typeof obj.salt !== 'string' || typeof obj.iv !== 'string' || typeof obj.ciphertext !== 'string'
      || typeof obj.iterations !== 'number') {
      throw new Error('加密备份文件字段不完整或已损坏。');
    }
    if (!Number.isInteger(obj.iterations) || obj.iterations < 1000 || obj.iterations > 1000000) {
      throw new Error('加密备份的迭代次数不受支持。');
    }
    return { kind: 'encrypted', envelope: obj };
  }
  if (!Array.isArray(obj.apps)) {
    throw new Error('备份文件缺少有效的 apps 列表。');
  }
  return { kind: 'plain', apps: obj.apps };
}

export async function decryptBackup(envelope, password) {
  if (!webCryptoAvailable()) {
    const unavailable = new Error('当前页面环境不支持浏览器解密（Web Crypto 不可用）。');
    unavailable.code = 'CRYPTO_UNAVAILABLE';
    throw unavailable;
  }
  if (typeof password !== 'string' || !password) {
    const missing = new Error('请输入解密密码。');
    missing.code = 'PASSWORD_REQUIRED';
    throw missing;
  }
  const decoder = new TextDecoder();
  let plainBuffer;
  try {
    const salt = base64ToBytes(envelope.salt);
    const iv = base64ToBytes(envelope.iv);
    const ciphertext = base64ToBytes(envelope.ciphertext);
    if (iv.length !== 12 || salt.length < 8 || ciphertext.length < 16) {
      throw new Error('invalid encrypted payload');
    }
    const baseKey = await window.crypto.subtle.importKey(
      'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']
    );
    const key = await window.crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: envelope.iterations, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    plainBuffer = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  } catch (err) {
    const failed = new Error('无法解密备份：密码错误或文件已损坏。');
    failed.code = 'DECRYPT_FAILED';
    throw failed;
  }
  let inner;
  try {
    inner = JSON.parse(decoder.decode(new Uint8Array(plainBuffer)));
  } catch (err) {
    const failed = new Error('解密后的备份内容无效。');
    failed.code = 'DECRYPT_FAILED';
    throw failed;
  }
  if (!inner || typeof inner !== 'object' || inner.format !== BACKUP_FORMAT || inner.version !== BACKUP_VERSION
    || !Array.isArray(inner.apps)) {
    const failed = new Error('解密后的备份格式不受支持。');
    failed.code = 'DECRYPT_FAILED';
    throw failed;
  }
  return inner.apps;
}

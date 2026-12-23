/**
 * GitHub 2FA Validator — 前端主逻辑（原生 ES Modules，无构建步骤）。
 *
 * 安全约定：
 *  - 所有用户输入（账号名称、文件名、错误消息、校验历史等）一律通过 textContent 写入 DOM；
 *    仅在插入本地静态 SVG 图标 / 固定骨架 / 受信任库生成的二维码时使用 innerHTML。
 *  - 密钥仅保存在 localStorage；每次生成或校验通过跨源 API（CORS）发送给独立的 Java 8 后端服务。
 */

import { Api } from './api.js';
import {
  KEYS, COLORS, DEMO_SECRET, MAX_APPS, MAX_HISTORY, MAX_IMPORT_APPS,
  MIN_EXPORT_PASSWORD,
  loadApps, saveApps, loadHistory, saveHistory,
  buildPlainBackup, encryptBackup, inspectBackupText, decryptBackup,
  normalizeName, newId
} from './store.js';

const APP_VERSION = '1.1.2';
const PERIOD_MS = 30000;
const RING_RADIUS = 17.5;
const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS;

// ------------------------------------------------------------------ 图标

const ICON_PATHS = {
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  check: '<path d="M5 12l5 5L20 7"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  info: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
  alertTriangle: '<path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><path d="M12 9v4M12 17h.01"/>',
  loader: '<path d="M21 12a9 9 0 11-6.22-8.56"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/>',
  moon: '<path d="M21 12.8A9 9 0 1111.2 3 7 7 0 0021 12.8z"/>',
  eye: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  eyeOff: '<path d="M17.94 17.94A10.4 10.4 0 0112 19c-6.5 0-10-7-10-7a18 18 0 015.06-5.94M9.9 4.24A9.7 9.7 0 0112 4c6.5 0 10 7 10 7a18 18 0 01-2.16 3.19"/><path d="M14.12 14.12A3 3 0 019.88 9.88"/><path d="M2 2l20 20"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 010 2.83 2 2 0 01-2.83 0l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 01-2 2 2 2 0 01-2-2v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 01-2.83 0 2 2 0 010-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H3a2 2 0 01-2-2 2 2 0 012-2h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 010-2.83 2 2 0 012.83 0l.06.06a1.65 1.65 0 001.82.33H9a1.65 1.65 0 001-1.51V3a2 2 0 012-2 2 2 0 012 2v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 012.83 0 2 2 0 010 2.83l-.06.06a1.65 1.65 0 00-.33 1.82V9a1.65 1.65 0 001.51 1H21a2 2 0 012 2 2 2 0 01-2 2h-.09a1.65 1.65 0 00-1.51 1z"/>'
};

const GH_MARK_SVG = '<svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/></svg>';

function icon(name, size, extraClass) {
  const px = size || 18;
  const cls = extraClass ? 'icon ' + extraClass : 'icon';
  return '<svg class="' + cls + '" width="' + px + '" height="' + px + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (ICON_PATHS[name] || '') + '</svg>';
}

// ------------------------------------------------------------------ DOM 引用

const $ = (id) => document.getElementById(id);

const els = {
  ticker: $('ticker'), tickerFill: $('tickerFill'),
  searchInput: $('searchInput'),
  openVerifyBtn: $('openVerifyBtn'), openBackupBtn: $('openBackupBtn'), themeToggleBtn: $('themeToggleBtn'),
  accountCount: $('accountCount'), syncState: $('syncState'), syncText: $('syncText'),
  cardsGrid: $('cardsGrid'), emptyPanel: $('emptyPanel'), emptyAddBtn: $('emptyAddBtn'), demoBtn: $('demoBtn'),
  searchEmpty: $('searchEmpty'), searchEmptyTerm: $('searchEmptyTerm'), clearSearchBtn: $('clearSearchBtn'),
  toasts: $('toasts'), themeColorMeta: $('themeColorMeta'), versionLabel: $('versionLabel'),

  addModal: $('addModal'), tabManual: $('tabManual'), tabUri: $('tabUri'), tabScan: $('tabScan'),
  panelManual: $('panelManual'), panelUri: $('panelUri'), panelScan: $('panelScan'),
  manualForm: $('manualForm'), manualName: $('manualName'), manualSecret: $('manualSecret'),
  manualSecretToggle: $('manualSecretToggle'), manualError: $('manualError'), manualSubmit: $('manualSubmit'),
  uriInput: $('uriInput'), uriParseBtn: $('uriParseBtn'), uriError: $('uriError'), uriResult: $('uriResult'),
  uriResultStatusRow: $('uriResultStatusRow'), uriResultStatus: $('uriResultStatus'), uriName: $('uriName'),
  uriSecretPreview: $('uriSecretPreview'), uriParams: $('uriParams'), uriWarning: $('uriWarning'), uriAddBtn: $('uriAddBtn'),
  scanVideoWrap: $('scanVideoWrap'), scanVideo: $('scanVideo'), scanPlaceholder: $('scanPlaceholder'),
  scanFileInput: $('scanFileInput'), scanFileBtn: $('scanFileBtn'), scanCameraBtn: $('scanCameraBtn'),
  scanCameraLabel: $('scanCameraLabel'), scanStatus: $('scanStatus'), scanCanvas: $('scanCanvas'),

  configModal: $('configModal'), configQr: $('configQr'), configName: $('configName'), configSecret: $('configSecret'),
  configSecretToggle: $('configSecretToggle'), configSecretCopy: $('configSecretCopy'), configColors: $('configColors'),
  configError: $('configError'), configVerifyBtn: $('configVerifyBtn'), configCopyUriBtn: $('configCopyUriBtn'),
  configDeleteBtn: $('configDeleteBtn'), configSaveBtn: $('configSaveBtn'),

  verifyModal: $('verifyModal'), verifyForm: $('verifyForm'), verifyAccount: $('verifyAccount'),
  verifyManualSecretField: $('verifyManualSecretField'), verifyManualSecret: $('verifyManualSecret'),
  verifyCode: $('verifyCode'), verifyWindow: $('verifyWindow'), windowNote: $('windowNote'),
  verifyError: $('verifyError'), verifySubmit: $('verifySubmit'), verifyResult: $('verifyResult'),
  verifyHistory: $('verifyHistory'), historyList: $('historyList'), clearHistoryBtn: $('clearHistoryBtn'),

  backupModal: $('backupModal'), exportPlainBtn: $('exportPlainBtn'), exportPassword: $('exportPassword'),
  exportPasswordToggle: $('exportPasswordToggle'), exportEncryptedBtn: $('exportEncryptedBtn'), exportError: $('exportError'),
  importFileInput: $('importFileInput'), importFileBtn: $('importFileBtn'), importFileName: $('importFileName'),
  importPasswordField: $('importPasswordField'), importPassword: $('importPassword'),
  importRestoreBtn: $('importRestoreBtn'), importNotice: $('importNotice'), importError: $('importError'),

  confirmModal: $('confirmModal'), confirmTitle: $('confirmTitle'), confirmMessage: $('confirmMessage'),
  confirmCancelBtn: $('confirmCancelBtn'), confirmOkBtn: $('confirmOkBtn')
};

// ------------------------------------------------------------------ 状态

const state = {
  apps: [],
  history: [],
  codes: new Map(),
  serverOffset: 0,
  serviceOnline: false,
  syncing: false,
  lastSyncAt: 0,
  lastHealth: null,
  lastStep: null,
  searchQuery: ''
};

const cardRefs = new Map();
const modalStack = [];
let configDraft = null;
const verifyState = { submitting: false };
const addState = {
  activeTab: 'manual',
  parsed: null,
  cameraStream: null,
  cameraFrame: 0,
  scanLastAt: 0,
  scanBusy: false
};
const backupState = { pending: null };
let confirmAction = null;

// ------------------------------------------------------------------ 通用小工具

function createEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) {
    el.className = className;
  }
  if (text !== undefined) {
    el.textContent = text;
  }
  return el;
}

function pad2(value) {
  return String(value).padStart(2, '0');
}

function formatTime(timestamp) {
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) {
    return '--:--:--';
  }
  return pad2(date.getHours()) + ':' + pad2(date.getMinutes()) + ':' + pad2(date.getSeconds());
}

function formatCode(code) {
  return code ? code.slice(0, 3) + ' ' + code.slice(3) : '';
}

function formatSecret(secret) {
  return secret.replace(/(.{4})/g, '$1 ').trim();
}

function maskSecret(secret) {
  if (!secret) {
    return '•••• ••••';
  }
  if (secret.length <= 8) {
    return '•••• ••••';
  }
  return secret.slice(0, 4) + ' •••• •••• ' + secret.slice(-4);
}

function signed(value) {
  return (value > 0 ? '+' : '') + value;
}

function formatOffset(offsetMs) {
  const rounded = Math.round(offsetMs);
  if (Math.abs(rounded) < 1) {
    return '0 ms';
  }
  if (Math.abs(rounded) < 1000) {
    return (rounded > 0 ? '+' : '') + rounded + ' ms';
  }
  const seconds = offsetMs / 1000;
  return (seconds > 0 ? '+' : '') + seconds.toFixed(2) + ' s';
}

function formatJavaVersion(version) {
  if (!version) {
    return 'Java';
  }
  if (/^1\.8(\.|$)/.test(version)) {
    return 'Java 8';
  }
  const match = /^(\d+)/.exec(version);
  return match ? 'Java ' + match[1] : 'Java ' + version;
}

function prefersReducedMotion() {
  return !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
}

function getAppById(appId) {
  return state.apps.find((app) => app.id === appId) || null;
}

function nextColor(existingApps) {
  const apps = existingApps || state.apps;
  const used = new Set(apps.map((app) => app.color));
  return COLORS.find((color) => !used.has(color)) || COLORS[apps.length % COLORS.length];
}

function serverNow() {
  return Date.now() + state.serverOffset;
}

function activeStep() {
  if (state.lastStep !== null) {
    return state.lastStep;
  }
  return Math.floor(serverNow() / PERIOD_MS);
}

function currentTheme() {
  return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
}

// ------------------------------------------------------------------ Toast

function showToast(message, type, options) {
  const opts = options || {};
  const toastType = type || 'info';
  const duration = typeof opts.duration === 'number' ? opts.duration : 3600;
  const el = createEl('div', 'toast toast-' + toastType);
  const iconName = toastType === 'success' ? 'check' : toastType === 'error' ? 'x' : toastType === 'warning' ? 'alertTriangle' : 'info';
  el.innerHTML = '<span class="toast-icon">' + icon(iconName, 17) + '</span>'
    + '<span class="toast-msg"></span>'
    + '<button type="button" class="toast-close" aria-label="关闭通知">' + icon('x', 10) + '</button>'
    + '<span class="toast-timer"></span>';
  el.querySelector('.toast-msg').textContent = message;
  const timerEl = el.querySelector('.toast-timer');
  timerEl.style.animationDuration = duration + 'ms';
  let removed = false;
  let autoTimer = 0;
  const remove = () => {
    if (removed) {
      return;
    }
    removed = true;
    clearTimeout(autoTimer);
    el.classList.add('is-leaving');
    window.setTimeout(() => el.remove(), 180);
  };
  el.querySelector('.toast-close').addEventListener('click', remove);
  els.toasts.appendChild(el);
  while (els.toasts.children.length > 4) {
    els.toasts.firstElementChild.remove();
  }
  autoTimer = window.setTimeout(remove, duration);
}

// ------------------------------------------------------------------ 表单辅助

function showFormError(el, message) {
  el.textContent = message;
  el.hidden = false;
}

function clearFormError(el) {
  el.hidden = true;
  el.textContent = '';
}

function updateEyeButton(button, visible, noun) {
  button.innerHTML = icon(visible ? 'eyeOff' : 'eye', 16);
  button.setAttribute('aria-label', (visible ? '隐藏' : '显示') + noun);
  button.title = (visible ? '隐藏' : '显示') + noun;
}

function setBusy(button, busy, busyText) {
  if (busy) {
    if (!button.dataset.originalHtml) {
      button.dataset.originalHtml = button.innerHTML;
    }
    button.disabled = true;
    const holder = document.createElement('span');
    holder.style.display = 'inline-flex';
    holder.innerHTML = icon('loader', 16, 'icon-spin');
    button.replaceChildren(holder, document.createTextNode(busyText || '处理中…'));
  } else {
    button.disabled = false;
    if (button.dataset.originalHtml) {
      button.innerHTML = button.dataset.originalHtml;
      delete button.dataset.originalHtml;
    }
  }
}

// ------------------------------------------------------------------ 弹窗栈

function openModal(layer, options) {
  const opts = options || {};
  if (modalStack.some((entry) => entry.layer === layer)) {
    return;
  }
  const entry = {
    layer,
    lastFocus: document.activeElement,
    onBeforeClose: typeof opts.onBeforeClose === 'function' ? opts.onBeforeClose : null
  };
  modalStack.push(entry);
  layer.hidden = false;
  layer.style.zIndex = String(500 + modalStack.length * 10);
  document.body.classList.add('modal-open');
  const focusTarget = opts.initialFocus || layer.querySelector('.modal');
  focusElement(focusTarget);
}

function focusElement(target) {
  if (!target || typeof target.focus !== 'function') {
    return;
  }
  try {
    target.focus({ preventScroll: true });
  } catch (err) {
    try {
      target.focus();
    } catch (ignored) {
      // 忽略不可聚焦元素的异常
    }
  }
}

function closeModal(layer) {
  const index = modalStack.findIndex((entry) => entry.layer === layer);
  if (index < 0) {
    return;
  }
  const entry = modalStack[index];
  if (entry.onBeforeClose) {
    try {
      entry.onBeforeClose();
    } catch (err) {
      // 清理失败不阻断关闭
    }
  }
  modalStack.splice(index, 1);
  layer.hidden = true;
  layer.style.zIndex = '';
  if (modalStack.length === 0) {
    document.body.classList.remove('modal-open');
    const target = entry.lastFocus;
    if (target && typeof target.focus === 'function' && document.contains(target)) {
      focusElement(target);
    }
  } else {
    const top = modalStack[modalStack.length - 1];
    focusElement(top.layer.querySelector('.modal'));
  }
}

function closeTopModal() {
  if (modalStack.length > 0) {
    closeModal(modalStack[modalStack.length - 1].layer);
  }
}

function trapFocus(event) {
  const entry = modalStack[modalStack.length - 1];
  if (!entry) {
    return;
  }
  const modal = entry.layer.querySelector('.modal');
  if (!modal) {
    return;
  }
  const focusable = Array.from(modal.querySelectorAll(
    'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
  )).filter((el) => !el.hidden && el.offsetParent !== null);
  if (focusable.length === 0) {
    event.preventDefault();
    modal.focus();
    return;
  }
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  const active = document.activeElement;
  if (event.shiftKey) {
    if (active === first || active === modal || !modal.contains(active)) {
      event.preventDefault();
      last.focus();
    }
  } else if (active === last || active === modal || !modal.contains(active)) {
    event.preventDefault();
    first.focus();
  }
}

// ------------------------------------------------------------------ 时钟同步

function updateSyncUI() {
  const el = els.syncState;
  el.classList.remove('is-online', 'is-offline', 'is-warn', 'is-loading');
  if (state.syncing && !state.serviceOnline) {
    el.classList.add('is-loading');
    els.syncText.textContent = '正在连接后端服务…';
    return;
  }
  if (!state.serviceOnline) {
    el.classList.add('is-offline');
    els.syncText.textContent = '后端未连接 · 点击重试';
    return;
  }
  const javaLabel = formatJavaVersion(state.lastHealth && state.lastHealth.javaVersion);
  if (Math.abs(state.serverOffset) > 3000) {
    el.classList.add('is-warn');
    els.syncText.textContent = '后端在线 · 时钟偏差 ' + formatOffset(state.serverOffset) + '，请校准系统时间';
  } else {
    el.classList.add('is-online');
    els.syncText.textContent = '后端在线 · ' + javaLabel + ' · 时钟偏差 ' + formatOffset(state.serverOffset);
  }
}

async function syncClock(options) {
  const opts = options || {};
  if (state.syncing) {
    return state.serviceOnline;
  }
  state.syncing = true;
  if (!state.serviceOnline) {
    updateSyncUI();
  }
  const t0 = Date.now();
  try {
    const health = await Api.health();
    const t1 = Date.now();
    if (!health || typeof health.serverTime !== 'number') {
      throw new Error('健康检查返回格式异常。');
    }
    state.serverOffset = health.serverTime - (t0 + t1) / 2;
    state.serviceOnline = true;
    state.lastSyncAt = Date.now();
    state.lastHealth = health;
    if (health.version) {
      els.versionLabel.textContent = 'v' + health.version;
    }
    state.syncing = false;
    updateSyncUI();
    return true;
  } catch (err) {
    state.serviceOnline = false;
    state.syncing = false;
    updateSyncUI();
    if (!opts.silent) {
      showToast((err && err.message) ? err.message : '无法连接本地 Java 后端服务。', 'error');
    }
    return false;
  }
}

// ------------------------------------------------------------------ 验证码卡片

function computeCardView(entry, step) {
  if (!entry) {
    return { state: 'loading' };
  }
  if (entry.data && !entry.error) {
    const data = entry.data;
    if (data.counter === step) {
      return { state: 'ready', code: data.code, next: data.nextCode };
    }
    if (data.counter === step - 1) {
      // 刚跨过 30 秒边界：先把上一窗返回的 nextCode 提升为当前码，等待新请求返回
      return { state: 'ready', code: data.nextCode, next: null };
    }
  }
  if (entry.error) {
    return { state: 'error', error: entry.error };
  }
  return { state: 'loading' };
}

function updateCardCodeUI(appId) {
  const refs = cardRefs.get(appId);
  if (!refs) {
    return;
  }
  const view = computeCardView(state.codes.get(appId), activeStep());
  refs.root.classList.toggle('is-error', view.state === 'error');
  refs.codeBtn.classList.remove('is-loading', 'is-error');
  if (view.state === 'error') {
    refs.codeBtn.classList.add('is-error');
    refs.codeBtn.textContent = '生成失败';
    refs.codeBtn.title = (view.error || '验证码生成失败') + '（点击重试）';
    refs.codeBtn.setAttribute('aria-label', '验证码生成失败，点击重试');
    refs.nextBtn.disabled = true;
    refs.nextCodeEl.textContent = '— — —';
    refs.nextBtn.setAttribute('aria-label', '验证码暂不可用');
  } else if (view.state === 'loading') {
    refs.codeBtn.classList.add('is-loading');
    refs.codeBtn.textContent = '••• •••';
    refs.codeBtn.title = '正在生成验证码…';
    refs.codeBtn.setAttribute('aria-label', '验证码生成中');
    refs.nextBtn.disabled = true;
    refs.nextCodeEl.textContent = '••• •••';
    refs.nextBtn.setAttribute('aria-label', '下一个验证码生成中');
  } else {
    refs.codeBtn.textContent = formatCode(view.code);
    refs.codeBtn.title = '点击复制当前验证码';
    refs.codeBtn.setAttribute('aria-label', '复制验证码 ' + view.code);
    if (view.next) {
      refs.nextCodeEl.textContent = formatCode(view.next);
      refs.nextBtn.disabled = false;
      refs.nextBtn.setAttribute('aria-label', '复制下一个验证码 ' + view.next);
    } else {
      refs.nextCodeEl.textContent = '••• •••';
      refs.nextBtn.disabled = true;
      refs.nextBtn.setAttribute('aria-label', '下一个验证码获取中');
    }
  }
}

function buildCard(app) {
  const card = document.createElement('article');
  card.className = 'code-card';
  card.dataset.id = app.id;
  card.style.setProperty('--stripe', app.color);
  card.innerHTML = ''
    + '<span class="code-stripe" aria-hidden="true"></span>'
    + '<div class="code-card-head">'
    + '  <span class="gh-mark" aria-hidden="true">' + GH_MARK_SVG + '</span>'
    + '  <span class="code-name"></span>'
    + '  <button type="button" class="gear-btn" data-action="config" title="配置账号">' + icon('gear', 16) + '</button>'
    + '</div>'
    + '<div class="code-main">'
    + '  <button type="button" class="code-btn is-loading" data-action="copy-code" aria-label="验证码生成中">••• •••</button>'
    + '  <span class="ring" aria-hidden="true">'
    + '    <svg viewBox="0 0 42 42"><circle class="ring-track" cx="21" cy="21" r="' + RING_RADIUS + '"/><circle class="ring-progress" cx="21" cy="21" r="' + RING_RADIUS + '"/></svg>'
    + '    <span class="ring-num">30</span>'
    + '  </span>'
    + '</div>'
    + '<div class="code-sub">'
    + '  <button type="button" class="next-btn" data-action="copy-next" disabled>下一个 <b>••• •••</b></button>'
    + '  <span class="copy-hint">点击复制</span>'
    + '</div>';

  const nameEl = card.querySelector('.code-name');
  nameEl.textContent = app.name;
  nameEl.title = app.name;
  const gearBtn = card.querySelector('.gear-btn');
  gearBtn.setAttribute('aria-label', '配置账号 ' + app.name);
  const refs = {
    root: card,
    nameEl,
    gearBtn,
    codeBtn: card.querySelector('.code-btn'),
    nextBtn: card.querySelector('.next-btn'),
    nextCodeEl: card.querySelector('.next-btn b'),
    ring: card.querySelector('.ring'),
    ringProgress: card.querySelector('.ring-progress'),
    ringNum: card.querySelector('.ring-num')
  };
  refs.ringProgress.style.strokeDasharray = RING_CIRCUMFERENCE.toFixed(2);
  refs.ringProgress.style.strokeDashoffset = '0';
  return refs;
}

function renderCards() {
  cardRefs.clear();
  els.cardsGrid.replaceChildren();

  const adder = document.createElement('button');
  adder.type = 'button';
  adder.className = 'adder';
  adder.id = 'addTileBtn';
  adder.setAttribute('aria-label', '添加 GitHub 账号');
  adder.innerHTML = '<svg class="adder-plus" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>'
    + '<span class="adder-label">添加 GitHub 账号</span>';
  adder.addEventListener('click', () => openAddModal());
  els.cardsGrid.appendChild(adder);

  const fragment = document.createDocumentFragment();
  for (const app of state.apps) {
    const refs = buildCard(app);
    cardRefs.set(app.id, refs);
    fragment.appendChild(refs.root);
  }
  els.cardsGrid.appendChild(fragment);
  for (const app of state.apps) {
    updateCardCodeUI(app.id);
  }
  applySearchFilter();
}

async function refreshCard(app, attempt) {
  const tries = typeof attempt === 'number' ? attempt : 0;
  if (!state.apps.some((item) => item.id === app.id && item.secret === app.secret)) {
    return;
  }
  const entry = state.codes.get(app.id) || {};
  entry.error = null;
  entry.loading = true;
  state.codes.set(app.id, entry);
  updateCardCodeUI(app.id);
  try {
    const data = await Api.generate(app.secret);
    if (!state.apps.some((item) => item.id === app.id && item.secret === app.secret)) {
      return;
    }
    const current = state.codes.get(app.id) || {};
    current.data = data;
    current.loading = false;
    current.error = null;
    state.codes.set(app.id, current);
    updateCardCodeUI(app.id);
    const stepNow = activeStep();
    if (data.counter < stepNow && tries < 4) {
      window.setTimeout(() => {
        if (state.apps.some((item) => item.id === app.id && item.secret === app.secret)) {
          refreshCard(app, tries + 1);
        }
      }, 140);
    }
  } catch (err) {
    if (!state.apps.some((item) => item.id === app.id && item.secret === app.secret)) {
      return;
    }
    if (!err || !err.status) {
      state.serviceOnline = false;
      updateSyncUI();
    }
    const current = state.codes.get(app.id) || {};
    current.loading = false;
    current.error = (err && err.message) ? err.message : '验证码生成失败';
    state.codes.set(app.id, current);
    updateCardCodeUI(app.id);
  }
}

function markAllCodesError(message) {
  for (const app of state.apps) {
    state.codes.set(app.id, { loading: false, error: message, data: null });
    updateCardCodeUI(app.id);
  }
}

async function refreshAllCodes() {
  if (state.apps.length === 0) {
    return;
  }
  if (!state.serviceOnline) {
    const ok = await syncClock({ silent: true });
    if (!ok) {
      markAllCodesError('后端未连接');
      return;
    }
  }
  for (const app of state.apps) {
    refreshCard(app);
  }
}

function applySearchFilter() {
  const query = state.searchQuery.trim();
  const lowered = query.toLowerCase();
  const compact = lowered.replace(/[\s-]+/g, '');
  let shown = 0;
  for (const app of state.apps) {
    const refs = cardRefs.get(app.id);
    if (!refs) {
      continue;
    }
    const nameLower = app.name.toLowerCase();
    const secretLower = app.secret.toLowerCase();
    const match = !query || nameLower.includes(lowered) || nameLower.includes(compact) || secretLower.includes(compact);
    refs.root.hidden = !match;
    if (match) {
      shown++;
    }
  }
  const total = state.apps.length;
  const searchWrap = els.searchInput.closest('.search-wrap');
  if (searchWrap) {
    searchWrap.classList.toggle('has-value', !!els.searchInput.value);
  }
  els.accountCount.textContent = query ? shown + ' / ' + total + ' 个账号' : total + ' 个账号';
  els.emptyPanel.hidden = total > 0;
  const noResult = total > 0 && !!query && shown === 0;
  els.searchEmpty.hidden = !noResult;
  if (noResult) {
    els.searchEmptyTerm.textContent = query;
  }
}

// ------------------------------------------------------------------ 实时倒计时

function updateLiveUI(remMs) {
  let remainingMs = typeof remMs === 'number' ? remMs : PERIOD_MS - (serverNow() % PERIOD_MS);
  if (!(remainingMs > 0)) {
    remainingMs = PERIOD_MS;
  }
  if (remainingMs > PERIOD_MS) {
    remainingMs = PERIOD_MS;
  }
  const fraction = remainingMs / PERIOD_MS;
  const ending = remainingMs <= 5000;
  els.tickerFill.style.width = (fraction * 100).toFixed(2) + '%';
  els.ticker.classList.toggle('is-ending', ending);
  const remainingSeconds = Math.max(1, Math.ceil(remainingMs / 1000));
  const dashOffset = (RING_CIRCUMFERENCE * (1 - fraction)).toFixed(2);
  for (const refs of cardRefs.values()) {
    refs.ringProgress.style.strokeDashoffset = dashOffset;
    refs.ringNum.textContent = String(remainingSeconds);
    refs.ring.classList.toggle('is-ending', ending);
  }
}

function frame() {
  const now = serverNow();
  const step = Math.floor(now / PERIOD_MS);
  const remMs = PERIOD_MS - (now % PERIOD_MS);
  updateLiveUI(remMs);
  if (state.lastStep === null) {
    state.lastStep = step;
  } else if (step !== state.lastStep) {
    state.lastStep = step;
    for (const app of state.apps) {
      updateCardCodeUI(app.id);
    }
    refreshAllCodes();
  }
  window.requestAnimationFrame(frame);
}

// ------------------------------------------------------------------ 剪贴板与卡片操作

async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch (err) {
    // 继续走降级方案
  }
  try {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.top = '-1000px';
    area.style.left = '-1000px';
    document.body.appendChild(area);
    area.focus();
    area.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (err) {
      ok = false;
    }
    area.remove();
    return ok;
  } catch (err) {
    return false;
  }
}

async function retryCardById(appId) {
  const app = getAppById(appId);
  if (!app) {
    return;
  }
  const ok = await syncClock({ silent: true });
  if (ok) {
    await refreshCard(app);
  } else {
    showToast('无法连接后端服务，请确认 Java 后端正在运行后重试。', 'error');
  }
}

async function copyCurrentCode(appId) {
  const app = getAppById(appId);
  if (!app) {
    return;
  }
  const view = computeCardView(state.codes.get(appId), activeStep());
  if (view.state === 'error') {
    await retryCardById(appId);
    return;
  }
  if (view.state !== 'ready') {
    showToast('验证码还在生成中，请稍候。', 'info', { duration: 1800 });
    return;
  }
  const ok = await copyText(view.code);
  if (ok) {
    showToast('已复制 ' + app.name + ' 的验证码', 'success', { duration: 2400 });
  } else {
    showToast('复制失败，请手动选择验证码复制。', 'error');
  }
}

async function copyNextCode(appId) {
  const app = getAppById(appId);
  if (!app) {
    return;
  }
  const view = computeCardView(state.codes.get(appId), activeStep());
  if (view.state === 'error') {
    await retryCardById(appId);
    return;
  }
  if (view.state !== 'ready' || !view.next) {
    showToast('下一个验证码正在生成，请稍候再试。', 'info', { duration: 1800 });
    return;
  }
  const ok = await copyText(view.next);
  if (ok) {
    showToast('已复制 ' + app.name + ' 的下一个验证码', 'success', { duration: 2400 });
  } else {
    showToast('复制失败，请手动选择验证码复制。', 'error');
  }
}

// ------------------------------------------------------------------ otpauth / 二维码工具

function accountLabelForQr(name) {
  const value = String(name || '').trim();
  if (!value || /^github$/i.test(value)) {
    return 'GitHub';
  }
  const match = value.match(/^github(?:\s*[·:\-]\s*|\s+)(.+)$/i);
  if (match && match[1] && match[1].trim()) {
    return match[1].trim();
  }
  return value;
}

function buildOtpauthUri(app) {
  const label = 'GitHub:' + accountLabelForQr(app.name);
  return 'otpauth://totp/' + encodeURIComponent(label)
    + '?issuer=GitHub&secret=' + encodeURIComponent(app.secret)
    + '&algorithm=SHA1&digits=6&period=30';
}

function renderQr(container, text) {
  if (typeof window.qrcode !== 'function') {
    container.replaceChildren(createEl('div', 'qr-error', '二维码组件未加载，请刷新页面重试。'));
    return;
  }
  try {
    const qr = window.qrcode(0, 'M');
    qr.addData(text, 'Byte');
    qr.make();
    container.innerHTML = qr.createSvgTag({
      cellSize: 6,
      margin: 4,
      scalable: true,
      alt: { text: 'GitHub 2FA otpauth 二维码' }
    });
  } catch (err) {
    container.replaceChildren(createEl('div', 'qr-error', '二维码生成失败。'));
  }
}

// ------------------------------------------------------------------ 添加账号

function setScanStatus(message, type) {
  if (!message) {
    els.scanStatus.hidden = true;
    els.scanStatus.textContent = '';
    els.scanStatus.classList.remove('is-error', 'is-success');
    return;
  }
  els.scanStatus.hidden = false;
  els.scanStatus.textContent = message;
  els.scanStatus.classList.toggle('is-error', type === 'error');
  els.scanStatus.classList.toggle('is-success', type === 'success');
}

function setScanCameraUI(active) {
  els.scanVideoWrap.hidden = !active;
  els.scanPlaceholder.hidden = active;
  els.scanCameraLabel.textContent = active ? '关闭摄像头' : '开启摄像头';
  els.scanCameraBtn.classList.toggle('btn-primary', active);
  els.scanCameraBtn.classList.toggle('btn-secondary', !active);
}

function stopCamera() {
  if (addState.cameraFrame) {
    window.cancelAnimationFrame(addState.cameraFrame);
    addState.cameraFrame = 0;
  }
  if (addState.cameraStream) {
    try {
      addState.cameraStream.getTracks().forEach((track) => track.stop());
    } catch (err) {
      // 忽略停止异常
    }
    addState.cameraStream = null;
  }
  try {
    els.scanVideo.pause();
  } catch (err) {
    // 忽略
  }
  els.scanVideo.srcObject = null;
  addState.scanBusy = false;
  setScanCameraUI(false);
}

function cleanupAddModal() {
  stopCamera();
  addState.parsed = null;
  setScanStatus('', null);
  els.scanFileInput.value = '';
}

function setTab(tab, focusTab) {
  addState.activeTab = tab;
  if (tab !== 'scan') {
    stopCamera();
  }
  setScanStatus('', null);
  const tabs = [
    [els.tabManual, 'manual', els.panelManual],
    [els.tabUri, 'uri', els.panelUri],
    [els.tabScan, 'scan', els.panelScan]
  ];
  for (const [button, name, panel] of tabs) {
    const active = name === tab;
    button.classList.toggle('is-active', active);
    button.setAttribute('aria-selected', active ? 'true' : 'false');
    button.tabIndex = active ? 0 : -1;
    panel.hidden = !active;
  }
  if (focusTab) {
    const target = tab === 'manual' ? els.tabManual : tab === 'uri' ? els.tabUri : els.tabScan;
    target.focus();
  }
}

function openAddModal(options) {
  const opts = options || {};
  const tab = opts.tab === 'uri' || opts.tab === 'scan' ? opts.tab : 'manual';

  els.manualForm.reset();
  els.manualSecret.type = 'password';
  updateEyeButton(els.manualSecretToggle, false, '密钥');
  clearFormError(els.manualError);
  els.uriInput.value = '';
  els.uriName.value = '';
  clearFormError(els.uriError);
  els.uriResult.hidden = true;
  els.uriResult.classList.remove('is-incompatible');
  els.uriWarning.hidden = true;
  els.uriAddBtn.disabled = false;
  addState.parsed = null;
  stopCamera();
  setScanStatus('', null);
  els.scanFileInput.value = '';

  if (opts.prefill) {
    if (opts.prefill.name) {
      els.manualName.value = opts.prefill.name;
    }
    if (opts.prefill.secret) {
      els.manualSecret.value = opts.prefill.secret;
    }
  }
  if (opts.uri) {
    els.uriInput.value = opts.uri;
  }
  setTab(tab);
  const initialFocus = tab === 'manual'
    ? (opts.prefill && opts.prefill.secret ? els.manualSubmit : els.manualName)
    : tab === 'uri' ? els.uriInput : els.scanFileBtn;
  openModal(els.addModal, { onBeforeClose: cleanupAddModal, initialFocus });
  if (tab === 'uri' && opts.autoParse) {
    parseUriFlow();
  }
}

async function addAccountFromParsed(name, secret) {
  if (state.apps.length >= MAX_APPS) {
    throw new Error('最多保存 ' + MAX_APPS + ' 个账号，请先删除不用的账号。');
  }
  const duplicate = state.apps.find((app) => app.secret === secret);
  if (duplicate) {
    throw new Error('已存在相同密钥的账号：' + duplicate.name + '（请勿重复添加）');
  }
  const app = {
    id: newId(),
    name: normalizeName(name, 'GitHub'),
    secret,
    color: nextColor(),
    createdAt: Date.now()
  };
  const next = state.apps.concat(app);
  if (!saveApps(next)) {
    throw new Error('浏览器本地存储不可用，无法保存账号。');
  }
  state.apps = next;
  state.codes.delete(app.id);
  renderCards();
  refreshCard(app);
  return app;
}

async function parseUriFlow() {
  clearFormError(els.uriError);
  els.uriResult.hidden = true;
  els.uriResult.classList.remove('is-incompatible');
  els.uriAddBtn.disabled = false;
  addState.parsed = null;
  const uri = els.uriInput.value.trim();
  if (!uri) {
    showFormError(els.uriError, '请先粘贴 otpauth:// 链接。');
    els.uriInput.focus();
    return false;
  }
  setBusy(els.uriParseBtn, true, '解析中…');
  try {
    const parsed = await Api.parseUri(uri);
    addState.parsed = parsed;
    els.uriName.value = parsed.name || 'GitHub';
    els.uriSecretPreview.textContent = maskSecret(parsed.secret);
    els.uriParams.textContent = parsed.algorithm + ' · ' + parsed.digits + ' 位 · ' + parsed.period + ' 秒';
    els.uriResult.hidden = false;
    if (parsed.githubCompatible) {
      els.uriResult.classList.remove('is-incompatible');
      els.uriResultStatus.textContent = '解析成功，请确认名称后添加';
      els.uriWarning.hidden = true;
      els.uriWarning.textContent = '';
      els.uriAddBtn.disabled = false;
    } else {
      els.uriResult.classList.add('is-incompatible');
      els.uriResultStatus.textContent = '参数与 GitHub 不兼容，无法添加';
      const detail = (parsed.warnings && parsed.warnings.length)
        ? parsed.warnings.join('；')
        : '需要 SHA1 / 6 位 / 30 秒';
      els.uriWarning.textContent = '该链接不符合 GitHub 参数要求：' + detail + '。';
      els.uriWarning.hidden = false;
      els.uriAddBtn.disabled = true;
    }
    return true;
  } catch (err) {
    showFormError(els.uriError, (err && err.message) ? err.message : '解析失败，请检查链接是否正确。');
    return false;
  } finally {
    setBusy(els.uriParseBtn, false);
  }
}

function setDemoChipsDisabled(disabled) {
  for (const button of els.verifyForm.querySelectorAll('.chip-btn')) {
    button.disabled = disabled;
  }
}

function loadImage(url) {
  return new Promise((resolve, reject) => {
    const image = new Image();
    image.onload = () => resolve(image);
    image.onerror = () => reject(new Error('image load failed'));
    image.src = url;
  });
}

async function handleScanPayload(payload) {
  const text = typeof payload === 'string' ? payload.trim() : '';
  if (!/^otpauth:\/\//i.test(text)) {
    setScanStatus('二维码内容不是 otpauth:// 链接，请确认扫描的是 GitHub 2FA 设置二维码。', 'error');
    return;
  }
  stopCamera();
  setScanStatus('', null);
  els.uriInput.value = text.slice(0, 4096);
  setTab('uri');
  const ok = await parseUriFlow();
  if (ok) {
    showToast('二维码已识别并解析', 'success', { duration: 2400 });
  }
}

async function handleScanFile(file) {
  if (!file.type || !file.type.startsWith('image/')) {
    setScanStatus('请选择图片文件（PNG / JPG / WebP 等）。', 'error');
    return;
  }
  if (file.size > 8 * 1024 * 1024) {
    setScanStatus('图片过大（最大 8 MB），请压缩后再试。', 'error');
    return;
  }
  if (addState.cameraStream) {
    stopCamera();
  }
  setScanStatus('正在识别二维码…', null);
  const url = URL.createObjectURL(file);
  try {
    const image = await loadImage(url);
    const naturalWidth = image.naturalWidth || image.width;
    const naturalHeight = image.naturalHeight || image.height;
    const maxSide = 1600;
    const scale = Math.min(1, maxSide / Math.max(naturalWidth, naturalHeight));
    const width = Math.max(1, Math.round(naturalWidth * scale));
    const height = Math.max(1, Math.round(naturalHeight * scale));
    const canvas = els.scanCanvas;
    canvas.width = width;
    canvas.height = height;
    const context = canvas.getContext('2d', { willReadFrequently: true });
    context.fillStyle = '#ffffff';
    context.fillRect(0, 0, width, height);
    context.drawImage(image, 0, 0, width, height);
    if (typeof window.jsQR !== 'function') {
      setScanStatus('二维码识别组件未加载，请刷新页面后重试。', 'error');
      return;
    }
    let result = null;
    try {
      result = window.jsQR(context.getImageData(0, 0, width, height).data, width, height, { inversionAttempts: 'attemptBoth' });
    } catch (err) {
      result = null;
    }
    if (!result || !result.data) {
      setScanStatus('未识别到二维码。请确保图片清晰、完整，包含完整二维码与足够留白。', 'error');
      return;
    }
    await handleScanPayload(result.data);
  } catch (err) {
    setScanStatus('图片读取失败，请更换一张清晰的二维码截图后重试。', 'error');
  } finally {
    URL.revokeObjectURL(url);
  }
}

function scanFrame(timestamp) {
  addState.cameraFrame = 0;
  if (!addState.cameraStream) {
    return;
  }
  if (timestamp - addState.scanLastAt >= 120 && !addState.scanBusy) {
    addState.scanLastAt = timestamp;
    const video = els.scanVideo;
    if (video.readyState >= 2 && video.videoWidth > 0 && video.videoHeight > 0) {
      const canvas = els.scanCanvas;
      const maxSide = 960;
      const scale = Math.min(1, maxSide / Math.max(video.videoWidth, video.videoHeight));
      const width = Math.max(1, Math.round(video.videoWidth * scale));
      const height = Math.max(1, Math.round(video.videoHeight * scale));
      if (canvas.width !== width) {
        canvas.width = width;
      }
      if (canvas.height !== height) {
        canvas.height = height;
      }
      try {
        const context = canvas.getContext('2d', { willReadFrequently: true });
        context.drawImage(video, 0, 0, width, height);
        const imageData = context.getImageData(0, 0, width, height);
        if (typeof window.jsQR === 'function') {
          const result = window.jsQR(imageData.data, width, height);
          if (result && result.data) {
            handleScanPayload(result.data);
            return;
          }
        }
      } catch (err) {
        // 忽略单帧识别异常
      }
    }
  }
  if (addState.cameraStream) {
    addState.cameraFrame = window.requestAnimationFrame(scanFrame);
  }
}

async function addDemoAccount(button) {
  setBusy(button, true, '载入中…');
  try {
    const parsed = await Api.parseUri('otpauth://totp/GitHub:demo?secret=' + DEMO_SECRET);
    const app = await addAccountFromParsed('GitHub · 演示账号', parsed.secret);
    showToast('已载入演示账号 ' + app.name + '（演示密钥仅用于体验，不是真实 GitHub 密钥）', 'success', { duration: 4200 });
  } catch (err) {
    showToast((err && err.message) ? err.message : '载入演示账号失败。', 'error', { duration: 4200 });
  } finally {
    setBusy(button, false);
  }
}

// ------------------------------------------------------------------ 配置账号

function fillConfigPalette(selectedColor) {
  els.configColors.replaceChildren();
  for (const color of COLORS) {
    const button = document.createElement('button');
    button.type = 'button';
    const active = color === selectedColor;
    button.className = 'color-swatch' + (active ? ' is-active' : '');
    button.style.backgroundColor = color;
    button.dataset.color = color;
    button.setAttribute('aria-label', '色条颜色 ' + color);
    button.setAttribute('aria-pressed', active ? 'true' : 'false');
    button.title = color;
    els.configColors.appendChild(button);
  }
}

function updateConfigSecretDisplay(app, visible) {
  els.configSecret.value = visible ? formatSecret(app.secret) : maskSecret(app.secret);
  updateEyeButton(els.configSecretToggle, visible, '密钥');
}

function openConfigModal(appId, trigger) {
  const app = getAppById(appId);
  if (!app) {
    showToast('账号不存在，可能已被删除。', 'error');
    return;
  }
  configDraft = { appId, color: app.color, secretVisible: false, trigger: trigger || null };
  els.configName.value = app.name;
  fillConfigPalette(app.color);
  updateConfigSecretDisplay(app, false);
  renderQr(els.configQr, buildOtpauthUri(app));
  clearFormError(els.configError);
  openModal(els.configModal, { initialFocus: els.configName });
}

function openConfirm(options) {
  const opts = options || {};
  els.confirmTitle.textContent = opts.title || '确认操作';
  els.confirmMessage.textContent = opts.message || '';
  els.confirmOkBtn.textContent = opts.confirmText || '确认';
  confirmAction = typeof opts.onConfirm === 'function' ? opts.onConfirm : null;
  openModal(els.confirmModal, { initialFocus: els.confirmCancelBtn });
}

// ------------------------------------------------------------------ 验证台

function syncVerifyAccountUI() {
  const manual = els.verifyAccount.value === '__manual__';
  els.verifyManualSecretField.hidden = !manual;
}

function updateWindowNote() {
  const windowValue = parseInt(els.verifyWindow.value, 10);
  if (windowValue === 0) {
    els.windowNote.textContent = '仅接受当前时间窗的验证码，前后相邻时间窗都会被视为无效。';
  } else if (windowValue === 2) {
    els.windowNote.textContent = '允许前后各 2 个时间窗，共覆盖约 150 秒；较宽松，仅在排查时钟偏移时使用。';
  } else {
    els.windowNote.textContent = '允许前后各 1 个时间窗，共覆盖约 90 秒。';
  }
}

function hideVerifyResult() {
  els.verifyResult.hidden = true;
  els.verifyResult.className = 'verify-result';
  els.verifyResult.replaceChildren();
}

function rebuildVerifyAccountOptions(selectedId) {
  els.verifyAccount.replaceChildren();
  for (const app of state.apps) {
    const option = document.createElement('option');
    option.value = app.id;
    option.textContent = app.name;
    els.verifyAccount.appendChild(option);
  }
  const manual = document.createElement('option');
  manual.value = '__manual__';
  manual.textContent = '手动输入密钥（不保存）';
  els.verifyAccount.appendChild(manual);
  if (selectedId && (selectedId === '__manual__' || state.apps.some((app) => app.id === selectedId))) {
    els.verifyAccount.value = selectedId;
  } else if (state.apps.length > 0) {
    els.verifyAccount.value = state.apps[0].id;
  } else {
    els.verifyAccount.value = '__manual__';
  }
  syncVerifyAccountUI();
}

function renderHistory() {
  els.historyList.replaceChildren();
  if (state.history.length === 0) {
    els.verifyHistory.hidden = true;
    return;
  }
  els.verifyHistory.hidden = false;
  for (const item of state.history) {
    const li = createEl('li', item.valid ? 'is-ok' : 'is-fail');
    li.appendChild(createEl('span', 'hist-dot'));
    const nameEl = createEl('span', 'hist-name', item.name);
    nameEl.title = item.name;
    const statusText = item.valid
      ? '通过 · 偏移 ' + signed(typeof item.matchedOffset === 'number' ? item.matchedOffset : 0)
      : '未通过';
    li.append(
      nameEl,
      createEl('span', 'hist-status', statusText),
      createEl('span', 'hist-time', formatTime(item.checkedAt))
    );
    els.historyList.appendChild(li);
  }
}

function recordVerifyHistory(result, name) {
  const item = {
    name: normalizeName(name, 'GitHub'),
    valid: !!result.valid,
    matchedOffset: typeof result.matchedOffset === 'number' ? result.matchedOffset : null,
    window: typeof result.window === 'number' ? result.window : 1,
    checkedAt: typeof result.checkedAt === 'number' ? result.checkedAt : Date.now()
  };
  state.history = [item].concat(state.history).slice(0, MAX_HISTORY);
  saveHistory(state.history);
  renderHistory();
}

function openVerifyModal(options) {
  const opts = options || {};
  clearFormError(els.verifyError);
  els.verifyCode.value = '';
  els.verifyManualSecret.value = '';
  els.verifyWindow.value = '1';
  updateWindowNote();
  hideVerifyResult();
  rebuildVerifyAccountOptions(opts.accountId);
  renderHistory();
  const manual = els.verifyAccount.value === '__manual__';
  openModal(els.verifyModal, { initialFocus: manual ? els.verifyManualSecret : els.verifyCode });
}

function getVerifySecret() {
  if (els.verifyAccount.value === '__manual__') {
    const raw = els.verifyManualSecret.value.trim();
    if (!raw) {
      throw new Error('请输入手动密钥（Base32），或选择一个已保存的账号。');
    }
    return raw;
  }
  const app = getAppById(els.verifyAccount.value);
  if (!app) {
    throw new Error('所选账号不存在，请重新选择。');
  }
  return app.secret;
}

function getVerifyDisplayName() {
  if (els.verifyAccount.value === '__manual__') {
    return '手动密钥';
  }
  const app = getAppById(els.verifyAccount.value);
  return app ? app.name : '未知账号';
}

function showVerifyResult(result, name) {
  const valid = !!result.valid;
  const offset = typeof result.matchedOffset === 'number' ? result.matchedOffset : null;
  const windowValue = typeof result.window === 'number' ? result.window : 1;
  const remaining = typeof result.remainingSeconds === 'number' ? result.remainingSeconds : 0;

  els.verifyResult.className = 'verify-result ' + (valid ? 'is-valid' : 'is-invalid');
  els.verifyResult.replaceChildren();

  const iconWrap = createEl('div', 'result-icon');
  iconWrap.innerHTML = icon(valid ? 'check' : 'x', 16);
  const body = createEl('div', 'result-body');
  const titleRow = createEl('div', 'result-title');
  const titleText = createEl('span', 'result-title-text');
  const badge = createEl('span', 'result-badge');
  const detail = createEl('p', 'result-detail');

  if (valid) {
    badge.textContent = 'PASS' + (offset !== null ? ' · OFFSET ' + signed(offset) : '');
    if (offset === 0) {
      titleText.textContent = '验证通过';
      detail.textContent = '验证码与当前时间窗完全匹配。';
    } else if (offset !== null && offset < 0) {
      titleText.textContent = '验证通过（容差范围内）';
      detail.textContent = '验证码匹配前一个时间窗（偏移 ' + signed(offset) + '），通常表示输入稍有延迟，或验证设备时间略慢。';
    } else if (offset !== null && offset > 0) {
      titleText.textContent = '验证通过（容差范围内）';
      detail.textContent = '验证码匹配下一个时间窗（偏移 ' + signed(offset) + '），请检查验证设备时间是否偏快。';
    } else {
      titleText.textContent = '验证通过';
      detail.textContent = '验证码与允许的时间窗匹配。';
    }
  } else {
    badge.textContent = 'FAILED';
    titleText.textContent = '验证失败';
    detail.textContent = '验证码不匹配当前时间窗 ±' + windowValue + ' 范围内的任何验证码。请检查密钥、验证码是否正确，或确认系统时间是否准确。';
  }

  titleRow.append(titleText, badge);
  const meta = createEl('div', 'result-meta');
  meta.append(
    createEl('span', '', '账号：' + name),
    createEl('span', '', '窗口：±' + windowValue),
    createEl('span', '', '校验时刻：' + formatTime(result.checkedAt)),
    createEl('span', '', '当前窗剩余 ' + remaining + ' 秒')
  );
  body.append(titleRow, detail, meta);
  els.verifyResult.append(iconWrap, body);
  els.verifyResult.hidden = false;
  try {
    els.verifyResult.scrollIntoView({ block: 'nearest', behavior: prefersReducedMotion() ? 'auto' : 'smooth' });
  } catch (err) {
    // 忽略
  }
}

async function fillDemoCode(kind) {
  clearFormError(els.verifyError);
  hideVerifyResult();
  let secret;
  try {
    secret = getVerifySecret();
  } catch (err) {
    showFormError(els.verifyError, err.message);
    (els.verifyAccount.value === '__manual__' ? els.verifyManualSecret : els.verifyCode).focus();
    return;
  }
  setDemoChipsDisabled(true);
  try {
    const now = serverNow();
    let timestamp;
    if (kind === 'previous') {
      timestamp = Math.floor(now) - PERIOD_MS;
    } else if (kind === 'next') {
      timestamp = Math.floor(now) + PERIOD_MS;
    }
    const data = (kind === 'previous' || kind === 'next')
      ? await Api.generate(secret, timestamp)
      : await Api.generate(secret);
    let code = data.code;
    if (kind === 'wrong') {
      const blocked = new Set([data.code, data.previousCode, data.nextCode].filter(Boolean));
      let numeric = parseInt(data.code, 10);
      for (let i = 0; i < 10; i++) {
        numeric = (numeric + 1) % 1000000;
        const candidate = String(numeric).padStart(6, '0');
        if (!blocked.has(candidate)) {
          code = candidate;
          break;
        }
      }
    }
    els.verifyCode.value = code.slice(0, 3) + ' ' + code.slice(3);
    els.verifyCode.focus();
  } catch (err) {
    showFormError(els.verifyError, (err && err.message) ? err.message : '生成演示验证码失败。');
    if (!err || !err.status) {
      state.serviceOnline = false;
      updateSyncUI();
    }
  } finally {
    setDemoChipsDisabled(false);
  }
}

// ------------------------------------------------------------------ 备份与恢复

function resetBackupUI() {
  clearFormError(els.exportError);
  clearFormError(els.importError);
  els.exportPassword.value = '';
  els.exportPassword.type = 'password';
  updateEyeButton(els.exportPasswordToggle, false, '密码');
  els.importPassword.value = '';
  els.importPasswordField.hidden = true;
  els.importFileInput.value = '';
  els.importFileName.textContent = '尚未选择文件';
  els.importRestoreBtn.disabled = true;
  els.importNotice.hidden = true;
  els.importNotice.textContent = '';
  backupState.pending = null;
}

function openBackupModal() {
  resetBackupUI();
  openModal(els.backupModal, { initialFocus: els.exportPlainBtn });
}

function timestampLabel() {
  const date = new Date();
  return date.getFullYear() + pad2(date.getMonth() + 1) + pad2(date.getDate())
    + '-' + pad2(date.getHours()) + pad2(date.getMinutes()) + pad2(date.getSeconds());
}

function downloadJson(filename, data) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1500);
}

async function restoreBackupFromPending() {
  if (!backupState.pending) {
    return;
  }
  clearFormError(els.importError);
  els.importNotice.hidden = true;
  els.importNotice.textContent = '';
  const pending = backupState.pending;
  setBusy(els.importRestoreBtn, true, '恢复中…');
  try {
    let rawApps;
    if (pending.kind === 'encrypted') {
      const password = els.importPassword.value;
      if (!password) {
        throw new Error('请输入加密备份的解密密码。');
      }
      try {
        rawApps = await decryptBackup(pending.envelope, password);
      } catch (err) {
        if (err && err.code === 'DECRYPT_FAILED') {
          throw new Error('无法解密备份：密码错误或文件已损坏。');
        }
        throw err;
      }
    } else {
      rawApps = pending.apps;
    }
    if (!Array.isArray(rawApps)) {
      throw new Error('备份内容缺少账号列表。');
    }
    if (rawApps.length > MAX_IMPORT_APPS) {
      throw new Error('备份中的账号数量超过 ' + MAX_IMPORT_APPS + ' 条上限。');
    }

    const merged = state.apps.map((app) => Object.assign({}, app));
    let added = 0;
    let updated = 0;
    let skipped = 0;

    for (const raw of rawApps) {
      try {
        if (!raw || typeof raw !== 'object' || typeof raw.secret !== 'string' || !raw.secret.trim()) {
          skipped++;
          continue;
        }
        const rawName = typeof raw.name === 'string' ? normalizeName(raw.name, 'GitHub') : 'GitHub';
        const parsed = await Api.parseUri('otpauth://totp/' + encodeURIComponent(rawName)
          + '?secret=' + encodeURIComponent(raw.secret));
        if (!parsed.githubCompatible) {
          skipped++;
          continue;
        }
        const name = normalizeName(rawName, parsed.name || 'GitHub');
        const secret = parsed.secret;
        const duplicateOther = merged.find((app) => app.secret === secret && app.name !== name);
        if (duplicateOther) {
          skipped++;
          continue;
        }
        const existingIndex = merged.findIndex((app) => app.name === name);
        const color = typeof raw.color === 'string' && COLORS.includes(raw.color.toLowerCase())
          ? raw.color.toLowerCase()
          : null;
        if (existingIndex >= 0) {
          merged[existingIndex] = Object.assign({}, merged[existingIndex], {
            secret,
            color: color || merged[existingIndex].color
          });
          updated++;
        } else {
          if (merged.length >= MAX_APPS) {
            skipped++;
            continue;
          }
          const createdAt = (typeof raw.createdAt === 'number' && Number.isFinite(raw.createdAt) && raw.createdAt > 0)
            ? raw.createdAt
            : Date.now();
          merged.push({
            id: newId(),
            name,
            secret,
            color: color || nextColor(merged),
            createdAt
          });
          added++;
        }
      } catch (err) {
        skipped++;
      }
    }

    if (!saveApps(merged)) {
      throw new Error('浏览器本地存储不可用，无法保存恢复结果。');
    }
    state.apps = merged;
    state.codes.clear();
    renderCards();
    refreshAllCodes();
    closeModal(els.backupModal);
    if (added === 0 && updated === 0) {
      showToast(skipped > 0 ? '备份中没有可恢复的有效账号（跳过 ' + skipped + ' 条）。' : '备份中没有账号记录。',
        skipped > 0 ? 'warning' : 'info', { duration: 4600 });
    } else {
      showToast('备份恢复完成：新增 ' + added + ' 个，覆盖 ' + updated + ' 个'
        + (skipped > 0 ? '，跳过 ' + skipped + ' 条无效记录' : ''),
        skipped > 0 ? 'warning' : 'success', { duration: 5200 });
    }
  } catch (err) {
    showFormError(els.importError, (err && err.message) ? err.message : '恢复备份失败。');
  } finally {
    setBusy(els.importRestoreBtn, false);
  }
}

// ------------------------------------------------------------------ 主题

function updateThemeUI() {
  const dark = currentTheme() === 'dark';
  els.themeToggleBtn.innerHTML = icon(dark ? 'sun' : 'moon', 18);
  const label = dark ? '切换到亮色主题' : '切换到暗色主题';
  els.themeToggleBtn.setAttribute('aria-label', label);
  els.themeToggleBtn.title = label + ' (T)';
  els.themeColorMeta.setAttribute('content', dark ? '#0d1117' : '#ffffff');
}

function toggleTheme() {
  const next = currentTheme() === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  document.documentElement.style.colorScheme = next;
  try {
    window.localStorage.setItem(KEYS.theme, next);
  } catch (err) {
    // 本地存储不可用时仍切换当前页面主题
  }
  updateThemeUI();
}

function clearSearch() {
  els.searchInput.value = '';
  state.searchQuery = '';
  applySearchFilter();
}

function applyUrlPrefill() {
  let params;
  try {
    params = new URLSearchParams(window.location.search);
  } catch (err) {
    return;
  }
  const uri = params.get('uri');
  const secret = params.get('secret');
  const name = params.get('name') || '';
  if (!uri && !secret) {
    return;
  }
  try {
    window.history.replaceState(null, '', window.location.pathname + window.location.hash);
  } catch (err) {
    // 忽略：即使无法清理地址栏也继续预填
  }
  if (uri) {
    openAddModal({ tab: 'uri', uri: uri.slice(0, 4096), autoParse: true });
  } else {
    openAddModal({ tab: 'manual', prefill: { secret: secret.slice(0, 512), name: name.slice(0, 80) } });
    showToast('已从链接参数预填密钥，请确认后添加。', 'info', { duration: 3600 });
  }
}

// ------------------------------------------------------------------ 事件绑定

function bindEvents() {
  // 头部与搜索
  els.openVerifyBtn.addEventListener('click', () => openVerifyModal());
  els.openBackupBtn.addEventListener('click', () => openBackupModal());
  els.themeToggleBtn.addEventListener('click', toggleTheme);
  els.syncState.addEventListener('click', async () => {
    if (state.syncing) {
      return;
    }
    const ok = await syncClock({ silent: false });
    if (ok) {
      await refreshAllCodes();
      showToast('已重新同步后端服务与时钟', 'success', { duration: 2000 });
    }
  });
  els.searchInput.addEventListener('input', () => {
    state.searchQuery = els.searchInput.value;
    applySearchFilter();
  });
  els.searchInput.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && els.searchInput.value) {
      event.stopPropagation();
      clearSearch();
    }
  });
  els.clearSearchBtn.addEventListener('click', () => {
    clearSearch();
    els.searchInput.focus();
  });
  els.emptyAddBtn.addEventListener('click', () => openAddModal());
  els.demoBtn.addEventListener('click', () => addDemoAccount(els.demoBtn));

  // 卡片操作（事件委托）
  els.cardsGrid.addEventListener('click', (event) => {
    const actionEl = event.target.closest('[data-action]');
    if (!actionEl) {
      return;
    }
    const card = actionEl.closest('.code-card');
    if (!card) {
      return;
    }
    const appId = card.dataset.id;
    const action = actionEl.dataset.action;
    if (action === 'config') {
      openConfigModal(appId, actionEl);
    } else if (action === 'copy-code') {
      copyCurrentCode(appId);
    } else if (action === 'copy-next') {
      copyNextCode(appId);
    }
  });

  // 添加弹窗：标签页
  const tabEntries = [[els.tabManual, 'manual'], [els.tabUri, 'uri'], [els.tabScan, 'scan']];
  for (const [button, name] of tabEntries) {
    button.addEventListener('click', () => setTab(name));
    button.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
        event.preventDefault();
        const order = ['manual', 'uri', 'scan'];
        let index = order.indexOf(addState.activeTab);
        index = (index + (event.key === 'ArrowRight' ? 1 : order.length - 1)) % order.length;
        setTab(order[index], true);
      }
    });
  }

  // 添加弹窗：手动密钥
  els.manualSecretToggle.addEventListener('click', () => {
    const show = els.manualSecret.type === 'password';
    els.manualSecret.type = show ? 'text' : 'password';
    updateEyeButton(els.manualSecretToggle, show, '密钥');
  });
  els.manualSecret.addEventListener('input', () => clearFormError(els.manualError));
  els.manualForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    clearFormError(els.manualError);
    const rawSecret = els.manualSecret.value.trim();
    const name = normalizeName(els.manualName.value, 'GitHub');
    if (!rawSecret) {
      showFormError(els.manualError, '请输入 GitHub 设置密钥（Base32）。');
      els.manualSecret.focus();
      return;
    }
    setBusy(els.manualSubmit, true, '校验中…');
    try {
      const parsed = await Api.parseUri('otpauth://totp/' + encodeURIComponent(name)
        + '?secret=' + encodeURIComponent(rawSecret));
      const app = await addAccountFromParsed(name, parsed.secret);
      closeModal(els.addModal);
      showToast('已添加账号 ' + app.name, 'success');
    } catch (err) {
      showFormError(els.manualError, (err && err.message) ? err.message : '添加失败，请稍后重试。');
      if (!err || !err.status) {
        state.serviceOnline = false;
        updateSyncUI();
      }
    } finally {
      setBusy(els.manualSubmit, false);
    }
  });

  // 添加弹窗：otpauth 链接
  els.uriParseBtn.addEventListener('click', () => parseUriFlow());
  els.uriInput.addEventListener('input', () => {
    addState.parsed = null;
    els.uriResult.hidden = true;
    els.uriWarning.hidden = true;
    els.uriAddBtn.disabled = false;
    clearFormError(els.uriError);
  });
  els.uriName.addEventListener('input', () => clearFormError(els.uriError));
  els.uriAddBtn.addEventListener('click', async () => {
    clearFormError(els.uriError);
    const parsed = addState.parsed;
    if (!parsed) {
      showFormError(els.uriError, '请先解析 otpauth 链接。');
      return;
    }
    if (!parsed.githubCompatible) {
      showFormError(els.uriError, '仅支持 GitHub 兼容参数：SHA1 / 6 位 / 30 秒。');
      return;
    }
    const name = normalizeName(els.uriName.value, parsed.name || 'GitHub');
    setBusy(els.uriAddBtn, true, '添加中…');
    try {
      const app = await addAccountFromParsed(name, parsed.secret);
      closeModal(els.addModal);
      showToast('已添加账号 ' + app.name, 'success');
    } catch (err) {
      showFormError(els.uriError, (err && err.message) ? err.message : '添加失败，请稍后重试。');
      if (!err || !err.status) {
        state.serviceOnline = false;
        updateSyncUI();
      }
    } finally {
      setBusy(els.uriAddBtn, false);
    }
  });

  // 添加弹窗：扫描二维码
  els.scanFileBtn.addEventListener('click', () => els.scanFileInput.click());
  els.scanFileInput.addEventListener('change', () => {
    const file = els.scanFileInput.files && els.scanFileInput.files[0];
    els.scanFileInput.value = '';
    if (file) {
      handleScanFile(file);
    }
  });
  els.scanCameraBtn.addEventListener('click', async () => {
    if (addState.cameraStream) {
      stopCamera();
      setScanStatus('已关闭摄像头。', null);
      return;
    }
    setScanStatus('', null);
    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== 'function') {
      setScanStatus('当前浏览器不支持摄像头访问，请改用“选择二维码图片”。', 'error');
      return;
    }
    if (!window.isSecureContext) {
      setScanStatus('摄像头需要安全上下文，请通过 http://127.0.0.1 或 http://localhost 访问后再试。', 'error');
      return;
    }
    els.scanCameraBtn.disabled = true;
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: false,
        video: { facingMode: { ideal: 'environment' } }
      });
      if (addState.activeTab !== 'scan') {
        stream.getTracks().forEach((track) => track.stop());
        return;
      }
      addState.cameraStream = stream;
      addState.scanLastAt = 0;
      addState.scanBusy = false;
      els.scanVideo.srcObject = stream;
      await els.scanVideo.play();
      setScanCameraUI(true);
      setScanStatus('摄像头已开启，请将二维码完整置于取景框内。', null);
      addState.cameraFrame = window.requestAnimationFrame(scanFrame);
    } catch (err) {
      stopCamera();
      let message = '无法开启摄像头，请检查权限或改用上传二维码图片。';
      if (err && (err.name === 'NotAllowedError' || err.name === 'PermissionDeniedError' || err.name === 'SecurityError')) {
        message = '摄像头权限被拒绝，请在浏览器地址栏允许访问后重试，或改用上传二维码图片。';
      } else if (err && (err.name === 'NotFoundError' || err.name === 'DevicesNotFoundError' || err.name === 'OverconstrainedError')) {
        message = '未检测到可用摄像头，请改用上传二维码图片。';
      } else if (err && err.name === 'NotReadableError') {
        message = '摄像头被其他程序占用或无法读取，请关闭占用程序后重试。';
      }
      setScanStatus(message, 'error');
    } finally {
      els.scanCameraBtn.disabled = false;
    }
  });

  // 配置弹窗
  els.configColors.addEventListener('click', (event) => {
    const button = event.target.closest('.color-swatch');
    if (!button || !configDraft) {
      return;
    }
    configDraft.color = button.dataset.color;
    for (const swatch of els.configColors.querySelectorAll('.color-swatch')) {
      const active = swatch === button;
      swatch.classList.toggle('is-active', active);
      swatch.setAttribute('aria-pressed', active ? 'true' : 'false');
    }
  });
  els.configName.addEventListener('input', () => clearFormError(els.configError));
  els.configSecretToggle.addEventListener('click', () => {
    if (!configDraft) {
      return;
    }
    const app = getAppById(configDraft.appId);
    if (!app) {
      return;
    }
    configDraft.secretVisible = !configDraft.secretVisible;
    updateConfigSecretDisplay(app, configDraft.secretVisible);
  });
  els.configSecretCopy.addEventListener('click', async () => {
    if (!configDraft) {
      return;
    }
    const app = getAppById(configDraft.appId);
    if (!app) {
      return;
    }
    const ok = await copyText(app.secret);
    showToast(ok ? '已复制账号密钥' : '复制失败，请手动复制。', ok ? 'success' : 'error', { duration: 2600 });
  });
  els.configCopyUriBtn.addEventListener('click', async () => {
    if (!configDraft) {
      return;
    }
    const app = getAppById(configDraft.appId);
    if (!app) {
      return;
    }
    const ok = await copyText(buildOtpauthUri(app));
    showToast(ok ? '已复制 otpauth 链接' : '复制失败，请重试。', ok ? 'success' : 'error', { duration: 2600 });
  });
  els.configVerifyBtn.addEventListener('click', () => {
    if (!configDraft) {
      return;
    }
    const appId = configDraft.appId;
    closeModal(els.configModal);
    openVerifyModal({ accountId: appId });
  });
  els.configSaveBtn.addEventListener('click', () => {
    if (!configDraft) {
      return;
    }
    clearFormError(els.configError);
    const app = getAppById(configDraft.appId);
    if (!app) {
      showFormError(els.configError, '账号不存在，可能已被删除。');
      return;
    }
    const name = normalizeName(els.configName.value, 'GitHub');
    const color = COLORS.includes(configDraft.color) ? configDraft.color : app.color;
    if (name === app.name && color === app.color) {
      closeModal(els.configModal);
      showToast('设置未变更', 'info', { duration: 1800 });
      return;
    }
    const next = state.apps.map((item) => (item.id === app.id ? Object.assign({}, item, { name, color }) : item));
    if (!saveApps(next)) {
      showFormError(els.configError, '浏览器本地存储不可用，无法保存设置。');
      return;
    }
    state.apps = next;
    renderCards();
    closeModal(els.configModal);
    showToast('已保存 ' + name + ' 的设置', 'success');
  });
  els.configDeleteBtn.addEventListener('click', () => {
    if (!configDraft) {
      return;
    }
    const app = getAppById(configDraft.appId);
    if (!app) {
      return;
    }
    const appId = app.id;
    const appName = app.name;
    openConfirm({
      title: '删除账号',
      message: '确定删除“' + appName + '”吗？删除后只能通过备份恢复，且不会影响 GitHub 上已开启的 2FA。',
      confirmText: '删除账号',
      onConfirm: () => {
        const next = state.apps.filter((item) => item.id !== appId);
        if (!saveApps(next)) {
          showToast('浏览器本地存储不可用，删除未保存。', 'error');
          return;
        }
        state.apps = next;
        state.codes.delete(appId);
        closeModal(els.configModal);
        renderCards();
        showToast('已删除 ' + appName, 'success');
      }
    });
  });

  // 验证台
  els.verifyAccount.addEventListener('change', () => {
    syncVerifyAccountUI();
    clearFormError(els.verifyError);
    hideVerifyResult();
    (els.verifyAccount.value === '__manual__' ? els.verifyManualSecret : els.verifyCode).focus();
  });
  els.verifyWindow.addEventListener('change', () => {
    updateWindowNote();
    clearFormError(els.verifyError);
    hideVerifyResult();
  });
  els.verifyManualSecret.addEventListener('input', () => clearFormError(els.verifyError));
  els.verifyCode.addEventListener('input', () => {
    const digits = els.verifyCode.value.replace(/\D+/g, '').slice(0, 6);
    els.verifyCode.value = digits.length > 3 ? digits.slice(0, 3) + ' ' + digits.slice(3) : digits;
    clearFormError(els.verifyError);
  });
  els.verifyForm.addEventListener('click', (event) => {
    const chip = event.target.closest('.chip-btn');
    if (chip) {
      fillDemoCode(chip.dataset.fill);
    }
  });
  els.verifyForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (verifyState.submitting) {
      return;
    }
    clearFormError(els.verifyError);
    let secret;
    try {
      secret = getVerifySecret();
    } catch (err) {
      showFormError(els.verifyError, err.message);
      (els.verifyAccount.value === '__manual__' ? els.verifyManualSecret : els.verifyCode).focus();
      return;
    }
    const digits = els.verifyCode.value.replace(/\D+/g, '');
    if (digits.length !== 6) {
      showFormError(els.verifyError, '请输入完整的 6 位验证码。');
      els.verifyCode.focus();
      return;
    }
    const windowValue = parseInt(els.verifyWindow.value, 10);
    verifyState.submitting = true;
    setBusy(els.verifySubmit, true, '校验中…');
    hideVerifyResult();
    const displayName = getVerifyDisplayName();
    try {
      const result = await Api.verify({
        secret,
        code: digits,
        window: Number.isFinite(windowValue) ? windowValue : 1
      });
      if (!state.serviceOnline) {
        state.serviceOnline = true;
        updateSyncUI();
      }
      showVerifyResult(result, displayName);
      recordVerifyHistory(result, displayName);
    } catch (err) {
      if (!err || !err.status) {
        state.serviceOnline = false;
        updateSyncUI();
      }
      showFormError(els.verifyError, (err && err.message) ? err.message : '校验失败，请稍后重试。');
    } finally {
      verifyState.submitting = false;
      setBusy(els.verifySubmit, false);
    }
  });
  els.clearHistoryBtn.addEventListener('click', () => {
    state.history = [];
    saveHistory(state.history);
    renderHistory();
    showToast('已清空校验记录', 'info', { duration: 1800 });
    els.verifyCode.focus();
  });

  // 备份与恢复
  els.exportPasswordToggle.addEventListener('click', () => {
    const show = els.exportPassword.type === 'password';
    els.exportPassword.type = show ? 'text' : 'password';
    updateEyeButton(els.exportPasswordToggle, show, '密码');
  });
  els.exportPassword.addEventListener('input', () => clearFormError(els.exportError));
  els.importPassword.addEventListener('input', () => clearFormError(els.importError));
  els.exportPlainBtn.addEventListener('click', () => {
    clearFormError(els.exportError);
    downloadJson('github-2fa-backup-plain-' + timestampLabel() + '.json', buildPlainBackup(state.apps));
    showToast('已下载明文备份（' + state.apps.length + ' 个账号），请妥善保管文件', 'success', { duration: 3800 });
  });
  els.exportEncryptedBtn.addEventListener('click', async () => {
    clearFormError(els.exportError);
    const password = els.exportPassword.value;
    if (password.length < MIN_EXPORT_PASSWORD) {
      showFormError(els.exportError, '加密密码至少需要 ' + MIN_EXPORT_PASSWORD + ' 位字符。');
      els.exportPassword.focus();
      return;
    }
    setBusy(els.exportEncryptedBtn, true, '加密中…');
    try {
      const envelope = await encryptBackup(state.apps, password);
      downloadJson('github-2fa-backup-encrypted-' + timestampLabel() + '.json', envelope);
      els.exportPassword.value = '';
      showToast('已下载加密备份（' + state.apps.length + ' 个账号）', 'success', { duration: 3800 });
    } catch (err) {
      showFormError(els.exportError, (err && err.message) ? err.message : '加密备份失败。');
    } finally {
      setBusy(els.exportEncryptedBtn, false);
    }
  });
  els.importFileBtn.addEventListener('click', () => els.importFileInput.click());
  els.importFileInput.addEventListener('change', async () => {
    const file = els.importFileInput.files && els.importFileInput.files[0];
    els.importFileInput.value = '';
    if (!file) {
      return;
    }
    clearFormError(els.importError);
    els.importNotice.hidden = true;
    els.importNotice.textContent = '';
    backupState.pending = null;
    els.importRestoreBtn.disabled = true;
    els.importPasswordField.hidden = true;
    els.importPassword.value = '';
    els.importFileName.textContent = file.name;
    if (file.size > 1024 * 1024) {
      showFormError(els.importError, '备份文件过大（最大 1 MB）。');
      return;
    }
    try {
      const text = await file.text();
      const inspected = inspectBackupText(text);
      backupState.pending = {
        fileName: file.name,
        kind: inspected.kind,
        apps: inspected.apps || null,
        envelope: inspected.envelope || null
      };
      els.importRestoreBtn.disabled = false;
      if (inspected.kind === 'encrypted') {
        els.importPasswordField.hidden = false;
        els.importNotice.textContent = '已读取加密备份，请输入导出时设置的密码后恢复。';
        els.importNotice.hidden = false;
        els.importPassword.focus();
      } else {
        els.importNotice.textContent = '已读取明文备份，共 ' + inspected.apps.length + ' 条记录。点击“恢复备份”继续。';
        els.importNotice.hidden = false;
      }
    } catch (err) {
      showFormError(els.importError, (err && err.message) ? err.message : '无法读取备份文件。');
    }
  });
  els.importRestoreBtn.addEventListener('click', () => restoreBackupFromPending());

  // 确认弹窗
  els.confirmCancelBtn.addEventListener('click', () => {
    confirmAction = null;
    closeModal(els.confirmModal);
  });
  els.confirmOkBtn.addEventListener('click', () => {
    const action = confirmAction;
    confirmAction = null;
    closeModal(els.confirmModal);
    if (action) {
      action();
    }
  });

  // 全局：关闭按钮 / 点击遮罩 / 快捷键 / 焦点圈定
  document.addEventListener('click', (event) => {
    const closeButton = event.target.closest ? event.target.closest('[data-close-modal]') : null;
    if (closeButton) {
      const layer = closeButton.closest('.modal-layer');
      if (layer) {
        closeModal(layer);
      }
      return;
    }
    if (event.target && event.target.classList && event.target.classList.contains('modal-layer')) {
      closeModal(event.target);
    }
  });

  document.addEventListener('keydown', (event) => {
    if (modalStack.length > 0) {
      if (event.key === 'Escape') {
        event.preventDefault();
        closeTopModal();
      } else if (event.key === 'Tab') {
        trapFocus(event);
      }
      return;
    }
    if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) {
      return;
    }
    const target = event.target;
    const typing = target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT' || target.isContentEditable);
    if (typing) {
      return;
    }
    if (event.key === '/') {
      event.preventDefault();
      els.searchInput.focus();
      els.searchInput.select();
    } else if (event.key === 'n' || event.key === 'N') {
      event.preventDefault();
      openAddModal();
    } else if (event.key === 'v' || event.key === 'V') {
      event.preventDefault();
      openVerifyModal();
    } else if (event.key === 'b' || event.key === 'B') {
      event.preventDefault();
      openBackupModal();
    } else if (event.key === 't' || event.key === 'T') {
      event.preventDefault();
      toggleTheme();
    }
  });

  // 系统主题变化（用户未手动选择时跟随）
  if (window.matchMedia) {
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const onSystemThemeChange = (event) => {
      let stored = null;
      try {
        stored = window.localStorage.getItem(KEYS.theme);
      } catch (err) {
        stored = null;
      }
      if (stored !== 'light' && stored !== 'dark') {
        const next = event.matches ? 'dark' : 'light';
        document.documentElement.setAttribute('data-theme', next);
        document.documentElement.style.colorScheme = next;
        updateThemeUI();
      }
    };
    if (typeof media.addEventListener === 'function') {
      media.addEventListener('change', onSystemThemeChange);
    } else if (typeof media.addListener === 'function') {
      media.addListener(onSystemThemeChange);
    }
  }
}

// ------------------------------------------------------------------ 启动

async function init() {
  els.versionLabel.textContent = 'v' + APP_VERSION;
  state.apps = loadApps();
  state.history = loadHistory();
  updateThemeUI();
  bindEvents();
  renderCards();
  renderHistory();

  window.requestAnimationFrame(frame);
  const ok = await syncClock({ silent: true });
  if (ok) {
    await refreshAllCodes();
  } else {
    markAllCodesError('后端未连接');
  }
  applyUrlPrefill();

  window.setInterval(() => {
    syncClock({ silent: true }).then((synced) => {
      if (synced) {
        refreshAllCodes();
      }
    });
  }, 300000);

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && Date.now() - state.lastSyncAt > 60000) {
      syncClock({ silent: true }).then((synced) => {
        if (synced) {
          refreshAllCodes();
        }
      });
    }
  });
}

init().catch((err) => {
  // 启动阶段不可预期错误：尽量提示用户，同时保留控制台堆栈便于排查
  if (window.console && console.error) {
    console.error(err);
  }
  showToast('页面初始化失败，请刷新页面重试。', 'error', { duration: 6000 });
});

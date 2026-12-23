#!/usr/bin/env node
/**
 * GitHub 2FA Validator 浏览器端到端测试（Playwright Core + 本机 Chrome）。
 *
 * 依赖：playwright-core 安装在临时目录（不进入项目依赖），通过环境变量 PLAYWRIGHT_CORE_PATH 指定模块路径。
 * 日志：--log 指定（默认 logs/e2e.log）；下载的备份等临时产物写入 --work-dir。
 * 覆盖：前后端分离跨源运行、空状态、演示账号、独立 TOTP 对拍、复制、手动/URI/扫码添加、重复与非法密钥、配置二维码与改名换色、
 *       搜索、快捷键、验证台（当前/容差/失败/严格/手动密钥/历史）、删除确认、主题持久化、明文/加密备份、
 *       URL 预填、XSS 文本转义、离线恢复、跨 30 秒时间窗自动刷新、移动端布局。
 */

'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

let playwright;
try {
  playwright = require('playwright-core');
} catch (err) {
  if (process.env.PLAYWRIGHT_CORE_PATH) {
    playwright = require(process.env.PLAYWRIGHT_CORE_PATH);
  } else {
    console.error('未找到 playwright-core。请设置 PLAYWRIGHT_CORE_PATH 指向已安装的 playwright-core 目录。');
    process.exit(2);
  }
}
const { chromium } = playwright;

// ------------------------------------------------------------------ 参数

function e2eLocalDateString(date) {
  const d = date || new Date();
  return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
}

/**
 * 日志按本地日期归档：logs/e2e.log -> logs/YYYY-MM-DD/e2e.log；
 * 传入目录（以 / 或 \ 结尾）时使用目录内 e2e.log；已位于 YYYY-MM-DD 目录下时原样使用。
 */
function resolveDatedLogPath(logArg, defaultName) {
  const raw = String(logArg || defaultName).trim();
  let abs = path.resolve(raw || defaultName);
  if (/[\\/]$/.test(raw) || (fs.existsSync(abs) && fs.statSync(abs).isDirectory())) {
    abs = path.join(abs, defaultName);
  }
  const dir = path.dirname(abs);
  const base = path.basename(abs);
  if (/^\d{4}-\d{2}-\d{2}$/.test(path.basename(dir))) {
    return abs;
  }
  return path.join(dir, e2eLocalDateString(new Date()), base);
}

function parseArgs(argv) {
  const args = {
    url: 'http://127.0.0.1:5173/',
    chrome: 'C:/Program Files/Google/Chrome/Application/chrome.exe',
    log: 'logs/e2e.log',
    workDir: path.join(os.tmpdir(), 'github_validator_e2e_work'),
    headed: false
  };
  for (let i = 2; i < argv.length; i++) {
    const key = argv[i];
    if (key === '--url') args.url = argv[++i];
    else if (key === '--chrome') args.chrome = argv[++i];
    else if (key === '--log') args.log = argv[++i];
    else if (key === '--work-dir') args.workDir = argv[++i];
    else if (key === '--headed') args.headed = true;
    else throw new Error('未知参数: ' + key);
  }
  return args;
}

const ARGS = parseArgs(process.argv);
const BASE = ARGS.url.replace(/\/+$/, '/');
const COLORS = ['#1f883d', '#0969da', '#8250df', '#bf3989', '#cf222e', '#bc4c00', '#9a6700', '#1b7c83'];
const DEMO_SECRET = 'JBSWY3DPEHPK3PXP';
const PASSWORD = 'Str0ngPass!2026';
const E2E_TMP = path.join(ARGS.workDir, 'e2e-' + Date.now());

fs.mkdirSync(E2E_TMP, { recursive: true });
const E2E_LOG = resolveDatedLogPath(ARGS.log, 'e2e.log');
fs.mkdirSync(path.dirname(E2E_LOG), { recursive: true });
const logStream = fs.createWriteStream(E2E_LOG, { flags: 'w', encoding: 'utf8' });

// ------------------------------------------------------------------ 日志与断言

function stamp() {
  return new Date().toISOString().replace('T', ' ').replace('Z', '');
}

function logLine(level, message) {
  const line = '[' + stamp() + '] ' + level + ' ' + message;
  console.log(line);
  logStream.write(line + '\n');
}

const state = { passed: 0, failed: 0, consoleErrors: [], failures: [] };

async function step(name, fn) {
  const started = Date.now();
  try {
    await fn();
    state.passed++;
    logLine('PASS', name + ' (' + (Date.now() - started) + ' ms)');
  } catch (err) {
    state.failed++;
    state.failures.push({ name, error: err });
    logLine('FAIL', name + ' :: ' + (err && err.stack ? err.stack.split('\n').slice(0, 3).join(' | ') : err));
  }
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message || '断言失败');
  }
}

function assertEq(actual, expected, message) {
  if (actual !== expected) {
    throw new Error((message || '值不相等') + ' — 期望 <' + expected + '>，实际 <' + actual + '>');
  }
}

function assertIncludes(text, needle, message) {
  if (!String(text).includes(needle)) {
    throw new Error((message || '文本缺失') + ' — 未找到 <' + needle + '>，实际文本: <' + String(text).slice(0, 300) + '>');
  }
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// ------------------------------------------------------------------ 独立 TOTP 实现（Node.js）

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += B32[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(secret) {
  const cleaned = String(secret).replace(/[\s-]/g, '').toUpperCase().replace(/=+$/, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const ch of cleaned) {
    const index = B32.indexOf(ch);
    if (index < 0) {
      throw new Error('非法 Base32 字符: ' + ch);
    }
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function totp(secret, timestampMs, digits) {
  const d = digits || 6;
  const counter = Math.floor(Math.floor(timestampMs / 1000) / 30);
  const msg = Buffer.alloc(8);
  msg.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  msg.writeUInt32BE(counter >>> 0, 4);
  const digest = crypto.createHmac('sha1', base32Decode(secret)).update(msg).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(binary % (10 ** d)).padStart(d, '0');
}

function randomSecret(bytes) {
  return base32Encode(crypto.randomBytes(bytes || 20));
}

function formatCode(code) {
  return code.slice(0, 3) + ' ' + code.slice(3);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitSafeWindow(page, minRemainingMs) {
  const remaining = 30000 - (Date.now() % 30000);
  if (remaining < minRemainingMs) {
    const waitMs = remaining + 450;
    logLine('INFO', '接近 30 秒时间窗边界，等待 ' + waitMs + ' ms 以避开跨窗抖动');
    await page.waitForTimeout(waitMs);
  }
}

// ------------------------------------------------------------------ 页面辅助

function cardByName(page, name) {
  return page.locator('.code-card').filter({
    has: page.locator('.code-name', { hasText: new RegExp('^' + escapeRegExp(name) + '$') })
  });
}

async function waitCardReady(page, name) {
  await page.waitForFunction((target) => {
    const cards = Array.from(document.querySelectorAll('.code-card'));
    const card = cards.find((item) => {
      const el = item.querySelector('.code-name');
      return el && el.textContent === target;
    });
    if (!card) {
      return false;
    }
    const btn = card.querySelector('.code-btn');
    return !!btn && /^\d{3} \d{3}$/.test(btn.textContent) && !btn.classList.contains('is-loading')
      && !btn.classList.contains('is-error') && !card.querySelector('.ring').classList.contains('is-loading');
  }, name, { timeout: 8000 });
}

async function waitAllCodesReady(page) {
  await page.waitForFunction(() => {
    const buttons = Array.from(document.querySelectorAll('.code-card .code-btn'));
    return buttons.length > 0 && buttons.every((btn) => /^\d{3} \d{3}$/.test(btn.textContent)
      && !btn.classList.contains('is-loading') && !btn.classList.contains('is-error'));
  }, null, { timeout: 8000 });
}

async function readCard(page, name) {
  const card = cardByName(page, name);
  await card.waitFor({ state: 'visible', timeout: 8000 });
  const codeText = await card.locator('.code-btn').innerText();
  const nextText = await card.locator('.next-btn b').innerText();
  const ringText = await card.locator('.ring-num').innerText();
  return {
    code: codeText.replace(/\s+/g, ''),
    next: nextText.replace(/\s+/g, ''),
    ring: parseInt(ringText, 10)
  };
}

async function cardNames(page) {
  return page.locator('.code-card .code-name').allInnerTexts();
}

async function storedApps(page) {
  return page.evaluate(() => JSON.parse(localStorage.getItem('gh2fa:apps:v1') || '[]'));
}

async function storedHistory(page) {
  return page.evaluate(() => JSON.parse(localStorage.getItem('gh2fa:history:v1') || '[]'));
}

async function latestToast(page) {
  const toasts = page.locator('.toast .toast-msg');
  const count = await toasts.count();
  return count > 0 ? toasts.nth(count - 1).innerText() : '';
}

async function waitToastContains(page, text, timeout) {
  await page.waitForFunction((needle) => {
    return Array.from(document.querySelectorAll('.toast .toast-msg')).some((el) => el.textContent.includes(needle));
  }, text, { timeout: timeout || 6000 });
}

async function openAddModal(page, tab) {
  if (await page.locator('#addModal').isHidden()) {
    await page.locator('#addTileBtn').click();
    await page.locator('#addModal').waitFor({ state: 'visible' });
  }
  if (tab) {
    await page.locator('#tab' + tab.charAt(0).toUpperCase() + tab.slice(1)).click();
  }
}

async function closeTopModal(page) {
  await page.keyboard.press('Escape');
}

async function makeQrPng(page, text) {
  const dataUrl = await page.evaluate((content) => {
    const qr = window.qrcode(0, 'M');
    qr.addData(content, 'Byte');
    qr.make();
    return qr.createDataURL(10, 8);
  }, text);
  return Buffer.from(dataUrl.split(',')[1], 'base64');
}

async function makeBlankPng(page) {
  const dataUrl = await page.evaluate(() => {
    const canvas = document.createElement('canvas');
    canvas.width = 240;
    canvas.height = 240;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, 240, 240);
    return canvas.toDataURL('image/png');
  });
  return Buffer.from(dataUrl.split(',')[1], 'base64');
}

async function fillVerifyCode(page, digits) {
  await page.locator('#verifyCode').fill('');
  await page.locator('#verifyCode').fill(digits);
}

async function submitVerifyAndWait(page) {
  await page.locator('#verifySubmit').click();
  await page.locator('#verifyResult').waitFor({ state: 'visible', timeout: 8000 });
  return page.locator('#verifyResult').innerText();
}

async function clickDemoChip(page, kind) {
  await page.locator('#verifyCode').fill('');
  await page.locator('[data-fill="' + kind + '"]').click();
  await page.waitForFunction(() => /^\d{3} \d{3}$/.test(document.querySelector('#verifyCode').value), null, { timeout: 8000 });
}

async function openVerify(page) {
  await page.locator('#openVerifyBtn').click();
  await page.locator('#verifyModal').waitFor({ state: 'visible' });
}

async function openBackup(page) {
  await page.locator('#openBackupBtn').click();
  await page.locator('#backupModal').waitFor({ state: 'visible' });
}

async function browseContext(browser, options) {
  const context = await browser.newContext(Object.assign({
    viewport: { width: 1440, height: 900 },
    locale: 'zh-CN',
    permissions: ['clipboard-read', 'clipboard-write'],
    acceptDownloads: true,
    // Playwright 的 waitForFunction 在页面主世界求值，严格 CSP（无 unsafe-eval）会拦截测试工具自身的 eval；
    // 这里仅为测试上下文开启 bypassCSP，被测服务的 CSP 响应头与真实浏览器拦截行为仍由集成测试与常规加载验证。
    bypassCSP: true
  }, options || {}));
  context.setDefaultTimeout(8000);
  context.setDefaultNavigationTimeout(15000);
  return context;
}

function watchErrors(page, collector, ignoreNetworkAbort) {
  page.on('console', (msg) => {
    if (msg.type() !== 'error') {
      return;
    }
    const text = msg.text();
    if (ignoreNetworkAbort && /ERR_FAILED|Failed to load resource/.test(text)) {
      return;
    }
    // 测试会主动提交非法密钥/验证码（400），并在“前后端分离”步骤主动探测后端根路径 404 以确认其为纯 API；
    // 浏览器会为这些预期内的 HTTP 状态打印资源加载日志，不视为脚本错误。
    if (/Failed to load resource: the server responded with a status of (400|404) \(/.test(text)) {
      return;
    }
    collector.push('console: ' + text);
  });
  page.on('pageerror', (err) => collector.push('pageerror: ' + err.message));
}

// ------------------------------------------------------------------ 测试主体

async function main() {
  logLine('INFO', 'GitHub 2FA Validator 浏览器端到端测试');
  logLine('INFO', '被测地址: ' + BASE);
  logLine('INFO', '测试日志: ' + E2E_LOG);
  logLine('INFO', 'Chrome: ' + ARGS.chrome);
  logLine('INFO', '临时目录: ' + E2E_TMP);

  const browser = await chromium.launch({
    executablePath: ARGS.chrome,
    headless: !ARGS.headed,
    args: ['--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage']
  });

  const context = await browseContext(browser);
  const page = await context.newPage();
  const pageErrors = [];
  watchErrors(page, pageErrors, false);

  // 各步骤共享的数据
  const secrets = {
    alice: randomSecret(20),
    bob: randomSecret(20),
    carol: randomSecret(20),
    extra: randomSecret(20),
    validRestore: randomSecret(20),
    xss: randomSecret(20),
    prefill: randomSecret(20),
    prefillUri: randomSecret(20)
  };
  const apps = {
    demo: { name: 'GitHub · 演示账号', secret: DEMO_SECRET },
    alice: { name: 'GitHub · alice', secret: secrets.alice },
    aliceWork: { name: 'GitHub · alice (work)', secret: secrets.alice },
    bob: { name: 'GitHub · bob', secret: secrets.bob },
    carol: { name: 'GitHub · carol', secret: secrets.carol },
    extra: { name: 'GitHub · extra', secret: secrets.extra }
  };
  const downloads = {};

  // ---------------------------------------------------------------- 1. 初始加载
  await page.goto(BASE, { waitUntil: 'networkidle' });
  await page.waitForFunction(() => {
    const el = document.querySelector('#syncText');
    return el && el.textContent.includes('后端在线');
  }, null, { timeout: 8000 });

  await step('初始加载：标题、空状态、后端在线与 Java 8 同步状态', async () => {
    assertEq(await page.title(), 'GitHub 2FA Validator · 本地 TOTP 验证台', '页面标题');
    const sync = await page.locator('#syncText').innerText();
    assertIncludes(sync, '后端在线');
    assertIncludes(sync, 'Java 8');
    assertIncludes(sync, '时钟偏差');
    assertEq(await page.locator('#accountCount').innerText(), '0 个账号');
    assert(await page.locator('#emptyPanel').isVisible(), '空状态面板应显示');
    assertEq(await page.locator('.code-card').count(), 0, '初始无账号卡片');
    assertEq(await page.locator('#addTileBtn').count(), 1, '添加磁贴');
    assertEq(await page.locator('#versionLabel').innerText(), 'v1.1.2');
    const tickerWidth = await page.locator('#tickerFill').evaluate((el) => parseFloat(el.style.width));
    assert(tickerWidth > 0 && tickerWidth <= 100, '顶部计时条宽度应在 (0,100]：' + tickerWidth);
    const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    assertEq(bg, 'rgb(255, 255, 255)', '默认亮色背景');
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    assert(overflow <= 1, '桌面端不应横向溢出：' + overflow);
  });

  // ---------------------------------------------------------------- 1.5 前后端分离跨源验证
  await step('前后端分离：页面与 API 跨源运行，/config.js 指向独立后端且 CORS 生效', async () => {
    const runtime = await page.evaluate(() => ({
      origin: window.location.origin,
      apiBase: (window.GITHUB_2FA_CONFIG && window.GITHUB_2FA_CONFIG.apiBase) || ''
    }));
    assert(/^https?:\/\//.test(runtime.apiBase), 'config.js 应提供有效的 apiBase：' + runtime.apiBase);
    assert(new URL(runtime.apiBase).origin !== runtime.origin,
      '前端页面与后端 API 应处于不同来源：' + runtime.origin + ' vs ' + runtime.apiBase);
    const probe = await page.evaluate(async (base) => {
      const res = await fetch(base.replace(/\/+$/, '') + '/api/health', {
        headers: { 'Accept': 'application/json' },
        cache: 'no-store'
      });
      return {
        ok: res.ok,
        status: res.status,
        type: res.type,
        body: await res.json()
      };
    }, runtime.apiBase);
    assert(probe.ok && probe.type === 'cors', '跨源健康检查应以 CORS 模式成功返回：' + JSON.stringify(probe).slice(0, 200));
    assert(probe.body && probe.body.mode === 'api-only', '跨源健康检查应返回 api-only：' + JSON.stringify(probe).slice(0, 200));
    // 说明：Access-Control-Allow-Origin 不是 CORS 安全列表响应头，浏览器 JS 默认不可读取；
    // 后端 ACAO/Vary/预检头的精确断言由 integration_test.py 通过原始 HTTP 请求完成，这里以 fetch 成功（type=cors）验证 CORS 真实生效。

    const backendRoot = await page.evaluate(async (base) => {
      const res = await fetch(base.replace(/\/+$/, '') + '/', { cache: 'no-store' });
      const text = await res.text();
      return { status: res.status, type: res.headers.get('content-type') || '', body: text.slice(0, 200) };
    }, runtime.apiBase);
    assertEq(backendRoot.status, 404, '后端 / 应为 404（纯 API，不托管前端）');
    assert(!backendRoot.type.includes('text/html'), '后端 / 不应返回前端 HTML');
    assertIncludes(backendRoot.body, 'API', '后端根路径 404 应提示纯 API 服务');
  });

  // ---------------------------------------------------------------- 2. 演示账号
  await step('载入演示账号：卡片、颜色、独立 TOTP 对拍、下一个验证码', async () => {
    await page.locator('#demoBtn').click();
    await waitCardReady(page, apps.demo.name);
    await waitSafeWindow(page, 7000);
    assertEq(await page.locator('#accountCount').innerText(), '1 个账号');
    assert(await page.locator('#emptyPanel').isHidden(), '添加后空状态应隐藏');
    const card = cardByName(page, apps.demo.name);
    const stripe = await card.locator('.code-stripe').evaluate((el) => getComputedStyle(el).backgroundColor);
    assertEq(stripe, 'rgb(31, 136, 61)', '默认色条应为品牌绿');
    const data = await readCard(page, apps.demo.name);
    const now = Date.now();
    assertEq(data.code, totp(DEMO_SECRET, now), '卡片当前码应与独立 TOTP 实现一致');
    assertEq(data.next, totp(DEMO_SECRET, now + 30000), '卡片下一个码应与独立 TOTP 实现一致');
    assert(data.ring >= 1 && data.ring <= 30, '倒计时环数字应在 1..30：' + data.ring);
    const stored = await storedApps(page);
    assertEq(stored.length, 1);
    assertEq(stored[0].name, apps.demo.name);
    assertEq(stored[0].secret, DEMO_SECRET);
    assertEq(stored[0].color, COLORS[0]);
    assert(typeof stored[0].id === 'string' && stored[0].id.startsWith('a_'), '账号 id 前缀');
    assert(typeof stored[0].createdAt === 'number', 'createdAt');
    await waitToastContains(page, '已载入演示账号');
  });

  // ---------------------------------------------------------------- 3. 复制
  await step('点击复制当前码 / 下一个码，并校验剪贴板内容与 Toast', async () => {
    await waitSafeWindow(page, 5000);
    const card = cardByName(page, apps.demo.name);
    const data = await readCard(page, apps.demo.name);
    await card.locator('.code-btn').click();
    await page.waitForTimeout(120);
    const clip1 = await page.evaluate(() => navigator.clipboard.readText());
    assertEq(clip1, data.code, '复制当前码');
    await waitToastContains(page, '已复制 ' + apps.demo.name + ' 的验证码');
    await card.locator('.next-btn').click();
    await page.waitForTimeout(120);
    const clip2 = await page.evaluate(() => navigator.clipboard.readText());
    assertEq(clip2, data.next, '复制下一个码');
    await waitToastContains(page, '已复制 ' + apps.demo.name + ' 的下一个验证码');
  });

  // ---------------------------------------------------------------- 4. 手动添加
  await step('快捷键 N 打开添加弹窗、Esc 关闭；空/非法/重复密钥校验；手动添加 alice 并规范化', async () => {
    await page.evaluate(() => { if (document.activeElement) document.activeElement.blur(); });
    await page.keyboard.press('n');
    await page.locator('#addModal').waitFor({ state: 'visible' });
    await closeTopModal(page);
    await page.locator('#addModal').waitFor({ state: 'hidden' });

    await openAddModal(page, 'manual');
    await page.locator('#manualSubmit').click();
    await page.locator('#manualError').waitFor({ state: 'visible' });
    assertIncludes(await page.locator('#manualError').innerText(), '请输入 GitHub 设置密钥');

    await page.locator('#manualName').fill('Bad Secret');
    await page.locator('#manualSecret').fill('NOT-VALID-0189');
    await page.locator('#manualSubmit').click();
    await page.waitForFunction(() => {
      const el = document.querySelector('#manualError');
      return !el.hidden && el.textContent.includes('Base32');
    });
    assertIncludes(await page.locator('#manualError').innerText(), 'Base32');

    await page.locator('#manualName').fill('GitHub · duplicate');
    await page.locator('#manualSecret').fill(DEMO_SECRET);
    await page.locator('#manualSubmit').click();
    await page.waitForFunction(() => {
      const el = document.querySelector('#manualError');
      return !el.hidden && el.textContent.includes('已存在相同密钥');
    });
    assertIncludes(await page.locator('#manualError').innerText(), apps.demo.name);

    const spacedLower = secrets.alice.toLowerCase().replace(/(.{4})/g, '$1 ').trim();
    await page.locator('#manualName').fill(apps.alice.name);
    await page.locator('#manualSecret').fill(spacedLower);
    // 显示/隐藏密钥按钮
    await page.locator('#manualSecretToggle').click();
    assertEq(await page.locator('#manualSecret').getAttribute('type'), 'text', '切换为明文显示');
    await page.locator('#manualSecretToggle').click();
    assertEq(await page.locator('#manualSecret').getAttribute('type'), 'password', '切换回掩码显示');
    await page.locator('#manualSubmit').click();
    await page.locator('#addModal').waitFor({ state: 'hidden' });
    await waitCardReady(page, apps.alice.name);
    assertEq(await page.locator('#accountCount').innerText(), '2 个账号');
    await waitToastContains(page, '已添加账号 ' + apps.alice.name);
    const stored = await storedApps(page);
    const alice = stored.find((item) => item.name === apps.alice.name);
    assertEq(alice.secret, secrets.alice, '小写/空格密钥应规范化为大写无填充 Base32');
    assertEq(alice.color, COLORS[1], '第二个账号使用第二种色条颜色');
    assertEq((await cardNames(page)).join('|'), apps.demo.name + '|' + apps.alice.name, '卡片顺序');
    await waitSafeWindow(page, 6000);
    const data = await readCard(page, apps.alice.name);
    assertEq(data.code, totp(secrets.alice, Date.now()), 'alice 当前码与独立 TOTP 一致');
  });

  // ---------------------------------------------------------------- 5. otpauth 链接
  await step('otpauth 链接：空链接报错、不兼容参数（SHA256/8 位/60 秒）阻止添加、兼容链接添加 bob', async () => {
    await openAddModal(page, 'uri');
    await page.locator('#uriParseBtn').click();
    await page.locator('#uriError').waitFor({ state: 'visible' });
    assertIncludes(await page.locator('#uriError').innerText(), '请先粘贴');

    await page.locator('#uriInput').fill('otpauth://totp/GitHub:bob?issuer=GitHub&secret='
      + secrets.bob + '&algorithm=SHA256&digits=8&period=60');
    await page.locator('#uriParseBtn').click();
    await page.locator('#uriResult').waitFor({ state: 'visible' });
    assertIncludes(await page.locator('#uriResultStatus').innerText(), '参数与 GitHub 不兼容');
    assert(await page.locator('#uriAddBtn').isDisabled(), '不兼容时添加按钮应禁用');
    const warning = await page.locator('#uriWarning').innerText();
    assertIncludes(warning, 'SHA256');
    assertIncludes(warning, '8 位');
    assertIncludes(warning, '60 秒');
    assertEq(await page.locator('#uriParams').innerText(), 'SHA256 · 8 位 · 60 秒');

    const goodUri = 'otpauth://totp/GitHub:bob?issuer=GitHub&secret='
      + encodeURIComponent(secrets.bob + '========') + '&algorithm=SHA1&digits=6&period=30';
    await page.locator('#uriInput').fill(goodUri);
    assert(await page.locator('#uriResult').isHidden(), '编辑链接后旧解析结果应隐藏');
    await page.locator('#uriParseBtn').click();
    await page.locator('#uriResult').waitFor({ state: 'visible' });
    assertIncludes(await page.locator('#uriResultStatus').innerText(), '解析成功');
    assert(!(await page.locator('#uriAddBtn').isDisabled()), '兼容时添加按钮可用');
    assertEq(await page.locator('#uriName').inputValue(), apps.bob.name);
    assertEq(await page.locator('#uriParams').innerText(), 'SHA1 · 6 位 · 30 秒');
    assert(await page.locator('#uriWarning').isHidden(), '兼容时不显示告警');
    await page.locator('#uriAddBtn').click();
    await page.locator('#addModal').waitFor({ state: 'hidden' });
    await waitCardReady(page, apps.bob.name);
    assertEq(await page.locator('#accountCount').innerText(), '3 个账号');
    const storedBob = (await storedApps(page)).find((item) => item.name === apps.bob.name);
    assertEq(storedBob.secret, secrets.bob, '填充 secret 应规范化');
    assertEq(storedBob.color, COLORS[2], '第三个账号使用第三种色条颜色');
  });

  // ---------------------------------------------------------------- 6. 扫码
  await step('扫码添加：上传二维码图片识别并添加 carol', async () => {
    const uri = 'otpauth://totp/GitHub:carol?issuer=GitHub&secret=' + secrets.carol
      + '&algorithm=SHA1&digits=6&period=30';
    const png = await makeQrPng(page, uri);
    await openAddModal(page, 'scan');
    assert(await page.locator('#scanPlaceholder').isVisible(), '扫码占位提示可见');
    await page.locator('#scanFileInput').setInputFiles({ name: 'github-carol-qr.png', mimeType: 'image/png', buffer: png });
    await page.locator('#uriResult').waitFor({ state: 'visible', timeout: 8000 });
    assert((await page.locator('#tabUri').getAttribute('class')).includes('is-active'), '识别后应切到 otpauth 标签');
    assertEq(await page.locator('#uriInput').inputValue(), uri);
    assertEq(await page.locator('#uriName').inputValue(), apps.carol.name);
    await waitToastContains(page, '二维码已识别');
    await page.locator('#uriAddBtn').click();
    await page.locator('#addModal').waitFor({ state: 'hidden' });
    await waitCardReady(page, apps.carol.name);
    assertEq(await page.locator('#accountCount').innerText(), '4 个账号');
    assertEq((await storedApps(page)).find((item) => item.name === apps.carol.name).color, COLORS[3]);
  });

  await step('扫码异常：非 otpauth 二维码、无二维码图片、摄像头权限拒绝', async () => {
    await openAddModal(page, 'scan');
    const wrongQr = await makeQrPng(page, 'https://example.com/not-an-otpauth-uri');
    await page.locator('#scanFileInput').setInputFiles({ name: 'wrong-qr.png', mimeType: 'image/png', buffer: wrongQr });
    await page.waitForFunction(() => {
      const el = document.querySelector('#scanStatus');
      return !el.hidden && el.classList.contains('is-error') && el.textContent.includes('不是 otpauth:// 链接');
    });
    assertIncludes(await page.locator('#scanStatus').innerText(), '不是 otpauth:// 链接');
    assert(await page.locator('#panelScan').isVisible(), '非法二维码后仍停留在扫码标签');

    const blank = await makeBlankPng(page);
    await page.locator('#scanFileInput').setInputFiles({ name: 'blank.png', mimeType: 'image/png', buffer: blank });
    await page.waitForFunction(() => {
      const el = document.querySelector('#scanStatus');
      return !el.hidden && el.classList.contains('is-error') && el.textContent.includes('未识别到二维码');
    });
    assertIncludes(await page.locator('#scanStatus').innerText(), '未识别到二维码');

    await page.evaluate(() => {
      const md = navigator.mediaDevices || {};
      Object.defineProperty(navigator, 'mediaDevices', {
        configurable: true,
        value: Object.assign(md, {
          getUserMedia: () => Promise.reject(Object.assign(new Error('Permission denied'), { name: 'NotAllowedError' }))
        })
      });
    });
    await page.locator('#scanCameraBtn').click();
    await page.waitForFunction(() => {
      const el = document.querySelector('#scanStatus');
      return !el.hidden && el.classList.contains('is-error') && el.textContent.includes('权限被拒绝');
    });
    assertIncludes(await page.locator('#scanStatus').innerText(), '摄像头权限被拒绝');
    assert(!(await page.locator('#scanCameraBtn').isDisabled()), '失败后摄像头按钮应恢复可用');
    await closeTopModal(page);
    await page.locator('#addModal').waitFor({ state: 'hidden' });
  });

  // ---------------------------------------------------------------- 7. 配置账号
  await step('配置账号：二维码 SVG、密钥掩码/显示/复制、复制 URI、改名与换色保存、取消不生效', async () => {
    const card = cardByName(page, apps.alice.name);
    await card.locator('.gear-btn').click();
    await page.locator('#configModal').waitFor({ state: 'visible' });
    assertEq(await page.locator('#configQr svg').count(), 1, '二维码应渲染为 SVG');
    const qrViewBox = await page.locator('#configQr svg').getAttribute('viewBox');
    assert(qrViewBox && /^0 0 \d+ \d+$/.test(qrViewBox), '二维码 SVG viewBox: ' + qrViewBox);
    assert((await page.locator('#configQr svg path').count()) >= 1, '二维码 SVG 应包含模块路径');
    assertEq(await page.locator('#configName').inputValue(), apps.alice.name);

    const masked = await page.locator('#configSecret').inputValue();
    assert(masked.includes('••••') && !masked.includes(secrets.alice), '密钥默认应为掩码：' + masked);
    assertEq(masked, secrets.alice.slice(0, 4) + ' •••• •••• ' + secrets.alice.slice(-4));
    await page.locator('#configSecretToggle').click();
    const revealed = await page.locator('#configSecret').inputValue();
    assertEq(revealed.replace(/\s+/g, ''), secrets.alice, '显示密钥后可看到完整密钥');
    assert((await page.locator('#configSecretToggle').getAttribute('aria-label')).includes('隐藏'), '显示后按钮语义');
    await page.locator('#configSecretToggle').click();
    assert((await page.locator('#configSecret').inputValue()).includes('••••'), '再次点击恢复掩码');

    await page.locator('#configSecretCopy').click();
    await page.waitForTimeout(120);
    assertEq(await page.evaluate(() => navigator.clipboard.readText()), secrets.alice, '复制密钥内容');
    await waitToastContains(page, '已复制账号密钥');

    await page.locator('#configCopyUriBtn').click();
    await page.waitForTimeout(120);
    const copiedUri = await page.evaluate(() => navigator.clipboard.readText());
    assert(copiedUri.startsWith('otpauth://totp/GitHub%3Aalice?'), 'otpauth 链接标签：' + copiedUri);
    assert(copiedUri.includes('secret=' + secrets.alice), 'otpauth 链接包含密钥');
    assert(copiedUri.includes('algorithm=SHA1') && copiedUri.includes('digits=6') && copiedUri.includes('period=30'), 'otpauth 参数');
    assert(copiedUri.includes('issuer=GitHub'), 'otpauth issuer');
    await waitToastContains(page, '已复制 otpauth 链接');

    await page.locator('#configName').fill(apps.aliceWork.name);
    await page.locator('.color-swatch[data-color="' + COLORS[2] + '"]').click();
    assert((await page.locator('.color-swatch[data-color="' + COLORS[2] + '"]').getAttribute('class')).includes('is-active'), '色块选中态');
    await page.locator('#configSaveBtn').click();
    await page.locator('#configModal').waitFor({ state: 'hidden' });
    await waitCardReady(page, apps.aliceWork.name);
    const updatedCard = cardByName(page, apps.aliceWork.name);
    assertEq(await updatedCard.locator('.code-stripe').evaluate((el) => getComputedStyle(el).backgroundColor), 'rgb(130, 80, 223)', '色条颜色更新');
    assertEq(await cardByName(page, apps.alice.name).count(), 0, '旧名称卡片应消失');
    const storedAlice = (await storedApps(page)).find((item) => item.secret === secrets.alice);
    assertEq(storedAlice.name, apps.aliceWork.name);
    assertEq(storedAlice.color, COLORS[2]);

    await updatedCard.locator('.gear-btn').click();
    await page.locator('#configName').fill('GitHub · should-not-save');
    await page.locator('#configModal .modal-actions .btn-ghost[data-close-modal]').click();
    await page.locator('#configModal').waitFor({ state: 'hidden' });
    assertEq(await cardByName(page, apps.aliceWork.name).count(), 1, '取消后名称不应被修改');
    assertEq(await cardByName(page, 'GitHub · should-not-save').count(), 0);
  });

  // ---------------------------------------------------------------- 8. 搜索与快捷键 / 主题
  await step('搜索过滤、无结果态、清除搜索；快捷键 / N V B T 与 Esc', async () => {
    await page.evaluate(() => { if (document.activeElement) document.activeElement.blur(); });
    await page.keyboard.press('/');
    assertEq(await page.evaluate(() => document.activeElement.id), 'searchInput', '/ 聚焦搜索框');
    await page.keyboard.type('alice');
    await page.waitForFunction(() => document.querySelector('#accountCount').textContent === '1 / 4 个账号');
    const visibleAfterFilter = await page.locator('.code-card:not([hidden]) .code-name').allInnerTexts();
    assertEq(visibleAfterFilter.join('|'), apps.aliceWork.name, '搜索 alice 仅显示 alice 卡片');
    assert(await page.locator('#emptyPanel').isHidden(), '搜索时隐藏空状态');
    await page.keyboard.press('Escape');
    assertEq(await page.locator('#searchInput').inputValue(), '', 'Esc 清空搜索');
    await page.waitForFunction(() => document.querySelector('#accountCount').textContent === '4 个账号');
    assertEq(await page.locator('.code-card:not([hidden])').count(), 4, '清除搜索后恢复全部卡片');

    await page.keyboard.type('zzz-no-match');
    await page.locator('#searchEmpty').waitFor({ state: 'visible' });
    assertIncludes(await page.locator('#searchEmpty').innerText(), 'zzz-no-match');
    assertEq(await page.locator('#accountCount').innerText(), '0 / 4 个账号');
    await page.locator('#clearSearchBtn').click();
    await page.locator('#searchEmpty').waitFor({ state: 'hidden' });
    assertEq(await page.locator('.code-card:not([hidden])').count(), 4);

    await page.evaluate(() => { if (document.activeElement) document.activeElement.blur(); });
    const themeBefore = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
    await page.keyboard.press('t');
    const themeAfter = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
    assert(themeBefore !== themeAfter, '按 T 应切换主题');
    assertEq(await page.evaluate(() => localStorage.getItem('gh2fa:theme')), themeAfter, '主题写入 localStorage');
    if (themeAfter === 'dark') {
      assertEq(await page.evaluate(() => getComputedStyle(document.body).backgroundColor), 'rgb(13, 17, 23)', '暗色背景');
      assertEq(await page.locator('#themeColorMeta').getAttribute('content'), '#0d1117');
    }
    await page.keyboard.press('t');
    assertEq(await page.evaluate(() => document.documentElement.getAttribute('data-theme')), themeBefore, '再次按 T 恢复');

    for (const [key, modalId] of [['v', '#verifyModal'], ['b', '#backupModal'], ['n', '#addModal']]) {
      await page.evaluate(() => { if (document.activeElement && document.activeElement !== document.body) document.activeElement.blur(); });
      assertEq(await page.locator('.modal-layer:not([hidden])').count(), 0, '按 ' + key + ' 前不应有打开的弹窗');
      await page.keyboard.press(key);
      await page.locator(modalId).waitFor({ state: 'visible' });
      await page.keyboard.press('Escape');
      await page.locator(modalId).waitFor({ state: 'hidden' });
    }
    assertEq(await page.locator('#addModal').isHidden() && await page.locator('#verifyModal').isHidden()
      && await page.locator('#backupModal').isHidden(), true, 'Esc 关闭全部弹窗');
  });

  await step('暗色主题持久化：刷新后保持暗色，再切回亮色', async () => {
    const current = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
    if (current !== 'dark') {
      await page.locator('#themeToggleBtn').click();
    }
    assertEq(await page.evaluate(() => document.documentElement.getAttribute('data-theme')), 'dark');
    assertEq(await page.evaluate(() => localStorage.getItem('gh2fa:theme')), 'dark');
    await page.reload({ waitUntil: 'networkidle' });
    await waitAllCodesReady(page);
    assertEq(await page.evaluate(() => document.documentElement.getAttribute('data-theme')), 'dark', '刷新后保持暗色');
    assertEq(await page.evaluate(() => getComputedStyle(document.body).backgroundColor), 'rgb(13, 17, 23)');
    assertIncludes(await page.locator('#syncText').innerText(), '后端在线');
    assertEq(await page.locator('#accountCount').innerText(), '4 个账号');
    await page.locator('#themeToggleBtn').click();
    assertEq(await page.evaluate(() => document.documentElement.getAttribute('data-theme')), 'light');
    assertEq(await page.evaluate(() => localStorage.getItem('gh2fa:theme')), 'light');
  });

  // ---------------------------------------------------------------- 9. 验证台
  await step('验证台：当前码 / 上一窗 / 下一窗 / 错误码 / 严格模式 / 历史记录与脱敏', async () => {
    await waitSafeWindow(page, 24000);
    await openVerify(page);
    await page.waitForTimeout(80);
    const options = await page.locator('#verifyAccount option').allInnerTexts();
    assertEq(options.length, 5, '4 个账号 + 手动密钥选项');
    assertEq(options[4], '手动输入密钥（不保存）');
    assertEq(await page.locator('#verifyWindow').inputValue(), '1');
    assertIncludes(await page.locator('#windowNote').innerText(), '90 秒');
    assertEq(await page.evaluate(() => document.activeElement.id), 'verifyCode', '打开验证台默认聚焦验证码输入框');

    // 输入过滤与格式化
    await page.locator('#verifyCode').fill('12ab34');
    assertEq(await page.locator('#verifyCode').inputValue(), '123 4', '非数字过滤与 3+3 格式');
    await page.locator('#verifyCode').fill('');
    await page.locator('#verifySubmit').click();
    await page.locator('#verifyError').waitFor({ state: 'visible' });
    assertIncludes(await page.locator('#verifyError').innerText(), '请输入完整的 6 位验证码');
    assert(await page.locator('#verifyResult').isHidden(), '未提交时不应显示结果');

    // 使用第一个账号（演示账号）并点击“当前码”辅助填入
    await page.locator('#verifyAccount').selectOption({ index: 0 });
    await clickDemoChip(page, 'current');
    const resultCurrent = await submitVerifyAndWait(page);
    assertIncludes(resultCurrent, '验证通过');
    assertIncludes(resultCurrent, 'PASS · OFFSET 0');
    assertIncludes(resultCurrent, '验证码与当前时间窗完全匹配');
    assertIncludes(resultCurrent, '账号：' + apps.demo.name);
    assertIncludes(resultCurrent, '窗口：±1');
    let history = await storedHistory(page);
    assertEq(history.length, 1);
    assertEq(JSON.stringify(Object.keys(history[0]).sort()), JSON.stringify(['checkedAt', 'matchedOffset', 'name', 'valid', 'window']));
    assertEq(history[0].valid, true);
    assertEq(history[0].matchedOffset, 0);
    assert(!JSON.stringify(history).includes(DEMO_SECRET) && !JSON.stringify(history).includes(secrets.alice), '历史记录不得包含密钥');
    const historyText = await page.locator('#historyList').innerText();
    assertIncludes(historyText, '通过 · 偏移 0');

    // 上一窗
    await clickDemoChip(page, 'previous');
    const resultPrev = await submitVerifyAndWait(page);
    assertIncludes(resultPrev, '验证通过（容差范围内）');
    assertIncludes(resultPrev, 'OFFSET -1');
    assertIncludes(resultPrev, '前一个时间窗');
    history = await storedHistory(page);
    assertEq(history[0].matchedOffset, -1);
    assertIncludes(await page.locator('#historyList').innerText(), '通过 · 偏移 -1');

    // 下一窗
    await clickDemoChip(page, 'next');
    const resultNext = await submitVerifyAndWait(page);
    assertIncludes(resultNext, '验证通过（容差范围内）');
    assertIncludes(resultNext, 'OFFSET +1');
    assertIncludes(resultNext, '下一个时间窗');
    history = await storedHistory(page);
    assertEq(history[0].matchedOffset, 1);
    assertIncludes(await page.locator('#historyList').innerText(), '通过 · 偏移 +1');

    // 错误码
    await clickDemoChip(page, 'wrong');
    const resultWrong = await submitVerifyAndWait(page);
    assertIncludes(resultWrong, '验证失败');
    assertIncludes(resultWrong, 'FAILED');
    assertIncludes(resultWrong, '不匹配当前时间窗 ±1');
    history = await storedHistory(page);
    assertEq(history.length, 4);
    assertEq(history[0].valid, false);
    assertEq(history[0].matchedOffset, null);
    assertIncludes(await page.locator('#historyList').innerText(), '未通过');

    // 严格 ±0：上一窗应失败
    await page.locator('#verifyWindow').selectOption('0');
    assertIncludes(await page.locator('#windowNote').innerText(), '仅接受当前时间窗');
    assert(await page.locator('#verifyResult').isHidden(), '切换容差后应隐藏旧结果');
    await clickDemoChip(page, 'previous');
    const resultStrict = await submitVerifyAndWait(page);
    assertIncludes(resultStrict, '验证失败');
    assertIncludes(resultStrict, '不匹配当前时间窗 ±0');
    assertEq((await storedHistory(page))[0].window, 0);
    assertEq((await storedHistory(page))[0].valid, false);

    // 宽松 ±2：当前码通过；历史最多保留 6 条
    await page.locator('#verifyWindow').selectOption('2');
    assertIncludes(await page.locator('#windowNote').innerText(), '150 秒');
    await clickDemoChip(page, 'current');
    const resultLoose = await submitVerifyAndWait(page);
    assertIncludes(resultLoose, '验证通过');
    assertIncludes(resultLoose, '窗口：±2');
    history = await storedHistory(page);
    assertEq(history.length, 6, '历史记录上限 6 条');
    assertEq(history[0].window, 2);
    await clickDemoChip(page, 'wrong');
    await submitVerifyAndWait(page);
    history = await storedHistory(page);
    assertEq(history.length, 6, '超过 6 条后仍保持 6 条');
    assertEq(history[0].valid, false, '最新记录在最前');

    await page.locator('#clearHistoryBtn').click();
    await page.locator('#verifyHistory').waitFor({ state: 'hidden' });
    assertEq((await storedHistory(page)).length, 0, '清空历史');
    await closeTopModal(page);
    await page.locator('#verifyModal').waitFor({ state: 'hidden' });
  });

  await step('验证台：手动输入密钥校验（不保存），非法密钥报错且不改变本地账号', async () => {
    await openVerify(page);
    await page.waitForTimeout(80);
    const appsBefore = await storedApps(page);
    await page.locator('#verifyAccount').selectOption('__manual__');
    await page.waitForTimeout(80);
    assert(await page.locator('#verifyManualSecretField').isVisible(), '手动模式显示密钥输入框');
    assertEq(await page.evaluate(() => document.activeElement.id), 'verifyManualSecret', '切到手动模式聚焦密钥框');
    await page.locator('#verifyWindow').selectOption('1');
    await page.locator('#verifyManualSecret').fill('NOT-VALID!');
    await fillVerifyCode(page, '123456');
    await page.locator('#verifySubmit').click();
    await page.locator('#verifyError').waitFor({ state: 'visible' });
    assertIncludes(await page.locator('#verifyError').innerText(), 'Base32');
    assert(await page.locator('#verifyResult').isHidden(), '非法密钥不应显示校验结果');

    await page.locator('#verifyManualSecret').fill(DEMO_SECRET);
    await clickDemoChip(page, 'current');
    const result = await submitVerifyAndWait(page);
    assertIncludes(result, '验证通过');
    assertIncludes(result, '账号：手动密钥');
    assertEq(await storedApps(page).then((list) => list.length), appsBefore.length, '手动密钥不得写入账号存储');
    assertEq(await storedApps(page).then((list) => JSON.stringify(list)), JSON.stringify(appsBefore), '账号存储内容不变');
    await closeTopModal(page);
    await page.locator('#verifyModal').waitFor({ state: 'hidden' });
  });

  // ---------------------------------------------------------------- 10. 删除账号
  await step('删除账号：确认弹窗取消不删除；确认后删除 bob 并同步本地存储', async () => {
    await cardByName(page, apps.bob.name).locator('.gear-btn').click();
    await page.locator('#configModal').waitFor({ state: 'visible' });
    await page.locator('#configDeleteBtn').click();
    await page.locator('#confirmModal').waitFor({ state: 'visible' });
    assertIncludes(await page.locator('#confirmMessage').innerText(), apps.bob.name);
    assertIncludes(await page.locator('#confirmMessage').innerText(), '不会影响 GitHub');
    await page.locator('#confirmCancelBtn').click();
    await page.locator('#confirmModal').waitFor({ state: 'hidden' });
    assertEq(await cardByName(page, apps.bob.name).count(), 1, '取消后账号仍存在');
    assert(await page.locator('#configModal').isVisible(), '取消确认后返回配置弹窗');
    await page.locator('#configDeleteBtn').click();
    await page.locator('#confirmModal').waitFor({ state: 'visible' });
    await page.locator('#confirmOkBtn').click();
    await page.locator('#configModal').waitFor({ state: 'hidden' });
    await page.waitForFunction((name) => {
      return !Array.from(document.querySelectorAll('.code-card .code-name')).some((el) => el.textContent === name);
    }, apps.bob.name);
    assertEq(await page.locator('#accountCount').innerText(), '3 个账号');
    await waitToastContains(page, '已删除 ' + apps.bob.name);
    const stored = await storedApps(page);
    assert(!stored.some((item) => item.name === apps.bob.name), 'localStorage 中应删除 bob');
    assertEq(stored.length, 3);
  });

  // ---------------------------------------------------------------- 11. 备份与恢复
  await step('备份：下载明文备份并校验格式与内容', async () => {
    await openBackup(page);
    const [download] = await Promise.all([
      page.waitForEvent('download', { timeout: 10000 }),
      page.locator('#exportPlainBtn').click()
    ]);
    assert(/^github-2fa-backup-plain-\d{8}-\d{6}\.json$/.test(download.suggestedFilename()), '明文备份文件名: ' + download.suggestedFilename());
    const target = path.join(E2E_TMP, 'plain-backup.json');
    await download.saveAs(target);
    downloads.plainPath = target;
    const parsed = JSON.parse(fs.readFileSync(target, 'utf8'));
    assertEq(parsed.format, 'github-2fa-backup');
    assertEq(parsed.version, 1);
    assertEq(parsed.encrypted, false);
    assert(typeof parsed.exportedAt === 'string' && !Number.isNaN(Date.parse(parsed.exportedAt)), 'exportedAt ISO 时间');
    assertEq(parsed.apps.length, 3, '明文备份应包含当前 3 个账号');
    assert(parsed.apps.some((a) => a.name === apps.demo.name && a.secret === DEMO_SECRET), '备份含演示账号');
    assert(parsed.apps.some((a) => a.name === apps.aliceWork.name && a.secret === secrets.alice && a.color === COLORS[2]), '备份含 alice 工作账号');
    assert(parsed.apps.some((a) => a.name === apps.carol.name && a.secret === secrets.carol), '备份含 carol');
    await waitToastContains(page, '已下载明文备份');
    await closeTopModal(page);
    await page.locator('#backupModal').waitFor({ state: 'hidden' });
  });

  await step('备份：加密密码长度校验；下载 AES-256-GCM 加密备份且密文不含明文密钥', async () => {
    await openBackup(page);
    await page.locator('#exportPassword').fill('short');
    await page.locator('#exportEncryptedBtn').click();
    await page.locator('#exportError').waitFor({ state: 'visible' });
    assertIncludes(await page.locator('#exportError').innerText(), '至少需要 8 位');
    await page.locator('#exportPassword').fill(PASSWORD);
    const [download] = await Promise.all([
      page.waitForEvent('download', { timeout: 15000 }),
      page.locator('#exportEncryptedBtn').click()
    ]);
    assert(/^github-2fa-backup-encrypted-\d{8}-\d{6}\.json$/.test(download.suggestedFilename()), '加密备份文件名: ' + download.suggestedFilename());
    const target = path.join(E2E_TMP, 'encrypted-backup.json');
    await download.saveAs(target);
    downloads.encryptedPath = target;
    const raw = fs.readFileSync(target, 'utf8');
    const parsed = JSON.parse(raw);
    assertEq(parsed.format, 'github-2fa-backup');
    assertEq(parsed.version, 1);
    assertEq(parsed.encrypted, true);
    assertEq(parsed.kdf, 'PBKDF2-SHA256');
    assertEq(parsed.iterations, 150000);
    assertEq(parsed.cipher, 'AES-256-GCM');
    for (const field of ['salt', 'iv', 'ciphertext']) {
      assert(typeof parsed[field] === 'string' && /^[A-Za-z0-9+/]+=*$/.test(parsed[field]), field + ' 应为 Base64');
    }
    assertEq(Buffer.from(parsed.iv, 'base64').length, 12, 'GCM IV 12 字节');
    assertEq(Buffer.from(parsed.salt, 'base64').length, 16, '盐 16 字节');
    assert(Buffer.from(parsed.ciphertext, 'base64').length > 32, '密文长度');
    for (const needle of [DEMO_SECRET, secrets.alice, secrets.carol, apps.demo.name, apps.aliceWork.name]) {
      assert(!raw.includes(needle), '加密备份不应包含明文: ' + needle);
    }
    assertEq(await page.locator('#exportPassword').inputValue(), '', '导出成功后清空密码输入框');
    await waitToastContains(page, '已下载加密备份（3 个账号）');
    await closeTopModal(page);
    await page.locator('#backupModal').waitFor({ state: 'hidden' });
  });

  await step('恢复明文备份：不删除现有账号；同名覆盖、新名追加；恢复后验证码自动刷新', async () => {
    // 当前 3 个：demo、alice (work)、carol。删除 carol，新增 extra，再恢复快照，验证 extra 保留且 carol 回归
    await cardByName(page, apps.carol.name).locator('.gear-btn').click();
    await page.locator('#configDeleteBtn').click();
    await page.locator('#confirmOkBtn').click();
    await page.locator('#configModal').waitFor({ state: 'hidden' });
    await waitCardReady(page, apps.demo.name);
    await openAddModal(page, 'manual');
    await page.locator('#manualName').fill(apps.extra.name);
    await page.locator('#manualSecret').fill(secrets.extra);
    await page.locator('#manualSubmit').click();
    await page.locator('#addModal').waitFor({ state: 'hidden' });
    await waitCardReady(page, apps.extra.name);
    assertEq(await page.locator('#accountCount').innerText(), '3 个账号');

    await openBackup(page);
    await page.locator('#importFileInput').setInputFiles(downloads.plainPath);
    await page.locator('#importNotice').waitFor({ state: 'visible' });
    assertIncludes(await page.locator('#importNotice').innerText(), '明文备份');
    assertIncludes(await page.locator('#importNotice').innerText(), '3 条记录');
    assert(!(await page.locator('#importRestoreBtn').isDisabled()), '读取备份后恢复按钮可用');
    await page.locator('#importRestoreBtn').click();
    await page.locator('#backupModal').waitFor({ state: 'hidden' });
    await waitToastContains(page, '新增 1 个，覆盖 2 个');
    await waitAllCodesReady(page);
    assertEq(await page.locator('#accountCount').innerText(), '4 个账号');
    const names = await cardNames(page);
    for (const expected of [apps.demo.name, apps.aliceWork.name, apps.extra.name, apps.carol.name]) {
      assert(names.includes(expected), '恢复后应包含账号: ' + expected + '，实际: ' + names.join('|'));
    }
    const stored = await storedApps(page);
    assertEq(stored.length, 4);
    assertEq(stored.find((a) => a.name === apps.carol.name).secret, secrets.carol);
    assertEq(stored.find((a) => a.name === apps.extra.name).secret, secrets.extra, '现有 extra 账号不被删除');
    await waitSafeWindow(page, 5000);
    assertEq((await readCard(page, apps.carol.name)).code, totp(secrets.carol, Date.now()), 'carol 恢复后验证码正确');
  });

  await step('恢复加密备份：错误密码被拒绝且不修改账号；正确密码恢复；现有账号保留', async () => {
    // 当前：demo、alice (work)、extra、carol。删除 carol -> 3 个，再导入加密快照 -> carol 回归，extra 保留
    await cardByName(page, apps.carol.name).locator('.gear-btn').click();
    await page.locator('#configDeleteBtn').click();
    await page.locator('#confirmOkBtn').click();
    await page.locator('#configModal').waitFor({ state: 'hidden' });
    await waitAllCodesReady(page);
    assertEq(await page.locator('#accountCount').innerText(), '3 个账号');

    await openBackup(page);
    await page.locator('#importFileInput').setInputFiles(downloads.encryptedPath);
    await page.locator('#importPasswordField').waitFor({ state: 'visible' });
    assertIncludes(await page.locator('#importNotice').innerText(), '加密备份');
    await page.locator('#importPassword').fill('WrongPass!2026');
    await page.locator('#importRestoreBtn').click();
    await page.locator('#importError').waitFor({ state: 'visible' });
    assertIncludes(await page.locator('#importError').innerText(), '密码错误或文件已损坏');
    assert(await page.locator('#backupModal').isVisible(), '解密失败后弹窗保持打开');
    assertEq(await page.locator('#accountCount').innerText(), '3 个账号', '解密失败不得修改账号');
    assert(!(await page.locator('#importRestoreBtn').isDisabled()), '失败后恢复按钮恢复可用');

    await page.locator('#importPassword').fill(PASSWORD);
    await page.locator('#importRestoreBtn').click();
    await page.locator('#backupModal').waitFor({ state: 'hidden' });
    await waitToastContains(page, '新增 1 个，覆盖 2 个');
    await waitAllCodesReady(page);
    assertEq(await page.locator('#accountCount').innerText(), '4 个账号');
    const stored = await storedApps(page);
    assert(stored.some((a) => a.name === apps.carol.name && a.secret === secrets.carol), 'carol 应通过加密备份恢复');
    assert(stored.some((a) => a.name === apps.extra.name && a.secret === secrets.extra), 'extra 应保留');
  });

  await step('异常备份文件：非法 JSON、错误格式、部分无效条目（跳过并统计）', async () => {
    await openBackup(page);
    await page.locator('#importFileInput').setInputFiles({ name: 'bad.json', mimeType: 'application/json', buffer: Buffer.from('{not-json', 'utf8') });
    await page.locator('#importError').waitFor({ state: 'visible' });
    assertIncludes(await page.locator('#importError').innerText(), '不是有效的 JSON');
    assert(await page.locator('#importRestoreBtn').isDisabled(), '非法文件后恢复按钮保持禁用');

    await page.locator('#importFileInput').setInputFiles({
      name: 'wrong-format.json', mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify({ format: 'other', version: 1, apps: [] }), 'utf8')
    });
    await page.waitForFunction(() => {
      const el = document.querySelector('#importError');
      return !el.hidden && el.textContent.includes('不支持的备份文件格式或版本');
    });
    assertEq(await page.locator('#importFileName').innerText(), 'wrong-format.json');

    const mixed = {
      format: 'github-2fa-backup',
      version: 1,
      encrypted: false,
      exportedAt: new Date().toISOString(),
      apps: [
        { name: 'GitHub · restored-valid', secret: secrets.validRestore, color: '#bf3989', createdAt: Date.now() },
        { name: 'Bad Entry', secret: 'INVALID!SECRET', color: '#cf222e', createdAt: Date.now() }
      ]
    };
    await page.locator('#importFileInput').setInputFiles({
      name: 'mixed.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(mixed), 'utf8')
    });
    await page.locator('#importNotice').waitFor({ state: 'visible' });
    assertIncludes(await page.locator('#importNotice').innerText(), '2 条记录');
    await page.locator('#importRestoreBtn').click();
    await page.locator('#backupModal').waitFor({ state: 'hidden' });
    await waitToastContains(page, '跳过 1 条无效记录');
    await waitCardReady(page, 'GitHub · restored-valid');
    assertEq(await page.locator('#accountCount').innerText(), '5 个账号');
    const stored = await storedApps(page);
    const restored = stored.find((a) => a.name === 'GitHub · restored-valid');
    assert(restored && restored.secret === secrets.validRestore && restored.color === '#bf3989', '有效条目应被恢复并保留颜色');
    assert(!stored.some((a) => a.name === 'Bad Entry'), '无效条目应跳过');
  });

  // ---------------------------------------------------------------- 12. XSS 防护
  await step('XSS 防护：恶意 HTML 名称按纯文本展示与存储，不执行脚本', async () => {
    const xssName = '<img src=x onerror="window.__xss=1">';
    await openAddModal(page, 'manual');
    await page.locator('#manualName').fill(xssName);
    await page.locator('#manualSecret').fill(secrets.xss);
    await page.locator('#manualSubmit').click();
    await page.locator('#addModal').waitFor({ state: 'hidden' });
    await waitCardReady(page, xssName);
    await page.waitForTimeout(250);
    assertEq(await page.evaluate(() => window.__xss === undefined), true, '不应执行注入脚本');
    const card = cardByName(page, xssName);
    assertEq(await card.locator('.code-name').innerText(), xssName, '名称应按纯文本原样展示');
    assertEq(await card.locator('img').count(), 0, '卡片内不得出现注入的 img 元素');
    const toastText = await latestToast(page);
    assertIncludes(toastText, xssName, 'Toast 中名称应以纯文本展示');
    assertEq(await page.locator('.toast img').count(), 0, 'Toast 内不得出现注入的 img 元素');
    await card.locator('.gear-btn').click();
    assertEq(await page.locator('#configName').inputValue(), xssName, '配置弹窗名称输入框应为原始字符串');
    assertEq(await page.locator('#configModal img').count(), 0, '配置弹窗内不得出现注入的 img 元素');
    await page.locator('#configDeleteBtn').click();
    assertIncludes(await page.locator('#confirmMessage').innerText(), xssName);
    await page.locator('#confirmOkBtn').click();
    await page.locator('#configModal').waitFor({ state: 'hidden' });
    await page.waitForFunction(() => document.querySelectorAll('.code-card').length === 5);
    assertEq(await page.locator('#accountCount').innerText(), '5 个账号');
  });

  // ---------------------------------------------------------------- 13. 快捷键补充：输入框内不触发单键快捷键
  await step('输入框聚焦时不触发单键快捷键；弹窗内焦点圈定与 Tab 循环', async () => {
    await page.locator('#searchInput').focus();
    await page.keyboard.type('v');
    assertEq(await page.locator('#searchInput').inputValue(), 'v', '搜索框内输入 v 不应打开验证台');
    assert(await page.locator('#verifyModal').isHidden(), '验证台应保持隐藏');
    await page.locator('#searchInput').fill('');
    await page.locator('#searchInput').dispatchEvent('input');
    await page.evaluate(() => { if (document.activeElement) document.activeElement.blur(); });

    await page.keyboard.press('n');
    await page.locator('#addModal').waitFor({ state: 'visible' });
    const focusedId = await page.evaluate(() => document.activeElement.id);
    assert(focusedId === 'manualName' || focusedId === 'addModal', '添加弹窗初始焦点应位于弹窗内：' + focusedId);
    await page.keyboard.press('Tab');
    await page.keyboard.press('Tab');
    await page.keyboard.press('Tab');
    const stillInside = await page.evaluate(() => !!document.activeElement.closest('#addModal'));
    assert(stillInside, 'Tab 焦点应保持在弹窗内');
    await page.keyboard.press('v');
    assert(await page.locator('#verifyModal').isHidden(), '弹窗打开时按 v 不应再开新弹窗');
    await page.keyboard.press('Escape');
    await page.locator('#addModal').waitFor({ state: 'hidden' });
  });

  // ---------------------------------------------------------------- 14. URL 预填（独立上下文，干净存储）
  await step('URL 预填：?name=&secret= 打开手动弹窗并清理地址栏；?uri= 自动解析', async () => {
    const prefCtx = await browseContext(browser);
    const prefErrors = [];
    const p1 = await prefCtx.newPage();
    watchErrors(p1, prefErrors, false);
    const url = BASE + '?name=' + encodeURIComponent('GitHub · dave') + '&secret=' + secrets.prefill + '&utm_source=test';
    await p1.goto(url, { waitUntil: 'networkidle' });
    await p1.locator('#addModal').waitFor({ state: 'visible' });
    assertEq(await p1.locator('#manualName').inputValue(), 'GitHub · dave');
    assertEq(await p1.locator('#manualSecret').inputValue(), secrets.prefill);
    assertEq(new URL(p1.url()).search, '', '预填后地址栏查询参数应被清理');
    assertIncludes(await latestToast(p1), '预填密钥');
    assertEq(await p1.locator('#emptyPanel').isVisible(), true, '预填不会自动添加账号');
    await p1.locator('#manualSubmit').click();
    await p1.locator('#addModal').waitFor({ state: 'hidden' });
    await waitCardReady(p1, 'GitHub · dave');
    assertEq(await p1.locator('#accountCount').innerText(), '1 个账号');
    assertEq((await storedApps(p1))[0].secret, secrets.prefill);
    await prefCtx.close();

    const prefCtx2 = await browseContext(browser);
    const p2 = await prefCtx2.newPage();
    watchErrors(p2, prefErrors, false);
    const uri = 'otpauth://totp/GitHub:erin?issuer=GitHub&secret=' + secrets.prefillUri
      + '&algorithm=SHA1&digits=6&period=30';
    await p2.goto(BASE + '?uri=' + encodeURIComponent(uri), { waitUntil: 'networkidle' });
    await p2.locator('#addModal').waitFor({ state: 'visible' });
    await p2.locator('#uriResult').waitFor({ state: 'visible' });
    assertEq(await p2.locator('#uriName').inputValue(), 'GitHub · erin');
    assertEq(new URL(p2.url()).search, '', 'URI 预填后地址栏查询参数应被清理');
    assertEq(await p2.locator('#tabUri').getAttribute('aria-selected'), 'true');
    await prefCtx2.close();
    assertEq(prefErrors.length, 0, 'URL 预填页面不应有控制台错误：' + prefErrors.join(' || '));
  });

  // ---------------------------------------------------------------- 15. 离线与恢复（路由拦截 API）
  await step('离线状态：API 不可用时显示离线与生成失败，点击同步按钮后恢复', async () => {
    const offCtx = await browseContext(browser);
    const offErrors = [];
    const offPage = await offCtx.newPage();
    watchErrors(offPage, offErrors, true);
    await offPage.addInitScript((app) => {
      localStorage.setItem('gh2fa:apps:v1', JSON.stringify([app]));
      localStorage.setItem('gh2fa:theme', 'light');
    }, { id: 'a_offline1', name: 'GitHub · 离线测试', secret: DEMO_SECRET, color: COLORS[0], createdAt: Date.now() });
    await offPage.route('**/api/**', (route) => route.abort('failed'));
    await offPage.goto(BASE, { waitUntil: 'domcontentloaded' });
    await offPage.waitForFunction(() => {
      const el = document.querySelector('#syncState');
      return el && el.classList.contains('is-offline') && el.textContent.includes('后端未连接');
    }, null, { timeout: 8000 });
    await offPage.waitForFunction(() => {
      const btn = document.querySelector('.code-card .code-btn');
      return btn && btn.classList.contains('is-error') && btn.textContent === '生成失败';
    }, null, { timeout: 8000 });
    assertIncludes(await offPage.locator('#syncText').innerText(), '后端未连接');
    assertEq(await offPage.locator('.code-card.is-error').count(), 1, '离线时卡片进入错误态');
    await offPage.screenshot({ path: path.join(E2E_TMP, 'offline-state.png'), fullPage: false });

    await offPage.unroute('**/api/**');
    await offPage.locator('#syncState').click();
    await waitToastContains(offPage, '已重新同步后端服务与时钟');
    await offPage.waitForFunction(() => {
      const el = document.querySelector('#syncState');
      return el && el.classList.contains('is-online');
    }, null, { timeout: 8000 });
    await waitCardReady(offPage, 'GitHub · 离线测试');
    await waitSafeWindow(offPage, 5000);
    assertEq((await readCard(offPage, 'GitHub · 离线测试')).code, totp(DEMO_SECRET, Date.now()), '恢复后验证码正确');
    await offCtx.close();
  });

  // ---------------------------------------------------------------- 16. 跨时间窗自动刷新
  await step('跨 30 秒时间窗：验证码自动刷新、倒计时环重置且无异常', async () => {
    const winCtx = await browseContext(browser);
    const winErrors = [];
    const winPage = await winCtx.newPage();
    watchErrors(winPage, winErrors, false);
    await winPage.addInitScript((list) => {
      localStorage.setItem('gh2fa:apps:v1', JSON.stringify(list));
      localStorage.setItem('gh2fa:theme', 'light');
    }, [
      { id: 'a_win1', name: 'GitHub · window-a', secret: DEMO_SECRET, color: COLORS[0], createdAt: Date.now() },
      { id: 'a_win2', name: 'GitHub · window-b', secret: secrets.alice, color: COLORS[1], createdAt: Date.now() }
    ]);
    await winPage.goto(BASE, { waitUntil: 'networkidle' });
    await waitAllCodesReady(winPage);
    await waitSafeWindow(winPage, 9000);
    const beforeA = await readCard(winPage, 'GitHub · window-a');
    const beforeB = await readCard(winPage, 'GitHub · window-b');
    assertEq(beforeA.code, totp(DEMO_SECRET, Date.now()), '跨窗前 A 当前码');
    assertEq(beforeB.code, totp(secrets.alice, Date.now()), '跨窗前 B 当前码');
    const remaining = 30000 - (Date.now() % 30000);
    const waitMs = remaining + 1400;
    logLine('INFO', '等待 ' + waitMs + ' ms 跨过 30 秒边界');
    await winPage.waitForTimeout(waitMs);
    await waitAllCodesReady(winPage);
    const afterA = await readCard(winPage, 'GitHub · window-a');
    const afterB = await readCard(winPage, 'GitHub · window-b');
    assertEq(afterA.code, totp(DEMO_SECRET, Date.now()), '跨窗后 A 当前码应刷新为新窗口');
    assertEq(afterB.code, totp(secrets.alice, Date.now()), '跨窗后 B 当前码应刷新为新窗口');
    assert(afterA.code !== beforeA.code || afterB.code !== beforeB.code, '跨窗后验证码应发生变化');
    assert(afterA.ring >= 26 && afterA.ring <= 30, '跨窗后倒计时环应接近 30 秒：' + afterA.ring);
    assertIncludes(await winPage.locator('#syncText').innerText(), '后端在线');
    assertEq(winErrors.length, 0, '跨窗期间不应有控制台错误：' + winErrors.join(' || '));
    await winCtx.close();
  });

  // ---------------------------------------------------------------- 17. 移动端布局
  await step('移动端（390×844）：无横向溢出、头部换行、单列卡片、弹窗适配视口', async () => {
    const mobCtx = await browseContext(browser, {
      viewport: { width: 390, height: 844 },
      deviceScaleFactor: 2,
      isMobile: true,
      hasTouch: true
    });
    const mobErrors = [];
    const mobPage = await mobCtx.newPage();
    watchErrors(mobPage, mobErrors, false);
    await mobPage.addInitScript((list) => {
      localStorage.setItem('gh2fa:apps:v1', JSON.stringify(list));
      localStorage.setItem('gh2fa:theme', 'light');
    }, [
      { id: 'a_m1', name: 'GitHub · 演示账号', secret: DEMO_SECRET, color: COLORS[0], createdAt: Date.now() },
      { id: 'a_m2', name: 'GitHub · alice', secret: secrets.alice, color: COLORS[1], createdAt: Date.now() },
      { id: 'a_m3', name: 'GitHub · carol', secret: secrets.carol, color: COLORS[2], createdAt: Date.now() }
    ]);
    await mobPage.goto(BASE, { waitUntil: 'networkidle' });
    await waitAllCodesReady(mobPage);
    const overflow = await mobPage.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    assert(overflow <= 1, '移动端不应横向溢出：' + overflow);
    const brandBox = await mobPage.locator('.brand').boundingBox();
    const searchBox = await mobPage.locator('#searchInput').boundingBox();
    assert(searchBox.y > brandBox.y + 20, '搜索框应换到品牌行下方');
    assert(searchBox.x >= 14 && searchBox.x + searchBox.width <= 376, '搜索框应在视口内');
    const verifyBox = await mobPage.locator('#openVerifyBtn').boundingBox();
    assert(verifyBox.width <= 40, '移动端验证按钮收缩为图标：' + verifyBox.width);
    const cards = await mobPage.locator('.code-card').evaluateAll((els) => els.map((el) => {
      const r = el.getBoundingClientRect();
      return { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) };
    }));
    assertEq(cards.length, 3);
    assert(Math.abs(cards[0].x - cards[1].x) <= 1 && cards[1].y > cards[0].y + 50, '卡片应为单列排列');
    assert(cards[0].w <= 360 && cards[0].w >= 300, '卡片宽度适配移动端：' + cards[0].w);
    const cardOverflow = await mobPage.locator('.code-card .code-main').first().evaluate((el) => el.scrollWidth - el.clientWidth);
    assert(cardOverflow <= 1, '移动端卡片内容不应溢出：' + cardOverflow);

    await mobPage.locator('#addTileBtn').click();
    await mobPage.locator('#addModal').waitFor({ state: 'visible' });
    const addBox = await mobPage.locator('#addModal .modal').boundingBox();
    assert(addBox.x >= 0 && addBox.x + addBox.width <= 390, '添加弹窗应适配视口');
    await mobPage.screenshot({ path: path.join(E2E_TMP, 'mobile-add-modal.png') });
    await closeTopModal(mobPage);
    await mobPage.locator('#addModal').waitFor({ state: 'hidden' });

    await mobPage.locator('#openVerifyBtn').click();
    await mobPage.locator('#verifyModal').waitFor({ state: 'visible' });
    const verifyModalBox = await mobPage.locator('#verifyModal .modal').boundingBox();
    assert(verifyModalBox.x >= 0 && verifyModalBox.x + verifyModalBox.width <= 390, '验证弹窗应适配视口');
    await mobPage.screenshot({ path: path.join(E2E_TMP, 'mobile-verify-modal.png') });
    await closeTopModal(mobPage);
    assertEq(mobErrors.length, 0, '移动端不应有控制台错误：' + mobErrors.join(' || '));
    await mobCtx.close();
  });

  // ---------------------------------------------------------------- 18. 控制台清洁
  await step('主流程浏览器控制台无 error / pageerror', async () => {
    assertEq(pageErrors.length, 0, '控制台错误：' + pageErrors.join(' || '));
  });

  await context.close();
  await browser.close();

  logLine('INFO', '');
  logLine('INFO', '测试汇总: 共 ' + (state.passed + state.failed) + ' 项，通过 ' + state.passed + '，失败 ' + state.failed);
  state.failures.forEach((item) => logLine('FAIL', item.name));
  logStream.end();
  process.exitCode = state.failed === 0 ? 0 : 1;
}

main().catch((err) => {
  logLine('ERROR', '端到端测试中断: ' + (err && err.stack ? err.stack : err));
  logStream.end();
  process.exitCode = 2;
});

#!/usr/bin/env node
/*
 * GitHub 2FA Validator — 独立前端静态服务（零第三方依赖）。
 *
 * 仅托管 frontend/ 目录内的静态资源，并动态生成 /config.js 把 API 根地址暴露给浏览器；
 * 与 backend/ 完全解耦：前端默认 http://127.0.0.1:5173，后端默认 http://127.0.0.1:8080。
 *
 * 用法:
 *   node frontend/server.js [--host 127.0.0.1] [--port 5173] [--api-base http://127.0.0.1:8080] [--log logs/frontend.log]
 *   --log 传入基础日志文件路径时，实际写入 logs/YYYY-MM-DD/frontend.log（按本地日期自动建目录并跨午夜切换）。
 */

'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');

const ROOT = __dirname;
const DEFAULT_HOST = '127.0.0.1';
const DEFAULT_PORT = 5173;
const DEFAULT_API_BASE = 'http://127.0.0.1:8080';
const MAX_LOG_PATH = 160;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
  '.webmanifest': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/plain; charset=utf-8',
  '.wasm': 'application/wasm'
};

function readVersion() {
  try {
    return fs.readFileSync(path.join(ROOT, '..', 'VERSION'), 'utf8').trim();
  } catch (err) {
    try {
      return require('./package.json').version;
    } catch (err2) {
      return '0.0.0';
    }
  }
}

function pad(value, width) {
  return String(value).padStart(width || 2, '0');
}

function localDateString(date) {
  const d = date || new Date();
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
}

function stamp(date) {
  const d = date || new Date();
  return localDateString(d)
    + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds()) + '.' + pad(d.getMilliseconds(), 3);
}

/**
 * 解析日志基础路径：返回 {dir, base, fixed}。
 * fixed=true 表示传入路径已位于 YYYY-MM-DD 目录下（原样使用，不再套日期目录）。
 */
function resolveLoggerConfig(logFile) {
  if (!logFile) {
    return null;
  }
  const raw = String(logFile).trim();
  if (!raw) {
    return null;
  }
  let abs = path.resolve(raw);
  let treatAsDir = /[\\/]$/.test(raw);
  try {
    if (fs.existsSync(abs) && fs.statSync(abs).isDirectory()) {
      treatAsDir = true;
    }
  } catch (err) {
    // 忽略探测异常，按普通文件处理
  }
  if (treatAsDir) {
    abs = path.join(abs, 'frontend.log');
  }
  const dir = path.dirname(abs);
  const base = path.basename(abs);
  const fixed = /^\d{4}-\d{2}-\d{2}$/.test(path.basename(dir));
  return { dir: dir, base: base, fixed: fixed };
}

/**
 * 按本地日期归档的日志器：实际写入 <dir>/YYYY-MM-DD/<base>（如 logs/2026-12-23/frontend.log）。
 * 每次写入检查日期，跨午夜自动切换到新目录；单文件超过 5 MB 在打开时轮转为 .1。
 */
function createLogger(logFile) {
  const cfg = resolveLoggerConfig(logFile);
  let writer = null;
  let currentPath = null;
  let unavailable = false;

  function targetFor(date) {
    if (!cfg) {
      return '(仅控制台)';
    }
    if (cfg.fixed) {
      return path.join(cfg.dir, cfg.base);
    }
    return path.join(cfg.dir, localDateString(date), cfg.base);
  }

  function ensureWriter(now) {
    if (!cfg || unavailable) {
      return null;
    }
    const desired = targetFor(now);
    if (writer && desired === currentPath) {
      return writer;
    }
    if (writer) {
      try {
        writer.end();
      } catch (err) {
        // 忽略关闭旧文件异常
      }
      writer = null;
    }
    try {
      fs.mkdirSync(path.dirname(desired), { recursive: true });
      try {
        if (fs.existsSync(desired) && fs.statSync(desired).size > 5 * 1024 * 1024) {
          fs.renameSync(desired, desired + '.1');
        }
      } catch (rotateErr) {
        // 轮转失败不阻断继续追加
      }
      writer = fs.createWriteStream(desired, { flags: 'a', encoding: 'utf8' });
      writer.on('error', function (err) {
        console.error('[frontend] 日志写入失败: ' + (err && err.message ? err.message : err));
      });
      currentPath = desired;
    } catch (err) {
      console.error('[frontend] 无法写入日志文件 ' + desired + '，将仅输出到控制台: ' + err.message);
      unavailable = true;
      writer = null;
    }
    return writer;
  }

  function write(level, message) {
    const now = new Date();
    const line = stamp(now) + ' ' + level + ' ' + message;
    console.log(line);
    const stream = ensureWriter(now);
    if (stream) {
      stream.write(line + '\n');
    }
  }

  return {
    target: function () { return targetFor(new Date()); },
    info: function (message) { write('INFO ', message); },
    error: function (message) { write('ERROR', message); },
    close: function () {
      if (writer) {
        writer.end();
        writer = null;
      }
    }
  };
}

function normalizeApiBase(raw) {
  const value = String(raw || '').trim();
  let parsed;
  try {
    parsed = new URL(value);
  } catch (err) {
    throw new Error('--api-base 不是有效的 URL: ' + raw);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('--api-base 仅支持 http:// 或 https://: ' + raw);
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash || (parsed.pathname && parsed.pathname !== '/')) {
    throw new Error('--api-base 必须是后端根地址（如 http://127.0.0.1:8080，不含路径、查询或凭据）: ' + raw);
  }
  return parsed.origin;
}

function parsePort(raw) {
  const value = String(raw).trim();
  if (!/^\d{1,5}$/.test(value)) {
    throw new Error('端口必须是 0–65535 之间的整数: ' + raw);
  }
  const port = Number(value);
  if (port < 0 || port > 65535) {
    throw new Error('端口必须是 0–65535 之间的整数: ' + raw);
  }
  return port;
}

function parseArgs(argv) {
  const args = {
    host: DEFAULT_HOST,
    port: DEFAULT_PORT,
    apiBase: normalizeApiBase(process.env.API_BASE || DEFAULT_API_BASE),
    logFile: process.env.FRONTEND_LOG || '',
    help: false,
    version: false
  };
  for (let i = 0; i < argv.length; i++) {
    let name = argv[i];
    let value = null;
    const eq = name.indexOf('=');
    if (eq > 0) {
      value = name.slice(eq + 1);
      name = name.slice(0, eq);
    }
    if (name === '--help' || name === '-h') {
      args.help = true;
      continue;
    }
    if (name === '--version' || name === '-V') {
      args.version = true;
      continue;
    }
    if (name === '--host' || name === '--port' || name === '--api-base' || name === '--log') {
      if (value === null) {
        if (i + 1 >= argv.length) {
          throw new Error('选项 ' + name + ' 缺少参数值');
        }
        value = argv[++i];
      }
      if (!String(value).trim()) {
        throw new Error('选项 ' + name + ' 的参数值不能为空');
      }
      if (name === '--host') {
        args.host = String(value).trim();
      } else if (name === '--port') {
        args.port = parsePort(value);
      } else if (name === '--api-base') {
        args.apiBase = normalizeApiBase(value);
      } else if (name === '--log') {
        args.logFile = String(value).trim();
      }
      continue;
    }
    throw new Error('未知选项: ' + argv[i]);
  }
  return args;
}

function printUsage() {
  console.log('GitHub 2FA Validator Frontend v' + readVersion() + ' — 独立前端静态服务（零依赖 Node.js）');
  console.log('用法: node frontend/server.js [选项]');
  console.log();
  console.log('选项:');
  console.log('  --host <地址>         监听地址，默认 127.0.0.1（仅本机访问）');
  console.log('  --port <端口>         监听端口，默认 5173；0 表示自动分配空闲端口');
  console.log('  --api-base <URL>      后端 API 根地址，默认 http://127.0.0.1:8080（亦可用环境变量 API_BASE）');
  console.log('  --log <文件>          日志文件，默认仅控制台（亦可用环境变量 FRONTEND_LOG）');
  console.log('  --version, -V         输出版本号后退出');
  console.log('  --help, -h            输出本帮助后退出');
  console.log();
  console.log('说明: 仅托管 frontend/ 静态资源；/config.js 会按 --api-base 动态生成，无需修改文件。');
}

function buildCsp(apiBase) {
  return "default-src 'self'; "
    + "script-src 'self'; "
    + "style-src 'self' 'unsafe-inline'; "
    + "img-src 'self' data: blob:; "
    + "media-src 'self' blob:; "
    + "font-src 'self'; "
    + "connect-src 'self' " + apiBase + "; "
    + "object-src 'none'; "
    + "base-uri 'self'; "
    + "form-action 'self'; "
    + "frame-ancestors 'none'";
}

function applyCommonHeaders(res, apiBase) {
  res.setHeader('Content-Security-Policy', buildCsp(apiBase));
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(self), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Cache-Control', 'no-cache');
}

function sendJson(req, res, apiBase, status, payload, extraHeaders) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8');
  applyCommonHeaders(res, apiBase);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  if (extraHeaders) {
    Object.keys(extraHeaders).forEach(function (key) {
      res.setHeader(key, extraHeaders[key]);
    });
  }
  res.setHeader('Content-Length', String(body.length));
  res.statusCode = status;
  if (req.method === 'HEAD') {
    res.end();
  } else {
    res.end(body);
  }
}

function httpError(status, code, message) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  return err;
}

function safeLogPath(rawPath) {
  let out = '';
  for (let i = 0; i < rawPath.length && out.length < MAX_LOG_PATH; i++) {
    const code = rawPath.charCodeAt(i);
    out += (code < 0x20 || code === 0x7f) ? '?' : rawPath.charAt(i);
  }
  return rawPath.length > MAX_LOG_PATH ? out + '…' : out;
}

/**
 * 逐段解码静态资源路径，拒绝点段、点文件、反斜杠、NUL、冒号与控制字符。
 */
function resolveRelativePath(rawPath) {
  if (!rawPath || rawPath.charAt(0) !== '/') {
    throw httpError(404, 'NOT_FOUND', '资源不存在');
  }
  const segments = rawPath.split('/');
  const parts = [];
  for (const segment of segments) {
    if (!segment) {
      continue;
    }
    let decoded;
    try {
      decoded = decodeURIComponent(segment);
    } catch (err) {
      throw httpError(404, 'NOT_FOUND', '资源不存在');
    }
    if (!decoded || decoded === '.' || decoded === '..' || decoded.charAt(0) === '.') {
      throw httpError(404, 'NOT_FOUND', '资源不存在');
    }
    for (let i = 0; i < decoded.length; i++) {
      const ch = decoded.charAt(i);
      const code = decoded.charCodeAt(i);
      if (ch === '/' || ch === '\\' || ch === '\0' || ch === ':' || code < 0x20 || code === 0x7f) {
        throw httpError(404, 'NOT_FOUND', '资源不存在');
      }
    }
    parts.push(decoded);
  }
  return parts.length ? parts.join('/') : 'index.html';
}

function createHandler(apiBase, logger) {
  return function handle(req, res) {
    const started = process.hrtime.bigint();
    const method = req.method || '';
    const rawUrl = req.url || '/';
    const rawPath = rawUrl.split('?')[0] || '/';
    let status = 500;
    try {
      if (method !== 'GET' && method !== 'HEAD') {
        status = 405;
        sendJson(req, res, apiBase, 405, {
          error: { code: 'METHOD_NOT_ALLOWED', message: '前端静态服务仅支持 GET 或 HEAD 请求' }
        }, { Allow: 'GET, HEAD' });
        return;
      }

      if (rawPath === '/config.js') {
        const configBody = Buffer.from(
          '/* Generated by frontend/server.js (--api-base ' + apiBase + ') */\n'
          + 'window.GITHUB_2FA_CONFIG = { apiBase: ' + JSON.stringify(apiBase) + ' };\n',
          'utf8'
        );
        applyCommonHeaders(res, apiBase);
        res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
        res.setHeader('Content-Length', String(configBody.length));
        res.statusCode = 200;
        status = 200;
        res.end(method === 'HEAD' ? undefined : configBody);
        return;
      }

      const relative = resolveRelativePath(rawPath);
      // 仅暴露前端公开资源：index.html 与 assets/**；server.js、package.json 等工程文件一律不对外提供
      if (relative !== 'index.html' && relative.indexOf('assets/') !== 0) {
        throw httpError(404, 'NOT_FOUND', '资源不存在');
      }
      const filePath = path.resolve(ROOT, relative);
      if (filePath !== ROOT && !filePath.startsWith(ROOT + path.sep)) {
        throw httpError(404, 'NOT_FOUND', '资源不存在');
      }
      let stat;
      try {
        stat = fs.statSync(filePath);
      } catch (err) {
        throw httpError(404, 'NOT_FOUND', '资源不存在');
      }
      if (!stat.isFile()) {
        throw httpError(404, 'NOT_FOUND', '资源不存在');
      }
      const data = fs.readFileSync(filePath);
      const ext = path.extname(filePath).toLowerCase();
      applyCommonHeaders(res, apiBase);
      res.setHeader('Content-Type', MIME_TYPES[ext] || 'application/octet-stream');
      res.setHeader('Content-Length', String(data.length));
      res.statusCode = 200;
      status = 200;
      res.end(method === 'HEAD' ? undefined : data);
    } catch (err) {
      const statusCode = err && typeof err.status === 'number' ? err.status : 500;
      status = statusCode;
      if (statusCode >= 500) {
        logger.error('前端请求处理异常: ' + method + ' ' + safeLogPath(rawPath) + ' :: ' + (err && err.message ? err.message : err));
      }
      if (!res.headersSent) {
        sendJson(req, res, apiBase, statusCode, {
          error: {
            code: err && err.code ? err.code : 'INTERNAL_ERROR',
            message: statusCode >= 500 ? '前端服务内部错误' : (err && err.message ? err.message : '请求失败')
          }
        });
      } else {
        res.end();
      }
    } finally {
      const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
      logger.info(method + ' ' + safeLogPath(rawPath) + ' -> ' + status + ' (' + elapsedMs.toFixed(1) + ' ms)');
    }
  };
}

function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error('参数错误: ' + err.message);
    console.error();
    printUsage();
    process.exit(1);
    return;
  }
  if (args.help) {
    printUsage();
    return;
  }
  const version = readVersion();
  if (args.version) {
    console.log('GitHub 2FA Validator Frontend ' + version);
    return;
  }

  const logger = createLogger(args.logFile);
  logger.info('GitHub 2FA Validator Frontend v' + version + ' 正在启动（前后端分离 / 独立静态服务）');
  logger.info('静态根目录: ' + ROOT);
  logger.info('API 根地址 (window.GITHUB_2FA_CONFIG.apiBase): ' + args.apiBase);
  logger.info('CSP connect-src 允许: \'self\' ' + args.apiBase);
  logger.info('日志输出: ' + logger.target());

  const server = http.createServer(createHandler(args.apiBase, logger));
  server.on('error', function (err) {
    if (err && err.code === 'EADDRINUSE') {
      logger.error('启动失败: 端口 ' + args.port + ' 无法绑定（可能已被占用）');
      console.error('端口 ' + args.port + ' 无法绑定（可能已被占用）');
      logger.close();
      process.exit(2);
    }
    logger.error('启动失败: ' + (err && err.message ? err.message : err));
    logger.close();
    process.exit(1);
  });
  server.listen(args.port, args.host, function () {
    let displayHost = args.host;
    if (displayHost === '0.0.0.0' || displayHost === '::') {
      displayHost = '127.0.0.1';
    }
    const actualPort = server.address().port;
    logger.info('前端监听地址: http://' + displayHost + ':' + actualPort + '/');
    logger.info('前端静态服务已就绪，按 Ctrl+C 停止');
  });

  let closing = false;
  function shutdown(signal) {
    if (closing) {
      return;
    }
    closing = true;
    logger.info('收到停止信号（' + signal + '），正在关闭前端静态服务');
    server.close(function () {
      logger.info('前端静态服务已停止');
      logger.close();
      process.exit(0);
    });
    setTimeout(function () {
      logger.close();
      process.exit(0);
    }, 1500).unref();
  }
  process.on('SIGINT', function () { shutdown('SIGINT'); });
  process.on('SIGTERM', function () { shutdown('SIGTERM'); });
}

main();

#!/usr/bin/env bash
# 前台启动独立前端静态服务（零依赖 Node.js）；日志按本地日期写入 logs/YYYY-MM-DD/frontend.log（跨午夜自动新建日期目录）并同步输出到控制台。
# 用法: scripts/run-frontend.sh [端口]   或   FRONTEND_PORT=5174 scripts/run-frontend.sh
# 后端 API 根地址默认 http://127.0.0.1:8080，可用 API_BASE 或 BACKEND_PORT 环境变量覆盖。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
source "$ROOT/scripts/lib-logpath.sh"

NODE="${NODE:-node}"
if ! command -v "$NODE" >/dev/null 2>&1; then
  echo "未找到 Node.js（$NODE）。前端静态服务需要 Node.js 16+；也可改用任意静态 Web 服务器托管 frontend/ 并修改 frontend/config.js 的 apiBase。" >&2
  exit 1
fi
if [ ! -f "$ROOT/frontend/server.js" ]; then
  echo "未找到 frontend/server.js" >&2
  exit 1
fi

FRONTEND_PORT="${1:-${FRONTEND_PORT:-5173}}"
HOST="${HOST:-127.0.0.1}"
API_BASE_ADDR="${API_BASE:-http://127.0.0.1:${BACKEND_PORT:-8080}}"
LOG_BASE="${FRONTEND_LOG:-logs/frontend.log}"
LOG="$(gv_dated_log_path "$LOG_BASE" frontend.log)"
mkdir -p "$(dirname "$LOG")"

echo "[$(date '+%Y-%m-%d %H:%M:%S')] [run-frontend] 启动独立前端静态服务 http://${HOST}:${FRONTEND_PORT}/ ，API 根地址 ${API_BASE_ADDR}，日志：${LOG}" >> "$LOG"
exec "$NODE" "$ROOT/frontend/server.js" --host "$HOST" --port "$FRONTEND_PORT" --api-base "$API_BASE_ADDR" --log "$LOG_BASE"

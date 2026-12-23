#!/usr/bin/env bash
# 一键启动前后端分离环境：后端 API（默认 127.0.0.1:8080）+ 独立前端静态服务（默认 127.0.0.1:5173）。
# 用法: scripts/run.sh [backend_port] [frontend_port]
# 也可用环境变量 BACKEND_PORT / FRONTEND_PORT 指定端口；Ctrl+C 同时停止两个服务。
# 日志：按本地日期写入 logs/YYYY-MM-DD/（backend.log、frontend.log；跨午夜自动新建日期目录）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
source "$ROOT/scripts/lib-logpath.sh"

DEFAULT_JAVA8_POSIX="/d/Programming/DevelopmentEnvironment/Java/Java8/jdk1.8.0_202/jdk1.8.0_202"
DEFAULT_JAVA8_WIN="D:/Programming/DevelopmentEnvironment/Java/Java8/jdk1.8.0_202/jdk1.8.0_202"
if [ -z "${JAVA8_HOME:-}" ]; then
  if [ -x "$DEFAULT_JAVA8_POSIX/bin/java" ]; then
    JAVA8_HOME="$DEFAULT_JAVA8_POSIX"
  else
    JAVA8_HOME="$DEFAULT_JAVA8_WIN"
  fi
fi
JAVA="${JAVA:-$JAVA8_HOME/bin/java}"
NODE="${NODE:-node}"
if ! command -v "$NODE" >/dev/null 2>&1; then
  echo "未找到 Node.js（$NODE）。前端静态服务需要 Node.js 16+；可单独启动后端并改用其他静态服务器托管 frontend/。" >&2
  exit 1
fi

BACKEND_PORT="${1:-${BACKEND_PORT:-8080}}"
FRONTEND_PORT="${2:-${FRONTEND_PORT:-5173}}"
HOST="${HOST:-127.0.0.1}"
ORIGINS="http://127.0.0.1:${FRONTEND_PORT},http://localhost:${FRONTEND_PORT}"
API_BASE_ADDR="http://127.0.0.1:${BACKEND_PORT}"
BACKEND_LOG_BASE="${BACKEND_LOG:-logs/backend.log}"
FRONTEND_LOG_BASE="${FRONTEND_LOG:-logs/frontend.log}"
BACKEND_LOG="$(gv_dated_log_path "$BACKEND_LOG_BASE" backend.log)"
FRONTEND_LOG="$(gv_dated_log_path "$FRONTEND_LOG_BASE" frontend.log)"
mkdir -p "$(dirname "$BACKEND_LOG")" "$(dirname "$FRONTEND_LOG")"

if [ ! -f backend/build/classes/com/githubvalidator/server/GitHubValidatorServer.class ] || [ ! -f backend/build/github-validator-api.jar ]; then
  echo "[run] 未找到后端构建产物，先执行构建..."
  bash scripts/build.sh
fi

echo "[run] 启动前后端分离环境（后端 API ${BACKEND_PORT} + 前端静态服务 ${FRONTEND_PORT}），按 Ctrl+C 同时停止"
"$JAVA" -Dfile.encoding=UTF-8 -cp "backend/build/classes" com.githubvalidator.server.GitHubValidatorServer \
  --host "$HOST" --port "$BACKEND_PORT" --log "$BACKEND_LOG_BASE" --allow-origin "$ORIGINS" &
BACKEND_PID=$!
"$NODE" "$ROOT/frontend/server.js" --host "$HOST" --port "$FRONTEND_PORT" --api-base "$API_BASE_ADDR" --log "$FRONTEND_LOG_BASE" &
FRONTEND_PID=$!

SHUTTING_DOWN=0
cleanup() {
  if [ "$SHUTTING_DOWN" -eq 1 ]; then
    return
  fi
  SHUTTING_DOWN=1
  trap - EXIT INT TERM
  kill "$FRONTEND_PID" "$BACKEND_PID" 2>/dev/null || true
  wait "$FRONTEND_PID" 2>/dev/null || true
  wait "$BACKEND_PID" 2>/dev/null || true
}
on_signal() {
  echo
  echo "[run] 收到停止信号，正在关闭前端与后端服务..."
  cleanup
  exit 0
}
trap cleanup EXIT
trap on_signal INT TERM

echo "  前端页面: http://${HOST}:${FRONTEND_PORT}/"
echo "  后端 API: ${API_BASE_ADDR}/api/health"
echo "  日志文件: ${BACKEND_LOG} 、 ${FRONTEND_LOG}"

while kill -0 "$BACKEND_PID" 2>/dev/null && kill -0 "$FRONTEND_PID" 2>/dev/null; do
  sleep 1
done

echo "[run] 检测到有服务已退出，正在停止另一个服务..." >&2
exit 1

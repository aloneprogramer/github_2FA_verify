#!/usr/bin/env bash
# 前台启动后端 API 服务（纯 API，不托管前端）；日志按本地日期写入 logs/YYYY-MM-DD/backend.log（跨午夜自动新建日期目录）并同步输出到控制台。
# 用法: scripts/run-backend.sh [端口]   或   BACKEND_PORT=9090 scripts/run-backend.sh
# 前端默认来源 http://127.0.0.1:5173 与 http://localhost:5173 会加入 CORS 白名单；
# 若前端端口不同，请设置 FRONTEND_PORT 或直接设置 ALLOW_ORIGIN（逗号分隔）。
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

BACKEND_PORT="${1:-${BACKEND_PORT:-8080}}"
HOST="${HOST:-127.0.0.1}"
FRONTEND_PORT="${FRONTEND_PORT:-5173}"
ORIGINS="${ALLOW_ORIGIN:-http://127.0.0.1:${FRONTEND_PORT},http://localhost:${FRONTEND_PORT}}"
LOG_BASE="${BACKEND_LOG:-logs/backend.log}"
LOG="$(gv_dated_log_path "$LOG_BASE" backend.log)"
mkdir -p "$(dirname "$LOG")"

if [ ! -f backend/build/classes/com/githubvalidator/server/GitHubValidatorServer.class ]; then
  echo "[run-backend] 未找到后端构建产物，先执行构建..."
  bash scripts/build.sh
fi

echo "[$(date '+%Y-%m-%d %H:%M:%S')] [run-backend] 启动后端 API 服务（classpath: backend/build/classes），监听 http://${HOST}:${BACKEND_PORT}/api/ ，允许 CORS 来源：${ORIGINS}，日志：${LOG}" >> "$LOG"
exec "$JAVA" -Dfile.encoding=UTF-8 -cp "backend/build/classes" com.githubvalidator.server.GitHubValidatorServer \
  --host "$HOST" --port "$BACKEND_PORT" --log "$LOG_BASE" --allow-origin "$ORIGINS"

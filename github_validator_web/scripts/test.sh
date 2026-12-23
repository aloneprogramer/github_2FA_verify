#!/usr/bin/env bash
# 全量回归（前后端分离）：
#   1) JDK8 重建后端 API JAR
#   2) Java 核心自测（backend/build/test-classes）
#   3) 启动测试后端（默认 127.0.0.1:18080，CORS 白名单含测试前端 15173）
#      与测试前端（默认 127.0.0.1:15173，零依赖 Node 静态服务，API 指向 18080）
#   4) 运行接口/安全/CORS/前端静态服务集成测试
# 日志：按本地日期写入 logs/YYYY-MM-DD/（build.log、selftest.log、test-backend.log、test-frontend.log、integration-test.log）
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

DEFAULT_PYTHON_POSIX="/d/Programming/DevelopmentEnvironment/Python/Python3.13/Python3.13.16/python.exe"
DEFAULT_PYTHON_WIN="D:/Programming/DevelopmentEnvironment/Python/Python3.13/Python3.13.16/python.exe"
if [ -z "${PYTHON:-}" ]; then
  if [ -x "$DEFAULT_PYTHON_POSIX" ]; then
    PYTHON="$DEFAULT_PYTHON_POSIX"
  else
    PYTHON="$DEFAULT_PYTHON_WIN"
  fi
fi
NODE="${NODE:-node}"
if ! command -v "$NODE" >/dev/null 2>&1; then
  echo "[test] 未找到 Node.js（$NODE），无法启动独立前端静态服务进行测试。" >&2
  exit 1
fi

BACKEND_PORT="${TEST_BACKEND_PORT:-18080}"
FRONTEND_PORT="${TEST_FRONTEND_PORT:-15173}"
API_BASE_URL="http://127.0.0.1:${BACKEND_PORT}"
FRONTEND_BASE_URL="http://127.0.0.1:${FRONTEND_PORT}"
ALLOWED_ORIGIN="http://127.0.0.1:${FRONTEND_PORT}"
LOG_DATE_DIR="logs/$(gv_local_date)"
mkdir -p "$LOG_DATE_DIR"
BACKEND_LOG_BASE="logs/test-backend.log"
FRONTEND_LOG_BASE="logs/test-frontend.log"
BACKEND_LOG="$(gv_dated_log_path "$BACKEND_LOG_BASE" test-backend.log)"
FRONTEND_LOG="$(gv_dated_log_path "$FRONTEND_LOG_BASE" test-frontend.log)"

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) CP_SEP=';' ;;
  *) CP_SEP=':' ;;
esac

echo "[test] (1/4) 使用 JDK8 重建后端..."
bash scripts/build.sh

echo "[test] (2/4) 运行 Java 核心自测..."
SELFTEST_LOG="$LOG_DATE_DIR/selftest.log"
set +e
"$JAVA" -Dfile.encoding=UTF-8 -cp "backend/build/classes${CP_SEP}backend/build/test-classes" com.githubvalidator.core.CoreSelfTest 2>&1 | tee "$SELFTEST_LOG"
SELFTEST_STATUS="${PIPESTATUS[0]}"
set -e
if [ "$SELFTEST_STATUS" -ne 0 ]; then
  echo "[test] 核心自测失败（exit=$SELFTEST_STATUS），详见 $SELFTEST_LOG" >&2
  exit 1
fi

echo "[test] (3/4) 启动测试后端 $API_BASE_URL 与测试前端 $FRONTEND_BASE_URL ..."
: > "$BACKEND_LOG"
: > "$FRONTEND_LOG"

"$JAVA" -Dfile.encoding=UTF-8 -jar backend/build/github-validator-api.jar \
  --host 127.0.0.1 --port "$BACKEND_PORT" --allow-origin "$ALLOWED_ORIGIN" --log "$BACKEND_LOG_BASE" > /dev/null 2>&1 &
BACKEND_PID=$!
"$NODE" "$ROOT/frontend/server.js" \
  --host 127.0.0.1 --port "$FRONTEND_PORT" --api-base "$API_BASE_URL" --log "$FRONTEND_LOG_BASE" > /dev/null 2>&1 &
FRONTEND_PID=$!

cleanup() {
  trap - EXIT INT TERM
  for pid in "$FRONTEND_PID" "$BACKEND_PID"; do
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
}
trap cleanup EXIT INT TERM

READY=0
for _ in $(seq 1 60); do
  if ! kill -0 "$BACKEND_PID" 2>/dev/null; then
    echo "[test] 测试后端提前退出，日志如下：" >&2
    tail -n 30 "$BACKEND_LOG" >&2 || true
    exit 1
  fi
  if ! kill -0 "$FRONTEND_PID" 2>/dev/null; then
    echo "[test] 测试前端提前退出，日志如下：" >&2
    tail -n 30 "$FRONTEND_LOG" >&2 || true
    exit 1
  fi
  BACKEND_OK=0
  FRONTEND_OK=0
  if "$PYTHON" -c "import urllib.request,sys; urllib.request.urlopen('${API_BASE_URL}/api/health', timeout=1).read(); sys.exit(0)" >/dev/null 2>&1; then
    BACKEND_OK=1
  fi
  if "$PYTHON" -c "import urllib.request,sys; urllib.request.urlopen('${FRONTEND_BASE_URL}/', timeout=1).read(); sys.exit(0)" >/dev/null 2>&1; then
    FRONTEND_OK=1
  fi
  if [ "$BACKEND_OK" -eq 1 ] && [ "$FRONTEND_OK" -eq 1 ]; then
    READY=1
    break
  fi
  sleep 0.25
done
if [ "$READY" -ne 1 ]; then
  echo "[test] 测试服务未在预期时间内就绪（端口 ${BACKEND_PORT}/${FRONTEND_PORT} 可能被占用）" >&2
  tail -n 20 "$BACKEND_LOG" >&2 || true
  tail -n 20 "$FRONTEND_LOG" >&2 || true
  exit 1
fi

echo "[test] (4/4) 运行接口、安全、CORS 与前端静态服务集成测试..."
INT_LOG="$LOG_DATE_DIR/integration-test.log"
"$PYTHON" scripts/integration_test.py \
  --api-base "$API_BASE_URL" \
  --frontend-base "$FRONTEND_BASE_URL" \
  --allowed-origin "$ALLOWED_ORIGIN" \
  --log "$INT_LOG" \
  --server-log "$BACKEND_LOG" \
  --frontend-log "$FRONTEND_LOG"

echo "[test] 全部测试通过。日志目录：${LOG_DATE_DIR}/（build.log、selftest.log、integration-test.log、test-backend.log、test-frontend.log）"

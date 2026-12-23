#!/usr/bin/env bash
# GitHub 2FA Validator 中断服务脚本（前后端分离版）。
#
# 停止由 scripts/run.sh、scripts/run-backend.sh、scripts/run-frontend.sh 启动的服务：
#   - 默认同时停止后端 API（8080）与前端静态服务（5173）；
#   - 先通过 HTTP 探测确认端口上的进程确为本项目服务，再终止，避免误杀其它程序；
#   - 支持仅停止后端/前端、端口覆盖、--force 强制模式与幂等执行（未运行时正常返回）；
#   - 全过程按本地日期写入 logs/YYYY-MM-DD/stop.log（可用 STOP_LOG 指定基础路径）并同步输出到控制台。
#
# 用法: bash scripts/stop.sh [all|backend|frontend] [--force] [--help]
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1
source "$ROOT/scripts/lib-logpath.sh"

BACKEND_PORT="${BACKEND_PORT:-8080}"
FRONTEND_PORT="${FRONTEND_PORT:-5173}"
STOP_LOG="${STOP_LOG:-logs/stop.log}"
TARGET="all"
FORCE=0

usage() {
  cat <<'EOF'
GitHub 2FA Validator 中断服务脚本

用法:
  bash scripts/stop.sh [all|backend|frontend] [--force] [--help]

参数:
  all          同时停止前端与后端（默认）
  backend      仅停止后端 API 服务（默认端口 8080）
  frontend     仅停止前端静态服务（默认端口 5173）
  -f, --force  强制终止监听目标端口的进程（跳过 HTTP 身份校验；仅用于服务失去响应或改绑其它地址时）
  -h, --help   显示本帮助

环境变量:
  BACKEND_PORT   后端 API 端口，默认 8080
  FRONTEND_PORT  前端静态服务端口，默认 5173
  STOP_LOG       中断日志基础路径，默认 logs/stop.log（实际写入 logs/YYYY-MM-DD/stop.log）

示例:
  bash scripts/stop.sh                 # 安全停止前端 5173 与后端 8080
  bash scripts/stop.sh backend         # 仅停止后端
  BACKEND_PORT=9090 FRONTEND_PORT=5174 bash scripts/stop.sh
  bash scripts/stop.sh all --force     # 服务无响应/身份探测失败时强制终止端口进程

说明:
  1. 安全模式会先探测端口：后端 /api/health 需返回 app=github-validator-web 且 mode=api-only；
     前端 /config.js 与首页需包含本项目标记；确认后才终止，否则跳过并返回非零。
  2. 服务由 scripts/run.sh 托管时，任一子服务退出后 run.sh 会自动停止另一个服务并退出。
  3. 重复执行是安全的：端口上没有监听进程时仅记录“未运行”并返回 0。
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    all|both)
      TARGET="all" ;;
    backend|api)
      TARGET="backend" ;;
    frontend|web)
      TARGET="frontend" ;;
    -f|--force)
      FORCE=1 ;;
    -h|--help)
      usage
      exit 0 ;;
    *)
      echo "参数错误: 未知参数 $1" >&2
      echo >&2
      usage >&2
      exit 1 ;;
  esac
  shift
done

case "$BACKEND_PORT" in
  ''|*[!0-9]*) echo "参数错误: BACKEND_PORT 必须是数字: $BACKEND_PORT" >&2; exit 1 ;;
esac
case "$FRONTEND_PORT" in
  ''|*[!0-9]*) echo "参数错误: FRONTEND_PORT 必须是数字: $FRONTEND_PORT" >&2; exit 1 ;;
esac
if [ "$BACKEND_PORT" -lt 1 ] || [ "$BACKEND_PORT" -gt 65535 ] || [ "$FRONTEND_PORT" -lt 1 ] || [ "$FRONTEND_PORT" -gt 65535 ]; then
  echo "参数错误: 端口必须在 1–65535 之间（后端=$BACKEND_PORT，前端=$FRONTEND_PORT）" >&2
  exit 1
fi

STOP_LOG="$(gv_dated_log_path "$STOP_LOG" stop.log)"
LOG_DIR="$(dirname "$STOP_LOG")"
mkdir -p "$LOG_DIR" 2>/dev/null || true

log() {
  local line
  line="[$(date '+%Y-%m-%d %H:%M:%S')] $*"
  printf '%s\n' "$line"
  printf '%s\n' "$line" >> "$STOP_LOG" 2>/dev/null || true
}

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) PLATFORM="windows" ;;
  *) PLATFORM="posix" ;;
esac

# ---------------------------------------------------------------- 平台相关实现

if [ "$PLATFORM" = "windows" ]; then
  for tool in netstat taskkill; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      echo "缺少系统命令: $tool（Windows 安全模式需要 netstat 与 taskkill）" >&2
      exit 1
    fi
  done
  if [ "$FORCE" -ne 1 ] && ! command -v curl >/dev/null 2>&1; then
    echo "未找到 curl，无法执行 HTTP 身份校验。请安装 curl，或在确认端口归属后使用 --force。" >&2
    exit 1
  fi

  listening_pids() {
    local port="$1"
    netstat -ano 2>/dev/null | tr -d '\r' | awk -v p=":$port" '
      /LISTENING/ {
        idx = 0
        for (i = 1; i <= NF; i++) {
          if ($i == "LISTENING") { idx = i; break }
        }
        if (idx > 0 && $(idx - 2) ~ (p "$")) { print $NF }
      }' | sort -u
  }

  process_image() {
    local pid="$1"
    # tasklist 在“无匹配进程”时会输出本地化提示（非 CSV），这里只接受形如 xxx.exe 的映像名，避免把提示文本写入日志
    tasklist //FI "PID eq $pid" //FO CSV //NH 2>/dev/null | tr -d '\r' | awk -F',' 'NR==1 { gsub(/"/, "", $1); if ($1 ~ /^[A-Za-z0-9_.-]+\.exe$/) print $1 }'
  }

  kill_pid() {
    local pid="$1"
    taskkill //PID "$pid" //T //F >/dev/null 2>&1
  }

  probe_backend() {
    local port="$1" body
    body="$(curl --noproxy '*' --max-time 2 -fsS "http://127.0.0.1:${port}/api/health" 2>/dev/null || true)"
    [[ "$body" == *'"app":"github-validator-web"'* && "$body" == *'"mode":"api-only"'* ]]
  }

  probe_frontend() {
    local port="$1" cfg html
    cfg="$(curl --noproxy '*' --max-time 2 -fsS "http://127.0.0.1:${port}/config.js" 2>/dev/null || true)"
    [[ "$cfg" == *'GITHUB_2FA_CONFIG'* ]] || return 1
    html="$(curl --noproxy '*' --max-time 2 -fsS "http://127.0.0.1:${port}/" 2>/dev/null || true)"
    [[ "$html" == *'GitHub 2FA Validator'* ]]
  }

  probe_with_retry() {
    local probe="$1" port="$2" attempt
    for attempt in 1 2 3; do
      if "$probe" "$port"; then
        return 0
      fi
      sleep 0.3
    done
    return 1
  }

  identify_pid() {
    return 0
  }
else
  listening_pids() {
    local port="$1"
    if command -v lsof >/dev/null 2>&1; then
      lsof -nP -iTCP:"$port" -sTCP:LISTEN -t 2>/dev/null | sort -u
    elif command -v ss >/dev/null 2>&1; then
      ss -ltnp "sport = :$port" 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u
    fi
  }

  process_image() {
    ps -p "$1" -o comm= 2>/dev/null | head -n 1
  }

  kill_pid() {
    local pid="$1"
    kill -TERM "$pid" 2>/dev/null
  }

  probe_backend() { return 1; }
  probe_frontend() { return 1; }
  probe_with_retry() { return 1; }

  identify_pid() {
    local kind="$1" pid="$2" cmd
    cmd="$(ps -p "$pid" -o command= 2>/dev/null | head -n 1)"
    if [ "$kind" = "backend" ]; then
      [[ "$cmd" == *GitHubValidatorServer* || "$cmd" == *github-validator-api.jar* ]]
    else
      [[ "$cmd" == *server.js* && ( "$cmd" == *frontend* || "$cmd" == *--api-base* ) ]]
    fi
  }
fi

wait_port_free() {
  local port="$1" tries=0
  while [ "$tries" -lt 25 ]; do
    if [ -z "$(listening_pids "$port")" ]; then
      return 0
    fi
    sleep 0.2
    tries=$((tries + 1))
  done
  [ -z "$(listening_pids "$port")" ]
}

# 停止单个服务；探针/身份校验失败时跳过并返回非零，避免误杀其它程序。
stop_service() {
  local kind="$1" label="$2" port="$3"
  local pids
  pids="$(listening_pids "$port")"
  if [ -z "$pids" ]; then
    log "INFO $label 未在端口 $port 运行（无需停止）"
    return 0
  fi

  local service_confirmed=0
  if [ "$FORCE" -eq 1 ]; then
    service_confirmed=1
  elif [ "$PLATFORM" = "windows" ]; then
    if [ "$kind" = "backend" ]; then
      if probe_with_retry probe_backend "$port"; then
        service_confirmed=1
      fi
    else
      if probe_with_retry probe_frontend "$port"; then
        service_confirmed=1
      fi
    fi
  fi

  # 若服务在身份探测期间已自行退出（例如 run.sh 在另一个服务停止后清理了本服务），视为已停止
  if [ "$service_confirmed" -ne 1 ] && [ -z "$(listening_pids "$port")" ]; then
    log "INFO $label 已不在运行（端口 $port 已释放）"
    return 0
  fi

  local any_killed=0 skipped=0 exited=0 pid image confirmed
  for pid in $pids; do
    if ! listening_pids "$port" | grep -qx "$pid"; then
      log "INFO PID $pid 已不再监听端口 $port（已被托管进程或外部停止）"
      exited=1
      continue
    fi
    image="$(process_image "$pid")"
    confirmed="$service_confirmed"
    if [ "$FORCE" -ne 1 ] && [ "$PLATFORM" != "windows" ]; then
      if identify_pid "$kind" "$pid"; then
        confirmed=1
      else
        confirmed=0
      fi
    fi
    if [ "$confirmed" -ne 1 ]; then
      log "WARN 端口 $port 上的监听进程 PID $pid（${image:-未知进程}）未通过本项目 $label 身份校验，已跳过（可能不是本服务、已无响应或绑定在其它地址；确认归属后可加 --force）"
      skipped=1
      continue
    fi
    if [ "$FORCE" -eq 1 ]; then
      log "INFO 正在强制终止 $label：端口 $port，PID $pid（${image:-未知进程}，--force 模式）"
    else
      log "INFO 正在终止 $label：端口 $port，PID $pid（${image:-未知进程}）"
    fi
    if ! kill_pid "$pid"; then
      log "WARN 终止命令返回非零（PID $pid 可能已退出），继续检查端口状态..."
    fi
    any_killed=1
  done

  if [ "$any_killed" -eq 0 ] && [ "$skipped" -eq 0 ]; then
    if wait_port_free "$port"; then
      log "INFO $label 已停止（监听进程已退出），端口 $port 已释放"
      return 0
    fi
  fi

  if [ "$skipped" -eq 1 ] && [ "$any_killed" -eq 0 ]; then
    log "ERROR $label 未停止：端口 $port 被未通过身份校验的进程占用"
    return 1
  fi

  if wait_port_free "$port"; then
    if [ "$skipped" -eq 1 ]; then
      log "ERROR 端口 $port 上存在未通过身份校验的进程被跳过，停止结果不完整"
      return 1
    fi
    log "INFO $label 已停止，端口 $port 已释放"
    return 0
  fi

  # POSIX 下优雅终止超时后升级为强制终止
  if [ "$PLATFORM" != "windows" ]; then
    for pid in $(listening_pids "$port"); do
      kill -KILL "$pid" 2>/dev/null || true
    done
    if wait_port_free "$port"; then
      log "INFO $label 已强制停止，端口 $port 已释放"
      return 0
    fi
  fi

  log "ERROR 停止 $label 失败：端口 $port 仍被占用（PID: $(listening_pids "$port" | tr '\n' ' ')）"
  return 1
}

# ---------------------------------------------------------------- 主流程

MODE_LABEL="安全校验"
if [ "$FORCE" -eq 1 ]; then
  MODE_LABEL="强制终止（--force）"
fi
log "INFO ===== 中断服务开始：目标=${TARGET}，后端端口=${BACKEND_PORT}，前端端口=${FRONTEND_PORT}，模式=${MODE_LABEL}，平台=${PLATFORM} ====="

FAILED=0
if [ "$TARGET" = "all" ] || [ "$TARGET" = "backend" ]; then
  if ! stop_service "backend" "后端 API 服务" "$BACKEND_PORT"; then
    FAILED=1
  fi
fi
if [ "$TARGET" = "all" ] || [ "$TARGET" = "frontend" ]; then
  sleep 0.2
  if ! stop_service "frontend" "前端静态服务" "$FRONTEND_PORT"; then
    FAILED=1
  fi
fi

if [ "$FAILED" -eq 0 ]; then
  log "INFO ===== 中断完成：目标服务均已停止或本就未运行（目标=${TARGET}） ====="
  exit 0
fi

log "ERROR ===== 中断未完全成功：请查看上方日志（目标=${TARGET}）；日志文件：${STOP_LOG} ====="
exit 1

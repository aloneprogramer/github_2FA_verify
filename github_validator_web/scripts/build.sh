#!/usr/bin/env bash
# 使用本机 JDK 8 仅编译后端（backend/src），打包纯 API 可执行 JAR；不包含任何前端文件。
# 前端位于 frontend/，由零依赖 Node 静态服务 frontend/server.js 独立运行。
# 全过程写入 logs/YYYY-MM-DD/build.log（按本地日期自动建目录；可用 BUILD_LOG 指定基础路径）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
source "$ROOT/scripts/lib-logpath.sh"

DEFAULT_JAVA8_POSIX="/d/Programming/DevelopmentEnvironment/Java/Java8/jdk1.8.0_202/jdk1.8.0_202"
DEFAULT_JAVA8_WIN="D:/Programming/DevelopmentEnvironment/Java/Java8/jdk1.8.0_202/jdk1.8.0_202"
if [ -z "${JAVA8_HOME:-}" ]; then
  if [ -x "$DEFAULT_JAVA8_POSIX/bin/javac" ]; then
    JAVA8_HOME="$DEFAULT_JAVA8_POSIX"
  else
    JAVA8_HOME="$DEFAULT_JAVA8_WIN"
  fi
fi
JAVAC="${JAVAC:-$JAVA8_HOME/bin/javac}"
JAVA="${JAVA:-$JAVA8_HOME/bin/java}"
JAR="${JAR:-$JAVA8_HOME/bin/jar}"

LOG="$(gv_dated_log_path "${BUILD_LOG:-logs/build.log}" build.log)"
mkdir -p "$(dirname "$LOG")" backend/build
: > "$LOG"

log() {
  echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" | tee -a "$LOG"
}

fail() {
  log "ERROR: $*"
  exit 1
}

log "== GitHub 2FA Validator 后端构建开始（前后端分离 · 纯 API）=="
log "构建日志: $LOG"
[ -x "$JAVAC" ] || fail "未找到 JDK8 编译器：$JAVAC（可通过 JAVA8_HOME 指定）"
[ -x "$JAVA" ] || fail "未找到 JDK8 java：$JAVA"
[ -x "$JAR" ] || fail "未找到 JDK8 jar：$JAR"

VERSION="$(tr -d '[:space:]' < VERSION 2>/dev/null || true)"
[ -n "$VERSION" ] || fail "VERSION 文件缺失或为空"
log "项目版本: $VERSION"
log "编译器: $("$JAVAC" -version 2>&1)"
log "运行时: $("$JAVA" -version 2>&1 | head -n 1)"

rm -rf backend/build/classes backend/build/test-classes backend/build/main-sources.txt backend/build/test-sources.txt backend/build/github-validator-api.jar
mkdir -p backend/build/classes backend/build/test-classes

find backend/src/main/java -name "*.java" | sort > backend/build/main-sources.txt
MAIN_COUNT="$(wc -l < backend/build/main-sources.txt | tr -d '[:space:]')"
[ "$MAIN_COUNT" -gt 0 ] || fail "未找到后端源码（backend/src/main/java）"
log "编译后端主代码（$MAIN_COUNT 个源文件，-source 1.8 -target 1.8 -Xlint:all）..."
set +e
"$JAVAC" -encoding UTF-8 -source 1.8 -target 1.8 -Xlint:all -d backend/build/classes @backend/build/main-sources.txt 2>&1 | tee -a "$LOG"
JAVAC_STATUS="${PIPESTATUS[0]}"
set -e
[ "$JAVAC_STATUS" -eq 0 ] || fail "后端主代码编译失败（exit=$JAVAC_STATUS）"

find backend/src/test/java -name "*.java" | sort > backend/build/test-sources.txt
TEST_COUNT="$(wc -l < backend/build/test-sources.txt | tr -d '[:space:]')"
log "编译后端测试代码（$TEST_COUNT 个源文件）..."
set +e
"$JAVAC" -encoding UTF-8 -source 1.8 -target 1.8 -Xlint:all -cp backend/build/classes -d backend/build/test-classes @backend/build/test-sources.txt 2>&1 | tee -a "$LOG"
JAVAC_TEST_STATUS="${PIPESTATUS[0]}"
set -e
[ "$JAVAC_TEST_STATUS" -eq 0 ] || fail "测试代码编译失败（exit=$JAVAC_TEST_STATUS）"

log "打包纯 API 可执行 JAR: backend/build/github-validator-api.jar（不含前端静态资源）..."
"$JAR" cfe backend/build/github-validator-api.jar com.githubvalidator.server.GitHubValidatorServer -C backend/build/classes . 2>&1 | tee -a "$LOG"

APP_VERSION="$("$JAVA" -Dfile.encoding=UTF-8 -jar backend/build/github-validator-api.jar --version 2>&1 | tr -d '\r')"
log "产物自检: $APP_VERSION"
case "$APP_VERSION" in
  *"$VERSION"*) ;;
  *) fail "JAR 版本与 VERSION 不一致：$APP_VERSION vs $VERSION" ;;
esac

JAR_SIZE="$(du -h backend/build/github-validator-api.jar | cut -f1)"
log "构建成功：backend/build/github-validator-api.jar（$JAR_SIZE），类文件 backend/build/classes，自测类 backend/build/test-classes"
log "下一步：bash scripts/run.sh（同时启动前端 5173 与后端 8080），或分别执行 run-backend.sh / run-frontend.sh"
log "== 后端构建完成 =="

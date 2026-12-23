#!/usr/bin/env bash
# 日志路径工具：日志按本地日期存放到 <日志根目录>/YYYY-MM-DD/ 下，供各运维脚本 source 使用。
#
# 用法:
#   source "$ROOT/scripts/lib-logpath.sh"
#   path="$(gv_dated_log_path "logs/build.log")"       # => logs/2026-12-23/build.log
#   path="$(gv_dated_log_path "logs/" "stop.log")"     # => logs/2026-12-23/stop.log
#
# 规则:
#   1. 传入基础文件路径（如 logs/backend.log）：返回 <父目录>/<今天>/<文件名>；
#   2. 传入目录（以 / 结尾或已是目录）：拼接第二参数作为默认文件名后再加日期目录；
#   3. 传入路径的父目录已是 YYYY-MM-DD（如 logs/2026-12-23/backend.log）：原样返回，避免重复嵌套；
#   4. 日期取本机本地时区的 YYYY-MM-DD。

gv_local_date() {
  date '+%Y-%m-%d'
}

gv_dated_log_path() {
  local base="${1:?base log path required}"
  local default_name="${2:-}"

  if [ -n "$default_name" ] && { [ "${base%/}" != "$base" ] || [ "${base%\\}" != "$base" ]; }; then
    base="${base%/}"
    base="${base%\\}"
    base="${base}/${default_name}"
  fi

  local dir file parent_name today
  dir="$(dirname "$base")"
  file="$(basename "$base")"
  parent_name="$(basename "$dir")"
  if [[ "$parent_name" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
    printf '%s/%s\n' "${dir%/}" "$file"
    return 0
  fi
  today="$(gv_local_date)"
  if [ "$dir" = "." ]; then
    printf '%s/%s\n' "$today" "$file"
  else
    printf '%s/%s/%s\n' "${dir%/}" "$today" "$file"
  fi
}

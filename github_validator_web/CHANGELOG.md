# 更新日志（CHANGELOG）

本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/)：`主版本号.次版本号.修订号`。
程序版本记录在根目录 `VERSION`，界面、接口与开发文档版本同步演进；文档修订记录见 `开发文档.md`。

## [1.1.2] - 2026-12-23（日志按日期目录归档）

### Changed

- **日志目录按本地日期归档**：`logs/` 根目录不再直接存放日志文件，所有日志写入 `logs/YYYY-MM-DD/`（如 `logs/2026-12-23/backend.log`）；每天首次写入时自动创建当天日期文件夹。日志文件名保持不变（`backend.log`、`frontend.log`、`build.log`、`selftest.log`、`integration-test.log`、`test-backend.log`、`test-frontend.log`、`stop.log`、`e2e.log`）。
- **后端 `AppLogger`**：`--log` 语义改为“基础日志文件路径”（默认 `logs/backend.log`）：实际写入 `<父目录>/YYYY-MM-DD/<文件名>`；已位于 `YYYY-MM-DD` 目录下的路径原样使用；目录路径自动补 `backend.log`。每次写入检查本地日期，**服务跨午夜自动切换到新日期目录并新建文件**（无需重启）；单文件超过 5 MB 在打开时轮转为 `.1`（位于同一日期目录）。
- **前端 `frontend/server.js` 日志器**：`--log` 同样按基础路径解析到 `<父目录>/YYYY-MM-DD/<文件名>`，跨午夜自动切换日期目录；目录路径自动补 `frontend.log`。
- **运维脚本统一日期归档**：
  - 新增 `scripts/lib-logpath.sh`（`gv_local_date` / `gv_dated_log_path`），统一解析日期目录并避免对已带日期目录的路径重复嵌套。
  - `build.sh`：写入 `logs/YYYY-MM-DD/build.log`（支持 `BUILD_LOG` 基础路径）。
  - `run.sh` / `run-backend.sh` / `run-frontend.sh`：启动提示与日志写入当日日期目录，传给服务的仍是基础路径（保持跨午夜自动切换）。
  - `test.sh`：`selftest.log`、`integration-test.log`、`test-backend.log`、`test-frontend.log` 全部写入 `logs/YYYY-MM-DD/`。
  - `stop.sh`：`STOP_LOG` 解析为日期路径（默认 `logs/YYYY-MM-DD/stop.log`）。
  - `scripts/e2e_test.js` 与 `scripts/integration_test.py`：`--log` 基础路径自动解析为 `logs/YYYY-MM-DD/<文件名>`。
- 现有日志已整体归档到 `logs/2026-12-23/`；`logs/` 根目录仅保留 `.gitkeep` 与日期目录，仍不纳入 Git。
- 版本统一升级到 **1.1.2**（`VERSION`、`AppInfo.VERSION`、`frontend/package.json`、前端 `APP_VERSION`/页脚、E2E 期望、文档与 CHANGELOG）；重新生成 12 张验收截图（页脚 `v1.1.2`）。

### Notes

- 兼容性：接口、数据结构、浏览器存储键与备份格式未变化；外部调用 `--log logs/2026-12-23/backend.log` 这类已带日期目录的路径仍然有效（原样使用，不再自动切换日期）。
- 日期取本机本地时区的 `YYYY-MM-DD`（Java `LocalDate.now()`、Node 本地时间、Bash `date '+%Y-%m-%d'`、Python `datetime.now()` 一致）。

### Tests

- `bash scripts/test.sh`：核心自测 7 组 / 224 断言；集成测试 **162 / 162 通过**（新增 5 项日志日期目录断言：集成测试日志、测试后端/前端日志位于 `YYYY-MM-DD/`，启动信息记录实际日期路径）。
- `scripts/e2e_test.js`：**26 / 26 步通过**；E2E 日志实际写入 `logs/2026-12-23/e2e.log`。
- 实测断言日志布局：`logs/` 根目录仅 `.gitkeep` + `2026-12-23/`；`run.sh` 启动后后端/前端日志位于 `logs/2026-12-23/backend.log`、`frontend.log` 且启动行记录日期路径；`stop.sh` 中断日志追加到 `logs/2026-12-23/stop.log`。
- 构建期修复：集成测试初版误把测试日志文件名断言为 `backend.log`/`frontend.log`（实际为 `test-backend.log`/`test-frontend.log`），改为按实际文件名校验日期父目录与启动行路径后全部通过。

## [1.1.1] - 2026-12-23（中断服务脚本）

### Added

- **`scripts/stop.sh` 中断服务脚本（前后端分离版）**
  - 默认安全停止前端静态服务（5173）与后端 API 服务（8080）；支持 `all`（默认）/ `backend` / `frontend`、`--force` / `-f`、`--help` / `-h`，以及 `BACKEND_PORT` / `FRONTEND_PORT` / `STOP_LOG` 环境变量。
  - **安全识别，避免误杀**：Windows 下通过 `netstat -ano` 发现监听 PID、`tasklist` 获取映像名，并以 HTTP 探测确认服务身份（后端 `/api/health` 返回 `app=github-validator-web` 且 `mode=api-only`；前端 `/config.js` 含 `GITHUB_2FA_CONFIG` 且首页含 `GitHub 2FA Validator`）；POSIX 下通过 `lsof`/`ss` 与进程命令行匹配；未通过校验的进程跳过并返回非零。
  - 通过 `taskkill //PID <pid> //T //F` 终止进程并轮询端口释放（最多 5 秒）；`--force` 用于服务无响应/绑定其它地址等场景，跳过身份探测直接终止目标端口监听进程。
  - 幂等执行：端口未监听时记录“未运行”并返回 0；每次执行全过程追加写入 `logs/stop.log`（含目标、模式、端口、PID/进程名与结果，UTF-8）。
- README 新增“中断服务”章节；开发文档补充脚本行为、日志与测试记录；目录树与日志清单加入 `scripts/stop.sh`、`logs/stop.log`。

### Changed

- 版本统一升级到 **1.1.1**（`VERSION`、`AppInfo.VERSION`、`frontend/package.json`、前端 `APP_VERSION`/页脚、E2E 期望、文档与 CHANGELOG）；纯 API JAR 仍约 41 KB。
- 重新生成 12 张验收截图（页脚版本 `v1.1.1`）。

### Fixed

- 修复中断脚本初版的两个问题：① 在 `scripts/run.sh` 托管下停止后端后，`run.sh` 自动清理前端导致脚本把已退出的前端误报为“未通过身份校验”；现会在探测前后复查端口与 PID，若已退出/端口已释放则记为已停止，并在 `run.sh` 场景返回 0。② `tasklist` 在无匹配进程时输出的本地化提示（非 CSV）会混入日志造成乱码；现仅接受形如 `xxx.exe` 的映像名，日志保持干净 UTF-8。

### Tests

- `bash scripts/test.sh`：核心自测 7 组 / 224 断言、集成测试 157 / 157 全部通过（v1.1.1 重新构建）。
- `scripts/e2e_test.js`：26 / 26 步通过（前端 5173 跨源调用后端 8080）。
- `scripts/stop.sh` 实测：
  - `run.sh` 托管双服务：`bash scripts/stop.sh` 停止后端并由 `run.sh` 联动停止前端，退出码 0，端口 5173/8080 均释放；重复执行返回 0 且记录“未运行”。
  - 分别启动前后端：`bash scripts/stop.sh frontend` 仅停止前端（后端 `/api/health` 仍 200）；`bash scripts/stop.sh backend` 随后停止后端且退出码 0。
  - 防误杀：在 15199 端口运行非本项目 Python HTTP 服务，`BACKEND_PORT=15199 bash scripts/stop.sh backend` 跳过该进程并返回 1，Python 服务保持存活；加 `--force` 后成功终止并释放端口。
  - 日志：`logs/stop.log` 全程记录且为可读 UTF-8，无本地化错误文本污染。

## [1.1.0] - 2026-12-23（前后端分离架构）

### Changed

- **目录结构重构为前后端分离**：`web/` 迁移为 `frontend/`，`src/` 迁移为 `backend/src/`；根目录只保留编排脚本 `scripts/`、文档与验收截图 `docs/`，不再混放前后端代码。
- **后端改为纯 API 服务**：移除 `StaticAssets` 与 `--web` 参数，Java 后端只提供 `/api/*` JSON 接口，访问 `/` 等非 API 路径返回 `404 NOT_FOUND` 并提示前端独立地址；JAR 更名为 `backend/build/github-validator-api.jar`（约 41 KB，不含任何前端资源），默认日志改为 `logs/backend.log`。
- **访问入口分离**：前端静态服务默认 `http://127.0.0.1:5173/`，后端 API 默认 `http://127.0.0.1:8080/`；不再由 8080 提供页面。
- **跨域模型**：由同源 `Origin == Host` 校验改为 CORS 精确来源白名单（`--allow-origin`，默认 `http://127.0.0.1:5173,http://localhost:5173`，支持重复/逗号分隔，不支持通配符）。白名单来源获得 `Access-Control-Allow-Origin: <origin>`、`Vary: Origin` 与 `OPTIONS` 预检 `204`（GET/POST/OPTIONS、Content-Type、Max-Age 600）；非白名单来源（含 `null`、不同端口）返回 `403 FORBIDDEN_ORIGIN` 且无 CORS 放行头；无 `Origin` 的本地工具请求放行。
- **前端 API 基址可配置**：新增 `frontend/config.js`（`window.GITHUB_2FA_CONFIG.apiBase`）；`frontend/server.js` 支持 `--api-base`/`API_BASE` 动态生成 `/config.js`；`api.js` 按 `apiBase` 跨源请求并携带 `mode: 'cors'`。
- **脚本更新**：`scripts/build.sh` 仅编译后端并输出 `backend/build/...`；新增 `scripts/run-backend.sh`、`scripts/run-frontend.sh`，`scripts/run.sh` 改为同时启动前端 5173 与后端 8080（`Ctrl+C` 同时停止）；`scripts/test.sh` 同时启动测试后端 18080 与测试前端 15173。
- 版本号统一升级到 `1.1.0`（`VERSION`、`AppInfo.VERSION`、`frontend/package.json`、前端 `APP_VERSION`/页脚）。
- 前端界面文案与同步状态改为“后端在线 / 后端未连接 / 正在连接后端服务…”，信息区与安全边界明确前后端分离结构与 CORS 白名单。

### Added

- `frontend/server.js`：零第三方依赖 Node.js 静态服务，支持 `--host`、`--port`、`--api-base`、`--log`，提供前端 CSP（`connect-src 'self' <apiBase>`）、安全响应头、访问日志、目录/穿越/工程文件保护（仅暴露 `index.html`、`config.js` 与 `assets/**`）与优雅退出。
- `frontend/package.json`（私有项目元数据，`npm start` / `npm run dev` 脚本，无第三方依赖）。
- 后端 `GET /api/health` 新增 `mode: "api-only"` 字段（向后兼容）。
- 集成测试新增 CORS 白名单/预检/拒绝来源、纯 API 边界、动态 `/config.js`、前端静态服务与工程文件保护、前后端双日志脱敏等用例；端到端测试新增“前后端分离跨源运行”步骤并在 5173 页面中真实跨源调用 8080 后端。

### Removed

- 移除后端 `StaticAssets.java`、`--web` 参数及 JAR 内前端资源打包；移除根目录 `src/`、`web/` 与旧 `build/` 产物路径。
- 移除同源 `Origin == Host` 校验逻辑（由 CORS 白名单取代）。

### Tests

- Java 核心自测 `CoreSelfTest`：7 组 / 224 次断言通过（算法核心未改动）。
- 集成测试 `integration_test.py`：**157 / 157 通过**（含 CORS、纯 API、前端静态服务、双日志脱敏）。
- 浏览器端到端 `e2e_test.js`：**26 / 26 步通过**（页面 `http://127.0.0.1:5173` 跨源访问 `http://127.0.0.1:8080`，含 POST 预检、离线恢复、跨 30 秒自动刷新、移动端）。
- 独立前端构建部署验证：`frontend/server.js --api-base` 动态配置与代理隔离；`backend/build/github-validator-api.jar` 纯 API 启动正常。
- 重新生成 12 张验收截图（`docs/screenshots/`）。

### Migration

- 页面地址由 `http://127.0.0.1:8080/` 改为 **`http://127.0.0.1:5173/`**；启动方式由 `bash scripts/run.sh 8080` 改为 `bash scripts/run.sh`（默认后端 8080 + 前端 5173）。
- 浏览器 `localStorage` 键（`gh2fa:apps:v1`、`gh2fa:history:v1`、`gh2fa:theme`）与备份格式（`github-2fa-backup` v1）保持不变，原有账号/设置/备份可继续使用。
- 外部调用后端 API 的程序（非浏览器）不受影响；浏览器端若使用其它前端地址，需通过 `--allow-origin` 加入白名单。

## [1.0.0] - 2026-12-23（首个发布版本）

### Added

- **Java 8 后端（零第三方依赖）**
  - `Base32`：规范化、严格校验与 RFC 4648 解码。
  - `Totp`：RFC 4226 HOTP / RFC 6238 TOTP，动态截断、常量时间比较、时间窗偏移顺序 `0, -1, +1, -2, +2 …`。
  - `OtpauthParser`：严格 UTF-8 百分号解码，解析 `otpauth://totp/...` 并判断 GitHub 参数兼容性。
  - `Json`：无依赖 JSON 解析/序列化（最大嵌套 32 层）。
  - `TotpService`：GitHub 固定参数（SHA1 / 6 位 / 30 秒），默认容差 ±1、最大 ±2。
  - `ApiHandler` / `StaticAssets` / `GitHubValidatorServer`：`com.sun.net.httpserver.HttpServer` 单入口服务，静态资源、JSON API、CSP 等安全响应头、同源 `Origin` 校验、16 KB 请求体限制、路径穿越防护、JAR 内置资源回退。
  - `AppLogger`：控制台 + `logs/server.log`（5 MB 轮转），仅记录方法/路径/状态/耗时/来源地址，不记录请求体、密钥或验证码。
- **前端（原生 HTML / CSS / ES Modules）**
  - 仿 totp.app 的极简卡片界面：顶部 5px 计时条、卡片色条、大号验证码、倒计时环、下一个验证码、添加磁贴、空状态引导。
  - 添加账号三种方式：手动 Base32 密钥、`otpauth://` 链接解析预览、二维码图片/摄像头扫描（jsQR 本地识别）。
  - 配置弹窗：otpauth 二维码（qrcode-generator 本地生成）、密钥掩码/显示/复制、复制链接、改名、8 色色条、删除确认。
  - 验证台：账号选择或手动密钥、3+3 格式化输入、±0/±1/±2 时间窗、当前/上一窗/下一窗/错误码辅助、结果面板、最近 6 条脱敏历史。
  - 备份与恢复：明文 JSON；PBKDF2-SHA256（150,000 次迭代）+ AES-256-GCM 加密备份；同名覆盖、新名追加、不删除现有账号、无效条目跳过并统计。
  - 亮/暗主题（跟随系统或手动切换并持久化）、搜索与无结果态、快捷键 `/ N V B T`、URL 预填 `?secret=&name=` / `?uri=` 并自动清理地址栏、Toast、焦点圈定与 `Esc` 关闭。
  - 本地托管字体 Roboto Condensed（OFL 1.1）、qrcode-generator（MIT）、jsQR（Apache-2.0），附许可文件，无任何外部 CDN 依赖。
- **工程与文档**
  - `scripts/build.sh`（JDK8 编译、打包可执行 JAR、版本一致性检查）、`scripts/run.sh`、`scripts/test.sh`、`scripts/integration_test.py`、`scripts/e2e_test.js`。
  - `开发文档.md` 升级为 v1.0.0：需求、架构、接口、安全、测试结果与验收记录。
  - `docs/screenshots/` 12 张验收截图。

### Changed

- `VERSION` 由 `0.1.0`（文档设计基线）更新为 `1.0.0`。
- `开发文档.md` 由 v0.1.0 设计稿更新为 v1.0.0 发布版，补充实现细节、接口最终形态与实测结果。

### Fixed

- 修复静态资源回退逻辑把目录（file: 目录或 JAR 目录条目）当成资源返回 `200` 空响应的问题，`/assets/` 等目录路径现在正确返回 `404`。
- 修复弹窗关闭时焦点恢复使用异步帧导致与后续快捷键操作产生焦点竞态的隐患，改为同步恢复焦点。

### Tests

- Java 核心自测 `CoreSelfTest`：7 组 / 224 次断言全部通过。
- 接口与安全集成测试 `integration_test.py`：133 / 133 通过（独立 Python TOTP 实现交叉验证）。
- 浏览器端到端 `e2e_test.js`：25 / 25 步通过（桌面 1440×900、移动端 390×844、跨 30 秒时间窗自动刷新、离线恢复、XSS 转义等）。
- 独立 JAR 启动验证：在项目外目录以 `--web` 指向不存在目录运行，页面、脚本、字体均从 JAR 内置资源返回 200，目录路径返回 404。

## [0.1.0] - 2026-12-23（设计基线）

### Added

- 建立开发文档 `开发文档.md` v0.1.0：需求范围、totp.app 调研、总体架构、接口草案、安全设计、测试计划与版本管理约定。
- 初始化版本库、`.gitignore` 与 `VERSION` 文件。

### Notes

- 本版本仅为设计基线，无可运行程序。

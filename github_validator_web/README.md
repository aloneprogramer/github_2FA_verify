# GitHub 2FA Validator

仿照 [totp.app](https://totp.app/) 的本地优先 **GitHub 2FA（TOTP）生成与验证台**，采用**前后端分离**架构：

- **`frontend/` 独立前端**：原生 HTML/CSS/ES Modules + 零依赖 Node 静态服务 `server.js`；默认运行在 `http://127.0.0.1:5173/`；通过 `/config.js` 获取后端 API 地址，经 CORS 跨源访问后端。
- **`backend/` 独立后端**：Java 8（本机 `jdk1.8.0_202`）+ JDK 内置 `HttpServer`，零第三方 Java 依赖；**纯 API 服务**（仅 `/api/*`，不托管任何前端文件），默认运行在 `http://127.0.0.1:8080/`，按 CORS 白名单放行前端来源。
- 所有前端依赖本地托管，可完全离线运行；密钥只保存在浏览器 `localStorage`，后端无状态、日志不记录密钥与验证码。

> 本项目与 GitHub, Inc. 无关联。它不会索要 GitHub 密码，也不会连接 GitHub 服务器或代你登录；只按 GitHub 的 TOTP 参数（**SHA-1 / 6 位 / 30 秒**）在本地生成与校验验证码。

## 功能亮点

- **生成**：添加 GitHub 设置密钥（Base32），每 30 秒刷新 6 位验证码，显示倒计时环、顶部进度条与下一个验证码；点击验证码/下一个验证码即可复制。
- **验证台**：输入 6 位验证码，由独立 Java 后端以**服务端时钟**校验当前及相邻时间窗（默认 ±1，可选严格 ±0 / 宽松 ±2），返回是否通过、匹配偏移与剩余秒数；提供“当前码 / 上一窗 / 下一窗 / 错误码”演示辅助。
- **多种录入**：手动密钥、`otpauth://` 链接解析、二维码图片上传识别、摄像头扫码（均兼容 GitHub 固定参数；不兼容参数会被明确阻止）。
- **本地优先**：账号与历史只保存在浏览器 `localStorage`；后端完全无状态，不写数据库；前端与后端可独立启动、独立部署。
- **备份恢复**：明文 JSON 备份；PBKDF2-SHA256（150,000 次）+ AES-256-GCM 加密备份；恢复时同名覆盖、新名追加、不删除现有账号。
- **体验细节**：仿 totp.app 的极简卡片界面、8 色色条、亮/暗主题、搜索、快捷键（`/` `N` `V` `B` `T`）、移动端适配、焦点管理与 Toast 反馈。

界面预览（更多见 `docs/screenshots/`）：

| 亮色主页 | 验证通过 | 暗色主题 |
| --- | --- | --- |
| ![亮色主页](docs/screenshots/01-home-light.png) | ![验证通过](docs/screenshots/03-verify-valid.png) | ![暗色主题](docs/screenshots/02-home-dark.png) |

## 快速开始

环境：Windows + Git Bash，JDK 8 `D:\Programming\DevelopmentEnvironment\Java\Java8\jdk1.8.0_202\jdk1.8.0_202`（可通过 `JAVA8_HOME` 覆盖），Node.js 16+（仅用于前端零依赖静态服务）。

```bash
cd /d/Programming/Project/Java/github_validator/github_validator_web

# 1. 仅编译后端（JDK8，日志 logs/YYYY-MM-DD/build.log；产物 backend/build/github-validator-api.jar）
bash scripts/build.sh

# 2. 一键启动前后端分离环境（后端 API 8080 + 前端静态服务 5173；Ctrl+C 同时停止）
bash scripts/run.sh
```

启动后访问：

- **前端页面**：<http://127.0.0.1:5173/>（新的访问入口）
- **后端 API**：<http://127.0.0.1:8080/api/health>（仅 API；直接访问 `http://127.0.0.1:8080/` 会返回 `404` 纯 API 提示）

首次使用可点击 **载入演示密钥** 体验，或在 GitHub 的 *Settings → Password and authentication → Two-factor authentication → Setup authenticator app* 复制 **Setup key** 后添加。

### 分别启动（推荐开发/独立部署时使用）

```bash
# 终端 1：后端纯 API 服务（默认 127.0.0.1:8080；默认 CORS 放行 5173 的 127.0.0.1 与 localhost）
bash scripts/run-backend.sh 8080

# 终端 2：前端独立静态服务（默认 127.0.0.1:5173；通过 --api-base 指向后端）
API_BASE=http://127.0.0.1:8080 bash scripts/run-frontend.sh 5173
```

- 自定义端口：`BACKEND_PORT=9090 FRONTEND_PORT=5174 bash scripts/run.sh`，或 `bash scripts/run.sh 9090 5174`；若分开启动，确保后端 CORS 放行实际前端来源（设置 `ALLOW_ORIGIN=http://127.0.0.1:5174`，或启动 `run-backend.sh` 时通过 `FRONTEND_PORT=5174` 自动推导）。
- 日志：按本地日期归档到 `logs/YYYY-MM-DD/`，后端为 `backend.log`、前端为 `frontend.log`（均追加写入并同步输出控制台；服务持续运行跨午夜时自动切换到新日期目录）。
- `scripts/run-backend.sh` 通过 `backend/build/classes` 启动，不锁定 JAR，服务运行期间可重新执行 `scripts/build.sh`。

### 中断服务

```bash
bash scripts/stop.sh                  # 同时停止前端 5173 与后端 8080（默认，安全校验）
bash scripts/stop.sh backend          # 仅停止后端 API 服务
bash scripts/stop.sh frontend         # 仅停止前端静态服务
BACKEND_PORT=9090 FRONTEND_PORT=5174 bash scripts/stop.sh   # 停止自定义端口
bash scripts/stop.sh all --force      # 服务无响应/身份探测失败时强制终止端口进程（谨慎使用）
bash scripts/stop.sh --help           # 查看帮助
```

- **安全识别**：默认先通过 HTTP 探测确认端口上确为本项目服务（后端 `/api/health` 返回 `app=github-validator-web` 且 `mode=api-only`；前端 `/config.js` 与首页包含本项目标记），确认后才终止；未通过校验的进程会被跳过并返回非零，避免误杀其它程序；`--force` 跳过校验直接终止目标端口监听进程。
- **幂等**：端口上没有监听进程时仅记录“未运行”并返回 0，可重复执行。
- **托管关系**：由 `scripts/run.sh` 同时托管时，停止其中任一服务后 `run.sh` 会自动停止另一个服务并退出。
- **日志**：每次执行追加写入 `logs/YYYY-MM-DD/stop.log`（`STOP_LOG` 可指定基础路径，同样按日期归档），包含目标、模式、端口、PID/进程名及结果。

### 独立运行后端 JAR（纯 API）

```bash
java -Dfile.encoding=UTF-8 -jar backend/build/github-validator-api.jar \
  --host 127.0.0.1 --port 8080 \
  --allow-origin http://127.0.0.1:5173,http://localhost:5173 \
  --log logs/backend.log
```

后端脚本参数：`--host`、`--port`、`--allow-origin`（可重复/逗号分隔；默认 `http://127.0.0.1:5173,http://localhost:5173`，不支持通配符）、`--log`、`--version`、`--help`。JAR 内只有后端类（约 41 KB），不包含任何前端文件。

### 独立部署前端

- 默认方式：`node frontend/server.js --host 127.0.0.1 --port 5173 --api-base http://127.0.0.1:8080 --log logs/frontend.log`（`/config.js` 动态生成，无需改文件）。
- 也可用任意静态 Web 服务器托管 `frontend/` 目录（公开内容仅 `index.html`、`config.js` 与 `assets/**`），只需将 `frontend/config.js` 中的 `apiBase` 改为实际后端地址，并确保后端 `--allow-origin` 包含该前端来源。
- 前端 `frontend/server.js` 参数：`--host`、`--port`、`--api-base`、`--log`、`--version`、`--help`；提供 CSP（`connect-src` 仅允许自身与后端来源）、安全响应头，并拒绝访问 `server.js`、`package.json` 等工程文件。

## 测试

```bash
# 后端单元自测 + 接口/安全/CORS/前端静态服务集成测试（自动启动 18080 后端与 15173 前端）
bash scripts/test.sh
```

- 核心自测：`CoreSelfTest`，**7 组 / 224 次断言全部通过**（Base32、RFC 4226 官方向量、RFC 6238 SHA1/SHA256/SHA512 官方向量、时间窗、otpauth、JSON）。
- 集成测试：`scripts/integration_test.py`，**162 / 162 通过**（独立 Python TOTP 交叉验证、CORS 白名单与 OPTIONS 预检、纯 API 边界、错误语义、请求限制、前端动态 `/config.js` 与静态资源、路径穿越/工程文件保护、按日期目录存放日志与前后端日志脱敏）。
- 浏览器端到端：`scripts/e2e_test.js`（Playwright Core + 本机 Chrome），**26 / 26 步通过**，依赖仅安装在临时目录：

```bash
PLAYWRIGHT_CORE_PATH="D:/Programming/Project/WorkBuddyWork/Temp/github_validator_web_e2e/node_modules/playwright-core" \
  node scripts/e2e_test.js --url http://127.0.0.1:5173/ --log logs/e2e.log \
  --work-dir "D:/Programming/Project/WorkBuddyWork/Temp/github_validator_web_e2e"
```

> 端到端测试在 `http://127.0.0.1:5173` 前端页面中真实跨源调用 `http://127.0.0.1:8080` 后端（含 POST 预检）；测试上下文设置 `bypassCSP` 仅因为 Playwright 的 `waitForFunction` 需在页面主世界求值，会被严格 CSP 的 `script-src 'self'` 拦截；应用自身的 CSP 与资源限制由集成测试和常规加载验证。

日志按**本地日期**归档到 `logs/YYYY-MM-DD/` 目录（每次运行自动创建当天目录；后端与前端静态服务在内部按日期写入，跨午夜自动切换到新日期目录）：

```text
logs/
└── 2026-12-23/              # 本地日期 YYYY-MM-DD
    ├── backend.log          # 后端 API 访问/启动日志（>5 MB 轮转为 .1）
    ├── frontend.log         # 前端静态服务访问/启动日志（>5 MB 轮转为 .1）
    ├── build.log            # JDK8 构建日志
    ├── selftest.log         # Java 核心自测
    ├── integration-test.log # 集成测试
    ├── test-backend.log     # 集成测试用后端
    ├── test-frontend.log    # 集成测试用前端
    ├── stop.log             # 中断服务记录
    └── e2e.log              # 浏览器端到端测试
```

`--log`、`BACKEND_LOG`、`FRONTEND_LOG`、`STOP_LOG`、`BUILD_LOG` 等日志参数均按“基础文件路径”处理：传入 `logs/backend.log` 实际写入 `logs/YYYY-MM-DD/backend.log`；传入已带 `YYYY-MM-DD` 目录的路径则原样使用，不重复嵌套日期目录；也可传入目录（如 `logs/` 或 `--log logs/`）自动追加默认文件名。`logs/` 除 `.gitkeep` 外均不纳入 Git。

## 目录结构（前后端分离）

```text
github_validator_web/
├── 开发文档.md                 # 完整设计、接口、测试与验收记录（版本管理见文内修订记录）
├── CHANGELOG.md                # 版本更新日志
├── VERSION                     # 当前版本 1.1.2
├── README.md
├── frontend/                   # ← 独立前端项目
│   ├── index.html
│   ├── config.js               # 运行时配置：window.GITHUB_2FA_CONFIG.apiBase
│   ├── server.js               # 零依赖 Node 静态服务（默认 127.0.0.1:5173）
│   ├── package.json            # 前端项目元数据与 start/dev 脚本（无第三方依赖）
│   └── assets/
│       ├── css/app.css
│       ├── js/{theme.js, api.js, store.js, app.js}
│       ├── img/{logo.svg, favicon.svg}
│       ├── fonts/              # Roboto Condensed（SIL OFL 1.1，附 OFL.txt）
│       └── vendor/             # qrcode-generator（MIT）、jsQR（Apache-2.0），均附许可文件
├── backend/                    # ← 独立后端项目（纯 API）
│   ├── src/main/java/com/githubvalidator/
│   │   ├── core/               # Base32 / Totp / OtpauthParser / Json
│   │   └── server/             # GitHubValidatorServer / ApiHandler / TotpService / AppLogger / AppInfo / ApiException
│   ├── src/test/java/com/githubvalidator/core/CoreSelfTest.java
│   └── build/                  # JDK8 编译产物与 github-validator-api.jar（git 忽略）
├── scripts/                    # 根目录编排脚本
│   ├── build.sh                # 仅构建后端 JAR
│   ├── run.sh                  # 同时启动前端 5173 + 后端 8080
│   ├── run-backend.sh          # 单独启动后端
│   ├── run-frontend.sh         # 单独启动前端
│   ├── stop.sh                 # 中断服务（默认停止前端 + 后端；支持 backend/frontend/--force）
│   ├── lib-logpath.sh          # 日志日期目录公共函数（供各脚本 source）
│   ├── test.sh                 # 构建 + 核心自测 + 启动双服务 + 集成测试
│   ├── integration_test.py     # 标准库集成/安全测试
│   └── e2e_test.js             # Playwright 跨源端到端测试（可选）
├── docs/screenshots/           # 12 张验收截图
├── logs/YYYY-MM-DD/            # 按本地日期归档的运行/构建/测试/中断日志（git 忽略）
└── build/                      # 已废弃（v1.0.0 旧产物，git 忽略）
```

## API 摘要

所有接口位于独立后端，仅同源白名单内的前端来源可跨域读取；JSON 请求/响应，错误格式 `{"error":{"code":"...","message":"..."}}`。

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/health` | 健康检查、版本、`mode: "api-only"`、Java 版本、服务器时间与 GitHub 参数 |
| `POST /api/totp/generate` | `{secret, timestamp?}` → 当前/前一/下一验证码、counter、剩余秒数；`timestamp` 为可选毫秒时间戳（用于确定性计算/测试） |
| `POST /api/github/verify` | `{secret, code, window?}` → 使用服务端时钟校验（忽略客户端时间戳），返回 `valid / reason / matchedOffset / window / checkedAt / remainingSeconds` |
| `POST /api/totp/parse` | `{uri}` → 解析 `otpauth://` 并返回 `githubCompatible` 与 `warnings` |

CORS 行为：

- 带白名单内 `Origin`：响应 `Access-Control-Allow-Origin: <该来源>` 与 `Vary: Origin`；`OPTIONS /api/*` 预检返回 `204` + `Access-Control-Allow-Methods: GET, POST, OPTIONS`、`Access-Control-Allow-Headers: Content-Type`、`Access-Control-Max-Age: 600`；不返回 `Access-Control-Allow-Credentials`，不使用 `*`。
- 带非白名单 `Origin`（含 `null`、不同端口、其它域名）：`403 FORBIDDEN_ORIGIN`，不带 CORS 放行头。
- 不带 `Origin` 的本地工具/curl 请求正常放行（无 CORS 头）。
- 后端 `/` 等非 `/api/*` 路径一律 `404 NOT_FOUND`（纯 API，不提供前端页面）。

完整字段、错误码、安全设计与测试记录见 [`开发文档.md`](开发文档.md)。

## 安全提示

- 密钥仅保存在当前浏览器 `localStorage`，请定期下载**加密备份**并妥善保管密码（密码无法找回）。
- 验证码与时间强相关：请保持系统时钟准确；验证台默认接受前后各 1 个 30 秒时间窗（RFC 6238 推荐做法）。
- 如需在真实 GitHub 登录中使用验证码，请只在 `https://github.com` 官方页面输入；本工具不会向你索要 GitHub 密码。
- 后端默认仅监听 `127.0.0.1`，CORS 采用精确来源白名单，不支持通配符。如改为监听其他地址，请自行置于可信网络与 HTTPS 之后，并配置 `--allow-origin` 与访问控制。

## 从 v1.0.0 升级（目录与入口变化）

| v1.0.0（单体） | v1.1.0（前后端分离） |
| --- | --- |
| `web/` 由 Java 后端一起托管 | `frontend/` 独立前端，`frontend/server.js` 默认监听 5173 |
| `src/` 位于根目录，含 `StaticAssets` | `backend/src/`，仅 API；已移除静态托管类与 `--web` 参数 |
| 访问 `http://127.0.0.1:8080/` 打开页面 | 页面访问 `http://127.0.0.1:5173/`，API 为 `http://127.0.0.1:8080/api/*` |
| JAR 内置前端资源（约 300 KB） | JAR 仅含后端类（约 41 KB），名为 `backend/build/github-validator-api.jar` |
| 同源 `Origin == Host` 校验 | CORS 精确白名单 + OPTIONS 预检（`--allow-origin`） |

浏览器 `localStorage` 键（`gh2fa:apps:v1`、`gh2fa:history:v1`、`gh2fa:theme`）与备份格式（`github-2fa-backup` v1）保持不变；只要仍通过 `http://127.0.0.1:5173`（或同一来源的旧地址）访问，原账号与备份可继续使用。

## 第三方组件许可

- **Roboto Condensed**（字体）：SIL Open Font License 1.1，许可全文见 `frontend/assets/fonts/OFL.txt`。
- **qrcode-generator 1.4.4**（二维码生成）：MIT，见 `frontend/assets/vendor/qrcode-generator/LICENSE`。
- **jsQR 1.4.0**（二维码识别）：Apache License 2.0，见 `frontend/assets/vendor/jsqr/LICENSE`。
- 界面设计参考 [totp.app](https://totp.app/)，未复制其源代码；GitHub 标志仅用于标识 GitHub 服务，与 GitHub, Inc. 无关联。

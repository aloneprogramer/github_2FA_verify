/*
 * GitHub 2FA Validator 前端运行时配置（独立前端服务）。
 *
 * apiBase 指向独立部署的 Java 8 后端 API 根地址（末尾无斜杠）：
 *   - 默认与 scripts/run.sh / scripts/run-backend.sh 的 8080 端口一致；
 *   - 使用 frontend/server.js 启动时，传入 --api-base 或设置环境变量 API_BASE
 *     会动态覆盖本文件的响应，无需修改此文件；
 *   - 若把 frontend/ 作为纯静态目录部署到其它 Web 服务器，请直接修改下方 apiBase。
 */
window.GITHUB_2FA_CONFIG = {
  apiBase: 'http://127.0.0.1:8080'
};

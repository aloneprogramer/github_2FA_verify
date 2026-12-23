package com.githubvalidator.server;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.githubvalidator.core.Json;
import com.githubvalidator.core.OtpauthParser;
import com.githubvalidator.core.Totp;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

/**
 * 纯 API 请求处理器：仅提供 /api/* JSON 接口，不托管任何前端静态资源。
 *
 * <p>前后端分离部署：通过 CORS 白名单（--allow-origin）允许指定前端来源跨域访问；
 * 不在白名单内的 Origin 一律 403，未携带 Origin 的本地工具/测试请求放行。</p>
 */
public final class ApiHandler implements HttpHandler {

    private static final int MAX_BODY_BYTES = 16 * 1024;
    private static final int MAX_LOG_PATH_CHARS = 160;

    private static final String CONTENT_SECURITY_POLICY =
            "default-src 'self'; "
            + "script-src 'self'; "
            + "style-src 'self' 'unsafe-inline'; "
            + "img-src 'self' data: blob:; "
            + "media-src 'self' blob:; "
            + "font-src 'self'; "
            + "connect-src 'self'; "
            + "object-src 'none'; "
            + "base-uri 'self'; "
            + "form-action 'self'; "
            + "frame-ancestors 'none'";

    private final Set<String> allowedOrigins;
    private final AppLogger logger;

    public ApiHandler(Set<String> allowedOrigins, AppLogger logger) {
        this.allowedOrigins = allowedOrigins;
        this.logger = logger;
    }

    @Override
    public void handle(HttpExchange exchange) {
        long startNanos = System.nanoTime();
        int status = 500;
        String method = exchange.getRequestMethod() == null ? "" : exchange.getRequestMethod();
        String rawPath = "/";
        if (exchange.getRequestURI() != null && exchange.getRequestURI().getRawPath() != null
                && !exchange.getRequestURI().getRawPath().isEmpty()) {
            rawPath = exchange.getRequestURI().getRawPath();
        }
        try {
            status = handleApi(exchange, method, rawPath);
        } catch (ApiException e) {
            status = e.getStatus();
            if (status >= 500) {
                logger.error("API 异常: " + method + " " + safeLogPath(rawPath) + " -> " + e.getCode(), e);
            }
            safeSendError(exchange, status, e.getCode(), e.getMessage());
        } catch (Json.ParseException e) {
            status = 400;
            safeSendError(exchange, status, "INVALID_JSON", "请求体不是有效的 JSON");
        } catch (Exception e) {
            status = 500;
            logger.error("未处理的请求异常: " + method + " " + safeLogPath(rawPath), e);
            safeSendError(exchange, status, "INTERNAL_ERROR", "服务内部错误，请稍后重试");
        } finally {
            exchange.close();
            long durationMs = (System.nanoTime() - startNanos) / 1_000_000L;
            logger.info(method + " " + safeLogPath(rawPath) + " -> " + status + " (" + durationMs + " ms) "
                    + "from " + remoteAddress(exchange));
        }
    }

    // ------------------------------------------------------------------ API 分发

    private int handleApi(HttpExchange exchange, String method, String rawPath) throws IOException {
        Headers responseHeaders = exchange.getResponseHeaders();
        responseHeaders.set("Vary", "Origin");
        String origin = exchange.getRequestHeaders().getFirst("Origin");
        if (origin != null) {
            applyCors(exchange, origin);
        }

        if (!rawPath.startsWith("/api/")) {
            throw new ApiException(404, "NOT_FOUND",
                    "后端为纯 API 服务，仅提供 /api/* 接口；前端页面请访问独立前端服务（默认 http://127.0.0.1:5173/）");
        }

        if ("OPTIONS".equals(method)) {
            if (origin == null) {
                return methodNotAllowed(exchange, "GET, POST");
            }
            responseHeaders.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
            responseHeaders.set("Access-Control-Allow-Headers", "Content-Type");
            responseHeaders.set("Access-Control-Max-Age", "600");
            applyCommonHeaders(responseHeaders);
            responseHeaders.set("Cache-Control", "no-store");
            exchange.sendResponseHeaders(204, -1);
            return 204;
        }

        if ("/api/health".equals(rawPath)) {
            if (!"GET".equals(method)) {
                return methodNotAllowed(exchange, "GET");
            }
            return handleHealth(exchange);
        }
        if ("/api/totp/generate".equals(rawPath)) {
            if (!"POST".equals(method)) {
                return methodNotAllowed(exchange, "POST");
            }
            return handleGenerate(exchange);
        }
        if ("/api/github/verify".equals(rawPath)) {
            if (!"POST".equals(method)) {
                return methodNotAllowed(exchange, "POST");
            }
            return handleVerify(exchange);
        }
        if ("/api/totp/parse".equals(rawPath)) {
            if (!"POST".equals(method)) {
                return methodNotAllowed(exchange, "POST");
            }
            return handleParse(exchange);
        }
        throw new ApiException(404, "NOT_FOUND", "接口不存在");
    }

    /**
     * 校验 Origin 并设置 CORS 响应头。允许列表按小写、去除末尾斜杠后精确匹配。
     */
    private void applyCors(HttpExchange exchange, String origin) {
        String normalized = origin.trim().toLowerCase(Locale.ROOT);
        if (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        if (!allowedOrigins.contains(normalized)) {
            throw new ApiException(403, "FORBIDDEN_ORIGIN",
                    "拒绝跨站请求：来源 " + safeOrigin(origin) + " 不在后端 CORS 允许列表中");
        }
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin", origin.trim());
    }

    private int handleHealth(HttpExchange exchange) throws IOException {
        long serverTime = System.currentTimeMillis();
        Map<String, Object> github = new LinkedHashMap<String, Object>();
        github.put("algorithm", TotpService.GITHUB_ALGORITHM.name());
        github.put("digits", Integer.valueOf(TotpService.GITHUB_DIGITS));
        github.put("period", Long.valueOf(TotpService.GITHUB_PERIOD_SECONDS));
        github.put("defaultWindow", Integer.valueOf(TotpService.DEFAULT_WINDOW));
        github.put("maxWindow", Integer.valueOf(TotpService.MAX_WINDOW));

        Map<String, Object> payload = new LinkedHashMap<String, Object>();
        payload.put("status", "ok");
        payload.put("app", AppInfo.APP_ID);
        payload.put("name", AppInfo.NAME);
        payload.put("mode", "api-only");
        payload.put("version", AppInfo.VERSION);
        payload.put("javaVersion", System.getProperty("java.version", "unknown"));
        payload.put("serverTime", Long.valueOf(serverTime));
        payload.put("github", github);
        return sendJson(exchange, 200, payload);
    }

    private int handleGenerate(HttpExchange exchange) throws IOException {
        Map<String, Object> body = readJsonObject(exchange);
        String secret = TotpService.normalizeSecret(requireString(body, "secret"));
        long timestamp = optionalTimestamp(body);
        Totp.Code code = TotpService.generate(secret, timestamp);

        Map<String, Object> payload = new LinkedHashMap<String, Object>();
        payload.put("code", code.getCode());
        payload.put("nextCode", code.getNextCode());
        payload.put("previousCode", code.getPreviousCode());
        payload.put("counter", Long.valueOf(code.getCounter()));
        payload.put("period", Long.valueOf(code.getPeriodSeconds()));
        payload.put("remainingSeconds", Long.valueOf(code.getRemainingSeconds()));
        payload.put("evaluatedAt", Long.valueOf(code.getEvaluatedAt()));
        return sendJson(exchange, 200, payload);
    }

    private int handleVerify(HttpExchange exchange) throws IOException {
        Map<String, Object> body = readJsonObject(exchange);
        String secret = requireString(body, "secret");
        String code = requireString(body, "code");
        int window = optionalWindow(body);
        long now = System.currentTimeMillis();
        TotpService.VerifyOutcome outcome = TotpService.verify(secret, code, window, now);

        Map<String, Object> payload = new LinkedHashMap<String, Object>();
        payload.put("valid", Boolean.valueOf(outcome.isValid()));
        payload.put("reason", outcome.getReason());
        payload.put("matchedOffset", outcome.getMatchedOffset());
        payload.put("window", Integer.valueOf(outcome.getWindow()));
        payload.put("checkedAt", Long.valueOf(outcome.getCheckedAt()));
        payload.put("remainingSeconds", Long.valueOf(outcome.getRemainingSeconds()));
        return sendJson(exchange, 200, payload);
    }

    private int handleParse(HttpExchange exchange) throws IOException {
        Map<String, Object> body = readJsonObject(exchange);
        String uri = requireString(body, "uri");
        OtpauthParser.Parsed parsed;
        try {
            parsed = OtpauthParser.parse(uri);
        } catch (OtpauthParser.ParseException e) {
            throw new ApiException(400, e.getCode(), e.getMessage());
        }

        Map<String, Object> payload = new LinkedHashMap<String, Object>();
        payload.put("name", parsed.getName());
        payload.put("issuer", parsed.getIssuer());
        payload.put("account", parsed.getAccount());
        payload.put("secret", parsed.getSecret());
        payload.put("algorithm", parsed.getAlgorithm().name());
        payload.put("digits", Integer.valueOf(parsed.getDigits()));
        payload.put("period", Integer.valueOf(parsed.getPeriod()));
        payload.put("githubCompatible", Boolean.valueOf(parsed.isGithubCompatible()));
        payload.put("warnings", parsed.getWarnings());
        return sendJson(exchange, 200, payload);
    }

    // -------------------------------------------------------------- 请求校验

    private static Map<String, Object> readJsonObject(HttpExchange exchange) throws IOException {
        String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
        if (contentType == null || !contentType.toLowerCase(Locale.ROOT).startsWith("application/json")) {
            throw new ApiException(415, "UNSUPPORTED_MEDIA_TYPE", "请求必须使用 Content-Type: application/json");
        }
        String contentLength = exchange.getRequestHeaders().getFirst("Content-Length");
        if (contentLength != null) {
            try {
                long declared = Long.parseLong(contentLength.trim());
                if (declared > MAX_BODY_BYTES) {
                    throw payloadTooLarge();
                }
            } catch (NumberFormatException ignored) {
                // 交给实际读取时的字节数限制兜底
            }
        }
        byte[] body = readLimited(exchange.getRequestBody());
        if (body.length == 0) {
            throw new ApiException(400, "INVALID_JSON", "请求体不能为空");
        }
        Object parsed = Json.parse(new String(body, StandardCharsets.UTF_8));
        if (!(parsed instanceof Map)) {
            throw new ApiException(400, "INVALID_BODY", "请求体必须是 JSON 对象");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) parsed;
        return map;
    }

    private static byte[] readLimited(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(256);
        byte[] buffer = new byte[2048];
        int total = 0;
        int read;
        while ((read = in.read(buffer)) != -1) {
            total += read;
            if (total > MAX_BODY_BYTES) {
                throw payloadTooLarge();
            }
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    private static ApiException payloadTooLarge() {
        return new ApiException(413, "PAYLOAD_TOO_LARGE", "请求体超过 16 KB 限制");
    }

    private static String requireString(Map<String, Object> body, String field) {
        Object value = body.get(field);
        if (value == null) {
            throw new ApiException(400, "MISSING_FIELD", "缺少必填字段：" + field);
        }
        if (!(value instanceof String)) {
            throw new ApiException(400, "INVALID_FIELD", "字段 " + field + " 必须是字符串");
        }
        return (String) value;
    }

    private static long optionalTimestamp(Map<String, Object> body) {
        Object value = body.get("timestamp");
        if (value == null) {
            return System.currentTimeMillis();
        }
        if (!(value instanceof Number)) {
            throw invalidTimestamp();
        }
        double asDouble = ((Number) value).doubleValue();
        if (Double.isNaN(asDouble) || Double.isInfinite(asDouble) || asDouble != Math.rint(asDouble)
                || asDouble < 0d || asDouble > (double) TotpService.MAX_TIMESTAMP_MILLIS) {
            throw invalidTimestamp();
        }
        return (long) asDouble;
    }

    private static ApiException invalidTimestamp() {
        return new ApiException(400, "INVALID_TIMESTAMP",
                "timestamp 必须是 0 到 253402300799999 之间的毫秒整数");
    }

    private static int optionalWindow(Map<String, Object> body) {
        Object value = body.get("window");
        if (value == null) {
            return TotpService.DEFAULT_WINDOW;
        }
        if (!(value instanceof Number)) {
            throw invalidWindow();
        }
        double asDouble = ((Number) value).doubleValue();
        if (Double.isNaN(asDouble) || Double.isInfinite(asDouble) || asDouble != Math.rint(asDouble)
                || asDouble < 0d || asDouble > (double) TotpService.MAX_WINDOW) {
            throw invalidWindow();
        }
        return (int) asDouble;
    }

    private static ApiException invalidWindow() {
        return new ApiException(400, "INVALID_WINDOW", "window 必须是 0–2 之间的整数");
    }

    // -------------------------------------------------------------- 响应输出

    private int methodNotAllowed(HttpExchange exchange, String allow) throws IOException {
        exchange.getResponseHeaders().set("Allow", allow);
        return sendJson(exchange, 405, errorPayload("METHOD_NOT_ALLOWED", "仅支持 " + allow + " 请求"));
    }

    private int sendJson(HttpExchange exchange, int status, Map<String, Object> payload) throws IOException {
        byte[] bytes = Json.stringify(payload).getBytes(StandardCharsets.UTF_8);
        Headers headers = exchange.getResponseHeaders();
        applyCommonHeaders(headers);
        headers.set("Content-Type", "application/json; charset=utf-8");
        headers.set("Cache-Control", "no-store");
        if ("HEAD".equalsIgnoreCase(exchange.getRequestMethod())) {
            headers.set("Content-Length", Integer.toString(bytes.length));
            exchange.sendResponseHeaders(status, -1);
            return status;
        }
        exchange.sendResponseHeaders(status, bytes.length);
        OutputStream out = exchange.getResponseBody();
        out.write(bytes);
        out.flush();
        return status;
    }

    private void safeSendError(HttpExchange exchange, int status, String code, String message) {
        try {
            sendJson(exchange, status, errorPayload(code, message));
        } catch (IOException | RuntimeException ignored) {
            // 响应可能已部分发送；状态码已在日志中记录
        }
    }

    private static Map<String, Object> errorPayload(String code, String message) {
        Map<String, Object> error = new LinkedHashMap<String, Object>();
        error.put("code", code);
        error.put("message", message);
        Map<String, Object> payload = new LinkedHashMap<String, Object>();
        payload.put("error", error);
        return payload;
    }

    private static void applyCommonHeaders(Headers headers) {
        headers.set("Content-Security-Policy", CONTENT_SECURITY_POLICY);
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("X-Frame-Options", "DENY");
        headers.set("Referrer-Policy", "no-referrer");
        headers.set("Permissions-Policy", "camera=(self), microphone=(), geolocation=()");
        headers.set("Cross-Origin-Resource-Policy", "same-origin");
    }

    private static String safeOrigin(String origin) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < origin.length() && out.length() < 120; i++) {
            char c = origin.charAt(i);
            out.append(c < 0x20 || c == 0x7F ? '?' : c);
        }
        return out.toString();
    }

    private static String safeLogPath(String rawPath) {
        StringBuilder out = new StringBuilder(Math.min(rawPath.length(), MAX_LOG_PATH_CHARS));
        for (int i = 0; i < rawPath.length() && out.length() < MAX_LOG_PATH_CHARS; i++) {
            char c = rawPath.charAt(i);
            out.append(c < 0x20 || c == 0x7F ? '?' : c);
        }
        if (rawPath.length() > MAX_LOG_PATH_CHARS) {
            out.append('…');
        }
        return out.toString();
    }

    private static String remoteAddress(HttpExchange exchange) {
        try {
            if (exchange.getRemoteAddress() != null && exchange.getRemoteAddress().getAddress() != null) {
                return exchange.getRemoteAddress().getAddress().getHostAddress();
            }
        } catch (RuntimeException ignored) {
            // 忽略
        }
        return "unknown";
    }
}

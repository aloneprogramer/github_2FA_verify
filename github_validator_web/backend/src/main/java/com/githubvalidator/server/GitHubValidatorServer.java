package com.githubvalidator.server;

import java.io.IOException;
import java.net.BindException;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

import com.sun.net.httpserver.HttpServer;

/**
 * GitHub 2FA Validator 后端 API 服务入口（Java 8，零第三方依赖，前后端分离）。
 *
 * <p>仅提供 /api/* JSON 接口，不托管任何前端静态资源；默认监听 127.0.0.1:8080，
 * 默认允许来自 http://127.0.0.1:5173 与 http://localhost:5173 的跨域请求（可用 --allow-origin 覆盖）。</p>
 */
public final class GitHubValidatorServer {

    private static final int HTTP_WORKERS = 8;
    private static final String[] DEFAULT_ALLOWED_ORIGINS = {
        "http://127.0.0.1:5173",
        "http://localhost:5173"
    };

    private GitHubValidatorServer() {
    }

    /** 命令行配置。 */
    public static final class Config {
        String host = "127.0.0.1";
        int port = 8080;
        String logFile = "logs/backend.log";
        Set<String> allowedOrigins = defaultOrigins();
        boolean allowOriginSpecified;
        boolean showHelp;
        boolean showVersion;
    }

    static LinkedHashSet<String> defaultOrigins() {
        return new LinkedHashSet<String>(Arrays.asList(DEFAULT_ALLOWED_ORIGINS));
    }

    public static void main(String[] args) {
        Config config;
        try {
            config = parseArgs(args);
        } catch (IllegalArgumentException e) {
            System.err.println("参数错误: " + e.getMessage());
            System.err.println();
            printUsage();
            System.exit(1);
            return;
        }
        if (config.showHelp) {
            printUsage();
            return;
        }
        if (config.showVersion) {
            System.out.println(AppInfo.NAME + " " + AppInfo.VERSION + " (api-only backend)");
            return;
        }

        final AppLogger logger = AppLogger.open(config.logFile);
        ExecutorService pool = null;
        try {
            logger.info(AppInfo.NAME + " v" + AppInfo.VERSION + " 后端 API 服务正在启动（前后端分离 / 纯 API 模式）");
            logger.info("Java: " + System.getProperty("java.version", "unknown")
                    + " (" + System.getProperty("java.vendor", "unknown") + ")");

            InetSocketAddress bindAddress = new InetSocketAddress(config.host, config.port);
            if (bindAddress.isUnresolved()) {
                throw new IllegalArgumentException("无法解析监听地址: " + config.host);
            }
            final HttpServer server = HttpServer.create(bindAddress, 0);
            final int actualPort = server.getAddress().getPort();

            ApiHandler handler = new ApiHandler(Collections.unmodifiableSet(config.allowedOrigins), logger);
            server.createContext("/", handler);

            pool = Executors.newFixedThreadPool(HTTP_WORKERS, new ThreadFactory() {
                private final AtomicInteger counter = new AtomicInteger(1);

                @Override
                public Thread newThread(Runnable runnable) {
                    Thread thread = new Thread(runnable, "http-worker-" + counter.getAndIncrement());
                    thread.setDaemon(false);
                    return thread;
                }
            });
            server.setExecutor(pool);

            final CountDownLatch stopLatch = new CountDownLatch(1);
            final ExecutorService workerPool = pool;
            Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
                @Override
                public void run() {
                    logger.info("收到停止信号，正在关闭后端 API 服务");
                    try {
                        server.stop(1);
                    } catch (RuntimeException ignored) {
                        // 忽略停机异常
                    }
                    if (workerPool != null) {
                        workerPool.shutdownNow();
                    }
                    stopLatch.countDown();
                    logger.info("后端 API 服务已停止");
                    logger.close();
                }
            }, "shutdown-hook"));

            server.start();
            logger.info("服务模式: 纯 API（不托管前端静态资源）");
            logger.info("CORS 允许的前端来源: " + config.allowedOrigins);
            logger.info("日志输出: " + logger.describeTarget());
            logger.info("API 根地址: " + apiBaseUrl(config.host, actualPort) + "（健康检查 /api/health）");
            logger.info("前端页面请由独立前端服务提供（默认 http://127.0.0.1:5173/）");
            logger.info("后端 API 服务已就绪，按 Ctrl+C 停止");

            try {
                stopLatch.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        } catch (BindException e) {
            String message = "端口 " + config.port + " 无法绑定（可能已被占用）: " + e.getMessage();
            logger.error("启动失败: " + message);
            System.err.println(message);
            if (pool != null) {
                pool.shutdownNow();
            }
            logger.close();
            System.exit(2);
        } catch (IOException | RuntimeException e) {
            logger.error("启动失败", e);
            System.err.println("启动失败: " + e.getMessage());
            if (pool != null) {
                pool.shutdownNow();
            }
            logger.close();
            System.exit(1);
        }
    }

    static Config parseArgs(String[] args) {
        Config config = new Config();
        if (args == null) {
            return config;
        }
        int i = 0;
        while (i < args.length) {
            String arg = args[i];
            if ("--help".equals(arg) || "-h".equals(arg)) {
                config.showHelp = true;
                i++;
                continue;
            }
            if ("--version".equals(arg) || "-V".equals(arg)) {
                config.showVersion = true;
                i++;
                continue;
            }
            String name = arg;
            String value = null;
            int equals = arg.indexOf('=');
            if (equals > 0) {
                name = arg.substring(0, equals);
                value = arg.substring(equals + 1);
            }
            if ("--port".equals(name) || "--host".equals(name) || "--log".equals(name)
                    || "--allow-origin".equals(name)) {
                if (value == null) {
                    if (i + 1 >= args.length) {
                        throw new IllegalArgumentException("选项 " + name + " 缺少参数值");
                    }
                    value = args[++i];
                }
                if (value.trim().isEmpty()) {
                    throw new IllegalArgumentException("选项 " + name + " 的参数值不能为空");
                }
                switch (name) {
                    case "--port":
                        config.port = parsePort(value.trim());
                        break;
                    case "--host":
                        config.host = value.trim();
                        break;
                    case "--log":
                        config.logFile = value.trim();
                        break;
                    case "--allow-origin":
                        if (!config.allowOriginSpecified) {
                            config.allowedOrigins.clear();
                            config.allowOriginSpecified = true;
                        }
                        for (String token : value.split(",")) {
                            String origin = normalizeOrigin(token);
                            if (origin.isEmpty()) {
                                throw new IllegalArgumentException("--allow-origin 含空来源项");
                            }
                            config.allowedOrigins.add(origin);
                        }
                        break;
                    default:
                        break;
                }
                i++;
            } else {
                throw new IllegalArgumentException("未知选项: " + arg);
            }
        }
        return config;
    }

    static String normalizeOrigin(String raw) {
        String value = raw == null ? "" : raw.trim();
        while (value.endsWith("/")) {
            value = value.substring(0, value.length() - 1);
        }
        value = value.toLowerCase(Locale.ROOT);
        if (value.isEmpty()) {
            return "";
        }
        if (!value.matches("^https?://[a-z0-9.\\-\\[\\]:]+$")) {
            throw new IllegalArgumentException("--allow-origin 必须是 http(s)://host[:port] 形式，且不支持通配符或路径: " + raw);
        }
        return value;
    }

    private static int parsePort(String value) {
        if (value.length() > 5) {
            throw new IllegalArgumentException("端口不合法: " + value);
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                throw new IllegalArgumentException("端口必须是 0–65535 之间的整数: " + value);
            }
        }
        int port = Integer.parseInt(value);
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("端口必须是 0–65535 之间的整数: " + value);
        }
        return port;
    }

    private static String apiBaseUrl(String host, int port) {
        String display = host;
        if ("0.0.0.0".equals(host) || "::".equals(host) || "0:0:0:0:0:0:0:0".equals(host)) {
            display = "127.0.0.1";
        }
        if (display.indexOf(':') >= 0 && !display.startsWith("[")) {
            display = "[" + display + "]";
        }
        return "http://" + display + ":" + port;
    }

    private static void printUsage() {
        System.out.println(AppInfo.NAME + " v" + AppInfo.VERSION + " — 后端 API 服务（Java 8，纯 API 模式）");
        System.out.println("用法: java -cp backend/build/classes com.githubvalidator.server.GitHubValidatorServer [选项]");
        System.out.println();
        System.out.println("选项:");
        System.out.println("  --host <地址>                     监听地址，默认 127.0.0.1（仅本机访问）");
        System.out.println("  --port <端口>                     监听端口，默认 8080；0 表示自动分配空闲端口");
        System.out.println("  --allow-origin <来源[,来源...]>   允许跨域访问的前端来源（可重复指定）；");
        System.out.println("                                    默认 http://127.0.0.1:5173,http://localhost:5173");
        System.out.println("  --log <文件>                      日志文件，默认 logs/backend.log");
        System.out.println("  --version, -V                     输出版本号后退出");
        System.out.println("  --help, -h                        输出本帮助后退出");
        System.out.println();
        System.out.println("说明: 本服务仅提供 /api/* JSON 接口，不托管前端页面；前端请通过 frontend/ 独立静态服务访问。");
    }
}

package com.githubvalidator.server;

import java.io.BufferedWriter;
import java.io.Closeable;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.regex.Pattern;

/**
 * 轻量同步日志器：按本地日期自动归档到 {@code logs/YYYY-MM-DD/backend.log}，同时输出到控制台。
 *
 * <p>路径约定（--log 传入“基础日志文件路径”，如 logs/backend.log）：
 * 实际写入 {@code <父目录>/<YYYY-MM-DD>/<文件名>}；若传入路径已位于 YYYY-MM-DD 目录下则原样使用；
 * 若传入目录（以 / 或 \\ 结尾或已存在目录）则使用其中的 backend.log。
 * 每次写入时检查本地日期，跨午夜自动切换到新日期目录并新建文件，无需重启服务。
 * 单个文件超过 5 MB 时在打开时轮转为 {@code .1} 备份。</p>
 *
 * <p>调用方只记录方法、路径、状态码、耗时与异常堆栈，禁止传入请求体、密钥或验证码。</p>
 */
public final class AppLogger implements Closeable {

    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS");
    private static final DateTimeFormatter DATE_DIR = DateTimeFormatter.ofPattern("yyyy-MM-dd");
    private static final Pattern DATED_DIR = Pattern.compile("^\\d{4}-\\d{2}-\\d{2}$");
    private static final long MAX_LOG_BYTES = 5L * 1024L * 1024L;
    private static final String DEFAULT_FILE_NAME = "backend.log";

    private final Path basePath;
    private final String baseFileName;
    private final boolean fixedPath;

    private PrintWriter fileWriter;
    private Path currentLogPath;
    private LocalDate currentDate;
    private boolean closed;

    private AppLogger(Path basePath, boolean fixedPath) {
        this.basePath = basePath;
        this.fixedPath = fixedPath;
        this.baseFileName = basePath == null ? "" : basePath.getFileName().toString();
    }

    /**
     * 打开日志器。若日志文件不可写，则降级为仅控制台输出，不阻断服务启动。
     *
     * @param logFile 基础日志文件路径（如 logs/backend.log）、目录或留空（仅控制台）
     */
    public static AppLogger open(String logFile) {
        if (logFile == null || logFile.trim().isEmpty()) {
            return new AppLogger(null, true);
        }
        try {
            String rawText = logFile.trim();
            Path raw = Paths.get(rawText).toAbsolutePath().normalize();
            if (rawText.endsWith("/") || rawText.endsWith("\\") || Files.isDirectory(raw)) {
                raw = raw.resolve(DEFAULT_FILE_NAME);
            }
            Path parent = raw.getParent();
            Path fileName = raw.getFileName();
            if (parent == null || fileName == null) {
                System.err.println("[github-validator-web] 日志路径无效: " + logFile + "，将仅输出到控制台");
                return new AppLogger(null, true);
            }
            boolean fixed = parent.getFileName() != null && DATED_DIR.matcher(parent.getFileName().toString()).matches();
            AppLogger logger = new AppLogger(raw, fixed);
            logger.openWriterFor(LocalDate.now());
            return logger;
        } catch (RuntimeException e) {
            System.err.println("[github-validator-web] 无法初始化日志文件 " + logFile + "，将仅输出到控制台: " + e.getMessage());
            return new AppLogger(null, true);
        }
    }

    /**
     * 当前正在使用（或将要使用）的日志文件绝对路径；仅控制台模式返回说明文本。
     */
    public String describeTarget() {
        if (basePath == null) {
            return "(仅控制台)";
        }
        if (currentLogPath != null) {
            return currentLogPath.toString();
        }
        return resolvePathForDate(LocalDate.now()).toString();
    }

    public void info(String message) {
        write("INFO ", message, null);
    }

    public void warn(String message) {
        write("WARN ", message, null);
    }

    public void error(String message) {
        write("ERROR", message, null);
    }

    public void error(String message, Throwable error) {
        write("ERROR", message, error);
    }

    private synchronized void write(String level, String message, Throwable error) {
        if (!closed && basePath != null && !fixedPath) {
            LocalDate today = LocalDate.now();
            if (currentDate == null || !today.equals(currentDate)) {
                openWriterFor(today);
            }
        }
        String line = LocalDateTime.now().format(TIMESTAMP) + " " + level + " " + message;
        System.out.println(line);
        if (fileWriter != null) {
            fileWriter.println(line);
            if (error != null) {
                error.printStackTrace(fileWriter);
            }
            fileWriter.flush();
        }
        if (error != null) {
            error.printStackTrace(System.err);
        }
    }

    /**
     * 打开指定日期对应的日志文件；调用前需持有当前对象锁或处于构造阶段。
     */
    private void openWriterFor(LocalDate date) {
        if (basePath == null || closed) {
            return;
        }
        closeWriter();
        Path target = resolvePathForDate(date);
        currentDate = date;
        currentLogPath = target;
        try {
            Path dir = target.getParent();
            if (dir != null) {
                Files.createDirectories(dir);
            }
            if (Files.exists(target) && Files.size(target) > MAX_LOG_BYTES) {
                Path rotated = target.resolveSibling(target.getFileName().toString() + ".1");
                Files.move(target, rotated, StandardCopyOption.REPLACE_EXISTING);
            }
            fileWriter = new PrintWriter(new BufferedWriter(new OutputStreamWriter(
                    new FileOutputStream(target.toFile(), true), StandardCharsets.UTF_8)), true);
        } catch (IOException | RuntimeException e) {
            fileWriter = null;
            System.err.println("[github-validator-web] 无法写入日志文件 " + target + "，将仅输出到控制台: " + e.getMessage());
        }
    }

    private Path resolvePathForDate(LocalDate date) {
        if (fixedPath) {
            return basePath;
        }
        return basePath.getParent().resolve(date.format(DATE_DIR)).resolve(baseFileName);
    }

    private void closeWriter() {
        if (fileWriter != null) {
            fileWriter.flush();
            fileWriter.close();
            fileWriter = null;
        }
    }

    @Override
    public synchronized void close() {
        closed = true;
        closeWriter();
    }
}

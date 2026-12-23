package com.githubvalidator.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Locale;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * RFC 4226 (HOTP) 与 RFC 6238 (TOTP) 的纯 Java 实现。
 *
 * <p>核心支持 SHA1 / SHA256 / SHA512 与 6–8 位验证码，便于使用 RFC 官方向量自测；
 * 对外 GitHub 接口固定使用 SHA1 / 6 位 / 30 秒。所有方法均为无状态、线程安全的静态方法。</p>
 */
public final class Totp {

    /** 支持的 HMAC 哈希算法。 */
    public enum Algorithm {
        SHA1("HmacSHA1"),
        SHA256("HmacSHA256"),
        SHA512("HmacSHA512");

        private final String macAlgorithm;

        Algorithm(String macAlgorithm) {
            this.macAlgorithm = macAlgorithm;
        }

        public String macAlgorithm() {
            return macAlgorithm;
        }

        /**
         * 解析算法名称，兼容 SHA-1 / sha1 / SHA_256 等写法。
         */
        public static Algorithm fromToken(String token) {
            if (token == null) {
                throw new IllegalArgumentException("algorithm is required");
            }
            String normalized = token.trim().toUpperCase(Locale.ROOT).replace("-", "").replace("_", "");
            for (Algorithm value : values()) {
                if (value.name().equals(normalized)) {
                    return value;
                }
            }
            throw new IllegalArgumentException("unsupported algorithm: " + token);
        }
    }

    /** 某一时刻的 TOTP 计算结果（含前后相邻时间窗）。 */
    public static final class Code {
        private final String code;
        private final String previousCode;
        private final String nextCode;
        private final long counter;
        private final long periodSeconds;
        private final long remainingSeconds;
        private final long evaluatedAt;

        Code(String code, String previousCode, String nextCode, long counter,
                long periodSeconds, long remainingSeconds, long evaluatedAt) {
            this.code = code;
            this.previousCode = previousCode;
            this.nextCode = nextCode;
            this.counter = counter;
            this.periodSeconds = periodSeconds;
            this.remainingSeconds = remainingSeconds;
            this.evaluatedAt = evaluatedAt;
        }

        public String getCode() {
            return code;
        }

        /** 当 counter 为 0 时没有前一个时间窗，返回 null。 */
        public String getPreviousCode() {
            return previousCode;
        }

        public String getNextCode() {
            return nextCode;
        }

        public long getCounter() {
            return counter;
        }

        public long getPeriodSeconds() {
            return periodSeconds;
        }

        public long getRemainingSeconds() {
            return remainingSeconds;
        }

        public long getEvaluatedAt() {
            return evaluatedAt;
        }
    }

    private Totp() {
    }

    /**
     * 计算给定时间戳所在的时间窗编号：floor(timestampMillis / 1000 / periodSeconds)。
     */
    public static long counterAt(long timestampMillis, long periodSeconds) {
        if (timestampMillis < 0) {
            throw new IllegalArgumentException("timestamp must not be negative");
        }
        if (periodSeconds < 1) {
            throw new IllegalArgumentException("period must be at least 1 second");
        }
        return (timestampMillis / 1000L) / periodSeconds;
    }

    /**
     * 当前时间窗剩余秒数，范围 [1, periodSeconds]。
     */
    public static long remainingSecondsAt(long timestampMillis, long periodSeconds) {
        if (timestampMillis < 0) {
            throw new IllegalArgumentException("timestamp must not be negative");
        }
        if (periodSeconds < 1) {
            throw new IllegalArgumentException("period must be at least 1 second");
        }
        long elapsed = (timestampMillis / 1000L) % periodSeconds;
        return periodSeconds - elapsed;
    }

    /**
     * HOTP：HMAC + 动态截断，返回左侧补零的十进制验证码。
     */
    public static String hotp(byte[] key, long counter, Algorithm algorithm, int digits) {
        if (key == null || key.length == 0) {
            throw new IllegalArgumentException("key must not be empty");
        }
        if (counter < 0) {
            throw new IllegalArgumentException("counter must not be negative");
        }
        if (algorithm == null) {
            throw new IllegalArgumentException("algorithm is required");
        }
        if (digits < 6 || digits > 8) {
            throw new IllegalArgumentException("digits must be between 6 and 8");
        }

        try {
            Mac mac = Mac.getInstance(algorithm.macAlgorithm());
            mac.init(new SecretKeySpec(key, algorithm.macAlgorithm()));
            byte[] hash = mac.doFinal(counterToBytes(counter));
            int offset = hash[hash.length - 1] & 0x0F;
            long binary = ((long) (hash[offset] & 0x7F) << 24)
                    | ((long) (hash[offset + 1] & 0xFF) << 16)
                    | ((long) (hash[offset + 2] & 0xFF) << 8)
                    | (long) (hash[offset + 3] & 0xFF);
            long modulus = 1L;
            for (int i = 0; i < digits; i++) {
                modulus *= 10L;
            }
            long value = binary % modulus;
            return String.format(Locale.ROOT, "%0" + digits + "d", value);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC algorithm unavailable: " + algorithm, e);
        }
    }

    /**
     * 计算指定时间窗编号的验证码。
     */
    public static String codeAt(byte[] key, long counter, Algorithm algorithm, int digits) {
        return hotp(key, counter, algorithm, digits);
    }

    /**
     * 生成某一时间戳对应的当前、前一个、下一个验证码。
     */
    public static Code generate(byte[] key, Algorithm algorithm, int digits, long periodSeconds, long timestampMillis) {
        long counter = counterAt(timestampMillis, periodSeconds);
        String code = codeAt(key, counter, algorithm, digits);
        String previous = counter > 0 ? codeAt(key, counter - 1, algorithm, digits) : null;
        String next = codeAt(key, counter + 1, algorithm, digits);
        long remaining = remainingSecondsAt(timestampMillis, periodSeconds);
        return new Code(code, previous, next, counter, periodSeconds, remaining, timestampMillis);
    }

    /**
     * 去除空白与连字符并校验格式；非法时返回 null。
     */
    public static String normalizeCode(String raw, int digits) {
        if (raw == null) {
            return null;
        }
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c >= '0' && c <= '9') {
                sb.append(c);
            } else if (!(Character.isWhitespace(c) || Character.isSpaceChar(c) || c == '-')) {
                return null;
            }
        }
        if (sb.length() != digits) {
            return null;
        }
        return sb.toString();
    }

    /**
     * 在 [current - window, current + window] 内校验验证码，返回首个匹配偏移量；不匹配返回 null。
     *
     * <p>遍历顺序为 0、-1、+1、-2、+2……；比较采用常量时间实现。调用方需先确保 code 已规范化。</p>
     */
    public static Integer verify(byte[] key, Algorithm algorithm, int digits, long periodSeconds,
            long timestampMillis, String code, int window) {
        if (window < 0) {
            throw new IllegalArgumentException("window must not be negative");
        }
        String normalized = normalizeCode(code, digits);
        if (normalized == null) {
            return null;
        }
        long currentCounter = counterAt(timestampMillis, periodSeconds);
        byte[] supplied = normalized.getBytes(StandardCharsets.US_ASCII);
        Integer[] offsets = verificationOrder(window);
        for (Integer offset : offsets) {
            long candidateCounter = currentCounter + offset.intValue();
            if (candidateCounter < 0) {
                continue;
            }
            String expectedCode = codeAt(key, candidateCounter, algorithm, digits);
            byte[] expected = expectedCode.getBytes(StandardCharsets.US_ASCII);
            if (MessageDigest.isEqual(expected, supplied)) {
                return offset;
            }
        }
        return null;
    }

    /**
     * 返回校验偏移顺序：0, -1, +1, -2, +2, ...
     */
    public static Integer[] verificationOrder(int window) {
        if (window < 0) {
            throw new IllegalArgumentException("window must not be negative");
        }
        Integer[] order = new Integer[window * 2 + 1];
        order[0] = Integer.valueOf(0);
        int index = 1;
        for (int distance = 1; distance <= window; distance++) {
            order[index++] = Integer.valueOf(-distance);
            order[index++] = Integer.valueOf(distance);
        }
        return order;
    }

    private static byte[] counterToBytes(long counter) {
        byte[] bytes = new byte[8];
        long value = counter;
        for (int i = 7; i >= 0; i--) {
            bytes[i] = (byte) (value & 0xFF);
            value >>>= 8;
        }
        return bytes;
    }
}

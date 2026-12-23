package com.githubvalidator.server;

import java.io.IOException;
import com.githubvalidator.core.Base32;
import com.githubvalidator.core.Totp;

/**
 * GitHub 2FA 专用 TOTP 服务：固定 SHA1 / 6 位 / 30 秒，默认容差 ±1 个时间窗，最大 ±2。
 */
public final class TotpService {

    public static final Totp.Algorithm GITHUB_ALGORITHM = Totp.Algorithm.SHA1;
    public static final int GITHUB_DIGITS = 6;
    public static final long GITHUB_PERIOD_SECONDS = 30L;
    public static final int DEFAULT_WINDOW = 1;
    public static final int MAX_WINDOW = 2;
    public static final long MAX_TIMESTAMP_MILLIS = 253402300799999L;

    private TotpService() {
    }

    /** 校验结果。 */
    public static final class VerifyOutcome {
        private final boolean valid;
        private final String reason;
        private final Integer matchedOffset;
        private final int window;
        private final long checkedAt;
        private final long remainingSeconds;

        VerifyOutcome(boolean valid, String reason, Integer matchedOffset, int window,
                long checkedAt, long remainingSeconds) {
            this.valid = valid;
            this.reason = reason;
            this.matchedOffset = matchedOffset;
            this.window = window;
            this.checkedAt = checkedAt;
            this.remainingSeconds = remainingSeconds;
        }

        public boolean isValid() {
            return valid;
        }

        public String getReason() {
            return reason;
        }

        public Integer getMatchedOffset() {
            return matchedOffset;
        }

        public int getWindow() {
            return window;
        }

        public long getCheckedAt() {
            return checkedAt;
        }

        public long getRemainingSeconds() {
            return remainingSeconds;
        }
    }

    /**
     * 规范化 Base32 密钥；失败抛出 400 INVALID_SECRET。
     */
    public static String normalizeSecret(String rawSecret) {
        try {
            return Base32.normalize(rawSecret);
        } catch (IllegalArgumentException e) {
            throw new ApiException(400, "INVALID_SECRET",
                    "密钥不是有效的 Base32 字符串（仅允许 A–Z、2–7，可包含空格、连字符与末尾 = 填充）");
        }
    }

    /**
     * 生成指定毫秒时间戳的当前、前一个、下一个 GitHub 验证码。
     */
    public static Totp.Code generate(String rawSecret, long timestampMillis) {
        if (timestampMillis < 0 || timestampMillis > MAX_TIMESTAMP_MILLIS) {
            throw new ApiException(400, "INVALID_TIMESTAMP",
                    "timestamp 必须是 0 到 253402300799999 之间的毫秒整数");
        }
        byte[] key = Base32.decode(normalizeSecret(rawSecret));
        return Totp.generate(key, GITHUB_ALGORITHM, GITHUB_DIGITS, GITHUB_PERIOD_SECONDS, timestampMillis);
    }

    /**
     * 以给定服务端时间校验 6 位验证码。
     */
    public static VerifyOutcome verify(String rawSecret, String rawCode, int window, long checkedAtMillis) {
        if (window < 0 || window > MAX_WINDOW) {
            throw new ApiException(400, "INVALID_WINDOW", "window 必须是 0–2 之间的整数");
        }
        byte[] key = Base32.decode(normalizeSecret(rawSecret));
        String code = Totp.normalizeCode(rawCode, GITHUB_DIGITS);
        if (code == null) {
            throw new ApiException(400, "INVALID_CODE", "验证码必须是 6 位数字");
        }
        Integer matched = Totp.verify(key, GITHUB_ALGORITHM, GITHUB_DIGITS, GITHUB_PERIOD_SECONDS,
                checkedAtMillis, code, window);
        boolean valid = matched != null;
        String reason;
        if (!valid) {
            reason = "CODE_MISMATCH";
        } else if (matched.intValue() == 0) {
            reason = "VALID_CURRENT";
        } else if (matched.intValue() < 0) {
            reason = "VALID_PREVIOUS";
        } else {
            reason = "VALID_NEXT";
        }
        long remaining = Totp.remainingSecondsAt(checkedAtMillis, GITHUB_PERIOD_SECONDS);
        return new VerifyOutcome(valid, reason, matched, window, checkedAtMillis, remaining);
    }
}

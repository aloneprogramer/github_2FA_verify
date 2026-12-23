package com.githubvalidator.core;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 解析 Key URI Format（otpauth://totp/...），并评估是否兼容 GitHub 2FA 参数。
 *
 * <p>仅接受 TOTP；百分号解码保留 '+' 字面量并严格校验 UTF-8。解析成功不代表参数兼容：
 * 非 SHA1 / 6 位 / 30 秒的链接会返回 {@code githubCompatible=false} 及对应告警。</p>
 */
public final class OtpauthParser {

    public static final int MAX_URI_LENGTH = 4096;
    public static final int MAX_NAME_CODE_POINTS = 80;

    private OtpauthParser() {
    }

    /** 解析失败异常，携带稳定错误码（INVALID_OTPAUTH / UNSUPPORTED_OTPAUTH_TYPE / INVALID_SECRET）。 */
    public static final class ParseException extends IllegalArgumentException {
        private static final long serialVersionUID = 1L;
        private final String code;

        public ParseException(String code, String message) {
            super(message);
            this.code = code;
        }

        public String getCode() {
            return code;
        }
    }

    /** 解析结果。 */
    public static final class Parsed {
        private final String name;
        private final String issuer;
        private final String account;
        private final String secret;
        private final Totp.Algorithm algorithm;
        private final int digits;
        private final int period;
        private final boolean githubCompatible;
        private final List<String> warnings;

        Parsed(String name, String issuer, String account, String secret, Totp.Algorithm algorithm,
                int digits, int period, boolean githubCompatible, List<String> warnings) {
            this.name = name;
            this.issuer = issuer;
            this.account = account;
            this.secret = secret;
            this.algorithm = algorithm;
            this.digits = digits;
            this.period = period;
            this.githubCompatible = githubCompatible;
            this.warnings = Collections.unmodifiableList(new ArrayList<String>(warnings));
        }

        public String getName() {
            return name;
        }

        public String getIssuer() {
            return issuer;
        }

        public String getAccount() {
            return account;
        }

        public String getSecret() {
            return secret;
        }

        public Totp.Algorithm getAlgorithm() {
            return algorithm;
        }

        public int getDigits() {
            return digits;
        }

        public int getPeriod() {
            return period;
        }

        public boolean isGithubCompatible() {
            return githubCompatible;
        }

        public List<String> getWarnings() {
            return warnings;
        }
    }

    /**
     * 解析 otpauth URI。
     *
     * @throws ParseException 链接格式错误、类型不支持或 secret 非法
     */
    public static Parsed parse(String uri) {
        if (uri == null || uri.trim().isEmpty()) {
            throw invalid("otpauth 链接不能为空");
        }
        String value = uri.trim();
        if (value.length() > MAX_URI_LENGTH) {
            throw invalid("otpauth 链接过长");
        }

        int schemeEnd = value.indexOf("://");
        if (schemeEnd <= 0) {
            throw invalid("不是有效的 otpauth 链接");
        }
        if (!value.substring(0, schemeEnd).equalsIgnoreCase("otpauth")) {
            throw invalid("仅支持 otpauth:// 开头的链接");
        }
        String rest = value.substring(schemeEnd + 3);

        int fragment = rest.indexOf('#');
        if (fragment >= 0) {
            rest = rest.substring(0, fragment);
        }

        String query = null;
        int question = rest.indexOf('?');
        if (question >= 0) {
            query = rest.substring(question + 1);
            rest = rest.substring(0, question);
        }

        int slash = rest.indexOf('/');
        String host = slash >= 0 ? rest.substring(0, slash) : rest;
        String rawLabel = slash >= 0 ? rest.substring(slash + 1) : "";

        if (host.equalsIgnoreCase("hotp")) {
            throw new ParseException("UNSUPPORTED_OTPAUTH_TYPE", "仅支持 TOTP（otpauth://totp/...），不支持 HOTP");
        }
        if (!host.equalsIgnoreCase("totp")) {
            throw invalid("不支持的 otpauth 类型，仅支持 totp");
        }

        Map<String, String> params = parseQuery(query);

        String label = normalizeSpace(decodeComponent(rawLabel));
        String issuerPrefix = "";
        String account = label;
        int colon = label.indexOf(':');
        if (colon >= 0) {
            issuerPrefix = normalizeSpace(label.substring(0, colon));
            account = normalizeSpace(label.substring(colon + 1));
        }

        String issuerParam = normalizeSpace(params.get("issuer"));
        String issuer = !issuerParam.isEmpty() ? issuerParam : (!issuerPrefix.isEmpty() ? issuerPrefix : "GitHub");
        if (issuer.equalsIgnoreCase("github")) {
            issuer = "GitHub";
        }
        issuer = limitCodePoints(issuer, MAX_NAME_CODE_POINTS);
        account = limitCodePoints(account, MAX_NAME_CODE_POINTS);

        String displayName;
        if (issuer.isEmpty() && account.isEmpty()) {
            displayName = "GitHub";
        } else if (issuer.isEmpty()) {
            displayName = account;
        } else if (account.isEmpty() || account.equalsIgnoreCase(issuer)) {
            displayName = issuer;
        } else {
            displayName = issuer + " · " + account;
        }
        displayName = limitCodePoints(displayName, MAX_NAME_CODE_POINTS);

        String rawSecret = params.get("secret");
        if (rawSecret == null || rawSecret.trim().isEmpty()) {
            throw new ParseException("INVALID_SECRET", "otpauth 链接缺少 secret 参数");
        }
        String secret;
        try {
            secret = Base32.normalize(rawSecret);
        } catch (IllegalArgumentException e) {
            throw new ParseException("INVALID_SECRET", "otpauth 链接中的 secret 不是有效的 Base32 密钥");
        }

        String algorithmParam = params.get("algorithm");
        Totp.Algorithm algorithm;
        if (algorithmParam == null || algorithmParam.trim().isEmpty()) {
            algorithm = Totp.Algorithm.SHA1;
        } else {
            if (algorithmParam.length() > 16) {
                throw invalid("不支持的哈希算法");
            }
            try {
                algorithm = Totp.Algorithm.fromToken(algorithmParam);
            } catch (IllegalArgumentException e) {
                throw invalid("不支持的哈希算法，仅支持 SHA1 / SHA256 / SHA512");
            }
        }

        int digits = parseBoundedInt(params.get("digits"), 6, 6, 8, "digits 必须是 6–8 之间的整数");
        int period = parseBoundedInt(params.get("period"), 30, 1, 300, "period 必须是 1–300 之间的整数秒");

        List<String> warnings = new ArrayList<String>();
        if (algorithm != Totp.Algorithm.SHA1) {
            warnings.add("算法为 " + algorithm.name() + "，GitHub 仅支持 SHA1");
        }
        if (digits != 6) {
            warnings.add("位数为 " + digits + " 位，GitHub 仅支持 6 位");
        }
        if (period != 30) {
            warnings.add("周期为 " + period + " 秒，GitHub 仅支持 30 秒");
        }
        boolean compatible = warnings.isEmpty();

        return new Parsed(displayName, issuer, account, secret, algorithm, digits, period, compatible, warnings);
    }

    private static ParseException invalid(String message) {
        return new ParseException("INVALID_OTPAUTH", message);
    }

    private static int parseBoundedInt(String raw, int defaultValue, int min, int max, String errorMessage) {
        if (raw == null || raw.trim().isEmpty()) {
            return defaultValue;
        }
        String token = raw.trim();
        if (token.length() > 4) {
            throw invalid(errorMessage);
        }
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c < '0' || c > '9') {
                throw invalid(errorMessage);
            }
        }
        int parsed;
        try {
            parsed = Integer.parseInt(token);
        } catch (NumberFormatException e) {
            throw invalid(errorMessage);
        }
        if (parsed < min || parsed > max) {
            throw invalid(errorMessage);
        }
        return parsed;
    }

    private static Map<String, String> parseQuery(String query) {
        Map<String, String> params = new LinkedHashMap<String, String>();
        if (query == null || query.isEmpty()) {
            return params;
        }
        String[] pairs = query.split("&", -1);
        for (String pair : pairs) {
            if (pair.isEmpty()) {
                continue;
            }
            int equals = pair.indexOf('=');
            String rawKey = equals >= 0 ? pair.substring(0, equals) : pair;
            String rawValue = equals >= 0 ? pair.substring(equals + 1) : "";
            String key = decodeComponent(rawKey).toLowerCase(Locale.ROOT);
            String value = decodeComponent(rawValue);
            if (!key.isEmpty() && !params.containsKey(key)) {
                params.put(key, value);
            }
        }
        return params;
    }

    private static String normalizeSpace(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder(value.length());
        boolean pendingSpace = false;
        for (int i = 0; i < value.length(); ) {
            int codePoint = value.codePointAt(i);
            i += Character.charCount(codePoint);
            boolean space = Character.isWhitespace(codePoint)
                    || Character.isSpaceChar(codePoint)
                    || codePoint < 0x20
                    || codePoint == 0x7F;
            if (space) {
                if (out.length() > 0) {
                    pendingSpace = true;
                }
            } else {
                if (pendingSpace) {
                    out.append(' ');
                    pendingSpace = false;
                }
                out.appendCodePoint(codePoint);
            }
        }
        return out.toString();
    }

    private static String limitCodePoints(String value, int maxCodePoints) {
        if (value == null) {
            return "";
        }
        int count = value.codePointCount(0, value.length());
        if (count <= maxCodePoints) {
            return value;
        }
        int end = value.offsetByCodePoints(0, maxCodePoints);
        return value.substring(0, end);
    }

    private static String decodeComponent(String raw) {
        try {
            return percentDecode(raw);
        } catch (IllegalArgumentException e) {
            throw invalid("链接包含无效的百分号编码");
        }
    }

    /**
     * 严格的 UTF-8 百分号解码： '+' 原样保留，拒绝残缺转义与非法 UTF-8 字节序列。
     */
    private static String percentDecode(String raw) {
        if (raw.indexOf('%') < 0) {
            return raw;
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(raw.length());
        for (int i = 0; i < raw.length(); ) {
            char c = raw.charAt(i);
            if (c == '%') {
                if (i + 2 >= raw.length()) {
                    throw new IllegalArgumentException("incomplete percent escape");
                }
                int hi = hexValue(raw.charAt(i + 1));
                int lo = hexValue(raw.charAt(i + 2));
                if (hi < 0 || lo < 0) {
                    throw new IllegalArgumentException("invalid percent escape");
                }
                bytes.write((hi << 4) | lo);
                i += 3;
            } else {
                int codePoint = raw.codePointAt(i);
                int charCount = Character.charCount(codePoint);
                byte[] encoded = new String(Character.toChars(codePoint)).getBytes(StandardCharsets.UTF_8);
                bytes.write(encoded, 0, encoded.length);
                i += charCount;
            }
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes.toByteArray()))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("invalid UTF-8 sequence");
        }
    }

    private static int hexValue(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }
}

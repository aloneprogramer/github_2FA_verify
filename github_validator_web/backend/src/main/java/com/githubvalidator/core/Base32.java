package com.githubvalidator.core;

import java.io.ByteArrayOutputStream;

/**
 * RFC 4648 Base32 编解码与规范化。
 *
 * <p>规范化规则：忽略空白与连字符、统一大写、剥离末尾的 '=' 填充，输出无填充的标准 Base32。
 * 解码仅用于 TOTP 密钥，最大输入 512 字符。</p>
 */
public final class Base32 {

    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final int[] DECODE = new int[128];
    private static final int MAX_INPUT_CHARS = 512;

    static {
        for (int i = 0; i < DECODE.length; i++) {
            DECODE[i] = -1;
        }
        for (int i = 0; i < ALPHABET.length(); i++) {
            DECODE[ALPHABET.charAt(i)] = i;
        }
    }

    private Base32() {
    }

    /**
     * 规范化并校验 Base32 密钥，返回无填充的大写形式。
     *
     * @param input 用户输入或 otpauth 参数中的 secret
     * @return 规范化的无填充 Base32 字符串
     * @throws IllegalArgumentException 当输入为空、包含非法字符或长度不合法时
     */
    public static String normalize(String input) {
        if (input == null) {
            throw new IllegalArgumentException("secret is required");
        }
        StringBuilder cleaned = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (Character.isWhitespace(c) || Character.isSpaceChar(c) || c == '-') {
                continue;
            }
            if (c >= 'a' && c <= 'z') {
                c = (char) (c - 32);
            }
            cleaned.append(c);
        }

        int end = cleaned.length();
        while (end > 0 && cleaned.charAt(end - 1) == '=') {
            end--;
        }
        String core = cleaned.substring(0, end);

        if (core.isEmpty()) {
            throw new IllegalArgumentException("secret is empty");
        }
        if (core.length() > MAX_INPUT_CHARS) {
            throw new IllegalArgumentException("secret is too long");
        }
        for (int i = 0; i < core.length(); i++) {
            char c = core.charAt(i);
            if (c == '=') {
                throw new IllegalArgumentException("padding is only allowed at the end");
            }
            if (c >= 128 || DECODE[c] < 0) {
                throw new IllegalArgumentException("invalid base32 character");
            }
        }

        int remainder = core.length() % 8;
        if (remainder == 1 || remainder == 3 || remainder == 6) {
            throw new IllegalArgumentException("invalid base32 length");
        }
        if (decodeCore(core).length == 0) {
            throw new IllegalArgumentException("secret is empty");
        }
        return core;
    }

    /**
     * 解码 Base32 密钥。输入会先按 {@link #normalize(String)} 规范化。
     */
    public static byte[] decode(String input) {
        return decodeCore(normalize(input));
    }

    /**
     * 标准 RFC 4648 Base32 编码（带 '=' 填充），主要供自测与调试使用。
     */
    public static String encode(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("data is required");
        }
        StringBuilder out = new StringBuilder((data.length * 8 + 4) / 5);
        int buffer = 0;
        int bitsLeft = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                bitsLeft -= 5;
                out.append(ALPHABET.charAt((buffer >> bitsLeft) & 0x1F));
            }
        }
        if (bitsLeft > 0) {
            out.append(ALPHABET.charAt((buffer << (5 - bitsLeft)) & 0x1F));
        }
        while (out.length() % 8 != 0) {
            out.append('=');
        }
        return out.toString();
    }

    private static byte[] decodeCore(String core) {
        ByteArrayOutputStream out = new ByteArrayOutputStream((core.length() * 5) / 8);
        int buffer = 0;
        int bitsLeft = 0;
        for (int i = 0; i < core.length(); i++) {
            int value = DECODE[core.charAt(i)];
            buffer = (buffer << 5) | value;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                bitsLeft -= 8;
                out.write((buffer >> bitsLeft) & 0xFF);
            }
        }
        return out.toByteArray();
    }
}

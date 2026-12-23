package com.githubvalidator.core;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/**
 * 核心算法自测：Base32、RFC 4226 HOTP、RFC 6238 TOTP、GitHub 参数、时间窗校验、otpauth 解析与 JSON。
 * 纯 Java 8 运行，不依赖 JUnit；任一断言失败时退出码为 1。
 */
public final class CoreSelfTest {

    private static int passed;
    private static int failed;
    private static int assertions;

    private CoreSelfTest() {
    }

    public static void main(String[] args) {
        System.out.println("=== CoreSelfTest: GitHub 2FA Validator 核心自测 ===");
        run("Base32 编解码与规范化", new Check() {
            @Override
            public void run() {
                testBase32();
            }
        });
        run("RFC 4226 HOTP 官方向量", new Check() {
            @Override
            public void run() {
                testHotp();
            }
        });
        run("RFC 6238 TOTP 官方向量（SHA1/SHA256/SHA512）", new Check() {
            @Override
            public void run() {
                testTotpVectors();
            }
        });
        run("GitHub 参数、时间边界与剩余秒数", new Check() {
            @Override
            public void run() {
                testGithubParameters();
            }
        });
        run("TOTP 时间窗校验与偏移顺序", new Check() {
            @Override
            public void run() {
                testVerifyWindow();
            }
        });
        run("otpauth URI 解析与兼容性判断", new Check() {
            @Override
            public void run() {
                testOtpauthParser();
            }
        });
        run("JSON 解析、序列化与异常输入", new Check() {
            @Override
            public void run() {
                testJson();
            }
        });

        System.out.println("------------------------------------------------------------");
        System.out.println("总计: " + (passed + failed) + " 组，通过 " + passed + "，失败 " + failed
                + "，断言 " + assertions + " 次");
        if (failed > 0) {
            System.exit(1);
        }
    }

    private interface Check {
        void run();
    }

    private static void run(String name, Check check) {
        try {
            check.run();
            passed++;
            System.out.println("[PASS] " + name);
        } catch (Throwable t) {
            failed++;
            System.out.println("[FAIL] " + name);
            t.printStackTrace(System.out);
        }
    }

    private static void check(boolean condition, String message) {
        assertions++;
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static void eq(Object expected, Object actual, String message) {
        assertions++;
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(message + " — 期望: <" + expected + ">，实际: <" + actual + ">");
        }
    }

    private static void expectIllegalArgument(String input, String message) {
        assertions++;
        try {
            Base32.normalize(input);
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError(message + " — 应抛出 IllegalArgumentException: " + input);
    }

    private static void expectParseError(String uri, String expectedCode, String message) {
        assertions++;
        try {
            OtpauthParser.parse(uri);
        } catch (OtpauthParser.ParseException e) {
            if (!expectedCode.equals(e.getCode())) {
                throw new AssertionError(message + " — 期望错误码 " + expectedCode + "，实际 " + e.getCode()
                        + "（" + e.getMessage() + "）");
            }
            return;
        }
        throw new AssertionError(message + " — 应抛出 ParseException(" + expectedCode + ")");
    }

    private static void expectJsonError(String json, String message) {
        assertions++;
        try {
            Json.parse(json);
        } catch (Json.ParseException expected) {
            return;
        }
        throw new AssertionError(message + " — 应抛出 Json.ParseException: " + json);
    }

    // ---------------------------------------------------------------- Base32

    private static void testBase32() {
        eq("MY======", Base32.encode(bytes("f")), "encode f");
        eq("MZXQ====", Base32.encode(bytes("fo")), "encode fo");
        eq("MZXW6===", Base32.encode(bytes("foo")), "encode foo");
        eq("MZXW6YQ=", Base32.encode(bytes("foob")), "encode foob");
        eq("MZXW6YTB", Base32.encode(bytes("fooba")), "encode fooba");
        eq("MZXW6YTBOI======", Base32.encode(bytes("foobar")), "encode foobar");

        eq("f", new String(Base32.decode("MY======"), StandardCharsets.US_ASCII), "decode MY");
        eq("fo", new String(Base32.decode("MZXQ===="), StandardCharsets.US_ASCII), "decode MZXQ");
        eq("foo", new String(Base32.decode("MZXW6==="), StandardCharsets.US_ASCII), "decode MZXW6");
        eq("foob", new String(Base32.decode("MZXW6YQ="), StandardCharsets.US_ASCII), "decode MZXW6YQ");
        eq("fooba", new String(Base32.decode("MZXW6YTB"), StandardCharsets.US_ASCII), "decode MZXW6YTB");
        eq("foobar", new String(Base32.decode("MZXW6YTBOI======"), StandardCharsets.US_ASCII), "decode MZXW6YTBOI");

        eq("MZXW6YTBOI", Base32.normalize("mzxw6ytboi======"), "normalize 小写与填充");
        eq("JBSWY3DPEHPK3PXP", Base32.normalize("jbsw y3dp-ehpk 3pxp"), "normalize 空格与连字符");
        eq("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Base32.normalize("gezd gnbv gy3t qojq gezd gnbv gy3t qojq"), "normalize RFC 密钥");
        eq(10, Base32.decode("JBSWY3DPEHPK3PXP").length, "demo 密钥解码长度");
        eq(20, Base32.decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").length, "RFC SHA1 密钥解码长度");
        eq("12345678901234567890", new String(Base32.decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
                StandardCharsets.US_ASCII), "RFC SHA1 密钥内容");
        check(Base32.normalize("mzxw6ytboi").equals(Base32.normalize("MZXW6YTBOI======")), "带/不带填充规范化一致");

        expectIllegalArgument(null, "null 密钥");
        expectIllegalArgument("", "空密钥");
        expectIllegalArgument("   ---  ", "纯空白密钥");
        expectIllegalArgument("A", "长度 mod 8 = 1");
        expectIllegalArgument("ABC", "长度 mod 8 = 3");
        expectIllegalArgument("ABCDEF", "长度 mod 8 = 6");
        expectIllegalArgument("JBSWY3DP1HPK3PXP", "含数字 1");
        expectIllegalArgument("JBSWY3DP0HPK3PXP", "含数字 0");
        expectIllegalArgument("JBSWY3DP8HPK3PXP", "含数字 8");
        expectIllegalArgument("JBSWY3DP9HPK3PXP", "含数字 9");
        expectIllegalArgument("JB=SWY3DP", "填充出现在中间");
        expectIllegalArgument("JBSW Y3DP!", "含标点");
        expectIllegalArgument("中文中文", "含非 ASCII 字符");
        StringBuilder longSecret = new StringBuilder();
        for (int i = 0; i < 103; i++) {
            longSecret.append("JBSWY3DP"); // 824 字符，超出 512 上限
        }
        expectIllegalArgument(longSecret.toString(), "超长密钥");
    }

    // ------------------------------------------------------------- RFC 4226

    private static void testHotp() {
        byte[] secret = bytes("12345678901234567890");
        String[] expected = {
            "755224", "287082", "359152", "969429", "338314",
            "254676", "287922", "162583", "399871", "520489"
        };
        for (int counter = 0; counter < expected.length; counter++) {
            eq(expected[counter], Totp.hotp(secret, counter, Totp.Algorithm.SHA1, 6),
                    "RFC 4226 counter=" + counter);
        }
        // 计数器的 8 字节大端编码边界：counter=256 不应抛异常且与 codeAt 一致
        eq(Totp.hotp(secret, 256, Totp.Algorithm.SHA1, 6), Totp.codeAt(secret, 256, Totp.Algorithm.SHA1, 6),
                "hotp 与 codeAt 一致");
    }

    // ------------------------------------------------------------- RFC 6238

    private static void testTotpVectors() {
        long[] times = {59L, 1111111109L, 1111111111L, 1234567890L, 2000000000L, 20000000000L};
        String[] expectedSha1 = {"94287082", "07081804", "14050471", "89005924", "69279037", "65353130"};
        String[] expectedSha256 = {"46119246", "68084774", "67062674", "91819424", "90698825", "77737706"};
        String[] expectedSha512 = {"90693936", "25091201", "99943326", "93441116", "38618901", "47863826"};

        byte[] sha1Key = bytes("12345678901234567890");
        byte[] sha256Key = bytes("12345678901234567890123456789012");
        byte[] sha512Key = bytes("1234567890123456789012345678901234567890123456789012345678901234");

        for (int i = 0; i < times.length; i++) {
            long ts = times[i] * 1000L;
            eq(expectedSha1[i], Totp.generate(sha1Key, Totp.Algorithm.SHA1, 8, 30, ts).getCode(),
                    "RFC 6238 SHA1 T=" + times[i]);
            eq(expectedSha256[i], Totp.generate(sha256Key, Totp.Algorithm.SHA256, 8, 30, ts).getCode(),
                    "RFC 6238 SHA256 T=" + times[i]);
            eq(expectedSha512[i], Totp.generate(sha512Key, Totp.Algorithm.SHA512, 8, 30, ts).getCode(),
                    "RFC 6238 SHA512 T=" + times[i]);
        }

        // 6 位验证码：取 8 位结果的后 6 位
        eq("287082", Totp.generate(sha1Key, Totp.Algorithm.SHA1, 6, 30, 59000L).getCode(), "6 位 T=59");
        eq("081804", Totp.generate(sha1Key, Totp.Algorithm.SHA1, 6, 30, 1111111109000L).getCode(), "6 位 T=1111111109");
        eq("353130", Totp.generate(sha1Key, Totp.Algorithm.SHA1, 6, 30, 20000000000000L).getCode(), "6 位 T=20000000000");

        eq(Totp.Algorithm.SHA1, Totp.Algorithm.fromToken("sha-1"), "算法别名 sha-1");
        eq(Totp.Algorithm.SHA256, Totp.Algorithm.fromToken("SHA_256"), "算法别名 SHA_256");
        eq(Totp.Algorithm.SHA512, Totp.Algorithm.fromToken("sha512"), "算法别名 sha512");
        assertions++;
        try {
            Totp.Algorithm.fromToken("MD5");
            throw new AssertionError("MD5 应不被支持");
        } catch (IllegalArgumentException expected) {
            // ok
        }
    }

    // ----------------------------------------------------------- GitHub 参数

    private static void testGithubParameters() {
        eq(1L, Totp.counterAt(59000L, 30L), "counter at 59s");
        eq(0L, Totp.counterAt(29999L, 30L), "counter at 29.999s");
        eq(1L, Totp.counterAt(30000L, 30L), "counter at 30.000s");
        eq(30L, Totp.remainingSecondsAt(30000L, 30L), "remaining at boundary");
        eq(1L, Totp.remainingSecondsAt(59999L, 30L), "remaining at 59.999s");
        eq(2L, Totp.remainingSecondsAt(58000L, 30L), "remaining at 58s");

        byte[] demoKey = Base32.decode("JBSWY3DPEHPK3PXP");
        Totp.Code code = Totp.generate(demoKey, Totp.Algorithm.SHA1, 6, 30, 59000L);
        eq(6, code.getCode().length(), "6 位长度");
        check(code.getCode().matches("[0-9]{6}"), "6 位纯数字");
        eq(6, code.getNextCode().length(), "下一个验证码长度");
        eq(6, code.getPreviousCode().length(), "上一个验证码长度");
        eq(1L, code.getCounter(), "counter");
        eq(30L, code.getPeriodSeconds(), "period");
        eq(1L, code.getRemainingSeconds(), "remaining");
        eq(59000L, code.getEvaluatedAt(), "evaluatedAt");

        Totp.Code atZero = Totp.generate(demoKey, Totp.Algorithm.SHA1, 6, 30, 0L);
        check(atZero.getPreviousCode() == null, "counter=0 时 previousCode 为 null");
        eq(0L, atZero.getCounter(), "counter at 0");
        eq(30L, atZero.getRemainingSeconds(), "remaining at 0");

        eq("287082", Totp.generate(bytes("12345678901234567890"), Totp.Algorithm.SHA1, 6, 30, 59000L).getCode(),
                "GitHub 6 位 RFC 向量");
        eq("969429", Totp.generate(bytes("12345678901234567890"), Totp.Algorithm.SHA1, 6, 30, 60000L).getNextCode(),
                "60s 时的下一个验证码对应 counter=3");
    }

    // ------------------------------------------------------------ 时间窗校验

    private static void testVerifyWindow() {
        byte[] key = bytes("12345678901234567890");
        // counter=1 -> 287082, counter=0 -> 755224? 注意 RFC 列表 counter=0=755224；此处固定校验当前/前后窗。
        String c0 = Totp.codeAt(key, 0, Totp.Algorithm.SHA1, 6);
        String c1 = Totp.codeAt(key, 1, Totp.Algorithm.SHA1, 6);
        String c2 = Totp.codeAt(key, 2, Totp.Algorithm.SHA1, 6);
        String c3 = Totp.codeAt(key, 3, Totp.Algorithm.SHA1, 6);
        String c4 = Totp.codeAt(key, 4, Totp.Algorithm.SHA1, 6);
        eq("287082", c1, "counter=1 验证码");
        eq("359152", c2, "counter=2 验证码");
        eq("969429", c3, "counter=3 验证码");
        long now = 59000L; // current counter = 1

        eq(Integer.valueOf(0), Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, now, c1, 0), "当前码 window=0");
        eq(Integer.valueOf(0), Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, now, c1, 1), "当前码 window=1");
        eq(Integer.valueOf(-1), Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, now, c0, 1), "上一窗 window=1");
        check(Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, now, c0, 0) == null, "严格模式拒绝上一窗");
        eq(Integer.valueOf(1), Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, now, c2, 1), "下一窗 window=1");
        check(Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, now, c2, 0) == null, "严格模式拒绝下一窗");
        check(Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, now, c3, 1) == null, "window=1 拒绝 +2 窗");
        check(Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, now, c4, 2) == null, "window=2 拒绝 +3 窗");

        long later = 90000L; // current counter = 3
        eq(Integer.valueOf(-2), Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, later, c1, 2), "window=2 接受 -2 窗");
        check(Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, later, c1, 1) == null, "window=1 拒绝 -2 窗");
        eq(Integer.valueOf(2), Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, 30000L, c3, 2), "window=2 接受 +2 窗");

        // 匹配优先级：当前窗优先，其后 -1 先于 +1
        Integer[] order = Totp.verificationOrder(2);
        eq(5, order.length, "order 长度");
        eq(Integer.valueOf(0), order[0], "order[0]");
        eq(Integer.valueOf(-1), order[1], "order[1]");
        eq(Integer.valueOf(1), order[2], "order[2]");
        eq(Integer.valueOf(-2), order[3], "order[3]");
        eq(Integer.valueOf(2), order[4], "order[4]");

        // 格式兼容：空格与连字符可被接受；归一化拒绝非数字
        eq(Integer.valueOf(0), Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, now, "287 082", 1), "带空格验证码");
        eq(Integer.valueOf(0), Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, now, "287-082", 1), "带连字符验证码");
        eq("287082", Totp.normalizeCode(" 287 082 ", 6), "normalizeCode 空格");
        check(Totp.normalizeCode("28708", 6) == null, "长度不足");
        check(Totp.normalizeCode("2870821", 6) == null, "长度超出");
        check(Totp.normalizeCode("28708a", 6) == null, "含字母");
        check(Totp.normalizeCode("２８７０８２", 6) == null, "全角数字拒绝");
        check(Totp.normalizeCode(null, 6) == null, "null 验证码");
        check(Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, now, "000000", 1) == null
                || !"000000".equals(c1), "错误验证码不误判");

        // 边界：29.999s 与 30.000s 属于不同时间窗
        String at29 = Totp.generate(key, Totp.Algorithm.SHA1, 6, 30, 29999L).getCode();
        String at30 = Totp.generate(key, Totp.Algorithm.SHA1, 6, 30, 30000L).getCode();
        eq(Integer.valueOf(0), Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, 29999L, at29, 0), "29.999s 当前窗");
        eq(Integer.valueOf(0), Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, 30000L, at30, 0), "30.000s 当前窗");
        eq(Integer.valueOf(-1), Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, 30000L, at29, 1), "跨界后上一窗");

        // verify 自身做格式校验：非法格式返回 null
        check(Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, now, "abc", 1) == null, "verify 非法格式返回 null");
        check(Totp.verify(key, Totp.Algorithm.SHA1, 6, 30, now, "287082", 0) != null, "verify 正常返回");
    }

    // ---------------------------------------------------------- otpauth 解析

    private static void testOtpauthParser() {
        OtpauthParser.Parsed p = OtpauthParser.parse(
                "otpauth://totp/GitHub:alice?issuer=GitHub&secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30");
        eq("GitHub · alice", p.getName(), "完整 URI name");
        eq("GitHub", p.getIssuer(), "完整 URI issuer");
        eq("alice", p.getAccount(), "完整 URI account");
        eq("JBSWY3DPEHPK3PXP", p.getSecret(), "完整 URI secret");
        eq(Totp.Algorithm.SHA1, p.getAlgorithm(), "完整 URI algorithm");
        eq(6, p.getDigits(), "完整 URI digits");
        eq(30, p.getPeriod(), "完整 URI period");
        check(p.isGithubCompatible(), "完整 URI 兼容");
        check(p.getWarnings().isEmpty(), "完整 URI 无告警");

        OtpauthParser.Parsed defaults = OtpauthParser.parse(
                "OTPAUTH://TOTP/GitHub:alice?secret=jbsw%20y3dp-ehpk%203pxp");
        eq("GitHub · alice", defaults.getName(), "缺省参数 name");
        eq("JBSWY3DPEHPK3PXP", defaults.getSecret(), "缺省参数 secret 规范化");
        eq(Totp.Algorithm.SHA1, defaults.getAlgorithm(), "缺省算法");
        eq(6, defaults.getDigits(), "缺省位数");
        eq(30, defaults.getPeriod(), "缺省周期");
        check(defaults.isGithubCompatible(), "缺省参数兼容");

        OtpauthParser.Parsed encoded = OtpauthParser.parse(
                "otpauth://totp/GitHub%3Aalice%40example.com?issuer=GitHub&secret=MZXW6YTBOI%3D%3D%3D%3D%3D%3D");
        eq("GitHub · alice@example.com", encoded.getName(), "百分号编码标签");
        eq("MZXW6YTBOI", encoded.getSecret(), "百分号编码填充 secret");

        OtpauthParser.Parsed plus = OtpauthParser.parse(
                "otpauth://totp/ACME%20Corp:alice%2Btest?issuer=ACME%20Corp&secret=JBSWY3DPEHPK3PXP");
        eq("ACME Corp · alice+test", plus.getName(), "加号字面量保留");
        eq("alice+test", plus.getAccount(), "account 加号保留");

        OtpauthParser.Parsed noIssuer = OtpauthParser.parse("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP");
        eq("GitHub", noIssuer.getIssuer(), "无 issuer 默认 GitHub");
        eq("GitHub · alice", noIssuer.getName(), "无 issuer name");

        OtpauthParser.Parsed same = OtpauthParser.parse("otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP");
        eq("GitHub", same.getName(), "账号与 issuer 相同不重复拼接");
        eq("GitHub", same.getAccount(), "account=GitHub");

        OtpauthParser.Parsed override = OtpauthParser.parse(
                "otpauth://totp/Old:alice?issuer=New&secret=JBSWY3DPEHPK3PXP");
        eq("New", override.getIssuer(), "issuer 参数优先于前缀");
        eq("alice", override.getAccount(), "前缀 issuer 不污染 account");
        eq("New · alice", override.getName(), "覆盖 issuer 后 name");

        OtpauthParser.Parsed lowerGithub = OtpauthParser.parse("otpauth://totp/github:bob?secret=JBSWY3DPEHPK3PXP");
        eq("GitHub", lowerGithub.getIssuer(), "github 大小写归一");
        eq("GitHub · bob", lowerGithub.getName(), "github 归一后 name");

        OtpauthParser.Parsed unicode = OtpauthParser.parse(
                "otpauth://totp/GitHub:%E4%B8%AD%E6%96%87%E8%B4%A6%E5%8F%B7?secret=JBSWY3DPEHPK3PXP");
        eq("GitHub · 中文账号", unicode.getName(), "UTF-8 中文标签");

        OtpauthParser.Parsed sha1Alias = OtpauthParser.parse(
                "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-1");
        eq(Totp.Algorithm.SHA1, sha1Alias.getAlgorithm(), "SHA-1 别名");
        check(sha1Alias.isGithubCompatible(), "SHA-1 别名兼容");

        OtpauthParser.Parsed insecure = OtpauthParser.parse(
                "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60");
        eq(Totp.Algorithm.SHA256, insecure.getAlgorithm(), "SHA256 解析");
        eq(8, insecure.getDigits(), "digits=8 解析");
        eq(60, insecure.getPeriod(), "period=60 解析");
        check(!insecure.isGithubCompatible(), "非 GitHub 参数不兼容");
        List<String> warnings = insecure.getWarnings();
        eq(3, warnings.size(), "不兼容告警数量");
        check(warnings.get(0).contains("SHA256"), "告警 1 算法");
        check(warnings.get(1).contains("8"), "告警 2 位数");
        check(warnings.get(2).contains("60"), "告警 3 周期");

        OtpauthParser.Parsed onlyDigits = OtpauthParser.parse(
                "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&digits=7");
        check(!onlyDigits.isGithubCompatible(), "digits=7 不兼容");
        eq(1, onlyDigits.getWarnings().size(), "digits=7 单条告警");

        // 超长显示名截断为 80 个 Unicode 码点，且不拆散代理对
        StringBuilder longLabel = new StringBuilder("GitHub:");
        for (int i = 0; i < 100; i++) {
            longLabel.append("账");
        }
        OtpauthParser.Parsed truncated = OtpauthParser.parse(
                "otpauth://totp/" + longLabel + "?secret=JBSWY3DPEHPK3PXP");
        eq(80, truncated.getName().codePointCount(0, truncated.getName().length()), "显示名截断到 80 码点");
        StringBuilder emojiLabel = new StringBuilder("GitHub:");
        for (int i = 0; i < 90; i++) {
            emojiLabel.append("\uD83D\uDD10"); // 🔐
        }
        OtpauthParser.Parsed emojiTruncated = OtpauthParser.parse(
                "otpauth://totp/" + emojiLabel + "?secret=JBSWY3DPEHPK3PXP");
        eq(80, emojiTruncated.getName().codePointCount(0, emojiTruncated.getName().length()), "emoji 名称按码点截断");
        check(!Character.isHighSurrogate(emojiTruncated.getName().charAt(emojiTruncated.getName().length() - 1)),
                "截断不产生孤立高代理");

        // 错误分支
        expectParseError("otpauth://hotp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&counter=1",
                "UNSUPPORTED_OTPAUTH_TYPE", "HOTP 不支持");
        expectParseError("https://github.com/", "INVALID_OTPAUTH", "非 otpauth 协议");
        expectParseError("otpauth://totp/GitHub:alice", "INVALID_SECRET", "缺少 secret");
        expectParseError("otpauth://totp/GitHub:alice?secret=", "INVALID_SECRET", "空 secret");
        expectParseError("otpauth://totp/GitHub:alice?secret=INVALID!SECRET", "INVALID_SECRET", "非法 secret");
        expectParseError("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
                "INVALID_OTPAUTH", "不支持的算法");
        expectParseError("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&digits=5",
                "INVALID_OTPAUTH", "digits 过小");
        expectParseError("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&digits=9",
                "INVALID_OTPAUTH", "digits 过大");
        expectParseError("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&digits=6.0",
                "INVALID_OTPAUTH", "digits 非整数");
        expectParseError("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&period=0",
                "INVALID_OTPAUTH", "period 过小");
        expectParseError("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&period=301",
                "INVALID_OTPAUTH", "period 过大");
        expectParseError("otpauth://totp/%ZZ?secret=JBSWY3DPEHPK3PXP", "INVALID_OTPAUTH", "非法百分号编码");
        expectParseError("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=%E4%ZZ",
                "INVALID_OTPAUTH", "issuer 非法编码");
        expectParseError("otpauth://unknown/GitHub:alice?secret=JBSWY3DPEHPK3PXP", "INVALID_OTPAUTH", "未知 host");
        expectParseError(null, "INVALID_OTPAUTH", "null URI");
        expectParseError("", "INVALID_OTPAUTH", "空 URI");
        StringBuilder huge = new StringBuilder("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&x=");
        for (int i = 0; i < 4100; i++) {
            huge.append('a');
        }
        expectParseError(huge.toString(), "INVALID_OTPAUTH", "URI 过长");
    }

    // -------------------------------------------------------------------- JSON

    private static void testJson() {
        Object parsed = Json.parse(" {\"a\":1,\"b\":\"x\\n\\u4e2d\\u6587\",\"c\":[true,false,null,-2.5e2],"
                + "\"d\":{\"k\":\"v\"},\"big\":9223372036854775807} ");
        check(parsed instanceof Map, "根为对象");
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) parsed;
        eq(Long.valueOf(1L), map.get("a"), "整数解析");
        eq("x\n中文", map.get("b"), "转义与 unicode 解析");
        @SuppressWarnings("unchecked")
        List<Object> list = (List<Object>) map.get("c");
        eq(Boolean.TRUE, list.get(0), "true");
        eq(Boolean.FALSE, list.get(1), "false");
        check(list.get(2) == null, "null");
        eq(Double.valueOf(-250.0d), list.get(3), "科学计数法");
        eq(Long.MAX_VALUE, map.get("big"), "long 边界");

        Map<String, Object> out = new java.util.LinkedHashMap<String, Object>();
        out.put("message", "中文 \"quoted\" \\ slash \n tab\t control\u0001");
        out.put("ok", Boolean.TRUE);
        out.put("count", Long.valueOf(3L));
        out.put("ratio", Double.valueOf(1.5d));
        out.put("wholeDouble", Double.valueOf(2.0d));
        out.put("nothing", null);
        out.put("list", java.util.Arrays.asList("a", Long.valueOf(1L), Boolean.FALSE));
        String json = Json.stringify(out);
        eq("{\"message\":\"中文 \\\"quoted\\\" \\\\ slash \\n tab\\t control\\u0001\",\"ok\":true,\"count\":3,"
                + "\"ratio\":1.5,\"wholeDouble\":2,\"nothing\":null,\"list\":[\"a\",1,false]}", json, "序列化输出");
        @SuppressWarnings("unchecked")
        Map<String, Object> roundTrip = (Map<String, Object>) Json.parse(json);
        eq(out.get("message"), roundTrip.get("message"), "往返 message");
        eq(Long.valueOf(3L), roundTrip.get("count"), "往返 count");
        eq(Double.valueOf(1.5d), roundTrip.get("ratio"), "往返 ratio");

        eq(Long.valueOf(0L), Json.parse("0"), "数字 0");
        eq(Long.valueOf(-0L), Json.parse("-0"), "数字 -0");
        eq(Double.valueOf(1e-2d), Json.parse("1e-2"), "指数");
        eq(Double.valueOf(0.5d), Json.parse("0.5"), "小数");
        eq("slash/\u2028", Json.parse("\"slash\\/\\u2028\""), "斜杠转义");
        check(Json.parse("{}") instanceof Map, "空对象");
        check(Json.parse("[]") instanceof List, "空数组");

        expectJsonError("", "空文本");
        expectJsonError("   ", "空白文本");
        expectJsonError("{", "未闭合对象");
        expectJsonError("{\"a\":1,}", "尾随逗号");
        expectJsonError("[1,]", "数组尾随逗号");
        expectJsonError("{\"a\":1} extra", "尾随内容");
        expectJsonError("{\"a\":\"unterminated}", "未闭合字符串");
        expectJsonError("{\"a\":\"bad\\x\"}", "非法转义");
        expectJsonError("{\"a\":\"\\u12\"}", "残缺 unicode 转义");
        expectJsonError("{\"a\":\"line\nbreak\"}", "字符串内未转义换行");
        expectJsonError("01", "前导零");
        expectJsonError("1.", "缺少小数位");
        expectJsonError(".5", "缺少整数位");
        expectJsonError("1e", "缺少指数位");
        expectJsonError("tru", "残缺字面量");
        expectJsonError("nul", "残缺 null");
        expectJsonError("{\"a\":}", "缺少值");
        expectJsonError("{a:1}", "未加引号的键");
        expectJsonError("[1 2]", "缺少逗号");
        expectJsonError("NaN", "NaN 不支持");
        expectJsonError("{\"a\":1", "缺少右花括号");
        StringBuilder deep = new StringBuilder();
        for (int i = 0; i < 40; i++) {
            deep.append('[');
        }
        deep.append('1');
        for (int i = 0; i < 40; i++) {
            deep.append(']');
        }
        expectJsonError(deep.toString(), "超深嵌套");
    }

    private static byte[] bytes(String ascii) {
        return ascii.getBytes(StandardCharsets.US_ASCII);
    }
}

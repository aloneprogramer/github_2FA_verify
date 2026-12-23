package com.githubvalidator.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 极简、无依赖的 JSON 解析与序列化。
 *
 * <p>解析支持对象、数组、字符串、数字、布尔与 null，最大嵌套深度 32；整数值解析为 Long，
 * 其余数字解析为 Double。序列化支持 Map、List、String、Number、Boolean 与 null。</p>
 */
public final class Json {

    private static final int MAX_DEPTH = 32;

    private Json() {
    }

    /** JSON 解析异常。 */
    public static final class ParseException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public ParseException(String message) {
            super(message);
        }
    }

    /**
     * 解析 JSON 文本。空文本或尾部存在多余内容均视为错误。
     */
    public static Object parse(String text) {
        if (text == null) {
            throw new ParseException("JSON text is null");
        }
        Parser parser = new Parser(text);
        parser.skipWhitespace();
        if (parser.atEnd()) {
            throw new ParseException("JSON text is empty");
        }
        Object value = parser.readValue(0);
        parser.skipWhitespace();
        if (!parser.atEnd()) {
            throw new ParseException("Unexpected trailing content at position " + parser.position());
        }
        return value;
    }

    /**
     * 将 Map / List / 基本类型序列化为紧凑 JSON 字符串（非 ASCII 字符按 UTF-8 原样输出）。
     */
    public static String stringify(Object value) {
        StringBuilder out = new StringBuilder(64);
        writeValue(out, value, 0);
        return out.toString();
    }

    private static void writeValue(StringBuilder out, Object value, int depth) {
        if (depth > MAX_DEPTH) {
            throw new IllegalArgumentException("JSON nesting is too deep");
        }
        if (value == null) {
            out.append("null");
        } else if (value instanceof String) {
            writeString(out, (String) value);
        } else if (value instanceof Boolean) {
            out.append(((Boolean) value).booleanValue() ? "true" : "false");
        } else if (value instanceof Number) {
            writeNumber(out, (Number) value);
        } else if (value instanceof Map) {
            writeObject(out, (Map<?, ?>) value, depth);
        } else if (value instanceof Iterable) {
            writeArray(out, (Iterable<?>) value, depth);
        } else if (value instanceof Object[]) {
            out.append('[');
            Object[] array = (Object[]) value;
            for (int i = 0; i < array.length; i++) {
                if (i > 0) {
                    out.append(',');
                }
                writeValue(out, array[i], depth + 1);
            }
            out.append(']');
        } else {
            throw new IllegalArgumentException("Unsupported JSON value type: " + value.getClass().getName());
        }
    }

    private static void writeObject(StringBuilder out, Map<?, ?> map, int depth) {
        out.append('{');
        boolean first = true;
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            if (!first) {
                out.append(',');
            }
            first = false;
            writeString(out, String.valueOf(entry.getKey()));
            out.append(':');
            writeValue(out, entry.getValue(), depth + 1);
        }
        out.append('}');
    }

    private static void writeArray(StringBuilder out, Iterable<?> values, int depth) {
        out.append('[');
        boolean first = true;
        for (Object item : values) {
            if (!first) {
                out.append(',');
            }
            first = false;
            writeValue(out, item, depth + 1);
        }
        out.append(']');
    }

    private static void writeNumber(StringBuilder out, Number number) {
        if (number instanceof Double || number instanceof Float) {
            double d = number.doubleValue();
            if (Double.isNaN(d) || Double.isInfinite(d)) {
                throw new IllegalArgumentException("JSON does not support NaN or Infinity");
            }
            if (d == Math.rint(d) && Math.abs(d) < 1e15) {
                out.append(Long.toString((long) d));
            } else {
                out.append(Double.toString(d));
            }
        } else {
            out.append(number.toString());
        }
    }

    private static void writeString(StringBuilder out, String value) {
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"':
                    out.append("\\\"");
                    break;
                case '\\':
                    out.append("\\\\");
                    break;
                case '\b':
                    out.append("\\b");
                    break;
                case '\f':
                    out.append("\\f");
                    break;
                case '\n':
                    out.append("\\n");
                    break;
                case '\r':
                    out.append("\\r");
                    break;
                case '\t':
                    out.append("\\t");
                    break;
                default:
                    if (c < 0x20 || c == 0x2028 || c == 0x2029) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
            }
        }
        out.append('"');
    }

    private static final class Parser {
        private final String text;
        private int index;

        Parser(String text) {
            this.text = text;
        }

        int position() {
            return index;
        }

        boolean atEnd() {
            return index >= text.length();
        }

        void skipWhitespace() {
            while (index < text.length()) {
                char c = text.charAt(index);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    index++;
                } else {
                    break;
                }
            }
        }

        Object readValue(int depth) {
            if (depth > MAX_DEPTH) {
                throw new ParseException("JSON nesting exceeds " + MAX_DEPTH + " levels");
            }
            skipWhitespace();
            if (atEnd()) {
                throw new ParseException("Unexpected end of JSON at position " + index);
            }
            char c = text.charAt(index);
            switch (c) {
                case '{':
                    return readObject(depth);
                case '[':
                    return readArray(depth);
                case '"':
                    return readString();
                case 't':
                    expectLiteral("true");
                    return Boolean.TRUE;
                case 'f':
                    expectLiteral("false");
                    return Boolean.FALSE;
                case 'n':
                    expectLiteral("null");
                    return null;
                default:
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        return readNumber();
                    }
                    throw new ParseException("Unexpected character '" + c + "' at position " + index);
            }
        }

        private Map<String, Object> readObject(int depth) {
            Map<String, Object> map = new LinkedHashMap<String, Object>();
            index++; // {
            skipWhitespace();
            if (!atEnd() && text.charAt(index) == '}') {
                index++;
                return map;
            }
            while (true) {
                skipWhitespace();
                if (atEnd() || text.charAt(index) != '"') {
                    throw new ParseException("Expected object key at position " + index);
                }
                String key = readString();
                skipWhitespace();
                if (atEnd() || text.charAt(index) != ':') {
                    throw new ParseException("Expected ':' at position " + index);
                }
                index++;
                Object value = readValue(depth + 1);
                map.put(key, value);
                skipWhitespace();
                if (atEnd()) {
                    throw new ParseException("Unterminated object");
                }
                char c = text.charAt(index);
                if (c == ',') {
                    index++;
                } else if (c == '}') {
                    index++;
                    return map;
                } else {
                    throw new ParseException("Expected ',' or '}' at position " + index);
                }
            }
        }

        private List<Object> readArray(int depth) {
            List<Object> list = new ArrayList<Object>();
            index++; // [
            skipWhitespace();
            if (!atEnd() && text.charAt(index) == ']') {
                index++;
                return list;
            }
            while (true) {
                list.add(readValue(depth + 1));
                skipWhitespace();
                if (atEnd()) {
                    throw new ParseException("Unterminated array");
                }
                char c = text.charAt(index);
                if (c == ',') {
                    index++;
                } else if (c == ']') {
                    index++;
                    return list;
                } else {
                    throw new ParseException("Expected ',' or ']' at position " + index);
                }
            }
        }

        private String readString() {
            StringBuilder out = new StringBuilder();
            index++; // opening quote
            while (index < text.length()) {
                char c = text.charAt(index++);
                if (c == '"') {
                    return out.toString();
                }
                if (c == '\\') {
                    if (index >= text.length()) {
                        throw new ParseException("Unterminated escape sequence");
                    }
                    char esc = text.charAt(index++);
                    switch (esc) {
                        case '"':
                            out.append('"');
                            break;
                        case '\\':
                            out.append('\\');
                            break;
                        case '/':
                            out.append('/');
                            break;
                        case 'b':
                            out.append('\b');
                            break;
                        case 'f':
                            out.append('\f');
                            break;
                        case 'n':
                            out.append('\n');
                            break;
                        case 'r':
                            out.append('\r');
                            break;
                        case 't':
                            out.append('\t');
                            break;
                        case 'u':
                            if (index + 4 > text.length()) {
                                throw new ParseException("Incomplete unicode escape");
                            }
                            int code = 0;
                            for (int i = 0; i < 4; i++) {
                                int digit = hexDigit(text.charAt(index++));
                                if (digit < 0) {
                                    throw new ParseException("Invalid unicode escape");
                                }
                                code = (code << 4) | digit;
                            }
                            out.append((char) code);
                            break;
                        default:
                            throw new ParseException("Invalid escape sequence '\\" + esc + "'");
                    }
                } else if (c < 0x20) {
                    throw new ParseException("Unescaped control character in string at position " + (index - 1));
                } else {
                    out.append(c);
                }
            }
            throw new ParseException("Unterminated string");
        }

        private Number readNumber() {
            int start = index;
            if (!atEnd() && text.charAt(index) == '-') {
                index++;
            }
            if (atEnd()) {
                throw new ParseException("Invalid number at position " + start);
            }
            if (text.charAt(index) == '0') {
                index++;
            } else if (text.charAt(index) >= '1' && text.charAt(index) <= '9') {
                while (!atEnd() && isDigit(text.charAt(index))) {
                    index++;
                }
            } else {
                throw new ParseException("Invalid number at position " + start);
            }
            boolean integral = true;
            if (!atEnd() && text.charAt(index) == '.') {
                integral = false;
                index++;
                int fractionStart = index;
                while (!atEnd() && isDigit(text.charAt(index))) {
                    index++;
                }
                if (index == fractionStart) {
                    throw new ParseException("Invalid number fraction at position " + start);
                }
            }
            if (!atEnd() && (text.charAt(index) == 'e' || text.charAt(index) == 'E')) {
                integral = false;
                index++;
                if (!atEnd() && (text.charAt(index) == '+' || text.charAt(index) == '-')) {
                    index++;
                }
                int exponentStart = index;
                while (!atEnd() && isDigit(text.charAt(index))) {
                    index++;
                }
                if (index == exponentStart) {
                    throw new ParseException("Invalid number exponent at position " + start);
                }
            }
            String token = text.substring(start, index);
            try {
                if (integral) {
                    return Long.valueOf(token);
                }
                double value = Double.parseDouble(token);
                if (Double.isInfinite(value) || Double.isNaN(value)) {
                    throw new ParseException("Number out of range at position " + start);
                }
                return Double.valueOf(value);
            } catch (NumberFormatException e) {
                if (integral) {
                    double value = Double.parseDouble(token);
                    if (Double.isInfinite(value) || Double.isNaN(value)) {
                        throw new ParseException("Number out of range at position " + start);
                    }
                    return Double.valueOf(value);
                }
                throw new ParseException("Invalid number at position " + start);
            }
        }

        private void expectLiteral(String literal) {
            if (!text.startsWith(literal, index)) {
                throw new ParseException("Invalid literal at position " + index);
            }
            index += literal.length();
        }

        private static boolean isDigit(char c) {
            return c >= '0' && c <= '9';
        }

        private static int hexDigit(char c) {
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
}

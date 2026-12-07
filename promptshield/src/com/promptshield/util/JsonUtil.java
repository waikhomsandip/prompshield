package com.promptshield.util;

import com.promptshield.model.ShieldResult;
import com.promptshield.model.ThreatFinding;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lightweight, dependency-free JSON serializer and string-field extractor
 * for PromptShield HTTP API payloads.
 */
public final class JsonUtil {
    private JsonUtil() {}

    /**
     * Extracts a top-level JSON string field (e.g. "prompt") from a JSON object body.
     */
    public static String extractStringField(String json, String fieldName) {
        if (json == null || fieldName == null) {
            return null;
        }
        Pattern p = Pattern.compile("\"" + Pattern.quote(fieldName) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
        Matcher m = p.matcher(json);
        if (!m.find()) {
            return null;
        }
        return unescape(m.group(1));
    }

    /**
     * Extracts a top-level JSON boolean field, returning defaultValue if absent.
     */
    public static boolean extractBooleanField(String json, String fieldName, boolean defaultValue) {
        if (json == null || fieldName == null) {
            return defaultValue;
        }
        Pattern p = Pattern.compile("\"" + Pattern.quote(fieldName) + "\"\\s*:\\s*(true|false)");
        Matcher m = p.matcher(json);
        if (!m.find()) {
            return defaultValue;
        }
        return "true".equals(m.group(1));
    }

    public static String toJson(ShieldResult result) {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"allowed\":").append(result.isAllowed()).append(",");
        sb.append("\"action\":").append(quote(result.getAction().name())).append(",");
        sb.append("\"riskScore\":").append(result.getRiskScore()).append(",");
        sb.append("\"latencyMs\":").append(result.getLatencyMs()).append(",");
        sb.append("\"sanitizedText\":").append(quote(result.getSanitizedText())).append(",");
        sb.append("\"findings\":[");
        List<ThreatFinding> findings = result.getFindings();
        for (int i = 0; i < findings.size(); i++) {
            if (i > 0) {
                sb.append(",");
            }
            ThreatFinding f = findings.get(i);
            sb.append("{");
            sb.append("\"category\":").append(quote(f.getCategory().name())).append(",");
            sb.append("\"ruleId\":").append(quote(f.getRuleId())).append(",");
            sb.append("\"severity\":").append(quote(f.getSeverity().name())).append(",");
            sb.append("\"score\":").append(f.getScore()).append(",");
            sb.append("\"matchedSnippet\":").append(quote(f.getMatchedSnippet())).append(",");
            sb.append("\"explanation\":").append(quote(f.getExplanation()));
            sb.append("}");
        }
        sb.append("]}");
        return sb.toString();
    }

    public static String quote(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append("\"");
        return sb.toString();
    }

    private static String unescape(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char next = s.charAt(++i);
                switch (next) {
                    case '"': sb.append('"'); break;
                    case '\\': sb.append('\\'); break;
                    case '/': sb.append('/'); break;
                    case 'b': sb.append('\b'); break;
                    case 'f': sb.append('\f'); break;
                    case 'n': sb.append('\n'); break;
                    case 'r': sb.append('\r'); break;
                    case 't': sb.append('\t'); break;
                    case 'u':
                        if (i + 4 < s.length()) {
                            String hex = s.substring(i + 1, i + 5);
                            sb.append((char) Integer.parseInt(hex, 16));
                            i += 4;
                        }
                        break;
                    default: sb.append(next);
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}

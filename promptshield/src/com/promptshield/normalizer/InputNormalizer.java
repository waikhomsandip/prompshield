package com.promptshield.normalizer;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Normalizes and de-obfuscates text prior to threat inspection.
 * Strips invisible/zero-width characters, applies Unicode NFKC normalization,
 * collapses whitespace, and extracts plausible Base64-decoded payloads.
 */
public final class InputNormalizer {
    private static final Pattern INVISIBLE_CHARS = Pattern.compile(
            "[\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u206F\\uFEFF\\u00AD]");
    private static final Pattern MULTI_WHITESPACE = Pattern.compile("\\s+");
    private static final Pattern BASE64_CANDIDATE = Pattern.compile(
            "(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])");

    private InputNormalizer() {}

    /**
     * Produces a canonical normalized string for pattern matching.
     */
    public static String normalize(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        String stripped = INVISIBLE_CHARS.matcher(input).replaceAll("");
        String nfkc = Normalizer.normalize(stripped, Normalizer.Form.NFKC);
        return MULTI_WHITESPACE.matcher(nfkc).replaceAll(" ").trim();
    }

    /**
     * Returns true if invisible/zero-width obfuscation characters were removed.
     */
    public static boolean containsInvisibleChars(String input) {
        return input != null && INVISIBLE_CHARS.matcher(input).find();
    }

    /**
     * Attempts to decode plausible Base64 segments that decode to printable ASCII/UTF-8 text.
     */
    public static List<String> extractDecodedBase64Payloads(String input) {
        List<String> decodedList = new ArrayList<>();
        if (input == null || input.isEmpty()) {
            return decodedList;
        }
        Matcher matcher = BASE64_CANDIDATE.matcher(input);
        while (matcher.find()) {
            String candidate = matcher.group();
            if (candidate.length() % 4 != 0) {
                continue;
            }
            try {
                byte[] bytes = Base64.getDecoder().decode(candidate);
                String decoded = new String(bytes, StandardCharsets.UTF_8);
                if (isMostlyPrintable(decoded)) {
                    decodedList.add(normalize(decoded));
                }
            } catch (IllegalArgumentException ignored) {
                // Not valid Base64; ignore.
            }
        }
        return decodedList;
    }

    private static boolean isMostlyPrintable(String text) {
        if (text.length() < 6) {
            return false;
        }
        int printable = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if ((c >= 32 && c <= 126) || c == '\n' || c == '\r' || c == '\t') {
                printable++;
            }
        }
        return (double) printable / text.length() >= 0.85;
    }
}

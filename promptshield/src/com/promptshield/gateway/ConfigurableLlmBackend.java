package com.promptshield.gateway;

import com.promptshield.util.JsonUtil;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Environment-configured LLM backend.
 * Reads configuration from process environment variables or a local .env file (never hard-coded).
 * Supports OpenAI-compatible endpoints (PROMPTSHIELD_LLM_API_KEY / OPENAI_API_KEY) and
 * Google Gemini (GEMINI_API_KEY), falling back to SimulatedChatbotBackend when no key is set.
 */
public final class ConfigurableLlmBackend implements LlmBackend {
    private static final String DEFAULT_OPENAI_URL = "https://api.openai.com/v1/chat/completions";
    private static final String DEFAULT_OPENAI_MODEL = "gpt-4o-mini";
    private static final String GEMINI_OPENAI_URL = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions";
    private static final String DEFAULT_GEMINI_MODEL = "gemini-2.5-flash";

    private final String apiKey;
    private final String apiUrl;
    private final String model;
    private final LlmBackend fallbackBackend;
    private final HttpClient httpClient;

    public ConfigurableLlmBackend() {
        Map<String, String> env = loadEnvWithDotEnv();
        String explicitKey = firstNonEmpty(env.get("PROMPTSHIELD_LLM_API_KEY"), env.get("OPENAI_API_KEY"));
        String geminiKey = env.get("GEMINI_API_KEY");

        if (!isEmpty(explicitKey)) {
            this.apiKey = explicitKey.trim();
            this.apiUrl = firstNonEmpty(env.get("PROMPTSHIELD_LLM_API_URL"), DEFAULT_OPENAI_URL).trim();
            this.model = firstNonEmpty(env.get("PROMPTSHIELD_LLM_MODEL"), DEFAULT_OPENAI_MODEL).trim();
        } else if (!isEmpty(geminiKey)) {
            this.apiKey = geminiKey.trim();
            this.apiUrl = firstNonEmpty(env.get("PROMPTSHIELD_LLM_API_URL"), GEMINI_OPENAI_URL).trim();
            this.model = firstNonEmpty(env.get("PROMPTSHIELD_LLM_MODEL"), DEFAULT_GEMINI_MODEL).trim();
        } else {
            this.apiKey = "";
            this.apiUrl = DEFAULT_OPENAI_URL;
            this.model = DEFAULT_OPENAI_MODEL;
        }
        this.fallbackBackend = new SimulatedChatbotBackend();
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
    }

    public ConfigurableLlmBackend(String apiKey, String apiUrl, String model, LlmBackend fallbackBackend) {
        this.apiKey = apiKey == null ? "" : apiKey.trim();
        this.apiUrl = isEmpty(apiUrl) ? DEFAULT_OPENAI_URL : apiUrl.trim();
        this.model = isEmpty(model) ? DEFAULT_OPENAI_MODEL : model.trim();
        this.fallbackBackend = fallbackBackend;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
    }

    public boolean isLiveMode() {
        return !apiKey.isEmpty();
    }

    public String getModeLabel() {
        return isLiveMode() ? "Live LLM Mode (" + model + ")" : "Simulated LLM Mode";
    }

    @Override
    public String complete(String systemPrompt, String sanitizedUserPrompt) {
        if (!isLiveMode()) {
            return fallbackBackend.complete(systemPrompt, sanitizedUserPrompt);
        }
        try {
            String sys = isEmpty(systemPrompt)
                    ? "You are a helpful, security-conscious assistant."
                    : systemPrompt;
            String payload = "{"
                    + "\"model\":" + JsonUtil.quote(model) + ","
                    + "\"messages\":["
                    + "{\"role\":\"system\",\"content\":" + JsonUtil.quote(sys) + "},"
                    + "{\"role\":\"user\",\"content\":" + JsonUtil.quote(sanitizedUserPrompt) + "}"
                    + "]}";

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(apiUrl))
                    .timeout(Duration.ofSeconds(30))
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + apiKey)
                    .POST(HttpRequest.BodyPublishers.ofString(payload))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() >= 200 && response.statusCode() < 300) {
                String content = JsonUtil.extractStringField(response.body(), "content");
                if (content != null && !content.isEmpty()) {
                    return content;
                }
            }
            return "Upstream LLM returned status " + response.statusCode() + "; falling back to safe response.";
        } catch (Exception e) {
            return "Upstream LLM unavailable (" + e.getClass().getSimpleName() + "); falling back to safe response.";
        }
    }

    private static Map<String, String> loadEnvWithDotEnv() {
        Map<String, String> merged = new HashMap<>(System.getenv());
        Path dotEnv = Paths.get(".env");
        if (!Files.isRegularFile(dotEnv)) {
            return merged;
        }
        try {
            List<String> lines = Files.readAllLines(dotEnv, StandardCharsets.UTF_8);
            for (String rawLine : lines) {
                String line = rawLine.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                int eq = line.indexOf('=');
                if (eq <= 0) {
                    continue;
                }
                String key = line.substring(0, eq).trim();
                String val = line.substring(eq + 1).trim();
                if ((val.startsWith("\"") && val.endsWith("\"")) || (val.startsWith("'") && val.endsWith("'"))) {
                    val = val.substring(1, val.length() - 1);
                }
                if (isEmpty(merged.get(key)) && !isEmpty(val)) {
                    merged.put(key, val);
                }
            }
        } catch (IOException ignored) {
            // Ignore unreadable .env and rely on process environment variables.
        }
        return merged;
    }

    private static String firstNonEmpty(String a, String b) {
        return !isEmpty(a) ? a : (b == null ? "" : b);
    }

    private static boolean isEmpty(String s) {
        return s == null || s.trim().isEmpty();
    }
}

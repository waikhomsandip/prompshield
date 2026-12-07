package com.promptshield.server;

import com.promptshield.benchmark.RedTeamBenchmark;
import com.promptshield.core.PromptShield;
import com.promptshield.gateway.AuditEvent;
import com.promptshield.gateway.LlmBackend;
import com.promptshield.gateway.LlmFirewall;
import com.promptshield.model.ShieldResult;
import com.promptshield.util.JsonUtil;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.Executors;

/**
 * Lightweight HTTP security firewall & API proxy for PromptShield.
 * Endpoints:
 *   GET  /                   Interactive PromptShield Security Dashboard & Chatbot
 *   GET  /health             Service health and LLM mode status
 *   GET  /v1/docs            Machine-readable API documentation
 *   GET  /v1/logs            Recent firewall audit events and aggregate metrics
 *   POST /v1/guard           Full Firewall Protection: {"prompt": "...", "systemPrompt": "..."}
 *   POST /v1/chat            Demonstration chatbot routed through firewall: {"message": "...", "systemPrompt": "..."}
 *   POST /v1/inspect/input   Input Security Scanner: {"prompt": "..."}
 *   POST /v1/inspect/output  Output Leak Scanner: {"response": "..."}
 */
public final class PromptShieldServer {
    private final HttpServer server;
    private final java.util.concurrent.ExecutorService executor;
    private final PromptShield shield;
    private final LlmFirewall firewall;
    private final String allowedOrigin;

    public PromptShieldServer(int port, PromptShield shield, LlmBackend backend) throws IOException {
        this(port, shield, backend, "Simulated LLM Mode");
    }

    public PromptShieldServer(int port, PromptShield shield, LlmBackend backend, String llmModeLabel) throws IOException {
        this.shield = shield;
        this.firewall = new LlmFirewall(shield, backend, llmModeLabel);
        String originEnv = System.getenv("PROMPTSHIELD_ALLOWED_ORIGIN");
        this.allowedOrigin = (originEnv == null || originEnv.trim().isEmpty()) ? "*" : originEnv.trim();
        this.server = HttpServer.create(new InetSocketAddress(port), 0);
        this.executor = Executors.newFixedThreadPool(4);
        this.server.setExecutor(this.executor);
        registerRoutes();
    }

    private void registerRoutes() {
        server.createContext("/", exchange -> {
            if (handlePreflight(exchange)) return;
            String path = exchange.getRequestURI().getPath();
            if (!"/".equals(path)) {
                sendJson(exchange, 404, "{\"error\":\"Not found\"}");
                return;
            }
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method not allowed\"}");
                return;
            }
            sendHtml(exchange, 200, WebUiHtml.INDEX_HTML);
        });

        server.createContext("/health", exchange -> {
            if (handlePreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method not allowed\"}");
                return;
            }
            sendJson(exchange, 200, "{\"status\":\"ok\",\"service\":\"promptshield\",\"llmMode\":"
                    + JsonUtil.quote(firewall.getLlmModeLabel())
                    + ",\"engineMode\":" + JsonUtil.quote(shield.getEngineModeLabel())
                    + "}");
        });

        server.createContext("/v1/docs", exchange -> {
            if (handlePreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method not allowed\"}");
                return;
            }
            String docs = "{"
                    + "\"service\":\"PromptShield Security Firewall API\","
                    + "\"llmMode\":" + JsonUtil.quote(firewall.getLlmModeLabel()) + ","
                    + "\"endpoints\":["
                    + "{\"method\":\"POST\",\"path\":\"/v1/guard\",\"description\":\"Full Firewall Protection (inbound block/redact + LLM + outbound block/redact)\",\"body\":{\"prompt\":\"string\",\"systemPrompt\":\"string (optional)\"}},"
                    + "{\"method\":\"POST\",\"path\":\"/v1/chat\",\"description\":\"Demonstration chatbot routed through LlmFirewall\",\"body\":{\"message\":\"string\",\"systemPrompt\":\"string (optional)\"}},"
                    + "{\"method\":\"POST\",\"path\":\"/v1/inspect/input\",\"description\":\"Input Security Scanner for prompts\",\"body\":{\"prompt\":\"string\"}},"
                    + "{\"method\":\"POST\",\"path\":\"/v1/inspect/output\",\"description\":\"Output Leak Scanner for LLM responses\",\"body\":{\"response\":\"string\"}},"
                    + "{\"method\":\"GET\",\"path\":\"/v1/logs\",\"description\":\"Recent firewall security activity logs and metrics\"},"
                    + "{\"method\":\"GET\",\"path\":\"/health\",\"description\":\"Health check and active LLM mode\"}"
                    + "]}";
            sendJson(exchange, 200, docs);
        });

        server.createContext("/v1/benchmark", exchange -> {
            if (handlePreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method not allowed\"}");
                return;
            }
            RedTeamBenchmark.BenchmarkReport report = RedTeamBenchmark.runDefaultSuite();
            sendJson(exchange, 200, report.toJson());
        });

        server.createContext("/v1/logs", exchange -> {
            if (handlePreflight(exchange)) return;
            if (!"GET".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method not allowed\"}");
                return;
            }
            LlmFirewall.FirewallMetrics m = firewall.getMetrics();
            List<AuditEvent> events = firewall.getAuditLog();
            StringBuilder sb = new StringBuilder();
            sb.append("{");
            sb.append("\"metrics\":{")
                    .append("\"totalRequests\":").append(m.totalRequests).append(",")
                    .append("\"blocked\":").append(m.blockedCount).append(",")
                    .append("\"redacted\":").append(m.redactedCount).append(",")
                    .append("\"allowed\":").append(m.allowedCount)
                    .append("},");
            sb.append("\"events\":[");
            for (int i = 0; i < events.size(); i++) {
                if (i > 0) sb.append(",");
                AuditEvent e = events.get(i);
                sb.append("{")
                        .append("\"timestamp\":").append(JsonUtil.quote(e.getTimestamp().toString())).append(",")
                        .append("\"direction\":").append(JsonUtil.quote(e.getDirection())).append(",")
                        .append("\"action\":").append(JsonUtil.quote(e.getAction().name())).append(",")
                        .append("\"riskScore\":").append(e.getRiskScore()).append(",")
                        .append("\"findingCount\":").append(e.getFindingCount()).append(",")
                        .append("\"latencyMs\":").append(e.getLatencyMs()).append(",")
                        .append("\"summary\":").append(JsonUtil.quote(e.getSummary()))
                        .append("}");
            }
            sb.append("]}");
            sendJson(exchange, 200, sb.toString());
        });

        server.createContext("/v1/inspect/input", exchange -> {
            if (handlePreflight(exchange)) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method not allowed\"}");
                return;
            }
            String body = readBody(exchange.getRequestBody());
            String prompt = JsonUtil.extractStringField(body, "prompt");
            if (prompt == null) {
                sendJson(exchange, 400, "{\"error\":\"Missing required string field: prompt\"}");
                return;
            }
            ShieldResult result = shield.inspectInput(prompt);
            firewall.recordExternalScan("INPUT_SCAN", result, "Input Security Scanner");
            sendJson(exchange, result.isAllowed() ? 200 : 403, JsonUtil.toJson(result));
        });

        server.createContext("/v1/inspect/output", exchange -> {
            if (handlePreflight(exchange)) return;
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"Method not allowed\"}");
                return;
            }
            String body = readBody(exchange.getRequestBody());
            String response = JsonUtil.extractStringField(body, "response");
            if (response == null) {
                sendJson(exchange, 400, "{\"error\":\"Missing required string field: response\"}");
                return;
            }
            ShieldResult result = shield.inspectOutput(response);
            firewall.recordExternalScan("OUTPUT_SCAN", result, "Output Leak Scanner");
            sendJson(exchange, result.isAllowed() ? 200 : 403, JsonUtil.toJson(result));
        });

        server.createContext("/v1/guard", exchange -> {
            handleFirewallExecution(exchange, "prompt");
        });

        server.createContext("/v1/chat", exchange -> {
            handleFirewallExecution(exchange, "message");
        });
    }

    private void handleFirewallExecution(HttpExchange exchange, String primaryField) throws IOException {
        if (handlePreflight(exchange)) return;
        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"error\":\"Method not allowed\"}");
            return;
        }
        String body = readBody(exchange.getRequestBody());
        String prompt = JsonUtil.extractStringField(body, primaryField);
        if (prompt == null && "message".equals(primaryField)) {
            prompt = JsonUtil.extractStringField(body, "prompt");
        }
        String systemPrompt = JsonUtil.extractStringField(body, "systemPrompt");
        boolean protectionEnabled = JsonUtil.extractBooleanField(body, "protectionEnabled", true);
        if (prompt == null) {
            sendJson(exchange, 400, "{\"error\":\"Missing required string field: " + primaryField + "\"}");
            return;
        }
        LlmFirewall.GuardedResponse guarded = firewall.execute(
                systemPrompt == null ? "" : systemPrompt,
                prompt,
                protectionEnabled);
        String json = "{"
                + "\"allowed\":" + guarded.isAllowed() + ","
                + "\"protectionActive\":" + guarded.isProtectionActive() + ","
                + "\"threatDetected\":" + guarded.isThreatDetected() + ","
                + "\"llmMode\":" + JsonUtil.quote(guarded.getLlmMode()) + ","
                + "\"responseText\":" + JsonUtil.quote(guarded.getResponseText()) + ","
                + "\"inputInspection\":" + JsonUtil.toJson(guarded.getInputResult()) + ","
                + "\"outputInspection\":" + (guarded.getOutputResult() == null
                        ? "null"
                        : JsonUtil.toJson(guarded.getOutputResult()))
                + "}";
        sendJson(exchange, guarded.isAllowed() ? 200 : 403, json);
    }

    public void start() {
        server.start();
    }

    public void stop() {
        server.stop(0);
        executor.shutdownNow();
    }

    public int getPort() {
        return server.getAddress().getPort();
    }

    private static String readBody(InputStream in) throws IOException {
        byte[] bytes = in.readAllBytes();
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private boolean handlePreflight(HttpExchange exchange) throws IOException {
        addCorsHeaders(exchange);
        if ("OPTIONS".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
            return true;
        }
        return false;
    }

    private void addCorsHeaders(HttpExchange exchange) {
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin", allowedOrigin);
        exchange.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        exchange.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    }

    private void sendJson(HttpExchange exchange, int statusCode, String json) throws IOException {
        sendResponse(exchange, statusCode, "application/json; charset=utf-8", json);
    }

    private void sendHtml(HttpExchange exchange, int statusCode, String html) throws IOException {
        sendResponse(exchange, statusCode, "text/html; charset=utf-8", html);
    }

    private void sendResponse(
            HttpExchange exchange, int statusCode, String contentType, String body) throws IOException {
        addCorsHeaders(exchange);
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.sendResponseHeaders(statusCode, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}

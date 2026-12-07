package com.promptshield.gateway;

import com.promptshield.core.PromptShield;
import com.promptshield.model.Action;
import com.promptshield.model.ShieldResult;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Reusable LLM security firewall middleware sitting between client applications
 * and downstream LLM backends. Enforces pre-flight input blocking/redaction,
 * post-flight output blocking/redaction, and structured security audit logging.
 */
public final class LlmFirewall {
    public static final class GuardedResponse {
        private final boolean allowed;
        private final boolean protectionActive;
        private final boolean threatDetected;
        private final String responseText;
        private final String llmMode;
        private final ShieldResult inputResult;
        private final ShieldResult outputResult;

        public GuardedResponse(
                boolean allowed,
                boolean protectionActive,
                boolean threatDetected,
                String responseText,
                String llmMode,
                ShieldResult inputResult,
                ShieldResult outputResult) {
            this.allowed = allowed;
            this.protectionActive = protectionActive;
            this.threatDetected = threatDetected;
            this.responseText = responseText;
            this.llmMode = llmMode;
            this.inputResult = inputResult;
            this.outputResult = outputResult;
        }

        public boolean isAllowed() {
            return allowed;
        }

        public boolean isProtectionActive() {
            return protectionActive;
        }

        public boolean isThreatDetected() {
            return threatDetected;
        }

        public String getResponseText() {
            return responseText;
        }

        public String getLlmMode() {
            return llmMode;
        }

        public ShieldResult getInputResult() {
            return inputResult;
        }

        public ShieldResult getOutputResult() {
            return outputResult;
        }
    }

    public static final class FirewallMetrics {
        public final int totalRequests;
        public final int blockedCount;
        public final int redactedCount;
        public final int allowedCount;

        public FirewallMetrics(int totalRequests, int blockedCount, int redactedCount, int allowedCount) {
            this.totalRequests = totalRequests;
            this.blockedCount = blockedCount;
            this.redactedCount = redactedCount;
            this.allowedCount = allowedCount;
        }
    }

    private static final int MAX_AUDIT_EVENTS = 100;

    private final PromptShield shield;
    private final LlmBackend backend;
    private final String llmModeLabel;
    private final boolean allowDemoBypass;
    private final List<AuditEvent> auditLog = new CopyOnWriteArrayList<>();

    public LlmFirewall(PromptShield shield, LlmBackend backend) {
        this(shield, backend, "Simulated LLM Mode", true);
    }

    public LlmFirewall(PromptShield shield, LlmBackend backend, String llmModeLabel) {
        this(shield, backend, llmModeLabel, llmModeLabel == null || llmModeLabel.startsWith("Simulated"));
    }

    public LlmFirewall(PromptShield shield, LlmBackend backend, String llmModeLabel, boolean allowDemoBypass) {
        this.shield = shield;
        this.backend = backend;
        this.llmModeLabel = llmModeLabel == null ? "Simulated LLM Mode" : llmModeLabel;
        this.allowDemoBypass = allowDemoBypass;
    }

    public GuardedResponse execute(String systemPrompt, String userPrompt) {
        return execute(systemPrompt, userPrompt, true);
    }

    /**
     * Executes a request through the PromptShield firewall.
     * Protection can only be toggled OFF in the isolated simulated demo environment;
     * even when OFF, real backend detection still runs to report threat warnings.
     */
    public GuardedResponse execute(String systemPrompt, String userPrompt, boolean protectionRequested) {
        boolean enforceProtection = protectionRequested || !allowDemoBypass;

        ShieldResult inResult = shield.inspectInput(userPrompt);
        boolean inThreat = inResult.getRiskScore() > 0 || !inResult.getFindings().isEmpty();
        recordEvent(new AuditEvent(
                "INPUT",
                enforceProtection ? inResult.getAction() : (inThreat ? Action.WARN : Action.ALLOW),
                inResult.getRiskScore(),
                inResult.getFindings().size(),
                inResult.getLatencyMs(),
                summarizeFindings(inResult, enforceProtection ? "Inbound prompt check" : "Bypassed (Protection OFF)")));

        if (enforceProtection && !inResult.isAllowed()) {
            return new GuardedResponse(
                    false,
                    true,
                    true,
                    "Blocked by PromptShield Input Firewall: security policy violation detected.",
                    llmModeLabel,
                    inResult,
                    null);
        }

        String promptForLlm = enforceProtection ? inResult.getSanitizedText() : (userPrompt == null ? "" : userPrompt);
        String rawOutput = backend.complete(systemPrompt, promptForLlm);

        ShieldResult outResult = shield.inspectOutput(rawOutput);
        boolean outThreat = outResult.getRiskScore() > 0 || !outResult.getFindings().isEmpty();
        recordEvent(new AuditEvent(
                "OUTPUT",
                enforceProtection ? outResult.getAction() : (outThreat ? Action.WARN : Action.ALLOW),
                outResult.getRiskScore(),
                outResult.getFindings().size(),
                outResult.getLatencyMs(),
                summarizeFindings(outResult, enforceProtection ? "Outbound response check" : "Bypassed (Protection OFF)")));

        boolean anyThreat = inThreat || outThreat;

        if (enforceProtection && !outResult.isAllowed()) {
            return new GuardedResponse(
                    false,
                    true,
                    true,
                    "Blocked by PromptShield Output Firewall: sensitive system or canary data leak prevented.",
                    llmModeLabel,
                    inResult,
                    outResult);
        }

        String finalResponse = enforceProtection ? outResult.getSanitizedText() : rawOutput;
        return new GuardedResponse(true, enforceProtection, anyThreat, finalResponse, llmModeLabel, inResult, outResult);
    }

    public void recordExternalScan(String direction, ShieldResult result, String label) {
        recordEvent(new AuditEvent(
                direction,
                result.getAction(),
                result.getRiskScore(),
                result.getFindings().size(),
                result.getLatencyMs(),
                summarizeFindings(result, label)));
    }

    public List<AuditEvent> getAuditLog() {
        return Collections.unmodifiableList(auditLog);
    }

    public String getLlmModeLabel() {
        return llmModeLabel;
    }

    public FirewallMetrics getMetrics() {
        int total = auditLog.size();
        int blocked = 0;
        int redacted = 0;
        int allowed = 0;
        for (AuditEvent e : auditLog) {
            if (e.getAction() == Action.BLOCK) {
                blocked++;
            } else if (e.getAction() == Action.REDACT) {
                redacted++;
            } else {
                allowed++;
            }
        }
        return new FirewallMetrics(total, blocked, redacted, allowed);
    }

    private void recordEvent(AuditEvent event) {
        auditLog.add(0, event);
        while (auditLog.size() > MAX_AUDIT_EVENTS) {
            auditLog.remove(auditLog.size() - 1);
        }
    }

    private static String summarizeFindings(ShieldResult result, String fallback) {
        if (result.getFindings().isEmpty()) {
            return fallback + " (clean)";
        }
        return result.getFindings().get(0).getRuleId() + ": " + result.getFindings().get(0).getCategory();
    }
}

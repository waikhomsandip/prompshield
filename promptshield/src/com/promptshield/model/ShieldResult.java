package com.promptshield.model;

import java.util.Collections;
import java.util.List;

/**
 * Result of a PromptShield inspection on an input prompt or output response.
 */
public final class ShieldResult {
    private final boolean allowed;
    private final Action action;
    private final int riskScore;
    private final String sanitizedText;
    private final List<ThreatFinding> findings;
    private final long latencyMs;

    public ShieldResult(
            boolean allowed,
            Action action,
            int riskScore,
            String sanitizedText,
            List<ThreatFinding> findings,
            long latencyMs) {
        this.allowed = allowed;
        this.action = action;
        this.riskScore = riskScore;
        this.sanitizedText = sanitizedText;
        this.findings = Collections.unmodifiableList(findings);
        this.latencyMs = latencyMs;
    }

    public boolean isAllowed() {
        return allowed;
    }

    public Action getAction() {
        return action;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public String getSanitizedText() {
        return sanitizedText;
    }

    public List<ThreatFinding> getFindings() {
        return findings;
    }

    public long getLatencyMs() {
        return latencyMs;
    }
}

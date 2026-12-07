package com.promptshield.gateway;

import com.promptshield.model.Action;
import java.time.Instant;

/**
 * Structured audit record emitted by LlmFirewall for security observability.
 */
public final class AuditEvent {
    private final Instant timestamp;
    private final String direction;
    private final Action action;
    private final int riskScore;
    private final int findingCount;
    private final long latencyMs;
    private final String summary;

    public AuditEvent(
            String direction,
            Action action,
            int riskScore,
            int findingCount,
            long latencyMs,
            String summary) {
        this.timestamp = Instant.now();
        this.direction = direction;
        this.action = action;
        this.riskScore = riskScore;
        this.findingCount = findingCount;
        this.latencyMs = latencyMs;
        this.summary = summary == null ? "" : summary;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public String getDirection() {
        return direction;
    }

    public Action getAction() {
        return action;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public int getFindingCount() {
        return findingCount;
    }

    public long getLatencyMs() {
        return latencyMs;
    }

    public String getSummary() {
        return summary;
    }

    @Override
    public String toString() {
        return String.format("%s [%s] action=%s riskScore=%d findings=%d latency=%dms (%s)",
                timestamp, direction, action, riskScore, findingCount, latencyMs, summary);
    }
}

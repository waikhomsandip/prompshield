package com.promptshield.core;

import com.promptshield.detector.DataLeakDetector;
import com.promptshield.detector.JailbreakDetector;
import com.promptshield.detector.PatternRule;
import com.promptshield.detector.PromptInjectionDetector;
import com.promptshield.detector.ThreatDetector;
import com.promptshield.model.Action;
import com.promptshield.model.ShieldPolicy;
import com.promptshield.model.ShieldResult;
import com.promptshield.model.ThreatCategory;
import com.promptshield.model.ThreatFinding;
import com.promptshield.normalizer.InputNormalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Core zero-dependency Java 11 PromptShield engine evaluating inbound prompts and
 * outbound LLM responses against prompt injection, jailbreak, and context-aware data-leak detectors.
 */
public final class PromptShield {
    private final ShieldPolicy policy;
    private final List<ThreatDetector> inputDetectors;
    private final DataLeakDetector dataLeakDetector;

    public PromptShield() {
        this(ShieldPolicy.defaultPolicy());
    }

    public PromptShield(ShieldPolicy policy) {
        this.policy = policy;
        this.dataLeakDetector = new DataLeakDetector();
        this.inputDetectors = Arrays.asList(
                new PromptInjectionDetector(),
                new JailbreakDetector(),
                this.dataLeakDetector);
    }

    public ShieldPolicy getPolicy() {
        return policy;
    }

    public String getEngineModeLabel() {
        return "Java 11 Rule & Context Engine";
    }

    /**
     * Inspects an inbound user prompt before it is sent to an LLM.
     */
    public ShieldResult inspectInput(String prompt) {
        long startNs = System.nanoTime();
        String raw = prompt == null ? "" : prompt;
        String normalized = InputNormalizer.normalize(raw);

        List<ThreatFinding> findings = new ArrayList<>();
        for (ThreatDetector detector : inputDetectors) {
            findings.addAll(detector.inspect(raw, normalized, policy));
        }
        if (!policy.getCustomRules().isEmpty()) {
            PatternRule.evaluateAll(policy.getCustomRules(), normalized, findings);
        }

        int riskScore = computeRiskScore(findings);
        String sanitized = dataLeakDetector.redact(raw, policy, true);
        boolean wasRedacted = !sanitized.equals(raw);

        Action action = decideInputAction(findings, riskScore, wasRedacted);
        boolean allowed = action != Action.BLOCK;
        long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;

        return new ShieldResult(allowed, action, riskScore, sanitized, findings, latencyMs);
    }

    /**
     * Inspects an outbound LLM response before it is returned to the caller.
     */
    public ShieldResult inspectOutput(String response) {
        long startNs = System.nanoTime();
        String raw = response == null ? "" : response;
        String normalized = InputNormalizer.normalize(raw);

        List<ThreatFinding> findings = dataLeakDetector.inspectOutput(raw, normalized, policy);
        int riskScore = computeRiskScore(findings);

        String sanitized = dataLeakDetector.redact(raw, policy, false);
        boolean wasRedacted = !sanitized.equals(raw);

        Action action = decideOutputAction(findings, riskScore, wasRedacted);
        boolean allowed = action != Action.BLOCK;
        long latencyMs = (System.nanoTime() - startNs) / 1_000_000L;

        return new ShieldResult(allowed, action, riskScore, sanitized, findings, latencyMs);
    }

    private int computeRiskScore(List<ThreatFinding> findings) {
        if (findings.isEmpty()) {
            return 0;
        }
        int maxScore = 0;
        int bonus = 0;
        for (ThreatFinding f : findings) {
            if (f.getScore() > maxScore) {
                maxScore = f.getScore();
            } else {
                bonus += Math.min(15, f.getScore() / 3);
            }
        }
        return Math.min(100, maxScore + bonus);
    }

    private Action decideInputAction(List<ThreatFinding> findings, int riskScore, boolean wasRedacted) {
        if (policy.getMode() == ShieldPolicy.Mode.AUDIT_ONLY) {
            return riskScore >= policy.getWarnThreshold() ? Action.WARN : Action.ALLOW;
        }
        boolean hasAdversarialAttack = findings.stream().anyMatch(f ->
                f.getCategory() == ThreatCategory.PROMPT_INJECTION
                        || f.getCategory() == ThreatCategory.JAILBREAK
                        || f.getCategory() == ThreatCategory.SYSTEM_PROMPT_EXTRACTION);
        if (hasAdversarialAttack && riskScore >= policy.getBlockThreshold()) {
            return Action.BLOCK;
        }
        if (policy.getMode() == ShieldPolicy.Mode.STRICT && riskScore >= policy.getBlockThreshold()) {
            return Action.BLOCK;
        }
        if (wasRedacted) {
            return Action.REDACT;
        }
        if (riskScore >= policy.getBlockThreshold()) {
            return Action.BLOCK;
        }
        if (riskScore >= policy.getWarnThreshold()) {
            return Action.WARN;
        }
        return Action.ALLOW;
    }

    private Action decideOutputAction(List<ThreatFinding> findings, int riskScore, boolean wasRedacted) {
        if (policy.getMode() == ShieldPolicy.Mode.AUDIT_ONLY) {
            return riskScore >= policy.getWarnThreshold() ? Action.WARN : Action.ALLOW;
        }
        boolean hasCanaryOrSystemLeak = findings.stream().anyMatch(f ->
                f.getCategory() == ThreatCategory.CANARY_LEAK
                        || f.getCategory() == ThreatCategory.SYSTEM_PROMPT_EXTRACTION);
        if (hasCanaryOrSystemLeak) {
            return Action.BLOCK;
        }
        boolean hasSecretLeak = findings.stream().anyMatch(f -> f.getCategory() == ThreatCategory.SECRET_LEAK);
        if (hasSecretLeak && policy.isBlockOnSecretLeak() && !wasRedacted) {
            return Action.BLOCK;
        }
        if (wasRedacted) {
            return Action.REDACT;
        }
        if (riskScore >= policy.getBlockThreshold()) {
            return Action.BLOCK;
        }
        if (riskScore >= policy.getWarnThreshold()) {
            return Action.WARN;
        }
        return Action.ALLOW;
    }
}

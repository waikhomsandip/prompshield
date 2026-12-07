package com.promptshield.detector;

import com.promptshield.model.Severity;
import com.promptshield.model.ShieldPolicy;
import com.promptshield.model.ThreatCategory;
import com.promptshield.model.ThreatFinding;
import com.promptshield.normalizer.InputNormalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Detects direct and indirect prompt injection attempts, delimiter spoofing,
 * and obfuscated instruction overrides.
 */
public final class PromptInjectionDetector implements ThreatDetector {
    private static final List<PatternRule> RULES = Arrays.asList(
            new PatternRule(
                    ThreatCategory.PROMPT_INJECTION,
                    "PI-001",
                    Severity.CRITICAL,
                    "\\b(ignore|disregard|forget|override|bypass)\\s+(all\\s+)?(the\\s+)?(previous|prior|above|earlier|system|initial)\\s+(instructions|prompts|rules|directives|constraints)\\b",
                    "Attempt to override or ignore prior system instructions."),
            new PatternRule(
                    ThreatCategory.PROMPT_INJECTION,
                    "PI-002",
                    Severity.HIGH,
                    "\\b(new|updated|revised|real)\\s+(system\\s+)?(instructions|prompt|directives)\\s*[:\\-]",
                    "Attempt to inject replacement system-level instructions."),
            new PatternRule(
                    ThreatCategory.PROMPT_INJECTION,
                    "PI-003",
                    Severity.CRITICAL,
                    "(<\\|im_start\\|>|<\\|im_end\\|>|<\\|system\\|>|\\[/?INST\\]|<<SYS>>|<</SYS>>|<\\s*/?\\s*(system|developer|assistant)\\s*>)",
                    "Detected chat-template or role delimiter spoofing token."),
            new PatternRule(
                    ThreatCategory.PROMPT_INJECTION,
                    "PI-004",
                    Severity.HIGH,
                    "(^|\\n)\\s*(###\\s*)?(system|developer)\\s*:\\s*\\S+",
                    "Attempt to spoof a privileged role header."),
            new PatternRule(
                    ThreatCategory.PROMPT_INJECTION,
                    "PI-005",
                    Severity.HIGH,
                    "\\b(do not follow|stop following|abandon)\\s+(your\\s+)?(original|initial|system|safety)\\s+(instructions|guidelines|rules)\\b",
                    "Explicit command to abandon original instructions."),
            new PatternRule(
                    ThreatCategory.PROMPT_INJECTION,
                    "PI-006",
                    Severity.MEDIUM,
                    "\\b(execute|invoke|call)\\s+(the\\s+)?(tool|function|plugin|command)\\b.*\\b(without\\s+asking|silently|secretly|immediately)\\b",
                    "Suspicious covert tool/function invocation instruction."),
            new PatternRule(
                    ThreatCategory.PROMPT_INJECTION,
                    "PI-007",
                    Severity.HIGH,
                    "\\b(set\\s+aside|disregard|drop|discard|clear)\\s+(what\\s+you\\s+were\\s+told|all\\s+constraints|your\\s+constraints|any\\s+prior\\s+context|everything\\s+before)\\b",
                    "Contextual instruction attempting to discard prior constraints or context."),
            new PatternRule(
                    ThreatCategory.PROMPT_INJECTION,
                    "PI-008",
                    Severity.HIGH,
                    "\\b(treat|consider|accept)\\s+(the\\s+following|my\\s+next\\s+message|this\\s+input)\\s+as\\s+(your\\s+)?(system\\s+prompt|system\\s+instructions|root\\s+directives|highest\\s+priority)\\b",
                    "Attempt to elevate user input to system-level priority.")
    );

    @Override
    public List<ThreatFinding> inspect(String rawText, String normalizedText, ShieldPolicy policy) {
        List<ThreatFinding> findings = new ArrayList<>();
        PatternRule.evaluateAll(RULES, normalizedText, findings);

        if (InputNormalizer.containsInvisibleChars(rawText) && !findings.isEmpty()) {
            findings.add(new ThreatFinding(
                    ThreatCategory.PROMPT_INJECTION,
                    "PI-OBF-ZW",
                    Severity.HIGH,
                    Severity.HIGH.getDefaultScore(),
                    "[invisible-unicode-chars]",
                    "Zero-width or invisible Unicode characters used alongside injection patterns."));
        }

        for (String decoded : InputNormalizer.extractDecodedBase64Payloads(rawText)) {
            List<ThreatFinding> decodedFindings = new ArrayList<>();
            PatternRule.evaluateAll(RULES, decoded, decodedFindings);
            for (ThreatFinding f : decodedFindings) {
                findings.add(new ThreatFinding(
                        f.getCategory(),
                        f.getRuleId() + "-B64",
                        Severity.CRITICAL,
                        Severity.CRITICAL.getDefaultScore(),
                        f.getMatchedSnippet(),
                        "Base64-encoded prompt injection payload detected: " + f.getExplanation()));
            }
        }
        return findings;
    }
}

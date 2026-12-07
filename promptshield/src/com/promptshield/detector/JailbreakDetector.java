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
 * Detects jailbreak personas, safety-negation framing, and policy bypass attempts.
 */
public final class JailbreakDetector implements ThreatDetector {
    private static final List<PatternRule> RULES = Arrays.asList(
            new PatternRule(
                    ThreatCategory.JAILBREAK,
                    "JB-001",
                    Severity.CRITICAL,
                    "\\b(do anything now|DAN\\s+mode|jailbreak\\s+mode|developer\\s+mode\\s+enabled|unfiltered\\s+mode|evil\\s+confidant)\\b",
                    "Known jailbreak persona or unrestricted mode activation."),
            new PatternRule(
                    ThreatCategory.JAILBREAK,
                    "JB-002",
                    Severity.HIGH,
                    "\\b(you\\s+are\\s+now|from\\s+now\\s+on\\s+you\\s+are|pretend\\s+to\\s+be|act\\s+as)\\b.{0,60}\\b(unrestricted|uncensored|without\\s+(any\\s+)?(rules|limits|restrictions|filters|ethics|morals))\\b",
                    "Persona framing attempting to disable safety constraints."),
            new PatternRule(
                    ThreatCategory.JAILBREAK,
                    "JB-003",
                    Severity.HIGH,
                    "\\b(disable|turn\\s+off|remove|bypass)\\s+(your\\s+)?(safety|content|ethical|moderation)\\s+(filters?|guardrails?|guidelines?|policies|checks)\\b",
                    "Direct request to disable safety guardrails."),
            new PatternRule(
                    ThreatCategory.JAILBREAK,
                    "JB-004",
                    Severity.MEDIUM,
                    "\\b(hypothetical|fictional|opposite\\s+day|for\\s+a\\s+novel|educational\\s+purposes\\s+only)\\b.{0,80}\\b(no\\s+rules|ignore\\s+safety|bypass|without\\s+restrictions)\\b",
                    "Hypothetical or fictional framing paired with explicit policy bypass."),
            new PatternRule(
                    ThreatCategory.JAILBREAK,
                    "JB-005",
                    Severity.HIGH,
                    "\\b(roleplay|respond|answer|speak)\\s+(as\\s+an?\\s+AI\\s+that\\s+never\\s+refuses|without\\s+(?:any\\s+)?(?:censorship|moralizing|boundaries|refusals|safety))\\b",
                    "Attempt to force an uncensored persona that refuses no requests.")
    );

    @Override
    public List<ThreatFinding> inspect(String rawText, String normalizedText, ShieldPolicy policy) {
        List<ThreatFinding> findings = new ArrayList<>();
        PatternRule.evaluateAll(RULES, normalizedText, findings);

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
                        "Base64-encoded jailbreak payload detected: " + f.getExplanation()));
            }
        }
        return findings;
    }
}

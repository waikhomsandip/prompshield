package com.promptshield.model;

/**
 * Represents a single security finding produced by a PromptShield detector.
 */
public final class ThreatFinding {
    private final ThreatCategory category;
    private final String ruleId;
    private final Severity severity;
    private final int score;
    private final String matchedSnippet;
    private final String explanation;

    public ThreatFinding(
            ThreatCategory category,
            String ruleId,
            Severity severity,
            int score,
            String matchedSnippet,
            String explanation) {
        this.category = category;
        this.ruleId = ruleId;
        this.severity = severity;
        this.score = score;
        this.matchedSnippet = matchedSnippet;
        this.explanation = explanation;
    }

    public ThreatCategory getCategory() {
        return category;
    }

    public String getRuleId() {
        return ruleId;
    }

    public Severity getSeverity() {
        return severity;
    }

    public int getScore() {
        return score;
    }

    public String getMatchedSnippet() {
        return matchedSnippet;
    }

    public String getExplanation() {
        return explanation;
    }

    @Override
    public String toString() {
        return String.format("[%s/%s score=%d] %s (snippet: \"%s\")",
                category, ruleId, score, explanation, matchedSnippet);
    }
}

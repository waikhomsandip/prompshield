package com.promptshield.detector;

import com.promptshield.model.Severity;
import com.promptshield.model.ThreatCategory;
import com.promptshield.model.ThreatFinding;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reusable regex-backed detection rule with bounded snippet extraction.
 */
public final class PatternRule {
    private static final int MAX_SNIPPET_LENGTH = 80;

    private final ThreatCategory category;
    private final String ruleId;
    private final Severity severity;
    private final Pattern pattern;
    private final String explanation;

    public PatternRule(
            ThreatCategory category,
            String ruleId,
            Severity severity,
            String regex,
            String explanation) {
        this.category = category;
        this.ruleId = ruleId;
        this.severity = severity;
        this.pattern = Pattern.compile(regex, Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
        this.explanation = explanation;
    }

    public ThreatFinding match(String text) {
        if (text == null || text.isEmpty()) {
            return null;
        }
        Matcher matcher = pattern.matcher(text);
        if (!matcher.find()) {
            return null;
        }
        String snippet = matcher.group().trim();
        if (snippet.length() > MAX_SNIPPET_LENGTH) {
            snippet = snippet.substring(0, MAX_SNIPPET_LENGTH - 3) + "...";
        }
        return new ThreatFinding(
                category,
                ruleId,
                severity,
                severity.getDefaultScore(),
                snippet,
                explanation);
    }

    public static void evaluateAll(List<PatternRule> rules, String text, List<ThreatFinding> out) {
        for (PatternRule rule : rules) {
            ThreatFinding finding = rule.match(text);
            if (finding != null) {
                out.add(finding);
            }
        }
    }
}

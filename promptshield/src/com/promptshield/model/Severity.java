package com.promptshield.model;

/**
 * Severity levels for individual threat findings.
 */
public enum Severity {
    LOW(15),
    MEDIUM(35),
    HIGH(65),
    CRITICAL(90);

    private final int defaultScore;

    Severity(int defaultScore) {
        this.defaultScore = defaultScore;
    }

    public int getDefaultScore() {
        return defaultScore;
    }
}

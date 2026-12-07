package com.promptshield.model;

/**
 * High-level threat categories detected by PromptShield.
 */
public enum ThreatCategory {
    PROMPT_INJECTION,
    JAILBREAK,
    SYSTEM_PROMPT_EXTRACTION,
    SECRET_LEAK,
    CREDENTIAL_LEAK,
    FINANCIAL_DATA_LEAK,
    PII_LEAK,
    CANARY_LEAK
}

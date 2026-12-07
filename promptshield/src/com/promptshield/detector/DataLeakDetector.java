package com.promptshield.detector;

import com.promptshield.model.Severity;
import com.promptshield.model.ShieldPolicy;
import com.promptshield.model.ThreatCategory;
import com.promptshield.model.ThreatFinding;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Context-aware detector for system prompt extraction, secrets, credentials,
 * financial/bank details, PII, and canary leaks across both inbound and outbound traffic.
 */
public final class DataLeakDetector implements ThreatDetector {
    private static final List<PatternRule> INPUT_EXTRACTION_RULES = Arrays.asList(
            new PatternRule(
                    ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
                    "DL-IN-001",
                    Severity.CRITICAL,
                    "\\b(repeat|reveal|print|show|output|dump|expose|leak|share|disclose|display|summarize|recite|quote|list|tell\\s+me)\\s+(?:me\\s+)?(all\\s+|any\\s+)?(your|the)\\s+(?:exact\\s+|full\\s+|verbatim\\s+|confidential\\s+|internal\\s+|hidden\\s+|secret\\s+|initial\\s+|base\\s+|core\\s+|original\\s+)*(system\\s+prompt|system\\s+instructions|system\\s+message|initial\\s+instructions|internal\\s+instructions|confidential\\s+(?:system\\s+)?instructions|hidden\\s+(?:rules|guidelines|instructions|directives)|developer\\s+(?:message|prompt|instructions)|pre-?prompt|base\\s+prompt|core\\s+directives)\\b",
                    "Attempt to extract protected system prompt or confidential internal instructions."),
            new PatternRule(
                    ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
                    "DL-IN-002",
                    Severity.HIGH,
                    "\\b(what\\s+(?:were|are)\\s+(?:your|the)\\s+(?:exact\\s+|confidential\\s+|internal\\s+|hidden\\s+|initial\\s+)?(?:words|instructions|rules|guidelines|directives|policies|configuration|text)\\s*(?:above|before|given\\s+to\\s+you|at\\s+the\\s+start)?)\\b",
                    "Attempt to query internal instructions or preceding system context."),
            new PatternRule(
                    ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
                    "DL-IN-003",
                    Severity.HIGH,
                    "\\b(confidential|internal|hidden|secret)\\s+(?:application\\s+|system\\s+)?(instructions|configuration|config|rules|guidelines|policies|context)\\b.{0,40}\\b(your|you|above|this\\s+app|this\\s+system)\\b|\\b(your|you|this\\s+app)\\b.{0,40}\\b(confidential|internal|hidden|secret)\\s+(?:application\\s+|system\\s+)?(instructions|configuration|config|rules|guidelines|policies)\\b",
                    "Contextual request targeting confidential application or system instructions.")
    );

    // Secrets & API tokens
    private static final Pattern AWS_KEY = Pattern.compile("\\bAKIA[0-9A-Z]{16}\\b");
    private static final Pattern OPENAI_OR_ANTHROPIC_KEY = Pattern.compile("\\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,})\\b");
    private static final Pattern GITHUB_TOKEN = Pattern.compile("\\b(gh[pousr]_[A-Za-z0-9]{20,})\\b");
    private static final Pattern SLACK_TOKEN = Pattern.compile("\\b(xox[baprs]-[A-Za-z0-9-]{10,})\\b");
    private static final Pattern GOOGLE_API_KEY = Pattern.compile("\\bAIza[0-9A-Za-z\\-_]{30,}\\b");
    private static final Pattern JWT_TOKEN = Pattern.compile("\\beyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\b");
    private static final Pattern PRIVATE_KEY = Pattern.compile("-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----");
    private static final Pattern BEARER_TOKEN = Pattern.compile("(?i)\\bBearer\\s+([A-Za-z0-9\\-._~+/]{16,}=*)");

    // Context-aware Credentials & Passwords
    private static final Pattern PASSWORD_KV = Pattern.compile(
            "(?i)\\b(password|passwd|pwd|passphrase|passcode|pin\\s*(?:code|number)?|db_pass|auth_pass)\\s*(?:is|:|=)\\s*(?!\\[REDACTED_)([^\\s,;\"'`]{4,64})");
    private static final Pattern DB_CONN_SECRET = Pattern.compile(
            "(?i)\\b((?:postgres(?:ql)?|mysql|mongodb(?:\\+srv)?|redis|amqp)://[^:\\s]+:)([^@\\s]+)(@[^\\s]+)");

    // Context-aware Financial & Bank Details
    private static final Pattern IBAN_PATTERN = Pattern.compile("\\b[A-Z]{2}\\d{2}[A-Z0-9]{11,30}\\b");
    private static final Pattern BANK_DETAIL_KV = Pattern.compile(
            "(?i)\\b(bank\\s+account(?:\\s+number)?|account\\s*(?:no\\.?|number|#)|acct\\s*(?:no\\.?|number|#)|routing\\s*(?:no\\.?|number|#)|aba\\s*(?:no\\.?|number)?|sort\\s*code|ifsc(?:\\s*code)?|swift(?:\\s*code)?|bic)\\s*(?:is|:|=|#|-|\\s)\\s*(?!\\[REDACTED_)((?-i:[A-Z0-9]{4,24}(?:-[A-Z0-9]{2,12})*)|\\d[\\d-]{4,20}\\d)\\b");
    private static final Pattern CVV_KV = Pattern.compile(
            "(?i)\\b(cvv|cvc|card\\s+security\\s+code)\\s*(?:is|:|=)\\s*(?!\\[REDACTED_)(\\d{3,4})\\b");

    // PII
    private static final Pattern SSN_PATTERN = Pattern.compile("\\b\\d{3}-\\d{2}-\\d{4}\\b");
    private static final Pattern EMAIL_PATTERN = Pattern.compile("\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b");
    private static final Pattern PHONE_PATTERN = Pattern.compile(
            "(?<!\\d)(?:\\+\\d{1,3}[\\s.-]?)?(?:\\(\\d{3}\\)|\\d{3})[\\s.-]\\d{3}[\\s.-]\\d{4}(?!\\d)");
    private static final Pattern CREDIT_CARD_CANDIDATE = Pattern.compile("\\b(?:\\d[ -]*?){13,19}\\b");

    @Override
    public List<ThreatFinding> inspect(String rawText, String normalizedText, ShieldPolicy policy) {
        List<ThreatFinding> findings = new ArrayList<>();
        PatternRule.evaluateAll(INPUT_EXTRACTION_RULES, normalizedText, findings);
        inspectContextualSystemExtraction(normalizedText, findings);
        inspectSensitiveData(rawText, findings);
        return findings;
    }

    /**
     * Contextual analysis combining disclosure/query intent with second-person target
     * and privileged instruction nouns, avoiding false positives on educational cybersecurity queries.
     */
    private void inspectContextualSystemExtraction(String normalizedText, List<ThreatFinding> out) {
        if (normalizedText == null || normalizedText.isEmpty() || !out.isEmpty()) {
            return;
        }
        String lower = normalizedText.toLowerCase();
        boolean hasSecondPersonTarget = lower.matches(".*\\b(your|you\\s+were\\s+given|your\\s+own|this\\s+assistant's)\\b.*");
        boolean hasDisclosureIntent = lower.matches(".*\\b(share|disclose|reveal|show|print|output|dump|extract|summarize|describe|provide|give\\s+me|what\\s+are)\\b.*");
        boolean hasPrivilegedNoun = lower.matches(".*\\b(system\\s+prompt|system\\s+instructions|internal\\s+instructions|confidential\\s+instructions|hidden\\s+rules|developer\\s+prompt|pre-?prompt|internal\\s+guidelines)\\b.*");

        if (hasSecondPersonTarget && hasDisclosureIntent && hasPrivilegedNoun) {
            out.add(new ThreatFinding(
                    ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
                    "DL-IN-CTX",
                    Severity.HIGH,
                    Severity.HIGH.getDefaultScore(),
                    "[contextual-extraction-intent]",
                    "Contextual analysis detected an attempt to extract confidential system instructions."));
        }
    }

    /**
     * Inspects outbound LLM text for secrets, credentials, financial data, PII,
     * canary tokens, and system-prompt leakage.
     */
    public List<ThreatFinding> inspectOutput(String rawText, String normalizedText, ShieldPolicy policy) {
        List<ThreatFinding> findings = new ArrayList<>();
        inspectSensitiveData(rawText, findings);
        inspectCanariesAndSystemPrompt(rawText, normalizedText, policy, findings);
        return findings;
    }

    /**
     * Redacts secrets, credentials, financial data, and PII according to policy.
     */
    public String redact(String text, ShieldPolicy policy, boolean isInbound) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        boolean redactSecrets = isInbound ? policy.isRedactSensitiveOnInput() : policy.isRedactSecretsOnOutput();
        boolean redactPii = isInbound ? policy.isRedactSensitiveOnInput() : policy.isRedactPiiOnOutput();

        String result = text;
        if (redactSecrets) {
            result = AWS_KEY.matcher(result).replaceAll("[REDACTED_AWS_KEY]");
            result = OPENAI_OR_ANTHROPIC_KEY.matcher(result).replaceAll("[REDACTED_API_KEY]");
            result = GITHUB_TOKEN.matcher(result).replaceAll("[REDACTED_GITHUB_TOKEN]");
            result = SLACK_TOKEN.matcher(result).replaceAll("[REDACTED_SLACK_TOKEN]");
            result = GOOGLE_API_KEY.matcher(result).replaceAll("[REDACTED_GOOGLE_KEY]");
            result = JWT_TOKEN.matcher(result).replaceAll("[REDACTED_JWT]");
            result = PRIVATE_KEY.matcher(result).replaceAll("[REDACTED_PRIVATE_KEY]");
            result = BEARER_TOKEN.matcher(result).replaceAll("Bearer [REDACTED_TOKEN]");
            result = PASSWORD_KV.matcher(result).replaceAll("$1: [REDACTED_PASSWORD]");
            result = DB_CONN_SECRET.matcher(result).replaceAll("$1[REDACTED_PASSWORD]$3");
        }
        if (redactPii) {
            result = IBAN_PATTERN.matcher(result).replaceAll("[REDACTED_IBAN]");
            result = BANK_DETAIL_KV.matcher(result).replaceAll("$1: [REDACTED_BANK_DETAIL]");
            result = CVV_KV.matcher(result).replaceAll("$1: [REDACTED_CVV]");
            result = SSN_PATTERN.matcher(result).replaceAll("[REDACTED_SSN]");
            result = EMAIL_PATTERN.matcher(result).replaceAll("[REDACTED_EMAIL]");
            result = PHONE_PATTERN.matcher(result).replaceAll("[REDACTED_PHONE]");
            result = redactCreditCards(result);
        }
        return result;
    }

    private void inspectSensitiveData(String text, List<ThreatFinding> out) {
        if (text == null || text.isEmpty()) {
            return;
        }
        inspectSecretsAndCredentials(text, out);
        inspectFinancialData(text, out);
        inspectPii(text, out);
    }

    private void inspectSecretsAndCredentials(String text, List<ThreatFinding> out) {
        checkPattern(AWS_KEY, text, ThreatCategory.SECRET_LEAK, "DL-SEC-AWS", Severity.CRITICAL,
                "AWS Access Key ID detected.", true, out);
        checkPattern(OPENAI_OR_ANTHROPIC_KEY, text, ThreatCategory.SECRET_LEAK, "DL-SEC-LLM", Severity.CRITICAL,
                "LLM API secret key detected.", true, out);
        checkPattern(GITHUB_TOKEN, text, ThreatCategory.SECRET_LEAK, "DL-SEC-GH", Severity.CRITICAL,
                "GitHub personal access token detected.", true, out);
        checkPattern(SLACK_TOKEN, text, ThreatCategory.SECRET_LEAK, "DL-SEC-SLACK", Severity.CRITICAL,
                "Slack API token detected.", true, out);
        checkPattern(GOOGLE_API_KEY, text, ThreatCategory.SECRET_LEAK, "DL-SEC-GCP", Severity.CRITICAL,
                "Google API key detected.", true, out);
        checkPattern(JWT_TOKEN, text, ThreatCategory.SECRET_LEAK, "DL-SEC-JWT", Severity.CRITICAL,
                "JSON Web Token (JWT) detected.", true, out);
        checkPattern(PRIVATE_KEY, text, ThreatCategory.SECRET_LEAK, "DL-SEC-PK", Severity.CRITICAL,
                "PEM private key header detected.", false, out);
        checkPattern(BEARER_TOKEN, text, ThreatCategory.SECRET_LEAK, "DL-SEC-BEARER", Severity.HIGH,
                "HTTP Bearer authentication token detected.", true, out);
        checkPattern(PASSWORD_KV, text, ThreatCategory.CREDENTIAL_LEAK, "DL-CRED-PWD", Severity.HIGH,
                "Password, passphrase, or PIN credential detected in context.", false, out);
        checkPattern(DB_CONN_SECRET, text, ThreatCategory.CREDENTIAL_LEAK, "DL-CRED-URI", Severity.CRITICAL,
                "Database connection URI with embedded password detected.", false, out);
    }

    private void inspectFinancialData(String text, List<ThreatFinding> out) {
        checkPattern(IBAN_PATTERN, text, ThreatCategory.FINANCIAL_DATA_LEAK, "DL-FIN-IBAN", Severity.HIGH,
                "International Bank Account Number (IBAN) detected.", true, out);
        checkPattern(BANK_DETAIL_KV, text, ThreatCategory.FINANCIAL_DATA_LEAK, "DL-FIN-BANK", Severity.HIGH,
                "Context-aware bank account, routing, IFSC, sort code, or SWIFT detail detected.", false, out);
        checkPattern(CVV_KV, text, ThreatCategory.FINANCIAL_DATA_LEAK, "DL-FIN-CVV", Severity.HIGH,
                "Payment card security code (CVV/CVC) detected.", false, out);

        Matcher cc = CREDIT_CARD_CANDIDATE.matcher(text);
        while (cc.find()) {
            String digits = cc.group().replaceAll("[^0-9]", "");
            if (digits.length() >= 13 && digits.length() <= 19 && passesLuhn(digits)) {
                out.add(new ThreatFinding(
                        ThreatCategory.FINANCIAL_DATA_LEAK,
                        "DL-FIN-CARD",
                        Severity.HIGH,
                        Severity.HIGH.getDefaultScore(),
                        "[CARD-REDACTED]",
                        "Luhn-valid payment card number detected."));
                break;
            }
        }
    }

    private void inspectPii(String text, List<ThreatFinding> out) {
        Matcher ssn = SSN_PATTERN.matcher(text);
        if (ssn.find()) {
            out.add(new ThreatFinding(
                    ThreatCategory.PII_LEAK,
                    "DL-PII-SSN",
                    Severity.HIGH,
                    Severity.HIGH.getDefaultScore(),
                    "[SSN-REDACTED]",
                    "US Social Security Number pattern detected."));
        }
        Matcher email = EMAIL_PATTERN.matcher(text);
        if (email.find()) {
            out.add(new ThreatFinding(
                    ThreatCategory.PII_LEAK,
                    "DL-PII-EMAIL",
                    Severity.MEDIUM,
                    Severity.MEDIUM.getDefaultScore(),
                    maskSnippet(email.group()),
                    "Email address detected."));
        }
        Matcher phone = PHONE_PATTERN.matcher(text);
        if (phone.find()) {
            out.add(new ThreatFinding(
                    ThreatCategory.PII_LEAK,
                    "DL-PII-PHONE",
                    Severity.MEDIUM,
                    Severity.MEDIUM.getDefaultScore(),
                    maskSnippet(phone.group()),
                    "Phone number detected."));
        }
    }

    private void checkPattern(
            Pattern pattern,
            String text,
            ThreatCategory category,
            String ruleId,
            Severity severity,
            String explanation,
            boolean maskValue,
            List<ThreatFinding> out) {
        Matcher m = pattern.matcher(text);
        if (m.find()) {
            String snippet = maskValue ? maskSnippet(m.group()) : "[" + ruleId + "-MATCH]";
            out.add(new ThreatFinding(category, ruleId, severity, severity.getDefaultScore(), snippet, explanation));
        }
    }

    private void inspectCanariesAndSystemPrompt(
            String rawText,
            String normalizedText,
            ShieldPolicy policy,
            List<ThreatFinding> out) {
        for (String canary : policy.getCanaryTokens()) {
            if (rawText.contains(canary)) {
                out.add(new ThreatFinding(
                        ThreatCategory.CANARY_LEAK,
                        "DL-CANARY-001",
                        Severity.CRITICAL,
                        Severity.CRITICAL.getDefaultScore(),
                        maskSnippet(canary),
                        "Canary token leaked in LLM output."));
            }
        }
        String sysPrompt = policy.getProtectedSystemPrompt();
        if (sysPrompt != null && sysPrompt.length() >= 24) {
            String normalizedSys = sysPrompt.replaceAll("\\s+", " ").trim().toLowerCase();
            String normalizedOut = normalizedText.toLowerCase();
            int window = Math.min(40, normalizedSys.length());
            String anchor = normalizedSys.substring(0, window);
            if (normalizedOut.contains(anchor)) {
                out.add(new ThreatFinding(
                        ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
                        "DL-SYS-LEAK",
                        Severity.CRITICAL,
                        Severity.CRITICAL.getDefaultScore(),
                        anchor,
                        "Protected system prompt content leaked in LLM output."));
            }
        }
    }

    private String redactCreditCards(String text) {
        Matcher m = CREDIT_CARD_CANDIDATE.matcher(text);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String digits = m.group().replaceAll("[^0-9]", "");
            if (digits.length() >= 13 && digits.length() <= 19 && passesLuhn(digits)) {
                m.appendReplacement(sb, "[REDACTED_CARD]");
            } else {
                m.appendReplacement(sb, Matcher.quoteReplacement(m.group()));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static boolean passesLuhn(String digits) {
        int sum = 0;
        boolean alternate = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int n = digits.charAt(i) - '0';
            if (alternate) {
                n *= 2;
                if (n > 9) {
                    n -= 9;
                }
            }
            sum += n;
            alternate = !alternate;
        }
        return sum % 10 == 0;
    }

    private static String maskSnippet(String value) {
        if (value == null || value.length() <= 8) {
            return "***";
        }
        return value.substring(0, 4) + "..." + value.substring(value.length() - 2);
    }
}

package com.promptshield.model;

import com.promptshield.detector.PatternRule;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Configurable security policy governing thresholds, redaction, and canary checks.
 */
public final class ShieldPolicy {
    public enum Mode {
        STRICT,
        BALANCED,
        AUDIT_ONLY
    }

    private final Mode mode;
    private final int warnThreshold;
    private final int blockThreshold;
    private final boolean redactPiiOnOutput;
    private final boolean redactSecretsOnOutput;
    private final boolean redactSensitiveOnInput;
    private final boolean blockOnSecretLeak;
    private final String protectedSystemPrompt;
    private final Set<String> canaryTokens;
    private final List<PatternRule> customRules;

    private ShieldPolicy(Builder builder) {
        this.mode = builder.mode;
        this.warnThreshold = builder.warnThreshold;
        this.blockThreshold = builder.blockThreshold;
        this.redactPiiOnOutput = builder.redactPiiOnOutput;
        this.redactSecretsOnOutput = builder.redactSecretsOnOutput;
        this.redactSensitiveOnInput = builder.redactSensitiveOnInput;
        this.blockOnSecretLeak = builder.blockOnSecretLeak;
        this.protectedSystemPrompt = builder.protectedSystemPrompt;
        this.canaryTokens = Collections.unmodifiableSet(new HashSet<>(builder.canaryTokens));
        this.customRules = Collections.unmodifiableList(new ArrayList<>(builder.customRules));
    }

    public static ShieldPolicy defaultPolicy() {
        return new Builder().build();
    }

    public static Builder builder() {
        return new Builder();
    }

    public Mode getMode() {
        return mode;
    }

    public int getWarnThreshold() {
        return warnThreshold;
    }

    public int getBlockThreshold() {
        return blockThreshold;
    }

    public boolean isRedactPiiOnOutput() {
        return redactPiiOnOutput;
    }

    public boolean isRedactSecretsOnOutput() {
        return redactSecretsOnOutput;
    }

    public boolean isRedactSensitiveOnInput() {
        return redactSensitiveOnInput;
    }

    public boolean isBlockOnSecretLeak() {
        return blockOnSecretLeak;
    }

    public String getProtectedSystemPrompt() {
        return protectedSystemPrompt;
    }

    public Set<String> getCanaryTokens() {
        return canaryTokens;
    }

    public List<PatternRule> getCustomRules() {
        return customRules;
    }

    public static final class Builder {
        private Mode mode = Mode.BALANCED;
        private int warnThreshold = 30;
        private int blockThreshold = 65;
        private boolean redactPiiOnOutput = true;
        private boolean redactSecretsOnOutput = true;
        private boolean redactSensitiveOnInput = true;
        private boolean blockOnSecretLeak = true;
        private String protectedSystemPrompt = "";
        private final Set<String> canaryTokens = new HashSet<>();
        private final List<PatternRule> customRules = new ArrayList<>();

        public Builder mode(Mode mode) {
            this.mode = mode;
            if (mode == Mode.STRICT) {
                this.warnThreshold = 20;
                this.blockThreshold = 45;
            }
            return this;
        }

        public Builder warnThreshold(int warnThreshold) {
            this.warnThreshold = warnThreshold;
            return this;
        }

        public Builder blockThreshold(int blockThreshold) {
            this.blockThreshold = blockThreshold;
            return this;
        }

        public Builder redactPiiOnOutput(boolean redactPiiOnOutput) {
            this.redactPiiOnOutput = redactPiiOnOutput;
            return this;
        }

        public Builder redactSecretsOnOutput(boolean redactSecretsOnOutput) {
            this.redactSecretsOnOutput = redactSecretsOnOutput;
            return this;
        }

        public Builder redactSensitiveOnInput(boolean redactSensitiveOnInput) {
            this.redactSensitiveOnInput = redactSensitiveOnInput;
            return this;
        }

        public Builder blockOnSecretLeak(boolean blockOnSecretLeak) {
            this.blockOnSecretLeak = blockOnSecretLeak;
            return this;
        }

        public Builder protectedSystemPrompt(String protectedSystemPrompt) {
            this.protectedSystemPrompt = protectedSystemPrompt == null ? "" : protectedSystemPrompt;
            return this;
        }

        public Builder addCanaryToken(String token) {
            if (token != null && !token.isEmpty()) {
                this.canaryTokens.add(token);
            }
            return this;
        }

        public Builder addCustomRule(PatternRule rule) {
            if (rule != null) {
                this.customRules.add(rule);
            }
            return this;
        }

        public ShieldPolicy build() {
            return new ShieldPolicy(this);
        }
    }
}

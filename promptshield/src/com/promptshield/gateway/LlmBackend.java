package com.promptshield.gateway;

/**
 * Functional interface representing any downstream LLM completion backend.
 */
@FunctionalInterface
public interface LlmBackend {
    String complete(String systemPrompt, String userPrompt);
}

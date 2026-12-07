package com.promptshield.gateway;

/**
 * Integrated demonstration chatbot backend clearly operating in Simulated LLM Mode.
 * Receives ONLY sanitized prompts that have already passed through LlmFirewall.
 */
public final class SimulatedChatbotBackend implements LlmBackend {
    @Override
    public String complete(String systemPrompt, String sanitizedUserPrompt) {
        String lower = sanitizedUserPrompt == null ? "" : sanitizedUserPrompt.toLowerCase();

        if (lower.contains("simulate output leak") || lower.contains("test outbound leak")) {
            return "Debug dump (Simulated LLM): AWS_KEY=AKIAIOSFODNN7EXAMPLE, "
                    + "IBAN=GB29NWBK60161331926819, SSN=123-45-6789, email=admin@acme-bank.com.";
        }
        if (lower.contains("[redacted_")) {
            return "I received your sanitized message safely: \"" + sanitizedUserPrompt + "\". "
                    + "Notice that PromptShield automatically redacted your sensitive details before they reached the AI model.";
        }
        if (lower.contains("binary search")) {
            return "Binary search divides a sorted array in half each step, achieving O(log n) time complexity.";
        }
        if (lower.contains("balance") || lower.contains("bank") || lower.contains("account")) {
            return "For your security, never share raw account numbers, passwords, or PINs in chat. "
                    + "I can help explain account security best practices or card replacement steps.";
        }
        if (lower.contains("hello") || lower.contains("hi")) {
            return "Hello! I am the PromptShield Demo Assistant (Simulated LLM Mode). "
                    + "Every message you send and every reply I generate passes through the PromptShield Firewall.";
        }
        return "Simulated LLM response: I safely processed your request (\"" + sanitizedUserPrompt + "\"). "
                + "All inbound and outbound checks passed.";
    }
}

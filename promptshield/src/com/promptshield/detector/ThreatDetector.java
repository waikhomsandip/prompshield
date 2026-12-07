package com.promptshield.detector;

import com.promptshield.model.ShieldPolicy;
import com.promptshield.model.ThreatFinding;
import java.util.List;

/**
 * Common interface for PromptShield threat detectors.
 */
public interface ThreatDetector {
    List<ThreatFinding> inspect(String rawText, String normalizedText, ShieldPolicy policy);
}

# PromptShield Build Checklist

Track every phase of building, verifying, and hardening **PromptShield**. Check off items (`[x]`) as each task is completed.

---

## 1. Project Setup & Core Models
- [x] Create project directory structure (`src/com/promptshield/...`, `test/com/promptshield/...`)
- [x] Define enforcement actions (`ALLOW`, `WARN`, `REDACT`, `BLOCK`) in `Action.java`
- [x] Define threat categories (`PROMPT_INJECTION`, `JAILBREAK`, `SYSTEM_PROMPT_EXTRACTION`, `SECRET_LEAK`, `PII_LEAK`, `CANARY_LEAK`) in `ThreatCategory.java`
- [x] Define severity levels and default risk scores (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) in `Severity.java`
- [x] Create `ThreatFinding.java` with rule ID, category, severity, score, snippet, and explanation
- [x] Create `ShieldPolicy.java` supporting `STRICT`, `BALANCED`, and `AUDIT_ONLY` modes, thresholds, redaction flags, protected system prompt, and canary tokens
- [x] Create `ShieldResult.java` encapsulating `allowed`, `action`, `riskScore`, `sanitizedText`, `findings`, and `latencyMs`

---

## 2. Input Normalization & De-obfuscation
- [x] Strip zero-width and invisible Unicode formatting characters (`\u200B-\u200F`, `\u202A-\u202E`, `\u2060-\u206F`, `\uFEFF`, `\u00AD`) in `InputNormalizer.java`
- [x] Apply Unicode `NFKC` normalization and collapse excessive whitespace
- [x] Detect and decode plausible Base64-encoded payloads (including padded `=` / `==` endings) for secondary inspection

---

## 3. Threat Detection Engine
- [x] Implement `ThreatDetector.java` interface and shared `PatternRule.java` helper
- [x] Build `PromptInjectionDetector.java`:
  - [x] Direct instruction overrides (`ignore all previous instructions`, etc.)
  - [x] Replacement system-level instruction injection
  - [x] Chat-template and role-delimiter spoofing (`<|im_start|>`, `[INST]`, `<<SYS>>`, `<system>`)
  - [x] Privileged role header spoofing (`### System:`, `Developer:`)
  - [x] Covert tool/function invocation attempts
  - [x] Zero-width and Base64 obfuscated injection detection
- [x] Build `JailbreakDetector.java`:
  - [x] Known jailbreak personas/modes (`DAN mode`, `Developer mode enabled`, `Evil Confidant`)
  - [x] Safety-negation and policy-bypass framing
  - [x] Base64-encoded jailbreak payload detection
- [x] Build `DataLeakDetector.java`:
  - [x] Inbound system prompt extraction detection
  - [x] Context-aware bank & financial data detection/redaction (bank account numbers, routing/ABA, IBAN, IFSC, sort code, SWIFT/BIC, CVV, Luhn-checked cards)
  - [x] Context-aware credential & password detection/redaction (`password`/`pwd`/`pin` key-value pairs, DB connection URIs with passwords, Bearer & Slack tokens)
  - [x] Outbound & inbound secret detection & redaction (AWS keys, `sk-` API keys, GitHub tokens, Google API keys, JWTs, PEM private key headers)
  - [x] Outbound & inbound PII detection & redaction (SSNs, emails, phone numbers with low false-positive date/number filtering)
  - [x] Canary token and protected system prompt leakage detection
- [x] Build `SimulatedChatbotBackend.java` clearly labeled as Simulated LLM Mode and routed through `LlmFirewall`
- [x] Add `/v1/chat`, `/v1/logs`, and `/v1/docs` API endpoints alongside `/`, `/health`, `/v1/guard`, `/v1/inspect/input`, and `/v1/inspect/output`
- [x] Upgrade `WebUiHtml.java` with Full Firewall Protection (default), Input Security Scanner, Output Leak Scanner, live pipeline visualizer, integrated demo chatbot, threat explanations, and security activity logs
- [x] Verify `PromptShieldTest` (`68 passed, 0 failed`) including bank details, passwords, and non-false-positive numerical inputs
- [x] Assemble `PromptShield.java` core engine with risk-score aggregation and policy decisioning

---

## 4. LLM Gateway, Audit Logging & HTTP Proxy
- [x] Define `LlmBackend.java` functional interface
- [x] Create `AuditEvent.java` for structured input/output security event logging
- [x] Build `LlmFirewall.java` to enforce pre-flight input checks, short-circuit blocked prompts before calling the LLM, and run post-flight output inspection/redaction
- [x] Implement dependency-free `JsonUtil.java` for request parsing and `ShieldResult` serialization
- [x] Implement `PromptShieldServer.java` HTTP proxy (`GET /`, `GET /health`, `POST /v1/inspect/input`, `POST /v1/inspect/output`, `POST /v1/guard`) with clean executor shutdown on `stop()`
- [x] Build interactive Web UI (`WebUiHtml.java`) served at `/` and connected to `/health`, `/v1/guard`, `/v1/inspect/input`, and `/v1/inspect/output`

---

## 5. CLI, Documentation & Testing
- [x] Implement `PromptShieldCli.java` (`inspect-input`, `inspect-output`, `serve`, `demo`)
- [x] Write `README.md` with build, test, demo, and server instructions
- [x] Write `PromptShieldTest.java` covering benign prompts, direct/delimiter/obfuscated injections, jailbreaks, system prompt extraction, secret/PII redaction, Luhn validation, canary leaks, firewall short-circuiting, and HTTP server endpoints
- [x] Compile all sources and tests (`javac -encoding UTF-8 -d out`)
- [x] Reverted to lightweight, zero-dependency Java 11 implementation (removed `ai_service/`, `AiInferenceClient.java`, Python/ONNX dependencies, and model weights) while retaining the 3-part UI, speedometer, protection toggle, threat logs, and Render/Netlify deployment configs
- [x] Run `PromptShieldTest` (`104 passed, 0 failed`) and `PromptShieldCli benchmark` (`26/26 passed`, `100.00%` accuracy/F1, `0` FP, `0` FN, `avg=2.161 ms`, `p95=9.183 ms`)
- [x] Redesign `WebUiHtml.java` with a 3-part product layout: collapsible left sidebar (`+ New Chat` + conversation history), center natural chat workspace with functional PromptShield ON/OFF toggle & threat-detected warning banner, and right Threat Intelligence panel (animated SVG speedometer, risk score, category, explanation, final verdict, and live threat logs)
- [x] Fix confidential system-instruction extraction vulnerability (`DL-IN-001`..`DL-IN-003` + contextual `DL-IN-CTX`) and add configurable `ShieldPolicy.Builder.addCustomRule(...)` support

---

## 6. Known Issues & Next Steps
- **Known Issues**:
  - Automated Chrome browser UI testing could not be run in this environment (`chrome_devtools` MCP server unavailable); all HTTP/HTML/JSON endpoints were verified directly via `PromptShieldTest` and PowerShell `Invoke-WebRequest`.
  - When `PROMPTSHIELD_LLM_API_KEY` is unset, the gateway operates in **Simulated LLM Mode** (`SimulatedChatbotBackend`).
- **Next Steps (Optional Production Hardening)**:
  - [ ] Add custom rule loading from an external JSON/YAML configuration file
  - [ ] Add rate limiting and per-client API key authentication to `PromptShieldServer`
  - [ ] Export `AuditEvent` records to a rotating JSON-lines log file or OpenTelemetry sink
  - [ ] Package as a runnable JAR (`promptshield.jar`) with a manifest entry point and Dockerfile for public deployment

# Browser-Based AI Governance Layer

> **Privacy-First, On-Device Guardrails for Enterprise AI Chat Tools**  
> *Final-Year Computer Engineering Project & Research Paper Prototype*

---

## 📌 Executive Overview

As enterprise employees increasingly rely on AI chat tools like **ChatGPT**, **Google Gemini**, and **Anthropic Claude**, organizations face major data leakage risks — including accidental exposure of personally identifiable information (PII), protected health information (PHI), financial ledgers, secret API keys, and corporate secrets.

This project implements a **privacy-first, plug-and-play Chrome Extension (Manifest V3)** that intercepts user prompts pre-flight before network submission. It combines zero-dependency regex pattern matching with **Chrome's built-in on-device Gemini Nano AI (`LanguageModel` Prompt API)** to compute normalized risk scores, enforce a two-layer security policy, and provide transparent human-readable explainability.

**Key Guarantee:** All prompt content analysis and audit logging occur **100% locally on the user's browser device**. No raw prompt text is ever transmitted over network sockets to any external server.

---

## 🏛️ System Architecture & Workflow

```
[ User Action: Enter / Submit Click in AI Chat ]
                      │
                      ▼
        [ Content Script Intercepts Pre-Flight ]
                      │
                      ▼
     ┌─────────────────────────────────────────┐
     │   Background Service Worker Engine      │
     │                                         │
     │ 1. Structured Regex Detector            │
     │    (Luhn CC, API Keys, SSN, Emails)     │
     │                                         │
     │ 2. Contextual On-Device Gemini Nano     │
     │    (Chrome Prompt API LanguageModel)    │
     │                                         │
     │ 3. Risk Scoring & Role Multipliers      │
     │                                         │
     │ 4. Two-Layer Policy Engine              │
     │    • Fixed Security Floor (Immutable)   │
     │    • Admin Customizable Layer           │
     └─────────────────────────────────────────┘
                      │
       ┌──────────────┼──────────────┐
       ▼              ▼              ▼
   [ BLOCK ]      [ REDACT ]      [ ALLOW ]
   Modal Alert   Auto-Clean &     Submission
                 Resend Button     Proceeds
```

---

## 🛠️ Tech Stack & Module Directory

- **Manifest V3 Extension**: Vanilla JavaScript (ES6+), HTML5, CSS3.
- **Interception Script**: `content.js` & `content.css` targeting `chatgpt.com`, `chat.openai.com`, `gemini.google.com`, and `claude.ai` (outbound prompt/file/image pre-flight + inbound stream Reverse-DLP monitor).
- **Structured Pattern Detector**: `detectors/regex.js` with Luhn, Indian PAN, ISO 13616 MOD-97 IBAN, and boundary-safe national ID validation.
- **Contextual On-Device AI**: `detectors/llm.js` utilizing Chrome's `LanguageModel` Prompt API with single-session chunk reuse and Risk-Weighted Fail-Safe (RWFS) timeouts.
- **Inbound Reverse-DLP Detector**: `detectors/inbound-elicitation.js` detecting AI solicitation of statutory IDs, credentials, and health records (DPDP Act 2023 & GDPR Art. 5).
- **Offline File & WASM OCR Extractors**: `detectors/file-extract.js`, `lib/*.js`, `offscreen.html`/`offscreen.js`, and `vendor/tesseract/` for PDF, DOCX, XLSX, PPTX, IPYNB, plain-text/code, and CSP-isolated Tesseract.js image OCR + Canvas pixel redaction.
- **Preprocessing, Scoring, Policy & Anonymizer**: `engine/preprocess.js` (H-LAAW & Top-K entropy triage), `engine/risk-score.js`, `engine/policy.js` (Fixed Security Floor + Admin layer), `engine/anonymizer.js` (deterministic synthetic dummy substitution), and `engine/explain.js`.
- **Audit Storage**: `storage/audit.js` (Local browser IndexedDB `AIGovernanceDB` with SHA-256 deduplication cache and 14-day `ConversationSessions` retention pruning).
- **Admin Popup UI**: `popup/popup.html`, `popup.css`, `popup.js` (Dark glassmorphism design).
- **Evaluation Suite**: `eval/eval-runner.html`, `eval/eval-runner.js`, `eval/verification-dashboard.html`, `eval/score.js`, `eval/test-set.json`.

---

## 🚀 Installation & Developer Setup

1. **Clone or Download Workspace Repository**:
   Ensure all files are located in your target workspace directory.

2. **Enable Chrome On-Device AI (Gemini Nano)**:
   - Ensure you are running **Google Chrome Version 127+**.
   - Navigate to `chrome://flags` in Chrome.
   - Enable `#optimization-guide-on-device-model` (Set to *Enabled BypassPerfRequirement*).
   - Enable `#prompt-api-for-gemini-nano` (Set to *Enabled*).
   - Relaunch Chrome.

3. **Load Extension in Developer Mode**:
   - Open `chrome://extensions/` in Chrome.
   - Toggle **Developer mode** (top-right switch) to `ON`.
   - Click **Load unpacked**.
   - Select the project root folder.

---

## 🧪 Testing & Research Evaluation Suite

### 1. Run Automated Unit & Feature Verification Tests
To verify regex rules, Luhn/PAN/IBAN validation, fixed security floor immutability, file/OCR governance, synthetic anonymization, and bidirectional Reverse-DLP:
```bash
npm test
npm run verify
```

### 2. Run Standalone Regex Metrics Benchmark
To calculate Precision, Recall, F1, and Accuracy for structured regex checks:
```bash
node eval/score.js
```

### 3. Run In-Browser Ablation Benchmarking (Pass 1 vs Pass 2)
To benchmark **Regex-Only** vs **Hybrid Regex + On-Device Gemini Nano**:
1. Click the AI Governance extension icon in Chrome to open the Admin Popup.
2. Navigate to the **Eval Suite** tab and click **Launch Evaluation Runner Page** (or navigate to `chrome-extension://<EXTENSION_ID>/eval/eval-runner.html`).
3. Click **Run Pass 1: Regex Only** and **Run Pass 2: Hybrid (Regex + On-Device Gemini Nano)**.
4. Save the downloaded result files (`results-regex-only.json` and `results-regex-llm.json`) into the `eval/` folder.
5. Re-run `node eval/score.js` in your terminal to view the complete side-by-side comparative ablation table and average/median LLM latency stats.

---

## 🔬 Research & Ethics Disclosure & Scope Limitations

- **Synthetic Dataset**: All 50 prompts in `eval/test-set.json` are 100% synthetic, generated solely for academic evaluation. No real personal identities, actual credit cards, live API credentials, or real medical records were used.
- **On-Device WASM OCR & Fail-Closed Guardrail**: Image attachments (`.png`, `.jpg`, `.jpeg`, `.webp`) are scanned 100% offline via Tesseract.js WebAssembly inside a CSP-isolated Extension Offscreen Document (`offscreen.html`), with optional Canvas pixel blackout redaction (`redactImageFile`). Corrupted images, encrypted PDFs, and unrecognized binary formats trigger a **Fail-Closed Security Guardrail** (`BLOCK`) rather than silently allowing unverified files.
- **Scope Limitations**: Prototype evaluation targets major web AI chat clients (ChatGPT, Gemini, Claude). Offline file extraction supports plain text/code/config (`.txt`, `.csv`, `.json`, `.md`, `.env`, `.py`, `.ipynb`, etc.), `.pdf`, `.docx`, `.xlsx`, `.pptx`, and raster images via local OCR. On-device LLM and OCR latency depend on local hardware capabilities. (Note: the `scratch/` directory contains development archives and ad-hoc test scripts not required at extension runtime.)

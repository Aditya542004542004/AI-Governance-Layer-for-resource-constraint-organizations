# SENTINEDGE — Browser-Based AI Governance Layer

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
     │ Background Service Worker Coordinator   │
     │                                         │
     │ 1. Structured Regex Detector            │
     │    (Luhn CC, API Keys, SSN, Emails)     │
     │                                         │
     │ 2. Local Prompt API via extension page  │
     │    (offscreen document; never SW API)   │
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
- **Interception Script**: `content.js` & `content.css` targeting `chatgpt.com`, `chat.openai.com`, `gemini.google.com`, and `claude.ai`.
- **Structured Pattern Detector**: `detectors/regex.js` with Luhn algorithm validation.
- **Contextual On-Device AI**: `detectors/llm.js` utilizing Chrome's `LanguageModel` Prompt API.
- **Prompt API execution context**: the MV3 service worker brokers Gemini Nano requests to the extension's offscreen document. Chrome Prompt API availability and model readiness still depend on the installed Chrome build and device.
- **Risk Scoring Engine**: `engine/risk-score.js` (Normalized 0–100 score incorporating role weights and domain trust multipliers).
- **Two-Layer Policy Engine**: `engine/policy.js` (Fixed Security Floor + Admin Customizable threshold layer).
- **Explanation Generator**: `engine/explain.js` (Transparent user next-step advice).
- **Audit Storage**: `storage/audit.js` (Local browser IndexedDB `AIGovernanceDB`).
- **Admin Popup UI**: `popup/popup.html`, `popup.css`, `popup.js` (Dark glassmorphism design).
- **Evaluation Suite**: `eval/eval-runner.html`, `eval/eval-runner.js`, `eval/score.js`, `eval/test-set.json`.

---

## 🚀 Installation & Developer Setup

1. **Clone or Download Workspace Repository**:
   Ensure all files are located in your target workspace directory.

2. **Check Chrome On-Device AI (Gemini Nano)**:
   - Use a Chrome version that exposes the Prompt API and check `LanguageModel.availability()` in the extension's verification page.
   - Model availability is not guaranteed by a Chrome version number or a flag; Chrome may need to download the model. Until available, policy uses the clearly marked local Regex-only mode. Unexpected analysis errors fail closed.

3. **Load Extension in Developer Mode**:
   - Open `chrome://extensions/` in Chrome.
   - Toggle **Developer mode** (top-right switch) to `ON`.
   - Click **Load unpacked**.
   - Select the project root folder.

---

## 🧪 Testing & Research Evaluation Suite

### 1. Run Automated Tests
```bash
npm test
npm run verify
```
The test suite includes local fallback, multi-file scanning, governance response validation, redaction guards, fixed-floor enforcement, and supported file extraction checks.

### 2. Validate JavaScript Syntax
```bash
Get-ChildItem -Recurse -File -Filter *.js | ForEach-Object { node --check $_.FullName }
```

### 3. Run Standalone Regex Metrics Benchmark
To calculate Precision, Recall, F1, and Accuracy for structured regex checks:
```bash
node eval/score.js
```

### 4. Run In-Browser Ablation Benchmarking (Pass 1 vs Pass 2)
To benchmark **Regex-Only** vs **Hybrid Regex + On-Device Gemini Nano**:
1. Click the AI Governance extension icon in Chrome to open the Admin Popup.
2. Navigate to the **Eval Suite** tab and click **Launch Evaluation Runner Page** (or navigate to `chrome-extension://<EXTENSION_ID>/eval/eval-runner.html`).
3. Click **Run Pass 1: Regex Only** and **Run Pass 2: Hybrid (Regex + On-Device Gemini Nano)**.
4. Save the downloaded result files (`results-regex-only.json` and `results-regex-llm.json`) into the `eval/` folder.
5. Re-run `node eval/score.js` in your terminal to view the complete side-by-side comparative ablation table and average/median LLM latency stats.

---

## 🔬 Research & Ethics Disclosure & Scope Limitations

- **Synthetic Dataset**: All 50 prompts in `eval/test-set.json` are 100% synthetic, generated solely for academic evaluation. No real personal identities, actual credit cards, live API credentials, or real medical records were used.
- **Fail-Closed Image, File & Audit Guardrail**: Images are screened using on-device OCR in the extension offscreen document. OCR or extraction errors, encrypted PDFs, unrecognized binary formats, and failed local audit writes cannot authorize an upload. A visual-only image is allowed only after OCR completes successfully. Sensitive image redaction must paint at least one verified blackout box and produce a distinct sanitized image or the original remains blocked.
- **Metadata Sync**: Not implemented. No remote backend or synchronization endpoint is configured; settings and audit data remain local.
- **Scope Limitations**: Prototype evaluation targets major web AI chat clients (ChatGPT, Gemini, Claude). Offline extraction is implemented for text/CSV and common document formats including PDF, DOCX, XLSX, and PPTX; image screening uses local OCR. Unsupported, encrypted, or unscannable inputs fail closed. On-device model execution remains dependent on Chrome/device support.

## 🧭 Manual Chrome Integration Checklist

Live integration was not exercised as part of the automated Node.js test run. After loading the unpacked extension, verify each supported chat site independently:

1. **ChatGPT (`chatgpt.com`)**: submit a clean prompt (allow); use a synthetic email (review redaction, then submit only the sanitized prompt); use a synthetic API key (block); confirm Cancel never submits.
2. **Gemini (`gemini.google.com`)**: repeat the clean/redact/block cases; check the extension's Prompt API status and confirm the UI marks Regex-only mode when Nano is unavailable.
3. **Claude (`claude.ai`)**: repeat the clean/redact/block cases and verify no duplicate submission after Retry.
4. **Files**: attach synthetic samples of PDF, DOCX, XLSX, PPTX, TXT, and CSV; attach a text-bearing image and a visual-only image. Confirm each file is scanned, every file in a batch receives a decision, and redacted documents are replaced by `.redacted.txt` copies.
5. **Failure paths**: with the service worker stopped/restarted, simulate analysis errors and invalid responses where possible; confirm the security error modal offers Retry and Cancel and that originals remain unattached. Verify image/document redaction failures do not attach originals.
6. **Persistence**: change a setting, close/reopen the popup, and verify it persists. Confirm Metadata Sync remains disabled/unavailable. Check local audit/conversation entries and retention behavior in the dashboard.

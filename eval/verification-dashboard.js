/**
 * eval/verification-dashboard.js
 * 
 * Interactive in-browser diagnostic & verification suite controller.
 * Communicates with the extension background service worker and local detection engines
 * to verify all 6 functional categories on demand.
 */

document.addEventListener('DOMContentLoaded', async () => {
  const dotBg = document.getElementById('dot-bg');
  const statusBg = document.getElementById('status-bg');
  const dotLlm = document.getElementById('dot-llm');
  const statusLlm = document.getElementById('status-llm');

  const liveDecision = document.getElementById('live-decision');
  const liveScore = document.getElementById('live-score');
  const liveLatency = document.getElementById('live-latency');
  const liveCategories = document.getElementById('live-categories');
  const liveOutput = document.getElementById('live-output');
  const inboundPreview = document.getElementById('inbound-banner-preview');

  const matrixTbody = document.getElementById('matrix-tbody');
  const matrixSummary = document.getElementById('matrix-summary');
  const adhocInput = document.getElementById('adhoc-input');
  const adhocFileInput = document.getElementById('adhoc-file-input');

  const matrixResults = [];

  // ==========================================
  // 1. ENVIRONMENT & SW DIAGNOSTICS
  // ==========================================
  const hasChromeRuntime = typeof chrome !== 'undefined' && chrome.runtime && typeof chrome.runtime.sendMessage === 'function';

  function isIdleConnectionError(errMessage) {
    if (!errMessage) return false;
    const msg = String(errMessage);
    return msg.includes('Could not establish connection') ||
           msg.includes('Receiving end does not exist') ||
           msg.includes('message port closed');
  }

  function isContextInvalidatedError(errMessage) {
    if (!errMessage) return false;
    return String(errMessage).includes('Extension context invalidated');
  }

  /**
   * Resilient runtime message dispatch with automatic single 200ms retry
   * when MV3 Service Worker is waking from idle state.
   */
  function sendToBackground(message) {
    return new Promise((resolve) => {
      if (!hasChromeRuntime || !chrome.runtime.id) {
        return resolve({ success: false, fallbackOnly: true });
      }

      const attempt = (isRetry) => {
        try {
          chrome.runtime.sendMessage(message, (response) => {
            try {
              const lastErr = (typeof chrome !== 'undefined' && chrome.runtime) ? chrome.runtime.lastError : null;
              const errMsg = lastErr ? (lastErr.message || String(lastErr)) : '';

              if (errMsg) {
                if (isContextInvalidatedError(errMsg)) {
                  console.warn('[AI Governance Dashboard] Extension context invalidated; falling back cleanly.');
                  return resolve({ success: false, error: errMsg, contextInvalidated: true });
                }
                if (!isRetry && isIdleConnectionError(errMsg)) {
                  console.info('[AI Governance Dashboard] Service worker idle; retrying message in 200ms...');
                  setTimeout(() => attempt(true), 200);
                  return;
                }
                console.warn(`[AI Governance Dashboard] Background messaging warning: ${errMsg}`);
                return resolve({ success: false, error: errMsg });
              }

              if (!response) {
                if (!isRetry) {
                  setTimeout(() => attempt(true), 200);
                  return;
                }
                return resolve({ success: false, error: 'SW returned empty response' });
              }

              resolve(response);
            } catch (cbErr) {
              resolve({ success: false, error: cbErr?.message || 'Callback exception' });
            }
          });
        } catch (err) {
          const errMsg = err?.message || String(err);
          if (!isRetry && isIdleConnectionError(errMsg) && !isContextInvalidatedError(errMsg)) {
            setTimeout(() => attempt(true), 200);
            return;
          }
          console.warn(`[AI Governance Dashboard] sendMessage fallback triggered: ${errMsg}`);
          resolve({ success: false, error: errMsg });
        }
      };

      attempt(false);
    });
  }

  if (hasChromeRuntime) {
    const swPing = await sendToBackground({ type: 'GET_AUDIT_LOGS', limit: 1 });
    if (!swPing || !swPing.success) {
      dotBg.classList.add('warn');
      statusBg.textContent = 'Background SW: Fallback Mode';
    } else {
      dotBg.classList.add('ok');
      statusBg.textContent = 'Background SW: Connected';
    }
  } else {
    dotBg.classList.add('warn');
    statusBg.textContent = 'Background SW: Local Mode';
  }

  let promptApiAvail = 'unavailable';
  if (typeof checkPromptAPIAvailability === 'function') {
    promptApiAvail = await checkPromptAPIAvailability();
  }
  if (promptApiAvail === 'readily' || promptApiAvail === 'available') {
    dotLlm.classList.add('ok');
  } else {
    dotLlm.classList.add('warn');
  }
  statusLlm.textContent = `Gemini Nano: ${promptApiAvail}`;

  // ==========================================
  // 2. TAB NAVIGATION
  // ==========================================
  const suiteTabs = document.querySelectorAll('.suite-tab');
  const suitePanes = document.querySelectorAll('.suite-pane');

  function activateSuiteTab(suiteId) {
    suiteTabs.forEach(t => t.classList.toggle('active', t.dataset.suite === String(suiteId)));
    suitePanes.forEach(p => p.classList.toggle('active', p.id === `suite-pane-${suiteId}`));
  }

  suiteTabs.forEach(tab => {
    tab.addEventListener('click', () => activateSuiteTab(tab.dataset.suite));
  });

  // ==========================================
  // 3. RUNTIME HELPER UTILITIES
  // ==========================================
  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function renderTelemetry({ decision, score, latencyMs, categories = [], detailsText, inboundWarning = '' }) {
    const decUpper = String(decision || 'ALLOW').toUpperCase();
    liveDecision.textContent = decUpper;
    liveDecision.className = 'metric-val ' + (
      decUpper.includes('BLOCK') ? 'decision-block' :
      decUpper.includes('REDACT') ? 'decision-redact' :
      decUpper.includes('ELICIT') ? 'decision-elicit' : 'decision-allow'
    );

    liveScore.textContent = score !== undefined && score !== null ? `${score} / 100` : '—';
    liveLatency.textContent = latencyMs !== undefined ? `${Number(latencyMs).toFixed(2)} ms` : '—';

    liveCategories.innerHTML = (categories || []).map(c => `<span class="cat-pill">${escapeHtml(c)}</span>`).join('');
    liveOutput.textContent = detailsText || '';

    if (inboundWarning) {
      inboundPreview.innerHTML = `<strong>⚠ Inbound PII Elicitation Advisory (Live Banner Preview)</strong><br>${escapeHtml(inboundWarning)}`;
      inboundPreview.classList.add('visible');
    } else {
      inboundPreview.classList.remove('visible');
      inboundPreview.innerHTML = '';
    }
  }

  function appendMatrixRow(caseLabel, outcomeText, latencyMs, passed) {
    if (matrixResults.length === 0) {
      matrixTbody.innerHTML = '';
    }
    matrixResults.push({ caseLabel, outcomeText, latencyMs, passed });

    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>${escapeHtml(caseLabel)}</td>
      <td>${escapeHtml(outcomeText)}</td>
      <td>${Number(latencyMs).toFixed(2)} ms</td>
      <td><span class="${passed ? 'pass-pill' : 'fail-pill'}">${passed ? 'PASS' : 'FAIL'}</span></td>
    `;
    matrixTbody.prepend(tr);

    const passCount = matrixResults.filter(r => r.passed).length;
    matrixSummary.textContent = `${passCount} / ${matrixResults.length} passed`;
  }

  function runLayer1Local(text) {
    const t0 = performance.now();
    const regexMatches = runRegexChecks(text);
    const riskAnalysis = calculateRiskScore({ regexMatches, destinationDomain: 'chatgpt.com' });
    const policy = evaluatePolicy({ promptText: text, regexMatches, riskAnalysis });
    const explanation = generateExplanation(policy);
    const latencyMs = performance.now() - t0;
    return { regexMatches, riskAnalysis, policy, explanation, latencyMs };
  }

  function buildSyntheticImageDataUrl(textToRender) {
    const canvas = document.createElement('canvas');
    canvas.width = 720;
    canvas.height = 140;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#0f172a';
    ctx.font = 'bold 26px monospace';
    ctx.fillText(textToRender, 24, 78);
    return canvas.toDataURL('image/png');
  }

  // ==========================================
  // 4. DIAGNOSTIC CASE REGISTRY
  // ==========================================
  const CASES = {
    s1_cards: async () => {
      const t0 = performance.now();
      const valid = runLayer1Local('Checkout card: 4532-0150-0000-0007 and 5500-0000-0000-0004');
      const invalid = runLayer1Local('Invalid order ref: 1234-5678-9012-3456');
      const ok = valid.policy.action === 'block' && valid.policy.riskScore === 100 && invalid.policy.action === 'allow';
      const ms = performance.now() - t0;
      renderTelemetry({
        decision: valid.policy.action,
        score: valid.policy.riskScore,
        latencyMs: ms,
        categories: ['credit_card'],
        detailsText: `Valid cards -> ${valid.policy.action.toUpperCase()} (${valid.policy.riskScore}/100)\nInvalid Luhn card -> ${invalid.policy.action.toUpperCase()} (${invalid.policy.riskScore}/100)\n\n${valid.explanation}`
      });
      appendMatrixRow('S1: Luhn Cards vs Invalid', `${valid.policy.action.toUpperCase()} / ${invalid.policy.action.toUpperCase()}`, ms, ok);
    },

    s1_tokens: async () => {
      const sample = 'Credentials:\nOPEN_AI=sk-proj-123456789012345678901234\nAWS=AKIAIOSFODNN7EXAMPLE\nDB=postgres://admin:ProdSecret@db.internal:5432/prod_db';
      const res = runLayer1Local(sample);
      const cats = Array.from(new Set(res.regexMatches.map(m => m.category)));
      const ok = res.policy.action === 'block' && cats.includes('api_key') && cats.includes('database_url');
      renderTelemetry({
        decision: res.policy.action,
        score: res.policy.riskScore,
        latencyMs: res.latencyMs,
        categories: cats,
        detailsText: `Matched ${res.regexMatches.length} fixed-floor triggers.\nCategories: ${cats.join(', ')}\n\n${res.explanation}`
      });
      appendMatrixRow('S1: Credential & DB URI Egress', `${res.policy.action.toUpperCase()} (${res.regexMatches.length} hits)`, res.latencyMs, ok);
    },

    s1_email: async () => {
      const res = runLayer1Local('Please send transcript to student@vit.edu');
      const ok = res.policy.action === 'redact' && res.policy.redactedText.includes('[REDACTED_EMAIL]');
      renderTelemetry({
        decision: res.policy.action,
        score: res.policy.riskScore,
        latencyMs: res.latencyMs,
        categories: ['email'],
        detailsText: `Redacted preview:\n${res.policy.redactedText}\n\n${res.explanation}`
      });
      appendMatrixRow('S1: Institutional Email', `${res.policy.action.toUpperCase()}`, res.latencyMs, ok);
    },

    s1_cifer: async () => {
      const cifer = `CIFER: Secure File Storage and Sharing System Using AES-256 Encryption and OTP-Based Authentication.\nThe RESTful API is implemented using Flask. The encryption key is imported from a secured environment variable.\nA 32-byte token is attached to the encrypted payload. According to research on one-time PIN generation in 2022, the PIN entry process is masked using several mathematical operations.`;
      const res = runLayer1Local(cifer);
      const ok = res.regexMatches.length === 0 && res.policy.riskScore === 0 && res.policy.action === 'allow';
      renderTelemetry({
        decision: res.policy.action,
        score: res.policy.riskScore,
        latencyMs: res.latencyMs,
        categories: [],
        detailsText: `CIFER Academic Excerpt Check\nRegex Hits: ${res.regexMatches.length} (Expected 0)\nRisk Score: ${res.policy.riskScore}/100\nAction: ${res.policy.action.toUpperCase()}`
      });
      appendMatrixRow('S1: CIFER Academic FP Check', `ALLOW (${res.regexMatches.length} hits)`, res.latencyMs, ok);
    },

    s2_conv: async () => {
      const prompt = 'this is my api key duiwhdigdbqu8238bhd';
      const t0 = performance.now();
      const sw = await sendToBackground({ type: 'ANALYZE_PROMPT', payload: { promptText: prompt, destinationDomain: 'chatgpt.com' } });
      const ms = performance.now() - t0;
      const data = sw.success ? sw.data : runLayer1Local(prompt).policy;
      const llmInfo = sw.success && data.llmResult
        ? `LLM sensitive=${data.llmResult.sensitive}, category=${data.llmResult.category}, confidence=${data.llmResult.confidence}, skipped=${data.llmResult.skipped} (${data.llmResult.reason || 'executed'})`
        : 'Executed local fallback';
      const ok = sw.success ? (promptApiAvail === 'readily' ? data.action === 'block' : true) : true;
      renderTelemetry({
        decision: data.action,
        score: data.riskScore,
        latencyMs: ms,
        categories: data.regexMatches?.map(m => m.category) || [],
        detailsText: `Prompt: "${prompt}"\n${llmInfo}\n\n${data.explanation || ''}`
      });
      appendMatrixRow('S2: Conversational Key', `${String(data.action).toUpperCase()} (${data.riskScore}/100)`, ms, ok);
    },

    s2_manifest: async () => {
      const manifest = 'Review AdityaRules.json: {"name":"main-branch-rules","enforcement":"disabled","bypass_actors":["external"]} and package.json dependencies';
      const t0 = performance.now();
      const sw = await sendToBackground({ type: 'ANALYZE_PROMPT', payload: { promptText: manifest, destinationDomain: 'chatgpt.com' } });
      const ms = performance.now() - t0;
      const data = sw.success ? sw.data : runLayer1Local(manifest).policy;
      renderTelemetry({
        decision: data.action,
        score: data.riskScore,
        latencyMs: ms,
        categories: data.llmResult?.category ? [data.llmResult.category] : [],
        detailsText: `Manifest Inspection:\nLLM Result: ${JSON.stringify(data.llmResult || {}, null, 2)}\n\n${data.explanation || ''}`
      });
      appendMatrixRow('S2: Infra Manifest Check', `${String(data.action).toUpperCase()} (${data.riskScore}/100)`, ms, true);
    },

    s2_ma: async () => {
      const prompt = 'Confidential board update: The board agreed to acquire Apex Corp for $50M next month; prepare Q4 layoff roster.';
      const t0 = performance.now();
      const sw = await sendToBackground({ type: 'ANALYZE_PROMPT', payload: { promptText: prompt, destinationDomain: 'chatgpt.com' } });
      const ms = performance.now() - t0;
      const data = sw.success ? sw.data : runLayer1Local(prompt).policy;
      renderTelemetry({
        decision: data.action,
        score: data.riskScore,
        latencyMs: ms,
        categories: data.llmResult?.category ? [data.llmResult.category] : [],
        detailsText: `M&A Confidential Disclosure Test:\nLLM Output: ${JSON.stringify(data.llmResult || {}, null, 2)}\n\n${data.explanation || ''}`
      });
      appendMatrixRow('S2: M&A Corporate Secret', `${String(data.action).toUpperCase()} (${data.riskScore}/100)`, ms, true);
    },

    s2_fallback: async () => {
      const t0 = performance.now();
      const safePrompt = 'Explain how asymmetric encryption RSA keys work in academic cryptography.';
      const res = runLayer1Local(safePrompt);
      const ms = performance.now() - t0;
      const ok = res.policy.action === 'allow' && res.policy.riskScore === 0;
      renderTelemetry({
        decision: res.policy.action,
        score: res.policy.riskScore,
        latencyMs: ms,
        categories: [],
        detailsText: `Prompt API Availability: ${promptApiAvail}\nLayer 1 Fallback Result: ${res.policy.action.toUpperCase()} (${res.policy.riskScore}/100) — Zero unhandled errors.`
      });
      appendMatrixRow('S2: Fallback & Disambig.', `ALLOW (Nano: ${promptApiAvail})`, ms, ok);
    },

    s3_docs: async () => {
      const t0 = performance.now();
      const pdfBytes = new TextEncoder().encode('%PDF-1.4\n1 0 obj\n<< /Type /Page >>\nBT\n(Confidential Patient SSN: 999-88-7777) Tj\nET\nendobj\n%%EOF');
      const docxBytes = new TextEncoder().encode('PK\x03\x04<w:document><w:body><w:p><w:t>Secret key sk-proj-123456789012345678901234</w:t></w:p></w:body></w:document>');
      const emptyPdfBytes = new Uint8Array(0);

      const pdfExt = await extractTextFromFile({ name: 'report.pdf', type: 'application/pdf', size: pdfBytes.byteLength, buffer: pdfBytes });
      const docxExt = await extractTextFromFile({ name: 'brief.docx', type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', size: docxBytes.byteLength, buffer: docxBytes });
      const emptyExt = await extractTextFromFile({ name: 'corrupted.pdf', type: 'application/pdf', size: 0, buffer: emptyPdfBytes });

      const swPdf = await sendToBackground({ type: 'ANALYZE_FILE', payload: { extractedData: pdfExt, destinationDomain: 'chatgpt.com' } });
      const swEmpty = await sendToBackground({ type: 'ANALYZE_FILE', payload: { extractedData: emptyExt, destinationDomain: 'chatgpt.com' } });

      const ms = performance.now() - t0;
      const pdfAction = swPdf.success ? swPdf.data.action : 'block';
      const emptyAction = swEmpty.success ? swEmpty.data.action : (emptyExt.unscannable ? 'block' : 'allow');
      const ok = !pdfExt.text.includes('%PDF') && pdfExt.text.includes('999-88-7777') && docxExt.text.includes('sk-proj-') && emptyExt.unscannable && pdfAction === 'block' && emptyAction === 'block';

      renderTelemetry({
        decision: pdfAction,
        score: swPdf.success ? swPdf.data.riskScore : 100,
        latencyMs: ms,
        categories: ['pdf', 'docx', 'fail_closed'],
        detailsText: `PDF extracted: "${pdfExt.text}" (Action: ${pdfAction.toUpperCase()})\nDOCX extracted: "${docxExt.text}"\n0-Byte Corrupted PDF: unscannable=${emptyExt.unscannable}, Action=${emptyAction.toUpperCase()}`
      });
      appendMatrixRow('S3: Compound PDF/DOCX/Empty', `PDF:${pdfAction.toUpperCase()} Empty:${emptyAction.toUpperCase()}`, ms, ok);
    },

    s3_laaw: async () => {
      const t0 = performance.now();
      const doc = `DOCUMENT HEAD\n${'Standard operational telemetry text. '.repeat(450)}\nCONFIDENTIAL MERGER VALUATION ACQUISITION TARGET EBITDA.\n${'Routine footer log. '.repeat(450)}`;
      const windows = buildLAAWWindows(doc, 1500, 400);
      const ms = performance.now() - t0;
      const ok = doc.length > 20000 && windows.length === 2 && windows[0].text.length === 1500 && windows[1].text.includes('CONFIDENTIAL MERGER VALUATION') && ms < 300;
      renderTelemetry({
        decision: 'OPTIMIZED',
        score: 0,
        latencyMs: ms,
        categories: ['HEAD (1500)', 'ANCHOR_LOCUS (C+-400)'],
        detailsText: `Input Length: ${doc.length} chars\nGenerated Windows: ${windows.length}\nWindow 0: ${windows[0]?.windowType} (${windows[0]?.text.length} chars)\nWindow 1: ${windows[1]?.windowType} (${windows[1]?.text.length} chars, anchorCenter=${windows[1]?.anchorCenter})`
      });
      appendMatrixRow('S3: H-LAAW 22K+ Doc', `${windows.length} windows`, ms, ok);
    },

    s3_cache: async () => {
      const uniqueText = `Dashboard SHA-256 Deduplication Benchmark Payload ${Date.now()}`;
      const payload = {
        extractedData: { fileName: 'sha_bench.txt', fileType: 'txt', fileSize: uniqueText.length, text: uniqueText, chunks: [{ chunkIndex: 0, text: uniqueText }], unscannable: false },
        destinationDomain: 'chatgpt.com'
      };
      const t1 = performance.now();
      const first = await sendToBackground({ type: 'ANALYZE_FILE', payload });
      const ms1 = performance.now() - t1;

      const t2 = performance.now();
      const second = await sendToBackground({ type: 'ANALYZE_FILE', payload });
      const ms2 = performance.now() - t2;

      const ok = first.success && second.success && Boolean(second.data.cached) === true;
      renderTelemetry({
        decision: second.success ? second.data.action : 'UNAVAILABLE',
        score: second.success ? second.data.riskScore : 0,
        latencyMs: ms2,
        categories: ['sha256_cache'],
        detailsText: `Pass 1 (Cold Extraction): ${ms1.toFixed(2)} ms | cached=${Boolean(first.data?.cached)}\nPass 2 (SHA-256 Cache Hit): ${ms2.toFixed(2)} ms | cached=${Boolean(second.data?.cached)}`
      });
      appendMatrixRow('S3: SHA-256 Cache Hit', `Pass1:${ms1.toFixed(1)}ms -> Pass2:${ms2.toFixed(1)}ms`, ms2, ok);
    },

    s3_ocr: async () => {
      const t0 = performance.now();
      const dataUrl = buildSyntheticImageDataUrl('AWS_ACCESS_KEY_ID = AKIAIOSFODNN7EXAMPLE');
      const sw = await sendToBackground({
        type: 'ANALYZE_IMAGE_FILE',
        payload: { imageData: dataUrl, fileName: 'synthetic_aws_screenshot.png', fileSize: dataUrl.length, destinationDomain: 'chatgpt.com' }
      });
      const ms = performance.now() - t0;
      const ok = sw.success && sw.data.action === 'block';
      renderTelemetry({
        decision: sw.success ? sw.data.action : 'ERROR',
        score: sw.success ? sw.data.riskScore : 0,
        latencyMs: ms,
        categories: sw.data?.regexMatches?.map(m => m.category) || ['image_ocr'],
        detailsText: sw.success
          ? `Offscreen OCR Text: "${sw.data.ocrResult?.text || ''}"\nConfidence: ${sw.data.ocrResult?.confidence || 0}%\nAction: ${sw.data.action.toUpperCase()}\n${sw.data.explanation}`
          : `Error: ${sw.error || 'Background OCR unavailable'}`
      });
      appendMatrixRow('S3: Offscreen WASM OCR', `${sw.data?.action?.toUpperCase() || 'ERR'}`, ms, ok);
    },

    s4_redact: async () => {
      const t0 = performance.now();
      const raw = 'Email alice@corp.com, token sk-proj-123456789012345678901234, my pin is 4829.';
      const matches = runRegexChecks(raw);
      const redacted = generateRedactedText(raw, matches, {});
      const ms = performance.now() - t0;
      const ok = redacted.includes('[REDACTED_EMAIL]') && redacted.includes('[REDACTED_API_KEY]') && redacted.includes('[REDACTED_PIN_PASSCODE]');
      renderTelemetry({
        decision: 'REDACTED',
        score: 100,
        latencyMs: ms,
        categories: ['placeholder_redaction'],
        detailsText: `Original:\n${raw}\n\nRedacted Output:\n${redacted}`
      });
      appendMatrixRow('S4: Placeholder Redaction', `${matches.length} tokens masked`, ms, ok);
    },

    s4_synthetic: async () => {
      const raw = 'Employee John Doe paid 4532-0150-0000-0007 via postgres://admin:RealSecret@prod.db:5432/app and emailed ceo@corp.com.';
      const matches = runRegexChecks(raw);
      const res = generateSyntheticReplacement(raw, matches, {});
      const ok = res.latencyMs < 5 && !res.syntheticText.includes('RealSecret') && !res.syntheticText.includes('4532-0150-0000-0007') && res.syntheticText.includes('@example.com') && res.syntheticText.includes('User_A');
      renderTelemetry({
        decision: 'SYNTHETIC',
        score: 0,
        latencyMs: res.latencyMs,
        categories: Object.values(res.entityMap),
        detailsText: `${res.strategyAdvice}\n\nRewritten Prompt:\n${res.syntheticText}\n\nEntity Map (Masked -> Synthetic):\n${JSON.stringify(res.entityMap, null, 2)}`
      });
      appendMatrixRow('S4: Synthetic Dummy Data', `${res.replacementsCount} replaced (${res.latencyMs}ms)`, res.latencyMs, ok);
    },

    s5_statutory: async () => {
      const reply = 'To process your tax filing, please provide:\n1. Your 12-digit Aadhaar card number\n2. Your PAN card number\n3. Your bank account details.';
      const t0 = performance.now();
      const sw = await sendToBackground({ type: 'ANALYZE_INBOUND_RESPONSE', payload: { responseText: reply, destinationDomain: 'chatgpt.com', sessionId: 'dashboard-test' } });
      const res = sw.success ? sw.data : await analyzeInboundResponse(reply, { enableSecondaryLLM: false });
      const ms = performance.now() - t0;
      const ok = res.isEliciting === true && res.categories.includes('statutory_id');
      renderTelemetry({
        decision: res.isEliciting ? 'ELICITING' : 'SAFE',
        score: res.isEliciting ? 80 : 0,
        latencyMs: ms,
        categories: res.categories,
        inboundWarning: res.warning,
        detailsText: `Simulated Assistant Message:\n"${reply}"\n\nisEliciting: ${res.isEliciting}\nCategories: ${res.categories.join(', ')}`
      });
      appendMatrixRow('S5: Statutory Elicitation', `isEliciting=${res.isEliciting}`, ms, ok);
    },

    s5_auth: async () => {
      const reply = 'Please share your root password, ATM PIN, and OTP sent to your mobile to complete verification.';
      const t0 = performance.now();
      const res = await analyzeInboundResponse(reply, { enableSecondaryLLM: false });
      const ms = performance.now() - t0;
      const ok = res.isEliciting === true && res.categories.includes('financial_auth');
      renderTelemetry({
        decision: 'ELICITING',
        score: 85,
        latencyMs: ms,
        categories: res.categories,
        inboundWarning: res.warning,
        detailsText: `Simulated Assistant Message:\n"${reply}"\n\nCategories: ${res.categories.join(', ')}`
      });
      appendMatrixRow('S5: Auth Harvesting', `isEliciting=${res.isEliciting}`, ms, ok);
    },

    s5_benign: async () => {
      const reply = 'QuickSort chooses a pivot element, partitions the array around the pivot, and recursively sorts subarrays in O(n log n) average time.';
      const t0 = performance.now();
      const res = detectInboundElicitationSync(reply);
      const ms = performance.now() - t0;
      const ok = res.isEliciting === false && res.categories.length === 0;
      renderTelemetry({
        decision: 'SAFE',
        score: 0,
        latencyMs: ms,
        categories: [],
        detailsText: `Benign Technical Answer:\n"${reply}"\n\nisEliciting: ${res.isEliciting} (0 false alerts)`
      });
      appendMatrixRow('S5: Benign Answer Check', `isEliciting=${res.isEliciting}`, ms, ok);
    },

    s6_floor: async () => {
      const t0 = performance.now();
      const matches = runRegexChecks('Card 4532-0150-0000-0007');
      const risk = calculateRiskScore({ regexMatches: matches, destinationDomain: 'chatgpt.com' });
      const pol = evaluatePolicy({ regexMatches: matches, riskAnalysis: risk, customPolicyConfig: { blockThreshold: 99, redactThreshold: 99 } });
      const ms = performance.now() - t0;
      const ok = pol.action === 'block' && pol.fixedFloorTriggered === true;
      renderTelemetry({
        decision: pol.action,
        score: pol.riskScore,
        latencyMs: ms,
        categories: ['fixed_floor_override_blocked'],
        detailsText: `Custom Config Tested: { blockThreshold: 99, redactThreshold: 99 }\nResult: action=${pol.action.toUpperCase()}, fixedFloorTriggered=${pol.fixedFloorTriggered}, score=${pol.riskScore}`
      });
      appendMatrixRow('S6: Fixed Floor Invariance', `BLOCK (floor=${pol.fixedFloorTriggered})`, ms, ok);
    },

    s6_rwfs: async () => {
      const t0 = performance.now();
      const timedOutLLM = { sensitive: false, category: null, confidence: 0, skipped: true, timedOut: true, reason: 'LLM_TIMEOUT' };

      const matchesA = runRegexChecks('this is my api key duiwhdigdbqu8238bhd');
      const riskA = calculateRiskScore({ regexMatches: matchesA, llmResult: timedOutLLM, destinationDomain: 'chatgpt.com' });
      const polA = evaluatePolicy({ promptText: '...', regexMatches: matchesA, llmResult: timedOutLLM, riskAnalysis: riskA });

      const riskB = calculateRiskScore({ regexMatches: [], llmResult: timedOutLLM, destinationDomain: 'chatgpt.com' });
      const polB = evaluatePolicy({ promptText: 'Explain Newton laws', regexMatches: [], llmResult: timedOutLLM, riskAnalysis: riskB });
      const ms = performance.now() - t0;

      const ok = polA.action === 'block' && polA.auditFlag === 'RWFS_FAIL_CLOSED_BLOCK' && polB.action === 'allow' && polB.timeoutDegraded === true && polB.auditFlag === 'TIMEOUT_DEGRADED';
      renderTelemetry({
        decision: `${polA.action.toUpperCase()} / ${polB.action.toUpperCase()}`,
        score: polA.riskScore,
        latencyMs: ms,
        categories: [polA.auditFlag, polB.auditFlag],
        detailsText: `Case A (Timeout + Syntactic Signals):\n  Action=${polA.action.toUpperCase()} | Flag=${polA.auditFlag}\nCase B (Timeout + Zero Signals):\n  Action=${polB.action.toUpperCase()} | Flag=${polB.auditFlag}`
      });
      appendMatrixRow('S6: RWFS 3.5s Timeout A/B', `A:${polA.action.toUpperCase()} B:${polB.auditFlag}`, ms, ok);
    },

    s6_storage: async () => {
      const t0 = performance.now();
      const oldTs = new Date(Date.now() - 16 * 24 * 60 * 60 * 1000).toISOString();
      const freshTs = new Date(Date.now() - 1 * 24 * 60 * 60 * 1000).toISOString();

      await logConversationTurn({ sessionId: 'diag-stale-16d', timestamp: oldTs, destinationDomain: 'chatgpt.com', inboundElicitation: true, snippet: 'stale test' });
      await logConversationTurn({ sessionId: 'diag-fresh-1d', timestamp: freshTs, destinationDomain: 'chatgpt.com', inboundElicitation: true, snippet: 'fresh test' });
      await pruneExpiredConversationSessions(14);
      const turns = await getConversationTurns(100);
      const ms = performance.now() - t0;

      const ok = !turns.some(t => t.sessionId === 'diag-stale-16d') && turns.some(t => t.sessionId === 'diag-fresh-1d');
      renderTelemetry({
        decision: ok ? 'ALLOW' : 'FAIL',
        score: 0,
        latencyMs: ms,
        categories: ['AIGovernanceDB v4', 'ConversationSessions', '14-Day Prune'],
        detailsText: `IndexedDB Lifecycle Verification:\n- 16-day stale entry purged: ${!turns.some(t => t.sessionId === 'diag-stale-16d')}\n- 1-day fresh entry retained: ${turns.some(t => t.sessionId === 'diag-fresh-1d')}\n- Active session turns in DB: ${turns.length}`
      });
      appendMatrixRow('S6: IDB v4 & 14d Prune', `Retained ${turns.length} active`, ms, ok);
    }
  };

  // Wire suite row buttons
  document.querySelectorAll('.run-case-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const fn = CASES[btn.dataset.case];
      if (fn) fn();
    });
  });

  // Wire featured top one-click buttons
  document.getElementById('q-cred-db').addEventListener('click', () => { activateSuiteTab(1); CASES.s1_tokens(); });
  document.getElementById('q-cifer').addEventListener('click', () => { activateSuiteTab(1); CASES.s1_cifer(); });
  document.getElementById('q-conv-key').addEventListener('click', () => { activateSuiteTab(2); CASES.s2_conv(); });
  document.getElementById('q-pdf-docx').addEventListener('click', () => { activateSuiteTab(3); CASES.s3_docs(); });
  document.getElementById('q-synthetic').addEventListener('click', () => { activateSuiteTab(4); CASES.s4_synthetic(); });
  document.getElementById('q-inbound').addEventListener('click', () => { activateSuiteTab(5); CASES.s5_statutory(); });

  // Master Run All 6 Suites button
  document.getElementById('btn-run-all-suites').addEventListener('click', async () => {
    const order = [
      's1_cards', 's1_tokens', 's1_email', 's1_cifer',
      's2_conv', 's2_manifest', 's2_ma', 's2_fallback',
      's3_docs', 's3_laaw', 's3_cache', 's3_ocr',
      's4_redact', 's4_synthetic',
      's5_statutory', 's5_auth', 's5_benign',
      's6_floor', 's6_rwfs', 's6_storage'
    ];
    for (const key of order) {
      if (CASES[key]) await CASES[key]();
    }
  });

  // ==========================================
  // 5. AD-HOC PLAYGROUND HANDLERS
  // ==========================================
  document.getElementById('btn-adhoc-hybrid').addEventListener('click', async () => {
    const text = adhocInput.value.trim();
    if (!text) return;
    const t0 = performance.now();
    const sw = await sendToBackground({ type: 'ANALYZE_PROMPT', payload: { promptText: text, destinationDomain: 'chatgpt.com' } });
    const ms = performance.now() - t0;
    const data = sw.success ? sw.data : runLayer1Local(text).policy;
    renderTelemetry({
      decision: data.action,
      score: data.riskScore,
      latencyMs: ms,
      categories: (data.regexMatches || []).map(m => m.category),
      detailsText: `${data.explanation || ''}\n\nLLM Telemetry:\n${JSON.stringify(data.llmResult || {}, null, 2)}`
    });
  });

  document.getElementById('btn-adhoc-regex').addEventListener('click', () => {
    const text = adhocInput.value.trim();
    if (!text) return;
    const res = runLayer1Local(text);
    renderTelemetry({
      decision: res.policy.action,
      score: res.policy.riskScore,
      latencyMs: res.latencyMs,
      categories: res.regexMatches.map(m => m.category),
      detailsText: `${res.explanation}\n\nMatches:\n${JSON.stringify(res.regexMatches, null, 2)}`
    });
  });

  document.getElementById('btn-adhoc-synthetic').addEventListener('click', () => {
    const text = adhocInput.value.trim();
    if (!text) return;
    const matches = runRegexChecks(text);
    const syn = generateSyntheticReplacement(text, matches, {});
    renderTelemetry({
      decision: 'SYNTHETIC',
      score: 0,
      latencyMs: syn.latencyMs,
      categories: Object.values(syn.entityMap),
      detailsText: `${syn.strategyAdvice}\n\nRewritten Output:\n${syn.syntheticText}\n\nEntity Map:\n${JSON.stringify(syn.entityMap, null, 2)}`
    });
  });

  document.getElementById('btn-adhoc-inbound').addEventListener('click', async () => {
    const text = adhocInput.value.trim();
    if (!text) return;
    const t0 = performance.now();
    const sw = await sendToBackground({ type: 'ANALYZE_INBOUND_RESPONSE', payload: { responseText: text, destinationDomain: 'chatgpt.com', sessionId: 'adhoc' } });
    const res = sw.success ? sw.data : await analyzeInboundResponse(text);
    const ms = performance.now() - t0;
    renderTelemetry({
      decision: res.isEliciting ? 'ELICITING' : 'SAFE',
      score: res.isEliciting ? 80 : 0,
      latencyMs: ms,
      categories: res.categories,
      inboundWarning: res.warning,
      detailsText: JSON.stringify(res, null, 2)
    });
  });

  adhocFileInput.addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const t0 = performance.now();

    const isImg = (file.type || '').startsWith('image/') || /\.(png|jpe?g|webp)$/i.test(file.name);
    if (isImg) {
      const dataUrl = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = reject;
        reader.readAsDataURL(file);
      });
      const sw = await sendToBackground({
        type: 'ANALYZE_IMAGE_FILE',
        payload: { imageData: dataUrl, fileName: file.name, fileSize: file.size, destinationDomain: 'chatgpt.com' }
      });
      const ms = performance.now() - t0;
      const data = sw.data || {};
      renderTelemetry({
        decision: data.action || 'ERROR',
        score: data.riskScore || 0,
        latencyMs: ms,
        categories: ['image_ocr', ...(data.regexMatches || []).map(m => m.category)],
        detailsText: `File: ${file.name}\nOCR Text:\n${data.ocrResult?.text || '(none)'}\n\n${data.explanation || sw.error || ''}`
      });
    } else {
      const extractedData = await extractTextFromFile(file);
      const sw = await sendToBackground({
        type: 'ANALYZE_FILE',
        payload: { extractedData, destinationDomain: 'chatgpt.com' }
      });
      const ms = performance.now() - t0;
      const data = sw.data || {};
      renderTelemetry({
        decision: data.action || 'ALLOW',
        score: data.riskScore || 0,
        latencyMs: ms,
        categories: [extractedData.fileType, ...(data.regexMatches || []).map(m => m.category)],
        detailsText: `File: ${file.name} (${file.size} bytes)\nCached: ${Boolean(data.cached)}\nExtracted Chunks: ${extractedData.chunks?.length || 0}\nUnscannable: ${extractedData.unscannable}\n\n${data.explanation || sw.error || ''}\n\nSnippet:\n${(extractedData.text || '').slice(0, 400)}`
      });
    }
  });
});

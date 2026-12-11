/**
 * background.js
 * 
 * Manifest V3 Background Service Worker.
 * Acts as the centralized coordinator for prompt scanning requests, storage management,
 * on-device detection execution, and local IndexedDB audit logging.
 */

let backgroundStartupError = null;

// Load detection engines, policy layers, and local audit storage
if (typeof importScripts !== 'undefined') {
  try {
    importScripts(
      'lib/pdf-extract.js',
      'lib/docx-extract.js',
      'lib/xlsx-extract.js',
      'lib/pptx-extract.js',
      'lib/ocr.js',
      'detectors/file-extract.js',
      'detectors/regex.js',
      'detectors/llm.js',
      'detectors/inbound-elicitation.js',
      'lib/security-guard.js',
      'lib/local-fallback.js',
      'engine/preprocess.js',
      'engine/risk-score.js',
      'engine/policy.js',
      'engine/explain.js',
      'engine/anonymizer.js',
      'storage/audit.js'
    );
  } catch (err) {
    backgroundStartupError = err;
    console.error('[AI Governance] Background service worker failed to import script dependencies:', err);
  }
} else if (typeof require !== 'undefined') {
  try {
    require('./lib/pdf-extract.js');
    require('./lib/docx-extract.js');
    require('./lib/xlsx-extract.js');
    require('./lib/pptx-extract.js');
    require('./lib/ocr.js');
    require('./detectors/file-extract.js');
    Object.assign(globalThis, require('./detectors/regex.js'));
    Object.assign(globalThis, require('./detectors/llm.js'));
    Object.assign(globalThis, require('./detectors/inbound-elicitation.js'));
    Object.assign(globalThis, require('./lib/security-guard.js'));
    Object.assign(globalThis, require('./lib/local-fallback.js'));
    Object.assign(globalThis, require('./engine/preprocess.js'));
    Object.assign(globalThis, require('./engine/risk-score.js'));
    Object.assign(globalThis, require('./engine/policy.js'));
    Object.assign(globalThis, require('./engine/explain.js'));
    Object.assign(globalThis, require('./engine/anonymizer.js'));
    Object.assign(globalThis, require('./storage/audit.js'));
  } catch (err) {
    backgroundStartupError = err;
    console.error('[AI Governance] Background dependencies failed to load:', err);
  }
}

// Default extension configuration settings stored in chrome.storage.local
const DEFAULT_SETTINGS = {
  enableRegex: true,
  enableLLM: true,
  userRole: 'engineering',
  blockThreshold: 75,
  redactThreshold: 45,
  enableMetadataSync: false
};

/**
 * Safely fetches user settings from chrome.storage.local or returns default configuration.
 * @returns {Promise<Object>}
 */
async function getExtensionSettings() {
  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local && typeof chrome.storage.local.get === 'function') {
    return new Promise((resolve, reject) => {
      chrome.storage.local.get(DEFAULT_SETTINGS, (data) => {
        const lastError = chrome.runtime && chrome.runtime.lastError;
        if (lastError) {
          reject(new Error(lastError.message || String(lastError)));
          return;
        }
        const settings = { ...DEFAULT_SETTINGS, ...(data || {}), enableMetadataSync: false };
        const blockThreshold = Number(settings.blockThreshold);
        const redactThreshold = Number(settings.redactThreshold);
        settings.blockThreshold = Number.isFinite(blockThreshold)
          ? Math.max(0, Math.min(89, blockThreshold))
          : DEFAULT_SETTINGS.blockThreshold;
        settings.redactThreshold = Number.isFinite(redactThreshold)
          ? Math.max(0, Math.min(settings.blockThreshold, redactThreshold))
          : Math.min(settings.blockThreshold, DEFAULT_SETTINGS.redactThreshold);
        resolve(settings);
      });
    });
  }
  return { ...DEFAULT_SETTINGS, enableMetadataSync: false };
}

async function persistGovernanceAudit(record, context) {
  if (typeof logAuditRecord !== 'function') {
    throw new Error(`Local audit logging is unavailable; ${context} is blocked.`);
  }
  const auditId = await logAuditRecord(record);
  if (auditId === null || auditId === undefined) {
    throw new Error(`Local audit logging failed; ${context} is blocked.`);
  }
  return auditId;
}

// Initialize settings on extension install
if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => {
    chrome.storage.local.get(DEFAULT_SETTINGS, (stored) => {
      const readError = chrome.runtime.lastError;
      if (readError) {
        console.error('[AI Governance] Could not load persisted settings during installation:', readError.message);
        return;
      }
      chrome.storage.local.set({
        ...DEFAULT_SETTINGS,
        ...(stored || {}),
        enableMetadataSync: false
      }, () => {
        const writeError = chrome.runtime.lastError;
        if (writeError) {
          console.error('[AI Governance] Could not initialize persisted settings:', writeError.message);
          return;
        }
        console.log('[AI Governance] Service worker installed & policy storage initialized.');
        if (typeof clearFileHashCache === 'function') {
          clearFileHashCache().then(cleared => {
            if (!cleared) console.warn('[AI Governance] File hash cache could not be cleared during installation.');
          }).catch(error => {
            console.warn('[AI Governance] File hash cache cleanup failed during installation:', error);
          });
        }
        if (typeof pruneExpiredConversationSessions === 'function') {
          pruneExpiredConversationSessions(14).catch(error => {
            console.warn('[AI Governance] Conversation retention cleanup failed during installation:', error);
          });
        }
      });
    });
  });
}

/**
 * Computes SHA-256 hash using native Web Crypto API.
 * @param {string|Uint8Array|ArrayBuffer} textOrBytes 
 * @returns {Promise<string|null>} Hex string representation of SHA-256 hash
 */
async function computeSHA256Hash(textOrBytes) {
  try {
    let buffer;
    if (typeof textOrBytes === 'string') {
      if (textOrBytes.trim().length === 0) return null;
      buffer = new TextEncoder().encode(textOrBytes);
    } else if (textOrBytes instanceof Uint8Array) {
      if (textOrBytes.byteLength === 0) return null;
      buffer = textOrBytes.buffer.slice(textOrBytes.byteOffset, textOrBytes.byteOffset + textOrBytes.byteLength);
    } else if (textOrBytes instanceof ArrayBuffer) {
      if (textOrBytes.byteLength === 0) return null;
      buffer = textOrBytes;
    } else {
      const str = String(textOrBytes || '').trim();
      if (str.length === 0) return null;
      buffer = new TextEncoder().encode(str);
    }
    if (typeof crypto !== 'undefined' && crypto.subtle && typeof crypto.subtle.digest === 'function') {
      const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
      const hashArray = Array.from(new Uint8Array(hashBuffer));
      return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
    }
  } catch (err) {
    console.warn('[AI Governance] Web Crypto SHA-256 calculation failed:', err);
  }
  return null;
}

// Central runtime message listener
if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!message || !message.type) {
      return false;
    }

  if (backgroundStartupError && message.type.startsWith('ANALYZE_')) {
    sendResponse({ success: false, error: 'Background analysis dependencies failed to load.' });
    return false;
  }

  if (message.type === 'ANALYZE_PROMPT') {
    handleAnalyzePrompt(message.payload)
      .then(response => sendResponse({ success: true, data: response }))
      .catch(err => {
        console.error('[AI Governance] Error processing prompt analysis:', err);
        sendResponse({ success: false, error: err.message });
      });
    return true; // Keep message channel open for async response
  }

  if (message.type === 'ANALYZE_FILE') {
    handleAnalyzeFile(message.payload)
      .then(response => sendResponse({ success: true, data: response }))
      .catch(err => {
        console.error('[AI Governance] Error processing file analysis:', err);
        sendResponse({ success: false, error: err.message });
      });
    return true;
  }

  if (message.type === 'ANALYZE_BATCH_FILES') {
    handleAnalyzeBatchFiles(message.payload)
      .then(response => sendResponse({ success: true, data: response }))
      .catch(err => {
        console.error('[AI Governance] Error processing batch file analysis:', err);
        sendResponse({ success: false, error: err.message });
      });
    return true;
  }

  if (message.type === 'ANALYZE_IMAGE_TEXT') {
    handleAnalyzeImageText(message.payload)
      .then(response => sendResponse({ success: true, data: response }))
      .catch(err => {
        console.error('[AI Governance] Error processing image OCR text analysis:', err);
        sendResponse({ success: false, error: err.message });
      });
    return true;
  }

  if (message.type === 'PERFORM_IMAGE_OCR') {
    runOffscreenOcr(message.payload?.imageData, message.payload?.options)
      .then(result => sendResponse({ success: true, data: result }))
      .catch(err => {
        console.error('[AI Governance] Error during PERFORM_IMAGE_OCR:', err);
        sendResponse({ success: false, error: err.message });
      });
    return true;
  }

  if (message.type === 'ANALYZE_IMAGE_FILE') {
    handleAnalyzeImageFile(message.payload)
      .then(response => sendResponse({ success: true, data: response }))
      .catch(err => {
        console.error('[AI Governance] Error processing image file analysis:', err);
        sendResponse({ success: false, error: err.message });
      });
    return true;
  }

  if (message.type === 'ANALYZE_INBOUND_RESPONSE') {
    handleAnalyzeInboundResponse(message.payload)
      .then(response => sendResponse({ success: true, data: response }))
      .catch(err => {
        console.error('[AI Governance] Error processing inbound elicitation check:', err);
        sendResponse({ success: false, error: err.message });
      });
    return true;
  }

  if (message.type === 'LOG_CONVERSATION_TURN') {
    if (typeof logConversationTurn === 'function') {
      logConversationTurn(message.payload || {})
        .then(id => sendResponse({
          success: id !== null && id !== undefined,
          data: { id },
          error: id === null || id === undefined ? 'Conversation turn was not persisted.' : undefined
        }))
        .catch(err => sendResponse({ success: false, error: err.message }));
    } else {
      sendResponse({ success: false, error: 'Conversation storage is unavailable.' });
    }
    return true;
  }

  if (message.type === 'GET_CONVERSATION_TURNS') {
    if (typeof getConversationTurns === 'function') {
      getConversationTurns(message.limit || 100)
        .then(turns => sendResponse({ success: true, data: turns }))
        .catch(err => sendResponse({ success: false, error: err.message }));
    } else {
      sendResponse({ success: false, error: 'Conversation storage is unavailable.' });
    }
    return true;
  }

  if (message.type === 'GET_AUDIT_LOGS') {
    if (typeof getAuditRecords !== 'function') {
      sendResponse({ success: false, error: 'Local audit storage is unavailable.' });
      return false;
    }
    getAuditRecords(message.limit || 100)
      .then(logs => sendResponse({ success: true, data: logs }))
      .catch(err => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (message.type === 'CLEAR_AUDIT_LOGS') {
    if (typeof clearAuditRecords !== 'function') {
      sendResponse({ success: false, error: 'Local audit storage is unavailable.' });
      return false;
    }
    clearAuditRecords()
      .then(cleared => sendResponse({
        success: Boolean(cleared),
        error: cleared ? undefined : 'Audit records could not be cleared.'
      }))
      .catch(err => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (message.type === 'CLEAR_HASH_CACHE' || message.type === 'CLEAR_FILE_HASH_CACHE') {
    if (typeof clearFileHashCache === 'function') {
      clearFileHashCache()
        .then(cleared => sendResponse({
          success: Boolean(cleared),
          error: cleared ? undefined : 'File hash cache could not be cleared.'
        }))
        .catch(err => sendResponse({ success: false, error: err.message }));
    } else {
      sendResponse({ success: false, error: 'File hash cache storage is unavailable.' });
    }
    return true;
  }

  return false;
  });
}

/**
 * Handles end-to-end evaluation pipeline for an intercepted prompt text.
 */
async function handleAnalyzePrompt(payload) {
  if (backgroundStartupError) throw new Error('Background analysis dependencies failed to load.');
  if (!payload || typeof payload.promptText !== 'string' || payload.promptText.trim().length === 0) {
    throw new Error('Invalid or empty prompt supplied for security analysis.');
  }
  const { promptText, destinationDomain = 'unknown' } = payload;
  const startTime = performance.now();

  // Retrieve user settings safely
  const settings = await getExtensionSettings();

  // 1. Run Regex Checks
  if (typeof runRegexChecks !== 'function' || typeof filterMatchesForSettings !== 'function') {
    throw new Error('Required fixed-floor Regex detector is unavailable.');
  }
  const regexMatches = filterMatchesForSettings(runRegexChecks(promptText), settings);

  // 2. Run Local LLM Contextual Check (Gemini Nano)
  let llmResult = { sensitive: false, category: null, confidence: 0, skipped: true };
  if (settings.enableLLM !== false) {
    if (typeof runLLMCheck !== 'function') throw new Error('Gemini Nano analysis module is unavailable.');
    llmResult = await runLLMCheck(promptText);
  } else {
    llmResult.degradedMode = 'regex-only';
    llmResult.reason = 'Gemini Nano disabled in settings.';
  }
  if (llmResult.failed) {
    throw new Error(llmResult.reason || 'Gemini Nano analysis failed unexpectedly.');
  }

  // 3. Compute Risk Score
  const riskAnalysis = calculateRiskScore({
    regexMatches: regexMatches,
    llmResult: llmResult,
    userRole: settings.userRole || 'engineering',
    destinationDomain: destinationDomain,
    customConfig: {
      roleWeights: settings.roleWeights,
      destinationTrust: settings.destinationTrust
    }
  });

  // 4. Evaluate Policy (Fixed Floor + Custom Admin Layer)
  // FIX: promptText passed in so policy.js can compute intelligent redaction
  const policyResult = evaluatePolicy({
    promptText: promptText,
    regexMatches: regexMatches,
    llmResult: llmResult,
    riskAnalysis: riskAnalysis,
    customPolicyConfig: {
      blockThreshold: settings.blockThreshold,
      redactThreshold: settings.redactThreshold
    }
  });
  if (!policyResult || !['allow', 'redact', 'block'].includes(policyResult.action) ||
      !Number.isFinite(policyResult.riskScore) || !Array.isArray(policyResult.reasons) ||
      (policyResult.fixedFloorTriggered && policyResult.action !== 'block')) {
    throw new Error('Policy engine returned an invalid governance decision.');
  }

  // 5. Generate Explanation
  const explanation = generateExplanation(policyResult);

  const totalLatencyMs = Math.round(performance.now() - startTime);

  // 6. Save Full Detail Record to Local IndexedDB (No server transmission of raw prompt)
  const categories = [
    ...regexMatches.map(m => m.category),
    ...(llmResult && llmResult.sensitive ? [llmResult.category] : [])
  ].filter(Boolean);

  await persistGovernanceAudit({
    timestamp: new Date().toISOString(),
    promptText: promptText,
    destinationDomain: destinationDomain,
    userRole: settings.userRole || 'engineering',
    riskScore: policyResult.riskScore,
    decision: policyResult.action,
    explanation: explanation,
    reasons: policyResult.reasons,
    categories: Array.from(new Set(categories)),
    fixedFloorTriggered: policyResult.fixedFloorTriggered,
    timeoutDegraded: Boolean(policyResult.timeoutDegraded),
    auditFlag: policyResult.auditFlag || null,
    degradedMode: llmResult.degradedMode || policyResult.degradedMode || null,
    latencyMs: totalLatencyMs
  }, 'prompt submission');

  if (typeof logConversationTurn === 'function') {
    try {
      const conversationId = await logConversationTurn({
        sessionId: payload.sessionId || `${destinationDomain}:active`,
        timestamp: new Date().toISOString(),
        destinationDomain,
        direction: 'outbound',
        inboundElicitation: false,
        outboundAction: policyResult.action,
        snippet: (promptText || '').slice(0, 120)
      });
      if (conversationId === null || conversationId === undefined) {
        console.warn('[AI Governance] Prompt was audited, but its conversation turn was not persisted.');
      }
    } catch (error) {
      console.warn('[AI Governance] Prompt was audited, but conversation storage failed:', error);
    }
  }

  // FIX: Return redactedText back to content.js
  return {
    action: policyResult.action,
    riskScore: policyResult.riskScore,
    explanation: explanation,
    reasons: policyResult.reasons,
    regexMatches: regexMatches,
    llmResult: llmResult,
    redactedText: policyResult.redactedText, // <--- Sent to content script
    fixedFloorTriggered: policyResult.fixedFloorTriggered,
    timeoutDegraded: Boolean(policyResult.timeoutDegraded),
    degradedMode: llmResult.degradedMode || (policyResult.timeoutDegraded ? 'regex-only-timeout' : null),
    auditLogged: true,
    auditFlag: policyResult.auditFlag || null,
    latencyMs: totalLatencyMs
  };
}

/**
 * Evaluates a completed inbound AI assistant response for PII elicitation / data harvesting.
 * Records compliance advisories in local IndexedDB (ConversationSessions + AuditLogs).
 *
 * @param {Object} payload
 * @param {string} payload.responseText Completed AI response text
 * @param {string} [payload.destinationDomain='unknown'] Source AI domain
 * @param {string} [payload.sessionId='default-session'] Thread/session identifier
 * @returns {Promise<Object>}
 */
async function handleAnalyzeInboundResponse(payload) {
  const { responseText = '', destinationDomain = 'unknown', sessionId = `${destinationDomain}:active` } = payload || {};
  const settings = await getExtensionSettings();

  if (typeof analyzeInboundResponse !== 'function') {
    throw new Error('Inbound elicitation analysis is unavailable.');
  }
  const result = await analyzeInboundResponse(responseText, {
    enableSecondaryLLM: settings.enableLLM !== false
  });

  if (result.isEliciting) {
    const timestamp = new Date().toISOString();

    let conversationId = null;
    if (typeof logConversationTurn === 'function') {
      try {
        conversationId = await logConversationTurn({
          sessionId,
          timestamp,
          destinationDomain,
          direction: 'inbound',
          inboundElicitation: true,
          elicitationCategories: result.categories,
          outboundAction: null,
          warning: result.warning,
          snippet: responseText.slice(0, 180)
        });
      } catch (error) {
        console.error('[AI Governance] Inbound elicitation detected, but conversation logging failed:', error);
      }
    }

    let auditId = null;
    if (typeof logAuditRecord === 'function') {
      try {
        auditId = await logAuditRecord({
          timestamp,
          promptText: `[INBOUND REVERSE-DLP] Assistant requested: ${result.categories.join(', ')}`,
          destinationDomain,
          userRole: settings.userRole || 'engineering',
          riskScore: 80,
          decision: 'warn',
          explanation: result.warning,
          reasons: (result.matchedTriggers || []).map(t => ({
            type: 'inbound_elicitation',
            category: t.category,
            description: t.label
          })),
          categories: result.categories,
          sourceType: 'inbound_elicitation',
          latencyMs: result.latencyMs || 0
        });
      } catch (error) {
        console.error('[AI Governance] Inbound elicitation detected, but audit logging failed:', error);
      }
    }
    result.auditLogged = auditId !== null && auditId !== undefined;
    result.conversationLogged = conversationId !== null && conversationId !== undefined;
    if (!result.auditLogged || !result.conversationLogged) {
      console.error('[AI Governance] Inbound elicitation was detected, but one or more local audit records were not persisted.');
    }
  }

  return result;
}

/**
 * Handles end-to-end evaluation pipeline for text extracted from an image attachment via on-device OCR.
 * Routes extracted text into the dual-tier inspection pipeline (Regex + LLM) and logs an audit record with sourceType: 'image_ocr'.
 * @param {Object} payload 
 * @param {string} payload.extractedText Text extracted by on-device OCR
 * @param {string} [payload.fileName='image.png'] Name of the image file
 * @param {string} [payload.destinationDomain='unknown'] Destination host
 * @returns {Promise<Object>}
 */
async function handleAnalyzeImageText(payload) {
  const { extractedText = '', fileName = 'image.png', destinationDomain = 'unknown' } = payload || {};
  const startTime = performance.now();

  const settings = await getExtensionSettings();

  // Pre-clean OCR recognition artifacts (spaces in emails, broken symbols)
  const cleanedText = (typeof cleanOcrText === 'function') 
    ? cleanOcrText(extractedText) 
    : (typeof globalThis !== 'undefined' && globalThis.cleanOcrText) 
      ? globalThis.cleanOcrText(extractedText) 
      : extractedText;

  // 1. Run Regex Checks
  if (typeof runRegexChecks !== 'function' || typeof filterMatchesForSettings !== 'function') {
    throw new Error('Required fixed-floor Regex detector is unavailable.');
  }
  const regexMatches = cleanedText
    ? filterMatchesForSettings(runRegexChecks(cleanedText), settings)
    : [];

  // 2. Run Local LLM Contextual Check (Gemini Nano) with short-circuit and focused window
  let llmResult = { sensitive: false, category: null, confidence: 0, skipped: true };
  const hasFixedFloorRegexHit = regexMatches.some(m => FIXED_FLOOR_CATEGORIES.has(m.category));

  if (!hasFixedFloorRegexHit && settings.enableLLM !== false && cleanedText) {
    if (typeof runLLMCheck !== 'function') throw new Error('Gemini Nano analysis module is unavailable.');
    // Focus LLM input to the top 1500 characters (author metadata, headers, credential anchors) to prevent token bloat & timeouts
    const llmInput = cleanedText.length > 1500 ? cleanedText.slice(0, 1500) : cleanedText;
    llmResult = await runLLMCheck(llmInput);
  } else if (settings.enableLLM === false) {
    llmResult.degradedMode = 'regex-only';
    llmResult.reason = 'Gemini Nano disabled in settings.';
  }
  if (llmResult.failed) {
    throw new Error(llmResult.reason || 'Gemini Nano analysis failed unexpectedly.');
  }

  // 3. Compute Risk Score
  const riskAnalysis = calculateRiskScore({
    regexMatches: regexMatches,
    llmResult: llmResult,
    userRole: settings.userRole || 'engineering',
    destinationDomain: destinationDomain,
    customConfig: {
      roleWeights: settings.roleWeights,
      destinationTrust: settings.destinationTrust
    }
  });

  // 4. Evaluate Policy
  const policyResult = evaluatePolicy({
    promptText: extractedText,
    regexMatches: regexMatches,
    llmResult: llmResult,
    riskAnalysis: riskAnalysis,
    fileName: fileName,
    customPolicyConfig: {
      blockThreshold: settings.blockThreshold,
      redactThreshold: settings.redactThreshold
    }
  });
  if (!policyResult || !['allow', 'redact', 'block'].includes(policyResult.action) ||
      !Number.isFinite(policyResult.riskScore) || !Array.isArray(policyResult.reasons) ||
      (policyResult.fixedFloorTriggered && policyResult.action !== 'block')) {
    throw new Error('Policy engine returned an invalid image governance decision.');
  }

  // 5. Generate Explanation
  const explanation = generateExplanation({ ...policyResult, fileName });
  const totalLatencyMs = Math.round(performance.now() - startTime);

  const categories = [
    ...regexMatches.map(m => m.category),
    ...(llmResult && llmResult.sensitive ? [llmResult.category] : [])
  ].filter(Boolean);

  // 6. Save Full Detail Record to Local IndexedDB with sourceType: 'image_ocr'
  await persistGovernanceAudit({
      timestamp: new Date().toISOString(),
      promptText: `[IMAGE OCR: ${fileName}] ${extractedText.substring(0, 300)}`,
      destinationDomain: destinationDomain,
      userRole: settings.userRole || 'engineering',
      riskScore: policyResult.riskScore,
      decision: policyResult.action,
      explanation: explanation,
      reasons: policyResult.reasons,
      categories: Array.from(new Set(categories)),
      fixedFloorTriggered: policyResult.fixedFloorTriggered,
      degradedMode: llmResult.degradedMode || policyResult.degradedMode || null,
      auditFlag: policyResult.auditFlag || null,
      timeoutDegraded: Boolean(policyResult.timeoutDegraded),
      latencyMs: totalLatencyMs,
      sourceType: 'image_ocr',
      fileName: fileName,
      fileType: fileName.split('.').pop()
  }, 'image file submission');

  return {
    action: policyResult.action,
    riskScore: policyResult.riskScore,
    explanation: explanation,
    reasons: policyResult.reasons,
    regexMatches: regexMatches,
    llmResult: llmResult,
    fileName: fileName,
    sourceType: 'image_ocr',
    fixedFloorTriggered: policyResult.fixedFloorTriggered,
    timeoutDegraded: Boolean(policyResult.timeoutDegraded),
    auditFlag: policyResult.auditFlag || null,
    degradedMode: llmResult.degradedMode || (policyResult.timeoutDegraded ? 'regex-only-timeout' : null),
    auditLogged: true,
    latencyMs: totalLatencyMs
  };
}

let creatingOffscreenPromise = null;

/**
 * Ensures an Offscreen Document is active for running Web Workers / WebAssembly OCR
 * in a CSP-isolated environment unaffected by host page restrictions.
 */
async function setupOffscreenDocument(path = 'offscreen.html') {
  if (typeof chrome === 'undefined' || !chrome.offscreen || typeof chrome.offscreen.createDocument !== 'function') {
    return;
  }
  const offscreenUrl = chrome.runtime.getURL(path);

  if (typeof chrome.offscreen.hasDocument === 'function') {
    const hasDoc = await chrome.offscreen.hasDocument();
    if (hasDoc) return;
  } else if (chrome.runtime && typeof chrome.runtime.getContexts === 'function') {
    const contexts = await chrome.runtime.getContexts({
      contextTypes: ['OFFSCREEN_DOCUMENT'],
      documentUrls: [offscreenUrl]
    });
    if (contexts.length > 0) return;
  }

  if (creatingOffscreenPromise) {
    await creatingOffscreenPromise;
    return;
  }

  creatingOffscreenPromise = chrome.offscreen.createDocument({
    url: path,
    reasons: ['DOM_PARSER', 'BLOBS'],
    justification: 'Perform on-device Tesseract OCR in a CSP-isolated extension environment'
  }).catch((err) => {
    if (!err.message?.includes('Only a single offscreen document may be created')) {
      throw err;
    }
  }).finally(() => {
    creatingOffscreenPromise = null;
  });

  await creatingOffscreenPromise;
}

/**
 * Executes OCR on image data via the CSP-isolated Offscreen Document.
 * @param {string|Blob|ArrayBuffer} imageData 
 * @param {Object} options 
 * @returns {Promise<{text: string, confidence: number, words: Array, lines: Array}>}
 */
async function runOffscreenOcr(imageData, options = {}) {
  if (typeof chrome !== 'undefined' && chrome.offscreen && typeof chrome.offscreen.createDocument === 'function') {
    await setupOffscreenDocument('offscreen.html');
    return new Promise((resolve, reject) => {
      const attempt = (isRetry) => {
        chrome.runtime.sendMessage({
          target: 'offscreen',
          type: 'OFFSCREEN_PERFORM_OCR',
          payload: { imageData, options }
        }, (response) => {
          if (chrome.runtime.lastError) {
            const msg = chrome.runtime.lastError.message || String(chrome.runtime.lastError);
            const isDormant = msg.includes('Could not establish connection') || msg.includes('Receiving end does not exist');
            if (!isRetry && isDormant) {
              setTimeout(() => attempt(true), 200);
              return;
            }
            return reject(new Error(msg));
          }
          if (!response || !response.success) {
            return reject(new Error(response?.error || 'OCR failed in offscreen document'));
          }
          resolve(response.data);
        });
      };
      attempt(false);
    });
  }

  if (typeof extractTextFromImage === 'function') {
    return await extractTextFromImage(imageData, options);
  }

  throw new Error('TESSERACT_OCR_UNAVAILABLE: No OCR engine accessible in current context.');
}

/**
 * Handles end-to-end evaluation pipeline for an image attachment file.
 * Performs OCR via CSP-isolated Offscreen Document, evaluates regex & policy,
 * calculates bounding boxes, logs to audit storage, and enforces Fail-Closed policy on errors.
 */
async function handleAnalyzeImageFile(payload) {
  const { imageData, fileName = 'image.png', fileSize = 0, destinationDomain = 'unknown' } = payload || {};
  const startTime = performance.now();

  let ocrResult = null;
  let ocrError = null;

  try {
    ocrResult = await runOffscreenOcr(imageData);
  } catch (err) {
    ocrError = err;
    console.error(`[AI Governance] OCR extraction failed for '${fileName}':`, err);
  }

  // CRITICAL FAIL-CLOSED ENFORCEMENT:
  // If OCR failed or crashed, NEVER treat image as visual! Enforce Fail-Closed policy.
  if (ocrError || !ocrResult) {
    const errorReason = `Image OCR failed (${ocrError ? ocrError.message : 'Unknown OCR failure'})`;
    return handleAnalyzeFile({
      extractedData: {
        fileName,
        fileType: fileName.split('.').pop() || 'png',
        fileSize,
        text: '',
        chunks: [],
        unscannable: true,
        reason: errorReason
      },
      destinationDomain
    });
  }

  const extractedText = (ocrResult.text || '').trim();
  const confidence = typeof ocrResult.confidence === 'number' ? ocrResult.confidence : 0;

  // Purely visual image check: OCR successfully ran and genuinely detected NO text
  if (extractedText.length === 0 || (confidence < 30 && extractedText.length === 0)) {
    await persistGovernanceAudit({
      timestamp: new Date().toISOString(),
      promptText: `[IMAGE OCR: ${fileName}] No readable text detected.`,
      destinationDomain,
      userRole: 'engineering',
      riskScore: 0,
      decision: 'allow',
      explanation: 'No readable text detected in image (purely visual image).',
      reasons: [],
      categories: [],
      sourceType: 'image_ocr',
      fileName,
      fileType: fileName.split('.').pop(),
      latencyMs: Math.round(performance.now() - startTime)
    }, 'image file submission');
    return {
      action: 'allow',
      riskScore: 0,
      isVisualImage: true,
      fileName,
      explanation: 'No readable text detected in image (purely visual image).',
      reasons: [],
      ocrResult,
      auditLogged: true,
      latencyMs: Math.round(performance.now() - startTime)
    };
  }

  // Text was detected inside the image - analyze with full governance engine
  const analysisResult = await handleAnalyzeImageText({
    extractedText,
    fileName,
    destinationDomain
  });

  // Calculate redaction bounding boxes using Tesseract word/line coordinates
  const redactionBoxes = (typeof calculateRedactionBoxes === 'function')
    ? calculateRedactionBoxes(analysisResult.regexMatches || [], ocrResult)
    : [];

  return {
    ...analysisResult,
    ocrResult,
    redactionBoxes
  };
}

/**
 * Handles end-to-end evaluation pipeline for an attached file document.
 */
async function handleAnalyzeFile(payload) {
  if (backgroundStartupError) throw new Error('Background analysis dependencies failed to load.');
  if (!payload || !payload.extractedData || typeof payload.extractedData !== 'object') {
    throw new Error('Invalid file data supplied for security analysis.');
  }
  const { extractedData = {}, destinationDomain = 'unknown' } = payload;
  const { fileName = 'unknown_file', text = '', chunks = [], unscannable = false, reason = '', isFolderOrDirectory = false } = extractedData;
  const startTime = performance.now();
  const settings = await getExtensionSettings();
  const policyFingerprint = JSON.stringify([
    settings.enableRegex !== false,
    settings.enableLLM !== false,
    settings.userRole || 'engineering',
    settings.blockThreshold,
    settings.redactThreshold,
    settings.roleWeights || null,
    settings.destinationTrust || null
  ]);

  if (isFolderOrDirectory) {
    throw new Error('Directory entries cannot be submitted as verified files.');
  }

  // 1. Cryptographic File Deduplication (SHA-256 Cache Check < 5ms)
  // ONLY hash valid non-empty extracted text content (NEVER fall back to fileName!)
  const fileHash = (text && typeof text === 'string' && text.trim().length > 0 && !unscannable) 
    ? await computeSHA256Hash(text) 
    : null;

  if (fileHash && typeof getFileHashCache === 'function') {
    const cached = await getFileHashCache(fileHash);
    if (cached && cached.policyFingerprint === policyFingerprint) {
      if (!['allow', 'redact', 'block'].includes(cached.decision) ||
          !Number.isFinite(cached.riskScore) || cached.riskScore < 0 ||
          cached.riskScore > 100 || !Array.isArray(cached.reasons)) {
        throw new Error('Cached file governance decision is invalid; file submission is blocked.');
      }
      console.log(`[AI Governance Perf] SHA-256 Cache Hit (< 5ms) for '${fileName}' (Hash: ${fileHash.substring(0, 8)}...). Returning cached decision.`);
      const totalLatencyMs = Math.round(performance.now() - startTime);
      await persistGovernanceAudit({
        timestamp: new Date().toISOString(),
        promptText: `[FILE ATTACHMENT: ${fileName}] Reused locally cached governance decision.`,
        destinationDomain,
        userRole: settings.userRole || 'engineering',
        riskScore: cached.riskScore,
        decision: cached.decision,
        explanation: cached.explanation || '',
        reasons: cached.reasons || [],
        categories: cached.categories || [],
        fileName,
        unscannable: Boolean(cached.unscannable),
        fixedFloorTriggered: Boolean(cached.fixedFloorTriggered),
        timeoutDegraded: Boolean(cached.timeoutDegraded),
        auditFlag: cached.auditFlag || null,
        degradedMode: cached.degradedMode || null,
        sourceType: 'file_attachment',
        latencyMs: totalLatencyMs
      }, 'cached file submission');
      return {
        action: cached.decision,
        riskScore: cached.riskScore,
        explanation: `[CACHED RESULT] ${cached.explanation || 'File evaluated previously.'}`,
        reasons: cached.reasons || [],
        regexMatches: [],
        fileName: fileName,
        unscannable: cached.unscannable,
        fixedFloorTriggered: cached.fixedFloorTriggered,
        degradedMode: cached.degradedMode || null,
        timeoutDegraded: Boolean(cached.timeoutDegraded),
        auditFlag: cached.auditFlag || null,
        cached: true,
        auditLogged: true,
        latencyMs: totalLatencyMs
      };
    }
  }

  if (typeof runRegexChecks !== 'function' || typeof filterMatchesForSettings !== 'function') {
    throw new Error('Required fixed-floor Regex detector is unavailable.');
  }
  let regexMatches = [];
  let chunkLLMResults = [];

  // If unscannable (e.g. image format / encrypted), enforce Fail-Closed policy immediately
  if (unscannable) {
    const riskAnalysis = calculateRiskScore({
      regexMatches: [],
      chunkLLMResults: [],
      userRole: settings.userRole || 'engineering',
      destinationDomain: destinationDomain,
      unscannable: true
    });

    const policyResult = evaluatePolicy({
      regexMatches: [],
      chunkLLMResults: [],
      unscannable: true,
      fileName: fileName,
      unscannableReason: reason,
      riskAnalysis: riskAnalysis,
      customPolicyConfig: { blockThreshold: settings.blockThreshold, redactThreshold: settings.redactThreshold }
    });
    if (!policyResult || !['allow', 'redact', 'block'].includes(policyResult.action) ||
        !Number.isFinite(policyResult.riskScore) || !Array.isArray(policyResult.reasons) ||
        (policyResult.fixedFloorTriggered && policyResult.action !== 'block')) {
      throw new Error('Policy engine returned an invalid unscannable-file decision.');
    }

    const explanation = generateExplanation({ ...policyResult, fileName });
    const totalLatencyMs = Math.round(performance.now() - startTime);

    const result = {
      action: policyResult.action,
      riskScore: policyResult.riskScore,
      explanation: explanation,
      reasons: policyResult.reasons,
      regexMatches: [],
      fileName: fileName,
      unscannable: true,
      fixedFloorTriggered: policyResult.fixedFloorTriggered,
      degradedMode: policyResult.degradedMode || null,
      auditFlag: policyResult.auditFlag || null,
      timeoutDegraded: Boolean(policyResult.timeoutDegraded),
      latencyMs: totalLatencyMs
    };

    if (fileHash && typeof saveFileHashCache === 'function') {
      await saveFileHashCache({ hash: fileHash, ...result, policyFingerprint });
    }

    await persistGovernanceAudit({
      timestamp: new Date().toISOString(),
      promptText: `[FILE ATTACHMENT: ${fileName}] (Unscannable: ${reason})`,
      destinationDomain: destinationDomain,
      userRole: settings.userRole || 'engineering',
      riskScore: policyResult.riskScore,
      decision: policyResult.action,
      explanation: explanation,
      reasons: policyResult.reasons,
      categories: ['unscannable_file'],
      fixedFloorTriggered: policyResult.fixedFloorTriggered,
      degradedMode: policyResult.degradedMode || null,
      auditFlag: policyResult.auditFlag || null,
      timeoutDegraded: Boolean(policyResult.timeoutDegraded),
      latencyMs: totalLatencyMs
    }, 'unscannable file decision');
    result.auditLogged = true;

    return result;
  }

  // 1. Run Regex across full document text in ONE pass
  if (text) {
    regexMatches = filterMatchesForSettings(runRegexChecks(text), settings);
  }

  // SHORT-CIRCUIT OPTIMIZATION: If full-text regex triggered a Fixed Floor category (Credit Card, API key, SSN, PIN),
  // stop processing immediately and return block decision without creating an LLM session!
  const hasFixedFloorRegexHit = regexMatches.some(m => FIXED_FLOOR_CATEGORIES.has(m.category));

  if (hasFixedFloorRegexHit) {
    console.log(`[AI Governance Perf] Short-circuit: Fixed Floor Regex match found in full document. Skipping LLM chunk processing.`);
    
    const riskAnalysis = calculateRiskScore({
      regexMatches: regexMatches,
      chunkLLMResults: [],
      userRole: settings.userRole || 'engineering',
      destinationDomain: destinationDomain,
      unscannable: false
    });

    const policyResult = evaluatePolicy({
      regexMatches: regexMatches,
      chunkLLMResults: [],
      unscannable: false,
      fileName: fileName,
      riskAnalysis: riskAnalysis,
      customPolicyConfig: { blockThreshold: settings.blockThreshold, redactThreshold: settings.redactThreshold }
    });
    if (!policyResult || !['allow', 'redact', 'block'].includes(policyResult.action) ||
        !Number.isFinite(policyResult.riskScore) || !Array.isArray(policyResult.reasons) ||
        (policyResult.fixedFloorTriggered && policyResult.action !== 'block') ||
        policyResult.action !== 'block') {
      throw new Error('Policy engine returned an invalid fixed-floor file decision.');
    }

    const explanation = generateExplanation({ ...policyResult, fileName });
    const totalLatencyMs = Math.round(performance.now() - startTime);

    const result = {
      action: policyResult.action,
      riskScore: policyResult.riskScore,
      explanation: explanation,
      reasons: policyResult.reasons,
      fileName: fileName,
      regexMatches: regexMatches,
      chunkLLMResults: [],
      fixedFloorTriggered: policyResult.fixedFloorTriggered,
      latencyMs: totalLatencyMs
    };

    if (fileHash && typeof saveFileHashCache === 'function') {
      await saveFileHashCache({ hash: fileHash, ...result, policyFingerprint });
    }

    await persistGovernanceAudit({
      timestamp: new Date().toISOString(),
      promptText: `[FILE ATTACHMENT: ${fileName}] Extracted Text Snippet: "${text.substring(0, 150)}..."`,
      destinationDomain: destinationDomain,
      userRole: settings.userRole || 'engineering',
      riskScore: policyResult.riskScore,
      decision: policyResult.action,
      explanation: explanation,
      reasons: policyResult.reasons,
      categories: Array.from(new Set(regexMatches.map(m => m.category))),
      fixedFloorTriggered: policyResult.fixedFloorTriggered,
      latencyMs: totalLatencyMs
    }, 'fixed-floor file decision');
    result.auditLogged = true;

    return result;
  }

  if (text.trim() && (!Array.isArray(chunks) || chunks.length === 0) && settings.enableLLM !== false) {
    throw new Error('Document chunking failed; semantic inspection cannot proceed.');
  }

  // 2. Run Local LLM across document chunks sequentially REUSING ONE SESSION
  if (settings.enableLLM !== false && Array.isArray(chunks) && chunks.length > 0) {
    if (typeof runMultiChunkLLMCheck === 'function') {
      chunkLLMResults = await runMultiChunkLLMCheck(chunks);
    } else if (typeof runLLMCheck === 'function') {
      for (const chunk of chunks) {
        if (chunk.text && chunk.text.trim()) {
          const chunkRes = await runLLMCheck(chunk.text);
          chunkLLMResults.push({ ...chunkRes, chunkIndex: chunk.chunkIndex });
          if (chunkRes.sensitive && chunkRes.confidence >= 0.85) break;
        }
      }
    } else {
      throw new Error('Gemini Nano document analysis is unavailable.');
    }
    if (chunkLLMResults.some(result => result && result.failed)) {
      throw new Error('Gemini Nano document analysis failed unexpectedly.');
    }
  } else if (settings.enableLLM === false && chunks.length > 0) {
    chunkLLMResults = [{
      chunkIndex: -1,
      sensitive: false,
      category: null,
      confidence: 0,
      skipped: true,
      degradedMode: 'regex-only',
      reason: 'Gemini Nano disabled in settings.'
    }];
  }

  // 3. Compute Combined Risk Score (MAX strategy)
  const riskAnalysis = calculateRiskScore({
    regexMatches: regexMatches,
    chunkLLMResults: chunkLLMResults,
    userRole: settings.userRole || 'engineering',
    destinationDomain: destinationDomain,
    unscannable: false
  });

  // 4. Evaluate Policy
  const policyResult = evaluatePolicy({
    regexMatches: regexMatches,
    chunkLLMResults: chunkLLMResults,
    unscannable: false,
    fileName: fileName,
    riskAnalysis: riskAnalysis,
    customPolicyConfig: { blockThreshold: settings.blockThreshold, redactThreshold: settings.redactThreshold }
  });
  if (!policyResult || !['allow', 'redact', 'block'].includes(policyResult.action) ||
      !Number.isFinite(policyResult.riskScore) || !Array.isArray(policyResult.reasons) ||
      (policyResult.fixedFloorTriggered && policyResult.action !== 'block')) {
    throw new Error('Policy engine returned an invalid file governance decision.');
  }

  // 5. Generate Explanation
  const explanation = generateExplanation({ ...policyResult, fileName });
  const totalLatencyMs = Math.round(performance.now() - startTime);

  const categories = [
    ...regexMatches.map(m => m.category),
    ...chunkLLMResults.filter(c => c.sensitive).map(c => c.category)
  ].filter(Boolean);

  const result = {
    action: policyResult.action,
    riskScore: policyResult.riskScore,
    explanation: explanation,
    reasons: policyResult.reasons,
    fileName: fileName,
    regexMatches: regexMatches,
    chunkLLMResults: chunkLLMResults,
    fixedFloorTriggered: policyResult.fixedFloorTriggered,
    timeoutDegraded: Boolean(policyResult.timeoutDegraded),
    auditFlag: policyResult.auditFlag || null,
    degradedMode: chunkLLMResults.find(result => result.degradedMode)?.degradedMode ||
      (policyResult.timeoutDegraded ? 'regex-only-timeout' : null),
    latencyMs: totalLatencyMs
  };

  if (fileHash && text && text.trim().length > 0 && !unscannable && typeof saveFileHashCache === 'function') {
    await saveFileHashCache({ hash: fileHash, ...result, policyFingerprint });
  }

  await persistGovernanceAudit({
    timestamp: new Date().toISOString(),
    promptText: `[FILE ATTACHMENT: ${fileName}] Extracted Text Snippet: "${text.substring(0, 150)}..."`,
    destinationDomain: destinationDomain,
    userRole: settings.userRole || 'engineering',
    riskScore: policyResult.riskScore,
    decision: policyResult.action,
    explanation: explanation,
    reasons: policyResult.reasons,
    categories: Array.from(new Set(categories)),
    fixedFloorTriggered: policyResult.fixedFloorTriggered,
    timeoutDegraded: Boolean(policyResult.timeoutDegraded),
    auditFlag: policyResult.auditFlag || null,
    degradedMode: result.degradedMode,
    latencyMs: totalLatencyMs
  }, 'file submission');
  result.auditLogged = true;

  return result;
}

/**
 * Handles asymmetric parallel ingestion and fast-fail evaluation for multiple uploaded files.
 */
async function handleAnalyzeBatchFiles(payload) {
  const { files = [], destinationDomain = 'unknown' } = payload;
  const startTime = performance.now();

  if (!Array.isArray(files) || files.length === 0) {
    throw new Error('File analysis requires at least one verifiable file.');
  }
  if (files.some(file => {
    const data = file && (file.extractedData || file);
    return !data || data.isFolderOrDirectory === true;
  })) {
    throw new Error('Every submitted file must be verifiable; directory entries cannot be skipped.');
  }
  const filesToAnalyze = files;

  // Phase 1: Parallel Ingestion & SHA-256 Deduplication + Fast-Path Regex Check across ALL files
  const phase1Results = await Promise.all(filesToAnalyze.map(async (fileData) => {
    return handleAnalyzeFile({ extractedData: fileData.extractedData || fileData, destinationDomain });
  }));

  // SHORT-CIRCUIT FAST-FAIL: If ANY file in the batch returns a BLOCK decision,
  // return the forced block decision immediately!
  const blockedFile = phase1Results.find(r => r.action === 'block');
  if (blockedFile) {
    console.log(`[AI Governance Perf] Multi-File Batch Fast-Fail: File '${blockedFile.fileName}' triggered BLOCK. Halting remaining batch processing.`);
    return {
      action: 'block',
      riskScore: Math.max(...phase1Results.map(r => r.riskScore || 0)),
      explanation: blockedFile.explanation,
      reasons: blockedFile.reasons,
      fileResults: phase1Results,
      degradedMode: phase1Results.find(result => result.degradedMode)?.degradedMode || null,
      auditLogged: phase1Results.every(result => result.auditLogged === true),
      totalLatencyMs: Math.round(performance.now() - startTime)
    };
  }

  const maxRiskScore = Math.max(...phase1Results.map(r => r.riskScore || 0), 0);
  const requiresRedact = phase1Results.some(r => r.action === 'redact');

  return {
    action: requiresRedact ? 'redact' : 'allow',
    riskScore: maxRiskScore,
    explanation: phase1Results.map(r => `${r.fileName}: ${r.explanation}`).join(' | '),
    reasons: Array.from(new Set(phase1Results.flatMap(r => r.reasons || []))),
    fileResults: phase1Results,
    degradedMode: phase1Results.find(result => result.degradedMode)?.degradedMode || null,
    auditLogged: phase1Results.every(result => result.auditLogged === true),
    totalLatencyMs: Math.round(performance.now() - startTime)
  };
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    getExtensionSettings,
    handleAnalyzePrompt,
    handleAnalyzeInboundResponse,
    handleAnalyzeFile,
    handleAnalyzeBatchFiles,
    handleAnalyzeImageText,
    handleAnalyzeImageFile,
    runOffscreenOcr,
    setupOffscreenDocument
  };
}
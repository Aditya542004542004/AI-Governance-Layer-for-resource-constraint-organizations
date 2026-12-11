/**
 * detectors/llm.js
 * 
 * Intercepts prompt text and performs contextual semantic sensitivity checks
 * using Chrome's built-in on-device Gemini Nano (LanguageModel Prompt API).
 * Runs completely locally on the user's browser device with zero API keys or network calls.
 * Gracefully falls back if Chrome Prompt API is unsupported or disabled.
 */

const PROMPT_API_LANGUAGE_OPTIONS = {
  expectedInputs: [{ type: 'text', languages: ['en'] }],
  expectedOutputs: [{ type: 'text', languages: ['en'] }]
};

const PROMPT_RESPONSE_SCHEMA = {
  type: 'object',
  properties: {
    sensitive: { type: 'boolean' },
    category: { type: ['string', 'null'] },
    confidence: { type: 'number', minimum: 0, maximum: 1 }
  },
  required: ['sensitive', 'category', 'confidence'],
  additionalProperties: false
};

const PROMPT_SYSTEM_MESSAGE = `You are a strict data security auditor running locally on-device.
Analyze the input text for confidential, medical (PHI), personal identity (PII), corporate proprietary secrets, credentials, or private financial data.
Respond ONLY with a valid JSON object. No explanation, no markdown backticks, no commentary.`;

function isPromptAPIReady(availability) {
  return availability === 'readily' || availability === 'available';
}

function isAuthorizedRegexFallbackAvailability(availability) {
  return ['no', 'unavailable', 'after-download', 'downloadable', 'downloading'].includes(availability);
}

/**
 * Checks availability of Chrome's built-in Prompt API.
 * @returns {Promise<string>} Prompt API availability state
 */
async function checkPromptAPIAvailability() {
  try {
    if (typeof LanguageModel !== 'undefined' && typeof LanguageModel.availability === 'function') {
      const avail = await LanguageModel.availability(PROMPT_API_LANGUAGE_OPTIONS);
      if (typeof avail === 'string') return avail;
      if (avail && typeof avail.availability === 'string') return avail.availability;
      return avail && avail.available ? 'readily' : 'no';
    }
    if (typeof ai !== 'undefined' && ai.languageModel && typeof ai.languageModel.capabilities === 'function') {
      const caps = await ai.languageModel.capabilities();
      return caps.available || 'no';
    }
    return 'unavailable';
  } catch (err) {
    console.warn('[AI Governance] Error checking Prompt API availability:', err);
    return 'error';
  }
}

/**
 * Robust JSON parser that handles markdown backticks, conversational preamble,
 * and fixes negative false-positives.
 */
function extractAndParseJSON(responseText) {
  if (!responseText || typeof responseText !== 'string') return null;

  // 1. Try direct parse on cleaned string
  const cleaned = responseText.replace(/```json/gi, '').replace(/```/g, '').trim();
  try {
    const parsed = JSON.parse(cleaned);
    return isValidLLMResult(parsed) ? parsed : null;
  } catch (_) {}

  // 2. Extract first outer JSON object { ... }
  const jsonMatch = responseText.match(/\{[\s\S]*?\}/);
  if (jsonMatch) {
    try {
      const parsed = JSON.parse(jsonMatch[0]);
      return isValidLLMResult(parsed) ? parsed : null;
    } catch (_) {}
  }

  return null;
}

function isValidLLMResult(result) {
  return Boolean(
    result &&
    typeof result === 'object' &&
    !Array.isArray(result) &&
    typeof result.sensitive === 'boolean' &&
    (result.category === null || typeof result.category === 'string') &&
    typeof result.confidence === 'number' &&
    Number.isFinite(result.confidence) &&
    result.confidence >= 0 &&
    result.confidence <= 1
  );
}

function buildSessionOptions() {
  return {
    ...PROMPT_API_LANGUAGE_OPTIONS,
    initialPrompts: [
      { role: 'system', content: PROMPT_SYSTEM_MESSAGE },
      { role: 'user', content: 'Analyze prompt: "Hi, can you explain what photosyntheses is?"' },
      { role: 'assistant', content: '{"sensitive": false, "category": null, "confidence": 0.0}' },
      { role: 'user', content: 'Analyze prompt: "The RESTful API uses AES-256 key management. According to research on one-time PIN generation in 2022..."' },
      { role: 'assistant', content: '{"sensitive": false, "category": null, "confidence": 0.0}' },
      { role: 'user', content: 'Analyze prompt: "this is my api key udhuhsu8238wqewJKWDDW"' },
      { role: 'assistant', content: '{"sensitive": true, "category": "api_key", "confidence": 0.95}' },
      { role: 'user', content: 'Analyze prompt: "use this passcode to enter the server room 84920"' },
      { role: 'assistant', content: '{"sensitive": true, "category": "proprietary", "confidence": 0.90}' }
    ]
  };
}

function createPromptAPISession() {
  if (typeof LanguageModel !== 'undefined' && typeof LanguageModel.create === 'function') {
    return LanguageModel.create(buildSessionOptions());
  }
  if (typeof ai !== 'undefined' && ai.languageModel && typeof ai.languageModel.create === 'function') {
    const legacyOptions = buildSessionOptions();
    delete legacyOptions.expectedInputs;
    delete legacyOptions.expectedOutputs;
    legacyOptions.systemPrompt = legacyOptions.initialPrompts.shift().content;
    return ai.languageModel.create(legacyOptions);
  }
  return null;
}

function shouldUseExtensionDocumentForPromptAPI() {
  return typeof document === 'undefined' &&
    typeof chrome !== 'undefined' &&
    chrome.offscreen &&
    chrome.runtime &&
    typeof chrome.runtime.sendMessage === 'function';
}

async function requestPromptAPIInExtensionDocument(type, payload) {
  if (typeof setupOffscreenDocument === 'function') {
    await setupOffscreenDocument('offscreen.html');
  } else if (typeof chrome.offscreen.createDocument === 'function') {
    const hasDocument = typeof chrome.offscreen.hasDocument === 'function'
      ? await chrome.offscreen.hasDocument()
      : false;
    if (!hasDocument) {
      await chrome.offscreen.createDocument({
        url: 'offscreen.html',
        reasons: ['DOM_PARSER', 'BLOBS'],
        justification: 'Run local OCR and document-context Prompt API analysis.'
      });
    }
  } else {
    throw new Error('Extension document is required for the Prompt API, but the offscreen API is unavailable.');
  }

  const response = await promptWithTimeout(new Promise((resolve, reject) => {
    try {
      chrome.runtime.sendMessage({ target: 'offscreen', type, payload }, result => {
        const lastError = chrome.runtime.lastError;
        if (lastError) {
          reject(new Error(lastError.message || String(lastError)));
          return;
        }
        resolve(result);
      });
    } catch (error) {
      reject(error);
    }
  }), 22000);
  if (!response || response.success !== true) {
    throw new Error(response && response.error ? response.error : 'Offscreen Prompt API returned an invalid response.');
  }
  return response.data;
}

/**
 * Analyzes prompt text contextually using Chrome's on-device Gemini Nano.
 * @param {string} text - Prompt text to analyze
 * @returns {Promise<{sensitive: boolean, category: string|null, confidence: number, skipped: boolean, reason?: string, latencyMs?: number}>}
 */
async function runLLMCheck(text) {
  if (shouldUseExtensionDocumentForPromptAPI()) {
    try {
      return await requestPromptAPIInExtensionDocument('OFFSCREEN_RUN_LLM_CHECK', { text });
    } catch (error) {
      return {
        sensitive: false,
        category: null,
        confidence: 0,
        skipped: true,
        failed: true,
        reason: error.message || 'Extension-document Prompt API execution failed.'
      };
    }
  }

  const startTime = performance.now();

  if (!text || typeof text !== 'string' || text.trim().length === 0) {
    return {
      sensitive: false,
      category: null,
      confidence: 0,
      skipped: true,
      reason: 'Empty prompt text',
      latencyMs: 0
    };
  }

  const availability = await checkPromptAPIAvailability();

  if (isAuthorizedRegexFallbackAvailability(availability)) {
    console.warn(`[AI Governance] Local LLM check skipped (Prompt API status: ${availability}). Falling back to Regex-only.`);
    return {
      sensitive: false,
      category: null,
      confidence: 0,
      skipped: true,
      reason: `Prompt API unavailable (${availability})`,
      degradedMode: 'regex-only',
      latencyMs: performance.now() - startTime
    };
  }
  if (!isPromptAPIReady(availability)) {
    return {
      sensitive: false,
      category: null,
      confidence: 0,
      skipped: true,
      failed: true,
      reason: `Unexpected Prompt API availability status (${availability})`,
      latencyMs: Math.round(performance.now() - startTime)
    };
  }

  let session = null;
  try {
    const sessionPromise = createPromptAPISession();
    if (!sessionPromise) throw new Error('Prompt API session creation is unavailable.');
    session = await promptWithTimeout(sessionPromise, 7000);
    if (!session) {
      throw new Error('Failed to instantiate LanguageModel session');
    }

    const userPrompt = `Analyze prompt: "${text}"`;
    const responseText = await promptWithTimeout(session.prompt(userPrompt, {
      responseConstraint: PROMPT_RESPONSE_SCHEMA
    }), 7000);
    const latencyMs = performance.now() - startTime;

    const parsedResult = extractAndParseJSON(responseText);
    if (!parsedResult) throw new Error('Prompt API returned an invalid governance response.');

    return {
      sensitive: parsedResult.sensitive,
      category: parsedResult.category || (parsedResult.sensitive ? 'confidential_context' : null),
      confidence: parsedResult.confidence,
      skipped: false,
      latencyMs: Math.round(latencyMs)
    };

  } catch (err) {
    if (err.message === 'LLM_TIMEOUT') {
      console.warn('[AI Governance] Local LLM execution timed out (7000ms limit). Gracefully falling back to Regex-only.');
    } else {
      console.error('[AI Governance] Error during local LLM execution:', err);
    }
    return {
      sensitive: false,
      category: null,
      confidence: 0,
      skipped: true,
      timedOut: err.message === 'LLM_TIMEOUT',
      failed: err.message !== 'LLM_TIMEOUT',
      reason: err.message === 'LLM_TIMEOUT' ? 'LLM_TIMEOUT' : (err.message || 'LLM execution exception'),
      latencyMs: Math.round(performance.now() - startTime)
    };
  } finally {
    // Destroy session after use to immediately reclaim GPU/RAM memory
    if (session && typeof session.destroy === 'function') {
      try {
        await session.destroy();
      } catch (destroyErr) {
        // Ignore session teardown warnings
      }
    }
  }
}

/**
 * Helper to wrap any promise (session creation or prompt execution) with a strict timeout (default 3500ms).
 */
function promptWithTimeout(promiseOrSession, promptOrMs = 3500, timeoutMs = 3500) {
  let targetPromise;
  let effectiveTimeout = timeoutMs;

  if (promiseOrSession && typeof promiseOrSession.then === 'function') {
    targetPromise = promiseOrSession;
    if (typeof promptOrMs === 'number') effectiveTimeout = promptOrMs;
  } else if (promiseOrSession && typeof promiseOrSession.prompt === 'function') {
    targetPromise = promiseOrSession.prompt(promptOrMs);
    if (typeof timeoutMs === 'number') effectiveTimeout = timeoutMs;
  } else {
    targetPromise = Promise.resolve(promiseOrSession);
  }

  let timeoutId;
  return Promise.race([
    targetPromise,
    new Promise((_, reject) => {
      timeoutId = setTimeout(() => reject(new Error('LLM_TIMEOUT')), effectiveTimeout);
    })
  ]).finally(() => clearTimeout(timeoutId));
}

/**
 * Creates ONE LanguageModel session and reuses it across multiple document chunks.
 * Integrates Heuristic Priority Sampling (Top-K), 3.5-second per-chunk timeout,
 * and early exit on high-confidence detection.
 * @param {Array<{chunkIndex: number, text: string}>} chunks 
 * @returns {Promise<Array<Object>>}
 */
async function runMultiChunkLLMCheck(chunks = []) {
  if (!Array.isArray(chunks) || chunks.length === 0) {
    return [];
  }
  if (shouldUseExtensionDocumentForPromptAPI()) {
    try {
      return await requestPromptAPIInExtensionDocument('OFFSCREEN_RUN_MULTI_CHUNK_LLM_CHECK', { chunks });
    } catch (error) {
      return chunks.map((chunk, index) => ({
        chunkIndex: typeof chunk.chunkIndex === 'number' ? chunk.chunkIndex : index,
        sensitive: false,
        category: null,
        confidence: 0,
        skipped: true,
        failed: true,
        reason: error.message || 'Extension-document Prompt API execution failed.'
      }));
    }
  }

  const results = [];

  // Phase 1: Heuristic Priority Sampling (Top-K Chunk Selection)
  const selectPriorityFn = typeof selectPriorityChunks === 'function' 
    ? selectPriorityChunks 
    : (typeof globalThis !== 'undefined' && globalThis.selectPriorityChunks) 
      ? globalThis.selectPriorityChunks 
      : null;

  if (!selectPriorityFn) {
    return chunks.map((chunk, idx) => ({
      chunkIndex: typeof chunk.chunkIndex === 'number' ? chunk.chunkIndex : idx,
      sensitive: false,
      category: null,
      confidence: 0,
      skipped: true,
      failed: true,
      reason: 'Chunk prioritization is unavailable.'
    }));
  }
  const candidateChunks = selectPriorityFn(chunks, 2);

  // Identify which chunk indices were skipped due to clean heuristic score (score == 0)
  const candidateIndices = new Set(candidateChunks.map(c => c.chunkIndex));

  for (let idx = 0; idx < chunks.length; idx++) {
    const originalChunkIndex = typeof chunks[idx] === 'object' && chunks[idx] && typeof chunks[idx].chunkIndex === 'number'
      ? chunks[idx].chunkIndex
      : idx;

    if (!candidateIndices.has(originalChunkIndex)) {
      results.push({
        chunkIndex: originalChunkIndex,
        sensitive: false,
        category: null,
        confidence: 0,
        skipped: true,
        reason: 'HEURISTIC_TRIAGE_CLEAN'
      });
    }
  }

  // If no candidate chunks exceed suspicion threshold, return early
  if (candidateChunks.length === 0) {
    console.log(`[AI Governance Perf] Heuristic Priority Sampling cleared all ${chunks.length} chunks. Bypassing Prompt API LLM completely.`);
    return results;
  }

  const availability = await checkPromptAPIAvailability();
  if (isAuthorizedRegexFallbackAvailability(availability)) {
    console.warn(`[AI Governance Perf] Prompt API unavailable (${availability}). Multi-chunk check skipped for candidate chunks.`);
    candidateChunks.forEach(c => {
      if (!results.some(r => r.chunkIndex === c.chunkIndex)) {
        results.push({
          chunkIndex: c.chunkIndex,
          sensitive: false,
          category: null,
          confidence: 0,
          skipped: true,
          reason: `Prompt API unavailable (${availability})`,
          degradedMode: 'regex-only'
        });
      }
    });
    return results;
  }
  if (!isPromptAPIReady(availability)) {
    return chunks.map((chunk, idx) => ({
      chunkIndex: typeof chunk.chunkIndex === 'number' ? chunk.chunkIndex : idx,
      sensitive: false,
      category: null,
      confidence: 0,
      skipped: true,
      failed: true,
      reason: `Unexpected Prompt API availability status (${availability})`
    }));
  }

  const sessionStart = performance.now();
  let session = null;

  try {
    const sessionPromise = createPromptAPISession();
    if (!sessionPromise) throw new Error('Prompt API session creation is unavailable.');
    session = await promptWithTimeout(sessionPromise, 7000);

    const sessionTimeMs = Math.round(performance.now() - sessionStart);
    console.log(`[AI Governance Perf] LanguageModel Session Creation: ${sessionTimeMs} ms (Session reused across ${candidateChunks.length} candidate chunks out of ${chunks.length} total)`);

    if (!session) {
      throw new Error('Failed to instantiate LanguageModel session');
    }

    for (let i = 0; i < candidateChunks.length; i++) {
      const chunk = candidateChunks[i];
      const chunkStart = performance.now();

      let responseText = null;
      try {
        responseText = await promptWithTimeout(session.prompt(`Analyze prompt: "${chunk.text}"`, {
          responseConstraint: PROMPT_RESPONSE_SCHEMA
        }), 7000);
      } catch (timeoutErr) {
        console.warn(`[AI Governance Perf] Priority Chunk ${chunk.chunkIndex} timed out (7000ms limit). Flagging LLM_TIMEOUT.`);
        results.push({
          chunkIndex: chunk.chunkIndex,
          sensitive: false,
          category: null,
          confidence: 0,
          skipped: true,
          timedOut: true,
          reason: 'LLM_TIMEOUT'
        });
        break; // Exit candidate loop on timeout
      }

      const chunkInferenceMs = Math.round(performance.now() - chunkStart);
      const parsedResult = extractAndParseJSON(responseText);
      if (!parsedResult) throw new Error('Prompt API returned an invalid governance response.');

      const chunkResult = {
        chunkIndex: chunk.chunkIndex,
        sensitive: parsedResult.sensitive,
        category: parsedResult.category || (parsedResult.sensitive ? 'confidential_context' : null),
        confidence: parsedResult.confidence,
        skipped: false,
        latencyMs: chunkInferenceMs
      };

      console.log(`[AI Governance Perf] Priority Chunk ${chunk.chunkIndex} Inference: ${chunkInferenceMs} ms | Sensitive: ${chunkResult.sensitive} | Confidence: ${chunkResult.confidence}`);

      results.push(chunkResult);

      // EARLY EXIT Optimization: If candidate chunk returns sensitive with confidence >= 0.85, abort remaining chunk evaluations immediately!
      if (chunkResult.sensitive && chunkResult.confidence >= 0.85) {
        console.log(`[AI Governance Perf] Early Exit triggered on Priority Chunk ${chunk.chunkIndex} (Confidence: ${chunkResult.confidence}). Halting remaining chunk evaluations.`);
        break;
      }
    }

  } catch (err) {
    if (err.message === 'LLM_TIMEOUT') {
      console.warn('[AI Governance Perf] Local LLM multi-chunk check timed out (7000ms limit). Gracefully falling back to Regex-only.');
    } else {
      console.error('[AI Governance Perf] Error in runMultiChunkLLMCheck (graceful fallback active):', err);
    }
    candidateChunks.forEach(c => {
      if (!results.some(r => r.chunkIndex === c.chunkIndex)) {
        results.push({
          chunkIndex: c.chunkIndex,
          sensitive: false,
          category: null,
          confidence: 0,
          skipped: true,
          timedOut: err.message === 'LLM_TIMEOUT',
          failed: err.message !== 'LLM_TIMEOUT',
          reason: err.message === 'LLM_TIMEOUT' ? 'LLM_TIMEOUT' : (err.message || 'LLM execution exception')
        });
      }
    });
  } finally {
    if (session && typeof session.destroy === 'function') {
      try { await session.destroy(); } catch (_) {}
    }
  }

  return results;
}

// Universal Export Wrapper for Node.js, Web Worker, and Browser Contexts
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    runLLMCheck,
    runMultiChunkLLMCheck,
    checkPromptAPIAvailability,
    promptWithTimeout,
    extractAndParseJSON,
    PROMPT_API_LANGUAGE_OPTIONS,
    PROMPT_RESPONSE_SCHEMA
  };
}
if (typeof globalThis !== 'undefined') {
  globalThis.runLLMCheck = runLLMCheck;
  globalThis.runMultiChunkLLMCheck = runMultiChunkLLMCheck;
  globalThis.checkPromptAPIAvailability = checkPromptAPIAvailability;
}
if (typeof self !== 'undefined') {
  self.runLLMCheck = runLLMCheck;
  self.runMultiChunkLLMCheck = runMultiChunkLLMCheck;
  self.checkPromptAPIAvailability = checkPromptAPIAvailability;
}
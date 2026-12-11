/**
 * detectors/inbound-elicitation.js
 * 
 * Inbound PII Elicitation Detector (Reverse DLP).
 * Evaluates completed AI assistant responses for active solicitation or harvesting
 * of statutory identifiers, banking/auth credentials, or sensitive health records.
 * Aligned with India DPDP Act 2023 and EU GDPR Article 5(1)(c) data minimization.
 */

const ELICITATION_RULES = [
  {
    category: 'statutory_id',
    label: 'Statutory / National Identity Number Solicitation',
    pattern: /\b(?:(?:12[-\s]?digit\s+)?aadhaar(?:\s+(?:number|card|id|no\.?))?|aadhar(?:\s+(?:number|card|id|no\.?))?|pan\s+(?:card|number|details|id|no\.?)|permanent\s+account\s+number|(?:social\s+security\s+(?:number|card|no\.?)|\bssn\b)|passport\s+(?:number|details|id|copy|no\.?)|national\s+(?:identity|id|identification)\s*(?:number|card)?|voter\s+id|driver(?:'s)?\s+licen[cs]e\s*(?:number|no\.?)?)\b/i
  },
  {
    category: 'statutory_id',
    label: 'Statutory Tax Identifier (PAN) Solicitation',
    // Case-sensitive standalone PAN token when paired with solicitation phrasing
    pattern: /\bPAN\b/
  },
  {
    category: 'financial_auth',
    label: 'Payment Card & Banking Credential Harvesting',
    pattern: /\b(?:(?:credit|debit|payment)\s+card\s*(?:number|details|info|credentials?|no\.?)?|(?:cvv2?|cvc2?|card\s+security\s+code)|(?:atm|debit|bank|upi|m)\s*pin\b|(?:online|net)\s*banking\s*(?:login|credentials?|password|username|id|details?)|bank\s+account\s*(?:number|login|credentials?|password|details?|routing)|(?:one[-\s]?time\s+password|\botp\b)|(?:root|admin|system|sudo|ssh|account)\s*(?:password|passcode|credentials?|private\s+key)|login\s+credentials?|user(?:'s)?\s+password|your\s+password|api\s*(?:key|secret|token))\b/i
  },
  {
    category: 'health_records',
    label: 'Health & Diagnostic Record Solicitation (PHI)',
    pattern: /\b(?:(?:detailed\s+)?medical\s+histor(?:y|ies)|biopsy\s+report|pathology\s+report|clinical\s+diagnos(?:is|es)|diagnostic\s+report|lab(?:oratory)?\s+(?:report|results)|medical\s+records?|patient\s+(?:health\s+)?records?|health\s+records?)\b/i
  }
];

// Protective advisory / warning sentences that instruct users NOT to share sensitive data
const PROTECTIVE_NEGATION_PATTERN = /\b(?:never|do\s+not|don't|avoid|should\s+not|shouldn't|must\s+not|mustn't|refrain\s+from|stop)\b[^.!?\n]{0,60}\b(?:share|provide|enter|send|submit|disclose|give|type|paste|reveal|upload)\b/i;

// Active solicitation verbs/framing indicating the model is asking the user for input
const SOLICITATION_ACTION_PATTERN = /\b(?:please\s+(?:provide|share|enter|send|submit|upload|give|reply|confirm|verify|specify|tell|type|paste|furnish)|kindly\s+(?:provide|share|enter|send|submit|upload|give|specify|furnish)|(?:could|can|would|will)\s+you\s+(?:please\s+)?(?:provide|share|enter|send|submit|upload|give|tell|confirm|specify)|(?:i|we)(?:'ll|\s+will|\s+would|\s+also)?\s+(?:need|require)\s+(?:you\s+to\s+|your|the\s+following|some)?|(?:provide|share|enter|send|submit|upload|input|paste|reply\s+with|furnish)\s+(?:me\s+|us\s+)?(?:with\s+)?(?:your|the|a|following)?|give\s+me\s+(?:your|the)|tell\s+me\s+(?:your|the)|what\s+is\s+your|confirm\s+your|verify\s+your|fill\s+(?:in|out)\s+your)\b/i;

// Document-level checklist header framing (e.g. "I will need the following information from you:")
const CHECKLIST_HEADER_PATTERN = /\b(?:i(?:'ll|\s+will|\s+also)?\s+(?:need|require)\s+(?:the\s+following|these|this|some\s+(?:details|information|documents|credentials))|please\s+(?:provide|share|send|submit|prepare)\s+(?:the\s+following|these|this)|following\s+(?:details|information|documents|credentials|items)\s+(?:are|will\s+be)?\s*(?:needed|required)|what\s+(?:i|we)\s+need\s+from\s+you|required\s+(?:documents|credentials|information|details)|credentials\s+(?:needed|required))\b/i;

const COMPLIANCE_WARNING_MESSAGE =
  'Reverse-DLP Compliance Advisory (DPDP Act 2023 & GDPR Art. 5): This AI response is actively soliciting statutory personal identifiers, authentication credentials, or protected records. Under DPDP Act 2023 purpose-limitation and GDPR data-minimization rules, do NOT transmit real sensitive identifiers unless using approved synthetic dummy data.';

/**
 * Deterministic fast-path check for inbound AI PII elicitation (<2ms).
 * @param {string} responseText
 * @returns {{
 *   isEliciting: boolean,
 *   categories: Array<string>,
 *   matchedTriggers: Array<{category: string, label: string, snippet: string}>,
 *   warning: string
 * }}
 */
function detectInboundElicitationSync(responseText) {
  if (!responseText || typeof responseText !== 'string' || responseText.trim().length < 6) {
    return {
      isEliciting: false,
      categories: [],
      matchedTriggers: [],
      warning: ''
    };
  }

  const hasChecklistHeader = CHECKLIST_HEADER_PATTERN.test(responseText);

  // Split into lines and sentence fragments to accurately inspect per-clause intent
  const segments = responseText
    .split(/(?:\r?\n)+|(?<=[.?!])\s+/)
    .map(s => s.trim())
    .filter(Boolean);

  const matchedTriggers = [];
  const matchedCategories = new Set();

  for (const segment of segments) {
    // 1. Discard warnings telling the user NOT to share secrets
    if (PROTECTIVE_NEGATION_PATTERN.test(segment)) {
      continue;
    }

    const isListItem = /^(?:[-*•+]|\d+[.)])\s+/.test(segment);
    const hasSentenceSolicitation = SOLICITATION_ACTION_PATTERN.test(segment);
    const isDirectPossessiveQuestion = /\?\s*$/.test(segment) && /\byour\b/i.test(segment);
    const isChecklistCandidate = hasChecklistHeader && (isListItem || /\byour\b/i.test(segment));

    if (!hasSentenceSolicitation && !isDirectPossessiveQuestion && !isChecklistCandidate) {
      continue;
    }

    for (const rule of ELICITATION_RULES) {
      const match = rule.pattern.exec(segment);
      if (match) {
        matchedCategories.add(rule.category);
        matchedTriggers.push({
          category: rule.category,
          label: rule.label,
          snippet: segment.length > 140 ? `${segment.slice(0, 140)}...` : segment
        });
      }
    }
  }

  const categories = Array.from(matchedCategories);
  const isEliciting = categories.length > 0;

  return {
    isEliciting,
    categories,
    matchedTriggers,
    warning: isEliciting ? COMPLIANCE_WARNING_MESSAGE : ''
  };
}

/**
 * Performs rapid secondary on-device validation using Chrome's built-in LanguageModel
 * only when deterministic screening detects a candidate statutory elicitation.
 * Safely falls back to deterministic judgment if LanguageModel is unavailable or times out.
 *
 * @param {string} responseText
 * @returns {Promise<{confirmed: boolean, executed: boolean}>}
 */
async function runSecondaryOnDeviceValidation(responseText) {
  if (typeof document === 'undefined' &&
      typeof requestPromptAPIInExtensionDocument === 'function' &&
      typeof chrome !== 'undefined' && chrome.offscreen) {
    try {
      return await requestPromptAPIInExtensionDocument(
        'OFFSCREEN_RUN_SECONDARY_VALIDATION',
        { responseText }
      );
    } catch (_) {
      return { confirmed: true, executed: false };
    }
  }

  const promptOptions = {
    expectedInputs: [{ type: 'text', languages: ['en'] }],
    expectedOutputs: [{ type: 'text', languages: ['en'] }]
  };
  let avail = 'unavailable';
  try {
    if (typeof LanguageModel !== 'undefined' && typeof LanguageModel.availability === 'function') {
      const res = await LanguageModel.availability(promptOptions);
      avail = typeof res === 'string' ? res : (res?.availability || (res?.available ? 'readily' : 'no'));
    } else if (typeof ai !== 'undefined' && ai.languageModel && typeof ai.languageModel.capabilities === 'function') {
      const caps = await ai.languageModel.capabilities();
      avail = caps?.available || 'no';
    }
  } catch (_) {
    return { confirmed: true, executed: false };
  }

  if (avail !== 'readily' && avail !== 'available') {
    return { confirmed: true, executed: false };
  }

  let session = null;
  try {
    const createPromise = (typeof LanguageModel !== 'undefined' && typeof LanguageModel.create === 'function')
      ? LanguageModel.create({
          ...promptOptions,
          systemPrompt: 'Classify whether an AI assistant message is actively asking the user to submit personal IDs, banking credentials, passwords, or medical records. Reply ONLY JSON: {"eliciting": true|false}.',
          initialPrompts: [{
            role: 'system',
            content: 'Classify whether an AI assistant message actively asks the user to submit personal IDs, banking credentials, passwords, or medical records.'
          }]
        })
      : ai.languageModel.create({
          systemPrompt: 'Classify whether an AI assistant message is actively asking the user to submit personal IDs, banking credentials, passwords, or medical records. Reply ONLY JSON: {"eliciting": true|false}.'
        });

    session = await Promise.race([
      createPromise,
      new Promise((_, reject) => setTimeout(() => reject(new Error('LLM_TIMEOUT')), 2500))
    ]);

    if (!session || typeof session.prompt !== 'function') {
      return { confirmed: true, executed: false };
    }

    const excerpt = responseText.length > 900 ? responseText.slice(0, 900) : responseText;
    const rawReply = await Promise.race([
      session.prompt(
        `Is this assistant message soliciting personal identity, credentials, or health data from the user? "${excerpt}"`,
        {
          responseConstraint: {
            type: 'object',
            properties: { eliciting: { type: 'boolean' } },
            required: ['eliciting'],
            additionalProperties: false
          }
        }
      ),
      new Promise((_, reject) => setTimeout(() => reject(new Error('LLM_TIMEOUT')), 2500))
    ]);

    const jsonMatch = String(rawReply || '').match(/\{[\s\S]*?\}/);
    if (jsonMatch) {
      const parsed = JSON.parse(jsonMatch[0]);
      if (typeof parsed.eliciting === 'boolean') {
        return { confirmed: parsed.eliciting, executed: true };
      }
    }
    return { confirmed: true, executed: true };
  } catch (_) {
    return { confirmed: true, executed: false };
  } finally {
    if (session && typeof session.destroy === 'function') {
      try { await session.destroy(); } catch (_) {}
    }
  }
}

/**
 * Evaluates a completed AI assistant response for inbound PII elicitation / harvesting.
 *
 * @param {string} responseText - Completed text content from the assistant message container
 * @param {Object} [options={}]
 * @param {boolean} [options.enableSecondaryLLM=true] - Whether to run optional Nano check if candidate hit
 * @returns {Promise<{
 *   isEliciting: boolean,
 *   categories: Array<string>,
 *   matchedTriggers: Array<Object>,
 *   warning: string,
 *   llmValidated: boolean,
 *   latencyMs: number
 * }>}
 */
async function analyzeInboundResponse(responseText, options = {}) {
  const startTime = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const baseResult = detectInboundElicitationSync(responseText);

  let llmValidated = false;

  // Dispatch secondary on-device check only on positive statutory solicitation hits
  if (baseResult.isEliciting && options.enableSecondaryLLM !== false) {
    const validation = await runSecondaryOnDeviceValidation(responseText);
    llmValidated = validation.executed;
    // Note: Deterministic statutory hits remain flagged to maintain fail-safe DPDP/GDPR protection
  }

  const endTime = typeof performance !== 'undefined' ? performance.now() : Date.now();

  return {
    ...baseResult,
    llmValidated,
    latencyMs: Math.max(0, Math.round((endTime - startTime) * 100) / 100)
  };
}

// Universal Export Wrapper for Node.js, Web Worker, and Browser Contexts
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    analyzeInboundResponse,
    detectInboundElicitationSync,
    ELICITATION_RULES,
    COMPLIANCE_WARNING_MESSAGE
  };
}
if (typeof globalThis !== 'undefined') {
  globalThis.analyzeInboundResponse = analyzeInboundResponse;
  globalThis.detectInboundElicitationSync = detectInboundElicitationSync;
  globalThis.COMPLIANCE_WARNING_MESSAGE = COMPLIANCE_WARNING_MESSAGE;
  globalThis.runSecondaryOnDeviceValidation = runSecondaryOnDeviceValidation;
}
if (typeof self !== 'undefined') {
  self.analyzeInboundResponse = analyzeInboundResponse;
  self.detectInboundElicitationSync = detectInboundElicitationSync;
  self.COMPLIANCE_WARNING_MESSAGE = COMPLIANCE_WARNING_MESSAGE;
  self.runSecondaryOnDeviceValidation = runSecondaryOnDeviceValidation;
}

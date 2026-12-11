const GOVERNANCE_ACTIONS = new Set(['allow', 'redact', 'block']);
const FIXED_FLOOR_CATEGORIES = new Set([
  'credit_card',
  'api_key',
  'private_key',
  'jwt_token',
  'cvv_code',
  'pin_passcode',
  'national_id',
  'database_url'
]);

function isValidRiskScore(value) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 100;
}

function containsAnyMatch(text, matches) {
  return Array.isArray(matches) && matches.some(match => {
    const value = match && (match.match || match.value);
    return typeof value === 'string' && value.length > 0 && text.includes(value);
  });
}

function isValidDecisionData(data) {
  return Boolean(
    data &&
    typeof data === 'object' &&
    !Array.isArray(data) &&
    GOVERNANCE_ACTIONS.has(data.action) &&
    isValidRiskScore(data.riskScore) &&
    typeof data.explanation === 'string' &&
    Array.isArray(data.reasons) &&
    data.auditLogged === true &&
    (data.fixedFloorTriggered !== true || data.action === 'block') &&
    (data.riskScore < 90 || data.action === 'block') &&
    (!Array.isArray(data.regexMatches) ||
      !data.regexMatches.some(match => match && FIXED_FLOOR_CATEGORIES.has(match.category)) ||
      data.action === 'block')
  );
}

function validateGovernanceResponse(response, options = {}) {
  if (!response || response.success !== true || !isValidDecisionData(response.data)) return false;

  const { data } = response;
  const isAuthorizedTimeoutDecision = decision =>
    decision.action === 'allow' &&
    decision.timeoutDegraded === true &&
    decision.auditFlag === 'TIMEOUT_DEGRADED' &&
    decision.degradedMode === 'regex-only-timeout' &&
    Array.isArray(decision.regexMatches) &&
    decision.regexMatches.length === 0;

  if (options.kind === 'prompt') {
    if (!Array.isArray(data.regexMatches) || !data.llmResult || typeof data.llmResult !== 'object') return false;
    if (typeof data.llmResult.sensitive !== 'boolean' ||
        typeof data.llmResult.skipped !== 'boolean' ||
        typeof data.llmResult.confidence !== 'number' ||
        !Number.isFinite(data.llmResult.confidence) ||
        data.llmResult.confidence < 0 ||
        data.llmResult.confidence > 1 ||
        (data.llmResult.category !== null && typeof data.llmResult.category !== 'string') ||
        data.llmResult.failed === true) return false;
    const promptTimedOut = data.llmResult.timedOut === true ||
      data.timeoutDegraded === true ||
      data.degradedMode === 'regex-only-timeout';
    if (promptTimedOut && data.action !== 'block' && !isAuthorizedTimeoutDecision(data)) return false;
    if (data.action === 'redact') {
      if (typeof data.redactedText !== 'string' || data.redactedText === options.originalText) return false;
      if (containsAnyMatch(data.redactedText, data.regexMatches)) return false;
      if (data.regexMatches.length === 0) return false;
    }
    if (data.regexMatches.some(match => match && FIXED_FLOOR_CATEGORIES.has(match.category)) &&
        data.action !== 'block') return false;
    return true;
  }

  if (options.kind === 'image') {
    const imageTimedOut = data.timeoutDegraded === true ||
      data.degradedMode === 'regex-only-timeout' ||
      (data.llmResult && data.llmResult.timedOut === true);
    if (imageTimedOut && data.action !== 'block' && !isAuthorizedTimeoutDecision(data)) return false;
    if (data.action === 'allow') {
      if (!data.ocrResult || typeof data.ocrResult.text !== 'string') return false;
      if (data.isVisualImage === true && data.ocrResult.text.trim() !== '') return false;
      if (data.isVisualImage !== true &&
          (data.sourceType !== 'image_ocr' || !data.llmResult ||
            typeof data.llmResult.sensitive !== 'boolean' ||
            typeof data.llmResult.skipped !== 'boolean' ||
            typeof data.llmResult.confidence !== 'number' ||
            !Number.isFinite(data.llmResult.confidence) ||
            data.llmResult.confidence < 0 || data.llmResult.confidence > 1 ||
            data.llmResult.failed === true || data.llmResult.timedOut === true)) {
        return false;
      }
    }
    if (data.action === 'redact' &&
        (!Array.isArray(data.regexMatches) || data.regexMatches.length === 0 ||
          !data.ocrResult || typeof data.ocrResult.text !== 'string' ||
          !Array.isArray(data.redactionBoxes) || data.redactionBoxes.length === 0)) return false;
    return true;
  }

  if (options.kind === 'batch') {
    if (!Array.isArray(data.fileResults) || data.fileResults.length !== options.expectedFileCount) return false;
    const results = data.fileResults;
    if (!results.every(result =>
      isValidDecisionData(result) &&
      typeof result.fileName === 'string' &&
      Array.isArray(result.regexMatches)
    )) return false;
    if (results.some(result => {
      const timedOut = result.timeoutDegraded === true ||
        result.degradedMode === 'regex-only-timeout' ||
        (Array.isArray(result.chunkLLMResults) && result.chunkLLMResults.some(chunk => chunk && chunk.timedOut));
      return timedOut && result.action !== 'block' && !isAuthorizedTimeoutDecision(result);
    })) return false;
    if (results.some(result => result.action === 'block') && data.action !== 'block') return false;
    if (data.action === 'block' && !results.some(result => result.action === 'block')) return false;
    if (results.some(result => result.action === 'redact') &&
        !results.some(result => result.action === 'block') && data.action !== 'redact') return false;
    if (data.action === 'redact' && !results.some(result => result.action === 'redact')) return false;
    if (data.action === 'allow' && results.some(result => result.action !== 'allow')) return false;
    if (Array.isArray(options.expectedFileNames) &&
        results.some((result, index) => result.fileName !== options.expectedFileNames[index])) return false;
    return true;
  }

  return true;
}

function redactTextWithMatches(text, matches) {
  if (typeof text !== 'string' || !Array.isArray(matches) || matches.length === 0) return null;

  let redacted = text;
  let replaced = false;
  for (const match of matches) {
    const value = match && (match.match || match.value);
    if (typeof value !== 'string' || value.length === 0) continue;
    if (redacted.includes(value)) {
      redacted = redacted.split(value).join(`[REDACTED_${String(match.category || 'DATA').toUpperCase()}]`);
      replaced = true;
    }
  }

  if (!replaced || containsAnyMatch(redacted, matches)) return null;
  return redacted;
}

function isVerifiedRedactedImage(original, redacted) {
  return Boolean(
    original &&
    redacted &&
    redacted !== original &&
    typeof redacted.name === 'string' &&
    /^redacted_/i.test(redacted.name) &&
    Number.isFinite(redacted.size) &&
    redacted.size > 0 &&
    Number.isInteger(redacted.redactedBoxesCount) &&
    redacted.redactedBoxesCount > 0
  );
}

function clearFileInputSelection(input) {
  if (!input || input.tagName !== 'INPUT' || input.type !== 'file') return true;
  try {
    input.value = '';
    return !input.files || input.files.length === 0;
  } catch (_) {
    return false;
  }
}

function filterMatchesForSettings(matches, settings = {}) {
  if (!Array.isArray(matches)) return [];
  if (settings.enableRegex !== false) return matches;
  return matches.filter(match => match && FIXED_FLOOR_CATEGORIES.has(match.category));
}

function dispatchGovernanceDecision(response, options) {
  if (!validateGovernanceResponse(response, options)) {
    if (typeof options.onInvalid === 'function') options.onInvalid();
    return false;
  }
  options.onDecision(response.data);
  return true;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    GOVERNANCE_ACTIONS,
    FIXED_FLOOR_CATEGORIES,
    containsAnyMatch,
    validateGovernanceResponse,
    redactTextWithMatches,
    isVerifiedRedactedImage,
    clearFileInputSelection,
    filterMatchesForSettings,
    dispatchGovernanceDecision
  };
}
if (typeof globalThis !== 'undefined') {
  Object.assign(globalThis, {
    GOVERNANCE_ACTIONS,
    FIXED_FLOOR_CATEGORIES,
    containsAnyMatch,
    validateGovernanceResponse,
    redactTextWithMatches,
    isVerifiedRedactedImage,
    clearFileInputSelection,
    filterMatchesForSettings,
    dispatchGovernanceDecision
  });
}

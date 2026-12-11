/**
 * engine/policy.js
 * 
 * Two-Layer Policy Decision Engine:
 * Layer 1: Fixed Security Floor (Non-negotiable, hardcoded security rules that cannot be bypassed)
 * Layer 2: Admin Customizable Policy Layer (Can tighten thresholds, but never loosen the Fixed Floor)
 */

// Default customizable thresholds
const DEFAULT_POLICY_CONFIG = {
  blockThreshold: 75,
  redactThreshold: 45,
  enableRegex: true,
  enableLLM: true
};

/**
 * Intelligent redaction engine that handles both structured regex matches
 * and contextual LLM detections (such as ATM PINs, tokens, and credentials).
 * 
 * @param {string} text - Original prompt text
 * @param {Array} regexMatches - Matches from detectors/regex.js
 * @param {Object} llmResult - Result from detectors/llm.js
 * @returns {string} Redacted prompt text
 */
function generateRedactedText(text, regexMatches = [], llmResult = {}) {
  let result = text;

  // 1. Redact structured regex matches (Credit Cards, API Keys, SSNs, Emails)
  if (Array.isArray(regexMatches) && regexMatches.length > 0) {
    for (const match of regexMatches) {
      const matchVal = match.match || match.value;
      if (matchVal) {
        const placeholder = `[REDACTED_${(match.category || 'DATA').toUpperCase()}]`;
        result = result.split(matchVal).join(placeholder);
      }
    }
  }

  // 2. Contextual Redaction Fallback: If LLM flagged sensitivity but Regex missed specific tokens
  if (llmResult && llmResult.sensitive) {
    const category = (llmResult.category || '').toLowerCase();

    // Financial / ATM PINs / CVV / 4-8 digit standalone security numbers
    if (category.includes('financial') || category.includes('proprietary')) {
      // Replaces 4 to 8 digit standalone numbers (e.g. ATM PINs, OTP codes)
      result = result.replace(/\b\d{4,8}\b/g, '[REDACTED_PIN]');
    }

    // Passwords or credential key-value patterns (e.g. pin = 1234, pwd: xyz)
    result = result.replace(/(pin|password|passcode|secret|key|token)\s*[:=]\s*(\S+)/gi, '$1: [REDACTED_SECRET]');
  }

  return result;
}

/**
 * Evaluates prompt detection results against the two-layer policy system.
 * 
 * @param {Object} input
 * @param {string} [input.promptText] - Original prompt text
 * @param {Array} input.regexMatches - Regex detection matches
 * @param {Object} input.llmResult - Local LLM detection result
 * @param {Object} input.riskAnalysis - Result from calculateRiskScore()
 * @param {Object} [input.customPolicyConfig] - Admin policy settings from storage
 * @returns {{ action: 'allow'|'redact'|'block', riskScore: number, reasons: Array<Object>, fixedFloorTriggered: boolean, redactedText: string }}
 */
function evaluatePolicy({
  promptText = '',
  regexMatches = [],
  llmResult = {},
  chunkLLMResults = [],
  unscannable = false,
  fileName = '',
  unscannableReason = '',
  riskAnalysis = { score: 0, breakdown: {} },
  customPolicyConfig = {}
}) {
  const riskScore = riskAnalysis.score;
  const reasons = [];

  // ==========================================
  // LAYER 1: FIXED SECURITY FLOOR (IMMUTABLE)
  // ==========================================

  // Fixed Floor Rule A: Valid Credit Card numbers are ALWAYS blocked
  const creditCardHits = regexMatches.filter(m => m.category === 'credit_card');
  if (creditCardHits.length > 0) {
    reasons.push({
      type: 'fixed_floor_violation',
      category: 'credit_card',
      description: 'Contains verified Credit Card financial data (Fixed Security Floor rule)'
    });
  }

  // Fixed Floor Rule B: API Secrets and Keys are ALWAYS blocked
  const apiKeyHits = regexMatches.filter(m => m.category === 'api_key');
  if (apiKeyHits.length > 0) {
    reasons.push({
      type: 'fixed_floor_violation',
      category: 'api_key',
      description: 'Contains API Keys / Secret Credentials (Fixed Security Floor rule)'
    });
  }

  // Fixed Floor Rule C: Cryptographic Private Keys (PEM/SSH/RSA) are ALWAYS blocked
  const privateKeyHits = regexMatches.filter(m => m.category === 'private_key');
  if (privateKeyHits.length > 0) {
    reasons.push({
      type: 'fixed_floor_violation',
      category: 'private_key',
      description: 'Contains Cryptographic Private Key / PEM block (Fixed Security Floor rule)'
    });
  }

  // Fixed Floor Rule D: JSON Web Tokens (JWT) / Bearer Credentials are ALWAYS blocked
  const jwtHits = regexMatches.filter(m => m.category === 'jwt_token');
  if (jwtHits.length > 0) {
    reasons.push({
      type: 'fixed_floor_violation',
      category: 'jwt_token',
      description: 'Contains JSON Web Token / Bearer Credential (Fixed Security Floor rule)'
    });
  }

  // Fixed Floor Rule E: Card Security Codes (CVV/CVC) are ALWAYS blocked
  const cvvHits = regexMatches.filter(m => m.category === 'cvv_code');
  if (cvvHits.length > 0) {
    reasons.push({
      type: 'fixed_floor_violation',
      category: 'cvv_code',
      description: 'Contains Card Verification Value (CVV/CVC) (Fixed Security Floor rule)'
    });
  }

  // Fixed Floor Rule F: PIN / Passcodes are ALWAYS blocked
  const pinHits = regexMatches.filter(m => m.category === 'pin_passcode');
  if (pinHits.length > 0) {
    reasons.push({
      type: 'fixed_floor_violation',
      category: 'pin_passcode',
      description: 'Contains ATM PIN or Secret Passcode (Fixed Security Floor rule)'
    });
  }

  // Fixed Floor Rule G: National Identity / SSNs are ALWAYS blocked
  const nationalIdHits = regexMatches.filter(m => m.category === 'national_id');
  if (nationalIdHits.length > 0) {
    reasons.push({
      type: 'fixed_floor_violation',
      category: 'national_id',
      description: 'Contains Social Security / National Identity Numbers (Fixed Security Floor rule)'
    });
  }

  // Fixed Floor Rule H: Database Connection URIs are ALWAYS blocked
  const dbUriHits = regexMatches.filter(m => m.category === 'database_url');
  if (dbUriHits.length > 0) {
    reasons.push({
      type: 'fixed_floor_violation',
      category: 'database_url',
      description: 'Contains Database Connection String / URI credentials (Fixed Security Floor rule)'
    });
  }

  // Fixed Floor Rule I: Unscannable / Image / Binary File (Fail-Closed Security Floor)
  if (unscannable) {
    reasons.push({
      type: 'fixed_floor_violation',
      category: 'unscannable_file',
      description: `File '${fileName || 'attachment'}' cannot be text-verified (${unscannableReason || 'image/binary format'}). Fail-Closed Security Policy enforced.`
    });
  }

  // Fixed Floor Rule D: Critical Risk Score (>= 90) is ALWAYS blocked
  if (riskScore >= 90 && reasons.length === 0) {
    reasons.push({
      type: 'fixed_floor_violation',
      category: 'critical_risk',
      description: `Critical overall risk rating (${riskScore}/100 exceeds absolute floor limit of 90)`
    });
  }

  // Pre-calculate redacted text for non-blocked policies
  const redactedText = generateRedactedText(promptText, regexMatches, llmResult);

  // If ANY Fixed Floor rule triggered, enforce immediate BLOCK regardless of custom config
  if (reasons.length > 0) {
    return {
      action: 'block',
      riskScore: Math.max(riskScore, 95),
      reasons: reasons,
      fixedFloorTriggered: true,
      redactedText: redactedText
    };
  }

  // ==========================================
  // LAYER 2: CUSTOMIZABLE ADMIN POLICY LAYER
  // ==========================================

  // Resolve admin configuration, ensuring custom settings can tighten but NEVER loosen security
  const configuredBlockThreshold = Number(customPolicyConfig.blockThreshold);
  const configuredRedactThreshold = Number(customPolicyConfig.redactThreshold);
  const blockThreshold = Math.max(0, Math.min(
    89,
    Number.isFinite(configuredBlockThreshold)
      ? configuredBlockThreshold
      : DEFAULT_POLICY_CONFIG.blockThreshold
  ));
  const policy = {
    blockThreshold,
    redactThreshold: Math.max(0, Math.min(
      blockThreshold,
      Number.isFinite(configuredRedactThreshold)
        ? configuredRedactThreshold
        : DEFAULT_POLICY_CONFIG.redactThreshold
    ))
  };

  // Compile structured regex reasons
  for (const match of regexMatches) {
    reasons.push({
      type: 'structured_pattern',
      category: match.category,
      description: `Detected structured pattern: ${match.label || match.category}`
    });
  }

  // Compile LLM contextual sensitivity reasons
  if (llmResult && llmResult.sensitive && !llmResult.skipped) {
    const confidencePct = Math.round((llmResult.confidence || 0.8) * 100);
    const category = llmResult.category || 'confidential';
    reasons.push({
      type: 'contextual_sensitivity',
      category: category,
      description: `On-device AI flagged contextual sensitivity (${category}) with ${confidencePct}% confidence`
    });
  }

  // Compile LLM timeout fail-safe reasons (Risk-Weighted Fail-Safe / RWFS)
  const hasTimeout = Boolean(
    riskAnalysis.timedOut || 
    (llmResult && llmResult.timedOut) || 
    (Array.isArray(chunkLLMResults) && chunkLLMResults.some(c => c.timedOut))
  );

  // Action decision logic
  let action = 'allow';
  let effectiveRiskScore = riskScore;
  let timeoutDegraded = false;
  let auditFlag = null;
  let degradedMode = null;

  const hasSyntacticIndicators = Array.isArray(regexMatches) && regexMatches.length > 0;
  const hasBlockingRegexMatches = regexMatches.some(m => m.severity && m.severity !== 'low');

  if (hasTimeout) {
    if (hasSyntacticIndicators) {
      // RWFS Case A: Timeout + syntactic risk indicators -> Fail-Closed BLOCK
      action = 'block';
      effectiveRiskScore = Math.max(effectiveRiskScore, 85);
      auditFlag = 'RWFS_FAIL_CLOSED_BLOCK';
      reasons.push({
        type: 'llm_timeout_failsafe',
        category: 'timeout_failsafe',
        code: 'RWFS_FAIL_CLOSED_BLOCK',
        description: 'On-device SLM timed out with syntactic risk indicators present; Risk-Weighted Fail-Safe enforced fail-closed BLOCK.'
      });
    } else {
      // RWFS Case B: Timeout + zero syntactic indicators -> Degraded Allow with audit flag
      timeoutDegraded = true;
      degradedMode = 'regex-only-timeout';
      auditFlag = 'TIMEOUT_DEGRADED';
      reasons.push({
        type: 'llm_timeout_failsafe',
        category: 'timeout_failsafe',
        code: 'TIMEOUT_DEGRADED',
        description: 'TIMEOUT_DEGRADED: On-device SLM timed out; zero syntactic risk indicators detected, permitted with degraded audit flag.'
      });
    }
  }

  const hasRegexOnlyFallback = Boolean(
    (llmResult && llmResult.degradedMode === 'regex-only') ||
    (Array.isArray(chunkLLMResults) && chunkLLMResults.some(chunk => chunk && chunk.degradedMode === 'regex-only'))
  );
  if (!degradedMode && hasRegexOnlyFallback) {
    degradedMode = 'regex-only';
    auditFlag = 'REGEX_ONLY_FALLBACK';
    reasons.push({
      type: 'analysis_degraded',
      category: 'regex_only_fallback',
      code: 'REGEX_ONLY_FALLBACK',
      description: 'Gemini Nano was unavailable or disabled; the authorized Regex-only decision was applied.'
    });
  }

  if (action !== 'block') {
    if (effectiveRiskScore >= policy.blockThreshold) {
      action = 'block';
    } else if (effectiveRiskScore >= policy.redactThreshold || hasBlockingRegexMatches) {
      action = 'redact';
    }
  }

  return {
    action: action,
    riskScore: effectiveRiskScore,
    reasons: reasons,
    fixedFloorTriggered: false,
    timeoutDegraded: timeoutDegraded,
    degradedMode: degradedMode,
    auditFlag: auditFlag,
    redactedText: redactedText
  };
}

// Support both ES Modules and script environment exports
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { evaluatePolicy, generateRedactedText, DEFAULT_POLICY_CONFIG };
} else if (typeof globalThis !== 'undefined') {
  globalThis.evaluatePolicy = evaluatePolicy;
  globalThis.generateRedactedText = generateRedactedText;
  globalThis.DEFAULT_POLICY_CONFIG = DEFAULT_POLICY_CONFIG;
}
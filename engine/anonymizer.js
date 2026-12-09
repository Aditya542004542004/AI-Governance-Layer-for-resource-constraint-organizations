/**
 * engine/anonymizer.js
 * 
 * Synthetic Data & Reformulation Engine (Deterministic, <5ms On-Device).
 * Maps sensitive credentials, PII, and named entities to realistic, structure-preserving
 * dummy tokens so reasoning, code syntax, and formatting remain completely intact.
 * Zero external network calls and zero recursive LLM overhead.
 */

const SYNTHETIC_CARDS = [
  '4111 1111 1111 1111',
  '4242 4242 4242 4242',
  '4000 1234 5678 9017',
  '5500 0000 0000 0004'
];

const DB_MOCK_DEFAULTS = {
  postgres: 'postgres://mock_user:mock_pass@localhost:5432/test_db',
  postgresql: 'postgresql://mock_user:mock_pass@localhost:5432/test_db',
  mysql: 'mysql://mock_user:mock_pass@localhost:3306/test_db',
  mongodb: 'mongodb://mock_user:mock_pass@localhost:27017/test_db',
  'mongodb+srv': 'mongodb://mock_user:mock_pass@localhost:27017/test_db',
  redis: 'redis://mock_user:mock_pass@localhost:6379/0',
  mssql: 'mssql://mock_user:mock_pass@localhost:1433/test_db',
  oracle: 'oracle://mock_user:mock_pass@localhost:1521/test_db',
  sqlite: 'sqlite://localhost/test_db.sqlite'
};

/**
 * Produces a privacy-safe masked representation of an original sensitive value
 * for use as a key in entityMap.
 * @param {string} raw
 * @param {string} category
 * @returns {string}
 */
function maskOriginalIdentity(raw, category = 'data') {
  if (!raw || typeof raw !== 'string') return `[${category}]`;
  const trimmed = raw.trim();

  if (category === 'email' && trimmed.includes('@')) {
    const [local, domain] = trimmed.split('@');
    const maskedLocal = local.length > 1 ? `${local[0]}***` : '***';
    return `${maskedLocal}@${domain}`;
  }

  if (category === 'database_url') {
    const schemeMatch = trimmed.match(/^([a-zA-Z0-9+]+):\/\//);
    const scheme = schemeMatch ? schemeMatch[1] : 'db';
    return `${scheme}://***:***@***`;
  }

  if (category === 'private_key') {
    return '-----BEGIN *** PRIVATE KEY-----';
  }

  if (trimmed.length <= 6) {
    return `${trimmed[0]}***`;
  }

  const prefixLen = Math.min(4, Math.floor(trimmed.length / 4));
  const suffixLen = Math.min(4, Math.floor(trimmed.length / 4));
  return `${trimmed.slice(0, prefixLen)}****${trimmed.slice(trimmed.length - suffixLen)}`;
}

/**
 * Resolves the structure-preserving synthetic replacement for a matched sensitive token.
 */
function buildSyntheticToken(rawMatch, category, counters, rawToSynthetic) {
  if (rawToSynthetic.has(rawMatch)) {
    return rawToSynthetic.get(rawMatch);
  }

  let replacement = '[SYNTHETIC_DATA]';

  switch (category) {
    case 'credit_card': {
      const idx = counters.card % SYNTHETIC_CARDS.length;
      let candidate = SYNTHETIC_CARDS[idx];
      if (candidate.replace(/\D/g, '') === rawMatch.replace(/\D/g, '')) {
        candidate = SYNTHETIC_CARDS[(idx + 1) % SYNTHETIC_CARDS.length];
      }
      if (rawMatch.includes('-')) {
        candidate = candidate.replace(/\s/g, '-');
      } else if (!rawMatch.includes(' ')) {
        candidate = candidate.replace(/\s/g, '');
      }
      counters.card++;
      replacement = candidate;
      break;
    }

    case 'database_url': {
      const schemeMatch = rawMatch.match(/^([a-zA-Z0-9+]+):\/\//i);
      const scheme = schemeMatch ? schemeMatch[1].toLowerCase() : 'postgres';
      replacement = DB_MOCK_DEFAULTS[scheme] || `${scheme}://mock_user:mock_pass@localhost:5432/test_db`;
      break;
    }

    case 'api_key': {
      if (/^sk-proj-/i.test(rawMatch)) {
        replacement = 'sk-proj-mocktoken0000000000000000000000';
      } else if (/^sk-ant-/i.test(rawMatch)) {
        replacement = 'sk-ant-mocktoken0000000000000000000000';
      } else if (/^sk-/i.test(rawMatch)) {
        replacement = 'sk-mocktoken0000000000000000000000';
      } else if (/^AKIA/i.test(rawMatch)) {
        replacement = 'AKIAMOCKTEST00000001';
      } else if (/^AIza/i.test(rawMatch)) {
        replacement = 'AIzaMockApiKey000000000000000000000';
      } else if (/^gh[pousr]_/i.test(rawMatch)) {
        const prefix = rawMatch.slice(0, 4);
        replacement = `${prefix}MockGitHubToken00000000000000000000`;
      } else if (/^xox[baprs]-/i.test(rawMatch)) {
        const prefix = rawMatch.slice(0, 5);
        replacement = `${prefix}0000000000-mocktoken0000`;
      } else if (/^ya29\./i.test(rawMatch)) {
        replacement = 'ya29.mockOAuthToken00000000000000000000';
      } else if (/^AQ/i.test(rawMatch) && rawMatch.length >= 20) {
        replacement = 'AQMockCredentialToken000000000000000000';
      } else {
        // Assignment syntax: KEY = "secret" -> preserve key, assignment, quotes & vendor prefix if present
        const assignMatch = rawMatch.match(/^([A-Za-z0-9_]+\s*[:=]\s*)(['"]?)([^\s'"]+)\2$/);
        if (assignMatch) {
          const [, prefix, quote, innerVal] = assignMatch;
          if (/^(?:sk-(?:proj-|ant-)?|AKIA|AIza|gh[pousr]_|xox[baprs]-|ya29\.)/i.test(innerVal)) {
            const innerSynthetic = buildSyntheticToken(innerVal, 'api_key', counters, rawToSynthetic);
            replacement = `${prefix}${quote}${innerSynthetic}${quote}`;
          } else {
            const suffixNum = String(++counters.secret).padStart(3, '0');
            replacement = `${prefix}${quote}mock_token_${suffixNum}${quote}`;
          }
        } else {
          replacement = `mock_api_key_${String(++counters.secret).padStart(3, '0')}`;
        }
      }
      break;
    }

    case 'jwt_token': {
      replacement = 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJtb2NrX3VzZXIifQ.mock_signature';
      break;
    }

    case 'private_key': {
      replacement = '-----BEGIN MOCK PRIVATE KEY-----\nMIIE_SYNTHETIC_DUMMY_KEY_BLOCK_0000\n-----END MOCK PRIVATE KEY-----';
      break;
    }

    case 'email': {
      counters.email++;
      const idxLabel = counters.email === 1 ? '' : String(counters.email);
      let candidate = `user.sample${idxLabel}@example.com`;
      if (candidate.toLowerCase() === rawMatch.toLowerCase()) {
        candidate = `user.mock${counters.email}@example.com`;
      }
      replacement = candidate;
      break;
    }

    case 'pin_passcode': {
      const prefixMatch = rawMatch.match(/^((?:atm\s*pin|my\s*pin|pin\s*code|passcode|pin|password)\s*(?:[:=]|is)\s*)(['"]?)(\S+)\2$/i);
      if (prefixMatch) {
        const [, prefix, quote, val] = prefixMatch;
        const mockVal = /^\d+$/.test(val) ? '9999' : 'mock_password_9999';
        replacement = `${prefix}${quote}${mockVal}${quote}`;
      } else {
        replacement = 'pin: 9999';
      }
      break;
    }

    case 'cvv_code': {
      const cvvMatch = rawMatch.match(/^((?:cvv[2]?|cvc[2]?|cid|security\s*code)\s*(?:[:=]|is)\s*)(['"]?)(\d{3,4})\2$/i);
      if (cvvMatch) {
        const [, prefix, quote] = cvvMatch;
        replacement = `${prefix}${quote}999${quote}`;
      } else {
        replacement = 'cvv: 999';
      }
      break;
    }

    case 'potential_credential': {
      const credMatch = rawMatch.match(/^([\s\S]*?(?:[:=]|is)\s*)(['"]?)([^\s'"]+)\2$/i);
      if (credMatch) {
        const [, prefix, quote] = credMatch;
        replacement = `${prefix}${quote}mock_credential_001${quote}`;
      } else {
        replacement = 'mock_credential_001';
      }
      break;
    }

    case 'national_id': {
      if (rawMatch.includes('-')) {
        replacement = '000-00-0001';
      } else {
        replacement = '9999 0000 0001';
      }
      break;
    }

    case 'pan': {
      replacement = 'ABCDE0000F';
      break;
    }

    case 'iban': {
      replacement = 'DE00000000000000000000';
      break;
    }

    case 'phone': {
      replacement = '+1-555-010-0001';
      break;
    }

    case 'pii': {
      const piiPrefixMatch = rawMatch.match(/^((?:authors?|researchers?|investigators?|corresponding\s+author|affiliations?|department\s+of)\s*[:=]\s*)(.+)$/i);
      if (piiPrefixMatch) {
        const [, prefix, entityVal] = piiPrefixMatch;
        const trimmedEntity = entityVal.trim();
        const aliasSuffix = counters.entity < 26
          ? String.fromCharCode(65 + counters.entity)
          : String(counters.entity + 1);
        counters.entity++;
        const alias = `User_${aliasSuffix}`;
        rawToSynthetic.set(trimmedEntity, alias);
        replacement = `${prefix}${alias}`;
      } else {
        const aliasSuffix = counters.entity < 26
          ? String.fromCharCode(65 + counters.entity)
          : String(counters.entity + 1);
        counters.entity++;
        replacement = `User_${aliasSuffix}`;
      }
      break;
    }

    case 'named_entity': {
      const aliasSuffix = counters.entity < 26
        ? String.fromCharCode(65 + counters.entity)
        : String(counters.entity + 1);
      counters.entity++;
      replacement = `User_${aliasSuffix}`;
      break;
    }

    default: {
      replacement = `[MOCK_${(category || 'DATA').toUpperCase()}]`;
      break;
    }
  }

  rawToSynthetic.set(rawMatch, replacement);
  return replacement;
}

/**
 * Generates sequential anonymous entity labels (User_A, User_B, ...) for explicit role/named
 * individual references while preserving role keywords and maintaining prompt-wide consistency.
 */
function anonymizeNamedEntities(text, counters, rawToSynthetic, entityMap) {
  let result = text;

  // Match role-anchored person names (e.g., "Employee John Doe", "Patient: Alice Smith", "Dr. Jane Miller")
  const roleNameRegex = /\b((?:[Ee]mployee|[Pp]atient|[Cc]ustomer|[Cc]lient|[Aa]pplicant|[Cc]andidate|[Ss]taff|[Mm]ember|[Uu]ser|[Dd]octor|[Dd]r\.?|[Mm]r\.?|[Mm]rs\.?|[Mm]s\.?)\s*(?:[Nn]ame\s*)?(?:[:=]|[Ii]s)?\s+)([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20})?)\b/g;

  const discoveredNames = [];
  let match;
  while ((match = roleNameRegex.exec(text)) !== null) {
    const candidateName = match[2].trim();
    if (!/^User_[A-Z0-9]+$/i.test(candidateName) && !['Test', 'Mock', 'Sample', 'Admin', 'Root', 'Example'].includes(candidateName)) {
      discoveredNames.push(candidateName);
    }
  }

  // Also capture explicit PII author/researcher assignments (e.g. "Author: Jane Doe")
  const authorRegex = /\b((?:[Aa]uthors?|[Rr]esearchers?|[Ii]nvestigators?|[Cc]orresponding\s+[Aa]uthor)\s*[:=]\s*)([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20})+)/g;
  while ((match = authorRegex.exec(text)) !== null) {
    const candidateName = match[2].trim();
    if (!/^User_[A-Z0-9]+$/i.test(candidateName)) {
      discoveredNames.push(candidateName);
    }
  }

  // Preserve order of first appearance for sequential aliases (User_A, User_B...),
  // then perform string replacement longest-first to avoid partial substring collisions.
  const uniqueInOrder = Array.from(new Set(discoveredNames));
  const nameToAlias = [];

  for (const name of uniqueInOrder) {
    const alias = buildSyntheticToken(name, 'named_entity', counters, rawToSynthetic);
    const maskedKey = maskOriginalIdentity(name, 'named_entity');
    entityMap[maskedKey] = alias;
    nameToAlias.push({ name, alias });
  }

  nameToAlias.sort((a, b) => b.name.length - a.name.length);
  for (const { name, alias } of nameToAlias) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const globalNameRe = new RegExp(`\\b${escaped}\\b`, 'g');
    result = result.replace(globalNameRe, alias);
  }

  return result;
}

/**
 * Generates synthetic dummy replacements for all sensitive credentials, PII, and named entities.
 * Executes deterministically in <5ms with zero external calls or recursive LLM invocations.
 *
 * @param {string} promptText - Original raw prompt text
 * @param {Array<Object>} [regexMatches=[]] - Structured matches from detectors/regex.js
 * @param {Object} [llmResult={}] - Contextual sensitivity output from detectors/llm.js
 * @returns {{
 *   syntheticText: string,
 *   entityMap: Object<string, string>,
 *   strategyAdvice: string,
 *   replacementsCount: number,
 *   latencyMs: number
 * }}
 */
function generateSyntheticReplacement(promptText, regexMatches = [], llmResult = {}) {
  const startTime = typeof performance !== 'undefined' ? performance.now() : Date.now();

  if (!promptText || typeof promptText !== 'string') {
    return {
      syntheticText: '',
      entityMap: {},
      strategyAdvice: 'No prompt content supplied for synthetic anonymization.',
      replacementsCount: 0,
      latencyMs: 0
    };
  }

  let effectiveMatches = Array.isArray(regexMatches) ? [...regexMatches] : [];

  // Fallback: If regexMatches were not supplied externally, run regex engine directly if available
  if (effectiveMatches.length === 0) {
    const regexRunner = typeof runRegexChecks === 'function'
      ? runRegexChecks
      : (typeof globalThis !== 'undefined' && typeof globalThis.runRegexChecks === 'function')
        ? globalThis.runRegexChecks
        : null;
    if (regexRunner) {
      effectiveMatches = regexRunner(promptText);
    }
  }

  // Priority ordering ensures broader container tokens (database_url, private_key, jwt, api_key)
  // are substituted before sub-tokens (e.g. an email embedded inside a connection string).
  const categoryPriority = {
    private_key: 1,
    database_url: 2,
    jwt_token: 3,
    api_key: 4,
    credit_card: 5,
    national_id: 6,
    iban: 7,
    pan: 8,
    cvv_code: 9,
    pin_passcode: 10,
    email: 11,
    phone: 12,
    potential_credential: 13,
    pii: 14
  };

  effectiveMatches.sort((a, b) => {
    const pa = categoryPriority[a.category] || 50;
    const pb = categoryPriority[b.category] || 50;
    if (pa !== pb) return pa - pb;
    return (b.match?.length || 0) - (a.match?.length || 0);
  });

  const counters = { card: 0, email: 0, secret: 0, entity: 0 };
  const rawToSynthetic = new Map();
  const entityMap = {};

  let syntheticText = promptText;
  let replacementsCount = 0;

  // 1. Replace structured regex matches
  for (const hit of effectiveMatches) {
    const rawVal = hit.match || hit.value;
    if (!rawVal || typeof rawVal !== 'string') continue;

    // Skip if already replaced (e.g. embedded inside a previously replaced DB URI)
    if (!syntheticText.includes(rawVal)) continue;

    const category = hit.category || 'data';
    const syntheticToken = buildSyntheticToken(rawVal, category, counters, rawToSynthetic);
    const maskedKey = maskOriginalIdentity(rawVal, category);
    entityMap[maskedKey] = syntheticToken;

    syntheticText = syntheticText.split(rawVal).join(syntheticToken);
    replacementsCount++;
  }

  // 2. Replace role-anchored & repeated named entities consistently (User_A, User_B, ...)
  const beforeEntities = syntheticText;
  syntheticText = anonymizeNamedEntities(syntheticText, counters, rawToSynthetic, entityMap);
  if (syntheticText !== beforeEntities) {
    replacementsCount += counters.entity;
  }

  // 3. Contextual fallback if LLM flagged sensitivity (e.g., credential/financial/medical)
  // that bypassed rigid regex syntax
  if (llmResult && llmResult.sensitive) {
    const llmCat = (llmResult.category || '').toLowerCase();

    syntheticText = syntheticText.replace(
      /\b(pin|password|passcode|pwd|secret|token|api[_\s-]*key)\s*([:=])\s*(['"]?)([^\s'"\n]{3,})\3/gi,
      (full, keyName, sep, quote, val) => {
        if (/^(mock_|9999|User_)/i.test(val)) return full;
        const mockVal = /^\d+$/.test(val) ? '9999' : 'mock_secret_001';
        entityMap[maskOriginalIdentity(val, 'secret')] = mockVal;
        replacementsCount++;
        return `${keyName}${sep} ${quote}${mockVal}${quote}`;
      }
    );

    if (llmCat.includes('financial') || llmCat.includes('proprietary')) {
      syntheticText = syntheticText.replace(/\b\d{4,6}\b/g, (digits) => {
        if (digits === '9999') return digits;
        const num = parseInt(digits, 10);
        if (digits.length === 4 && num >= 1900 && num <= 2099) return digits;
        entityMap[maskOriginalIdentity(digits, 'pin_passcode')] = '9999';
        replacementsCount++;
        return '9999';
      });
    }
  }

  const endTime = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const latencyMs = Math.max(0, Math.round((endTime - startTime) * 100) / 100);

  const strategyAdvice = replacementsCount > 0
    ? `Replaced ${replacementsCount} sensitive item${replacementsCount === 1 ? '' : 's'} with structure-preserving synthetic dummy tokens. Your prompt syntax, formatting, and analytical intent remain intact.`
    : 'No sensitive tokens required synthetic substitution; prompt structure preserved as-is.';

  return {
    syntheticText,
    entityMap,
    strategyAdvice,
    replacementsCount,
    latencyMs
  };
}

// Universal Export Wrapper for Node.js, Web Worker, and Browser Contexts
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    generateSyntheticReplacement,
    maskOriginalIdentity,
    SYNTHETIC_CARDS
  };
}
if (typeof globalThis !== 'undefined') {
  globalThis.generateSyntheticReplacement = generateSyntheticReplacement;
  globalThis.maskOriginalIdentity = maskOriginalIdentity;
}
if (typeof self !== 'undefined') {
  self.generateSyntheticReplacement = generateSyntheticReplacement;
  self.maskOriginalIdentity = maskOriginalIdentity;
}

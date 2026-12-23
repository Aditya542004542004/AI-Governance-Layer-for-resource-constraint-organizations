/**
 * detectors/regex.js
 * 
 * Intercepts and scans prompt text for structured sensitive patterns
 * using native JavaScript RegExp engine. No external libraries used.
 * Includes Luhn algorithm validation for credit card detection.
 */

// Common English technical/academic dictionary words that should never be flagged as secret API tokens
const COMMON_ENGLISH_WORDS = new Set([
  'imported', 'attached', 'generated', 'implementation', 'protocol', 'management',
  'variable', 'framework', 'function', 'server', 'endpoint', 'system', 'process',
  'services', 'security', 'database', 'overview', 'architecture', 'application',
  'component', 'interface', 'configuration', 'parameter', 'response', 'request',
  'payload', 'research', 'encrypted', 'encryption', 'algorithm', 'operation',
  'operations', 'generation', 'authentication', 'verification', 'mechanism',
  'pipeline', 'definition', 'execution', 'interception', 'middleware'
]);

const EXACT_LOOPBACK_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '::1',
  '[::1]',
  '0.0.0.0'
]);

const LOOPBACK_PLACEHOLDER_PASSWORDS = new Set([
  '', 'pass', 'password', 'pwd', 'secret', 'your_password', 'your-password',
  'changeme', 'change_me', 'replace_me', 'placeholder', 'dummy', 'mock',
  'mock_pass', 'test', 'testpass', 'localdev', 'dev', 'example', 'admin',
  'root', 'postgres', 'mysql', 'redis'
]);

const DB_URI_SCHEMES_RE = /^(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|mssql|oracle|sqlite):\/\//i;
const BRACKET_PLACEHOLDER_RE = /^<[a-z0-9_.-]+>$/i;
const ENV_VAR_REFERENCE_RE = /^(?:(?:process\.env|import\.meta\.env|os\.environ|Deno\.env|env)\.[A-Za-z_][A-Za-z0-9_.]*|\$\{?[A-Z][A-Z0-9_]{2,}\}?)$/;
const DOC_TEMPLATE_TOKEN_RE = /^(?:sk-(?:proj-|ant-)?)?(?:YOUR_[A-Z0-9_]+|REPLACE_[A-Z0-9_]+|INSERT_[A-Z0-9_]+|ENTER_[A-Z0-9_]+|API_KEY_HERE|YOUR_KEY_HERE|TEST_KEY_HERE|PLACEHOLDER(?:_[A-Z0-9_]+)?|<[A-Za-z0-9_.-]+>)$/;
const VENDOR_KEY_PREFIX_RE = /^(?:sk-(?:proj-|ant-)?|AKIA|AIza|gh[pousr]_|xox[baprs]-|ya29\.|AQ\.)/;

function isRepeatedCharPlaceholder(token) {
  if (!token || typeof token !== 'string') return false;
  const body = token.replace(VENDOR_KEY_PREFIX_RE, '');
  if (body.length < 8) return false;
  return /^([A-Za-z0-9_.*-])\1{7,}$/.test(body);
}

function isPlaceholderToken(token) {
  if (!token || typeof token !== 'string') return false;
  const trimmed = token.trim();
  if (!trimmed) return false;
  return (
    DOC_TEMPLATE_TOKEN_RE.test(trimmed) ||
    isRepeatedCharPlaceholder(trimmed) ||
    /^[*xX]{4,}$/.test(trimmed)
  );
}

/**
 * Validates whether a matched database URI carries real/non-placeholder credentials
 * or targets a non-loopback host. Inspects strictly the matched URI string.
 * @param {string} uriStr
 * @returns {boolean}
 */
function validateDatabaseUriMatch(uriStr) {
  if (!uriStr || typeof uriStr !== 'string') return false;
  const cleanUri = uriStr.trim().replace(/^['"]|['"]$/g, '');
  const schemeMatch = cleanUri.match(DB_URI_SCHEMES_RE);
  if (!schemeMatch) return false;

  const rest = cleanUri.slice(schemeMatch[0].length);
  const lastAtIdx = rest.lastIndexOf('@');

  if (lastAtIdx === -1) {
    // No user:pass@ section; split hostPort vs path/query
    const hostPort = rest.split(/[/?#]/)[0];
    const pathAndQuery = rest.slice(hostPort.length);
    const host = (hostPort.startsWith('[')
      ? (hostPort.match(/^(\[[^\]]+\])/)?.[1] || hostPort)
      : hostPort.split(':')[0]
    ).toLowerCase();

    // Even without '@', flag if query or path carries credential parameters (e.g. ?password=, ?token=, ?secret=)
    const credParamMatch = pathAndQuery.match(/(?:^|[?&/;])(?:password|passwd|pwd|pass|secret|token|api[_-]?key|access[_-]?key|auth|credential)\s*=\s*([^&\s'"]*)/i);
    if (credParamMatch) {
      const paramVal = (credParamMatch[1] || '').trim();
      if (!paramVal || !isPlaceholderToken(paramVal)) {
        return true;
      }
    }

    if (EXACT_LOOPBACK_HOSTS.has(host) || BRACKET_PLACEHOLDER_RE.test(host)) {
      return false;
    }
    return true;
  }

  const userInfo = rest.slice(0, lastAtIdx);
  const hostAndRest = rest.slice(lastAtIdx + 1);
  const hostPort = hostAndRest.split(/[/?#]/)[0];
  const host = (hostPort.startsWith('[')
    ? (hostPort.match(/^(\[[^\]]+\])/)?.[1] || hostPort)
    : hostPort.split(':')[0]
  ).toLowerCase();

  const colonIdx = userInfo.indexOf(':');
  const user = (colonIdx === -1 ? userInfo : userInfo.slice(0, colonIdx)).trim();
  const pass = (colonIdx === -1 ? '' : userInfo.slice(colonIdx + 1)).trim();

  const passIsAbsent = pass.length === 0;
  const passIsPlaceholder = (
    BRACKET_PLACEHOLDER_RE.test(pass) ||
    isPlaceholderToken(pass) ||
    LOOPBACK_PLACEHOLDER_PASSWORDS.has(pass.toLowerCase()) ||
    (user.length > 0 && user.toLowerCase() === pass.toLowerCase())
  );

  // Placeholder/bracketed host alone (e.g. <host>) MUST NOT clear a real password
  if (BRACKET_PLACEHOLDER_RE.test(host)) {
    return !(passIsAbsent || passIsPlaceholder);
  }

  // Exact loopback host match (localhost.prod.com is NOT loopback)
  if (EXACT_LOOPBACK_HOSTS.has(host)) {
    if (passIsAbsent || passIsPlaceholder) {
      const pathAndQuery = hostAndRest.slice(hostPort.length);
      const credParamMatch = pathAndQuery.match(/(?:^|[?&/;])(?:password|passwd|pwd|pass|secret|token|api[_-]?key|access[_-]?key|auth|credential)\s*=\s*([^&\s'"]*)/i);
      if (credParamMatch) {
        const paramVal = (credParamMatch[1] || '').trim();
        if (!paramVal || !isPlaceholderToken(paramVal)) {
          return true;
        }
      }
      return false;
    }
    return true;
  }

  return true;
}

/**
 * Validates API Key matches to discard false positives on English prose,
 * runtime env-var references, documentation placeholders, and safe DB URI templates.
 * Inspects strictly the matched string.
 */
function validateApiKeyMatch(matchStr) {
  if (!matchStr || typeof matchStr !== 'string') return false;

  const assignMatch = matchStr.match(/^[A-Za-z0-9_.\s-]+\s*[:=]\s*([\s\S]+)$/);
  if (assignMatch) {
    const rawRhs = assignMatch[1].trim().replace(/^['"]|['"]$/g, '').trim();
    const rhsLower = rawRhs.toLowerCase();

    if (COMMON_ENGLISH_WORDS.has(rhsLower)) {
      return false;
    }
    if (ENV_VAR_REFERENCE_RE.test(rawRhs)) {
      return false;
    }
    if (DB_URI_SCHEMES_RE.test(rawRhs)) {
      return validateDatabaseUriMatch(rawRhs);
    }
    if (isPlaceholderToken(rawRhs)) {
      return false;
    }
    return true;
  }

  // Standalone vendor-prefixed token
  const cleanedToken = matchStr.trim().replace(/^['"]|['"]$/g, '');
  if (isPlaceholderToken(cleanedToken)) {
    return false;
  }
  return true;
}

/**
 * Validates email matches, excluding RFC 2606 / RFC 6761 reserved example/test domains.
 * Inspects strictly the matched email address.
 */
function validateEmailMatch(matchStr) {
  if (!matchStr || typeof matchStr !== 'string') return false;
  const atIdx = matchStr.lastIndexOf('@');
  if (atIdx === -1) return false;
  const domain = matchStr.slice(atIdx + 1).trim().toLowerCase();
  if (!domain) return false;

  if (
    domain === 'example.com' ||
    domain === 'example.org' ||
    domain === 'example.net' ||
    domain.endsWith('.example.com') ||
    domain.endsWith('.example.org') ||
    domain.endsWith('.example.net') ||
    domain.endsWith('.example') ||
    domain.endsWith('.invalid') ||
    domain.endsWith('.localhost') ||
    domain.endsWith('.test')
  ) {
    return false;
  }
  return true;
}

/**
 * Validates US SSN and Indian Aadhaar national_id matches.
 * Note: Excluding unspaced 12-digit YYYYMMDDxxxx strings eliminates calendar build IDs
 * such as 202612221022, with the documented trade-off that a rare unspaced Aadhaar
 * whose first 8 digits form a valid 19xx/20[0-4]x calendar date could be missed.
 */
function validateNationalIdMatch(matchStr) {
  if (!matchStr || typeof matchStr !== 'string') return false;
  const trimmed = matchStr.trim();

  // US SSN (XXX-XX-XXXX)
  if (/^\d{3}-\d{2}-\d{4}$/.test(trimmed)) {
    const [area, group, serial] = trimmed.split('-');
    if (area === '000' || area === '666' || group === '00' || serial === '0000') {
      return false;
    }
    if (/^(\d)\1{2}-\1{2}-\1{4}$/.test(trimmed)) {
      return false;
    }
    return true;
  }

  // Indian Aadhaar (12 digits, optionally spaced/dashed 4-4-4)
  const hasSeparator = /[-\s]/.test(trimmed);
  const digits = trimmed.replace(/\D/g, '');
  if (digits.length !== 12) return false;

  // UIDAI Aadhaar numbers never begin with 0 or 1 (filters epoch ms timestamps like 173488001022)
  if (!/^[2-9]/.test(digits)) {
    return false;
  }
  if (/^(\d)\1{11}$/.test(digits)) {
    return false;
  }

  // For unspaced 12-digit integers, exclude calendar date-stamped build IDs (YYYYMMDDxxxx)
  if (!hasSeparator && /^(?:19\d{2}|20[0-4]\d)(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{4}$/.test(digits)) {
    return false;
  }

  return true;
}

/**
 * Validates phone matches: preserves bare Indian/international mobile formats (e.g. 9876543210, 919876543210),
 * while discarding bare digit strings that are clearly Unix timestamps or YYYYMMDD* build IDs.
 */
function validatePhoneMatch(matchStr) {
  if (!matchStr || typeof matchStr !== 'string') return false;
  const trimmed = matchStr.trim();

  // If formatted with phone punctuation (+, parens, spaces, dots, hyphens), keep as phone
  if (!/^\d+$/.test(trimmed)) {
    return true;
  }

  // Bare 10-digit Unix seconds (2017-2033: 1500000000..1999999999) or 12-13 digit Unix ms/epoch timestamps (140000000000..1999999999999)
  if (/^(?:1[5-9]\d{8}|1[4-9]\d{10,11})$/.test(trimmed)) {
    return false;
  }

  // Bare 10-13 digit calendar build IDs starting with YYYYMMDD (e.g. 202612221022)
  if (/^(?:19\d{2}|20[0-4]\d)(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{2,5}$/.test(trimmed)) {
    return false;
  }

  return true;
}

/**
 * Validates an Indian Permanent Account Number (PAN Card).
 * Format: 5 uppercase letters, 4 digits, 1 uppercase letter (e.g. ABCPE1234F).
 * 4th character must be one of the registered entity types:
 * P (Person), C (Company), H (HUF), F (Firm), A (AOP), T (Trust), B (BOI), L (Local), J (Artificial Juridical), G (Government).
 */
function validatePan(pan) {
  if (!pan || typeof pan !== 'string' || pan.length !== 10) return false;
  const entityType = pan.charAt(3).toUpperCase();
  return 'PCHFATBLJG'.includes(entityType);
}

/**
 * Validates an International Bank Account Number (IBAN) using the ISO 13616 / MOD-97 algorithm.
 */
function validateIban(ibanStr) {
  if (!ibanStr || typeof ibanStr !== 'string') return false;
  const clean = ibanStr.replace(/[\s-]/g, '').toUpperCase();
  if (clean.length < 15 || clean.length > 34) return false;
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(clean)) return false;

  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let numericStr = '';
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      numericStr += (code - 55).toString();
    } else {
      numericStr += rearranged[i];
    }
  }

  let remainder = 0;
  for (let i = 0; i < numericStr.length; i += 7) {
    const chunk = remainder.toString() + numericStr.substring(i, i + 7);
    remainder = parseInt(chunk, 10) % 97;
  }
  return remainder === 1;
}

// Configurable regex patterns and detection definitions
const REGEX_CONFIG = [
  {
    category: 'credit_card',
    label: 'Credit Card Number',
    // Matches 13-19 digit card patterns with optional dashes or spaces
    pattern: /\b(?:4[0-9]{3}[-\s]?[0-9]{4}[-\s]?[0-9]{4}[-\s]?[0-9]{1,4}|5[1-5][0-9]{2}[-\s]?[0-9]{4}[-\s]?[0-9]{4}[-\s]?[0-9]{4}|3[47][0-9]{2}[-\s]?[0-9]{6}[-\s]?[0-9]{5}|6(?:011|5[0-9]{2})[-\s]?[0-9]{4}[-\s]?[0-9]{4}[-\s]?[0-9]{4}|\d{13,19})\b/g,
    validate: (matchStr) => luhnCheck(matchStr),
    severity: 'critical'
  },
  {
    category: 'private_key',
    label: 'Cryptographic Private Key (PEM/SSH/RSA)',
    pattern: /(?:-----BEGIN (?:[A-Z0-9_-]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9_-]+ )?PRIVATE KEY-----|-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)/gi,
    severity: 'critical'
  },
  {
    category: 'jwt_token',
    label: 'JSON Web Token (JWT) / Bearer Credential',
    pattern: /\beyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b/g,
    severity: 'critical'
  },
  {
    category: 'cvv_code',
    label: 'Card Security Code (CVV/CVC)',
    pattern: /\b(?:cvv[2]?|cvc[2]?|cid|security\s*code)\s*[:=is\s]+['"]?\b(\d{3,4})\b['"]?/gi,
    severity: 'critical'
  },
  {
    category: 'email',
    label: 'Email Address',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    validate: (matchStr) => validateEmailMatch(matchStr),
    severity: 'medium'
  },
  {
    category: 'pan',
    label: 'Permanent Account Number (Indian PAN Card)',
    pattern: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g,
    validate: (matchStr) => validatePan(matchStr),
    severity: 'medium'
  },
  {
    category: 'iban',
    label: 'International Bank Account Number (IBAN)',
    pattern: /\b[A-Z]{2}[0-9]{2}(?:[0-9A-Za-z]{11,30}|(?:\s[0-9A-Za-z]{4}){2,7}(?:\s[0-9A-Za-z]{1,4})?)\b/g,
    validate: (matchStr) => validateIban(matchStr),
    severity: 'medium'
  },
  {
    category: 'api_key',
    label: 'API Secret / Key',
    // Known Vendor API tokens with strict prefixes (sk-..., AKIA..., AIza..., ghp_..., xox..., ya29..., AQ...) & strict assignment operators with optional quotes for secret keys
    pattern: /\b(?:sk-(?:proj-|ant-)?[a-zA-Z0-9_-]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z-_]{20,}|gh[pousr]_[A-Za-z0-9_]{36,}|xox[baprs]-[a-zA-Z0-9]{10,}|ya29\.[a-zA-Z0-9_-]{50,}|AQ[a-zA-Z0-9_-]{40,})\b|(?:[A-Za-z0-9_]*(?:SECRET|KEY|PASSWORD|TOKEN|AUTH|PASS|CREDENTIAL|PRIVATE|DATABASE_URL|DB_URL)[A-Za-z0-9_]*)\s*[:=]\s*['"]?[a-zA-Z0-9_.:/@\-]{8,}['"]?/gi,
    validate: (matchStr) => validateApiKeyMatch(matchStr),
    severity: 'critical'
  },
  {
    category: 'database_url',
    label: 'Database Connection String',
    // Matches Database URIs: mysql://, postgres://, mongodb://, redis://, etc.
    pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|mssql|oracle|sqlite):\/\/[^\s'"]{8,}(?:\b|(?<=>))/gi,
    validate: (matchStr) => validateDatabaseUriMatch(matchStr),
    severity: 'critical'
  },
  {
    category: 'national_id',
    label: 'National Identity / Social Security Number',
    // US SSN (XXX-XX-XXXX) or Indian Aadhaar (exactly 3 groups of 4 digits or 12 digits),
    // with lookaround boundaries to avoid greedy slicing inside 16-digit card/reference numbers.
    pattern: /(?<!\d[-\s]?)\b(?:\d{3}-\d{2}-\d{4}|\d{4}[-\s]?\d{4}[-\s]?\d{4})\b(?![-\s]?\d)/g,
    validate: (matchStr) => validateNationalIdMatch(matchStr),
    severity: 'high'
  },
  {
    category: 'phone',
    label: 'Phone Number',
    // US and international standard phone formats
    pattern: /\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g,
    validate: (matchStr) => validatePhoneMatch(matchStr),
    severity: 'low'
  },
  {
    category: 'pii',
    label: 'Author / Researcher Identity (PII)',
    pattern: /\b(?:authors?|researchers?|investigators?|corresponding\s+author|affiliations?|department\s+of)\s*[:=]\s*[^\n\r]{3,120}/gi,
    severity: 'medium'
  },
  {
    category: 'pin_passcode',
    label: 'ATM PIN / Password / Secret Passcode',
    // Requires explicit assignment syntax or strict pin assignment keywords
    pattern: /\b(?:atm\s*pin|my\s*pin|pin\s*code|passcode)\s*[:=is\s]+\b(\d{4,8})\b|\b(?:pin|passcode|password)\s*[:=]\s*['"]?([a-zA-Z0-9!@#$%^&*_-]{4,32})['"]?\b/gi,
    severity: 'critical'
  },
  {
    category: 'potential_credential',
    label: 'Unverified Credential Pattern',
    // Matches "api key", "token", "secret", "password" followed by non-delimited strings (8+ chars)
    pattern: /\b(?:(?:this\s+is\s+)?(?:my\s+)?(?:api|secret|access|auth)[\s_-]*(?:key|token|code)|password|passcode)\s*[:=is\s]+([a-zA-Z0-9_\-.${}]{8,})\b/gi,
    validate: (matchStr) => {
      // Extract the trailing candidate token
      const parts = matchStr.split(/[:=is\s]+/i).filter(Boolean);
      if (parts.length === 0) return false;
      const rawCandidate = parts[parts.length - 1].trim().replace(/^['"]|['"]$/g, '');
      const candidate = rawCandidate.toLowerCase();

      // 1. If the token is a standard English/technical dictionary word, DISCARD (False Positive on prose)
      if (COMMON_ENGLISH_WORDS.has(candidate)) {
        return false;
      }

      // 2. Discard purely numeric years or small integers (e.g. 2022, 2023)
      if (/^\d{1,4}$/.test(candidate)) {
        return false;
      }

      // 3. Discard explicit env var lookup paths or documentation placeholder tokens
      if (ENV_VAR_REFERENCE_RE.test(rawCandidate) || isPlaceholderToken(rawCandidate)) {
        return false;
      }

      return true;
    },
    severity: 'low' // Explicitly LOW severity so it does NOT trigger Fixed Security Floor
  }
];

/**
 * Validates a numerical card string using the Luhn Algorithm.
 * @param {string} val 
 * @returns {boolean}
 */
function luhnCheck(val) {
  const digits = val.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  
  let sum = 0;
  let shouldDouble = false;
  
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = parseInt(digits.charAt(i), 10);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  
  return sum % 10 === 0;
}

/**
 * Scans input text against configured regex rules.
 * @param {string} text - Prompt text to inspect
 * @returns {Array<{category: string, label: string, match: string, index: number, severity: string}>}
 */
function runRegexChecks(text) {
  if (!text || typeof text !== 'string') {
    return [];
  }

  // Pre-clean text to repair broken OCR spaces (e.g. "name @ domain . com" -> "name@domain.com")
  let cleanText = text;
  if (typeof cleanOcrText === 'function') {
    cleanText = cleanOcrText(text);
  } else if (typeof globalThis !== 'undefined' && typeof globalThis.cleanOcrText === 'function') {
    cleanText = globalThis.cleanOcrText(text);
  } else {
    // Inline minimal OCR repair for email address spaces
    cleanText = text
      .replace(/([a-zA-Z0-9._%+-]+)\s*@\s*([a-zA-Z0-9.-]+)/g, '$1@$2')
      .replace(/@([a-zA-Z0-9.-]+)\s*\.\s*([a-zA-Z]{2,})/g, '@$1.$2');
  }

  const results = [];

  for (const config of REGEX_CONFIG) {
    // Reset regex lastIndex state
    config.pattern.lastIndex = 0;
    let match;

    while ((match = config.pattern.exec(cleanText)) !== null) {
      const matchedString = match[0];

      // Execute custom validation function if present (e.g. Luhn algorithm for credit cards)
      if (config.validate && !config.validate(matchedString)) {
        continue;
      }

      results.push({
        category: config.category,
        label: config.label,
        match: matchedString,
        index: match.index,
        severity: config.severity
      });
    }
  }

  return results;
}

// Support both ES Modules and script environment exports
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    runRegexChecks,
    luhnCheck,
    validatePan,
    validateIban,
    validateDatabaseUriMatch,
    validateApiKeyMatch,
    validateEmailMatch,
    validateNationalIdMatch,
    validatePhoneMatch,
    REGEX_CONFIG
  };
} else if (typeof globalThis !== 'undefined') {
  globalThis.runRegexChecks = runRegexChecks;
  globalThis.validatePan = validatePan;
  globalThis.validateIban = validateIban;
}

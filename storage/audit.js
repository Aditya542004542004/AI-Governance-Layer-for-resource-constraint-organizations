/**
 * storage/audit.js
 * 
 * Manages privacy-first local audit logging using IndexedDB strictly in extension context.
 * Stores masked governance metadata only — NEVER raw prompt text, file text, OCR text,
 * inbound response snippets, or matched secrets, and NEVER writes to host webpage IndexedDB.
 */

const DB_NAME = 'AIGovernanceDB';
const DB_VERSION = 5; // Scrubbed privacy-preserving schema + AuditLogs retention limit
const STORE_NAME = 'AuditLogs';
const CACHE_STORE_NAME = 'fileHashCache';
const CONVERSATION_STORE_NAME = 'ConversationSessions';
const DEFAULT_RETENTION_DAYS = 14;
const MAX_AUDIT_RECORDS = 1000;

const SENSITIVE_TEXT_FIELDS = [
  'promptText',
  'rawText',
  'text',
  'extractedText',
  'snippet',
  'responseText',
  'redactedText',
  'regexMatches',
  'warning',
  'explanation',
  'reasons'
];

const ALLOWED_CATEGORIES = new Set([
  'credit_card',
  'private_key',
  'jwt_token',
  'cvv_code',
  'email',
  'pan',
  'iban',
  'api_key',
  'database_url',
  'national_id',
  'phone',
  'pii',
  'pin_passcode',
  'potential_credential',
  'medical',
  'financial',
  'proprietary',
  'confidential_context',
  'unscannable_file',
  'critical_risk',
  'timeout_failsafe',
  'statutory_id',
  'financial_auth',
  'health_records',
  'synthetic_replace',
  'other_sensitive'
]);

const ALLOWED_REASON_CODES = new Set([
  'FIXED_FLOOR_CREDIT_CARD',
  'FIXED_FLOOR_API_KEY',
  'FIXED_FLOOR_PRIVATE_KEY',
  'FIXED_FLOOR_JWT_TOKEN',
  'FIXED_FLOOR_CVV_CODE',
  'FIXED_FLOOR_PIN_PASSCODE',
  'FIXED_FLOOR_NATIONAL_ID',
  'FIXED_FLOOR_DATABASE_URL',
  'FIXED_FLOOR_UNSCANNABLE_FILE',
  'FIXED_FLOOR_CRITICAL_RISK',
  'STRUCTURED_PATTERN',
  'CONTEXTUAL_SENSITIVITY',
  'RWFS_FAIL_CLOSED_BLOCK',
  'TIMEOUT_DEGRADED',
  'POLICY_RULE'
]);

/**
 * Maps any category input to the fixed allowlist; unknown or arbitrary strings become "other_sensitive".
 * @param {string} rawCategory
 * @returns {string}
 */
function sanitizeCategory(rawCategory) {
  if (typeof rawCategory !== 'string') return 'other_sensitive';
  const normalized = rawCategory.trim().toLowerCase();
  return ALLOWED_CATEGORIES.has(normalized) ? normalized : 'other_sensitive';
}

/**
 * Normalizes an array of category names strictly against ALLOWED_CATEGORIES.
 * @param {Array<string>} list
 * @returns {Array<string>}
 */
function sanitizeCategoryList(list) {
  if (!Array.isArray(list)) return [];
  const out = new Set();
  for (const item of list) {
    if (typeof item === 'string' && item.trim()) {
      out.add(sanitizeCategory(item));
    }
  }
  return Array.from(out);
}

/**
 * Returns true if executing inside a host website origin (http:// or https://),
 * such as a content script injected on chatgpt.com / gemini.google.com / claude.ai.
 * Extension pages & MV3 service workers run under chrome-extension: (or Node tests without location).
 * @returns {boolean}
 */
function isHostWebOriginContext() {
  try {
    if (typeof location !== 'undefined' && location && typeof location.protocol === 'string') {
      return /^https?:$/i.test(location.protocol);
    }
  } catch (_) {}
  return false;
}

/**
 * Normalizes a category label into an uppercase masked placeholder token using ONLY ALLOWED_CATEGORIES.
 * Contains zero characters from any original secret or arbitrary LLM output.
 * @param {string} category
 * @returns {string}
 */
function maskCategoryToken(category) {
  const safeCat = sanitizeCategory(category);
  return `[REDACTED_${safeCat.toUpperCase()}]`;
}

/**
 * Builds a deduplicated array of allowlisted category identifiers from structured or scalar metadata.
 * @param {Object} [record={}]
 * @returns {Array<string>}
 */
function normalizeCategories(record = {}) {
  const cats = new Set();

  if (Array.isArray(record.categories)) {
    for (const c of record.categories) {
      if (c && typeof c === 'string' && c.trim()) cats.add(sanitizeCategory(c));
    }
  }
  if (Array.isArray(record.elicitationCategories)) {
    for (const c of record.elicitationCategories) {
      if (c && typeof c === 'string' && c.trim()) cats.add(sanitizeCategory(c));
    }
  }
  if (Array.isArray(record.regexMatches)) {
    for (const m of record.regexMatches) {
      if (m && typeof m.category === 'string' && m.category.trim()) {
        cats.add(sanitizeCategory(m.category));
      }
    }
  }
  if (record.llmResult && record.llmResult.sensitive) {
    cats.add(sanitizeCategory(record.llmResult.category || 'confidential_context'));
  }
  if (Array.isArray(record.chunkLLMResults)) {
    for (const chunk of record.chunkLLMResults) {
      if (chunk && chunk.sensitive) {
        cats.add(sanitizeCategory(chunk.category || 'confidential_context'));
      }
    }
  }
  if (record.unscannable) {
    cats.add('unscannable_file');
  }

  return Array.from(cats);
}

/**
 * Builds an array of strictly masked tokens representing detected items using ONLY ALLOWED_CATEGORIES.
 * @param {Object} [record={}]
 * @returns {Array<string>}
 */
function buildMaskedValues(record = {}) {
  const masked = [];
  const safeMaskRe = /^\[(?:REDACTED|CONTEXTUAL)_([A-Z0-9_]+)\]$/;

  if (Array.isArray(record.maskedValues)) {
    for (const entry of record.maskedValues) {
      if (typeof entry === 'string') {
        const m = entry.trim().match(safeMaskRe);
        if (m && m[1]) {
          masked.push(maskCategoryToken(m[1]));
        } else if (entry.trim()) {
          masked.push(maskCategoryToken('other_sensitive'));
        }
      }
    }
  }

  if (masked.length === 0 && Array.isArray(record.regexMatches)) {
    for (const m of record.regexMatches) {
      if (m && m.category) {
        masked.push(maskCategoryToken(m.category));
      }
    }
  }

  if (record.llmResult && record.llmResult.sensitive) {
    const token = maskCategoryToken(record.llmResult.category || 'confidential_context');
    if (!masked.includes(token)) masked.push(token);
  }

  if (Array.isArray(record.chunkLLMResults)) {
    for (const chunk of record.chunkLLMResults) {
      if (chunk && chunk.sensitive) {
        const token = maskCategoryToken(chunk.category || 'confidential_context');
        if (!masked.includes(token)) masked.push(token);
      }
    }
  }

  if (masked.length === 0) {
    const cats = normalizeCategories(record);
    for (const c of cats) {
      masked.push(maskCategoryToken(c));
    }
  }

  return masked.slice(0, 25);
}

/**
 * Resolves a reason object to an allowlisted fixed reason code (never storing freeform description text).
 * @param {Object|string} r
 * @param {string} safeCategory
 * @returns {string}
 */
function deriveReasonCode(r, safeCategory) {
  if (r && typeof r === 'object') {
    if (typeof r.code === 'string' && ALLOWED_REASON_CODES.has(r.code)) {
      return r.code;
    }
    if (r.type === 'fixed_floor_violation') {
      const candidate = `FIXED_FLOOR_${safeCategory.toUpperCase()}`;
      if (ALLOWED_REASON_CODES.has(candidate)) return candidate;
    }
    if (r.type === 'structured_pattern') return 'STRUCTURED_PATTERN';
    if (r.type === 'contextual_sensitivity') return 'CONTEXTUAL_SENSITIVITY';
    if (r.type === 'llm_timeout_failsafe') {
      return r.code === 'TIMEOUT_DEGRADED' ? 'TIMEOUT_DEGRADED' : 'RWFS_FAIL_CLOSED_BLOCK';
    }
  }
  return 'POLICY_RULE';
}

/**
 * Sanitizes reasons for fileHashCache storage: stores ONLY fixed reason code and allowlisted category.
 * Zero description text or raw matched secrets are retained.
 * @param {Array} reasons
 * @returns {Array<{code: string, category: string}>}
 */
function sanitizeReasonsForCache(reasons = []) {
  if (!Array.isArray(reasons)) return [];
  const seen = new Set();
  const out = [];
  for (const r of reasons) {
    const category = (r && typeof r === 'object')
      ? sanitizeCategory(r.category)
      : 'other_sensitive';
    const code = deriveReasonCode(r, category);
    const dedupKey = `${code}:${category}`;
    if (!seen.has(dedupKey)) {
      seen.add(dedupKey);
      out.push({ code, category });
    }
  }
  return out;
}

/**
 * Scrubs any pre-existing unmasked fields from an object store record in-place.
 * Applies strict category allowlisting across categories, elicitationCategories, and maskedValues.
 * @param {Object} val
 * @param {string} storeName
 * @returns {Object}
 */
function scrubLegacyRecord(val, storeName) {
  if (!val || typeof val !== 'object') return val;
  const categories = normalizeCategories(val);
  const maskedValues = buildMaskedValues({ ...val, categories });

  if (storeName === STORE_NAME) {
    return {
      id: val.id,
      timestamp: val.timestamp || new Date().toISOString(),
      decision: val.decision || 'allow',
      categories,
      maskedValues,
      destinationDomain: val.destinationDomain || 'unknown',
      riskScore: typeof val.riskScore === 'number' ? val.riskScore : 0,
      sourceType: val.sourceType || 'prompt_submission',
      unscannable: Boolean(val.unscannable),
      fixedFloorTriggered: Boolean(val.fixedFloorTriggered),
      timeoutDegraded: Boolean(val.timeoutDegraded),
      auditFlag: val.auditFlag || null,
      latencyMs: typeof val.latencyMs === 'number' ? val.latencyMs : 0
    };
  }

  if (storeName === CONVERSATION_STORE_NAME) {
    const elicitationCategories = sanitizeCategoryList(
      Array.isArray(val.elicitationCategories) ? val.elicitationCategories : categories
    );
    return {
      id: val.id,
      sessionId: val.sessionId || 'default-session',
      timestamp: val.timestamp || new Date().toISOString(),
      destinationDomain: val.destinationDomain || 'unknown',
      direction: val.direction || (val.inboundElicitation ? 'inbound' : 'outbound'),
      inboundElicitation: Boolean(val.inboundElicitation),
      categories,
      elicitationCategories,
      decision: val.decision || val.outboundAction || (val.inboundElicitation ? 'warn' : 'allow'),
      outboundAction: val.outboundAction || null,
      maskedValues
    };
  }

  if (storeName === CACHE_STORE_NAME) {
    return {
      hash: val.hash,
      decision: val.decision || 'allow',
      timestamp: val.timestamp || new Date().toISOString(),
      categories,
      maskedValues,
      riskScore: typeof val.riskScore === 'number' ? val.riskScore : 0,
      reasons: sanitizeReasonsForCache(val.reasons),
      unscannable: Boolean(val.unscannable),
      fixedFloorTriggered: Boolean(val.fixedFloorTriggered),
      cached: true
    };
  }

  const cleaned = { ...val };
  for (const k of SENSITIVE_TEXT_FIELDS) {
    delete cleaned[k];
  }
  cleaned.categories = categories;
  cleaned.maskedValues = maskedValues;
  return cleaned;
}

/**
 * Removes legacy AIGovernanceDB data that earlier versions wrote to host webpage IndexedDB.
 * Safe no-op when called outside host HTTP(S) origins or when no database exists.
 * @returns {Promise<boolean>}
 */
async function cleanupHostSiteLegacyStorage() {
  if (!isHostWebOriginContext() || typeof indexedDB === 'undefined') {
    return false;
  }

  try {
    let hasLegacyDb = true;
    if (typeof indexedDB.databases === 'function') {
      const dbs = await indexedDB.databases();
      hasLegacyDb = Array.isArray(dbs) && dbs.some(d => d && d.name === DB_NAME);
    }

    if (!hasLegacyDb) {
      return false;
    }

    const deleted = await new Promise((resolve) => {
      try {
        const req = indexedDB.deleteDatabase(DB_NAME);
        req.onsuccess = () => resolve(true);
        req.onerror = () => resolve(false);
        req.onblocked = () => resolve(false);
      } catch (_) {
        resolve(false);
      }
    });

    if (deleted) {
      return true;
    }

    // Fallback if deleteDatabase was blocked: open without creating new stores and clear existing ones
    return await new Promise((resolve) => {
      try {
        const openReq = indexedDB.open(DB_NAME);
        openReq.onsuccess = (event) => {
          const db = event.target.result;
          const storeNames = Array.from(db.objectStoreNames || []);
          if (storeNames.length === 0) {
            db.close();
            resolve(true);
            return;
          }
          const tx = db.transaction(storeNames, 'readwrite');
          for (const name of storeNames) {
            try {
              tx.objectStore(name).clear();
            } catch (_) {}
          }
          tx.oncomplete = () => {
            db.close();
            try { indexedDB.deleteDatabase(DB_NAME); } catch (_) {}
            resolve(true);
          };
          tx.onerror = () => {
            db.close();
            resolve(false);
          };
        };
        openReq.onerror = () => resolve(false);
      } catch (_) {
        resolve(false);
      }
    });
  } catch (_) {
    return false;
  }
}

/**
 * Initializes and upgrades the extension IndexedDB database instance.
 * Never opens or initializes IndexedDB on host webpage origins.
 * @returns {Promise<IDBDatabase>}
 */
function initAuditDB() {
  if (isHostWebOriginContext()) {
    return Promise.reject(new Error('Host webpage IndexedDB storage is disabled for privacy protection.'));
  }
  if (typeof indexedDB === 'undefined') {
    return Promise.reject(new Error('IndexedDB is not supported or defined in this environment.'));
  }

  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = (event) => {
      const db = event.target.result;
      const tx = event.target.transaction;

      let store;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        store = db.createObjectStore(STORE_NAME, { keyPath: 'id', autoIncrement: true });
      } else {
        store = tx.objectStore(STORE_NAME);
      }

      if (!store.indexNames.contains('timestamp')) {
        store.createIndex('timestamp', 'timestamp', { unique: false });
      }
      if (!store.indexNames.contains('decision')) {
        store.createIndex('decision', 'decision', { unique: false });
      }
      if (!store.indexNames.contains('riskScore')) {
        store.createIndex('riskScore', 'riskScore', { unique: false });
      }
      if (!store.indexNames.contains('destinationDomain')) {
        store.createIndex('destinationDomain', 'destinationDomain', { unique: false });
      }
      if (!store.indexNames.contains('fileName')) {
        store.createIndex('fileName', 'fileName', { unique: false });
      }

      let cacheStore;
      if (!db.objectStoreNames.contains(CACHE_STORE_NAME)) {
        cacheStore = db.createObjectStore(CACHE_STORE_NAME, { keyPath: 'hash' });
      } else {
        cacheStore = tx.objectStore(CACHE_STORE_NAME);
      }
      if (!cacheStore.indexNames.contains('timestamp')) {
        cacheStore.createIndex('timestamp', 'timestamp', { unique: false });
      }

      let convStore;
      if (!db.objectStoreNames.contains(CONVERSATION_STORE_NAME)) {
        convStore = db.createObjectStore(CONVERSATION_STORE_NAME, { keyPath: 'id', autoIncrement: true });
      } else {
        convStore = tx.objectStore(CONVERSATION_STORE_NAME);
      }

      if (!convStore.indexNames.contains('sessionId')) {
        convStore.createIndex('sessionId', 'sessionId', { unique: false });
      }
      if (!convStore.indexNames.contains('timestamp')) {
        convStore.createIndex('timestamp', 'timestamp', { unique: false });
      }
      if (!convStore.indexNames.contains('destinationDomain')) {
        convStore.createIndex('destinationDomain', 'destinationDomain', { unique: false });
      }
      if (!convStore.indexNames.contains('inboundElicitation')) {
        convStore.createIndex('inboundElicitation', 'inboundElicitation', { unique: false });
      }
      if (!convStore.indexNames.contains('outboundAction')) {
        convStore.createIndex('outboundAction', 'outboundAction', { unique: false });
      }

      // v5 migration: purge legacy cache (which may hold raw regexMatches) & scrub legacy audit/conversation records
      if (event.oldVersion > 0 && event.oldVersion < 5) {
        if (db.objectStoreNames.contains(CACHE_STORE_NAME)) {
          try {
            tx.objectStore(CACHE_STORE_NAME).clear();
          } catch (_) {}
        }

        for (const sName of [STORE_NAME, CONVERSATION_STORE_NAME]) {
          if (!db.objectStoreNames.contains(sName)) continue;
          try {
            const targetStore = tx.objectStore(sName);
            const curReq = targetStore.openCursor();
            curReq.onsuccess = (ev) => {
              const cursor = ev.target.result;
              if (!cursor) return;
              cursor.update(scrubLegacyRecord(cursor.value, sName));
              cursor.continue();
            };
          } catch (_) {}
        }
      }
    };

    request.onsuccess = (event) => {
      resolve(event.target.result);
    };

    request.onerror = (event) => {
      console.error('[AI Governance] IndexedDB initialization error:', event.target.error);
      reject(event.target.error);
    };
  });
}

function recordHasDisallowedCategory(val) {
  if (!val || typeof val !== 'object') return false;
  for (const field of ['categories', 'elicitationCategories']) {
    if (Array.isArray(val[field])) {
      for (const c of val[field]) {
        if (typeof c === 'string' && c.trim() && sanitizeCategory(c) !== c.trim().toLowerCase()) {
          return true;
        }
      }
    }
  }
  if (Array.isArray(val.maskedValues)) {
    for (const m of val.maskedValues) {
      if (typeof m === 'string') {
        const match = m.trim().match(/^\[(?:REDACTED|CONTEXTUAL)_([A-Z0-9_]+)\]$/);
        if (!match || !ALLOWED_CATEGORIES.has(match[1].toLowerCase()) || m !== `[REDACTED_${match[1].toUpperCase()}]`) {
          return true;
        }
      }
    }
  }
  if (Array.isArray(val.reasons)) {
    for (const r of val.reasons) {
      if (!r || typeof r !== 'object' || Object.prototype.hasOwnProperty.call(r, 'description') || !ALLOWED_REASON_CODES.has(r.code) || sanitizeCategory(r.category) !== r.category) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Scrubs any legacy unmasked fields from existing AuditLogs / ConversationSessions / fileHashCache records.
 * @returns {Promise<{scrubbedAudit: number, scrubbedConversations: number, clearedCache: boolean}>}
 */
async function scrubLegacyExtensionStorage() {
  const summary = { scrubbedAudit: 0, scrubbedConversations: 0, clearedCache: false };
  if (isHostWebOriginContext() || typeof indexedDB === 'undefined') {
    return summary;
  }

  try {
    const db = await initAuditDB();
    const storeNames = [STORE_NAME, CONVERSATION_STORE_NAME, CACHE_STORE_NAME].filter(
      name => db.objectStoreNames.contains(name)
    );
    if (storeNames.length === 0) return summary;

    return await new Promise((resolve) => {
      const tx = db.transaction(storeNames, 'readwrite');

      if (db.objectStoreNames.contains(CACHE_STORE_NAME)) {
        const cacheStore = tx.objectStore(CACHE_STORE_NAME);
        const cacheCursor = typeof cacheStore.openCursor === 'function'
          ? cacheStore.openCursor()
          : (cacheStore.indexNames && cacheStore.indexNames.contains('timestamp')
            ? cacheStore.index('timestamp').openCursor(null, 'prev')
            : null);
        if (cacheCursor) {
          cacheCursor.onsuccess = (event) => {
            const cursor = event.target.result;
            if (!cursor) return;
            const val = cursor.value;
            const hasRawSecrets = val && (Array.isArray(val.regexMatches) || val.promptText || val.text || val.snippet || val.explanation);
            if (hasRawSecrets) {
              cacheStore.clear();
              summary.clearedCache = true;
              return;
            }
            if (val && recordHasDisallowedCategory(val) && typeof cursor.update === 'function') {
              cursor.update(scrubLegacyRecord(val, CACHE_STORE_NAME));
            }
            cursor.continue();
          };
        }
      }

      for (const sName of [STORE_NAME, CONVERSATION_STORE_NAME]) {
        if (!db.objectStoreNames.contains(sName)) continue;
        const targetStore = tx.objectStore(sName);
        const curReq = typeof targetStore.openCursor === 'function'
          ? targetStore.openCursor()
          : (targetStore.indexNames && targetStore.indexNames.contains('timestamp')
            ? targetStore.index('timestamp').openCursor(null, 'prev')
            : null);
        if (!curReq) continue;
        curReq.onsuccess = (event) => {
          const cursor = event.target.result;
          if (!cursor) return;
          const val = cursor.value;
          const hasLeak = val && (SENSITIVE_TEXT_FIELDS.some(f => val[f] !== undefined && val[f] !== null) || recordHasDisallowedCategory(val));
          if (hasLeak && typeof cursor.update === 'function') {
            cursor.update(scrubLegacyRecord(val, sName));
            if (sName === STORE_NAME) summary.scrubbedAudit++;
            else summary.scrubbedConversations++;
          }
          cursor.continue();
        };
      }

      tx.oncomplete = () => resolve(summary);
      tx.onerror = () => resolve(summary);
    });
  } catch (err) {
    console.warn('[AI Governance] scrubLegacyExtensionStorage exception:', err);
    return summary;
  }
}

/**
 * Retrieves a cached audit evaluation result by policy-scoped file SHA-256 hash.
 * @param {string} hash SHA-256 hash hex string
 * @returns {Promise<Object|null>}
 */
async function getFileHashCache(hash) {
  if (isHostWebOriginContext() || !hash || typeof hash !== 'string' || typeof indexedDB === 'undefined') {
    return null;
  }
  try {
    const db = await initAuditDB();
    if (!db.objectStoreNames.contains(CACHE_STORE_NAME)) return null;

    return new Promise((resolve) => {
      const transaction = db.transaction([CACHE_STORE_NAME], 'readonly');
      const store = transaction.objectStore(CACHE_STORE_NAME);
      const request = store.get(hash);

      request.onsuccess = (event) => {
        const res = event.target.result || null;
        if (res && res.regexMatches) {
          delete res.regexMatches;
        }
        resolve(res);
      };
      request.onerror = () => resolve(null);
    });
  } catch (err) {
    console.error('[AI Governance] getFileHashCache exception:', err);
    return null;
  }
}

/**
 * Saves a sanitized file audit evaluation result indexed by SHA-256 hash.
 * Never persists raw regexMatches secrets or extracted file text.
 * @param {Object} cacheEntry
 * @returns {Promise<boolean>}
 */
async function saveFileHashCache(cacheEntry) {
  if (isHostWebOriginContext() || !cacheEntry || !cacheEntry.hash || typeof indexedDB === 'undefined') {
    return false;
  }
  try {
    const db = await initAuditDB();
    if (!db.objectStoreNames.contains(CACHE_STORE_NAME)) return false;

    const categories = normalizeCategories(cacheEntry);
    const maskedValues = buildMaskedValues({ ...cacheEntry, categories });

    const saved = await new Promise((resolve) => {
      const transaction = db.transaction([CACHE_STORE_NAME], 'readwrite');
      const store = transaction.objectStore(CACHE_STORE_NAME);

      const record = {
        hash: cacheEntry.hash,
        decision: cacheEntry.action || cacheEntry.decision || 'allow',
        timestamp: cacheEntry.timestamp || new Date().toISOString(),
        categories,
        maskedValues,
        riskScore: typeof cacheEntry.riskScore === 'number' ? cacheEntry.riskScore : 0,
        reasons: sanitizeReasonsForCache(cacheEntry.reasons),
        unscannable: Boolean(cacheEntry.unscannable),
        fixedFloorTriggered: Boolean(cacheEntry.fixedFloorTriggered),
        cached: true
      };

      const request = store.put(record);
      request.onsuccess = () => resolve(true);
      request.onerror = (err) => {
        console.error('[AI Governance] Failed to save file hash cache:', err);
        resolve(false);
      };
    });

    pruneExpiredFileHashCache(DEFAULT_RETENTION_DAYS).catch(() => {});
    return saved;
  } catch (err) {
    console.error('[AI Governance] saveFileHashCache exception:', err);
    return false;
  }
}

/**
 * Saves a privacy-preserving governance audit log entry to extension IndexedDB.
 * Stores strictly category, decision, timestamp, maskedValues, and non-text metadata.
 * Automatically enforces the 14-day + max-record retention limit on AuditLogs.
 * @param {Object} record
 * @returns {Promise<number|null>} Inserted record ID
 */
async function logAuditRecord(record) {
  if (isHostWebOriginContext() || typeof indexedDB === 'undefined' || !record) {
    return null;
  }
  try {
    const db = await initAuditDB();
    const categories = normalizeCategories(record);
    const maskedValues = buildMaskedValues({ ...record, categories });

    const insertedId = await new Promise((resolve, reject) => {
      const transaction = db.transaction([STORE_NAME], 'readwrite');
      const store = transaction.objectStore(STORE_NAME);

      const entry = {
        timestamp: record.timestamp || new Date().toISOString(),
        decision: record.decision || record.action || 'allow',
        categories,
        maskedValues,
        destinationDomain: record.destinationDomain || 'unknown',
        riskScore: typeof record.riskScore === 'number' ? record.riskScore : 0,
        unscannable: Boolean(record.unscannable),
        fixedFloorTriggered: Boolean(record.fixedFloorTriggered),
        timeoutDegraded: Boolean(record.timeoutDegraded),
        auditFlag: record.auditFlag || null,
        sourceType: record.sourceType || 'prompt_submission',
        latencyMs: typeof record.latencyMs === 'number' ? record.latencyMs : 0
      };

      const request = store.add(entry);
      request.onsuccess = (event) => resolve(event.target.result);
      request.onerror = (event) => {
        console.error('[AI Governance] Failed to insert audit record:', event.target.error);
        reject(event.target.error);
      };
    });

    pruneExpiredAuditLogs(DEFAULT_RETENTION_DAYS, MAX_AUDIT_RECORDS).catch(() => {});
    return insertedId;
  } catch (err) {
    console.error('[AI Governance] logAuditRecord exception:', err);
    return null;
  }
}

/**
 * Retrieves audit log entries sorted by timestamp descending.
 * @param {number} [limit=100] Maximum number of records to retrieve
 * @returns {Promise<Array<Object>>}
 */
async function getAuditRecords(limit = 100) {
  if (isHostWebOriginContext() || typeof indexedDB === 'undefined') {
    return [];
  }
  try {
    const db = await initAuditDB();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction([STORE_NAME], 'readonly');
      const store = transaction.objectStore(STORE_NAME);
      const index = store.index('timestamp');

      const records = [];
      const cursorRequest = index.openCursor(null, 'prev');

      cursorRequest.onsuccess = (event) => {
        const cursor = event.target.result;
        if (cursor && records.length < limit) {
          records.push(cursor.value);
          cursor.continue();
        } else {
          resolve(records);
        }
      };

      cursorRequest.onerror = (event) => reject(event.target.error);
    });
  } catch (err) {
    console.error('[AI Governance] getAuditRecords exception:', err);
    return [];
  }
}

/**
 * Clears all audit log records stored locally.
 * @returns {Promise<boolean>}
 */
async function clearAuditRecords() {
  if (isHostWebOriginContext() || typeof indexedDB === 'undefined') {
    return false;
  }
  try {
    const db = await initAuditDB();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction([STORE_NAME], 'readwrite');
      const store = transaction.objectStore(STORE_NAME);
      const request = store.clear();

      request.onsuccess = () => resolve(true);
      request.onerror = (err) => reject(err);
    });
  } catch (err) {
    console.error('[AI Governance] clearAuditRecords exception:', err);
    return false;
  }
}

/**
 * Clears all cached file SHA-256 hash entries without deleting audit logs.
 * @returns {Promise<boolean>}
 */
async function clearFileHashCache() {
  if (isHostWebOriginContext() || typeof indexedDB === 'undefined') {
    return false;
  }
  try {
    const db = await initAuditDB();
    if (!db.objectStoreNames.contains(CACHE_STORE_NAME)) return true;
    return new Promise((resolve, reject) => {
      const transaction = db.transaction([CACHE_STORE_NAME], 'readwrite');
      const store = transaction.objectStore(CACHE_STORE_NAME);
      const request = store.clear();

      request.onsuccess = () => resolve(true);
      request.onerror = (err) => reject(err);
    });
  } catch (err) {
    console.error('[AI Governance] clearFileHashCache exception:', err);
    return false;
  }
}

/**
 * Determines whether a stored ISO timestamp is older than the configured retention period.
 * @param {string} timestampIso
 * @param {number} [retentionDays=14]
 * @param {number} [referenceNowMs=Date.now()]
 * @returns {boolean}
 */
function isRecordExpired(timestampIso, retentionDays = DEFAULT_RETENTION_DAYS, referenceNowMs = Date.now()) {
  if (!timestampIso) return true;
  const recordTimeMs = Date.parse(timestampIso);
  if (Number.isNaN(recordTimeMs)) return true;
  const maxAgeMs = retentionDays * 24 * 60 * 60 * 1000;
  return (referenceNowMs - recordTimeMs) > maxAgeMs;
}

/** Backward-compatible alias used by unit tests. */
function isConversationRecordExpired(timestampIso, retentionDays = DEFAULT_RETENTION_DAYS, referenceNowMs = Date.now()) {
  return isRecordExpired(timestampIso, retentionDays, referenceNowMs);
}

/**
 * Shared retention pruner for IndexedDB stores: purges entries older than retentionDays,
 * and if maxRecords is specified, enforces an entry count cap by deleting oldest entries first.
 * @param {string} storeName
 * @param {number} [retentionDays=14]
 * @param {number|null} [maxRecords=null]
 * @returns {Promise<number>} Number of purged entries
 */
async function pruneStoreByRetention(storeName, retentionDays = DEFAULT_RETENTION_DAYS, maxRecords = null) {
  if (isHostWebOriginContext() || typeof indexedDB === 'undefined') {
    return 0;
  }
  try {
    const db = await initAuditDB();
    if (!db.objectStoreNames.contains(storeName)) return 0;

    return await new Promise((resolve) => {
      const transaction = db.transaction([storeName], 'readwrite');
      const store = transaction.objectStore(storeName);

      let deletedCount = 0;
      let keptCount = 0;

      // Prefer timestamp index descending ('prev') so age expiry and maxRecords cap execute cleanly via cursor.delete()
      const hasTsIndex = store.indexNames && typeof store.indexNames.contains === 'function' && store.indexNames.contains('timestamp');
      const cursorReq = hasTsIndex
        ? store.index('timestamp').openCursor(null, 'prev')
        : (typeof store.openCursor === 'function' ? store.openCursor() : null);

      if (!cursorReq) {
        resolve(0);
        return;
      }

      cursorReq.onsuccess = (event) => {
        const cursor = event.target.result;
        if (!cursor) return;

        const val = cursor.value;
        const expired = !val || isRecordExpired(val.timestamp, retentionDays);
        const overLimit = typeof maxRecords === 'number' && maxRecords > 0 && keptCount >= maxRecords;

        if (expired || overLimit) {
          cursor.delete();
          deletedCount++;
        } else {
          keptCount++;
        }
        cursor.continue();
      };

      transaction.oncomplete = () => resolve(deletedCount);
      transaction.onerror = () => resolve(deletedCount);
    });
  } catch (err) {
    console.warn(`[AI Governance] pruneStoreByRetention(${storeName}) exception:`, err);
    return 0;
  }
}

/**
 * Purges AuditLogs entries older than retentionDays (default 14 days) or exceeding maxRecords.
 * @param {number} [retentionDays=14]
 * @param {number} [maxRecords=1000]
 * @returns {Promise<number>} Number of purged entries
 */
async function pruneExpiredAuditLogs(retentionDays = DEFAULT_RETENTION_DAYS, maxRecords = MAX_AUDIT_RECORDS) {
  return pruneStoreByRetention(STORE_NAME, retentionDays, maxRecords);
}

/**
 * Purges cached SHA-256 evaluations older than retentionDays.
 * @param {number} [retentionDays=14]
 * @returns {Promise<number>}
 */
async function pruneExpiredFileHashCache(retentionDays = DEFAULT_RETENTION_DAYS) {
  return pruneStoreByRetention(CACHE_STORE_NAME, retentionDays, null);
}

/**
 * Automated cleanup routine purging conversational session logs older than retentionDays (default 14 days).
 * Prevents unbounded local disk growth on resource-constrained devices.
 * @param {number} [retentionDays=14]
 * @returns {Promise<number>} Number of purged entries
 */
async function pruneExpiredConversationSessions(retentionDays = DEFAULT_RETENTION_DAYS) {
  return pruneStoreByRetention(CONVERSATION_STORE_NAME, retentionDays, null);
}

/**
 * Records a privacy-preserving bidirectional conversational turn metadata entry in extension IndexedDB.
 * Stores strictly category, decision, timestamp, and maskedValues — NEVER raw text snippets or secrets.
 * Automatically triggers 14-day session pruning.
 * @param {Object} record
 * @returns {Promise<number|null>}
 */
async function logConversationTurn(record) {
  if (isHostWebOriginContext() || typeof indexedDB === 'undefined' || !record) {
    return null;
  }
  try {
    const db = await initAuditDB();
    if (!db.objectStoreNames.contains(CONVERSATION_STORE_NAME)) return null;

    const categories = normalizeCategories(record);
    const elicitationCategories = sanitizeCategoryList(
      Array.isArray(record.elicitationCategories) ? record.elicitationCategories : categories
    );
    const maskedValues = buildMaskedValues({ ...record, categories });

    const insertedId = await new Promise((resolve, reject) => {
      const transaction = db.transaction([CONVERSATION_STORE_NAME], 'readwrite');
      const store = transaction.objectStore(CONVERSATION_STORE_NAME);

      const entry = {
        sessionId: record.sessionId || 'default-session',
        timestamp: record.timestamp || new Date().toISOString(),
        destinationDomain: record.destinationDomain || 'unknown',
        direction: record.direction || (record.inboundElicitation ? 'inbound' : 'outbound'),
        inboundElicitation: Boolean(record.inboundElicitation),
        categories,
        elicitationCategories,
        decision: record.decision || record.outboundAction || (record.inboundElicitation ? 'warn' : 'allow'),
        outboundAction: record.outboundAction || null,
        maskedValues
      };

      const request = store.add(entry);
      request.onsuccess = (event) => resolve(event.target.result);
      request.onerror = (event) => reject(event.target.error);
    });

    pruneExpiredConversationSessions(DEFAULT_RETENTION_DAYS).catch(() => {});
    return insertedId;
  } catch (err) {
    console.error('[AI Governance] logConversationTurn exception:', err);
    return null;
  }
}

/**
 * Retrieves conversational audit records sorted by timestamp descending.
 * @param {number} [limit=100]
 * @returns {Promise<Array<Object>>}
 */
async function getConversationTurns(limit = 100) {
  if (isHostWebOriginContext() || typeof indexedDB === 'undefined') {
    return [];
  }
  try {
    const db = await initAuditDB();
    if (!db.objectStoreNames.contains(CONVERSATION_STORE_NAME)) return [];

    return new Promise((resolve, reject) => {
      const transaction = db.transaction([CONVERSATION_STORE_NAME], 'readonly');
      const store = transaction.objectStore(CONVERSATION_STORE_NAME);
      const index = store.index('timestamp');

      const records = [];
      const cursorRequest = index.openCursor(null, 'prev');

      cursorRequest.onsuccess = (event) => {
        const cursor = event.target.result;
        if (cursor && records.length < limit) {
          records.push(cursor.value);
          cursor.continue();
        } else {
          resolve(records);
        }
      };

      cursorRequest.onerror = (event) => reject(event.target.error);
    });
  } catch (err) {
    console.error('[AI Governance] getConversationTurns exception:', err);
    return [];
  }
}

const AUDIT_EXPORTS = {
  DEFAULT_RETENTION_DAYS,
  MAX_AUDIT_RECORDS,
  ALLOWED_CATEGORIES,
  ALLOWED_REASON_CODES,
  sanitizeCategory,
  sanitizeCategoryList,
  sanitizeReasonsForCache,
  isHostWebOriginContext,
  maskCategoryToken,
  buildMaskedValues,
  cleanupHostSiteLegacyStorage,
  scrubLegacyExtensionStorage,
  initAuditDB,
  logAuditRecord,
  getAuditRecords,
  clearAuditRecords,
  getFileHashCache,
  saveFileHashCache,
  clearFileHashCache,
  logConversationTurn,
  getConversationTurns,
  pruneExpiredAuditLogs,
  pruneExpiredFileHashCache,
  pruneExpiredConversationSessions,
  isRecordExpired,
  isConversationRecordExpired
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = AUDIT_EXPORTS;
}
if (typeof globalThis !== 'undefined') {
  Object.assign(globalThis, AUDIT_EXPORTS);
}
if (typeof self !== 'undefined') {
  Object.assign(self, AUDIT_EXPORTS);
}

/**
 * storage/audit.js
 * 
 * Manages privacy-first local audit logging using IndexedDB.
 * Stores prompt submissions and file attachment governance logs strictly on the local device.
 * No raw prompt or file text is ever transmitted off the device.
 */

const DB_NAME = 'AIGovernanceDB';
const DB_VERSION = 4; // Incremented for bidirectional ConversationSessions store & 14-day lifecycle pruning
const STORE_NAME = 'AuditLogs';
const CACHE_STORE_NAME = 'fileHashCache';
const CONVERSATION_STORE_NAME = 'ConversationSessions';
const DEFAULT_RETENTION_DAYS = 14;

/**
 * Initializes and upgrades the IndexedDB database instance.
 * @returns {Promise<IDBDatabase>}
 */
function initAuditDB() {
  if (typeof indexedDB === 'undefined') {
    return Promise.reject(new Error('IndexedDB is not supported or defined in this environment.'));
  }
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = (event) => {
      const db = event.target.result;
      let store;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        store = db.createObjectStore(STORE_NAME, { keyPath: 'id', autoIncrement: true });
      } else {
        store = event.target.transaction.objectStore(STORE_NAME);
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

      // Non-destructive creation of fileHashCache for SHA-256 deduplication
      if (!db.objectStoreNames.contains(CACHE_STORE_NAME)) {
        db.createObjectStore(CACHE_STORE_NAME, { keyPath: 'hash' });
      }

      // Non-destructive creation of ConversationSessions for bidirectional turn & elicitation auditing
      let convStore;
      if (!db.objectStoreNames.contains(CONVERSATION_STORE_NAME)) {
        convStore = db.createObjectStore(CONVERSATION_STORE_NAME, { keyPath: 'id', autoIncrement: true });
      } else {
        convStore = event.target.transaction.objectStore(CONVERSATION_STORE_NAME);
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

/**
 * Retrieves a cached audit evaluation result by file SHA-256 hash.
 * @param {string} hash SHA-256 hash hex string
 * @returns {Promise<Object|null>}
 */
async function getFileHashCache(hash) {
  if (!hash || typeof hash !== 'string') return null;
  try {
    const db = await initAuditDB();
    if (!db.objectStoreNames.contains(CACHE_STORE_NAME)) return null;

    return new Promise((resolve) => {
      const transaction = db.transaction([CACHE_STORE_NAME], 'readonly');
      const store = transaction.objectStore(CACHE_STORE_NAME);
      const request = store.get(hash);

      request.onsuccess = (event) => {
        resolve(event.target.result || null);
      };
      request.onerror = () => {
        resolve(null);
      };
    });
  } catch (err) {
    console.error('[AI Governance] getFileHashCache exception:', err);
    return null;
  }
}

/**
 * Saves a file audit evaluation result indexed by SHA-256 hash.
 * @param {Object} cacheEntry Entry containing hash, decision, riskScore, timestamp, reasons, etc.
 * @returns {Promise<boolean>}
 */
async function saveFileHashCache(cacheEntry) {
  if (!cacheEntry || !cacheEntry.hash) return false;
  try {
    const db = await initAuditDB();
    if (!db.objectStoreNames.contains(CACHE_STORE_NAME)) return false;

    return new Promise((resolve) => {
      const transaction = db.transaction([CACHE_STORE_NAME], 'readwrite');
      const store = transaction.objectStore(CACHE_STORE_NAME);

      const record = {
        hash: cacheEntry.hash,
        decision: cacheEntry.action || cacheEntry.decision || 'allow',
        riskScore: cacheEntry.riskScore || 0,
        timestamp: cacheEntry.timestamp || new Date().toISOString(),
        explanation: cacheEntry.explanation || '',
        reasons: cacheEntry.reasons || [],
        categories: cacheEntry.categories || [],
        fileName: cacheEntry.fileName || 'unknown_file',
        unscannable: Boolean(cacheEntry.unscannable),
        fixedFloorTriggered: Boolean(cacheEntry.fixedFloorTriggered),
        policyFingerprint: cacheEntry.policyFingerprint || null,
        timeoutDegraded: Boolean(cacheEntry.timeoutDegraded),
        auditFlag: cacheEntry.auditFlag || null,
        degradedMode: cacheEntry.degradedMode || null,
        cached: true
      };

      const request = store.put(record);
      request.onsuccess = () => resolve(true);
      request.onerror = (err) => {
        console.error('[AI Governance] Failed to save file hash cache:', err);
        resolve(false);
      };
    });
  } catch (err) {
    console.error('[AI Governance] saveFileHashCache exception:', err);
    return false;
  }
}

/**
 * Saves a governance audit log entry to local IndexedDB.
 * @param {Object} record Entry containing timestamp, promptText, decision, riskScore, fileName, etc.
 * @returns {Promise<number>} Inserted record ID
 */
async function logAuditRecord(record) {
  if (typeof indexedDB === 'undefined') {
    console.error('[AI Governance] Audit record was not persisted because IndexedDB is unavailable.');
    return null;
  }
  try {
    const db = await initAuditDB();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction([STORE_NAME], 'readwrite');
      const store = transaction.objectStore(STORE_NAME);

      const entry = {
        timestamp: record.timestamp || new Date().toISOString(),
        promptText: record.promptText || '',
        destinationDomain: record.destinationDomain || 'unknown',
        userRole: record.userRole || 'default',
        riskScore: record.riskScore || 0,
        decision: record.decision || 'allow',
        explanation: record.explanation || '',
        reasons: record.reasons || [],
        categories: record.categories || [],
        fileName: record.fileName || null,
        fileType: record.fileType || null,
        fileSize: record.fileSize || 0,
        unscannable: Boolean(record.unscannable),
        fixedFloorTriggered: Boolean(record.fixedFloorTriggered),
        timeoutDegraded: Boolean(record.timeoutDegraded),
        degradedMode: record.degradedMode || null,
        auditFlag: record.auditFlag || null,
        sourceType: record.sourceType || (record.fileName ? 'file_attachment' : 'prompt_submission'),
        latencyMs: record.latencyMs || 0
      };

      const request = store.add(entry);

      request.onsuccess = (event) => {
        resolve(event.target.result);
      };

      request.onerror = (event) => {
        console.error('[AI Governance] Failed to insert audit record:', event.target.error);
        reject(event.target.error);
      };
    });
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
  try {
    const db = await initAuditDB();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction([STORE_NAME], 'readonly');
      const store = transaction.objectStore(STORE_NAME);
      const index = store.index('timestamp');

      const records = [];
      const cursorRequest = index.openCursor(null, 'prev'); // Descending order

      cursorRequest.onsuccess = (event) => {
        const cursor = event.target.result;
        if (cursor && records.length < limit) {
          records.push(cursor.value);
          cursor.continue();
        } else {
          resolve(records);
        }
      };

      cursorRequest.onerror = (event) => {
        reject(event.target.error);
      };
    });
  } catch (err) {
    console.error('[AI Governance] getAuditRecords exception:', err);
    throw err;
  }
}

/**
 * Clears all audit log records stored locally.
 * @returns {Promise<boolean>}
 */
async function clearAuditRecords() {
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
function isConversationRecordExpired(timestampIso, retentionDays = DEFAULT_RETENTION_DAYS, referenceNowMs = Date.now()) {
  if (!timestampIso) return true;
  const recordTimeMs = Date.parse(timestampIso);
  if (Number.isNaN(recordTimeMs)) return true;
  const maxAgeMs = retentionDays * 24 * 60 * 60 * 1000;
  return (referenceNowMs - recordTimeMs) > maxAgeMs;
}

/**
 * Automated cleanup routine purging conversational session logs older than retentionDays (default 14 days).
 * Prevents unbounded local disk growth on resource-constrained devices.
 * @param {number} [retentionDays=14]
 * @returns {Promise<number>} Number of purged entries
 */
async function pruneExpiredConversationSessions(retentionDays = DEFAULT_RETENTION_DAYS) {
  if (typeof indexedDB === 'undefined') {
    return 0;
  }
  try {
    const db = await initAuditDB();
    if (!db.objectStoreNames.contains(CONVERSATION_STORE_NAME)) return 0;

    const cutoffIso = new Date(Date.now() - retentionDays * 24 * 60 * 60 * 1000).toISOString();

    return new Promise((resolve) => {
      const transaction = db.transaction([CONVERSATION_STORE_NAME], 'readwrite');
      const store = transaction.objectStore(CONVERSATION_STORE_NAME);
      const index = store.index('timestamp');
      const range = (typeof IDBKeyRange !== 'undefined' && typeof IDBKeyRange.upperBound === 'function')
        ? IDBKeyRange.upperBound(cutoffIso, true)
        : null;

      let deletedCount = 0;
      const cursorReq = index.openCursor(range);

      cursorReq.onsuccess = (event) => {
        const cursor = event.target.result;
        if (!cursor) return;
        const val = cursor.value;
        if (val && isConversationRecordExpired(val.timestamp, retentionDays)) {
          cursor.delete();
          deletedCount++;
        }
        cursor.continue();
      };

      transaction.oncomplete = () => resolve(deletedCount);
      transaction.onerror = () => resolve(deletedCount);
    });
  } catch (err) {
    console.warn('[AI Governance] pruneExpiredConversationSessions exception:', err);
    return 0;
  }
}

/**
 * Records a bidirectional conversational turn / compliance warning in local IndexedDB.
 * Automatically triggers 14-day session pruning.
 * @param {Object} record
 * @returns {Promise<number|null>}
 */
async function logConversationTurn(record) {
  if (typeof indexedDB === 'undefined') {
    return null;
  }
  try {
    const db = await initAuditDB();
    if (!db.objectStoreNames.contains(CONVERSATION_STORE_NAME)) return null;

    const insertedId = await new Promise((resolve, reject) => {
      const transaction = db.transaction([CONVERSATION_STORE_NAME], 'readwrite');
      const store = transaction.objectStore(CONVERSATION_STORE_NAME);

      const entry = {
        sessionId: record.sessionId || 'default-session',
        timestamp: record.timestamp || new Date().toISOString(),
        destinationDomain: record.destinationDomain || 'unknown',
        direction: record.direction || (record.inboundElicitation ? 'inbound' : 'outbound'),
        inboundElicitation: Boolean(record.inboundElicitation),
        elicitationCategories: Array.isArray(record.elicitationCategories) ? record.elicitationCategories : [],
        outboundAction: record.outboundAction || null,
        warning: record.warning || '',
        snippet: record.snippet ? String(record.snippet).slice(0, 220) : ''
      };

      const request = store.add(entry);
      request.onsuccess = (event) => resolve(event.target.result);
      request.onerror = (event) => reject(event.target.error);
    });

    // Automatically prune entries older than 14 days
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
  if (typeof indexedDB === 'undefined') {
    throw new Error('IndexedDB is unavailable; conversation history could not be retrieved.');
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
    throw err;
  }
}

// Support both ES Modules and script environment exports
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    initAuditDB,
    logAuditRecord,
    getAuditRecords,
    clearAuditRecords,
    getFileHashCache,
    saveFileHashCache,
    clearFileHashCache,
    logConversationTurn,
    getConversationTurns,
    pruneExpiredConversationSessions,
    isConversationRecordExpired
  };
}
if (typeof globalThis !== 'undefined') {
  globalThis.initAuditDB = initAuditDB;
  globalThis.logAuditRecord = logAuditRecord;
  globalThis.getAuditRecords = getAuditRecords;
  globalThis.clearAuditRecords = clearAuditRecords;
  globalThis.getFileHashCache = getFileHashCache;
  globalThis.saveFileHashCache = saveFileHashCache;
  globalThis.clearFileHashCache = clearFileHashCache;
  globalThis.logConversationTurn = logConversationTurn;
  globalThis.getConversationTurns = getConversationTurns;
  globalThis.pruneExpiredConversationSessions = pruneExpiredConversationSessions;
  globalThis.isConversationRecordExpired = isConversationRecordExpired;
}
if (typeof self !== 'undefined') {
  self.initAuditDB = initAuditDB;
  self.logAuditRecord = logAuditRecord;
  self.getAuditRecords = getAuditRecords;
  self.clearAuditRecords = clearAuditRecords;
  self.getFileHashCache = getFileHashCache;
  self.saveFileHashCache = saveFileHashCache;
  self.clearFileHashCache = clearFileHashCache;
  self.logConversationTurn = logConversationTurn;
  self.getConversationTurns = getConversationTurns;
  self.pruneExpiredConversationSessions = pruneExpiredConversationSessions;
  self.isConversationRecordExpired = isConversationRecordExpired;
}

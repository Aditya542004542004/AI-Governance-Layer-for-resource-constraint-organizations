/**
 * test/test-storage-privacy.js
 *
 * End-to-end privacy verification tests confirming:
 *  1. Zero raw prompt, file text, OCR text, response snippet, or matched secrets are stored
 *     in ANY IndexedDB store (AuditLogs, fileHashCache, ConversationSessions) across every path.
 *  2. Zero extension data is ever written to host AI website IndexedDB (including content.js fallback).
 *  3. Legacy records in both host-site IndexedDB and extension AIGovernanceDB are scrubbed/deleted.
 *  4. AuditLogs 14-day and max-record retention limits purge expired records automatically.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const crypto = require('crypto');

const auditStorage = require('../storage/audit.js');
const regexModule = require('../detectors/regex.js');
const riskModule = require('../engine/risk-score.js');
const policyModule = require('../engine/policy.js');
const explainModule = require('../engine/explain.js');
const preprocessModule = require('../engine/preprocess.js');
const inboundModule = require('../detectors/inbound-elicitation.js');
const anonymizerModule = require('../engine/anonymizer.js');

/**
 * Origin-scoped in-memory IndexedDB mock supporting:
 *  - Separate origin partitions (e.g. chrome-extension://ext-id vs https://chatgpt.com)
 *  - indexedDB.databases(), indexedDB.deleteDatabase(name), indexedDB.open(name, ver)
 *  - onupgradeneeded(oldVersion, newVersion), store.openCursor(), index().openCursor(), cursor.update/delete
 */
function createOriginIndexedDBRegistry() {
  const originMaps = new Map();

  function getOriginStores(origin) {
    if (!originMaps.has(origin)) {
      originMaps.set(origin, new Map());
    }
    return originMaps.get(origin);
  }

  class MockIDBKeyRange {
    constructor(upper, upperOpen) {
      this.upper = upper;
      this.upperOpen = Boolean(upperOpen);
    }
    static upperBound(upper, open = false) {
      return new MockIDBKeyRange(upper, open);
    }
    matches(val) {
      if (this.upper === undefined) return true;
      return this.upperOpen ? val < this.upper : val <= this.upper;
    }
  }

  function makeCursorRequest(entriesProvider, deleteFn, updateFn) {
    const req = { onsuccess: null, onerror: null, result: null };
    setImmediate(() => {
      const items = entriesProvider();
      let idx = 0;
      function step() {
        if (idx >= items.length) {
          req.result = null;
          if (req.onsuccess) req.onsuccess({ target: req });
          return;
        }
        const cur = items[idx++];
        req.result = {
          primaryKey: cur.pk,
          value: cur.val,
          delete: () => deleteFn(cur.pk),
          update: (newVal) => updateFn(cur.pk, newVal),
          continue: () => setImmediate(step)
        };
        if (req.onsuccess) req.onsuccess({ target: req });
      }
      step();
    });
    return req;
  }

  class MockObjectStore {
    constructor(name, options = {}) {
      this.name = name;
      this.keyPath = options.keyPath || 'id';
      this.autoIncrement = Boolean(options.autoIncrement);
      this._seq = 1;
      this._records = new Map();
      this._indexes = new Map();
      this.indexNames = {
        contains: (idxName) => this._indexes.has(idxName)
      };
    }

    createIndex(idxName, keyPath) {
      this._indexes.set(idxName, keyPath);
    }

    index(idxName) {
      const keyPath = this._indexes.get(idxName) || idxName;
      const store = this;
      return {
        openCursor(range = null, direction = 'next') {
          return makeCursorRequest(
            () => {
              const items = Array.from(store._records.entries())
                .map(([pk, val]) => ({ pk, val: { ...val }, sortVal: val[keyPath] }))
                .filter(item => !range || range.matches(item.sortVal));
              items.sort((a, b) => {
                const cmp = String(a.sortVal || '').localeCompare(String(b.sortVal || ''));
                return direction === 'prev' ? -cmp : cmp;
              });
              return items;
            },
            (pk) => store._records.delete(pk),
            (pk, newVal) => store._records.set(pk, { ...newVal })
          );
        }
      };
    }

    openCursor() {
      const store = this;
      return makeCursorRequest(
        () => Array.from(store._records.entries()).map(([pk, val]) => ({ pk, val: { ...val } })),
        (pk) => store._records.delete(pk),
        (pk, newVal) => store._records.set(pk, { ...newVal })
      );
    }

    add(record) {
      const req = { onsuccess: null, onerror: null, result: null };
      setImmediate(() => {
        const clone = { ...record };
        let pk = clone[this.keyPath];
        if (this.autoIncrement && (pk === undefined || pk === null)) {
          pk = this._seq++;
          clone[this.keyPath] = pk;
        }
        this._records.set(pk, clone);
        req.result = pk;
        if (req.onsuccess) req.onsuccess({ target: req });
      });
      return req;
    }

    put(record) {
      const req = { onsuccess: null, onerror: null, result: null };
      setImmediate(() => {
        const clone = { ...record };
        const pk = clone[this.keyPath];
        this._records.set(pk, clone);
        req.result = pk;
        if (req.onsuccess) req.onsuccess({ target: req });
      });
      return req;
    }

    get(key) {
      const req = { onsuccess: null, onerror: null, result: undefined };
      setImmediate(() => {
        req.result = this._records.get(key);
        if (req.onsuccess) req.onsuccess({ target: req });
      });
      return req;
    }

    clear() {
      const req = { onsuccess: null, onerror: null };
      setImmediate(() => {
        this._records.clear();
        if (req.onsuccess) req.onsuccess({ target: req });
      });
      return req;
    }
  }

  class MockDatabase {
    constructor(name, version) {
      this.name = name;
      this.version = version;
      this._stores = new Map();
      this.objectStoreNames = {
        contains: (name) => this._stores.has(name),
        get length() { return this._stores?.size || 0; },
        [Symbol.iterator]: () => this._stores.keys()
      };
      Object.defineProperty(this.objectStoreNames, 'length', {
        get: () => this._stores.size
      });
    }

    createObjectStore(name, options) {
      const store = new MockObjectStore(name, options);
      this._stores.set(name, store);
      return store;
    }

    transaction(storeNames) {
      const tx = {
        oncomplete: null,
        onerror: null,
        objectStore: (name) => this._stores.get(name)
      };
      setImmediate(() => {
        setTimeout(() => {
          if (tx.oncomplete) tx.oncomplete();
        }, 15);
      });
      return tx;
    }

    close() {}
  }

  function forOrigin(origin) {
    const dbs = getOriginStores(origin);
    return {
      IDBKeyRange: MockIDBKeyRange,
      indexedDB: {
        async databases() {
          return Array.from(dbs.values()).map(db => ({ name: db.name, version: db.version }));
        },
        open(name, version) {
          const req = { onupgradeneeded: null, onsuccess: null, onerror: null, result: null };
          setImmediate(() => {
            let db = dbs.get(name);
            const oldVersion = db ? db.version : 0;
            const targetVersion = typeof version === 'number' ? version : (db ? db.version : 1);
            const needsUpgrade = !db || db.version < targetVersion;
            if (!db) {
              db = new MockDatabase(name, targetVersion);
              dbs.set(name, db);
            } else if (needsUpgrade) {
              db.version = targetVersion;
            }
            req.result = db;
            if (needsUpgrade && req.onupgradeneeded) {
              const txMock = { objectStore: (sName) => db._stores.get(sName) };
              req.onupgradeneeded({
                oldVersion,
                newVersion: targetVersion,
                target: { result: db, transaction: txMock }
              });
            }
            if (req.onsuccess) req.onsuccess({ target: req });
          });
          return req;
        },
        deleteDatabase(name) {
          const req = { onsuccess: null, onerror: null, onblocked: null };
          setImmediate(() => {
            dbs.delete(name);
            if (req.onsuccess) req.onsuccess({ target: req });
          });
          return req;
        }
      },
      dumpAllSerialized() {
        const dump = {};
        for (const [dbName, db] of dbs.entries()) {
          dump[dbName] = {};
          for (const [storeName, store] of db._stores.entries()) {
            dump[dbName][storeName] = Array.from(store._records.values());
          }
        }
        return dump;
      },
      seedLegacyHostDb(dbName, storeName, legacyRecord) {
        const db = new MockDatabase(dbName, 4);
        const store = db.createObjectStore(storeName, { keyPath: 'id', autoIncrement: true });
        store.createIndex('timestamp', 'timestamp');
        store._records.set(1, { id: 1, ...legacyRecord });
        store._seq = 2;
        dbs.set(dbName, db);
      }
    };
  }

  return { forOrigin };
}

function makeFakeElement(tag = 'TEXTAREA', initialValue = '') {
  const listeners = new Map();
  return {
    tagName: tag,
    value: initialValue,
    innerText: initialValue,
    textContent: initialValue,
    dataset: {},
    style: {},
    disabled: false,
    className: '',
    isContentEditable: tag !== 'TEXTAREA',
    parentElement: null,
    parentNode: null,
    children: [],
    closest: () => null,
    contains: () => false,
    querySelector: () => null,
    querySelectorAll: () => [],
    getAttribute: () => '',
    setAttribute: () => {},
    removeAttribute: () => {},
    addEventListener: (evt, fn) => {
      if (!listeners.has(evt)) listeners.set(evt, []);
      listeners.get(evt).push(fn);
    },
    appendChild: (child) => child,
    insertBefore: (child) => child,
    click: () => {},
    dispatchEvent: () => true,
    focus: () => {},
    remove: () => {},
    _listeners: listeners
  };
}

async function waitMs(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function runStoragePrivacyTests() {
  console.log('\n--- Running End-to-End Storage Privacy & Host IndexedDB Isolation Tests ---');

  const registry = createOriginIndexedDBRegistry();
  const extOrigin = registry.forOrigin('chrome-extension://test-extension-id');
  const hostOrigin = registry.forOrigin('https://chatgpt.com');

  // Seed legacy pre-fix polluted host DB on https://chatgpt.com to verify startup cleanup!
  const legacyHostLeakToken = 'LegacyHostLeakedSecret999';
  hostOrigin.seedLegacyHostDb('AIGovernanceDB', 'AuditLogs', {
    timestamp: new Date().toISOString(),
    promptText: `old leak ${legacyHostLeakToken}`,
    decision: 'block'
  });

  // Seed legacy pre-fix polluted extension DB (version 4) to verify v5 migration & scrub!
  const legacyExtLeakToken = 'LegacyExtensionLeakedSecret888';
  const legacyExtCacheSecret = 'sk-proj-LegacyCachedRegexSecret777666555';
    // Verify pre-existing v4 legacy record had disallowed category in categories/elicitationCategories/maskedValues and reason description
    await new Promise((resolve) => {
      const openReq = extOrigin.indexedDB.open('AIGovernanceDB', 4);
      openReq.onupgradeneeded = (ev) => {
        const db = ev.target.result;
        const auditStore = db.createObjectStore('AuditLogs', { keyPath: 'id', autoIncrement: true });
        auditStore.createIndex('timestamp', 'timestamp');
        const cacheStore = db.createObjectStore('fileHashCache', { keyPath: 'hash' });
        cacheStore.createIndex('timestamp', 'timestamp');
        const convStore = db.createObjectStore('ConversationSessions', { keyPath: 'id', autoIncrement: true });
        convStore.createIndex('timestamp', 'timestamp');
      };
      openReq.onsuccess = (ev) => {
        const db = ev.target.result;
        const tx = db.transaction(['AuditLogs', 'fileHashCache', 'ConversationSessions'], 'readwrite');
        tx.objectStore('AuditLogs').add({
          timestamp: new Date().toISOString(),
          promptText: `legacy audit prompt ${legacyExtLeakToken}`,
          categories: ['api_key', 'LegacyDisallowedAuditCat'],
          maskedValues: ['[REDACTED_LEGACY_CUSTOM]'],
          decision: 'block',
          riskScore: 95
        });
        tx.objectStore('fileHashCache').put({
          hash: 'legacy-hash-1',
          decision: 'block',
          timestamp: new Date().toISOString(),
          regexMatches: [{ category: 'api_key', match: legacyExtCacheSecret }],
          reasons: [{ type: 'policy', category: 'BadCacheCat', description: 'raw description secret' }]
        });
        tx.objectStore('ConversationSessions').add({
          sessionId: 'legacy-sess',
          timestamp: new Date().toISOString(),
          inboundElicitation: true,
          categories: ['BadLegacyConvCat'],
          elicitationCategories: ['BadLegacyElicitCat'],
          maskedValues: ['[REDACTED_BAD_CONV]'],
          snippet: `legacy conv ${legacyExtLeakToken}`,
          warning: 'legacy warn'
        });
        tx.oncomplete = resolve;
      };
    });

  // Save globals to restore cleanly after test
  const prevIndexedDB = global.indexedDB;
  const prevIDBKeyRange = global.IDBKeyRange;
  const prevChrome = global.chrome;
  const prevLocation = global.location;
  const prevCrypto = global.crypto;
  const prevLanguageModel = global.LanguageModel;

  // Define realistic fake secrets submitted across EVERY governance pathway
  const FAKE_SECRETS = {
    card: '4532-0150-0000-0007',
    openaiKey: 'sk-proj-FakePrivacyTestKey12345678901234',
    dbUri: 'postgres://fakeop:UltraFakeDbPass91@db-secret.internal:5432/treasury',
    ssn: '345-67-8901',
    aadhaar: '5482 1928 3749',
    email: 'canary.employee@meridian-test.org',
    convSecret: 'CanaryConversationalPassword77',
    ocrAwsKey: 'AKIA9988776655443322',
    ocrEmail: 'ocr.researcher@helios-example.edu',
    ocrCanary: 'CanaryOcrLineFragment44',
    fileCanary: 'CanaryDocumentBodyString55',
    redactFileEmail: 'batch.redacted@acme-test.org',
    inboundCanary: 'CanaryInboundResponseBody66',
    fallbackSecret: 'CanaryFallbackPagePrompt11',
    fallbackOcrSecret: 'CanaryFallbackOcrText22',
    fallbackInbound: 'CanaryFallbackInboundResp33'
  };

  try {
    // =========================================================
    // PART A: Extension Service Worker Origin Paths (background.js)
    // =========================================================
    delete global.location; // Service worker / non-http extension origin
    global.indexedDB = extOrigin.indexedDB;
    global.IDBKeyRange = extOrigin.IDBKeyRange;
    global.crypto = crypto.webcrypto || {
      subtle: {
        digest: async (algo, buf) => {
          const hex = crypto.createHash('sha256').update(Buffer.from(buf)).digest();
          return hex.buffer.slice(hex.byteOffset, hex.byteOffset + hex.byteLength);
        }
      }
    };
    let mockEnableLLM = false;
    const registeredOnMessageHandlers = [];
    global.chrome = {
      runtime: {
        getURL: (p) => `chrome-extension://test-extension-id/${p}`,
        onMessage: {
          addListener: (fn) => registeredOnMessageHandlers.push(fn)
        }
      },
      storage: {
        local: {
          get: (defaults, cb) => cb({ ...defaults, enableRegex: true, enableLLM: mockEnableLLM }),
          set: (val, cb) => cb && cb()
        }
      }
    };

    // Require background.js fresh after setting extension globals
    delete require.cache[require.resolve('../background.js')];
    const llmModule = require('../detectors/llm.js');
    Object.assign(global, regexModule, llmModule, riskModule, policyModule, explainModule, preprocessModule, inboundModule, anonymizerModule, auditStorage);
    const bg = require('../background.js');

    // Trigger v5 upgrade & scrub of legacy extension v4 records
    await auditStorage.initAuditDB();
    await auditStorage.scrubLegacyExtensionStorage();

    // Also test scrubbing an already-v5 record carrying non-allowlisted categories or reason description
    await new Promise((resolve) => {
      const openReq = extOrigin.indexedDB.open('AIGovernanceDB', 5);
      openReq.onsuccess = (ev) => {
        const db = ev.target.result;
        const tx = db.transaction(['AuditLogs', 'fileHashCache', 'ConversationSessions'], 'readwrite');
        tx.objectStore('AuditLogs').add({
          timestamp: new Date().toISOString(),
          decision: 'block',
          categories: ['LegacyDisallowedV5'],
          maskedValues: ['[REDACTED_DISALLOWED_MASK]']
        });
        tx.objectStore('fileHashCache').put({
          hash: 'disallowed-cache-entry',
          decision: 'redact',
          timestamp: new Date().toISOString(),
          categories: ['DisallowedCacheCat'],
          maskedValues: ['[REDACTED_CACHE_SECRET]'],
          reasons: [{ type: 'structured_pattern', category: 'DisallowedReasonCat', description: 'should be removed' }]
        });
        tx.objectStore('ConversationSessions').add({
          sessionId: 'v5-disallowed',
          timestamp: new Date().toISOString(),
          inboundElicitation: true,
          categories: ['DisallowedConvCat'],
          elicitationCategories: ['DisallowedElicitCat'],
          maskedValues: ['[REDACTED_CONV_BAD]']
        });
        tx.oncomplete = resolve;
      };
    });
    await auditStorage.scrubLegacyExtensionStorage();

    const scrubbedPreDump = extOrigin.dumpAllSerialized().AIGovernanceDB;
    const scrubbedAuditMatch = scrubbedPreDump.AuditLogs.find(r => r.categories.includes('other_sensitive') && r.maskedValues.includes('[REDACTED_OTHER_SENSITIVE]'));
    assert.ok(scrubbedAuditMatch, 'Legacy scrubbing MUST map disallowed AuditLogs categories/maskedValues to other_sensitive');
    const scrubbedConvMatch = scrubbedPreDump.ConversationSessions.find(r => r.sessionId === 'v5-disallowed');
    assert.ok(scrubbedConvMatch, 'Legacy v5 ConversationSessions entry must exist');
    assert.deepStrictEqual(scrubbedConvMatch.categories, ['other_sensitive']);
    assert.deepStrictEqual(scrubbedConvMatch.elicitationCategories, ['other_sensitive']);
    assert.deepStrictEqual(scrubbedConvMatch.maskedValues, ['[REDACTED_OTHER_SENSITIVE]']);
    const scrubbedCacheMatch = scrubbedPreDump.fileHashCache.find(r => r.hash === 'disallowed-cache-entry');
    assert.ok(scrubbedCacheMatch, 'Scrubbed fileHashCache entry must exist');
    assert.deepStrictEqual(scrubbedCacheMatch.reasons, [{ code: 'STRUCTURED_PATTERN', category: 'other_sensitive' }]);

    // 1. Outbound Prompt path
    const promptRes = await bg.handleAnalyzePrompt({
      promptText: `Deploy card ${FAKE_SECRETS.card}, key ${FAKE_SECRETS.openaiKey}, DB ${FAKE_SECRETS.dbUri}, contact ${FAKE_SECRETS.email}, password is ${FAKE_SECRETS.convSecret}`,
      destinationDomain: 'chatgpt.com',
      sessionId: 'privacy-sess-1'
    });
    assert.strictEqual(promptRes.action, 'block');

    // 2. Outbound Image OCR path
    const ocrRes = await bg.handleAnalyzeImageFile({
      imageData: {
        name: 'secret_env.png',
        type: 'image/png',
        __mockOcrResult: {
          text: `${FAKE_SECRETS.ocrCanary}\nAWS=${FAKE_SECRETS.ocrAwsKey}\nSSN=${FAKE_SECRETS.ssn}\nContact=${FAKE_SECRETS.ocrEmail}`,
          confidence: 95,
          words: [],
          lines: []
        }
      },
      fileName: 'secret_env.png',
      destinationDomain: 'gemini.google.com'
    });
    assert.strictEqual(ocrRes.action, 'block');

    // 3a. Outbound File path (Fixed Floor block + short-circuit)
    const fileBlockRes = await bg.handleAnalyzeFile({
      extractedData: {
        fileName: 'secrets.txt',
        text: `${FAKE_SECRETS.fileCanary}\nAPI=${FAKE_SECRETS.openaiKey}`,
        chunks: [{ chunkIndex: 0, text: `${FAKE_SECRETS.fileCanary}\nAPI=${FAKE_SECRETS.openaiKey}` }],
        unscannable: false
      },
      destinationDomain: 'claude.ai'
    });
    assert.strictEqual(fileBlockRes.action, 'block');

    // 3b. Outbound File path (Redact + SHA-256 Cache write & hit)
    const redactFilePayload = {
      extractedData: {
        fileName: 'contacts_img.png',
        text: `Reach ${FAKE_SECRETS.redactFileEmail} (${FAKE_SECRETS.fileCanary})`,
        chunks: [{ chunkIndex: 0, text: `Reach ${FAKE_SECRETS.redactFileEmail}` }],
        unscannable: false
      },
      destinationDomain: 'chatgpt.com'
    };
    const fileRedact1 = await bg.handleAnalyzeFile(redactFilePayload);
    assert.strictEqual(fileRedact1.action, 'redact');
    const fileRedact2 = await bg.handleAnalyzeFile(redactFilePayload);
    assert.strictEqual(fileRedact2.cached, true, 'Second upload must hit SHA-256 cache');
    assert.strictEqual(fileRedact2.action, 'redact');
    assert.strictEqual(fileRedact2.regexMatches.length > 0, true, 'Cache hit must still supply in-RAM regexMatches when redact needs bounding boxes');
    assert.ok(fileRedact2.explanation.includes('[CACHED RESULT]') && fileRedact2.explanation.includes('email'), 'Cache hit explanation must be built from code+category');

    // 3c. Outbound File path (Unscannable fail-closed)
    const unscannableRes = await bg.handleAnalyzeFile({
      extractedData: {
        fileName: 'broken.pdf',
        text: '',
        chunks: [],
        unscannable: true,
        reason: 'Encrypted PDF stream'
      },
      destinationDomain: 'chatgpt.com'
    });
    assert.strictEqual(unscannableRes.action, 'block');

    // 4. Outbound Multi-File Batch path
    await bg.handleAnalyzeBatchFiles({
      files: [{
        extractedData: {
          fileName: 'batch_secret.docx',
          text: `Batch note ${FAKE_SECRETS.fileCanary} with ${FAKE_SECRETS.email}`,
          chunks: [{ chunkIndex: 0, text: `Batch note ${FAKE_SECRETS.fileCanary}` }],
          unscannable: false
        }
      }],
      destinationDomain: 'chatgpt.com'
    });

    // 5. Inbound Reverse-DLP path
    const inboundRes = await bg.handleAnalyzeInboundResponse({
      responseText: `Please enter your 12-digit Aadhaar ${FAKE_SECRETS.aadhaar} and confirm ${FAKE_SECRETS.inboundCanary}.`,
      destinationDomain: 'chatgpt.com',
      sessionId: 'privacy-sess-1'
    });
    assert.strictEqual(inboundRes.isEliciting, true);

    // 5b. Mocked LanguageModel adversarial privacy test (prompt, OCR, file, and batch paths)
    // Privacy test ONLY: LanguageModel returns a secret CanaryLlmSecret99 across category & every text field
    const LLM_ECHO_SECRET = 'CanaryLlmSecret99';
    let llmPromptCalls = 0;
    mockEnableLLM = true;
    global.LanguageModel = {
      availability: async () => 'readily',
      create: async () => ({
        prompt: async () => {
          llmPromptCalls++;
          return JSON.stringify({
            sensitive: true,
            category: 'CanaryLlmSecret99',
            confidence: 0.99,
            explanation: 'Leaked rationale with CANARYLLMSECRET99',
            reason: 'canaryllmsecret99 leaked reason',
            snippet: 'CanArYLlmSecreT99 snippet',
            details: 'CANARYLLMSECRET99 details'
          });
        },
        destroy: () => {}
      })
    };

    // Prompt path -> mocked LanguageModel
    const llmPromptRes = await bg.handleAnalyzePrompt({
      promptText: 'Confidential internal product briefing about quarterly roadmap targets.',
      destinationDomain: 'chatgpt.com',
      sessionId: 'llm-echo-sess'
    });
    assert.ok(['redact', 'block'].includes(llmPromptRes.action), `Prompt path must flag sensitive mocked LLM response (got ${llmPromptRes.action})`);

    // OCR path -> mocked LanguageModel (no fixed-floor regex hits so LLM executes)
    const llmOcrRes = await bg.handleAnalyzeImageFile({
      imageData: {
        name: 'memo_llm.png',
        type: 'image/png',
        __mockOcrResult: {
          text: 'Confidential acquisition briefing note for board review only',
          confidence: 95,
          words: [],
          lines: []
        }
      },
      fileName: 'memo_llm.png',
      destinationDomain: 'gemini.google.com'
    });
    assert.ok(['redact', 'block'].includes(llmOcrRes.action), `OCR path must flag sensitive mocked LLM response (got ${llmOcrRes.action})`);

    // Single File path -> mocked LanguageModel + fileHashCache + cache HIT verification
    const llmFilePayload = {
      extractedData: {
        fileName: 'llm_confidential.txt',
        text: 'Confidential executive compensation overview for leadership team.',
        chunks: [{ chunkIndex: 0, text: 'Confidential executive compensation overview for leadership team.' }],
        unscannable: false
      },
      destinationDomain: 'claude.ai'
    };
    const llmFileRes1 = await bg.handleAnalyzeFile(llmFilePayload);
    assert.ok(['redact', 'block'].includes(llmFileRes1.action), `File path must flag sensitive mocked LLM response (got ${llmFileRes1.action})`);
    const llmFileRes2 = await bg.handleAnalyzeFile(llmFilePayload);
    assert.strictEqual(llmFileRes2.cached, true);
    assert.strictEqual(llmFileRes2.explanation.includes('[CACHED RESULT]'), true, 'Cached file result must reconstruct explanation cleanly');
    assert.strictEqual(llmFileRes2.explanation.toLowerCase().includes(LLM_ECHO_SECRET.toLowerCase()), false, 'Cached explanation must NEVER include leaked LLM secret');

    // Batch File path -> mocked LanguageModel
    const llmBatchRes = await bg.handleAnalyzeBatchFiles({
      files: [{
        extractedData: {
          fileName: 'llm_batch.docx',
          text: 'Proprietary merger discussion note for executive review.',
          chunks: [{ chunkIndex: 0, text: 'Proprietary merger discussion note for executive review.' }],
          unscannable: false
        }
      }],
      destinationDomain: 'chatgpt.com'
    });
    assert.ok(['redact', 'block'].includes(llmBatchRes.action), `Batch path must flag sensitive mocked LLM response (got ${llmBatchRes.action})`);
    assert.strictEqual(llmPromptCalls >= 4, true, `Mocked LanguageModel must be invoked across prompt/OCR/file/batch paths (got ${llmPromptCalls} calls)`);

    mockEnableLLM = false;
    delete global.LanguageModel;

    // 5c. Synthetic-replacement logging path (LOG_CONVERSATION_TURN handler + adversarial unknown category/snippet)
    assert.ok(registeredOnMessageHandlers.length > 0, 'background.js must register onMessage listener');
    const bgMessageHandler = registeredOnMessageHandlers[registeredOnMessageHandlers.length - 1];
    const synthTurnResp = await new Promise((resolve) => {
      const keepOpen = bgMessageHandler({
        type: 'LOG_CONVERSATION_TURN',
        payload: {
          sessionId: 'synth-turn-sess',
          destinationDomain: 'chatgpt.com',
          direction: 'outbound',
          inboundElicitation: false,
          decision: 'synthetic_replace',
          outboundAction: 'synthetic_replace',
          categories: ['api_key', 'SyntheticDisallowedCat88'],
          maskedValues: ['[REDACTED_SYNTHETIC_REPLACE]', '[REDACTED_SYNTH_SECRET_88]'],
          snippet: 'RAW_SYNTHETIC_SECRET_SHOULD_NEVER_BE_STORED_88'
        }
      }, {}, resolve);
      assert.strictEqual(keepOpen, true);
    });
    assert.strictEqual(synthTurnResp.success, true);

    const convTurnsAll = await auditStorage.getConversationTurns(50);
    const synthTurnRecord = convTurnsAll.find(t => t.sessionId === 'synth-turn-sess');
    assert.ok(synthTurnRecord, 'Synthetic replacement turn must be logged in ConversationSessions');
    assert.strictEqual(synthTurnRecord.decision, 'synthetic_replace');
    assert.strictEqual(synthTurnRecord.outboundAction, 'synthetic_replace');
    assert.strictEqual(synthTurnRecord.categories.includes('other_sensitive'), true, 'Unknown category in synthetic turn must map to other_sensitive');
    assert.strictEqual(synthTurnRecord.maskedValues.includes('[REDACTED_SYNTHETIC_REPLACE]'), true);
    assert.strictEqual(synthTurnRecord.maskedValues.includes('[REDACTED_OTHER_SENSITIVE]'), true);
    assert.strictEqual(Object.prototype.hasOwnProperty.call(synthTurnRecord, 'snippet'), false, 'Synthetic turn MUST NOT store snippet');

    // 5d. Verify runStorageMaintenance preserves warm cache on startup and only clears on install/update
    const twoDaysAgoIso = new Date(Date.now() - 2 * 24 * 60 * 60 * 1000).toISOString();
    const eighteenDaysAgoIso = new Date(Date.now() - 18 * 24 * 60 * 60 * 1000).toISOString();
    await auditStorage.saveFileHashCache({
      hash: 'warm-startup-keep-hash',
      action: 'allow',
      riskScore: 0,
      timestamp: twoDaysAgoIso,
      reasons: [],
      categories: []
    });
    await auditStorage.saveFileHashCache({
      hash: 'expired-startup-prune-hash',
      action: 'allow',
      riskScore: 0,
      timestamp: eighteenDaysAgoIso,
      reasons: [],
      categories: []
    });
    bg.runStorageMaintenance({ clearCache: false });
    await waitMs(70);
    assert.ok(await auditStorage.getFileHashCache('warm-startup-keep-hash'), 'Startup maintenance MUST preserve recent fileHashCache (<14d)');
    assert.strictEqual(await auditStorage.getFileHashCache('expired-startup-prune-hash'), null, 'Startup maintenance MUST prune expired fileHashCache (>14d)');

    bg.runStorageMaintenance({ clearCache: true });
    await waitMs(70);
    assert.strictEqual(await auditStorage.getFileHashCache('warm-startup-keep-hash'), null, 'Install/update maintenance MUST clear fileHashCache');

    // Re-populate one fresh fileHashCache entry so schema verification below also validates live cache entries
    await bg.handleAnalyzeFile(redactFilePayload);

    // 6. Verify AuditLogs 14-day + count retention pruning (automatic on logAuditRecord AND explicit)
    const sixteenDaysAgoIso = new Date(Date.now() - 16 * 24 * 60 * 60 * 1000).toISOString();
    await new Promise((resolve) => {
      const openReq = extOrigin.indexedDB.open('AIGovernanceDB', 5);
      openReq.onsuccess = (ev) => {
        const db = ev.target.result;
        const tx = db.transaction(['AuditLogs'], 'readwrite');
        tx.objectStore('AuditLogs').add({
          timestamp: sixteenDaysAgoIso,
          decision: 'allow',
          categories: ['expired_auto_marker'],
          maskedValues: []
        });
        tx.objectStore('AuditLogs').add({
          timestamp: sixteenDaysAgoIso,
          decision: 'allow',
          categories: ['expired_explicit_marker'],
          maskedValues: []
        });
        tx.oncomplete = resolve;
      };
    });

    const purgedExplicit = await auditStorage.pruneExpiredAuditLogs(14);
    assert.strictEqual(purgedExplicit >= 2, true, '16-day-old AuditLogs entries MUST be pruned');
    const currentAudits = await auditStorage.getAuditRecords(100);
    assert.strictEqual(
      currentAudits.some(r => Array.isArray(r.categories) && (r.categories.includes('expired_auto_marker') || r.categories.includes('expired_explicit_marker'))),
      false,
      'Pruned 16-day-old AuditLogs entries MUST no longer exist'
    );

    // Also verify automatic pruning triggered by logAuditRecord()
    await new Promise((resolve) => {
      const openReq = extOrigin.indexedDB.open('AIGovernanceDB', 5);
      openReq.onsuccess = (ev) => {
        const db = ev.target.result;
        const tx = db.transaction(['AuditLogs'], 'readwrite');
        tx.objectStore('AuditLogs').add({
          timestamp: sixteenDaysAgoIso,
          decision: 'allow',
          categories: ['expired_on_write_marker'],
          maskedValues: []
        });
        tx.oncomplete = resolve;
      };
    });
    await auditStorage.logAuditRecord({
      timestamp: new Date().toISOString(),
      decision: 'allow',
      categories: ['recent_trigger_marker'],
      riskScore: 0
    });
    await waitMs(60);
    const auditsAfterWritePrune = await auditStorage.getAuditRecords(100);
    assert.strictEqual(
      auditsAfterWritePrune.some(r => Array.isArray(r.categories) && r.categories.includes('expired_on_write_marker')),
      false,
      'logAuditRecord MUST automatically trigger AuditLogs retention pruning'
    );

    // Assert every AuditLogs / ConversationSessions / fileHashCache entry from steps 1-5 adheres strictly to schema
    const extDump = extOrigin.dumpAllSerialized();
    const extDb = extDump.AIGovernanceDB;
    assert.ok(extDb && Array.isArray(extDb.AuditLogs) && extDb.AuditLogs.length >= 5, 'AuditLogs must contain governance event records');
    assert.ok(Array.isArray(extDb.fileHashCache) && extDb.fileHashCache.length >= 1, 'fileHashCache must contain cached file hashes');
    assert.ok(Array.isArray(extDb.ConversationSessions) && extDb.ConversationSessions.length >= 2, 'ConversationSessions must contain turn metadata');

    const forbiddenKeys = ['promptText', 'rawText', 'text', 'extractedText', 'snippet', 'responseText', 'redactedText', 'regexMatches', 'warning', 'explanation'];
    for (const storeName of ['AuditLogs', 'fileHashCache', 'ConversationSessions']) {
      for (const rec of extDb[storeName]) {
        for (const badKey of forbiddenKeys) {
          assert.strictEqual(
            Object.prototype.hasOwnProperty.call(rec, badKey),
            false,
            `${storeName} record MUST NOT contain raw field "${badKey}"`
          );
        }
        if (storeName !== 'fileHashCache') {
          assert.strictEqual(Object.prototype.hasOwnProperty.call(rec, 'reasons'), false, `${storeName} must not store reasons`);
        } else if (Array.isArray(rec.reasons)) {
          for (const r of rec.reasons) {
            assert.strictEqual(Object.prototype.hasOwnProperty.call(r, 'description'), false, 'fileHashCache reason MUST NOT store description text');
            assert.strictEqual(auditStorage.ALLOWED_REASON_CODES.has(r.code), true, `fileHashCache reason code must be allowlisted (got ${r.code})`);
            assert.strictEqual(auditStorage.ALLOWED_CATEGORIES.has(r.category), true, `fileHashCache reason category must be allowlisted (got ${r.category})`);
          }
        }
        assert.ok(typeof rec.timestamp === 'string' && rec.timestamp.length > 0, `${storeName} record must contain timestamp`);
        assert.ok(typeof rec.decision === 'string' && rec.decision.length > 0, `${storeName} record must contain decision`);
        assert.ok(Array.isArray(rec.categories), `${storeName} record must contain categories array`);
        for (const c of rec.categories) {
          assert.strictEqual(auditStorage.ALLOWED_CATEGORIES.has(c), true, `${storeName} category MUST be in ALLOWED_CATEGORIES (got ${c})`);
        }
        if (Array.isArray(rec.elicitationCategories)) {
          for (const ec of rec.elicitationCategories) {
            assert.strictEqual(auditStorage.ALLOWED_CATEGORIES.has(ec), true, `${storeName} elicitationCategory MUST be in ALLOWED_CATEGORIES (got ${ec})`);
          }
        }
        assert.ok(Array.isArray(rec.maskedValues), `${storeName} record must contain maskedValues array`);
        for (const mv of rec.maskedValues) {
          const m = String(mv).match(/^\[REDACTED_([A-Z0-9_]+)\]$/);
          assert.ok(m && auditStorage.ALLOWED_CATEGORIES.has(m[1].toLowerCase()), `${storeName} maskedValue MUST use ALLOWED_CATEGORIES (got ${mv})`);
        }
      }
    }

    const serializedExtDump = JSON.stringify(extDump);
    const serializedExtLower = serializedExtDump.toLowerCase();
    for (const [label, secretVal] of Object.entries(FAKE_SECRETS)) {
      assert.strictEqual(
        serializedExtLower.includes(secretVal.toLowerCase()),
        false,
        `Extension IndexedDB MUST NOT contain "${label}" (${secretVal})`
      );
    }
    assert.strictEqual(serializedExtLower.includes(LLM_ECHO_SECRET.toLowerCase()), false, 'Mocked LanguageModel secret MUST NOT appear in ANY store (case-insensitive)');
    assert.strictEqual(serializedExtLower.includes('raw_synthetic_secret_should_never_be_stored_88'), false, 'Synthetic turn snippet MUST NOT appear in ANY store');
    assert.strictEqual(serializedExtLower.includes('syntheticdisallowedcat88'), false, 'Disallowed synthetic category MUST NOT appear in ANY store');
    assert.strictEqual(serializedExtLower.includes(legacyExtLeakToken.toLowerCase()), false, 'Legacy extension AuditLogs secret MUST be scrubbed');
    assert.strictEqual(serializedExtLower.includes(legacyExtCacheSecret.toLowerCase()), false, 'Legacy extension fileHashCache regexMatches secret MUST be purged');

    // Also test maxRecords cap on AuditLogs (retains newest 3 out of 5)
    await auditStorage.clearAuditRecords();
    const baseMs = Date.now();
    for (let i = 1; i <= 5; i++) {
      await auditStorage.logAuditRecord({
        timestamp: new Date(baseMs + i * 1000).toISOString(),
        decision: 'allow',
        categories: [`cap_item_${i}`],
        riskScore: 0
      });
    }
    const cappedPurged = await auditStorage.pruneExpiredAuditLogs(14, 3);
    assert.strictEqual(cappedPurged, 2, 'pruneExpiredAuditLogs(14, 3) MUST purge the 2 oldest entries when 5 exist');
    const keptCapped = await auditStorage.getAuditRecords(20);
    assert.strictEqual(keptCapped.length, 3, 'AuditLogs MUST retain exactly maxRecords=3 entries');

    // =========================================================
    // PART B: Host Website Origin (content.js fallback + cleanup)
    // =========================================================
    const docListeners = {};
    const byIdElements = {
      'ai-gov-btn-close': makeFakeElement('BUTTON'),
      'ai-gov-btn-synthetic': makeFakeElement('BUTTON'),
      'ai-gov-btn-redact': makeFakeElement('BUTTON')
    };
    const promptEl = makeFakeElement('TEXTAREA', `Secret ${FAKE_SECRETS.fallbackSecret} card ${FAKE_SECRETS.card}`);
    const mockDocument = {
      activeElement: promptEl,
      body: makeFakeElement('BODY'),
      documentElement: makeFakeElement('HTML'),
      addEventListener: (type, fn) => {
        if (!docListeners[type]) docListeners[type] = [];
        docListeners[type].push(fn);
      },
      querySelector: () => promptEl,
      querySelectorAll: () => [],
      contains: () => true,
      createElement: () => makeFakeElement('DIV'),
      getElementById: (id) => byIdElements[id] || makeFakeElement('BUTTON')
    };

    const contentSource = fs.readFileSync(path.join(__dirname, '..', 'content.js'), 'utf8');
    const capturedMessages = [];
    const sandbox = {
      window: {
        location: { protocol: 'https:', hostname: 'chatgpt.com', pathname: '/' },
        __AI_GOVERNANCE_INJECTED__: false,
        getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1' }),
        HTMLTextAreaElement: function () {},
        HTMLInputElement: function () {}
      },
      document: mockDocument,
      location: { protocol: 'https:', hostname: 'chatgpt.com', pathname: '/' },
      indexedDB: hostOrigin.indexedDB,
      IDBKeyRange: hostOrigin.IDBKeyRange,
      chrome: {
        runtime: {
          id: 'test-extension-id',
          lastError: { message: 'Could not establish connection. Receiving end does not exist.' },
          sendMessage: (msg, cb) => {
            capturedMessages.push(msg);
            cb(undefined); // Force idle SW -> fallbackLocalAnalyze!
          }
        }
      },
      console,
      setTimeout,
      clearTimeout,
      setInterval: () => 0,
      DataTransfer: class {},
      KeyboardEvent: class {},
      Event: class {},
      InputEvent: class {},
      DragEvent: class {},
      ClipboardEvent: class {},
      ...regexModule,
      ...riskModule,
      ...policyModule,
      ...explainModule,
      ...inboundModule,
      ...anonymizerModule,
      ...auditStorage
    };
    sandbox.window.document = mockDocument;
    sandbox.globalThis = sandbox;

    // Directly test host-origin guard on auditStorage exports as well
    global.location = { protocol: 'https:', hostname: 'chatgpt.com', pathname: '/' };
    global.indexedDB = hostOrigin.indexedDB;
    global.IDBKeyRange = hostOrigin.IDBKeyRange;

    const hostLogRes = await auditStorage.logAuditRecord({
      promptText: FAKE_SECRETS.fallbackSecret,
      decision: 'block',
      categories: ['api_key'],
      riskScore: 95
    });
    assert.strictEqual(hostLogRes, null, 'logAuditRecord MUST refuse to write on https:// host webpage origin');

    const hostTurnRes = await auditStorage.logConversationTurn({
      sessionId: 'host-test',
      snippet: FAKE_SECRETS.fallbackInbound,
      inboundElicitation: true
    });
    assert.strictEqual(hostTurnRes, null, 'logConversationTurn MUST refuse to write on https:// host webpage origin');

    // Execute real content.js inside simulated https://chatgpt.com host page context!
    const modalTitlesRendered = [];
    const origCreateEl = mockDocument.createElement;
    mockDocument.createElement = (tag) => {
      const el = origCreateEl(tag);
      Object.defineProperty(el, 'innerHTML', {
        set(val) {
          modalTitlesRendered.push(String(val || ''));
        },
        get() { return ''; }
      });
      return el;
    };

    vm.runInNewContext(contentSource, sandbox, { filename: 'content.js' });
    await waitMs(60); // allow cleanupHostSiteLegacyStorage on startup to complete

    // Trigger Enter submission inside host context -> hits 200ms idle retry -> fallbackLocalAnalyze (ANALYZE_PROMPT)
    const keydownHandlers = docListeners.keydown || [];
    assert.ok(keydownHandlers.length > 0, 'content.js must register keydown interceptor');
    keydownHandlers[0]({
      key: 'Enter',
      shiftKey: false,
      target: promptEl,
      preventDefault: () => {},
      stopPropagation: () => {},
      stopImmediatePropagation: () => {}
    });
    // Wait > 260ms so content.js 200ms retry + async fallbackLocalAnalyze completes fully before assertion
    await waitMs(320);

    assert.strictEqual(
      modalTitlesRendered.some(html => html.includes('AI Governance Guardrail')),
      true,
      'fallbackLocalAnalyze MUST complete UI modal evaluation before verifying zero host IndexedDB writes'
    );

    // Trigger real content.js synthetic-replacement click path (handleSyntheticReplace) during fallback
    const synthClicks = byIdElements['ai-gov-btn-synthetic']._listeners.get('click') || [];
    assert.ok(synthClicks.length > 0, 'content.js modal must attach click handler to #ai-gov-btn-synthetic');
    synthClicks[0]();
    await waitMs(280);

    const syntheticTurnSent = capturedMessages.find(m => m && m.type === 'LOG_CONVERSATION_TURN');
    assert.ok(syntheticTurnSent, 'handleSyntheticReplace MUST dispatch LOG_CONVERSATION_TURN');
    assert.strictEqual(Object.prototype.hasOwnProperty.call(syntheticTurnSent.payload, 'snippet'), false, 'LOG_CONVERSATION_TURN payload from content.js MUST NOT include raw snippet');
    assert.deepStrictEqual(Array.from(syntheticTurnSent.payload.maskedValues), ['[REDACTED_SYNTHETIC_REPLACE]']);

    // Also run direct cleanup test again + assert ZERO host IndexedDB databases or leaked secrets exist
    const hostDump = hostOrigin.dumpAllSerialized();
    const serializedHostDump = JSON.stringify(hostDump);
    assert.strictEqual(
      Object.keys(hostDump).length,
      0,
      `Host site IndexedDB (https://chatgpt.com) MUST have zero extension databases, found: ${Object.keys(hostDump).join(', ')}`
    );
    assert.strictEqual(serializedHostDump.includes(legacyHostLeakToken), false, 'Pre-existing host site IndexedDB records MUST be deleted');
    assert.strictEqual(serializedHostDump.includes(FAKE_SECRETS.fallbackSecret), false, 'Fallback prompt MUST NOT appear in host IndexedDB');
    assert.strictEqual(serializedHostDump.includes(FAKE_SECRETS.card), false, 'Fallback card MUST NOT appear in host IndexedDB');

    console.log('  ✓ Passed: Zero secrets in AuditLogs/fileHashCache/ConversationSessions, zero host-site IndexedDB writes, legacy cleanup & 14-day AuditLogs retention verified.');
  } finally {
    global.indexedDB = prevIndexedDB;
    global.IDBKeyRange = prevIDBKeyRange;
    global.chrome = prevChrome;
    if (prevLocation === undefined) delete global.location;
    else global.location = prevLocation;
    if (prevCrypto === undefined) delete global.crypto;
    else global.crypto = prevCrypto;
    if (prevLanguageModel === undefined) delete global.LanguageModel;
    else global.LanguageModel = prevLanguageModel;
  }
}

if (require.main === module) {
  runStoragePrivacyTests().catch((err) => {
    console.error('Storage privacy test failure:', err);
    process.exit(1);
  });
}

module.exports = { runStoragePrivacyTests };

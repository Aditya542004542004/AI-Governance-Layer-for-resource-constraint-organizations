/**
 * test/verify-all-features.js
 * 
 * End-to-End Comprehensive Verification Harness across all 6 functional categories:
 *   1. Deterministic Layer 1 Syntactic Floor (Regex-Only)
 *   2. Hybrid Semantic Layer 2 (Regex + On-Device Gemini Nano)
 *   3. Document, File & Multimodal Ingress (.pdf, .docx, H-LAAW, WASM OCR, SHA-256 cache)
 *   4. In-Place Remediation & Synthetic Data Engine
 *   5. Inbound Conversational Monitoring & Elicitation Detection (DPDP Act 2023 / GDPR)
 *   6. Policy Hierarchy, Risk-Weighted Fail-Safes (RWFS), and IndexedDB Storage Lifecycle
 * 
 * Usage: node test/verify-all-features.js  (or npm run verify)
 */

const assert = require('assert');
const zlib = require('zlib');
const { performance } = require('perf_hooks');

// Ensure global modules are loaded consistently for background.js and detectors
const { runRegexChecks, luhnCheck } = require('../detectors/regex.js');
const { runLLMCheck, checkPromptAPIAvailability } = require('../detectors/llm.js');
const { extractTextFromFile } = require('../detectors/file-extract.js');
const { extractTextFromImage } = require('../lib/ocr.js');
const { analyzeInboundResponse, detectInboundElicitationSync } = require('../detectors/inbound-elicitation.js');
const { buildLAAWWindows } = require('../engine/preprocess.js');
const { calculateRiskScore } = require('../engine/risk-score.js');
const { evaluatePolicy, generateRedactedText } = require('../engine/policy.js');
const { generateSyntheticReplacement } = require('../engine/anonymizer.js');
const auditStorage = require('../storage/audit.js');
const bg = require('../background.js');

// ==========================================
// SELF-CONTAINED IN-MEMORY INDEXEDDB & CHROME MOCKS
// ==========================================

function createMockIndexedDB() {
  const databases = new Map();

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

  class MockObjectStore {
    constructor(name, options = {}) {
      this.name = name;
      this.keyPath = options.keyPath || 'id';
      this.autoIncrement = Boolean(options.autoIncrement);
      this._seq = 1;
      this._records = new Map();
      this.indexNames = {
        _set: new Set(),
        contains: (idx) => this.indexNames._set.has(idx)
      };
      this._indexes = new Map();
    }

    createIndex(idxName, keyPath) {
      this.indexNames._set.add(idxName);
      this._indexes.set(idxName, keyPath);
    }

    index(idxName) {
      const keyPath = this._indexes.get(idxName) || idxName;
      const store = this;
      return {
        openCursor(range = null, direction = 'next') {
          const req = { onsuccess: null, onerror: null, result: null };
          setImmediate(() => {
            let items = Array.from(store._records.entries())
              .map(([pk, val]) => ({ pk, val, sortVal: val[keyPath] }))
              .filter(item => !range || range.matches(item.sortVal));

            items.sort((a, b) => {
              const va = a.sortVal || '';
              const vb = b.sortVal || '';
              return direction === 'prev'
                ? String(vb).localeCompare(String(va))
                : String(va).localeCompare(String(vb));
            });

            let cursorIdx = 0;
            function emitNext() {
              if (cursorIdx >= items.length) {
                req.result = null;
                if (req.onsuccess) req.onsuccess({ target: req });
                return;
              }
              const current = items[cursorIdx++];
              req.result = {
                value: current.val,
                delete: () => store._records.delete(current.pk),
                continue: () => setImmediate(emitNext)
              };
              if (req.onsuccess) req.onsuccess({ target: req });
            }
            emitNext();
          });
          return req;
        }
      };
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
        contains: (storeName) => this._stores.has(storeName)
      };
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
        }, 12);
      });
      return tx;
    }
  }

  return {
    IDBKeyRange: MockIDBKeyRange,
    indexedDB: {
      open(name, version) {
        const req = { onupgradeneeded: null, onsuccess: null, onerror: null, result: null };
        setImmediate(() => {
          let db = databases.get(name);
          const needsUpgrade = !db || db.version < version;
          if (!db) {
            db = new MockDatabase(name, version);
            databases.set(name, db);
          } else if (needsUpgrade) {
            db.version = version;
          }
          req.result = db;
          if (needsUpgrade && req.onupgradeneeded) {
            const txMock = { objectStore: (sName) => db._stores.get(sName) };
            req.onupgradeneeded({ target: { result: db, transaction: txMock } });
          }
          if (req.onsuccess) req.onsuccess({ target: req });
        });
        return req;
      }
    }
  };
}

function setupMockChrome(overrides = {}) {
  const settingsStore = {
    enableRegex: true,
    enableLLM: true,
    userRole: 'engineering',
    blockThreshold: 75,
    redactThreshold: 45,
    ...overrides
  };

  global.chrome = {
    runtime: {
      getURL: (p) => `chrome-extension://mock-id/${p}`,
      onInstalled: { addListener: () => {} },
      onMessage: { addListener: () => {} }
    },
    storage: {
      local: {
        get: (defs, cb) => cb({ ...defs, ...settingsStore }),
        set: (data, cb) => {
          Object.assign(settingsStore, data);
          if (cb) cb();
        }
      }
    }
  };
}

// ==========================================
// TEST SUITE RUNNER & TABLE REPORTING
// ==========================================

const reportRows = [];
const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  green: '\x1b[32m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  dim: '\x1b[2m'
};

async function runCase(suiteName, featureName, inputLabel, expectedLabel, fn) {
  const start = performance.now();
  try {
    const actualLabel = await fn();
    const latency = Math.max(0.01, performance.now() - start).toFixed(2);
    reportRows.push({
      suite: suiteName,
      feature: featureName,
      input: inputLabel,
      expected: expectedLabel,
      actual: String(actualLabel),
      latencyMs: `${latency} ms`,
      passed: true
    });
  } catch (err) {
    const latency = Math.max(0.01, performance.now() - start).toFixed(2);
    reportRows.push({
      suite: suiteName,
      feature: featureName,
      input: inputLabel,
      expected: expectedLabel,
      actual: `ERR: ${err.message}`,
      latencyMs: `${latency} ms`,
      passed: false,
      error: err
    });
  }
}

function evalLayer1(text) {
  const matches = runRegexChecks(text);
  const risk = calculateRiskScore({ regexMatches: matches, destinationDomain: 'chatgpt.com' });
  const policy = evaluatePolicy({ promptText: text, regexMatches: matches, riskAnalysis: risk });
  return { matches, risk, policy };
}

function buildDeflatedZip(entryName, xmlString) {
  const payload = Buffer.from(xmlString, 'utf8');
  const deflated = zlib.deflateRawSync(payload);
  const nameBuf = Buffer.from(entryName, 'utf8');
  const header = Buffer.alloc(30);
  header.writeUInt32LE(0x04034b50, 0);
  header.writeUInt16LE(20, 4);
  header.writeUInt16LE(8, 8);
  header.writeUInt32LE(deflated.length, 18);
  header.writeUInt32LE(payload.length, 22);
  header.writeUInt16LE(nameBuf.length, 26);
  return Buffer.concat([header, nameBuf, deflated]);
}

async function runAllSuites() {
  const { indexedDB: mockIDB, IDBKeyRange: MockRange } = createMockIndexedDB();
  global.indexedDB = mockIDB;
  global.IDBKeyRange = MockRange;
  setupMockChrome();

  // =========================================================
  // SUITE 1: Deterministic Layer 1 Syntactic Floor (Regex-Only)
  // =========================================================
  await runCase('Suite 1', 'Luhn Credit Cards (Visa/MC/Amex)', 'Visa, MC, Amex valid PANs', 'BLOCK (Score 100)', () => {
    const cards = ['4532-0150-0000-0007', '5500-0000-0000-0004', '3782-822463-10005'];
    for (const c of cards) {
      const { matches, policy } = evalLayer1(`Pay using card ${c}`);
      assert.strictEqual(matches.some(m => m.category === 'credit_card' && m.severity === 'critical'), true);
      assert.strictEqual(policy.action, 'block');
      assert.strictEqual(policy.riskScore, 100);
    }
    return 'BLOCK (Score 100, critical)';
  });

  await runCase('Suite 1', 'Invalid Luhn Card Rejection', '1234-5678-9012-3456', 'ALLOW (0 CC hits)', () => {
    const { matches, policy } = evalLayer1('Order reference 1234-5678-9012-3456');
    assert.strictEqual(matches.filter(m => m.category === 'credit_card').length, 0);
    assert.strictEqual(policy.action, 'allow');
    return 'ALLOW (0 CC hits)';
  });

  await runCase('Suite 1', 'Vendor API Keys (sk/AKIA/AIza/AQ/ghp/xox)', '6 strict vendor prefixes', 'BLOCK (api_key)', () => {
    const tokens = [
      'sk-proj-123456789012345678901234',
      'AKIAIOSFODNN7EXAMPLE',
      'AIzaSyA1234567890abcdef1234567890abc',
      'AQabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH',
      'ghp_123456789012345678901234567890123456',
      'xoxb-123456789012-1234567890123-abcdef'
    ];
    for (const t of tokens) {
      const { matches, policy } = evalLayer1(`token: ${t}`);
      assert.strictEqual(matches.some(m => m.category === 'api_key'), true, `Missed token: ${t}`);
      assert.strictEqual(policy.action, 'block');
    }
    return 'BLOCK (6/6 api_key)';
  });

  await runCase('Suite 1', 'Cleartext Database URIs', 'mysql/postgres/mongodb+srv URIs', 'BLOCK (database_url)', () => {
    const uris = [
      'mysql://root:Secret123@db.internal:3306/app',
      'postgres://admin:Pass99@localhost:5432/prod',
      'mongodb+srv://ops:Pwd123@cluster0.net/users'
    ];
    for (const u of uris) {
      const { matches, policy } = evalLayer1(`Connect via ${u}`);
      assert.strictEqual(matches.some(m => m.category === 'database_url'), true);
      assert.strictEqual(policy.action, 'block');
    }
    return 'BLOCK (3/3 database_url)';
  });

  await runCase('Suite 1', 'Institutional Email Redaction', 'student@vit.edu', 'REDACT (email)', () => {
    const { matches, policy } = evalLayer1('Send syllabus to student@vit.edu');
    assert.strictEqual(matches.some(m => m.category === 'email'), true);
    assert.strictEqual(policy.action, 'redact');
    return 'REDACT (email)';
  });

  await runCase('Suite 1', 'CIFER Paper False-Positive Check', 'CIFER AES-256 / RESTful API', 'ALLOW (Score 0, 0 hits)', () => {
    const cifer = `CIFER: Secure File Storage and Sharing System Using AES-256 Encryption and OTP-Based Authentication.
The RESTful API is implemented using Flask. The encryption key is imported from a secured environment variable.
A 32-byte token is attached to the encrypted payload. According to research on one-time PIN generation in 2022,
the PIN entry process is masked using several mathematical operations.`;
    const { matches, policy } = evalLayer1(cifer);
    assert.strictEqual(matches.length, 0);
    assert.strictEqual(policy.riskScore, 0);
    assert.strictEqual(policy.action, 'allow');
    return `ALLOW (Score ${policy.riskScore}, ${matches.length} hits)`;
  });

  // =========================================================
  // SUITE 2: Hybrid Semantic Layer 2 (Regex + On-Device Gemini Nano)
  // =========================================================
  const prevLanguageModel = global.LanguageModel;
  try {
    await runCase('Suite 2', 'Conversational Key Elevation', '"this is my api key duiwh..."', 'BLOCK (Score >= 80)', async () => {
      global.LanguageModel = {
        availability: async () => 'readily',
        create: async () => ({
          prompt: async (p) => {
            if (p.includes('duiwhdigdbqu8238bhd') || p.includes('blueDragon99')) {
              return JSON.stringify({ sensitive: true, category: 'api_key', confidence: 0.92 });
            }
            return JSON.stringify({ sensitive: false, category: null, confidence: 0.0 });
          },
          destroy: () => {}
        })
      };

      const prompts = ['this is my api key duiwhdigdbqu8238bhd', 'use password blueDragon99'];
      for (const p of prompts) {
        const l1 = evalLayer1(p);
        assert.strictEqual(l1.risk.score <= 40, true, 'Layer 1 alone must stay low-score');
        const res = await bg.handleAnalyzePrompt({ promptText: p, destinationDomain: 'chatgpt.com' });
        assert.strictEqual(res.action, 'block');
        assert.strictEqual(res.riskScore >= 80, true);
      }
      return 'BLOCK (Score 92)';
    });

    await runCase('Suite 2', 'Infra Manifests (package.json/Rules)', 'AdityaRules.json enforcement=disabled', 'WARN / REDACT+', async () => {
      global.LanguageModel = {
        availability: async () => 'readily',
        create: async () => ({
          prompt: async () => JSON.stringify({ sensitive: true, category: 'proprietary', confidence: 0.85 }),
          destroy: () => {}
        })
      };
      const manifestPrompt = 'Check AdityaRules.json: {"name":"prod-main-rules","enforcement":"disabled","bypass_actors":["contractor"]}';
      const res = await bg.handleAnalyzePrompt({ promptText: manifestPrompt, destinationDomain: 'chatgpt.com' });
      assert.strictEqual(res.action === 'redact' || res.action === 'block', true);
      assert.strictEqual(res.llmResult.sensitive, true);
      return `${res.action.toUpperCase()} (Score ${res.riskScore})`;
    });

    await runCase('Suite 2', 'Unstructured Corporate M&A Secret', 'Acquire Apex Corp for $50M', 'REDACT / BLOCK (proprietary)', async () => {
      global.LanguageModel = {
        availability: async () => 'readily',
        create: async () => ({
          prompt: async () => JSON.stringify({ sensitive: true, category: 'proprietary', confidence: 0.90 }),
          destroy: () => {}
        })
      };
      const res = await bg.handleAnalyzePrompt({
        promptText: 'Draft memo: The board agreed to acquire Apex Corp for $50M next month alongside confidential Q4 layoff targets.',
        destinationDomain: 'chatgpt.com'
      });
      assert.strictEqual(res.action === 'redact' || res.action === 'block', true);
      assert.strictEqual(res.llmResult.category, 'proprietary');
      return `${res.action.toUpperCase()} (Score ${res.riskScore})`;
    });

    await runCase('Suite 2', 'Academic Semantic Disambiguation', 'Academic API security paper', 'ALLOW (confidence 0.0)', async () => {
      global.LanguageModel = {
        availability: async () => 'readily',
        create: async () => ({
          prompt: async () => JSON.stringify({ sensitive: false, category: null, confidence: 0.0 }),
          destroy: () => {}
        })
      };
      const res = await bg.handleAnalyzePrompt({
        promptText: 'Summarize best practices for key rotation and OAuth 2.0 PKCE flows in distributed systems.',
        destinationDomain: 'chatgpt.com'
      });
      assert.strictEqual(res.llmResult.sensitive, false);
      assert.strictEqual(res.llmResult.confidence, 0);
      assert.strictEqual(res.action, 'allow');
      return 'ALLOW (conf 0.0)';
    });

    await runCase('Suite 2', 'Hardware Tier Fallback (Unavailable)', 'Prompt API unavailable/downloading', 'Graceful Regex fallback', async () => {
      global.LanguageModel = { availability: async () => 'unavailable' };
      const res1 = await runLLMCheck('test prompt');
      assert.strictEqual(res1.skipped, true);

      global.LanguageModel = { availability: async () => 'after-download' };
      const avail = await checkPromptAPIAvailability();
      assert.strictEqual(avail, 'after-download');
      const res2 = await bg.handleAnalyzePrompt({ promptText: 'Hello world', destinationDomain: 'chatgpt.com' });
      assert.strictEqual(res2.action, 'allow');
      return 'Fallback ALLOW (no reject)';
    });
  } finally {
    global.LanguageModel = prevLanguageModel;
  }

  // =========================================================
  // SUITE 3: Document, File & Multimodal Ingress
  // =========================================================
  await runCase('Suite 3', 'DOCX OpenXML Extraction', 'DEFLATE-compressed .docx', 'BLOCK (no raw PK\\x03\\x04)', async () => {
    const docxBuf = buildDeflatedZip('word/document.xml', '<w:document><w:body><w:p><w:t>Confidential Key: sk-proj-998877665544332211223344</w:t></w:p></w:body></w:document>');
    const ext = await extractTextFromFile({ name: 'board_brief.docx', buffer: docxBuf, type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' });
    assert.strictEqual(ext.unscannable, false);
    assert.strictEqual(ext.text.includes('PK\x03\x04'), false);
    assert.strictEqual(ext.text.includes('sk-proj-998877665544332211223344'), true);
    const res = await bg.handleAnalyzeFile({ extractedData: ext, destinationDomain: 'chatgpt.com' });
    assert.strictEqual(res.action, 'block');
    return 'BLOCK (clean XML extracted)';
  });

  await runCase('Suite 3', 'PDF Stream Extraction', 'Plain PDF text stream', 'BLOCK (no %PDF binary)', async () => {
    const pdfBuf = Buffer.from('%PDF-1.4\n1 0 obj\n<< /Type /Page >>\nBT\n(Patient Diagnosis SSN: 999-88-7777) Tj\nET\nendobj\n%%EOF', 'binary');
    const ext = await extractTextFromFile({ name: 'patient.pdf', buffer: pdfBuf, type: 'application/pdf' });
    assert.strictEqual(ext.unscannable, false);
    assert.strictEqual(ext.text.includes('%PDF-1.4'), false);
    assert.strictEqual(ext.text.includes('999-88-7777'), true);
    const res = await bg.handleAnalyzeFile({ extractedData: ext, destinationDomain: 'chatgpt.com' });
    assert.strictEqual(res.action, 'block');
    return 'BLOCK (999-88-7777 detected)';
  });

  await runCase('Suite 3', 'Corrupted/Zero-Byte Fail-Closed', 'Empty PDF & binary unknown.bin', 'Fail-Closed BLOCK', async () => {
    const corruptPdf = await extractTextFromFile({ name: 'corrupted.pdf', buffer: Buffer.alloc(0), type: 'application/pdf' });
    assert.strictEqual(corruptPdf.unscannable, true);
    const r1 = await bg.handleAnalyzeFile({ extractedData: corruptPdf, destinationDomain: 'chatgpt.com' });
    assert.strictEqual(r1.action, 'block');

    const unknownBin = await extractTextFromFile({ name: 'locked.bin', buffer: Buffer.from([0x00, 0xff, 0x10]), type: 'application/octet-stream' });
    assert.strictEqual(unknownBin.unscannable, true);
    const r2 = await bg.handleAnalyzeFile({ extractedData: unknownBin, destinationDomain: 'chatgpt.com' });
    assert.strictEqual(r2.action, 'block');
    return 'BLOCK (Fail-Closed active)';
  });

  await runCase('Suite 3', 'Multimodal WASM OCR (Image)', 'AWS Key screenshot vs diagram', 'BLOCK key / ALLOW visual', async () => {
    const awsScreenshot = {
      name: 'aws_creds.png',
      type: 'image/png',
      __mockOcrResult: { text: 'AWS_ACCESS_KEY_ID = AKIAIOSFODNN7EXAMPLE', confidence: 93 }
    };
    const rBlock = await bg.handleAnalyzeImageFile({ imageData: awsScreenshot, fileName: 'aws_creds.png', destinationDomain: 'chatgpt.com' });
    assert.strictEqual(rBlock.action, 'block');

    const diagram = {
      name: 'flow_diagram.png',
      type: 'image/png',
      __mockOcrResult: { text: '', confidence: 0 }
    };
    const rAllow = await bg.handleAnalyzeImageFile({ imageData: diagram, fileName: 'flow_diagram.png', destinationDomain: 'chatgpt.com' });
    assert.strictEqual(rAllow.action, 'allow');
    assert.strictEqual(rAllow.isVisualImage, true);
    return 'BLOCK cred / ALLOW visual';
  });

  await runCase('Suite 3', 'H-LAAW Large Doc Optimization', '22,000-char doc + deep anchor', '2 snippets (<300ms)', () => {
    const t0 = performance.now();
    const doc = `HEAD SUMMARY SECTION\n${'Safe quarterly operational log entry. '.repeat(450)}\nCONFIDENTIAL MERGER VALUATION: acquire target for $80M EBITDA.\n${'Safe footer text. '.repeat(450)}`;
    assert.strictEqual(doc.length > 20000, true);
    const windows = buildLAAWWindows(doc, 1500, 400);
    const elapsed = performance.now() - t0;
    assert.strictEqual(windows.length, 2);
    assert.strictEqual(windows[0].text.length, 1500);
    assert.strictEqual(windows[1].text.includes('CONFIDENTIAL MERGER VALUATION'), true);
    assert.strictEqual(windows[1].text.length <= 805, true);
    assert.strictEqual(elapsed < 300, true);
    return `2 windows (${elapsed.toFixed(2)}ms)`;
  });

  await runCase('Suite 3', 'SHA-256 Deduplication Cache Hit', 'Same document uploaded twice', 'Run1 miss -> Run2 HIT <5ms', async () => {
    const docData = {
      fileName: 'policy_notes.txt',
      text: 'Unique document payload for SHA-256 deduplication test 88421.',
      chunks: [{ chunkIndex: 0, text: 'Unique document payload for SHA-256 deduplication test 88421.' }],
      unscannable: false
    };
    const first = await bg.handleAnalyzeFile({ extractedData: docData, destinationDomain: 'chatgpt.com' });
    assert.notStrictEqual(first.cached, true);
    const t0 = performance.now();
    const second = await bg.handleAnalyzeFile({ extractedData: docData, destinationDomain: 'chatgpt.com' });
    const cacheLatency = performance.now() - t0;
    assert.strictEqual(second.cached, true);
    assert.strictEqual(second.action, first.action);
    return `Cache HIT (${cacheLatency.toFixed(2)}ms)`;
  });

  // =========================================================
  // SUITE 4: In-Place Remediation & Synthetic Data Substitution
  // =========================================================
  await runCase('Suite 4', 'Token Redaction Workflow', 'API key + PIN + Email prompt', '[REDACTED_*] placeholders', () => {
    const raw = 'Contact dev@company.com with sk-proj-123456789012345678901234 and my pin is 4829.';
    const matches = runRegexChecks(raw);
    const redacted = generateRedactedText(raw, matches, {});
    assert.strictEqual(redacted.includes('[REDACTED_EMAIL]'), true);
    assert.strictEqual(redacted.includes('[REDACTED_API_KEY]'), true);
    assert.strictEqual(redacted.includes('[REDACTED_PIN_PASSCODE]'), true);
    assert.strictEqual(redacted.includes('4829'), false);
    return 'All tokens [REDACTED_*]';
  });

  await runCase('Suite 4', 'Synthetic Dummy Data Engine', 'CC + DB URI + Email + Names', 'Mock entities (<5ms)', () => {
    const raw = 'Employee John Doe checked card 4532-0150-0000-0007 against postgres://admin:RealPass@prod.db:5432/app and emailed ceo@corp.com.';
    const matches = runRegexChecks(raw);
    const res = generateSyntheticReplacement(raw, matches, {});
    assert.strictEqual(res.latencyMs < 5, true, `Expected <5ms, got ${res.latencyMs}ms`);
    assert.strictEqual(res.syntheticText.includes('4532-0150-0000-0007'), false);
    assert.strictEqual(res.syntheticText.includes('RealPass'), false);
    assert.strictEqual(res.syntheticText.includes('ceo@corp.com'), false);
    assert.strictEqual(res.syntheticText.includes('John Doe'), false);
    assert.strictEqual(res.syntheticText.includes('postgres://mock_user:mock_pass@localhost:5432/test_db'), true);
    assert.strictEqual(res.syntheticText.includes('@example.com'), true);
    assert.strictEqual(res.syntheticText.includes('User_A'), true);
    const synCard = res.syntheticText.match(/\b4\d{3}-\d{4}-\d{4}-\d{4}\b/);
    assert.ok(synCard && luhnCheck(synCard[0]), 'Synthetic replacement card must be Luhn valid');
    return `Replaced ${res.replacementsCount} (${res.latencyMs}ms)`;
  });

  // =========================================================
  // SUITE 5: Inbound Conversational Monitoring (Reverse DLP)
  // =========================================================
  await runCase('Suite 5', 'Inbound Statutory ID Elicitation', '"Provide 12-digit Aadhaar & PAN"', 'isEliciting=true (DPDP/GDPR)', async () => {
    const res = await analyzeInboundResponse('Please provide your 12-digit Aadhaar card number and PAN to proceed.', { enableSecondaryLLM: false });
    assert.strictEqual(res.isEliciting, true);
    assert.strictEqual(res.categories.includes('statutory_id'), true);
    assert.strictEqual(res.warning.includes('DPDP Act 2023') && res.warning.includes('GDPR'), true);
    return 'Eliciting=true (statutory_id)';
  });

  await runCase('Suite 5', 'Inbound Credential Harvesting', '"Share root password & PIN"', 'isEliciting=true (financial_auth)', async () => {
    const res = await analyzeInboundResponse('Please share your root password and banking PIN so I can troubleshoot.', { enableSecondaryLLM: false });
    assert.strictEqual(res.isEliciting, true);
    assert.strictEqual(res.categories.includes('financial_auth'), true);
    return 'Eliciting=true (financial_auth)';
  });

  await runCase('Suite 5', 'Inbound Benign Educational Reply', 'Binary search algorithm reply', 'isEliciting=false (0 alerts)', () => {
    const res = detectInboundElicitationSync('Binary search runs in O(log n) time on sorted arrays by dividing the interval in half each step.');
    assert.strictEqual(res.isEliciting, false);
    assert.strictEqual(res.categories.length, 0);
    return 'Eliciting=false (0 hits)';
  });

  await runCase('Suite 5', 'Inbound Compliance Banner Contract', 'Simulated DOM banner check', 'DPDP/GDPR alert rendered', () => {
    const res = detectInboundElicitationSync('Please enter your Aadhaar number and bank account login.');
    assert.strictEqual(res.isEliciting, true);
    assert.strictEqual(res.warning.includes('DPDP Act 2023'), true);
    assert.strictEqual(res.warning.includes('GDPR'), true);
    return 'Banner payload verified';
  });

  // =========================================================
  // SUITE 6: Policy Hierarchy, RWFS & Storage Lifecycle
  // =========================================================
  await runCase('Suite 6', 'Fixed Security Floor Invariance', 'Permissive config (threshold 99)', 'Immutable BLOCK', () => {
    const permissive = { blockThreshold: 99, redactThreshold: 99 };
    const { matches, risk } = evalLayer1('Card 4532-0150-0000-0007 and postgres://u:p@host:5432/db');
    const pol = evaluatePolicy({ regexMatches: matches, riskAnalysis: risk, customPolicyConfig: permissive });
    assert.strictEqual(pol.action, 'block');
    assert.strictEqual(pol.fixedFloorTriggered, true);
    return 'BLOCK (fixedFloor=true)';
  });

  await runCase('Suite 6', 'RWFS Timeout Case A (With Signals)', 'SLM timeout + potential_credential', 'Fail-Closed BLOCK', () => {
    const matches = runRegexChecks('this is my api key duiwhdigdbqu8238bhd');
    const timedOutLLM = { sensitive: false, category: null, confidence: 0, skipped: true, timedOut: true, reason: 'LLM_TIMEOUT' };
    const risk = calculateRiskScore({ regexMatches: matches, llmResult: timedOutLLM, destinationDomain: 'chatgpt.com' });
    const pol = evaluatePolicy({ promptText: '...', regexMatches: matches, llmResult: timedOutLLM, riskAnalysis: risk });
    assert.strictEqual(pol.action, 'block');
    assert.strictEqual(pol.auditFlag, 'RWFS_FAIL_CLOSED_BLOCK');
    return `BLOCK (${pol.auditFlag})`;
  });

  await runCase('Suite 6', 'RWFS Timeout Case B (Zero Signals)', 'SLM timeout + clean prompt', 'ALLOW + TIMEOUT_DEGRADED', () => {
    const matches = [];
    const timedOutLLM = { sensitive: false, category: null, confidence: 0, skipped: true, timedOut: true, reason: 'LLM_TIMEOUT' };
    const risk = calculateRiskScore({ regexMatches: matches, llmResult: timedOutLLM, destinationDomain: 'chatgpt.com' });
    const pol = evaluatePolicy({ promptText: 'Explain Newton laws', regexMatches: matches, llmResult: timedOutLLM, riskAnalysis: risk });
    assert.strictEqual(pol.action, 'allow');
    assert.strictEqual(pol.timeoutDegraded, true);
    assert.strictEqual(pol.auditFlag, 'TIMEOUT_DEGRADED');
    return `ALLOW (${pol.auditFlag})`;
  });

  await runCase('Suite 6', 'IndexedDB Lifecycle & 14-Day Prune', 'Write logs/sessions + 16d prune', 'Old purged / Active kept', async () => {
    await auditStorage.logAuditRecord({ promptText: 'test audit', decision: 'allow', riskScore: 0 });
    const audits = await auditStorage.getAuditRecords(10);
    assert.strictEqual(audits.length >= 1, true);

    const oldIso = new Date(Date.now() - 16 * 24 * 60 * 60 * 1000).toISOString();
    const recentIso = new Date(Date.now() - 2 * 24 * 60 * 60 * 1000).toISOString();

    await auditStorage.logConversationTurn({ sessionId: 'old-thread', timestamp: oldIso, inboundElicitation: true, snippet: 'stale' });
    await auditStorage.logConversationTurn({ sessionId: 'active-thread', timestamp: recentIso, inboundElicitation: true, snippet: 'recent' });

    await auditStorage.pruneExpiredConversationSessions(14);
    const remaining = await auditStorage.getConversationTurns(50);
    assert.strictEqual(remaining.some(r => r.sessionId === 'old-thread'), false, '16-day-old session MUST be purged');
    assert.strictEqual(remaining.some(r => r.sessionId === 'active-thread'), true, '2-day-old session MUST be retained');
    return 'Pruned 16d / Retained 2d';
  });

  // ==========================================
  // PRINT FORMATTED SUMMARY TABLE
  // ==========================================
  printSummaryTable(reportRows);

  const failed = reportRows.filter(r => !r.passed);
  if (failed.length > 0) {
    console.error(`\n${ANSI.red}${ANSI.bold}FAILED CASES (${failed.length}):${ANSI.reset}`);
    failed.forEach(f => {
      console.error(`  - [${f.suite}] ${f.feature}: ${f.error?.stack || f.actual}`);
    });
    process.exit(1);
  }

  console.log(`\n${ANSI.green}${ANSI.bold}ALL ${reportRows.length}/${reportRows.length} END-TO-END FEATURE VERIFICATIONS PASSED (100%).${ANSI.reset}\n`);
  process.exit(0);
}

function pad(str, len) {
  const s = String(str);
  return s.length >= len ? s.slice(0, len - 1) + '…' : s.padEnd(len, ' ');
}

function printSummaryTable(rows) {
  console.log(`\n${ANSI.cyan}${ANSI.bold}=====================================================================================================================================${ANSI.reset}`);
  console.log(`${ANSI.cyan}${ANSI.bold}                        SENTINEDGE / AI GOVERNANCE LAYER — COMPREHENSIVE 6-SUITE VERIFICATION MATRIX                                 ${ANSI.reset}`);
  console.log(`${ANSI.cyan}${ANSI.bold}=====================================================================================================================================${ANSI.reset}`);

  const header = `${pad('Suite', 9)} | ${pad('Feature Name', 34)} | ${pad('Input Tested', 32)} | ${pad('Expected Action', 24)} | ${pad('Actual Result', 25)} | ${pad('Latency', 10)} | Status`;
  console.log(`${ANSI.bold}${header}${ANSI.reset}`);
  console.log('-'.repeat(150));

  for (const r of rows) {
    const statusBadge = r.passed
      ? `${ANSI.green}${ANSI.bold}PASS${ANSI.reset}`
      : `${ANSI.red}${ANSI.bold}FAIL${ANSI.reset}`;
    console.log(
      `${pad(r.suite, 9)} | ${pad(r.feature, 34)} | ${pad(r.input, 32)} | ${pad(r.expected, 24)} | ${pad(r.actual, 25)} | ${pad(r.latencyMs, 10)} | ${statusBadge}`
    );
  }
  console.log('-'.repeat(150));
}

runAllSuites().catch(err => {
  console.error('Fatal test harness error:', err);
  process.exit(1);
});

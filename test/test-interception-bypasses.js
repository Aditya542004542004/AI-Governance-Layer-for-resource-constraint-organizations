/**
 * test/test-interception-bypasses.js
 *
 * DOM interception verification suite executing real content.js inside a Node vm DOM harness.
 * Verifies:
 *  1. Inline edit Save / Save & Submit / Update / Send inspects the edit box (not bottom composer).
 *  2. Unrelated Save / Update / Retry / Try again buttons (Settings, dialogs, error banners) pass unchecked.
 *  3. Regenerate / Retry / Try again intercepts on ChatGPT, Claude, and Gemini turn DOMs.
 *  4. Regenerate rechecks unchanged source text and warns + asks confirmation for unreadable attachments.
 *  5. Scoped one-time approval strictly requires scripted event (event.isTrusted === false) with zero 1200ms bypass window.
 *  6. Extraction or inspection errors fail closed: stop submission and show a warning modal.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const { runRegexChecks } = require('../detectors/regex.js');
const { calculateRiskScore } = require('../engine/risk-score.js');
const { evaluatePolicy } = require('../engine/policy.js');
const { generateExplanation } = require('../engine/explain.js');
const { generateSyntheticReplacement } = require('../engine/anonymizer.js');

function matchesSingleCompound(el, compound) {
  let rest = compound.trim();
  if (!rest) return false;

  // Extract attribute selectors [...]
  const attrChecks = [];
  rest = rest.replace(/\[([^\]]+)\]/g, (_, inner) => {
    attrChecks.push(inner.trim());
    return '';
  });

  // Extract :not(...)
  const notChecks = [];
  rest = rest.replace(/:not\(([^)]+)\)/g, (_, inner) => {
    notChecks.push(inner.trim());
    return '';
  });

  // Extract #id and .class tokens
  const idMatch = rest.match(/#([a-zA-Z0-9_-]+)/);
  if (idMatch) {
    if (el.id !== idMatch[1]) return false;
    rest = rest.replace(idMatch[0], '');
  }

  const classMatches = rest.match(/\.([a-zA-Z0-9_-]+)/g) || [];
  for (const clsTok of classMatches) {
    const cls = clsTok.slice(1);
    const clsList = String(el.className || '').split(/\s+/).filter(Boolean);
    if (!clsList.includes(cls)) return false;
    rest = rest.replace(clsTok, '');
  }

  const tag = rest.trim();
  if (tag && tag !== '*') {
    if (el.tagName.toLowerCase() !== tag.toLowerCase()) return false;
  }

  for (const attrExpr of attrChecks) {
    const ciFlag = /\s+i$/i.test(attrExpr);
    const cleanExpr = attrExpr.replace(/\s+i$/i, '').trim();
    const m = cleanExpr.match(/^([a-zA-Z0-9_-]+)\s*([\^$*]?=)\s*["']?([^"']*)["']?$/);
    if (m) {
      const attrName = m[1];
      const op = m[2];
      let expected = m[3];
      let actual = el.getAttribute(attrName);
      if (actual === null || actual === undefined) return false;
      actual = String(actual);
      if (ciFlag) {
        actual = actual.toLowerCase();
        expected = expected.toLowerCase();
      }
      if (op === '=' && actual !== expected) return false;
      if (op === '^=' && !actual.startsWith(expected)) return false;
      if (op === '$=' && !actual.endsWith(expected)) return false;
      if (op === '*=' && !actual.includes(expected)) return false;
    } else {
      const attrVal = el.getAttribute(cleanExpr);
      if (attrVal === null || attrVal === undefined) return false;
    }
  }

  for (const notSel of notChecks) {
    if (matchesSelector(el, notSel)) return false;
  }

  return true;
}

function matchesSelectorPart(el, part) {
  const tokens = part.trim().split(/\s+(?![^\[]*\])/).filter(Boolean);
  if (tokens.length === 0) return false;
  if (!matchesSingleCompound(el, tokens[tokens.length - 1])) return false;
  let curr = el.parentElement;
  for (let i = tokens.length - 2; i >= 0; i--) {
    const tok = tokens[i];
    if (tok === '>' || tok === '~' || tok === '+') continue;
    while (curr && !matchesSingleCompound(curr, tok)) {
      curr = curr.parentElement;
    }
    if (!curr) return false;
    curr = curr.parentElement;
  }
  return true;
}

function matchesSelector(el, selectorList) {
  if (!el || !el.tagName || !selectorList) return false;
  const parts = [];
  let current = '';
  let bracketDepth = 0;
  let parenDepth = 0;
  for (const ch of selectorList) {
    if (ch === '[') bracketDepth++;
    if (ch === ']') bracketDepth--;
    if (ch === '(') parenDepth++;
    if (ch === ')') parenDepth--;
    if (ch === ',' && bracketDepth === 0 && parenDepth === 0) {
      parts.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.trim()) parts.push(current);
  return parts.some(p => matchesSelectorPart(el, p));
}

function createDomHarness(hostname = 'chatgpt.com', analyzeHandler = null) {
  const docListeners = new Map();

  class MockEvent {
    constructor(type, opts = {}) {
      this.type = type;
      this.bubbles = Boolean(opts.bubbles);
      this.cancelable = opts.cancelable !== false;
      this.composed = Boolean(opts.composed);
      this.defaultPrevented = false;
      this._stopped = false;
      this._immediateStopped = false;
      this.isTrusted = opts.isTrusted === true;
      this.target = opts.target || null;
      this.currentTarget = opts.currentTarget || null;
      this.key = opts.key || '';
      this.shiftKey = Boolean(opts.shiftKey);
      this.dataTransfer = opts.dataTransfer || null;
      this.clipboardData = opts.clipboardData || null;
    }
    preventDefault() {
      if (this.cancelable) this.defaultPrevented = true;
    }
    stopPropagation() {
      this._stopped = true;
    }
    stopImmediatePropagation() {
      this._immediateStopped = true;
      this._stopped = true;
    }
  }

  class MockElement {
    constructor(tagName, attrs = {}, text = '') {
      this.tagName = tagName.toUpperCase();
      this.attributes = {};
      this.children = [];
      this.parentElement = null;
      this._listeners = new Map();
      this.dataset = {};
      this.style = {};
      this.disabled = false;
      this.readOnly = false;
      this.value = '';
      this._text = text || '';
      this._isContentEditable = false;
      this._hostClicks = 0;
      this._hostSubmits = 0;
      for (const [k, v] of Object.entries(attrs)) {
        this.setAttribute(k, v);
      }
      if (text && (this.tagName === 'TEXTAREA' || this.tagName === 'INPUT')) {
        this.value = text;
      }
    }

    get id() { return this.attributes.id || ''; }
    set id(v) { this.attributes.id = String(v); }

    get className() { return this.attributes.class || ''; }
    set className(v) { this.attributes.class = String(v); }

    get classList() {
      const self = this;
      return {
        contains(c) { return String(self.className || '').split(/\s+/).includes(c); },
        add(c) {
          const set = new Set(String(self.className || '').split(/\s+/).filter(Boolean));
          set.add(c);
          self.className = Array.from(set).join(' ');
        },
        remove(c) {
          self.className = String(self.className || '').split(/\s+/).filter(x => x && x !== c).join(' ');
        }
      };
    }

    get isContentEditable() {
      return this._isContentEditable || this.getAttribute('contenteditable') === 'true';
    }
    set isContentEditable(v) {
      this._isContentEditable = Boolean(v);
    }

    get type() {
      return this.attributes.type || (this.tagName === 'BUTTON' ? 'submit' : 'text');
    }
    set type(v) {
      this.attributes.type = String(v);
    }

    get textContent() {
      if (this.children.length === 0) return this._text;
      return this._text + this.children.map(c => c.textContent).join(' ');
    }
    set textContent(v) {
      this._text = String(v || '');
      this.children = [];
    }

    get innerText() {
      return this.textContent;
    }
    set innerText(v) {
      this.textContent = v;
    }

    get innerHTML() { return this._innerHTML || ''; }
    set innerHTML(html) {
      this._innerHTML = String(html || '');
      this.children = [];
      // Parse simple elements with id attributes inside modal/status overlays
      const idMatches = [...this._innerHTML.matchAll(/<button[^>]*id="([^"]+)"[^>]*>([^<]*)<\/button>/g)];
      for (const m of idMatches) {
        const btn = new MockElement('button', { id: m[1] }, m[2]);
        this.appendChild(btn);
      }
    }

    setAttribute(k, v) {
      this.attributes[k] = String(v);
      if (k === 'contenteditable' && String(v) === 'true') {
        this._isContentEditable = true;
      }
    }
    getAttribute(k) {
      return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null;
    }
    removeAttribute(k) {
      delete this.attributes[k];
    }

    appendChild(child) {
      child.parentElement = this;
      this.children.push(child);
      return child;
    }
    insertBefore(child, ref) {
      child.parentElement = this;
      const idx = this.children.indexOf(ref);
      if (idx === -1) this.children.unshift(child);
      else this.children.splice(idx, 0, child);
      return child;
    }
    remove() {
      if (this.parentElement) {
        this.parentElement.children = this.parentElement.children.filter(c => c !== this);
        this.parentElement = null;
      }
    }
    focus() {
      doc.activeElement = this;
    }
    contains(other) {
      if (!other) return false;
      if (this === other) return true;
      let curr = other.parentElement;
      while (curr) {
        if (curr === this) return true;
        curr = curr.parentElement;
      }
      return false;
    }
    matches(selector) {
      return matchesSelector(this, selector);
    }
    closest(selector) {
      let curr = this;
      while (curr) {
        if (matchesSelector(curr, selector)) return curr;
        curr = curr.parentElement;
      }
      return null;
    }
    querySelectorAll(selector) {
      const results = [];
      const visit = (node) => {
        for (const ch of node.children) {
          if (matchesSelector(ch, selector)) results.push(ch);
          visit(ch);
        }
      };
      visit(this);
      return results;
    }
    querySelector(selector) {
      return this.querySelectorAll(selector)[0] || null;
    }
    cloneNode(deep) {
      const copy = new MockElement(this.tagName, { ...this.attributes }, this._text);
      copy.value = this.value;
      copy._isContentEditable = this._isContentEditable;
      if (deep) {
        for (const ch of this.children) {
          copy.appendChild(ch.cloneNode(true));
        }
      }
      return copy;
    }
    compareDocumentPosition(other) {
      const flat = [];
      const walk = (n) => {
        flat.push(n);
        n.children.forEach(walk);
      };
      walk(doc.documentElement);
      const a = flat.indexOf(this);
      const b = flat.indexOf(other);
      if (a !== -1 && b !== -1) {
        if (b > a) return 4; // DOCUMENT_POSITION_FOLLOWING
        if (b < a) return 2; // DOCUMENT_POSITION_PRECEDING
      }
      return 0;
    }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, []);
      this._listeners.get(type).push(fn);
    }
    dispatchEvent(evt) {
      if (!evt.target) evt.target = this;
      const capFns = docListeners.get(evt.type) || [];
      for (const fn of capFns) {
        evt.currentTarget = doc;
        fn(evt);
        if (evt._immediateStopped) break;
      }
      if (!evt._stopped && !evt.defaultPrevented) {
        const bubbleChain = [];
        let curr = this;
        while (curr) {
          bubbleChain.push(curr);
          curr = curr.parentElement;
        }
        for (const node of bubbleChain) {
          evt.currentTarget = node;
          const nodeFns = node._listeners.get(evt.type) || [];
          for (const fn of nodeFns) {
            fn(evt);
            if (evt._immediateStopped) break;
          }
          if (evt._stopped || !evt.bubbles) break;
        }
      }
      return !evt.defaultPrevented;
    }
    click(opts = {}) {
      // Browser element.click() dispatches a click with isTrusted = false unless caller explicitly sets opts.isTrusted = true
      const evt = new MockEvent('click', {
        bubbles: true,
        cancelable: true,
        isTrusted: opts.isTrusted === true,
        target: this
      });
      this.dispatchEvent(evt);
      if (!evt.defaultPrevented) {
        this._hostClicks++;
        const form = this.closest('form');
        if (form && this.type === 'submit') {
          const submitEvt = new MockEvent('submit', {
            bubbles: true,
            cancelable: true,
            isTrusted: evt.isTrusted,
            target: form
          });
          form.dispatchEvent(submitEvt);
          if (!submitEvt.defaultPrevented) {
            form._hostSubmits++;
          }
        }
      }
      return evt;
    }
  }

  const html = new MockElement('html');
  const body = new MockElement('body');
  html.appendChild(body);

  const doc = {
    documentElement: html,
    body,
    activeElement: null,
    createElement(tag) { return new MockElement(tag); },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    querySelectorAll(selector) { return html.querySelectorAll(selector); },
    querySelector(selector) { return html.querySelector(selector); },
    getElementById(id) { return html.querySelector(`#${id}`); },
    contains(node) { return html.contains(node); },
    getSelection() {
      return { removeAllRanges() {}, addRange() {} };
    },
    createRange() {
      return { selectNodeContents() {} };
    },
    execCommand() { return false; }
  };

  const windowObj = {
    location: { hostname, pathname: '/c/test-session' },
    HTMLTextAreaElement: { prototype: {} },
    HTMLInputElement: { prototype: {} },
    getSelection: doc.getSelection,
    getComputedStyle() { return { display: 'block', visibility: 'visible', opacity: '1' }; }
  };
  windowObj.window = windowObj;

  const sentMessages = [];
  const defaultAnalyze = (promptText) => {
    const regexMatches = runRegexChecks(promptText);
    const llmResult = { sensitive: false, category: null, confidence: 0, skipped: true };
    const riskAnalysis = calculateRiskScore({ regexMatches, llmResult, userRole: 'engineering', destinationDomain: hostname });
    const policyResult = evaluatePolicy({
      promptText, regexMatches, llmResult, riskAnalysis, customPolicyConfig: { blockThreshold: 75, redactThreshold: 45 }
    });
    const explanation = generateExplanation(policyResult);
    return {
      success: true,
      data: {
        action: policyResult.action,
        riskScore: policyResult.riskScore,
        explanation,
        reasons: policyResult.reasons || [],
        regexMatches,
        llmResult,
        redactedText: policyResult.redactedText
      }
    };
  };

  const sandbox = {
    window: windowObj,
    document: doc,
    console: { log() {}, info() {}, warn() {}, error() {} },
    setTimeout,
    clearTimeout,
    setInterval: () => 1,
    clearInterval: () => {},
    Event: MockEvent,
    InputEvent: MockEvent,
    KeyboardEvent: MockEvent,
    DragEvent: MockEvent,
    ClipboardEvent: MockEvent,
    FileReader: class {
      readAsDataURL() { if (this.onload) { this.result = 'data:text/plain;base64,QQ=='; this.onload(); } }
    },
    DataTransfer: class {
      constructor() {
        const list = [];
        this.files = list;
        this.items = { add(f) { list.push(f); } };
      }
    },
    chrome: {
      runtime: {
        id: 'test-ext-id',
        lastError: null,
        sendMessage(msg, cb) {
          sentMessages.push(msg);
          if (msg.type === 'ANALYZE_PROMPT') {
            const resp = analyzeHandler ? analyzeHandler(msg.payload.promptText, msg) : defaultAnalyze(msg.payload.promptText);
            setImmediate(() => cb(resp));
          } else if (msg.type === 'ANALYZE_BATCH_FILES') {
            setImmediate(() => cb({
              success: true,
              data: { action: 'allow', riskScore: 0, fileResults: [], reasons: [], explanation: 'Safe' }
            }));
          } else {
            setImmediate(() => cb({ success: true, data: {} }));
          }
        }
      }
    },
    generateSyntheticReplacement,
    runRegexChecks,
    calculateRiskScore,
    evaluatePolicy,
    generateExplanation,
    cleanupHostSiteLegacyStorage: async () => {},
    extractTextFromFile: async (f) => ({ fileName: f.name, text: 'safe', unscannable: false })
  };

  const code = fs.readFileSync(path.join(__dirname, '..', 'content.js'), 'utf8');
  vm.runInNewContext(code, sandbox, { filename: 'content.js' });

  const userClick = (el) => {
    const downEvt = new MockEvent('pointerdown', { bubbles: true, cancelable: true, isTrusted: true, target: el });
    el.dispatchEvent(downEvt);
    if (downEvt.defaultPrevented) {
      // Host listener prevented pointerdown, browser still clicks unless prevented in JS handler? Actually click always fires in real browser after pointerdown.
    }
    return el.click({ isTrusted: true });
  };

  const userKeyDown = (el, key = 'Enter', shiftKey = false) => {
    const evt = new MockEvent('keydown', { key, shiftKey, bubbles: true, cancelable: true, isTrusted: true, target: el });
    el.dispatchEvent(evt);
    return evt;
  };

  const flush = (ms = 220) => new Promise(resolve => setTimeout(resolve, ms));

  return {
    MockElement,
    MockEvent,
    doc,
    sandbox,
    sentMessages,
    userClick,
    userKeyDown,
    flush
  };
}

async function testEditSaveInspectsEditBoxNotBottomComposer() {
  const h = createDomHarness('chatgpt.com');
  const { MockElement, doc, userClick, sentMessages, flush } = h;

  const main = new MockElement('main');
  const userTurn = new MockElement('div', { 'data-message-author-role': 'user' });
  const editTextarea = new MockElement('textarea', {}, 'sk-proj-secret1234567890abcdef1234567890');
  const cancelBtn = new MockElement('button', { type: 'button' }, 'Cancel');
  const saveSubmitBtn = new MockElement('button', { type: 'button' }, 'Save & Submit');
  userTurn.appendChild(editTextarea);
  userTurn.appendChild(cancelBtn);
  userTurn.appendChild(saveSubmitBtn);

  const composerForm = new MockElement('form');
  const bottomComposer = new MockElement('textarea', { id: 'prompt-textarea' }, 'Completely harmless composer text');
  const bottomSendBtn = new MockElement('button', { 'data-testid': 'send-button', type: 'submit' }, 'Send');
  composerForm.appendChild(bottomComposer);
  composerForm.appendChild(bottomSendBtn);

  main.appendChild(userTurn);
  main.appendChild(composerForm);
  doc.body.appendChild(main);

  // Simulate focus lost to Save & Submit button when clicking it
  doc.activeElement = saveSubmitBtn;
  const clickEvt = userClick(saveSubmitBtn);
  assert.strictEqual(clickEvt.defaultPrevented, true, 'Save & Submit with secret in edit box MUST be prevented');
  await flush(60);

  const promptCalls = sentMessages.filter(m => m.type === 'ANALYZE_PROMPT');
  assert.strictEqual(promptCalls.length, 1, 'Expected 1 ANALYZE_PROMPT call');
  assert.ok(promptCalls[0].payload.promptText.includes('sk-proj-secret'), 'Must inspect edit box text, not bottom composer');
  assert.ok(doc.getElementById('ai-gov-modal-root'), 'Governance modal must open for blocked edit secret');
  assert.strictEqual(saveSubmitBtn._hostClicks, 0, 'Save & Submit must not proceed while blocked');
  assert.strictEqual(bottomSendBtn._hostClicks, 0, 'Bottom Send button must never be clicked');

  // Click Replace with Synthetic Dummy & Resend -> updates inline edit box, NOT bottom composer, and clicks Save & Submit!
  const synthBtn = doc.getElementById('ai-gov-btn-synthetic');
  assert.ok(synthBtn, 'Synthetic replacement button must be present');
  userClick(synthBtn);
  await flush(250);

  assert.strictEqual(bottomComposer.value, 'Completely harmless composer text', 'Bottom composer must remain untouched');
  assert.ok(!editTextarea.value.includes('sk-proj-secret'), 'Edit box must contain replaced non-secret value');
  assert.strictEqual(saveSubmitBtn._hostClicks, 1, 'Approved dispatch must click Save & Submit button');
  assert.strictEqual(bottomSendBtn._hostClicks, 0, 'Bottom Send button must stay unclicked');
  console.log('  ✓ Edit Save & Submit inspected edit box (not bottom composer) and re-submitted edit box cleanly.');
}

async function testEditUpdateAndSendLabelsAndUnrelatedSave() {
  const h = createDomHarness('chatgpt.com');
  const { MockElement, doc, userClick, sentMessages, flush } = h;

  const main = new MockElement('main');
  const bottomForm = new MockElement('form');
  const bottomBox = new MockElement('textarea', { id: 'prompt-textarea' }, 'sk-proj-bottomsecret1234567890abcdef');
  bottomForm.appendChild(bottomBox);

  // Edit box 1 with "Update"
  const turn1 = new MockElement('article', { 'data-testid': 'conversation-turn-1' });
  const editBox1 = new MockElement('textarea', {}, 'sk-proj-editupdate1234567890abcdef12');
  const updateBtn = new MockElement('button', { type: 'button' }, 'Update');
  const cancelBtn1 = new MockElement('button', { type: 'button' }, 'Cancel');
  turn1.appendChild(editBox1);
  turn1.appendChild(cancelBtn1);
  turn1.appendChild(updateBtn);

  // Edit box 2 with "Send" inside turn edit
  const turn2 = new MockElement('div', { 'data-message-author-role': 'user' });
  const editBox2 = new MockElement('textarea', {}, 'Safe updated question');
  const editSendBtn = new MockElement('button', { type: 'button' }, 'Send');
  turn2.appendChild(editBox2);
  turn2.appendChild(editSendBtn);

  // Unrelated Save / Update / Retry controls
  const settingsDialog = new MockElement('div', { role: 'dialog' });
  const settingsInput = new MockElement('textarea', {}, 'sk-proj-dialogsecret1234567890abcdef');
  const dialogSaveBtn = new MockElement('button', { type: 'button' }, 'Save');
  settingsDialog.appendChild(settingsInput);
  settingsDialog.appendChild(dialogSaveBtn);

  const settingsPanel = new MockElement('form', { class: 'settings-panel' });
  const panelInput = new MockElement('input', { type: 'text' }, 'custom');
  const panelSaveBtn = new MockElement('button', { type: 'submit' }, 'Save');
  settingsPanel.appendChild(panelInput);
  settingsPanel.appendChild(panelSaveBtn);

  const standaloneUpdateBtn = new MockElement('button', { type: 'button' }, 'Update');

  main.appendChild(turn1);
  main.appendChild(turn2);
  main.appendChild(bottomForm);
  doc.body.appendChild(main);
  doc.body.appendChild(settingsDialog);
  doc.body.appendChild(settingsPanel);
  doc.body.appendChild(standaloneUpdateBtn);

  // 1. Inline edit "Update" blocks flagged secret in editBox1
  const updateEvt = userClick(updateBtn);
  assert.strictEqual(updateEvt.defaultPrevented, true, 'Inline edit Update button must be intercepted');
  await flush(40);
  assert.ok(doc.getElementById('ai-gov-modal-root'), 'Inline edit Update with secret must open modal');
  doc.getElementById('ai-gov-btn-close').click({ isTrusted: true });

  // 2. Inline edit "Send" inspects editBox2 ("Safe updated question"), NOT bottomBox secret!
  const sentBefore = sentMessages.filter(m => m.type === 'ANALYZE_PROMPT').length;
  const editSendEvt = userClick(editSendBtn);
  assert.strictEqual(editSendEvt.defaultPrevented, true, 'Inline edit Send must inspect first');
  await flush(60);
  const sentAfter = sentMessages.filter(m => m.type === 'ANALYZE_PROMPT');
  assert.strictEqual(sentAfter.length, sentBefore + 1);
  assert.strictEqual(sentAfter[sentAfter.length - 1].payload.promptText, 'Safe updated question');
  assert.strictEqual(editSendBtn._hostClicks, 1, 'Clean inline edit Send must proceed after check');

  // 3. Unrelated Save / Update buttons MUST NOT be blocked
  const dlgEvt = userClick(dialogSaveBtn);
  assert.strictEqual(dlgEvt.defaultPrevented, false, 'Dialog Save button must NOT be blocked');
  assert.strictEqual(dialogSaveBtn._hostClicks, 1);

  const panelEvt = userClick(panelSaveBtn);
  assert.strictEqual(panelEvt.defaultPrevented, false, 'Settings panel Save submit button must NOT be blocked');
  assert.strictEqual(panelSaveBtn._hostClicks, 1);

  const updStandaloneEvt = userClick(standaloneUpdateBtn);
  assert.strictEqual(updStandaloneEvt.defaultPrevented, false, 'Standalone page Update button must NOT be blocked');
  assert.strictEqual(standaloneUpdateBtn._hostClicks, 1);

  console.log('  ✓ Edit Update/Send handled properly while unrelated Save/Update buttons pass unchecked.');
}

async function testRegenerateAcrossSitesAndDialogExclusion() {
  // 1. ChatGPT: Regenerate blocked on flagged user prompt; allowed on clean user prompt; error dialog Retry untouched
  {
    const h = createDomHarness('chatgpt.com');
    const { MockElement, doc, userClick, flush } = h;
    const u1 = new MockElement('div', { 'data-message-author-role': 'user' }, 'My OpenAI key is sk-proj-abcd1234567890abcdef123456');
    const a1 = new MockElement('div', { 'data-message-author-role': 'assistant' }, 'I cannot verify keys.');
    const regen1 = new MockElement('button', { 'aria-label': 'Regenerate', type: 'button' }, 'Regenerate');
    a1.appendChild(regen1);

    const u2 = new MockElement('div', { 'data-message-author-role': 'user' }, 'Explain Dijkstra shortest path');
    const a2 = new MockElement('div', { 'data-message-author-role': 'assistant' }, 'Dijkstra uses a priority queue.');
    const regen2 = new MockElement('button', { 'aria-label': 'Regenerate', type: 'button' }, 'Regenerate');
    a2.appendChild(regen2);

    const errDialog = new MockElement('div', { role: 'dialog' }, 'Network connection lost');
    const errRetry = new MockElement('button', { type: 'button' }, 'Retry');
    errDialog.appendChild(errRetry);

    const errBanner = new MockElement('div', { class: 'error-banner' }, 'Failed to load sidebar');
    const pageTryAgain = new MockElement('button', { type: 'button' }, 'Try again');
    errBanner.appendChild(pageTryAgain);

    doc.body.appendChild(u1);
    doc.body.appendChild(a1);
    doc.body.appendChild(u2);
    doc.body.appendChild(a2);
    doc.body.appendChild(errDialog);
    doc.body.appendChild(errBanner);

    const r1Evt = userClick(regen1);
    assert.strictEqual(r1Evt.defaultPrevented, true, 'ChatGPT Regenerate on flagged turn must be stopped');
    await flush(60);
    assert.ok(doc.getElementById('ai-gov-modal-root'), 'Flagged ChatGPT Regenerate must show block modal');
    assert.strictEqual(regen1._hostClicks, 0, 'Flagged ChatGPT Regenerate must NOT execute click');
    doc.getElementById('ai-gov-btn-close').click({ isTrusted: true });

    userClick(regen2);
    await flush(60);
    assert.strictEqual(regen2._hostClicks, 1, 'Clean ChatGPT Regenerate must proceed');

    const dlgRetryEvt = userClick(errRetry);
    assert.strictEqual(dlgRetryEvt.defaultPrevented, false, 'Error dialog Retry button must NOT be blocked');
    assert.strictEqual(errRetry._hostClicks, 1);

    const bannerTryEvt = userClick(pageTryAgain);
    assert.strictEqual(bannerTryEvt.defaultPrevented, false, 'Error banner Try again button must NOT be blocked');
    assert.strictEqual(pageTryAgain._hostClicks, 1);
  }

  // 2. Claude: Retry inside [data-testid="assistant-message"]
  {
    const h = createDomHarness('claude.ai');
    const { MockElement, doc, userClick, flush } = h;
    const cu = new MockElement('div', { 'data-testid': 'user-message' }, 'postgres://admin:RealSecret99@prod.db.internal:5432/app');
    const ca = new MockElement('div', { 'data-testid': 'assistant-message' }, 'Sure, let us inspect your schema.');
    const retryBtn = new MockElement('button', { type: 'button' }, 'Retry');
    ca.appendChild(retryBtn);
    doc.body.appendChild(cu);
    doc.body.appendChild(ca);

    const evt = userClick(retryBtn);
    assert.strictEqual(evt.defaultPrevented, true, 'Claude turn Retry must be intercepted');
    await flush(60);
    assert.ok(doc.getElementById('ai-gov-modal-root'), 'Flagged Claude Retry must block');
    assert.strictEqual(retryBtn._hostClicks, 0);
  }

  // 3. Gemini: Try again inside .conversation-container / model-response
  {
    const h = createDomHarness('gemini.google.com');
    const { MockElement, doc, userClick, flush } = h;
    const conv = new MockElement('div', { class: 'conversation-container' });
    const gq = new MockElement('user-query', {}, 'AWS key AKIAIOSFODNN7REALKEY');
    const gr = new MockElement('model-response', {}, 'Here is your AWS summary.');
    const tryAgainBtn = new MockElement('button', { type: 'button' }, 'Try again');
    gr.appendChild(tryAgainBtn);
    conv.appendChild(gq);
    conv.appendChild(gr);
    doc.body.appendChild(conv);

    const evt = userClick(tryAgainBtn);
    assert.strictEqual(evt.defaultPrevented, true, 'Gemini turn Try again must be intercepted');
    await flush(60);
    assert.ok(doc.getElementById('ai-gov-modal-root'), 'Flagged Gemini Try again must block');
    assert.strictEqual(tryAgainBtn._hostClicks, 0);
  }

  console.log('  ✓ Regenerate / Retry / Try again verified on ChatGPT, Claude, Gemini turn DOMs while excluding dialogs/error banners.');
}

async function testRegenerateAttachmentsAndSourceRecheck() {
  // 1. Clean text + unreadable attachment -> MUST warn and ask for confirmation (never treat as clean)
  {
    const h = createDomHarness('chatgpt.com');
    const { MockElement, doc, userClick, flush } = h;
    const userTurn = new MockElement('div', { 'data-message-author-role': 'user' }, 'Summarize this confidential file');
    const attachChip = new MockElement('div', { 'data-testid': 'file-attachment' }, 'payroll_2025.pdf');
    userTurn.appendChild(attachChip);
    const asstTurn = new MockElement('div', { 'data-message-author-role': 'assistant' }, 'Summary ready.');
    const regenBtn = new MockElement('button', { 'aria-label': 'Regenerate', type: 'button' }, 'Regenerate');
    asstTurn.appendChild(regenBtn);
    doc.body.appendChild(userTurn);
    doc.body.appendChild(asstTurn);

    userClick(regenBtn);
    await flush(60);

    const modal = doc.getElementById('ai-gov-modal-root');
    const confirmBtn = doc.getElementById('ai-gov-btn-confirm');
    assert.ok(modal, 'Unreadable attachment on earlier turn MUST show warning modal');
    assert.ok(confirmBtn, 'Warning modal MUST ask user for confirmation');
    assert.strictEqual(regenBtn._hostClicks, 0, 'Must NOT proceed without user confirmation');

    // Confirm -> rechecks text unchanged -> dispatches Regenerate click
    userClick(confirmBtn);
    await flush(40);
    assert.strictEqual(regenBtn._hostClicks, 1, 'After confirmation with unchanged text, Regenerate proceeds');
  }

  // 2. Source text changes AFTER inspection/confirmation before approval click -> stale approval MUST be rejected!
  {
    const h = createDomHarness('chatgpt.com');
    const { MockElement, doc, userClick, flush } = h;
    const userTurn = new MockElement('div', { 'data-message-author-role': 'user' }, 'Clean text with attachment');
    const attachChip = new MockElement('div', { class: 'file-attachment' }, 'report.docx');
    userTurn.appendChild(attachChip);
    const asstTurn = new MockElement('div', { 'data-message-author-role': 'assistant' }, 'Done.');
    const regenBtn = new MockElement('button', { type: 'button' }, 'Regenerate');
    asstTurn.appendChild(regenBtn);
    doc.body.appendChild(userTurn);
    doc.body.appendChild(asstTurn);

    userClick(regenBtn);
    await flush(60);
    const confirmBtn = doc.getElementById('ai-gov-btn-confirm');
    assert.ok(confirmBtn);

    // Mutate source turn text BEFORE clicking Confirm
    userTurn._text = 'Secret token sk-proj-mutated1234567890abcdef12345';
    userClick(confirmBtn);
    await flush(60);

    assert.strictEqual(regenBtn._hostClicks, 0, 'Mutated source text MUST abort stale approval and re-inspect!');
    assert.ok(doc.getElementById('ai-gov-modal-root'), 'Mutated secret text must trigger block modal upon recheck');
  }

  console.log('  ✓ Regenerate unreadable-attachment confirmation and source-text change recheck passed.');
}

async function testNo1200msBypassAndTrustedEventsAlwaysInspected() {
  const h = createDomHarness('chatgpt.com');
  const { MockElement, MockEvent, doc, sandbox, userClick, userKeyDown, flush } = h;

  const form = new MockElement('form');
  const composer = new MockElement('textarea', { id: 'prompt-textarea' }, 'Hello world');
  const sendBtn = new MockElement('button', { 'data-testid': 'send-button', type: 'submit' }, 'Send');
  form.appendChild(composer);
  form.appendChild(sendBtn);
  doc.body.appendChild(form);

  // 1. Clean prompt -> approved -> scripted click passes
  userClick(sendBtn);
  await flush(50);
  assert.strictEqual(sendBtn._hostClicks, 1, 'Prompt 1 should dispatch once cleanly');

  // 2. Immediately within ~50ms (far inside old 1200ms bypass window), race a sensitive prompt via user click, user Enter, AND scripted click!
  composer.value = 'Leak secret sk-proj-secondsend1234567890abcdef12';

  const secondUserClick = userClick(sendBtn);
  assert.strictEqual(secondUserClick.defaultPrevented, true, 'Real user click 50ms later MUST be inspected');
  await flush(50);
  assert.ok(doc.getElementById('ai-gov-modal-root'), 'Second prompt MUST be blocked by modal');
  assert.strictEqual(sendBtn._hostClicks, 1, 'Second prompt MUST NOT click through');
  doc.getElementById('ai-gov-btn-close').click({ isTrusted: true });

  const secondUserEnter = userKeyDown(composer, 'Enter', false);
  assert.strictEqual(secondUserEnter.defaultPrevented, true, 'Real user Enter keypress MUST always be inspected');
  await flush(50);
  assert.strictEqual(sendBtn._hostClicks, 1, 'Enter keypress with secret MUST NOT bypass');
  doc.getElementById('ai-gov-btn-close').click({ isTrusted: true });

  // Even a rogue scripted click (isTrusted === false) cannot slip through once the single approval was consumed
  const rogueScriptedClick = sendBtn.click({ isTrusted: false });
  assert.strictEqual(rogueScriptedClick.defaultPrevented, true, 'Unarmed scripted click MUST be inspected');
  await flush(50);
  assert.strictEqual(sendBtn._hostClicks, 1, 'No second send can reuse consumed token');
  doc.getElementById('ai-gov-btn-close').click({ isTrusted: true });

  // Verify even if user clicks right during synchronous/pending inspection window (isTrusted === true), real clicks never bypass
  const composer2 = composer;
  composer2.value = 'Clean A';
  userClick(sendBtn);
  // Real user click while awaiting async callback: must still be intercepted!
  composer2.value = 'sk-proj-raced1234567890abcdef1234567890';
  const racedEvt = new MockEvent('click', { bubbles: true, cancelable: true, isTrusted: true, target: sendBtn });
  sendBtn.dispatchEvent(racedEvt);
  assert.strictEqual(racedEvt.defaultPrevented, true, 'isTrusted user click is never bypassed');
  await flush(60);

  // Clean file attach followed immediately by trusted second user file attach -> second attach MUST be inspected!
  const fileInput = new MockElement('input', { type: 'file' });
  const safeFile = { name: 'safe.txt', size: 10, type: 'text/plain' };
  const secretFile = { name: 'secret.txt', size: 22, type: 'text/plain' };
  fileInput.files = [safeFile];
  doc.body.appendChild(fileInput);

  let analyzeFileCount = 0;
  const origSend = sandbox.chrome.runtime.sendMessage;
  sandbox.chrome.runtime.sendMessage = (msg, cb) => {
    if (msg.type === 'ANALYZE_BATCH_FILES') analyzeFileCount++;
    return origSend(msg, cb);
  };

  fileInput.dispatchEvent(new MockEvent('change', { bubbles: true, cancelable: true, isTrusted: true, target: fileInput }));
  await flush(60);
  assert.strictEqual(analyzeFileCount, 1, 'First file upload inspected once');

  // Immediate real user file change right after dispatchOriginalFileAttach finishes
  fileInput.files = [secretFile];
  const secondChange = new MockEvent('change', { bubbles: true, cancelable: true, isTrusted: true, target: fileInput });
  fileInput.dispatchEvent(secondChange);
  assert.strictEqual(secondChange.defaultPrevented, true, 'Immediate second user file attach MUST be intercepted');
  await flush(60);
  assert.strictEqual(analyzeFileCount, 2, 'Second file upload MUST be inspected instead of bypassed');

  console.log('  ✓ One-time approval strictly enforces event.isTrusted === false with zero 1200ms bypass window.');
}

async function testErrorsStopSubmissionAndWarn() {
  // 1. Inspection backend failure (!response.success) MUST stop submission and show warning
  {
    const h = createDomHarness('chatgpt.com', () => ({ success: false, error: 'Engine crashed deliberately' }));
    const { MockElement, doc, userClick, flush } = h;
    const form = new MockElement('form');
    const composer = new MockElement('textarea', { id: 'prompt-textarea' }, 'Normal looking prompt');
    const sendBtn = new MockElement('button', { 'data-testid': 'send-button', type: 'submit' }, 'Send');
    form.appendChild(composer);
    form.appendChild(sendBtn);
    doc.body.appendChild(form);

    userClick(sendBtn);
    await flush(60);

    assert.strictEqual(sendBtn._hostClicks, 0, 'Inspection error MUST stop submission (never fail open!)');
    const modal = doc.getElementById('ai-gov-modal-root');
    assert.ok(modal, 'Inspection error MUST show warning modal');
    assert.ok(modal.innerHTML.includes('Engine crashed deliberately') || modal.innerHTML.includes('error'), 'Warning text must be rendered');
  }

  // 2. Prompt extraction throwing an error MUST stop submission and show warning
  {
    const h = createDomHarness('chatgpt.com');
    const { MockElement, doc, userClick, flush } = h;
    const form = new MockElement('form');
    const composer = new MockElement('textarea', { id: 'prompt-textarea' }, 'abc');
    Object.defineProperty(composer, 'value', {
      get() { throw new Error('DOM read failed'); }
    });
    const sendBtn = new MockElement('button', { 'data-testid': 'send-button', type: 'submit' }, 'Send');
    form.appendChild(composer);
    form.appendChild(sendBtn);
    doc.body.appendChild(form);

    const evt = userClick(sendBtn);
    assert.strictEqual(evt.defaultPrevented, true, 'Extraction throw MUST prevent click submission');
    await flush(40);
    assert.strictEqual(sendBtn._hostClicks, 0, 'Extraction throw MUST stop send');
    assert.ok(doc.getElementById('ai-gov-modal-root'), 'Extraction throw MUST show warning modal');
  }

  // 3. Batch file extractTextFromFile throwing MUST stop upload and show warning
  {
    const h = createDomHarness('chatgpt.com');
    const { MockElement, MockEvent, doc, sandbox, flush } = h;
    sandbox.extractTextFromFile = async () => {
      throw new Error('Corrupted ZIP extraction failure');
    };
    const fileInput = new MockElement('input', { type: 'file' });
    fileInput.files = [{ name: 'bad.docx', size: 120, type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' }];
    doc.body.appendChild(fileInput);

    const changeEvt = new MockEvent('change', { bubbles: true, cancelable: true, isTrusted: true, target: fileInput });
    fileInput.dispatchEvent(changeEvt);
    assert.strictEqual(changeEvt.defaultPrevented, true, 'File change must be intercepted');
    await flush(60);

    const modal = doc.getElementById('ai-gov-modal-root');
    assert.ok(modal, 'File extraction throw MUST show fail-closed warning modal');
    assert.ok(modal.innerHTML.includes('Corrupted ZIP extraction failure'), 'Modal must include extraction error detail');
  }

  console.log('  ✓ Extraction and inspection errors fail closed, stop submission, and display warnings.');
}

async function runInterceptionBypassTests() {
  console.log('\n--- Running Interception Bypass & Fail-Closed Security Tests ---');
  await testEditSaveInspectsEditBoxNotBottomComposer();
  await testEditUpdateAndSendLabelsAndUnrelatedSave();
  await testRegenerateAcrossSitesAndDialogExclusion();
  await testRegenerateAttachmentsAndSourceRecheck();
  await testNo1200msBypassAndTrustedEventsAlwaysInspected();
  await testErrorsStopSubmissionAndWarn();
  console.log('--- All Interception Bypass Tests Passed! ---\n');
}

if (require.main === module) {
  runInterceptionBypassTests().catch(err => {
    console.error(err);
    process.exit(1);
  });
}

module.exports = { runInterceptionBypassTests };

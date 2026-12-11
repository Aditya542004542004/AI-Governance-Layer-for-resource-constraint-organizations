const assert = require('assert');
const {
  validateGovernanceResponse,
  redactTextWithMatches,
  isVerifiedRedactedImage,
  clearFileInputSelection
} = require('../lib/security-guard.js');
const { runLocalGovernanceFallback } = require('../lib/local-fallback.js');
const { runRegexChecks } = require('../detectors/regex.js');
const { calculateRiskScore } = require('../engine/risk-score.js');
const { evaluatePolicy } = require('../engine/policy.js');
const { generateExplanation } = require('../engine/explain.js');
const { runLLMCheck, promptWithTimeout } = require('../detectors/llm.js');
const { getExtensionSettings, handleAnalyzePrompt } = require('../background.js');

function getFallbackDependencies(overrides = {}) {
  return {
    runRegexChecks,
    calculateRiskScore,
    evaluatePolicy,
    generateExplanation,
    logAuditRecord: async () => 1,
    logConversationTurn: async () => 1,
    ...require('../lib/security-guard.js'),
    ...overrides
  };
}

async function testSecurityRepairRegressions() {
  console.log('\n--- Running Security Repair Regression Tests ---');

  const validDecision = action => ({
    success: true,
    data: {
      action,
      riskScore: action === 'block' ? 95 : action === 'redact' ? 50 : 0,
      explanation: 'Test decision',
      reasons: [],
      auditLogged: true,
      regexMatches: [],
      llmResult: { sensitive: false, category: null, confidence: 0, skipped: true }
    }
  });
  for (const action of ['allow', 'redact', 'block']) {
    const response = validDecision(action);
    if (action === 'redact') {
      response.data.regexMatches = [{ category: 'email', match: 'person@example.test' }];
      response.data.redactedText = '[REDACTED_EMAIL]';
    }
    assert.strictEqual(validateGovernanceResponse(response, { kind: 'prompt', originalText: 'person@example.test' }), true);
  }
  assert.strictEqual(validateGovernanceResponse({
    success: true,
    data: { ...validDecision('allow').data, action: 'submit-anyway' }
  }, { kind: 'prompt' }), false, 'Unknown governance actions must be rejected.');
  assert.strictEqual(validateGovernanceResponse({
    success: true,
    data: { ...validDecision('allow').data, riskScore: 101 }
  }, { kind: 'prompt' }), false, 'Out-of-range risk scores must be rejected.');
  assert.strictEqual(validateGovernanceResponse({
    success: true,
    data: { ...validDecision('allow').data, llmResult: { failed: true } }
  }, { kind: 'prompt' }), false, 'A failed or malformed analysis cannot authorize prompt submission.');
  const authorizedTimeout = validDecision('allow');
  authorizedTimeout.data.llmResult.timedOut = true;
  authorizedTimeout.data.timeoutDegraded = true;
  authorizedTimeout.data.degradedMode = 'regex-only-timeout';
  authorizedTimeout.data.auditFlag = 'TIMEOUT_DEGRADED';
  assert.strictEqual(validateGovernanceResponse(authorizedTimeout, { kind: 'prompt' }), true);
  authorizedTimeout.data.auditFlag = null;
  assert.strictEqual(validateGovernanceResponse(authorizedTimeout, { kind: 'prompt' }), false,
    'Timeout-based allow requires an explicit authorized degraded decision.');

  const emailMatch = [{ category: 'email', match: 'person@example.test' }];
  assert.strictEqual(redactTextWithMatches('Contact person@example.test', emailMatch), 'Contact [REDACTED_EMAIL]');
  assert.strictEqual(redactTextWithMatches('No matching value here', emailMatch), null,
    'A document must not be submitted as sanitized if the match was not removed.');
  assert.strictEqual(isVerifiedRedactedImage({ name: 'photo.png', size: 12 }, {
    name: 'redacted_photo.png', size: 10, redactedBoxesCount: 1
  }), true);
  assert.strictEqual(isVerifiedRedactedImage({ name: 'photo.png', size: 12 }, {
    name: 'redacted_photo.png', size: 10, redactedBoxesCount: 0
  }), false, 'Image output without an applied redaction box must not be trusted.');
  assert.strictEqual(isVerifiedRedactedImage({ name: 'photo.png', size: 12 }, {
    name: 'photo.png', size: 12
  }), false);
  assert.strictEqual(isVerifiedRedactedImage({ name: 'photo.png', size: 12 }, {
    name: 'redacted_photo.png', size: 0
  }), false);
  const fileInput = {
    tagName: 'INPUT',
    type: 'file',
    files: [{ name: 'original.txt' }],
    set value(value) {
      if (value === '') this.files = [];
    }
  };
  assert.strictEqual(clearFileInputSelection(fileInput), true);
  assert.strictEqual(fileInput.files.length, 0, 'Original selections must be removed before file analysis.');
  assert.strictEqual(clearFileInputSelection({
    tagName: 'INPUT',
    type: 'file',
    get files() { throw new Error('inaccessible'); },
    set value(_) {}
  }), false, 'Failure to clear the original selection must block sending.');

  const scannedTexts = [];
  const environment = getFallbackDependencies({
    runRegexChecks(text) {
      scannedTexts.push(text);
      return runRegexChecks(text);
    }
  });
  const promptFallback = await runLocalGovernanceFallback({
    type: 'ANALYZE_PROMPT',
    payload: { promptText: 'A clean question', destinationDomain: 'chatgpt.com' }
  }, environment);
  assert.strictEqual(validateGovernanceResponse(promptFallback, { kind: 'prompt', originalText: 'A clean question' }), true,
    'Authorized Regex fallback must return a valid prompt decision.');
  assert.strictEqual(promptFallback.data.llmResult.degradedMode, 'regex-only-background-unavailable');
  const failedAuditFallback = await runLocalGovernanceFallback({
    type: 'ANALYZE_PROMPT',
    payload: { promptText: 'A clean question' }
  }, { ...environment, logAuditRecord: async () => null });
  assert.strictEqual(failedAuditFallback.success, false,
    'Local fallback cannot authorize a prompt when audit persistence fails.');

  const multiFileFallback = await runLocalGovernanceFallback({
    type: 'ANALYZE_BATCH_FILES',
    payload: {
      destinationDomain: 'chatgpt.com',
      files: [
        { extractedData: { fileName: 'one.txt', text: 'first file content' } },
        { extractedData: { fileName: 'two.csv', text: 'second file content' } }
      ]
    }
  }, environment);
  assert.deepStrictEqual(scannedTexts.slice(-2), ['first file content', 'second file content'],
    'Fallback must inspect every file in a batch.');
  assert.deepStrictEqual(multiFileFallback.data.fileResults.map(file => file.fileName), ['one.txt', 'two.csv']);
  assert.strictEqual(validateGovernanceResponse(multiFileFallback, {
    kind: 'batch',
    expectedFileCount: 2,
    expectedFileNames: ['one.txt', 'two.csv']
  }), true);
  const timeoutBatch = {
    success: true,
    data: {
      action: 'allow',
      riskScore: 0,
      explanation: 'Regex-only timeout fallback',
      reasons: [],
      auditLogged: true,
      fileResults: [{
        action: 'allow',
        riskScore: 0,
        explanation: 'Regex-only timeout fallback',
        reasons: [],
        auditLogged: true,
        regexMatches: [],
        chunkLLMResults: [{ timedOut: true }],
        timeoutDegraded: true,
        auditFlag: 'TIMEOUT_DEGRADED',
        degradedMode: 'regex-only-timeout',
        fileName: 'timeout.txt'
      }]
    }
  };
  assert.strictEqual(validateGovernanceResponse(timeoutBatch, {
    kind: 'batch', expectedFileCount: 1
  }), true);
  timeoutBatch.data.fileResults[0].auditFlag = null;
  assert.strictEqual(validateGovernanceResponse(timeoutBatch, {
    kind: 'batch', expectedFileCount: 1
  }), false, 'File timeout allow also requires explicit degraded-mode metadata.');
  const unauditedDecision = validDecision('allow');
  unauditedDecision.data.auditLogged = false;
  assert.strictEqual(validateGovernanceResponse(unauditedDecision, { kind: 'prompt' }), false,
    'A decision without a persisted local audit record cannot authorize submission.');
  const visualImageDecision = {
    success: true,
    data: {
      ...validDecision('allow').data,
      isVisualImage: true,
      ocrResult: { text: '' }
    }
  };
  assert.strictEqual(validateGovernanceResponse(visualImageDecision, { kind: 'image' }), true);
  assert.strictEqual(validateGovernanceResponse({
    success: true,
    data: { ...visualImageDecision.data, ocrResult: undefined }
  }, { kind: 'image' }), false, 'An image must not be allowed without a completed OCR result.');
  const imageFallbackEnvironment = {
    ...environment,
    extractTextFromImage: async imageData => imageData.__mockOcrResult,
    calculateRedactionBoxes: () => []
  };
  const visualFallback = await runLocalGovernanceFallback({
    type: 'ANALYZE_IMAGE_FILE',
    payload: {
      imageData: { __mockOcrResult: { text: '', confidence: 0 } },
      fileName: 'visual.png',
      destinationDomain: 'chatgpt.com'
    }
  }, imageFallbackEnvironment);
  assert.strictEqual(validateGovernanceResponse(visualFallback, { kind: 'image' }), true,
    'A successfully OCR-verified visual-only image may use the authorized local fallback.');

  const unavailable = global.LanguageModel;
  const originalChrome = global.chrome;
  const originalDocument = global.document;
  const originalAuditLogger = global.logAuditRecord;
  try {
    global.LanguageModel = { availability: async () => 'unavailable' };
    const degraded = await runLLMCheck('ordinary content');
    assert.strictEqual(degraded.degradedMode, 'regex-only');
    assert.strictEqual(degraded.failed, undefined);

    global.LanguageModel = {
      availability: async () => 'readily',
      create: async options => {
        assert.deepStrictEqual(options.expectedInputs, [{ type: 'text', languages: ['en'] }]);
        assert.deepStrictEqual(options.expectedOutputs, [{ type: 'text', languages: ['en'] }]);
        assert.strictEqual(options.systemPrompt, undefined,
          'Modern Prompt API configuration should use the supported initialPrompts system role.');
        return {
          prompt: () => new Promise(() => {}),
          destroy: async () => {}
        };
      }
    };
    const originalSetTimeout = global.setTimeout;
    global.setTimeout = (callback, delay, ...args) =>
      originalSetTimeout(callback, delay === 7000 ? 5 : delay, ...args);
    try {
      const timedOut = await runLLMCheck('ordinary content');
      assert.strictEqual(timedOut.timedOut, true, 'Prompt API timeout must use the authorized degraded decision.');
      assert.strictEqual(timedOut.failed, false);
    } finally {
      global.setTimeout = originalSetTimeout;
    }

    global.chrome = {
      offscreen: {
        hasDocument: async () => true,
        createDocument: async () => {}
      },
      runtime: {
        sendMessage(message, callback) {
          assert.strictEqual(message.target, 'offscreen');
          assert.strictEqual(message.type, 'OFFSCREEN_RUN_LLM_CHECK');
          callback({ success: true, data: { sensitive: false, skipped: true, degradedMode: 'regex-only' } });
        }
      }
    };
    delete global.document;
    const routed = await runLLMCheck('document context required');
    assert.strictEqual(routed.degradedMode, 'regex-only',
      'Service-worker Prompt API requests must run through the extension document.');

    global.chrome.runtime.sendMessage = (message, callback) =>
      callback({ success: false, error: 'offscreen analysis crashed' });
    const offscreenFailure = await runLLMCheck('document context required');
    assert.strictEqual(offscreenFailure.failed, true,
      'An offscreen execution failure must not become an authorized Regex-only allow.');

    delete global.chrome;
    if (originalDocument === undefined) delete global.document;
    else global.document = originalDocument;
    if (originalAuditLogger === undefined) delete global.logAuditRecord;
    else global.logAuditRecord = originalAuditLogger;
    global.LanguageModel = {
      availability: async () => { throw new Error('availability failed'); }
    };
    const availabilityFailure = await runLLMCheck('ordinary content');
    assert.strictEqual(availabilityFailure.failed, true);
    assert.strictEqual(availabilityFailure.degradedMode, undefined,
      'Unexpected model API errors must not be mislabeled as authorized unavailability.');

    global.chrome = {
      storage: {
        local: {
          get(defaults, callback) {
            callback({ ...defaults, userRole: 'finance', blockThreshold: 65, enableMetadataSync: true });
          }
        }
      },
      runtime: { lastError: null }
    };
    const settings = await getExtensionSettings();
    assert.strictEqual(settings.userRole, 'finance');
    assert.strictEqual(settings.blockThreshold, 65);
    assert.strictEqual(settings.enableMetadataSync, false, 'Metadata Sync must remain unavailable.');

    global.chrome.storage.local.get = (defaults, callback) => {
      callback({ ...defaults, blockThreshold: 'invalid', redactThreshold: 100 });
    };
    const invalidSettings = await getExtensionSettings();
    assert.strictEqual(invalidSettings.blockThreshold, 75);
    assert.strictEqual(invalidSettings.redactThreshold, 75);

    const invalidThresholdPolicy = evaluatePolicy({
      regexMatches: [],
      riskAnalysis: { score: 50, breakdown: {} },
      customPolicyConfig: { blockThreshold: Number.NaN, redactThreshold: Number.NaN }
    });
    assert.strictEqual(invalidThresholdPolicy.action, 'redact',
      'Invalid policy thresholds must be normalized rather than allowing a fail-open comparison.');

    global.logAuditRecord = async () => null;
    global.chrome.storage.local.get = (defaults, callback) =>
      callback({ ...defaults, enableLLM: false });
    await assert.rejects(
      handleAnalyzePrompt({ promptText: 'A clean question', destinationDomain: 'chatgpt.com' }),
      /Local audit logging failed/,
      'Background analysis must fail closed if local audit persistence fails.'
    );
  } finally {
    if (unavailable === undefined) delete global.LanguageModel;
    else global.LanguageModel = unavailable;
    if (originalChrome === undefined) delete global.chrome;
    else global.chrome = originalChrome;
    if (originalDocument === undefined) delete global.document;
    else global.document = originalDocument;
  }
  await assert.rejects(
    promptWithTimeout(new Promise(() => {}), 5),
    /LLM_TIMEOUT/,
    'Prompt API timeout must be explicit.'
  );

  const failedFallback = await runLocalGovernanceFallback({
    type: 'ANALYZE_PROMPT',
    payload: { promptText: 'A clean question' }
  }, {});
  assert.strictEqual(failedFallback.success, false, 'Fallback dependency failure must not look like a security decision.');
  assert.strictEqual(validateGovernanceResponse(failedFallback, { kind: 'prompt' }), false);

  const failedSettingsFallback = await runLocalGovernanceFallback({
    type: 'ANALYZE_PROMPT',
    payload: { promptText: 'A clean question' }
  }, {
    ...getFallbackDependencies(),
    chrome: {
      storage: { local: { get: (defaults, callback) => callback(null) } },
      runtime: { lastError: { message: 'storage unavailable' } }
    }
  });
  assert.strictEqual(failedSettingsFallback.success, false,
    'Fallback must not hide a settings read failure behind success-shaped defaults.');

  console.log('  ✓ Governance response validation, local fallback, batch scans, redaction guards, and Prompt API degradation.');
}

module.exports = { testSecurityRepairRegressions };

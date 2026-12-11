async function loadFallbackSettings(environment) {
  const safeDefaults = {
    enableRegex: true,
    enableLLM: false,
    userRole: 'contractor',
    blockThreshold: 50,
    redactThreshold: 20,
    roleWeights: null,
    destinationTrust: null
  };
  const storage = environment.chrome && environment.chrome.storage && environment.chrome.storage.local;
  if (!storage || typeof storage.get !== 'function') return safeDefaults;

  return new Promise((resolve, reject) => {
    try {
      storage.get(safeDefaults, settings => {
        const lastError = environment.chrome.runtime && environment.chrome.runtime.lastError;
        if (lastError) {
          reject(new Error(lastError.message || String(lastError)));
          return;
        }
        if (!settings || typeof settings !== 'object') {
          reject(new Error('Stored settings could not be read for local security fallback.'));
          return;
        }
        resolve({
          ...safeDefaults,
          ...settings,
          enableMetadataSync: false,
          blockThreshold: Math.min(50, Number(settings.blockThreshold) || 50),
          redactThreshold: Math.min(20, Number(settings.redactThreshold) || 20)
        });
      });
    } catch (error) {
      reject(error);
    }
  });
}

function getFallbackDependencies(environment) {
  const required = [
    'runRegexChecks',
    'calculateRiskScore',
    'evaluatePolicy',
    'filterMatchesForSettings'
  ];
  for (const name of required) {
    if (typeof environment[name] !== 'function') {
      throw new Error(`Local security fallback unavailable: ${name} is missing.`);
    }
  }
  if (!(environment.FIXED_FLOOR_CATEGORIES instanceof Set)) {
    throw new Error('Local security fallback unavailable: fixed-floor category validation is missing.');
  }
  return environment;
}

function analyzeFallbackText(text, destinationDomain, settings, environment, options = {}) {
  if (typeof text !== 'string') throw new Error('Invalid text supplied to local security fallback.');

  const matches = environment.filterMatchesForSettings
    ? environment.filterMatchesForSettings(environment.runRegexChecks(text), settings)
    : environment.runRegexChecks(text);
  const riskAnalysis = environment.calculateRiskScore({
    regexMatches: matches,
    userRole: settings.userRole || 'contractor',
    destinationDomain,
    unscannable: Boolean(options.unscannable),
    customConfig: {
      roleWeights: settings.roleWeights,
      destinationTrust: settings.destinationTrust
    }
  });
  const policy = environment.evaluatePolicy({
    promptText: text,
    regexMatches: matches,
    riskAnalysis,
    unscannable: Boolean(options.unscannable),
    fileName: options.fileName || '',
    unscannableReason: options.reason || '',
    customPolicyConfig: {
      blockThreshold: Math.min(50, Number(settings.blockThreshold) || 50),
      redactThreshold: Math.min(20, Number(settings.redactThreshold) || 20)
    }
  });
  const explain = typeof environment.generateExplanation === 'function'
    ? environment.generateExplanation({ ...policy, fileName: options.fileName || '' })
    : 'Local Regex-only security decision.';

  return {
    action: policy.action,
    riskScore: policy.riskScore,
    explanation: explain,
    reasons: policy.reasons,
    regexMatches: matches,
    redactedText: policy.redactedText,
    fixedFloorTriggered: policy.fixedFloorTriggered,
    auditFlag: policy.auditFlag || 'BACKGROUND_UNAVAILABLE_REGEX_ONLY',
    degradedMode: 'regex-only-background-unavailable',
    auditLogged: false,
    fileName: options.fileName
  };
}

async function persistFallbackAudit(result, text, destinationDomain, settings, environment, options = {}) {
  if (!result || !['allow', 'redact', 'block'].includes(result.action) ||
      typeof result.riskScore !== 'number' || !Number.isFinite(result.riskScore) ||
      result.riskScore < 0 || result.riskScore > 100 ||
      !Array.isArray(result.reasons) || !Array.isArray(result.regexMatches) ||
      ((result.fixedFloorTriggered === true ||
        result.regexMatches.some(match => match && environment.FIXED_FLOOR_CATEGORIES.has(match.category)) ||
        result.riskScore >= 90) && result.action !== 'block')) {
    throw new Error('Local security fallback returned an invalid governance decision.');
  }
  if (typeof environment.logAuditRecord !== 'function') {
    throw new Error('Local audit storage is unavailable; fallback decision cannot authorize submission.');
  }
  const auditId = await environment.logAuditRecord({
    timestamp: new Date().toISOString(),
    promptText: options.promptText || String(text || '').slice(0, 300),
    destinationDomain,
    userRole: settings.userRole || 'contractor',
    riskScore: result.riskScore,
    decision: result.action,
    explanation: result.explanation,
    reasons: result.reasons || [],
    categories: (result.regexMatches || []).map(match => match.category).filter(Boolean),
    fileName: options.fileName || null,
    unscannable: Boolean(options.unscannable),
    fixedFloorTriggered: Boolean(result.fixedFloorTriggered),
    timeoutDegraded: Boolean(result.timeoutDegraded),
    auditFlag: result.auditFlag || 'BACKGROUND_UNAVAILABLE_REGEX_ONLY',
    degradedMode: result.degradedMode,
    sourceType: options.sourceType || 'prompt_submission'
  });
  if (auditId === null || auditId === undefined) {
    throw new Error('Local audit persistence failed; fallback decision cannot authorize submission.');
  }
  return { ...result, auditLogged: true };
}

async function analyzeFallbackFile(fileData, destinationDomain, settings, environment) {
  const file = fileData && fileData.extractedData ? fileData.extractedData : fileData;
  if (!file || typeof file !== 'object' || typeof file.fileName !== 'string') {
    throw new Error('Invalid file data supplied to local security fallback.');
  }
  if (typeof file.text !== 'string' ||
      (file.unscannable !== undefined && typeof file.unscannable !== 'boolean')) {
    throw new Error('File extraction result is invalid; local analysis cannot authorize submission.');
  }
  if (file.isFolderOrDirectory) {
    throw new Error('Directory entries cannot be skipped by local security fallback.');
  }
  const result = analyzeFallbackText(file.text || '', destinationDomain, settings, environment, {
    fileName: file.fileName,
    unscannable: file.unscannable,
    reason: file.reason
  });
  return persistFallbackAudit(
    { ...result, fileName: file.fileName },
    file.text || '',
    destinationDomain,
    settings,
    environment,
    { fileName: file.fileName, unscannable: file.unscannable, sourceType: 'file_attachment' }
  );
}

async function runLocalGovernanceFallback(message, environment = globalThis) {
  try {
    const deps = getFallbackDependencies(environment);
    const settings = await loadFallbackSettings(environment);
    const payload = message && message.payload ? message.payload : {};
    const destinationDomain = payload.destinationDomain || 'unknown';

    if (message.type === 'ANALYZE_PROMPT') {
      const result = await persistFallbackAudit(
        analyzeFallbackText(payload.promptText, destinationDomain, settings, deps),
        payload.promptText,
        destinationDomain,
        settings,
        deps
      );
      return {
        success: true,
        data: {
          ...result,
          llmResult: {
            sensitive: false,
            category: null,
            confidence: 0,
            skipped: true,
            degradedMode: 'regex-only-background-unavailable'
          }
        },
        degradedMode: result.degradedMode
      };
    }

    if (message.type === 'ANALYZE_FILE') {
      const result = await analyzeFallbackFile(payload, destinationDomain, settings, deps);
      return { success: true, data: result, degradedMode: result.degradedMode };
    }

    if (message.type === 'ANALYZE_BATCH_FILES') {
      if (!Array.isArray(payload.files) || payload.files.length === 0) {
        throw new Error('No files were supplied to local security fallback.');
      }
      const fileResults = [];
      for (const file of payload.files) {
        fileResults.push(await analyzeFallbackFile(file, destinationDomain, settings, deps));
      }
      const blocked = fileResults.find(result => result.action === 'block');
      const redact = fileResults.some(result => result.action === 'redact');
      const data = {
        action: blocked ? 'block' : redact ? 'redact' : 'allow',
        riskScore: Math.max(...fileResults.map(result => result.riskScore)),
        explanation: fileResults.map(result => `${result.fileName}: ${result.explanation}`).join(' | '),
        reasons: fileResults.flatMap(result => result.reasons || []),
        fileResults,
        degradedMode: 'regex-only-background-unavailable',
        auditLogged: fileResults.every(result => result.auditLogged === true)
      };
      return { success: true, data, degradedMode: data.degradedMode };
    }

    if (message.type === 'LOG_CONVERSATION_TURN') {
      if (typeof deps.logConversationTurn !== 'function') {
        throw new Error('Conversation storage is unavailable.');
      }
      const id = await deps.logConversationTurn(payload);
      if (id === null || id === undefined) throw new Error('Conversation turn was not persisted.');
      return { success: true, data: { id }, degradedMode: 'local-storage-fallback' };
    }

    if (message.type === 'ANALYZE_INBOUND_RESPONSE') {
      if (typeof deps.analyzeInboundResponse !== 'function') {
        throw new Error('Inbound elicitation analysis is unavailable.');
      }
      const result = await deps.analyzeInboundResponse(payload.responseText || '', {
        enableSecondaryLLM: settings.enableLLM !== false
      });
      if (result.isEliciting) {
        try {
          const auditResult = await persistFallbackAudit({
            action: 'warn',
            riskScore: 80,
            explanation: result.warning,
            reasons: result.matchedTriggers || [],
            regexMatches: [],
            fixedFloorTriggered: false,
            degradedMode: 'regex-only-background-unavailable'
          }, payload.responseText || '', destinationDomain, settings, deps, {
            promptText: `[INBOUND REVERSE-DLP] Assistant requested: ${(result.categories || []).join(', ')}`,
            sourceType: 'inbound_elicitation'
          });
          result.auditLogged = auditResult.auditLogged;
        } catch (error) {
          result.auditLogged = false;
          console.error('[AI Governance] Inbound elicitation detected, but local audit logging failed:', error);
        }
        try {
          if (typeof deps.logConversationTurn === 'function') {
            const id = await deps.logConversationTurn({
              sessionId: payload.sessionId || `${destinationDomain}:active`,
              destinationDomain,
              direction: 'inbound',
              inboundElicitation: true,
              elicitationCategories: result.categories,
              warning: result.warning,
              snippet: (payload.responseText || '').slice(0, 180)
            });
            result.conversationLogged = id !== null && id !== undefined;
          } else {
            result.conversationLogged = false;
          }
        } catch (error) {
          result.conversationLogged = false;
          console.error('[AI Governance] Inbound elicitation detected, but conversation logging failed:', error);
        }
      }
      return { success: true, data: result, degradedMode: 'regex-only-background-unavailable' };
    }

    if (message.type === 'ANALYZE_IMAGE_TEXT') {
      const text = payload.extractedText || '';
      const result = await persistFallbackAudit(
        analyzeFallbackText(text, destinationDomain, settings, deps, { fileName: payload.fileName }),
        text,
        destinationDomain,
        settings,
        deps,
        { fileName: payload.fileName || 'image.png', sourceType: 'image_ocr' }
      );
      return {
        success: true,
        data: { ...result, fileName: payload.fileName || 'image.png', sourceType: 'image_ocr' },
        degradedMode: result.degradedMode
      };
    }

    if (message.type === 'ANALYZE_IMAGE_FILE') {
      if (typeof environment.extractTextFromImage !== 'function') {
        throw new Error('Local OCR fallback is unavailable.');
      }
      const ocrResult = await environment.extractTextFromImage(payload.imageData);
      if (!ocrResult || typeof ocrResult.text !== 'string') {
        throw new Error('Local OCR returned an invalid result.');
      }
      if (!ocrResult.text.trim()) {
        const result = await persistFallbackAudit({
          action: 'allow',
          riskScore: 0,
          explanation: 'No readable text detected in image (purely visual image).',
          reasons: [],
          regexMatches: [],
          fixedFloorTriggered: false,
          degradedMode: 'regex-only-background-unavailable'
        }, '', destinationDomain, settings, deps, {
          fileName: payload.fileName || 'image.png',
          promptText: `[IMAGE OCR: ${payload.fileName || 'image.png'}] No readable text detected.`,
          sourceType: 'image_ocr'
        });
        return {
          success: true,
          data: {
            ...result,
            isVisualImage: true,
            fileName: payload.fileName || 'image.png',
            ocrResult
          },
          degradedMode: result.degradedMode
        };
      }
      const result = await persistFallbackAudit(
        analyzeFallbackText(ocrResult.text, destinationDomain, settings, deps, {
          fileName: payload.fileName || 'image.png'
        }),
        ocrResult.text,
        destinationDomain,
        settings,
        deps,
        { fileName: payload.fileName || 'image.png', sourceType: 'image_ocr' }
      );
      const boxes = typeof environment.calculateRedactionBoxes === 'function'
        ? environment.calculateRedactionBoxes(result.regexMatches, ocrResult)
        : [];
      return {
        success: true,
        data: {
          ...result,
          fileName: payload.fileName || 'image.png',
          sourceType: 'image_ocr',
          llmResult: {
            sensitive: false,
            category: null,
            confidence: 0,
            skipped: true,
            degradedMode: 'regex-only-background-unavailable'
          },
          ocrResult,
          redactionBoxes: boxes
        },
        degradedMode: result.degradedMode
      };
    }

    if (message.type === 'PERFORM_IMAGE_OCR') {
      if (typeof environment.extractTextFromImage !== 'function') {
        throw new Error('Local OCR fallback is unavailable.');
      }
      const result = await environment.extractTextFromImage(payload.imageData, payload.options || {});
      if (!result || typeof result.text !== 'string') throw new Error('Local OCR returned an invalid result.');
      return { success: true, data: result, degradedMode: 'local-ocr-background-unavailable' };
    }

    return { success: false, error: `No local fallback for ${message && message.type ? message.type : 'unknown message'}.` };
  } catch (error) {
    return { success: false, error: error && error.message ? error.message : String(error) };
  }
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { runLocalGovernanceFallback };
}
if (typeof globalThis !== 'undefined') globalThis.runLocalGovernanceFallback = runLocalGovernanceFallback;

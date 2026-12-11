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
  const required = ['runRegexChecks', 'calculateRiskScore', 'evaluatePolicy'];
  for (const name of required) {
    if (typeof environment[name] !== 'function') {
      throw new Error(`Local security fallback unavailable: ${name} is missing.`);
    }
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

async function analyzeFallbackFile(fileData, destinationDomain, settings, environment) {
  const file = fileData && fileData.extractedData ? fileData.extractedData : fileData;
  if (!file || typeof file !== 'object' || typeof file.fileName !== 'string') {
    throw new Error('Invalid file data supplied to local security fallback.');
  }
  if (file.isFolderOrDirectory) {
    return {
      action: 'allow',
      riskScore: 0,
      explanation: 'Directory container skipped.',
      reasons: [],
      regexMatches: [],
      fileName: file.fileName
    };
  }
  const result = analyzeFallbackText(file.text || '', destinationDomain, settings, environment, {
    fileName: file.fileName,
    unscannable: file.unscannable,
    reason: file.reason
  });
  return { ...result, fileName: file.fileName };
}

async function runLocalGovernanceFallback(message, environment = globalThis) {
  try {
    const deps = getFallbackDependencies(environment);
    const settings = await loadFallbackSettings(environment);
    const payload = message && message.payload ? message.payload : {};
    const destinationDomain = payload.destinationDomain || 'unknown';

    if (message.type === 'ANALYZE_PROMPT') {
      const result = analyzeFallbackText(payload.promptText, destinationDomain, settings, deps);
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
        auditLogged: false
      };
      return { success: true, data, degradedMode: data.degradedMode };
    }

    if (message.type === 'ANALYZE_IMAGE_TEXT') {
      const text = payload.extractedText || '';
      const result = analyzeFallbackText(text, destinationDomain, settings, deps, { fileName: payload.fileName });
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
        return {
          success: true,
          data: {
            action: 'allow',
            riskScore: 0,
            explanation: 'No readable text detected in image (purely visual image).',
            reasons: [],
            regexMatches: [],
            isVisualImage: true,
            fileName: payload.fileName || 'image.png',
            degradedMode: 'regex-only-background-unavailable',
            auditLogged: false
          },
          degradedMode: 'regex-only-background-unavailable'
        };
      }
      const result = analyzeFallbackText(ocrResult.text, destinationDomain, settings, deps, {
        fileName: payload.fileName || 'image.png'
      });
      const boxes = typeof environment.calculateRedactionBoxes === 'function'
        ? environment.calculateRedactionBoxes(result.regexMatches, ocrResult)
        : [];
      return {
        success: true,
        data: {
          ...result,
          fileName: payload.fileName || 'image.png',
          sourceType: 'image_ocr',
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

/**
 * content.js
 * 
 * Injected content script targeting ChatGPT, Gemini, and Claude web interfaces.
 * Intercepts prompt submission AND file attachments (<input type="file"> & drag-and-drop),
 * extracts text client-side, evaluates governance policy pre-flight, and enforces guardrails inline.
 * Includes direct in-page execution fallback if background service worker is idle or reloaded.
 */

(function () {
  'use strict';

  // Prevent multiple injections
  if (window.__AI_GOVERNANCE_INJECTED__) {
    return;
  }
  window.__AI_GOVERNANCE_INJECTED__ = true;

  let isBypassingInterception = false;
  let isScanningActive = false;
  let lastProcessedPrompt = '';
  let lastProcessedTime = 0;
  let lastInteractedFileInput = null;

  console.log('[AI Governance] Content script active with File Upload Governance on:', window.location.hostname);

  /**
   * Locates the active AI prompt input box based on domain-specific selectors.
   * @returns {HTMLElement|null}
   */
  function findPromptInput() {
    // Check if active element is already the prompt input/composer
    if (document.activeElement && 
        (document.activeElement.tagName === 'TEXTAREA' || 
         document.activeElement.isContentEditable || 
         document.activeElement.getAttribute('contenteditable') === 'true')) {
      const parentEditable = document.activeElement.closest('#prompt-textarea') || document.activeElement;
      return parentEditable;
    }

    const hostname = window.location.hostname;

    if (hostname.includes('chatgpt.com') || hostname.includes('openai.com')) {
      return document.querySelector('#prompt-textarea') ||
             document.querySelector('textarea[tabindex="0"]') ||
             document.querySelector('div[contenteditable="true"]');
    }

    if (hostname.includes('gemini.google.com')) {
      return document.querySelector('rich-textarea div[contenteditable="true"]') ||
             document.querySelector('div.ql-editor[contenteditable="true"]') ||
             document.querySelector('rich-textarea p') ||
             document.querySelector('div[contenteditable="true"]') ||
             document.querySelector('.input-area textarea') ||
             document.querySelector('textarea');
    }

    if (hostname.includes('claude.ai')) {
      return document.querySelector('div[contenteditable="true"]') ||
             document.querySelector('fieldset div[contenteditable="true"]');
    }

    // Fallback search
    return document.querySelector('textarea') || document.querySelector('div[contenteditable="true"]');
  }

  function isSendButtonElement(target) {
    if (!target) return false;
    const button = target.closest('button, [role="button"]');
    if (!button) return false;

    const dataTestId = (button.getAttribute('data-testid') || '').toLowerCase();
    const ariaLabel = (button.getAttribute('aria-label') || '').toLowerCase();
    const btnType = (button.getAttribute('type') || '').toLowerCase();

    return dataTestId.includes('send') ||
           dataTestId.includes('submit') ||
           ariaLabel.includes('send') ||
           ariaLabel.includes('submit') ||
           btnType === 'submit';
  }

  function findSendButton() {
    const hostname = window.location.hostname;
    if (hostname.includes('chatgpt.com') || hostname.includes('openai.com')) {
      return document.querySelector('button[data-testid="send-button"]') ||
             document.querySelector('button[data-testid="submit-button"]') ||
             document.querySelector('button[data-testid*="send"]') ||
             document.querySelector('button[aria-label*="Send"]') ||
             document.querySelector('form button[type="submit"]') ||
             document.querySelector('form button:not([disabled])');
    }
    if (hostname.includes('gemini.google.com')) {
      return document.querySelector('button.send-button') ||
             document.querySelector('button[aria-label*="Send"]') ||
             document.querySelector('button[aria-label*="Submit"]') ||
             document.querySelector('.send-button-container button') ||
             document.querySelector('rich-textarea ~ button') ||
             document.querySelector('button.send-button-container');
    }
    if (hostname.includes('claude.ai')) {
      return document.querySelector('button[aria-label*="Send"]') ||
             document.querySelector('button[aria-label*="send"]');
    }
    return document.querySelector('button[type="submit"]') || document.querySelector('button[aria-label*="Send"]');
  }

  function getInputValue(element) {
    if (!element) return '';
    if (element.tagName === 'TEXTAREA' || element.tagName === 'INPUT') {
      return element.value || '';
    }
    return element.innerText || element.textContent || '';
  }

  /**
   * Updates host input value while properly notifying React 16-19 and Lexical/ProseMirror state handlers.
   */
  function setInputValue(element, newValue) {
    if (!element) return false;

    // 1. Textarea or Input (React controlled component synchronization)
    if (element.tagName === 'TEXTAREA' || element.tagName === 'INPUT') {
      const proto = element.tagName === 'TEXTAREA'
        ? window.HTMLTextAreaElement.prototype
        : window.HTMLInputElement.prototype;
      const valueSetter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;

      // Reset React's internal value tracker so React's onChange does not reject the update
      if (element._valueTracker) {
        try {
          element._valueTracker.setValue('');
        } catch (_) {}
      }

      if (valueSetter) {
        valueSetter.call(element, newValue);
      } else {
        element.value = newValue;
      }

      element.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
      element.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
      return true;
    }

    // 2. Contenteditable (ChatGPT Lexical / ProseMirror, Claude, Gemini)
    if (element.isContentEditable || element.getAttribute('contenteditable') === 'true') {
      element.focus();

      let replaced = false;
      try {
        const selection = window.getSelection();
        const range = document.createRange();
        range.selectNodeContents(element);
        selection.removeAllRanges();
        selection.addRange(range);

        replaced = document.execCommand('insertText', false, newValue);
      } catch (_) {}

      if (!replaced) {
        try {
          const lines = String(newValue).split(/\r?\n/);
          element.innerHTML = lines.map(line => `<p>${line ? escapeHtml(line) : '<br>'}</p>`).join('');
        } catch (_) {
          element.textContent = newValue;
        }
      }

      try {
        element.dispatchEvent(new InputEvent('input', {
          bubbles: true,
          composed: true,
          inputType: 'insertText',
          data: newValue
        }));
      } catch (_) {}

      element.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
      element.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
      return true;
    }

    return false;
  }

  /**
   * Checks whether a runtime error string indicates a dormant/idle MV3 service worker
   * that needs a brief wake-up retry.
   */
  function isIdleConnectionError(errMessage) {
    if (!errMessage) return false;
    const msg = String(errMessage);
    return msg.includes('Could not establish connection') ||
           msg.includes('Receiving end does not exist') ||
           msg.includes('message port closed');
  }

  /**
   * Checks whether the extension context has been invalidated (e.g. extension reloaded).
   */
  function isContextInvalidatedError(errMessage) {
    if (!errMessage) return false;
    return String(errMessage).includes('Extension context invalidated');
  }

  /**
   * Safely sends runtime messages to background worker with single 200ms idle-SW wake retry
   * and fail-safe local fallback so user prompts never freeze.
   */
  function safeSendMessage(message, callback) {
    let hasResponded = false;

    function doFallback(reason) {
      if (!hasResponded) {
        hasResponded = true;
        if (reason) {
          console.warn(`[AI Governance] Using on-page fallback (${reason}).`);
        }
        fallbackLocalAnalyze(message, callback);
      }
    }

    function dispatchAttempt(isRetry) {
      try {
        if (typeof chrome === 'undefined' || !chrome || !chrome.runtime ||
            typeof chrome.runtime.sendMessage !== 'function' || !chrome.runtime.id) {
          doFallback('Extension context unavailable or invalidated');
          return;
        }

        chrome.runtime.sendMessage(message, (response) => {
          try {
            const lastErr = (typeof chrome !== 'undefined' && chrome && chrome.runtime)
              ? chrome.runtime.lastError
              : null;
            const errMsg = lastErr ? (lastErr.message || String(lastErr)) : '';

            if (errMsg) {
              if (isContextInvalidatedError(errMsg)) {
                doFallback('Extension context invalidated');
                return;
              }
              if (!isRetry && isIdleConnectionError(errMsg)) {
                console.info('[AI Governance] Background service worker was idle; waking up and retrying in 200ms...');
                setTimeout(() => dispatchAttempt(true), 200);
                return;
              }
              doFallback(errMsg);
              return;
            }

            if (!response) {
              if (!isRetry) {
                console.info('[AI Governance] Empty response from service worker; retrying once in 200ms...');
                setTimeout(() => dispatchAttempt(true), 200);
                return;
              }
              doFallback('Empty service worker response after retry');
              return;
            }

            if (!hasResponded) {
              hasResponded = true;
              callback(response);
            }
          } catch (cbErr) {
            doFallback(cbErr?.message || 'Callback processing warning');
          }
        });
      } catch (err) {
        const errMsg = err?.message || String(err);
        if (!isRetry && isIdleConnectionError(errMsg) && !isContextInvalidatedError(errMsg)) {
          console.info('[AI Governance] Service worker connection threw during wake-up; retrying in 200ms...');
          setTimeout(() => dispatchAttempt(true), 200);
          return;
        }
        doFallback(errMsg);
      }
    }

    dispatchAttempt(false);
  }

  /**
   * Direct in-content-script governance evaluation fallback if background worker is unavailable.
   */
  async function fallbackLocalAnalyze(message, callback) {
    if (message.type === 'ANALYZE_PROMPT') {
      const { promptText, destinationDomain = 'unknown' } = message.payload;
      
      const regexMatches = typeof runRegexChecks === 'function' ? runRegexChecks(promptText) : [];
      let llmResult = { sensitive: false, category: null, confidence: 0, skipped: true };
      if (typeof runLLMCheck === 'function') {
        llmResult = await runLLMCheck(promptText);
      }

      const riskAnalysis = typeof calculateRiskScore === 'function' ? calculateRiskScore({
        regexMatches, llmResult, userRole: 'engineering', destinationDomain
      }) : { score: regexMatches.length > 0 ? 85 : 0 };

      const policyResult = typeof evaluatePolicy === 'function' ? evaluatePolicy({
        promptText, regexMatches, llmResult, riskAnalysis, customPolicyConfig: { blockThreshold: 75, redactThreshold: 45 }
      }) : { action: regexMatches.length > 0 ? 'block' : 'allow', riskScore: riskAnalysis.score, reasons: [] };

      const explanation = typeof generateExplanation === 'function' ? generateExplanation(policyResult) : 'Governance decision applied.';

      if (typeof logAuditRecord === 'function') {
        await logAuditRecord({
          timestamp: new Date().toISOString(),
          promptText, destinationDomain, riskScore: policyResult.riskScore, decision: policyResult.action, explanation
        });
      }

      callback({
        success: true,
        data: {
          action: policyResult.action,
          riskScore: policyResult.riskScore,
          explanation: explanation,
          reasons: policyResult.reasons || [],
          regexMatches: regexMatches,
          llmResult: llmResult,
          redactedText: policyResult.redactedText
        }
      });
    } else if (message.type === 'ANALYZE_FILE' || message.type === 'ANALYZE_BATCH_FILES') {
      const payload = message.payload || {};
      const destinationDomain = payload.destinationDomain || 'unknown';
      const rawFiles = Array.isArray(payload.files) ? payload.files : [payload];
      const filesToAnalyze = rawFiles.filter(f => {
        const d = (f && f.extractedData) ? f.extractedData : (f || {});
        return !d.isFolderOrDirectory && !(d.fileName?.toLowerCase() === 'downloads' && (d.fileSize === 0 || !d.text));
      });

      if (filesToAnalyze.length === 0) {
        callback({
          success: true,
          data: { action: 'allow', riskScore: 0, fileResults: [], reasons: [], explanation: 'No scannable files.', totalLatencyMs: 0 }
        });
        return;
      }

      const fileResults = filesToAnalyze.map((fileItem) => {
        const d = (fileItem && fileItem.extractedData) ? fileItem.extractedData : (fileItem || {});
        const { fileName = 'file', text = '', unscannable = false, reason = '' } = d;
        const regexMatches = (!unscannable && typeof runRegexChecks === 'function' && text) ? runRegexChecks(text) : [];
        const riskAnalysis = typeof calculateRiskScore === 'function'
          ? calculateRiskScore({ regexMatches, unscannable, destinationDomain })
          : { score: unscannable ? 85 : (regexMatches.length > 0 ? 85 : 0) };
        const policyResult = typeof evaluatePolicy === 'function'
          ? evaluatePolicy({ regexMatches, unscannable, fileName, unscannableReason: reason, riskAnalysis })
          : { action: (unscannable || regexMatches.length > 0) ? 'block' : 'allow', riskScore: riskAnalysis.score, reasons: [] };
        const explanation = typeof generateExplanation === 'function'
          ? generateExplanation({ ...policyResult, fileName })
          : 'File governance decision applied.';
        return {
          action: policyResult.action,
          riskScore: policyResult.riskScore,
          explanation,
          reasons: policyResult.reasons || [],
          regexMatches,
          fileName
        };
      });

      const blockedFile = fileResults.find(r => r.action === 'block');
      const requiresRedact = fileResults.some(r => r.action === 'redact');
      const overallAction = blockedFile ? 'block' : (requiresRedact ? 'redact' : 'allow');
      const maxRiskScore = Math.max(...fileResults.map(r => r.riskScore || 0), 0);

      callback({
        success: true,
        data: {
          action: overallAction,
          riskScore: maxRiskScore,
          explanation: blockedFile ? blockedFile.explanation : fileResults.map(r => `${r.fileName}: ${r.explanation}`).join(' | '),
          reasons: blockedFile ? blockedFile.reasons : Array.from(new Set(fileResults.flatMap(r => r.reasons || []))),
          fileName: (blockedFile || fileResults[0]).fileName,
          regexMatches: (blockedFile || fileResults[0]).regexMatches || [],
          fileResults
        }
      });
    } else if (message.type === 'ANALYZE_IMAGE_FILE') {
      const { fileName = 'image.png' } = message.payload || {};
      callback({
        success: false,
        error: `Offscreen OCR service unavailable for '${fileName}'. Enforcing Fail-Closed policy.`
      });
    } else if (message.type === 'PERFORM_IMAGE_OCR') {
      callback({
        success: false,
        error: 'Offscreen OCR service unavailable in current context.'
      });
    } else if (message.type === 'ANALYZE_IMAGE_TEXT') {
      const { extractedText = '', fileName = 'image.png', destinationDomain = 'unknown' } = message.payload || {};
      const regexMatches = typeof runRegexChecks === 'function' ? runRegexChecks(extractedText) : [];
      let llmResult = { sensitive: false, category: null, confidence: 0, skipped: true };
      if (typeof runLLMCheck === 'function' && extractedText) {
        llmResult = await runLLMCheck(extractedText);
      }
      const riskAnalysis = typeof calculateRiskScore === 'function' ? calculateRiskScore({
        regexMatches, llmResult, userRole: 'engineering', destinationDomain
      }) : { score: regexMatches.length > 0 ? 85 : 0 };
      const policyResult = typeof evaluatePolicy === 'function' ? evaluatePolicy({
        promptText: extractedText, regexMatches, llmResult, riskAnalysis, fileName, customPolicyConfig: { blockThreshold: 75, redactThreshold: 45 }
      }) : { action: regexMatches.length > 0 ? 'block' : 'allow', riskScore: riskAnalysis.score, reasons: [] };
      const explanation = typeof generateExplanation === 'function' ? generateExplanation({ ...policyResult, fileName }) : 'Image OCR governance decision applied.';

      if (typeof logAuditRecord === 'function') {
        await logAuditRecord({
          timestamp: new Date().toISOString(),
          promptText: `[IMAGE OCR: ${fileName}] ${extractedText.substring(0, 300)}`,
          destinationDomain, riskScore: policyResult.riskScore, decision: policyResult.action, explanation,
          sourceType: 'image_ocr', fileName
        });
      }

      callback({
        success: true,
        data: {
          action: policyResult.action,
          riskScore: policyResult.riskScore,
          explanation: explanation,
          reasons: policyResult.reasons || [],
          regexMatches: regexMatches,
          llmResult: llmResult,
          fileName: fileName,
          sourceType: 'image_ocr'
        }
      });
    } else if (message.type === 'ANALYZE_INBOUND_RESPONSE') {
      const { responseText = '', destinationDomain = 'unknown', sessionId = 'default-session' } = message.payload || {};
      const inboundResult = (typeof analyzeInboundResponse === 'function')
        ? await analyzeInboundResponse(responseText)
        : (typeof detectInboundElicitationSync === 'function')
          ? detectInboundElicitationSync(responseText)
          : { isEliciting: false, categories: [], matchedTriggers: [], warning: '' };

      if (inboundResult.isEliciting && typeof logConversationTurn === 'function') {
        await logConversationTurn({
          sessionId,
          timestamp: new Date().toISOString(),
          destinationDomain,
          direction: 'inbound',
          inboundElicitation: true,
          elicitationCategories: inboundResult.categories || [],
          warning: inboundResult.warning || '',
          snippet: responseText.slice(0, 180)
        }).catch(() => {});
      }

      callback({
        success: true,
        data: inboundResult
      });
    } else if (message.type === 'LOG_CONVERSATION_TURN') {
      if (typeof logConversationTurn === 'function') {
        await logConversationTurn(message.payload || {}).catch(() => {});
      }
      callback({ success: true, data: {} });
    } else {
      callback({ success: false, error: `Unsupported fallback message type: ${message.type}` });
    }
  }

  /**
   * Attaches submission and file upload event interceptors.
   */
  function attachInterceptors() {
    document.addEventListener('keydown', handleKeyDown, true);
    document.addEventListener('pointerdown', handleSendButtonPrePointer, true);
    document.addEventListener('mousedown', handleSendButtonPrePointer, true);
    document.addEventListener('click', handleClick, true);
    document.addEventListener('submit', handleFormSubmit, true);
    document.addEventListener('change', handleFileInputChange, true);
    document.addEventListener('dragover', handleDragOver, true);
    document.addEventListener('drop', handleFileDrop, true);
    document.addEventListener('paste', handleFilePaste, true);
  }

  function handleKeyDown(event) {
    if (event.key === 'Enter' && !event.shiftKey) {
      if (isScanningActive) {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        showStatusChip('Please wait: File security inspection in progress...');
        return;
      }

      if (!isBypassingInterception) {
        let inputEl = findPromptInput();
        const isTargetEditable = event.target === inputEl || 
                                 (inputEl && inputEl.contains(event.target)) ||
                                 event.target.tagName === 'TEXTAREA' || 
                                 event.target.isContentEditable ||
                                 Boolean(event.target.closest('#prompt-textarea'));

        if (isTargetEditable) {
          if (!inputEl || !inputEl.contains(event.target)) {
            inputEl = event.target.closest('#prompt-textarea') || event.target;
          }
          const text = getInputValue(inputEl);
          if (text.trim().length > 0) {
            event.preventDefault();
            event.stopPropagation();
            event.stopImmediatePropagation();
            processPromptSubmission(text, inputEl);
          }
        }
      }
    }
  }

  /**
   * Pre-emptively halts pointerdown/mousedown on the send button so host apps (ChatGPT, Claude)
   * cannot start or dispatch prompt requests before click interception evaluates governance.
   */
  function handleSendButtonPrePointer(event) {
    if (isBypassingInterception) return;

    if (isSendButtonElement(event.target)) {
      if (isScanningActive) {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        showStatusChip('Please wait: File security inspection in progress...');
        return;
      }

      // Stop pointerdown/mousedown from triggering early network dispatch in React/Tailwind/Radix
      event.preventDefault();
      event.stopPropagation();
      event.stopImmediatePropagation();
    }
  }

  function handleClick(event) {
    if (isBypassingInterception) return;

    if (isSendButtonElement(event.target)) {
      if (isScanningActive) {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        showStatusChip('Please wait: File security inspection in progress...');
        return;
      }

      const inputEl = findPromptInput();
      if (inputEl) {
        const text = getInputValue(inputEl);
        if (text.trim().length > 0) {
          event.preventDefault();
          event.stopPropagation();
          event.stopImmediatePropagation();
          processPromptSubmission(text, inputEl);
        }
      }
    }
  }

  function handleFormSubmit(event) {
    if (isBypassingInterception) return;

    if (isScanningActive) {
      event.preventDefault();
      event.stopPropagation();
      event.stopImmediatePropagation();
      showStatusChip('Please wait: File security inspection in progress...');
      return;
    }

    const inputEl = findPromptInput();
    if (inputEl) {
      const text = getInputValue(inputEl);
      if (text.trim().length > 0) {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        processPromptSubmission(text, inputEl);
      }
    }
  }

  // ==========================================
  // FILE UPLOAD INTERCEPTION HANDLERS
  // ==========================================

  async function readDirectoryEntries(dirEntry) {
    const reader = dirEntry.createReader();
    const entries = await new Promise((resolve) => {
      reader.readEntries((ents) => resolve(ents), () => resolve([]));
    });

    const files = [];
    for (const ent of entries) {
      if (ent.isFile) {
        const file = await new Promise((resolve) => {
          ent.file((f) => resolve(f), () => resolve(null));
        });
        if (file) files.push(file);
      } else if (ent.isDirectory) {
        const subFiles = await readDirectoryEntries(ent);
        files.push(...subFiles);
      }
    }
    return files;
  }

  async function resolveTransferFiles(dataTransfer) {
    if (!dataTransfer) return [];

    // 1. If webkitGetAsEntry is available, recursively expand directories or filter out directory markers
    if (dataTransfer.items && dataTransfer.items.length > 0) {
      const results = [];
      for (const item of Array.from(dataTransfer.items)) {
        if (item.kind !== 'file') continue;
        const entry = item.webkitGetAsEntry ? item.webkitGetAsEntry() : null;
        if (entry) {
          if (entry.isDirectory) {
            try {
              const subFiles = await readDirectoryEntries(entry);
              results.push(...subFiles);
            } catch (_) {}
          } else if (entry.isFile) {
            const f = item.getAsFile();
            if (f) results.push(f);
          }
        } else {
          const f = item.getAsFile();
          if (f) results.push(f);
        }
      }
      if (results.length > 0) {
        return results;
      }
    }

    // 2. Fallback to dataTransfer.files, filtering out virtual directory markers (e.g. 'Downloads')
    if (dataTransfer.files && dataTransfer.files.length > 0) {
      return Array.from(dataTransfer.files).filter(f => {
        const isDirMarker = (!f.name || !f.name.includes('.')) && (f.size === 0 || f.name.toLowerCase() === 'downloads');
        return !isDirMarker;
      });
    }

    return [];
  }

  function handleFileInputChange(event) {
    if (isBypassingInterception) return;

    const target = event.target;
    if (target && target.tagName === 'INPUT' && target.type === 'file' && target.files && target.files.length > 0) {
      lastInteractedFileInput = target;
      const files = Array.from(target.files).filter(f => {
        const isDirMarker = (!f.name || !f.name.includes('.')) && (f.size === 0 || f.name.toLowerCase() === 'downloads');
        return !isDirMarker;
      });
      if (files.length > 0) {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();

        processFileGovernance(files, target, 'change');
      }
    }
  }

  function handleDragOver(event) {
    if (isBypassingInterception) return;
    if (event.dataTransfer && event.dataTransfer.types && event.dataTransfer.types.includes('Files')) {
      // Allow drag visually
    }
  }

  async function handleFileDrop(event) {
    if (isBypassingInterception) return;

    if (event.dataTransfer) {
      const files = await resolveTransferFiles(event.dataTransfer);
      if (files.length > 0) {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();

        processFileGovernance(files, event.target, 'drop');
      }
    }
  }

  function handleFilePaste(event) {
    if (isBypassingInterception) return;

    if (event.clipboardData && event.clipboardData.files && event.clipboardData.files.length > 0) {
      const files = Array.from(event.clipboardData.files).filter(f => {
        const isDirMarker = (!f.name || !f.name.includes('.')) && (f.size === 0 || f.name.toLowerCase() === 'downloads');
        return !isDirMarker;
      });
      if (files.length > 0) {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();

        processFileGovernance(files, event.target, 'paste');
      }
    }
  }

  /**
   * Inline Status Chip UI helpers for multi-file progressive status feedback.
   */
  function showStatusChip(text) {
    removeStatusChip();
    try {
      const chip = document.createElement('div');
      chip.id = 'ai-gov-status-chip-root';
      chip.className = 'ai-gov-status-chip';
      chip.innerHTML = `<div class="ai-gov-chip-spinner"></div><span>${escapeHtml(text)}</span>`;
      if (document.body) {
        document.body.appendChild(chip);
      }
    } catch (_) {}
  }

  function removeStatusChip() {
    try {
      const existing = document.getElementById('ai-gov-status-chip-root');
      if (existing && existing.parentNode) {
        existing.parentNode.removeChild(existing);
      }
    } catch (_) {}
  }

  function isImageFile(file) {
    if (!file) return false;
    const name = (file.name || file.fileName || '').toLowerCase();
    const type = (file.type || '').toLowerCase();
    return type.startsWith('image/') || /\.(png|jpe?g|webp)$/i.test(name);
  }

  /**
   * Processes file attachments through on-device text extraction & governance evaluation.
   * Supports multi-file parallel ingestion, on-device WebAssembly OCR for images, and progressive status feedback.
   */
  async function processFileGovernance(files, targetElement, eventType = 'change') {
    if (!files || files.length === 0) return;

    isScanningActive = true;
    const sendBtn = findSendButton();
    if (sendBtn) {
      sendBtn.disabled = true;
      sendBtn.setAttribute('data-ai-gov-disabled', 'true');
    }

    const unlockScanningState = () => {
      isScanningActive = false;
      removeStatusChip();
      removeFileCheckingOverlay();
      if (sendBtn && sendBtn.getAttribute('data-ai-gov-disabled')) {
        sendBtn.disabled = false;
        sendBtn.removeAttribute('data-ai-gov-disabled');
      }
    };

    const readFileAsDataUrl = (file) => {
      return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = () => reject(new Error('Failed to read image data'));
        reader.readAsDataURL(file);
      });
    };

    // Single image attachment fast path using CSP-isolated Offscreen OCR
    if (files.length === 1 && isImageFile(files[0])) {
      const file = files[0];
      showStatusChip(`[Scanning Image for text: ${file.name}...]`);

      let dataUrl = null;
      try {
        dataUrl = await readFileAsDataUrl(file);
      } catch (readErr) {
        console.error('[AI Governance] Error reading image file:', readErr);
        unlockScanningState();
        showGovernanceModal({
          action: 'block',
          fileName: file.name,
          riskScore: 90,
          explanation: 'Image file could not be read for security screening.',
          reasons: ['File read error during pre-submission screening.'],
          onDismiss: () => {}
        });
        return;
      }

      safeSendMessage(
        {
          type: 'ANALYZE_IMAGE_FILE',
          payload: {
            imageData: dataUrl,
            fileName: file.name,
            fileSize: file.size,
            destinationDomain: window.location.hostname
          }
        },
        (response) => {
          unlockScanningState();

          if (!response || !response.success) {
            console.error('[AI Governance] Error analyzing image file:', response?.error);
            showGovernanceModal({
              action: 'block',
              fileName: file.name,
              riskScore: 90,
              explanation: 'Security inspection for image file encountered an error. Enforcing Fail-Closed security.',
              reasons: [response?.error || 'Security inspection service communication error.'],
              onDismiss: () => {}
            });
            return;
          }

          const data = response.data || {};

          // Purely visual image (genuinely no text detected by OCR)
          if (data.isVisualImage || (data.action === 'allow' && (!data.reasons || data.reasons.length === 0))) {
            console.log(`[AI Governance] Image '${file.name}' is purely visual (no sensitive text). Permitting attachment.`);
            dispatchOriginalFileAttach(files, targetElement, eventType);
            return;
          }

          if (data.action === 'block') {
            showGovernanceModal({
              action: 'block',
              fileName: file.name,
              riskScore: data.riskScore,
              explanation: data.explanation,
              reasons: data.reasons,
              onDismiss: () => {}
            });
          } else if (data.action === 'redact') {
            showGovernanceModal({
              action: 'redact',
              fileName: file.name,
              riskScore: data.riskScore,
              explanation: data.explanation,
              reasons: data.reasons,
              onRedactAndResend: async () => {
                showStatusChip(`[Blacking out sensitive text in ${file.name}...]`);
                let fileToAttach = file;
                if (typeof redactImageFile === 'function') {
                  try {
                    fileToAttach = await redactImageFile(file, data.regexMatches || [], data.ocrResult || {});
                  } catch (redactErr) {
                    console.warn('[AI Governance] Error performing on-device canvas image redaction:', redactErr);
                  }
                }
                removeStatusChip();
                dispatchOriginalFileAttach([fileToAttach], targetElement, eventType);
              },
              onDismiss: () => {}
            });
          } else {
            // Action = 'allow'
            dispatchOriginalFileAttach(files, targetElement, eventType);
          }
        }
      );
      return;
    }

    const extractedFilesData = [];

    for (let i = 0; i < files.length; i++) {
      const file = files[i];

      if (isImageFile(file)) {
        showStatusChip(`Scanning Image ${i + 1} of ${files.length}: ${file.name}...`);
        let ocrResult = null;
        let ocrFailed = false;
        try {
          const dataUrl = await readFileAsDataUrl(file);
          ocrResult = await new Promise((resolve, reject) => {
            safeSendMessage(
              {
                type: 'PERFORM_IMAGE_OCR',
                payload: { imageData: dataUrl, fileName: file.name }
              },
              (res) => {
                if (res && res.success && res.data) {
                  resolve(res.data);
                } else {
                  reject(new Error(res?.error || 'OCR failed'));
                }
              }
            );
          });
        } catch (err) {
          console.warn('[AI Governance] Error performing offscreen OCR for file in batch:', err);
          ocrFailed = true;
        }

        if (ocrFailed || !ocrResult) {
          extractedFilesData.push({
            file,
            extractedData: {
              fileName: file.name,
              fileType: file.name.split('.').pop().toLowerCase(),
              fileSize: file.size,
              text: '',
              chunks: [],
              unscannable: true,
              reason: 'Image OCR processing failed.',
              sourceType: 'image_ocr'
            }
          });
        } else {
          const extractedText = (ocrResult.text || '').trim();
          const confidence = typeof ocrResult.confidence === 'number' ? ocrResult.confidence : 0;
          const isPurelyVisual = extractedText.length === 0 || (confidence < 30 && extractedText.length === 0);

          extractedFilesData.push({
            file,
            extractedData: {
              fileName: file.name,
              fileType: file.name.split('.').pop().toLowerCase(),
              fileSize: file.size,
              text: extractedText,
              pages: extractedText ? [{ page: 1, text: extractedText }] : [],
              chunks: extractedText ? [{ chunkIndex: 0, text: extractedText, startChar: 0, endChar: extractedText.length }] : [],
              unscannable: false,
              isVisualImage: isPurelyVisual,
              ocrResult: ocrResult,
              sourceType: 'image_ocr'
            }
          });
        }
      } else {
        showStatusChip(`Scanning File ${i + 1} of ${files.length}: ${file.name}...`);
        let extractedData = null;
        if (typeof extractTextFromFile === 'function') {
          extractedData = await extractTextFromFile(file);
        } else {
          extractedData = {
            fileName: file.name,
            fileType: file.name.split('.').pop(),
            fileSize: file.size,
            text: '',
            pages: [],
            chunks: [],
            unscannable: true,
            reason: 'Extraction module unavailable.'
          };
        }
        extractedFilesData.push({ file, extractedData });
      }
    }

    safeSendMessage(
      {
        type: 'ANALYZE_BATCH_FILES',
        payload: {
          files: extractedFilesData.map(item => ({ extractedData: item.extractedData })),
          destinationDomain: window.location.hostname
        }
      },
      (response) => {
        unlockScanningState();

        if (!response || !response.success) {
          console.error('[AI Governance] Error analyzing batch files:', response?.error);
          showGovernanceModal({
            action: 'block',
            fileName: files.map(f => f.name).join(', '),
            riskScore: 90,
            explanation: 'Security inspection for batch file upload encountered an error. Enforcing Fail-Closed security.',
            reasons: [response?.error || 'Security inspection service communication error.'],
            onDismiss: () => {}
          });
          return;
        }

        const data = response.data;
        const fileResults = data.fileResults || [];
        const blockedFile = fileResults.find(r => r.action === 'block');

        if (data.action === 'block' || blockedFile) {
          const targetResult = blockedFile || fileResults[0] || {};
          showGovernanceModal({
            action: 'block',
            fileName: targetResult.fileName || files[0].name,
            riskScore: data.riskScore || targetResult.riskScore,
            explanation: data.explanation || targetResult.explanation,
            reasons: data.reasons || targetResult.reasons,
            onDismiss: () => {}
          });
        } else if (data.action === 'redact') {
          const redactFile = fileResults.find(r => r.action === 'redact') || fileResults[0] || {};
          showGovernanceModal({
            action: 'redact',
            fileName: redactFile.fileName || files[0].name,
            riskScore: data.riskScore || redactFile.riskScore,
            explanation: data.explanation || redactFile.explanation,
            reasons: data.reasons || redactFile.reasons,
            onRedactAndResend: async () => {
              const processedFiles = [];
              for (let idx = 0; idx < extractedFilesData.length; idx++) {
                const fItem = extractedFilesData[idx];
                const f = fItem.file;
                const extData = fItem.extractedData || {};
                const matchedResult = (fileResults.length === extractedFilesData.length ? fileResults[idx] : null)
                  || fileResults.find(r => r.fileName === f.name)
                  || {};
                const matchesForFile = matchedResult.regexMatches || data.regexMatches || [];
                if (isImageFile(f) && extData.sourceType === 'image_ocr' && typeof redactImageFile === 'function') {
                  showStatusChip(`[Blacking out sensitive text in ${f.name}...]`);
                  try {
                    const sanitized = await redactImageFile(f, matchesForFile, extData.ocrResult || {});
                    processedFiles.push(sanitized);
                  } catch (_) {
                    processedFiles.push(f);
                  }
                } else {
                  processedFiles.push(f);
                }
              }
              removeStatusChip();
              dispatchOriginalFileAttach(processedFiles, targetElement, eventType);
            },
            onDismiss: () => {}
          });
        } else {
          dispatchOriginalFileAttach(files, targetElement, eventType);
        }
      }
    );
  }

  /**
   * Resolves the single most appropriate <input type="file"> element for the given files.
   * Accurately prevents feeding non-image files into image-only inputs on ChatGPT,
   * while preserving direct, untampered input targeting on Gemini.
   */
  function findSingleBestFileInput(preferredTarget, files = []) {
    const hasNonImages = files.length > 0 && files.some(f => !isImageFile(f));

    // 1. If preferredTarget is already a file input, check its 'accept' restriction
    if (preferredTarget && preferredTarget.tagName === 'INPUT' && preferredTarget.type === 'file') {
      const accept = (preferredTarget.getAttribute('accept') || '').toLowerCase().trim();
      const isStrictlyImageOnly = accept.startsWith('image/') && !accept.includes('*/*') && !accept.includes('.pdf') && !accept.includes('.txt');
      if (!hasNonImages || !isStrictlyImageOnly) {
        return preferredTarget;
      }
    }

    if (lastInteractedFileInput && document.contains(lastInteractedFileInput)) {
      const accept = (lastInteractedFileInput.getAttribute('accept') || '').toLowerCase().trim();
      const isStrictlyImageOnly = accept.startsWith('image/') && !accept.includes('*/*') && !accept.includes('.pdf') && !accept.includes('.txt');
      if (!hasNonImages || !isStrictlyImageOnly) {
        return lastInteractedFileInput;
      }
    }

    // 2. Locate composer inputs
    const promptInput = findPromptInput();
    const composer = promptInput?.closest('form') 
      || document.querySelector('form') 
      || document.querySelector('[data-testid="composer"]')
      || promptInput?.closest('main')
      || document.querySelector('main');

    const composerInputs = composer 
      ? Array.from(composer.querySelectorAll('input[type="file"]'))
      : [];
    const allDocInputs = Array.from(document.querySelectorAll('input[type="file"]'));
    const uniqueInputs = Array.from(new Set([...composerInputs, ...allDocInputs]));

    if (uniqueInputs.length === 0) return null;

    if (hasNonImages) {
      // Find input that accepts documents/text/all files (NOT strictly image-only)
      const docInput = uniqueInputs.find(inp => {
        const accept = (inp.getAttribute('accept') || '').toLowerCase().trim();
        return !accept.startsWith('image/') || accept.includes('*/*') || accept.includes('.pdf') || accept.includes('.txt');
      });
      if (docInput) return docInput;
    } else {
      // Batch is all images: prefer image input if one exists
      const imgInput = uniqueInputs.find(inp => {
        const accept = (inp.getAttribute('accept') || '').toLowerCase().trim();
        return accept.includes('image/');
      });
      if (imgInput) return imgInput;
    }

    return uniqueInputs[uniqueInputs.length - 1];
  }

  /**
   * Invokes React internal event handlers (e.g. onChange, onDrop, onPaste) directly
   * via __reactProps$ or __reactFiber$ to ensure React component state updates reliably.
   */
  function triggerReactPropHandler(element, handlerName, syntheticEvent) {
    if (!element) return false;
    try {
      const propsKey = Object.keys(element).find(k => k.startsWith('__reactProps$'));
      if (propsKey && element[propsKey]) {
        const props = element[propsKey];
        if (typeof props[handlerName] === 'function') {
          props[handlerName](syntheticEvent);
          return true;
        }
      }

      const fiberKey = Object.keys(element).find(k => k.startsWith('__reactFiber$') || k.startsWith('__reactInternalInstance$'));
      if (fiberKey && element[fiberKey]) {
        let fiber = element[fiberKey];
        while (fiber) {
          if (fiber.memoizedProps && typeof fiber.memoizedProps[handlerName] === 'function') {
            fiber.memoizedProps[handlerName](syntheticEvent);
            return true;
          }
          fiber = fiber.return;
        }
      }
    } catch (e) {
      console.warn(`[AI Governance] Non-critical warning invoking React ${handlerName}:`, e);
    }
    return false;
  }

  /**
   * Attaches allowed files to a target <input type="file"> and notifies React & the host DOM.
   */
  function attachFilesToInput(fileInput, dataTransfer, files) {
    if (!fileInput) return false;
    try {
      // 1. Reset React value tracker if present so React detects value transition
      if (fileInput._valueTracker) {
        try {
          fileInput._valueTracker.setValue('');
        } catch (_) {}
      }

      // 2. Assign files via DataTransfer
      if (dataTransfer && dataTransfer.files) {
        try {
          fileInput.files = dataTransfer.files;
        } catch (_) {}
      }

      // 3. Fallback: Prototype setter for HTMLInputElement.files if needed
      if (!fileInput.files || fileInput.files.length === 0) {
        try {
          const proto = Object.getPrototypeOf(fileInput);
          const desc = Object.getOwnPropertyDescriptor(proto, 'files');
          if (desc && desc.set) {
            desc.set.call(fileInput, dataTransfer?.files || files);
          }
        } catch (_) {}
      }

      // 4. Construct synthetic React-compatible change event
      const reactChangeEvt = {
        target: fileInput,
        currentTarget: fileInput,
        bubbles: true,
        cancelable: true,
        defaultPrevented: false,
        isTrusted: true,
        nativeEvent: new Event('change', { bubbles: true }),
        preventDefault: () => {},
        stopPropagation: () => {},
        persist: () => {}
      };

      // 5. Trigger React props directly (onChange / onInput) if present (ChatGPT)
      const onChangeTriggered = triggerReactPropHandler(fileInput, 'onChange', reactChangeEvt);
      triggerReactPropHandler(fileInput, 'onInput', reactChangeEvt);

      // 6. Always dispatch standard DOM events (Gemini, Claude, native listeners)
      fileInput.dispatchEvent(new Event('input', { bubbles: true, cancelable: true, composed: true }));
      fileInput.dispatchEvent(new Event('change', { bubbles: true, cancelable: true, composed: true }));

      return onChangeTriggered || Boolean(fileInput.files && fileInput.files.length > 0);
    } catch (err) {
      console.warn('[AI Governance] Error attaching files to input:', err);
      return false;
    }
  }

  /**
   * Executes drag-and-drop pipeline on target elements and invokes React onDrop props.
   */
  function triggerDropPipeline(targetElement, dataTransfer) {
    if (!dataTransfer) return false;

    // 1. Walk up DOM tree from targetElement to documentElement looking for React onDrop prop
    let curr = (targetElement && document.contains(targetElement)) ? targetElement : findPromptInput();
    let onDropTriggered = false;
    while (curr && curr !== document.documentElement) {
      const dropEvt = {
        dataTransfer: dataTransfer,
        target: curr,
        currentTarget: curr,
        bubbles: true,
        cancelable: true,
        defaultPrevented: false,
        isTrusted: true,
        nativeEvent: new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer }),
        preventDefault: () => {},
        stopPropagation: () => {},
        persist: () => {}
      };
      if (triggerReactPropHandler(curr, 'onDrop', dropEvt)) {
        onDropTriggered = true;
        console.log('[AI Governance] Triggered React onDrop on element:', curr.tagName);
        break;
      }
      curr = curr.parentElement;
    }

    // 2. Dispatch native drag sequence: dragenter -> dragover -> drop ONLY on the active targets
    // (Never dispatch to window or document to avoid desynchronizing Gemini/Wiz drop listeners)
    const targets = [];
    if (targetElement && document.contains(targetElement)) targets.push(targetElement);
    const promptInput = findPromptInput();
    if (promptInput && !targets.includes(promptInput)) targets.push(promptInput);
    const composer = promptInput?.closest('form') || document.querySelector('form') || document.querySelector('[data-testid="composer"]');
    if (composer && !targets.includes(composer)) targets.push(composer);

    for (const t of targets) {
      try {
        t.dispatchEvent(new DragEvent('dragenter', { bubbles: true, cancelable: true, composed: true, dataTransfer }));
        t.dispatchEvent(new DragEvent('dragover', { bubbles: true, cancelable: true, composed: true, dataTransfer }));
        t.dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, composed: true, dataTransfer }));
      } catch (_) {}
    }

    return onDropTriggered;
  }

  /**
   * Re-dispatches allowed file attachments to the host page (ChatGPT, Claude, Gemini).
   * Supports React 18 SyntheticEvent execution, input[type="file"] synchronization,
   * full DragEvent lifecycle, and ClipboardEvent pasting.
   */
  function dispatchOriginalFileAttach(files, targetElement, eventType = 'change') {
    isBypassingInterception = true;

    try {
      // 1. Build a native DataTransfer populated with the allowed files
      let dataTransfer = null;
      if (typeof DataTransfer !== 'undefined') {
        try {
          dataTransfer = new DataTransfer();
          for (const f of files) {
            dataTransfer.items.add(f);
          }
        } catch (_) {}
      }

      // 2. Resolve the single appropriate file input
      const fileInput = findSingleBestFileInput(targetElement, files);

      if (eventType === 'paste' && dataTransfer) {
        // Paste event path
        const promptInput = findPromptInput() || (targetElement && document.contains(targetElement) ? targetElement : document.body);
        const pasteEvt = {
          clipboardData: dataTransfer,
          target: promptInput,
          currentTarget: promptInput,
          bubbles: true,
          cancelable: true,
          defaultPrevented: false,
          isTrusted: true,
          preventDefault: () => {},
          stopPropagation: () => {},
          persist: () => {}
        };
        const pasteTriggered = triggerReactPropHandler(promptInput, 'onPaste', pasteEvt);
        try {
          promptInput.dispatchEvent(new ClipboardEvent('paste', {
            bubbles: true,
            cancelable: true,
            composed: true,
            clipboardData: dataTransfer
          }));
        } catch (_) {}

        // Fallback: If paste didn't trigger React, populate the single file input
        if (!pasteTriggered && fileInput) {
          attachFilesToInput(fileInput, dataTransfer, files);
        }
      } else if (eventType === 'drop' && dataTransfer) {
        // Drag-and-drop path: Trigger drop pipeline exclusively (avoids duplicate/conflicting input change events)
        triggerDropPipeline(targetElement, dataTransfer);
      } else {
        // File picker / Change path:
        if (fileInput) {
          attachFilesToInput(fileInput, dataTransfer, files);
        } else if (targetElement && document.contains(targetElement)) {
          targetElement.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
          targetElement.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
        }
      }
    } catch (err) {
      console.warn('[AI Governance] Non-critical warning during file attach re-dispatch:', err);
    }

    setTimeout(() => {
      isBypassingInterception = false;
    }, 1200);
  }

  /**
   * Prompts user for text pre-flight processing with deduplication check.
   */
  function processPromptSubmission(promptText, inputEl) {
    const now = Date.now();
    // Deduplication check: ignore duplicate evaluation within 1500ms for exact same text
    if (promptText === lastProcessedPrompt && (now - lastProcessedTime) < 1500) {
      console.log('[AI Governance] Skipping duplicate evaluation request within 1500ms window.');
      return;
    }
    lastProcessedPrompt = promptText;
    lastProcessedTime = now;

    safeSendMessage(
      {
        type: 'ANALYZE_PROMPT',
        payload: {
          promptText: promptText,
          destinationDomain: window.location.hostname
        }
      },
      (response) => {
        if (!response || !response.success) {
          console.error('[AI Governance] Error processing prompt:', response?.error);
          dispatchOriginalSubmission(inputEl);
          return;
        }

        const data = response.data;

        const handleSyntheticReplace = () => {
          const anonResult = (typeof generateSyntheticReplacement === 'function')
            ? generateSyntheticReplacement(promptText, data.regexMatches || [], data.llmResult || {})
            : null;
          const syntheticText = (anonResult && anonResult.syntheticText)
            ? anonResult.syntheticText
            : redactSensitiveText(promptText, data.regexMatches);
          const replacedCount = anonResult ? anonResult.replacementsCount : (data.regexMatches || []).length;

          const activeInput = (inputEl && document.contains(inputEl)) ? inputEl : findPromptInput();
          setInputValue(activeInput, syntheticText);

          showStatusChip(`✓ Synthetic dummy tokens applied (${replacedCount || 1} replaced) — Sending...`);
          setTimeout(removeStatusChip, 2400);

          safeSendMessage({
            type: 'LOG_CONVERSATION_TURN',
            payload: {
              sessionId: getActiveSessionId(),
              destinationDomain: window.location.hostname,
              direction: 'outbound',
              inboundElicitation: false,
              outboundAction: 'synthetic_replace',
              snippet: syntheticText.slice(0, 140)
            }
          }, () => {});

          setTimeout(() => {
            dispatchOriginalSubmission(activeInput);
          }, 150);
        };

        if (data.action === 'block') {
          showGovernanceModal({
            action: 'block',
            riskScore: data.riskScore,
            explanation: data.explanation,
            reasons: data.reasons,
            regexMatches: data.regexMatches,
            onReplaceWithSynthetic: handleSyntheticReplace,
            onDismiss: () => {
              // Simply focus input area for user to edit. Do NOT submit.
              if (inputEl && typeof inputEl.focus === 'function') inputEl.focus();
            }
          });
        } else if (data.action === 'redact') {
          showGovernanceModal({
            action: 'redact',
            riskScore: data.riskScore,
            explanation: data.explanation,
            reasons: data.reasons,
            regexMatches: data.regexMatches,
            onReplaceWithSynthetic: handleSyntheticReplace,
            onRedactAndResend: () => {
              const textToSubmit = data.redactedText || redactSensitiveText(promptText, data.regexMatches);
              setInputValue(inputEl, textToSubmit);
              // Allow React 18 / Lexical 120ms to process state reconciliation and update composer state
              setTimeout(() => {
                dispatchOriginalSubmission(inputEl);
              }, 120);
            },
            onDismiss: () => {
              // Simply focus input area for user to edit manually. Do NOT submit.
              if (inputEl && typeof inputEl.focus === 'function') inputEl.focus();
            }
          });
        } else {
          // Action = 'allow'
          dispatchOriginalSubmission(inputEl);
        }
      }
    );
  }

  function redactSensitiveText(text, regexMatches = []) {
    let result = text;
    for (const match of regexMatches) {
      if (match.match) {
        const placeholder = `[REDACTED_${(match.category || 'DATA').toUpperCase()}]`;
        result = result.split(match.match).join(placeholder);
      }
    }
    return result;
  }

  function dispatchOriginalSubmission(inputEl) {
    isBypassingInterception = true;

    const triggerSend = () => {
      const sendBtn = findSendButton();
      if (sendBtn && !sendBtn.disabled && sendBtn.getAttribute('aria-disabled') !== 'true') {
        sendBtn.click();
        return true;
      }
      return false;
    };

    if (!triggerSend()) {
      setTimeout(() => {
        if (!triggerSend() && inputEl) {
          const enterEvent = new KeyboardEvent('keydown', {
            key: 'Enter', code: 'Enter', keyCode: 13, which: 13,
            bubbles: true, cancelable: true
          });
          inputEl.dispatchEvent(enterEvent);
        }
      }, 100);
    }

    setTimeout(() => {
      isBypassingInterception = false;
    }, 1200);
  }

  // ==========================================
  // MODALS & OVERLAYS UI
  // ==========================================

  function showFileCheckingOverlay(fileName) {
    removeFileCheckingOverlay();

    const overlay = document.createElement('div');
    overlay.id = 'ai-gov-checking-root';
    overlay.className = 'ai-gov-modal-overlay';
    overlay.innerHTML = `
      <div class="ai-gov-modal-card ai-gov-checking-card">
        <div class="ai-gov-spinner"></div>
        <div class="ai-gov-checking-title">Checking File Security...</div>
        <div class="ai-gov-checking-desc">Extracting text & running on-device AI inspection on <strong>${escapeHtml(fileName)}</strong></div>
      </div>
    `;
    document.body.appendChild(overlay);
  }

  function removeFileCheckingOverlay() {
    const existing = document.getElementById('ai-gov-checking-root');
    if (existing) existing.remove();
  }

  function showGovernanceModal({ action, fileName, riskScore, explanation, reasons, regexMatches, onRedactAndResend, onReplaceWithSynthetic, onDismiss }) {
    const existing = document.getElementById('ai-gov-modal-root');
    if (existing) existing.remove();

    const overlay = document.createElement('div');
    overlay.id = 'ai-gov-modal-root';
    overlay.className = 'ai-gov-modal-overlay';

    const isBlock = action === 'block';

    // Deduplicate and aggregate policy reason descriptions (e.g. 10x Email Address -> "Email Address (×10)")
    const reasonCounts = {};
    (reasons || []).forEach(r => {
      const desc = typeof r === 'object' && r ? (r.description || r.type || JSON.stringify(r)) : String(r);
      reasonCounts[desc] = (reasonCounts[desc] || 0) + 1;
    });

    const reasonsHtml = Object.entries(reasonCounts).map(([desc, count]) => {
      const countBadge = count > 1 ? ` <span style="background: #334155; color: #f8fafc; padding: 2px 6px; border-radius: 10px; font-size: 11px; font-weight: 700;">×${count}</span>` : '';
      return `<li>${escapeHtml(desc)}${countBadge}</li>`;
    }).join('');

    // Dynamic button labels based on action type
    let primaryButtonText = 'Remove Flagged Data & Send';
    let secondaryButtonText = 'Understand & Edit Prompt';
    const isImageAttachment = fileName && /\.(png|jpe?g|webp)$/i.test(fileName);

    if (fileName) {
      primaryButtonText = isImageAttachment ? 'Blackout Sensitive Data & Upload' : 'Proceed with Upload';
      secondaryButtonText = isBlock ? 'Understand & Cancel Attachment' : 'Cancel Attachment';
    } else if (!isBlock) {
      secondaryButtonText = 'Keep & Edit Manually';
    }

    overlay.innerHTML = `
      <div class="ai-gov-modal-card">
        <div class="ai-gov-modal-header ${action}">
          <div class="ai-gov-title-wrapper">
            <span class="ai-gov-badge ${action}">${action}</span>
            <h3 class="ai-gov-modal-title">AI Governance Guardrail</h3>
          </div>
        </div>
        <div class="ai-gov-modal-body">
          ${fileName ? `<div style="font-size: 13px; font-weight: 600; color: #38bdf8; margin-bottom: 12px;">File Attachment: ${escapeHtml(fileName)}</div>` : ''}
          ${isImageAttachment && !isBlock ? `
            <div style="background: rgba(56, 189, 248, 0.1); border-left: 3px solid #38bdf8; padding: 8px 12px; border-radius: 4px; font-size: 12px; color: #bae6fd; margin-bottom: 12px;">
              🔒 <strong>On-Device Canvas Redaction:</strong> Sensitive text will be physically blacked out on the image pixels before uploading. Surrounding diagrams, charts, and layout remain intact.
            </div>
          ` : ''}
          <div class="ai-gov-risk-meter">
            <span>Evaluated Risk Score</span>
            <span class="ai-gov-risk-score ${riskScore >= 75 ? 'high' : 'medium'}">${riskScore} / 100</span>
          </div>
          <p>${escapeHtml(explanation)}</p>
          ${!fileName && onReplaceWithSynthetic ? `
            <div style="background: rgba(99, 102, 241, 0.12); border-left: 3px solid #6366f1; padding: 8px 12px; border-radius: 4px; font-size: 12px; color: #c7d2fe; margin-bottom: 12px;">
              🛡️ <strong>Synthetic Privacy Shield:</strong> Substitute real secrets &amp; identifiers with structure-preserving dummy tokens so the AI can answer your query without exposing sensitive data.
            </div>
          ` : ''}
          ${reasons && reasons.length > 0 ? `
            <strong style="color: #f8fafc; font-size: 13px;">Detected Policy Triggers:</strong>
            <ul class="ai-gov-reasons-list">
              ${reasonsHtml}
            </ul>
          ` : ''}
        </div>
        <div class="ai-gov-modal-footer">
          ${!fileName && onReplaceWithSynthetic ? `
            <button id="ai-gov-btn-synthetic" class="ai-gov-btn ai-gov-btn-synthetic">Replace with Synthetic Dummy &amp; Resend</button>
          ` : ''}
          ${!isBlock && onRedactAndResend ? `
            <button id="ai-gov-btn-redact" class="ai-gov-btn ai-gov-btn-primary">${primaryButtonText}</button>
          ` : ''}
          <button id="ai-gov-btn-close" class="ai-gov-btn ai-gov-btn-secondary">${secondaryButtonText}</button>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);

    document.getElementById('ai-gov-btn-close').addEventListener('click', () => {
      overlay.remove();
      if (onDismiss) onDismiss();
    });

    const syntheticBtn = document.getElementById('ai-gov-btn-synthetic');
    if (syntheticBtn && onReplaceWithSynthetic) {
      syntheticBtn.addEventListener('click', () => {
        overlay.remove();
        onReplaceWithSynthetic();
      });
    }

    const redactBtn = document.getElementById('ai-gov-btn-redact');
    if (redactBtn && onRedactAndResend) {
      redactBtn.addEventListener('click', () => {
        overlay.remove();
        onRedactAndResend();
      });
    }
  }

  function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  // ==========================================
  // INBOUND STREAM LIFECYCLE MONITOR (REVERSE DLP)
  // ==========================================

  function getActiveSessionId() {
    return `${window.location.hostname}${window.location.pathname || '/'}`;
  }

  function isElementVisible(el) {
    if (!el || !document.contains(el)) return false;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) === 0) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  /**
   * Detects whether the host AI interface is currently actively streaming a response.
   * Scans strictly for generation-stop controls without touching message DOM text.
   */
  function isPlatformStreaming() {
    const hostname = window.location.hostname;
    let stopCandidates = [];

    if (hostname.includes('chatgpt.com') || hostname.includes('openai.com')) {
      stopCandidates = Array.from(document.querySelectorAll(
        'button[data-testid="stop-button"], button[aria-label*="Stop generating"], button[aria-label*="Stop streaming"]'
      ));
    } else if (hostname.includes('gemini.google.com')) {
      stopCandidates = Array.from(document.querySelectorAll(
        'button.stop-button, button[aria-label*="Stop response"], button[aria-label*="Stop generating"], [data-test-id="stop-button"]'
      ));
      const stopIcons = document.querySelectorAll('mat-icon[fonticon="stop"], mat-icon[data-mat-icon-name="stop"]');
      stopIcons.forEach(ic => {
        const btn = ic.closest('button');
        if (btn) stopCandidates.push(btn);
      });
    } else if (hostname.includes('claude.ai')) {
      stopCandidates = Array.from(document.querySelectorAll(
        'button[data-testid="stop-button"], button[aria-label*="Stop response"], button[aria-label*="Stop generating"], [data-is-streaming="true"]'
      ));
    }

    return stopCandidates.some(el => isElementVisible(el));
  }

  /**
   * Returns ordered DOM elements corresponding to assistant response turns on the active host.
   */
  function getAssistantMessageNodes() {
    const hostname = window.location.hostname;

    if (hostname.includes('chatgpt.com') || hostname.includes('openai.com')) {
      return Array.from(document.querySelectorAll('[data-message-author-role="assistant"]'));
    }
    if (hostname.includes('gemini.google.com')) {
      return Array.from(document.querySelectorAll('model-response'));
    }
    if (hostname.includes('claude.ai')) {
      const explicit = Array.from(document.querySelectorAll('[data-testid="assistant-message"]'));
      if (explicit.length > 0) return explicit;
      return Array.from(document.querySelectorAll('.font-claude-response, .font-claude-message'));
    }
    return [];
  }

  /**
   * Resolves the visual container inside an assistant turn where the compliance banner should be prepended.
   */
  function resolveBannerHostContainer(messageNode) {
    if (!messageNode) return null;
    const hostname = window.location.hostname;
    if (hostname.includes('gemini.google.com')) {
      return messageNode.querySelector('message-content')
        || messageNode.querySelector('.model-response-text')
        || messageNode.querySelector('.response-container-content')
        || messageNode;
    }
    return messageNode.querySelector('.markdown') || messageNode;
  }

  function extractAssistantMessageText(messageNode) {
    if (!messageNode) return '';
    const contentRoot = resolveBannerHostContainer(messageNode) || messageNode;
    const clone = contentRoot.cloneNode(true);
    clone.querySelectorAll('.ai-gov-inbound-banner, button, svg').forEach(el => el.remove());
    return (clone.innerText || clone.textContent || '').trim();
  }

  /**
   * Prepends a non-intrusive amber DPDP/GDPR compliance advisory banner above an eliciting AI response.
   */
  function injectInboundComplianceBanner(messageNode, analysisResult) {
    if (!messageNode || !analysisResult || !analysisResult.isEliciting) return;
    const container = resolveBannerHostContainer(messageNode) || messageNode;
    if (!container || container.querySelector('.ai-gov-inbound-banner')) return;

    const categoryLabels = {
      statutory_id: 'Statutory ID',
      financial_auth: 'Banking / Auth Credential',
      health_records: 'Health Record (PHI)'
    };

    const tagsHtml = (analysisResult.categories || []).map(cat => {
      const label = categoryLabels[cat] || cat;
      return `<span class="ai-gov-inbound-tag">${escapeHtml(label)}</span>`;
    }).join('');

    const banner = document.createElement('div');
    banner.className = 'ai-gov-inbound-banner';
    banner.setAttribute('role', 'alert');
    banner.innerHTML = `
      <div class="ai-gov-inbound-icon">⚠</div>
      <div class="ai-gov-inbound-content">
        <div class="ai-gov-inbound-header">
          <span class="ai-gov-inbound-title">Inbound PII Elicitation Advisory</span>
          <span class="ai-gov-inbound-tags">${tagsHtml}</span>
        </div>
        <p class="ai-gov-inbound-text">${escapeHtml(analysisResult.warning)}</p>
      </div>
      <button type="button" class="ai-gov-inbound-dismiss" title="Dismiss advisory" aria-label="Dismiss advisory">&times;</button>
    `;

    const dismissBtn = banner.querySelector('.ai-gov-inbound-dismiss');
    if (dismissBtn) {
      dismissBtn.addEventListener('click', () => banner.remove());
    }

    container.insertBefore(banner, container.firstChild);
  }

  function evaluateCompletedAssistantTurn(messageNode) {
    if (!messageNode || !document.contains(messageNode)) return;
    if (messageNode.dataset.aiGovInboundScanned === 'true') return;

    const responseText = extractAssistantMessageText(messageNode);
    if (!responseText || responseText.length < 10) return;

    messageNode.dataset.aiGovInboundScanned = 'true';

    safeSendMessage(
      {
        type: 'ANALYZE_INBOUND_RESPONSE',
        payload: {
          responseText,
          destinationDomain: window.location.hostname,
          sessionId: getActiveSessionId()
        }
      },
      (response) => {
        if (!response || !response.success || !response.data) return;
        if (response.data.isEliciting) {
          injectInboundComplianceBanner(messageNode, response.data);
        }
      }
    );
  }

  /**
   * Low-overhead periodic monitor (450ms) implementing Stream-End Debouncing.
   * Zero analysis runs during active token streaming. Scans exclusively upon stream completion.
   */
  function startInboundStreamMonitor() {
    let wasStreaming = false;
    let settleTimer = null;
    let lastCandidateNode = null;
    let lastCandidateLen = 0;
    let stableTicks = 0;

    // Mark pre-existing historical turns on initial page boot so old chats are untouched unless new responses stream in
    const initialNodes = getAssistantMessageNodes();
    initialNodes.forEach(node => {
      const txt = extractAssistantMessageText(node);
      if (txt.length > 0) {
        node.dataset.aiGovInboundScanned = 'true';
      }
    });

    setInterval(() => {
      try {
        const currentlyStreaming = isPlatformStreaming();

        if (currentlyStreaming) {
          wasStreaming = true;
          stableTicks = 0;
          if (settleTimer) {
            clearTimeout(settleTimer);
            settleTimer = null;
          }
          return;
        }

        // 1. Primary Transition: Active Streaming -> Stream Complete
        if (wasStreaming && !currentlyStreaming) {
          wasStreaming = false;
          if (settleTimer) clearTimeout(settleTimer);
          settleTimer = setTimeout(() => {
            settleTimer = null;
            if (isPlatformStreaming()) return;
            const nodes = getAssistantMessageNodes();
            const latestNode = nodes.length > 0 ? nodes[nodes.length - 1] : null;
            if (latestNode) {
              evaluateCompletedAssistantTurn(latestNode);
            }
          }, 350);
          return;
        }

        // 2. Settled-Response Fallback (for ultra-fast responses finishing between 450ms polls)
        const nodes = getAssistantMessageNodes();
        const latestNode = nodes.length > 0 ? nodes[nodes.length - 1] : null;
        if (latestNode && latestNode.dataset.aiGovInboundScanned !== 'true') {
          const currentLen = extractAssistantMessageText(latestNode).length;
          if (currentLen >= 10 && latestNode === lastCandidateNode && currentLen === lastCandidateLen) {
            stableTicks++;
            if (stableTicks >= 2) {
              evaluateCompletedAssistantTurn(latestNode);
              stableTicks = 0;
            }
          } else {
            lastCandidateNode = latestNode;
            lastCandidateLen = currentLen;
            stableTicks = 0;
          }
        }
      } catch (err) {
        console.warn('[AI Governance] Stream lifecycle check warning:', err);
      }
    }, 450);
  }

  // Attach all submission and file upload listeners and inbound stream monitor
  attachInterceptors();
  startInboundStreamMonitor();

})();
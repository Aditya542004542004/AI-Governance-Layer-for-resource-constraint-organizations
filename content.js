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
  let activeFileScanCount = 0;
  const fileScanButtonLocks = new Map();
  let hasUnverifiedAttachment = false;
  let lastProcessedPrompt = '';
  let lastProcessedTime = 0;
  let promptRequestGeneration = 0;
  let lastInteractedFileInput = null;

  let seThemeMode = 'system';

  function seResolvedTheme() {
    if (seThemeMode === 'light' || seThemeMode === 'dark') return seThemeMode;
    try {
      return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    } catch (_) {
      return 'dark';
    }
  }

  function applySeTheme(element) {
    if (!element) return element;
    element.setAttribute('data-theme', seResolvedTheme());
    return element;
  }

  function refreshSeTheme() {
    document
      .querySelectorAll('.ai-gov-modal-overlay, .ai-gov-status-chip, .ai-gov-inbound-banner')
      .forEach((element) => element.setAttribute('data-theme', seResolvedTheme()));
  }

  try {
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get({ themeMode: 'system' }, (data) => {
        seThemeMode = (data && data.themeMode) || 'system';
        refreshSeTheme();
      });
      if (chrome.storage.onChanged) {
        chrome.storage.onChanged.addListener((changes, area) => {
          if (area !== 'local' || !changes.themeMode) return;
          seThemeMode = changes.themeMode.newValue || 'system';
          refreshSeTheme();
        });
      }
    }
    const colorScheme = window.matchMedia('(prefers-color-scheme: light)');
    if (colorScheme.addEventListener) {
      colorScheme.addEventListener('change', refreshSeTheme);
    } else if (colorScheme.addListener) {
      colorScheme.addListener(refreshSeTheme);
    }
  } catch (_) {}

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
        if (typeof runLocalGovernanceFallback !== 'function') {
          callback({ success: false, error: 'Local security fallback is unavailable.' });
          return;
        }
        runLocalGovernanceFallback(message).then(callback).catch((err) => {
          callback({ success: false, error: err?.message || String(err) });
        });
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
      if (hasUnverifiedAttachment) {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        showStatusChip('Remove or rescan the unverified attachment before sending.');
        return;
      }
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
      if (hasUnverifiedAttachment) {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        showStatusChip('Remove or rescan the unverified attachment before sending.');
        return;
      }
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
      if (hasUnverifiedAttachment) {
        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();
        showStatusChip('Remove or rescan the unverified attachment before sending.');
        return;
      }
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

    if (hasUnverifiedAttachment) {
      event.preventDefault();
      event.stopPropagation();
      event.stopImmediatePropagation();
      showStatusChip('Remove or rescan the unverified attachment before sending.');
      return;
    }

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
    const files = [];
    while (true) {
      const entries = await new Promise((resolve, reject) => {
        reader.readEntries(resolve, reject);
      });
      if (entries.length === 0) break;

      for (const ent of entries) {
        if (ent.isFile) {
          const file = await new Promise((resolve, reject) => {
            ent.file(resolve, reject);
          });
          if (!file) throw new Error('A dropped file could not be read.');
          files.push(file);
        } else if (ent.isDirectory) {
          const subFiles = await readDirectoryEntries(ent);
          files.push(...subFiles);
        } else {
          throw new Error('A dropped directory entry could not be verified.');
        }
      }
    }
    return files;
  }

  async function resolveTransferFiles(dataTransfer) {
    if (!dataTransfer) return [];

    const items = dataTransfer.items ? Array.from(dataTransfer.items) : [];
    const entries = items.map((item) => {
      if (item.kind !== 'file') return null;
      const entry = item.webkitGetAsEntry ? item.webkitGetAsEntry() : null;
      return {
        entry,
        file: entry && entry.isDirectory ? null : item.getAsFile()
      };
    });
    const fallbackFiles = dataTransfer.files ? Array.from(dataTransfer.files) : [];
    const results = [];

    for (const item of entries) {
      if (!item) continue;
      if (item.entry && item.entry.isDirectory) {
        results.push(...await readDirectoryEntries(item.entry));
      } else if (item.entry && !item.entry.isFile) {
        throw new Error('A dropped file entry could not be verified.');
      } else if (item.file) {
        results.push(item.file);
      } else {
        throw new Error('A dropped file could not be read.');
      }
    }

    return results.length > 0 ? results : fallbackFiles;
  }

  function lockFileScan(sendBtn) {
    activeFileScanCount += 1;
    isScanningActive = true;
    if (!sendBtn) return;

    let lock = fileScanButtonLocks.get(sendBtn);
    if (!lock) {
      lock = { count: 0, wasDisabled: sendBtn.disabled };
      fileScanButtonLocks.set(sendBtn, lock);
    }
    lock.count += 1;
    sendBtn.disabled = true;
    sendBtn.setAttribute('data-ai-gov-disabled', 'true');
  }

  function unlockFileScan(sendBtn) {
    activeFileScanCount = Math.max(0, activeFileScanCount - 1);
    isScanningActive = activeFileScanCount > 0;

    if (sendBtn) {
      const lock = fileScanButtonLocks.get(sendBtn);
      if (lock) {
        lock.count -= 1;
        if (lock.count <= 0) {
          if (!lock.wasDisabled) sendBtn.disabled = false;
          sendBtn.removeAttribute('data-ai-gov-disabled');
          fileScanButtonLocks.delete(sendBtn);
        }
      }
    }
    if (activeFileScanCount === 0) {
      removeStatusChip();
      removeFileCheckingOverlay();
    }
  }

  function handleFileInputChange(event) {
    if (isBypassingInterception) return;

    const target = event.target;
    if (target && target.tagName === 'INPUT' && target.type === 'file' &&
        (!target.files || target.files.length === 0) && target === lastInteractedFileInput) {
      hasUnverifiedAttachment = false;
      return;
    }
    if (target && target.tagName === 'INPUT' && target.type === 'file' && target.files && target.files.length > 0) {
      lastInteractedFileInput = target;
      const files = Array.from(target.files);
      event.preventDefault();
      event.stopPropagation();
      event.stopImmediatePropagation();
      processFileGovernance(files, target, 'change');
    }
  }

  function handleDragOver(event) {
    if (isBypassingInterception) return;
    if (event.dataTransfer && event.dataTransfer.types && event.dataTransfer.types.includes('Files')) {
      // Allow drag visually
    }
  }

  function handleFileDrop(event) {
    if (isBypassingInterception) return;

    if (!event.dataTransfer || !Array.from(event.dataTransfer.types || []).includes('Files')) return;

    event.preventDefault();
    event.stopPropagation();
    event.stopImmediatePropagation();
    resolveTransferFiles(event.dataTransfer).then((files) => {
      if (files.length === 0) throw new Error('No verifiable files were found in the drop.');
      processFileGovernance(files, event.target, 'drop');
    }).catch((error) => {
      console.error('[AI Governance] Dropped files could not be resolved; original files remain blocked:', error);
      showSecurityErrorModal('Dropped files could not be verified for security screening.', {
        retry: () => {
          const fileInput = document.querySelector('input[type="file"]');
          if (fileInput) {
            fileInput.click();
          } else {
            showStatusChip('Please drop the files again to retry security screening.');
            setTimeout(removeStatusChip, 5000);
          }
        }
      });
    });
  }

  function handleFilePaste(event) {
    if (isBypassingInterception) return;

    if (event.clipboardData && event.clipboardData.files && event.clipboardData.files.length > 0) {
      const files = Array.from(event.clipboardData.files);
      event.preventDefault();
      event.stopPropagation();
      event.stopImmediatePropagation();
      processFileGovernance(files, event.target, 'paste');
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
      applySeTheme(chip);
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

    if (targetElement && targetElement.tagName === 'INPUT' && targetElement.type === 'file') {
      if (!clearFileInputSelection(targetElement)) {
        hasUnverifiedAttachment = true;
        showSecurityErrorModal('The selected original file could not be removed from the upload control before screening.', {
          fileName: files.map(file => file.name).join(', '),
          retry: () => processFileGovernance(files, targetElement, eventType)
        });
        return;
      }
      hasUnverifiedAttachment = false;
    }
    const sendBtn = findSendButton();
    lockFileScan(sendBtn);

    let scanLocked = true;
    const unlockScanningState = () => {
      if (!scanLocked) return;
      scanLocked = false;
      unlockFileScan(sendBtn);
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
        showSecurityErrorModal('Image file could not be read for security screening.', {
          fileName: file.name,
          retry: () => processFileGovernance(files, targetElement, eventType)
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
          dispatchGovernanceDecision(response, {
            kind: 'image',
            onInvalid: () => showSecurityErrorModal(response?.error || 'Image security analysis failed or returned an invalid decision.', {
              fileName: file.name,
              retry: () => processFileGovernance(files, targetElement, eventType)
            }),
            onDecision: (data) => handleImageDecision(data)
          });
        }
      );

      async function handleImageDecision(data) {
          if (data.degradedMode) {
            showStatusChip(`Image scan is running in ${data.degradedMode} mode.`);
            setTimeout(removeStatusChip, 3000);
          }
          if (data.action === 'allow') {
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
                try {
                  if (typeof redactImageFile !== 'function') throw new Error('Image redaction engine is unavailable.');
                  const fileToAttach = await redactImageFile(file, data.regexMatches, data.ocrResult);
                  if (!isVerifiedRedactedImage(file, fileToAttach)) {
                    throw new Error('Image redaction could not be verified.');
                  }
                  removeStatusChip();
                  dispatchOriginalFileAttach([fileToAttach], targetElement, eventType);
                } catch (redactErr) {
                  console.error('[AI Governance] Image redaction failed; original image remains blocked:', redactErr);
                  removeStatusChip();
                  showSecurityErrorModal('Image redaction failed or could not be verified.', {
                    fileName: file.name,
                    retry: () => processFileGovernance(files, targetElement, eventType)
                  });
                }
              },
              onDismiss: () => {}
            });
          }
      }
      return;
    }

    const extractedFilesData = [];

    try {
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
    } catch (extractionError) {
      unlockScanningState();
      showSecurityErrorModal('One or more files could not be extracted for security screening.', {
        fileName: files.map(file => file.name).join(', '),
        retry: () => processFileGovernance(files, targetElement, eventType)
      });
      console.error('[AI Governance] File extraction failed; original files remain blocked:', extractionError);
      return;
    }

    const analyzableFiles = extractedFilesData;
    if (analyzableFiles.length !== files.length ||
        analyzableFiles.some(item => item.extractedData.isFolderOrDirectory)) {
      unlockScanningState();
      showSecurityErrorModal('One or more selected files could not be verified for attachment.', {
        fileName: files.map(file => file.name).join(', '),
        retry: () => processFileGovernance(files, targetElement, eventType)
      });
      return;
    }

    safeSendMessage(
      {
        type: 'ANALYZE_BATCH_FILES',
        payload: {
          files: analyzableFiles.map(item => ({ extractedData: item.extractedData })),
          destinationDomain: window.location.hostname
        }
      },
      (response) => {
        unlockScanningState();
        dispatchGovernanceDecision(response, {
          kind: 'batch',
          expectedFileCount: analyzableFiles.length,
          expectedFileNames: analyzableFiles.map(item => item.extractedData.fileName),
          onInvalid: () => showSecurityErrorModal(response?.error || 'File security analysis failed or returned an invalid decision.', {
            fileName: files.map(file => file.name).join(', '),
            retry: () => processFileGovernance(files, targetElement, eventType)
          }),
          onDecision: data => handleBatchDecision(data)
        });
      }
    );

    async function handleBatchDecision(data) {
        if (data.degradedMode) {
          showStatusChip(`File scan is running in ${data.degradedMode} mode.`);
          setTimeout(removeStatusChip, 3000);
        }
        const fileResults = data.fileResults;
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
          const redactIndex = fileResults.findIndex(r => r.action === 'redact');
          const redactFile = fileResults[redactIndex];
          showGovernanceModal({
            action: 'redact',
            fileName: redactFile.fileName || files[0].name,
            riskScore: data.riskScore || redactFile.riskScore,
            explanation: data.explanation || redactFile.explanation,
            reasons: data.reasons || redactFile.reasons,
            onRedactAndResend: async () => {
              const processedFiles = [];
              try {
                for (let i = 0; i < analyzableFiles.length; i++) {
                  const item = analyzableFiles[i];
                  const result = fileResults[i];
                  if (result.action === 'allow') {
                    processedFiles.push(item.file);
                    continue;
                  }

                  showStatusChip(`Creating sanitized copy of ${item.file.name}...`);
                  if (isImageFile(item.file)) {
                    if (typeof redactImageFile !== 'function') throw new Error('Image redaction engine is unavailable.');
                    const sanitized = await redactImageFile(item.file, result.regexMatches, item.extractedData.ocrResult || {});
                    if (!isVerifiedRedactedImage(item.file, sanitized)) {
                      throw new Error(`Image redaction could not be verified for ${item.file.name}.`);
                    }
                    processedFiles.push(sanitized);
                    continue;
                  }

                  const sanitizedText = redactTextWithMatches(item.extractedData.text || '', result.regexMatches);
                  if (!sanitizedText) {
                    throw new Error(`Document redaction could not be verified for ${item.file.name}.`);
                  }
                  const baseName = item.file.name.replace(/\.[^.]+$/, '');
                  processedFiles.push(new File(
                    [sanitizedText],
                    `${baseName}.redacted.txt`,
                    { type: 'text/plain;charset=utf-8', lastModified: Date.now() }
                  ));
                }
                removeStatusChip();
                if (processedFiles.length !== analyzableFiles.length) {
                  throw new Error('The sanitized attachment set did not match the scanned file set.');
                }
                dispatchOriginalFileAttach(processedFiles, targetElement, eventType);
              } catch (redactionError) {
                console.error('[AI Governance] Attachment redaction failed; originals remain blocked:', redactionError);
                removeStatusChip();
                showSecurityErrorModal('One or more files could not be safely redacted. No original files were attached.', {
                  fileName: files.map(file => file.name).join(', '),
                  retry: () => processFileGovernance(files, targetElement, eventType)
                });
              }
            },
            onDismiss: () => {}
          });
        } else {
          dispatchOriginalFileAttach(analyzableFiles.map(item => item.file), targetElement, eventType);
        }
    }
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
  function processPromptSubmission(promptText, inputEl, forceRetry = false) {
    const now = Date.now();
    // Deduplication check: ignore duplicate evaluation within 1500ms for exact same text
    if (!forceRetry && promptText === lastProcessedPrompt && (now - lastProcessedTime) < 1500) {
      console.log('[AI Governance] Skipping duplicate evaluation request within 1500ms window.');
      return;
    }
    lastProcessedPrompt = promptText;
    lastProcessedTime = now;
    const requestGeneration = ++promptRequestGeneration;
    const retryCurrentPrompt = () => {
      const currentInput = (inputEl && document.contains(inputEl)) ? inputEl : findPromptInput();
      const currentText = getInputValue(currentInput);
      if (currentInput && currentText.trim()) processPromptSubmission(currentText, currentInput, true);
    };
    const isCurrentPrompt = (expectedText = promptText) =>
      requestGeneration === promptRequestGeneration &&
      inputEl && document.contains(inputEl) &&
      getInputValue(inputEl) === expectedText;

    safeSendMessage(
      {
        type: 'ANALYZE_PROMPT',
        payload: {
          promptText: promptText,
          destinationDomain: window.location.hostname
        }
      },
      (response) => {
        if (requestGeneration !== promptRequestGeneration) return;
        if (!isCurrentPrompt()) {
          showSecurityErrorModal('The prompt changed while security analysis was running. Review it and retry the security check.', {
            retry: retryCurrentPrompt
          });
          return;
        }
        const isValid = dispatchGovernanceDecision(response, {
          kind: 'prompt',
          originalText: promptText,
          onInvalid: () => showSecurityErrorModal(response?.error || 'The security check did not return a valid decision.', {
            retry: retryCurrentPrompt
          }),
          onDecision: (decision) => handlePromptDecision(decision)
        });
        if (!isValid) {
          console.error('[AI Governance] Prompt submission blocked because analysis failed or returned an invalid decision.', response?.error);
        }
      }
    );

    function handlePromptDecision(data) {
        const requireCurrentPrompt = () => {
          if (isCurrentPrompt()) return true;
          showSecurityErrorModal('The prompt changed after security analysis. Nothing was submitted.', {
            retry: retryCurrentPrompt
          });
          return false;
        };
        if (data.degradedMode) {
          showStatusChip(`Security scan is running in ${data.degradedMode} mode.`);
          setTimeout(removeStatusChip, 3000);
        }

        const handleSyntheticReplace = () => {
          if (!requireCurrentPrompt()) return;
          const anonResult = (typeof generateSyntheticReplacement === 'function')
            ? generateSyntheticReplacement(promptText, data.regexMatches || [], data.llmResult || {})
            : null;
          const syntheticText = (anonResult && anonResult.syntheticText)
            ? anonResult.syntheticText
            : redactTextWithMatches(promptText, data.regexMatches);
          if (!syntheticText || syntheticText === promptText || containsAnyMatch(syntheticText, data.regexMatches)) {
            showSecurityErrorModal('Sensitive prompt data could not be safely replaced. Nothing was submitted.', {
              retry: retryCurrentPrompt
            });
            return;
          }
          const replacedCount = anonResult ? anonResult.replacementsCount : (data.regexMatches || []).length;

          const activeInput = (inputEl && document.contains(inputEl)) ? inputEl : findPromptInput();
          if (!activeInput || !setInputValue(activeInput, syntheticText) ||
              getInputValue(activeInput) !== syntheticText) {
            showSecurityErrorModal('The sanitized prompt could not be applied to the editor. Nothing was submitted.', {
              retry: retryCurrentPrompt
            });
            return;
          }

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
          }, (response) => {
            if (!response || response.success !== true) {
              showStatusChip('Prompt was sanitized, but the conversation record could not be saved.');
              setTimeout(removeStatusChip, 5000);
            }
          });

          setTimeout(() => {
            if (requestGeneration === promptRequestGeneration &&
                getInputValue(activeInput) === syntheticText) {
              dispatchOriginalSubmission(activeInput);
            } else {
              showSecurityErrorModal('The sanitized prompt changed before it could be submitted.', {
                retry: retryCurrentPrompt
              });
            }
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
              if (!requireCurrentPrompt()) return;
              const textToSubmit = redactTextWithMatches(promptText, data.regexMatches);
              const activeInput = (inputEl && document.contains(inputEl)) ? inputEl : findPromptInput();
              if (!textToSubmit || textToSubmit !== data.redactedText || !activeInput ||
                  !setInputValue(activeInput, textToSubmit) ||
                  getInputValue(activeInput) !== textToSubmit ||
                  containsAnyMatch(textToSubmit, data.regexMatches)) {
                showSecurityErrorModal('Prompt redaction could not be verified. Nothing was submitted.', {
                  retry: retryCurrentPrompt
                });
                return;
              }
              // Allow React 18 / Lexical 120ms to process state reconciliation and update composer state
              setTimeout(() => {
                if (requestGeneration === promptRequestGeneration &&
                    getInputValue(activeInput) === textToSubmit) {
                  dispatchOriginalSubmission(activeInput);
                } else {
                  showSecurityErrorModal('The sanitized prompt changed before it could be submitted.', {
                    retry: retryCurrentPrompt
                  });
                }
              }, 120);
            },
            onDismiss: () => {
              // Simply focus input area for user to edit manually. Do NOT submit.
              if (inputEl && typeof inputEl.focus === 'function') inputEl.focus();
            }
          });
        } else {
          // Action = 'allow'
          if (requireCurrentPrompt()) dispatchOriginalSubmission(inputEl);
        }
    }
  }

  function showSecurityErrorModal(message, { fileName, retry } = {}) {
    showGovernanceModal({
      action: 'block',
      title: 'Security Check Failed',
      primaryActionLabel: 'Retry Security Check',
      fileName,
      riskScore: 0,
      explanation: `${message} For safety, the original content was not submitted.`,
      reasons: ['Security decision unavailable or invalid.'],
      onRetry: retry,
      onDismiss: () => {}
    });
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
    applySeTheme(overlay);
    document.body.appendChild(overlay);
  }

  function removeFileCheckingOverlay() {
    const existing = document.getElementById('ai-gov-checking-root');
    if (existing) existing.remove();
  }

  function showGovernanceModal({
    action,
    title,
    primaryActionLabel,
    fileName,
    riskScore,
    explanation,
    reasons,
    regexMatches,
    onRedactAndResend,
    onReplaceWithSynthetic,
    onRetry,
    onDismiss
  }) {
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
      primaryButtonText = isImageAttachment ? 'Blackout Sensitive Data & Upload' : 'Upload Sanitized Text Copy';
      secondaryButtonText = isBlock ? 'Understand & Cancel Attachment' : 'Cancel Attachment';
    } else if (!isBlock) {
      secondaryButtonText = 'Keep & Edit Manually';
    }

    overlay.innerHTML = `
      <div class="ai-gov-modal-card">
        <div class="ai-gov-modal-header ${action}">
          <div class="ai-gov-title-wrapper">
            <span class="ai-gov-badge ${action}">${action}</span>
            <h3 class="ai-gov-modal-title">${escapeHtml(title || 'AI Governance Guardrail')}</h3>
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
          ${onRetry ? `
            <button id="ai-gov-btn-retry" class="ai-gov-btn ai-gov-btn-primary">${escapeHtml(primaryActionLabel || 'Retry')}</button>
          ` : ''}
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

    applySeTheme(overlay);
    document.body.appendChild(overlay);

    document.getElementById('ai-gov-btn-close').addEventListener('click', () => {
      overlay.remove();
      if (onDismiss) onDismiss();
    });

    const retryBtn = document.getElementById('ai-gov-btn-retry');
    if (retryBtn && onRetry) {
      retryBtn.addEventListener('click', () => {
        overlay.remove();
        onRetry();
      });
    }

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
    applySeTheme(banner);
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
        if (!response || !response.success || !response.data) {
          showStatusChip('Inbound response monitoring is unavailable; this response was not verified.');
          setTimeout(removeStatusChip, 5000);
          return;
        }
        if (response.data.isEliciting) {
          injectInboundComplianceBanner(messageNode, response.data);
          if (response.data.auditLogged !== true || response.data.conversationLogged === false) {
            showStatusChip('An elicitation warning was detected, but its local audit record could not be saved.');
            setTimeout(removeStatusChip, 5000);
          }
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
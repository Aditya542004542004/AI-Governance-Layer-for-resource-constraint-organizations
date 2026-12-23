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

  let approvedPromptDispatch = null;
  let approvedFileDispatch = null;
  let activePromptInspectionKey = '';
  let activePromptInspectionAt = 0;
  let isScanningActive = false;
  let lastInteractedFileInput = null;

  console.log('[AI Governance] Content script active with File Upload Governance on:', window.location.hostname);

  const EXCLUDED_CONTAINER_SELECTOR = [
    '#ai-gov-modal-root',
    '#ai-gov-checking-root',
    '#ai-gov-status-chip-root',
    'dialog',
    '[role="dialog"]',
    '[aria-modal="true"]',
    '[role="alertdialog"]',
    '[role="alert"]',
    'nav',
    'aside',
    'header',
    'footer'
  ].join(', ');

  const CONVERSATION_TURN_SELECTOR = [
    '[data-message-author-role="assistant"]',
    '[data-testid^="conversation-turn"]',
    'article[data-testid*="turn"]',
    'model-response',
    '.response-container',
    '[data-test-id*="response"]',
    '[data-testid="assistant-message"]',
    '.font-claude-response',
    '.font-claude-message',
    '[data-test-render-count]',
    '[class*="assistant-turn"]',
    '[class*="message-turn"]'
  ].join(', ');

  const USER_TURN_SELECTOR = [
    '[data-message-author-role="user"]',
    '[data-testid="user-message"]',
    'user-query',
    '.query-content',
    '[data-test-id*="query"]',
    '.font-user-message',
    '[class*="user-message"]',
    '[class*="user-turn"]'
  ].join(', ');

  const ALL_TURN_SELECTOR = [
    '[data-message-author-role="user"]',
    '[data-message-author-role="assistant"]',
    '[data-testid="user-message"]',
    '[data-testid="assistant-message"]',
    'user-query',
    'model-response',
    '.font-user-message',
    '.font-claude-response',
    '.font-claude-message'
  ].join(', ');

  function normalizeControlText(value) {
    return String(value || '').replace(/\s+/g, ' ').trim().toLowerCase();
  }

  function getButtonLabelInfo(button) {
    if (!button) return { text: '', ariaLabel: '', title: '', dataTestId: '' };
    const rawText = (button.innerText !== undefined && button.innerText !== '') ? button.innerText : button.textContent;
    return {
      text: normalizeControlText(rawText),
      ariaLabel: normalizeControlText(button.getAttribute ? button.getAttribute('aria-label') : ''),
      title: normalizeControlText(button.getAttribute ? button.getAttribute('title') : ''),
      dataTestId: normalizeControlText(
        button.getAttribute
          ? (button.getAttribute('data-testid') || button.getAttribute('data-test-id'))
          : ''
      )
    };
  }

  function isExcludedControlContainer(el) {
    if (!el) return true;
    if (typeof el.closest === 'function' && el.closest(EXCLUDED_CONTAINER_SELECTOR)) {
      return true;
    }

    let curr = el;
    let steps = 0;
    while (curr && curr !== document.body && curr !== document.documentElement && steps < 10) {
      const tag = (curr.tagName || '').toUpperCase();
      if (tag === 'MAIN' || (curr.getAttribute && curr.getAttribute('role') === 'main')) {
        break;
      }
      const attrBlob = [
        curr.id || '',
        typeof curr.className === 'string' ? curr.className : '',
        curr.getAttribute ? (curr.getAttribute('data-testid') || '') : '',
        curr.getAttribute ? (curr.getAttribute('data-test-id') || '') : '',
        curr.getAttribute ? (curr.getAttribute('aria-label') || '') : ''
      ].join(' ').toLowerCase();

      if (/\b(settings?|preferences?|profile|memory|custom-instructions?|account|billing|toast|error-dialog|error-banner|error-card|error-modal|auth-modal|login)\b/.test(attrBlob)) {
        return true;
      }
      curr = curr.parentElement;
      steps++;
    }
    return false;
  }

  function isMainComposerElement(el) {
    if (!el) return false;
    if (el.id === 'prompt-textarea') return true;
    if (typeof el.closest === 'function' && el.closest('#prompt-textarea')) return true;
    const hostname = window.location.hostname;
    if (hostname.includes('gemini.google.com') && typeof el.closest === 'function' && el.closest('rich-textarea')) {
      return !el.closest(USER_TURN_SELECTOR);
    }
    return false;
  }

  function findFirstBottomEditable(selectors) {
    for (const sel of selectors) {
      const els = typeof document.querySelectorAll === 'function'
        ? Array.from(document.querySelectorAll(sel))
        : [];
      for (const el of els) {
        const insideTurn = typeof el.closest === 'function' && (el.closest(USER_TURN_SELECTOR) || el.closest(CONVERSATION_TURN_SELECTOR));
        if (!insideTurn && !isExcludedControlContainer(el)) {
          return el;
        }
      }
    }
    return null;
  }

  function findBottomPromptInput() {
    const hostname = window.location.hostname;

    if (hostname.includes('chatgpt.com') || hostname.includes('openai.com')) {
      return findFirstBottomEditable([
        '#prompt-textarea',
        'textarea[tabindex="0"]',
        'div[contenteditable="true"]'
      ]);
    }

    if (hostname.includes('gemini.google.com')) {
      return findFirstBottomEditable([
        'rich-textarea div[contenteditable="true"]',
        'div.ql-editor[contenteditable="true"]',
        'rich-textarea p',
        'div[contenteditable="true"]',
        '.input-area textarea',
        'textarea'
      ]);
    }

    if (hostname.includes('claude.ai')) {
      return findFirstBottomEditable([
        'fieldset div[contenteditable="true"]',
        'div[contenteditable="true"]'
      ]);
    }

    return findFirstBottomEditable(['textarea', 'div[contenteditable="true"]']);
  }

  function isEditableElement(el) {
    if (!el) return false;
    if (el.disabled || (el.getAttribute && el.getAttribute('aria-disabled') === 'true') || el.readOnly) {
      return false;
    }
    return el.tagName === 'TEXTAREA' ||
           el.isContentEditable === true ||
           (el.getAttribute && el.getAttribute('contenteditable') === 'true');
  }

  /**
   * Resolves an inline message edit box associated with a Save / Save & Submit / Update / Send button.
   * Returns null for unrelated Save buttons (Settings, dialogs, profile forms, etc.).
   */
  function findInlineEditContext(button) {
    if (!button || isExcludedControlContainer(button)) return null;

    const { text, ariaLabel, dataTestId } = getButtonLabelInfo(button);
    const matchesEditText =
      text === 'save' ||
      text === 'save & submit' ||
      text === 'save and submit' ||
      text === 'update' ||
      text === 'send' ||
      text === 'submit';
    const matchesEditAttr =
      /^(save(\s*(&|and)\s*submit)?|update|save edit|submit edit|send edit|send)$/.test(ariaLabel) ||
      /^(save|save-submit|save-and-submit|update|edit-submit|edit-save|send-edit)/.test(dataTestId);

    if (!matchesEditText && !matchesEditAttr) return null;

    let curr = button.parentElement;
    let depth = 0;
    while (curr && curr !== document.body && curr !== document.documentElement && depth < 7) {
      const tag = (curr.tagName || '').toUpperCase();
      if (tag === 'MAIN' || (curr.getAttribute && curr.getAttribute('role') === 'main')) {
        break;
      }
      if (isExcludedControlContainer(curr)) {
        return null;
      }

      // Stop if this ancestor spans multiple conversation turns
      const nestedTurns = typeof curr.querySelectorAll === 'function'
        ? curr.querySelectorAll('[data-message-author-role], [data-testid^="conversation-turn"], model-response, [data-testid="assistant-message"], user-query')
        : [];
      if (nestedTurns.length > 1) {
        break;
      }

      // Non-edit settings/profile forms commonly contain text/email/password inputs or selects
      const formInputs = typeof curr.querySelectorAll === 'function'
        ? Array.from(curr.querySelectorAll('input, select')).filter(inp => {
            const t = ((inp.getAttribute && inp.getAttribute('type')) || inp.type || 'text').toLowerCase();
            return t !== 'hidden' && t !== 'file';
          })
        : [];
      if (formInputs.length > 0) {
        curr = curr.parentElement;
        depth++;
        continue;
      }

      const editables = typeof curr.querySelectorAll === 'function'
        ? Array.from(curr.querySelectorAll('textarea, [contenteditable="true"]')).filter(el => {
            return isEditableElement(el) && !isMainComposerElement(el);
          })
        : [];

      if (editables.length === 1) {
        const candidateInput = editables[0];
        const insideTurnOrEdit = Boolean(
          (typeof curr.closest === 'function' && curr.closest(
            '[data-message-author-role="user"], [data-testid="user-message"], user-query, [data-testid^="conversation-turn"], article, [class*="edit"], [data-testid*="edit"], [class*="message"], [class*="turn"]'
          )) ||
          (typeof curr.matches === 'function' && curr.matches(
            '[data-message-author-role="user"], [data-testid="user-message"], user-query, [data-testid^="conversation-turn"], article, [class*="edit"], [data-testid*="edit"], [class*="message"], [class*="turn"]'
          ))
        );

        const hasCancelSibling = typeof curr.querySelectorAll === 'function' &&
          Array.from(curr.querySelectorAll('button, [role="button"]')).some(b => {
            if (b === button) return false;
            const info = getButtonLabelInfo(b);
            return info.text === 'cancel' || info.ariaLabel === 'cancel';
          });

        // For bare "Send"/"Submit", require an explicit turn/edit/cancel context AND confirm candidateInput isn't the bottom composer
        const bottomComposer = findBottomPromptInput();
        const isDistinctFromBottom = !bottomComposer || candidateInput !== bottomComposer;

        if (isDistinctFromBottom && (insideTurnOrEdit || hasCancelSibling)) {
          return {
            kind: 'edit',
            inputEl: candidateInput,
            submitButton: button
          };
        }
      }

      curr = curr.parentElement;
      depth++;
    }

    return null;
  }

  function findInlineEditButtonForInput(inputEl) {
    if (!inputEl || isMainComposerElement(inputEl)) return null;
    let curr = inputEl.parentElement;
    let depth = 0;
    while (curr && curr !== document.body && curr !== document.documentElement && depth < 6) {
      if (isExcludedControlContainer(curr)) return null;
      const buttons = typeof curr.querySelectorAll === 'function'
        ? Array.from(curr.querySelectorAll('button, [role="button"]'))
        : [];
      for (const btn of buttons) {
        const ctx = findInlineEditContext(btn);
        if (ctx && ctx.inputEl === inputEl) {
          return btn;
        }
      }
      curr = curr.parentElement;
      depth++;
    }
    return null;
  }

  function isMainSendButton(button) {
    if (!button || isExcludedControlContainer(button)) return false;
    const { text, ariaLabel, dataTestId } = getButtonLabelInfo(button);
    const btnType = normalizeControlText(button.getAttribute ? button.getAttribute('type') : '');

    if (
      dataTestId.includes('send') ||
      dataTestId.includes('submit') ||
      ariaLabel.includes('send') ||
      ariaLabel.includes('submit') ||
      (button.classList && (button.classList.contains('send-button') || button.classList.contains('send-button-container')))
    ) {
      return true;
    }

    const bottomComposer = findBottomPromptInput();
    const buttonForm = typeof button.closest === 'function' ? button.closest('form') : null;
    const composerForm = bottomComposer && typeof bottomComposer.closest === 'function' ? bottomComposer.closest('form') : null;

    if (btnType === 'submit') {
      if (buttonForm && composerForm && buttonForm === composerForm) {
        return true;
      }
      return false;
    }

    if (text === 'send' || text === 'submit') {
      if (buttonForm && composerForm && buttonForm === composerForm) {
        return true;
      }
      if (bottomComposer && bottomComposer.parentElement && button.parentElement &&
          (bottomComposer.parentElement === button.parentElement || bottomComposer.parentElement.contains(button))) {
        return true;
      }
    }

    return false;
  }

  /**
   * Resolves whether a clicked button submits an inline edited message OR the main prompt composer.
   */
  function resolveSubmissionTarget(target) {
    if (!target) return null;
    const button = typeof target.closest === 'function' ? target.closest('button, [role="button"]') : null;
    if (!button || isExcludedControlContainer(button)) return null;

    // 1. Inline edited message Save / Save & Submit / Update / Send takes priority
    const editCtx = findInlineEditContext(button);
    if (editCtx) {
      return editCtx;
    }

    // 2. Main composer send button
    if (isMainSendButton(button)) {
      const bottomInput = findBottomPromptInput() || findPromptInput();
      if (!bottomInput) return null;
      return {
        kind: 'prompt',
        inputEl: bottomInput,
        submitButton: button
      };
    }

    return null;
  }

  function findConversationTurnForButton(button) {
    if (!button || isExcludedControlContainer(button)) return null;
    if (typeof button.closest !== 'function') return null;

    const turnNode = button.closest(CONVERSATION_TURN_SELECTOR);
    if (!turnNode || isExcludedControlContainer(turnNode)) return null;

    // Never match composer buttons accidentally nested inside turn wrappers
    if (button.closest('#prompt-textarea, rich-textarea') || isMainSendButton(button)) {
      return null;
    }

    return turnNode;
  }

  function resolveRegenerateTarget(target) {
    if (!target) return null;
    const button = typeof target.closest === 'function' ? target.closest('button, [role="button"]') : null;
    if (!button || isExcludedControlContainer(button)) return null;

    const { text, ariaLabel, title, dataTestId } = getButtonLabelInfo(button);
    const matchesRegenerateLabel =
      /\bregenerate\b/.test(text) ||
      /\bregenerate\b/.test(ariaLabel) ||
      /\bregenerate\b/.test(title) ||
      /regenerate|retry/.test(dataTestId) ||
      /^(retry|try again)$/.test(text) ||
      /\b(retry|try again)\b/.test(ariaLabel) ||
      /\b(retry|try again)\b/.test(title);

    if (!matchesRegenerateLabel) return null;

    // Strictly require the control to belong to a conversation turn (prevents blocking error dialogs / network retry buttons)
    const turnNode = findConversationTurnForButton(button);
    if (!turnNode) return null;

    return {
      kind: 'regenerate',
      button,
      turnNode
    };
  }

  function isLikelyAvatarImage(img) {
    if (!img) return false;
    const alt = normalizeControlText(img.getAttribute ? img.getAttribute('alt') : '');
    const cls = normalizeControlText(typeof img.className === 'string' ? img.className : '');
    const testId = normalizeControlText(img.getAttribute ? img.getAttribute('data-testid') : '');
    const src = normalizeControlText(img.getAttribute ? img.getAttribute('src') : '');
    return alt === 'user' ||
           alt.includes('avatar') ||
           alt.includes('profile') ||
           cls.includes('avatar') ||
           testId.includes('avatar') ||
           src.includes('avatar');
  }

  function detectTurnAttachments(userTurnNode) {
    if (!userTurnNode || typeof userTurnNode.querySelectorAll !== 'function') {
      return { hasUnreadableAttachment: false, attachmentLabels: [] };
    }

    const labels = new Set();
    const attachmentEls = userTurnNode.querySelectorAll([
      '[data-testid*="attachment"]',
      '[data-testid*="file"]',
      '[class*="attachment"]',
      '[class*="file-chip"]',
      '[class*="file-card"]',
      'uploaded-file',
      'file-chip',
      'a[download]',
      '[aria-label*="attachment" i]',
      '[aria-label*="uploaded" i]',
      'canvas',
      'video',
      'audio',
      'embed',
      'object'
    ].join(', '));

    attachmentEls.forEach(el => {
      const label = (
        (el.getAttribute && (el.getAttribute('aria-label') || el.getAttribute('download') || el.getAttribute('title'))) ||
        el.innerText ||
        el.textContent ||
        el.tagName ||
        'attachment'
      ).replace(/\s+/g, ' ').trim();
      if (label) labels.add(label.slice(0, 80));
    });

    const imgs = userTurnNode.querySelectorAll('img');
    imgs.forEach(img => {
      if (!isLikelyAvatarImage(img)) {
        const alt = (img.getAttribute && img.getAttribute('alt')) || '';
        labels.add(alt ? `image (${alt.slice(0, 50)})` : 'image attachment');
      }
    });

    return {
      hasUnreadableAttachment: labels.size > 0,
      attachmentLabels: Array.from(labels)
    };
  }

  function extractTurnTextClean(userTurnNode) {
    if (!userTurnNode) return '';
    if (typeof userTurnNode.cloneNode === 'function') {
      const clone = userTurnNode.cloneNode(true);
      if (typeof clone.querySelectorAll === 'function') {
        clone.querySelectorAll('button, svg, .ai-gov-inbound-banner, [role="tooltip"], .sr-only').forEach(el => el.remove());
      }
      return ((clone.innerText !== undefined && clone.innerText !== '') ? clone.innerText : (clone.textContent || '')).trim();
    }
    return ((userTurnNode.innerText !== undefined && userTurnNode.innerText !== '') ? userTurnNode.innerText : (userTurnNode.textContent || '')).trim();
  }

  function findPrecedingUserTurnNode(turnNode, button) {
    // 1. Combined turn container (e.g. Gemini .conversation-container holding both user-query and model-response)
    if (turnNode && typeof turnNode.querySelector === 'function') {
      const embeddedUsers = Array.from(turnNode.querySelectorAll(USER_TURN_SELECTOR));
      if (embeddedUsers.length > 0) {
        return embeddedUsers[embeddedUsers.length - 1];
      }
    }

    // 2. Walk ordered conversation nodes to find the user turn immediately preceding the assistant response
    const allNodes = typeof document.querySelectorAll === 'function'
      ? Array.from(document.querySelectorAll(ALL_TURN_SELECTOR))
      : [];

    if (allNodes.length === 0) return null;

    // Identify the assistant turn anchor index matching turnNode / containing button
    let anchorIndex = -1;
    for (let i = 0; i < allNodes.length; i++) {
      const node = allNodes[i];
      if (node === turnNode || (turnNode && turnNode.contains && turnNode.contains(node)) || (node.contains && node.contains(button))) {
        anchorIndex = i;
      }
    }

    if (anchorIndex === -1 && typeof button.compareDocumentPosition === 'function') {
      // Find last message node appearing before the button in DOM order
      for (let i = allNodes.length - 1; i >= 0; i--) {
        const pos = allNodes[i].compareDocumentPosition(button);
        // DOCUMENT_POSITION_FOLLOWING (4) means button follows allNodes[i]
        if (pos & 4) {
          anchorIndex = i;
          break;
        }
      }
    }

    const startSearch = anchorIndex >= 0 ? anchorIndex : allNodes.length - 1;
    for (let i = startSearch; i >= 0; i--) {
      const candidate = allNodes[i];
      if (typeof candidate.matches === 'function' && candidate.matches(USER_TURN_SELECTOR)) {
        return candidate;
      }
    }

    return null;
  }

  /**
   * Extracts the earlier user turn prompt text and attachment flags for a Regenerate/Retry click.
   */
  function extractRegenerateContext(button) {
    const turnNode = findConversationTurnForButton(button);
    if (!turnNode) return null;

    const userTurnNode = findPrecedingUserTurnNode(turnNode, button);
    const sourceText = userTurnNode ? extractTurnTextClean(userTurnNode) : '';
    const { hasUnreadableAttachment, attachmentLabels } = detectTurnAttachments(userTurnNode);

    return {
      button,
      turnNode,
      userTurnNode,
      sourceText,
      hasUnreadableAttachment,
      attachmentLabels
    };
  }

  /**
   * Locates the active AI prompt input box based on domain-specific selectors.
   * @returns {HTMLElement|null}
   */
  function findPromptInput() {
    // Check if active element is already a valid editable prompt/edit box (not inside excluded dialogs/settings)
    if (document.activeElement &&
        isEditableElement(document.activeElement) &&
        !isExcludedControlContainer(document.activeElement)) {
      const parentEditable = (typeof document.activeElement.closest === 'function' && document.activeElement.closest('#prompt-textarea')) || document.activeElement;
      return parentEditable;
    }

    return findBottomPromptInput();
  }

  function isSendButtonElement(target) {
    return Boolean(resolveSubmissionTarget(target));
  }

  function findSendButton(inputEl = null) {
    if (inputEl && !isMainComposerElement(inputEl)) {
      const editBtn = findInlineEditButtonForInput(inputEl);
      if (editBtn) return editBtn;
    }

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
      try {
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

        // Privacy invariant: NEVER write extension audit or prompt data to the host website's IndexedDB during fallback.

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
      } catch (fallbackErr) {
        callback({
          success: false,
          error: (fallbackErr && fallbackErr.message) ? fallbackErr.message : 'Local fallback inspection error.'
        });
      }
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

      // Privacy invariant: NEVER write extension audit or OCR data to the host website's IndexedDB during fallback.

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

      // Privacy invariant: NEVER write conversation turns or response text into host webpage IndexedDB during fallback.

      callback({
        success: true,
        data: inboundResult
      });
    } else if (message.type === 'LOG_CONVERSATION_TURN') {
      // Never persist extension session records into host site IndexedDB when background SW is unreachable.
      callback({ success: true, data: {} });
    } else {
      callback({ success: false, error: `Unsupported fallback message type: ${message.type}` });
    }
  }

  /**
   * Attaches submission and file upload event interceptors.
   */
  function attachInterceptors() {
    // Purge any legacy AIGovernanceDB entries written into this host webpage origin by prior versions
    if (typeof cleanupHostSiteLegacyStorage === 'function') {
      cleanupHostSiteLegacyStorage().catch(() => {});
    }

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

  function stopEvent(event) {
    if (!event) return;
    if (typeof event.preventDefault === 'function') event.preventDefault();
    if (typeof event.stopPropagation === 'function') event.stopPropagation();
    if (typeof event.stopImmediatePropagation === 'function') event.stopImmediatePropagation();
  }

  function showInspectionFailureWarning(title, detail, focusEl = null) {
    const msg = detail ? `${title}: ${detail}` : title;
    console.error('[AI Governance]', msg);
    showStatusChip(`⚠ ${title} — Submission blocked`);
    setTimeout(removeStatusChip, 3500);
    showGovernanceModal({
      action: 'block',
      riskScore: 100,
      explanation: 'Security extraction or inspection encountered an error. To prevent uninspected data leakage, this submission was stopped.',
      reasons: [msg],
      dismissLabel: 'Close',
      onDismiss: () => {
        if (focusEl && typeof focusEl.focus === 'function') focusEl.focus();
      }
    });
  }

  function createFileSignature(files) {
    if (!files || !files.length) return '';
    return Array.from(files)
      .map(f => `${f.name || ''}:${f.size || 0}:${f.type || ''}`)
      .join('|');
  }

  /**
   * Enforces that one-time prompt/edit/regenerate approvals are:
   *  1. Strictly limited to scripted extension dispatches (event.isTrusted === false).
   *  2. Scoped to the exact approved button/input and unchanged source text.
   *  3. Immediately consumed so a second submission or user event is never bypassed.
   */
  function matchesApprovedPromptEvent(event, phase, extra = {}) {
    if (!event || event.isTrusted !== false) return false;
    if (!approvedPromptDispatch) return false;
    if (Date.now() > approvedPromptDispatch.expiresAt) {
      approvedPromptDispatch = null;
      return false;
    }

    const token = approvedPromptDispatch;

    if (phase === 'click') {
      if (!token.allowClick) return false;
      const clickedBtn = extra.button ||
        (event.target && typeof event.target.closest === 'function' ? event.target.closest('button, [role="button"]') : null);
      if (token.submitButton && clickedBtn !== token.submitButton) {
        return false;
      }

      if (token.kind === 'regenerate') {
        try {
          const latest = extractRegenerateContext(token.submitButton);
          if (!latest || latest.sourceText !== token.expectedText) {
            approvedPromptDispatch = null;
            return false;
          }
        } catch (_) {
          approvedPromptDispatch = null;
          return false;
        }
      } else if (token.inputEl) {
        try {
          if (getInputValue(token.inputEl) !== token.expectedText) {
            approvedPromptDispatch = null;
            return false;
          }
        } catch (_) {
          approvedPromptDispatch = null;
          return false;
        }
      }

      token.allowClick = false;
      if (!token.allowSubmit && !token.allowEnter) {
        approvedPromptDispatch = null;
      }
      return true;
    }

    if (phase === 'submit') {
      if (!token.allowSubmit || token.kind === 'regenerate') return false;
      if (token.inputEl && event.target && typeof event.target.contains === 'function' && !event.target.contains(token.inputEl)) {
        return false;
      }
      if (token.inputEl) {
        try {
          if (getInputValue(token.inputEl) !== token.expectedText) {
            approvedPromptDispatch = null;
            return false;
          }
        } catch (_) {
          approvedPromptDispatch = null;
          return false;
        }
      }
      approvedPromptDispatch = null;
      return true;
    }

    if (phase === 'keydown') {
      if (!token.allowEnter || token.kind === 'regenerate') return false;
      if (token.inputEl && event.target !== token.inputEl && !(token.inputEl.contains && token.inputEl.contains(event.target))) {
        return false;
      }
      if (token.inputEl) {
        try {
          if (getInputValue(token.inputEl) !== token.expectedText) {
            approvedPromptDispatch = null;
            return false;
          }
        } catch (_) {
          approvedPromptDispatch = null;
          return false;
        }
      }
      token.allowEnter = false;
      if (!token.allowClick && !token.allowSubmit) {
        approvedPromptDispatch = null;
      }
      return true;
    }

    return false;
  }

  function findChatInputInsideForm(formEl) {
    if (!formEl || isExcludedControlContainer(formEl)) return null;
    if (typeof formEl.querySelectorAll !== 'function') return null;

    const formInputs = Array.from(formEl.querySelectorAll('input, select')).filter(inp => {
      const t = ((inp.getAttribute && inp.getAttribute('type')) || inp.type || 'text').toLowerCase();
      return t !== 'hidden' && t !== 'file';
    });
    if (formInputs.length > 0) return null;

    const editables = Array.from(formEl.querySelectorAll('textarea, [contenteditable="true"]')).filter(el => {
      return isEditableElement(el) && !isExcludedControlContainer(el);
    });
    if (editables.length === 0) return null;

    if (document.activeElement && editables.includes(document.activeElement)) {
      return document.activeElement;
    }
    return editables.find(el => isMainComposerElement(el)) || editables[0];
  }

  function handleKeyDown(event) {
    if (event.key === 'Enter' && !event.shiftKey) {
      if (isScanningActive) {
        stopEvent(event);
        showStatusChip('Please wait: File security inspection in progress...');
        return;
      }

      if (matchesApprovedPromptEvent(event, 'keydown')) {
        return;
      }

      try {
        let inputEl = findPromptInput();
        const isTargetEditable = event.target && (
          event.target === inputEl ||
          (inputEl && inputEl.contains && inputEl.contains(event.target)) ||
          (isEditableElement(event.target) && !isExcludedControlContainer(event.target)) ||
          Boolean(typeof event.target.closest === 'function' && event.target.closest('#prompt-textarea'))
        );

        if (isTargetEditable) {
          if (!inputEl || (inputEl.contains && !inputEl.contains(event.target) && event.target !== inputEl)) {
            inputEl = (typeof event.target.closest === 'function' && event.target.closest('#prompt-textarea')) || event.target;
          }
          if (isExcludedControlContainer(inputEl)) return;

          const editSubmitBtn = findInlineEditButtonForInput(inputEl);
          const submitKind = editSubmitBtn ? 'edit' : 'prompt';
          const text = getInputValue(inputEl);
          if (text.trim().length > 0) {
            stopEvent(event);
            processPromptSubmission(text, inputEl, {
              kind: submitKind,
              submitButton: editSubmitBtn || null
            });
          }
        }
      } catch (err) {
        stopEvent(event);
        showInspectionFailureWarning('Prompt extraction error', err?.message || String(err));
      }
    }
  }

  /**
   * Pre-emptively halts pointerdown/mousedown on send/edit/regenerate buttons so host apps (ChatGPT, Claude)
   * cannot start or dispatch prompt requests before click interception evaluates governance.
   */
  function handleSendButtonPrePointer(event) {
    try {
      const submissionTarget = resolveSubmissionTarget(event.target);
      const regenTarget = submissionTarget ? null : resolveRegenerateTarget(event.target);
      if (!submissionTarget && !regenTarget) return;

      if (isScanningActive) {
        stopEvent(event);
        showStatusChip('Please wait: File security inspection in progress...');
        return;
      }

      // Note: Real user clicks (isTrusted === true) and even scripted pointer events are always halted here;
      // the extension's own approved dispatch uses button.click() directly without pointerdown.
      stopEvent(event);
    } catch (err) {
      stopEvent(event);
      showInspectionFailureWarning('Submission control error', err?.message || String(err));
    }
  }

  function handleClick(event) {
    try {
      const submissionTarget = resolveSubmissionTarget(event.target);
      const regenTarget = submissionTarget ? null : resolveRegenerateTarget(event.target);
      if (!submissionTarget && !regenTarget) return;

      if (isScanningActive) {
        stopEvent(event);
        showStatusChip('Please wait: File security inspection in progress...');
        return;
      }

      const targetBtn = submissionTarget ? submissionTarget.submitButton : regenTarget.button;
      if (matchesApprovedPromptEvent(event, 'click', { button: targetBtn })) {
        return;
      }

      if (submissionTarget) {
        const { inputEl, submitButton, kind } = submissionTarget;
        const text = getInputValue(inputEl);
        if (text.trim().length > 0) {
          stopEvent(event);
          processPromptSubmission(text, inputEl, { kind, submitButton });
        }
        return;
      }

      if (regenTarget) {
        stopEvent(event);
        const regenCtx = extractRegenerateContext(regenTarget.button);
        if (!regenCtx || !regenCtx.userTurnNode || (!regenCtx.sourceText && !regenCtx.hasUnreadableAttachment)) {
          showInspectionFailureWarning(
            'Unable to verify earlier prompt for Regenerate',
            'Could not read the source prompt text from this conversation turn.'
          );
          return;
        }
        processRegenerateSubmission(regenCtx);
      }
    } catch (err) {
      stopEvent(event);
      showInspectionFailureWarning('Prompt extraction error', err?.message || String(err));
    }
  }

  function handleFormSubmit(event) {
    try {
      if (isScanningActive) {
        stopEvent(event);
        showStatusChip('Please wait: File security inspection in progress...');
        return;
      }

      if (matchesApprovedPromptEvent(event, 'submit')) {
        return;
      }

      const inputEl = findChatInputInsideForm(event.target);
      if (inputEl) {
        const text = getInputValue(inputEl);
        if (text.trim().length > 0) {
          stopEvent(event);
          const editBtn = findInlineEditButtonForInput(inputEl);
          processPromptSubmission(text, inputEl, {
            kind: editBtn ? 'edit' : 'prompt',
            submitButton: editBtn || null
          });
        }
      }
    } catch (err) {
      stopEvent(event);
      showInspectionFailureWarning('Form extraction error', err?.message || String(err));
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

  function matchesApprovedFileDispatch(event, eventType, files, target) {
    if (!event || event.isTrusted !== false) return false;
    const token = approvedFileDispatch;
    if (!token || Date.now() > token.expiresAt) {
      approvedFileDispatch = null;
      return false;
    }
    if (token.eventType !== eventType) return false;
    if (files && createFileSignature(files) !== token.fileSignature) return false;
    if (eventType === 'change' && token.fileInput && target !== token.fileInput && target !== token.targetElement) {
      return false;
    }
    return true;
  }

  function handleFileInputChange(event) {
    try {
      const target = event.target;
      if (target && target.tagName === 'INPUT' && target.type === 'file' && target.files && target.files.length > 0) {
        lastInteractedFileInput = target;
        const files = Array.from(target.files).filter(f => {
          const isDirMarker = (!f.name || !f.name.includes('.')) && (f.size === 0 || f.name.toLowerCase() === 'downloads');
          return !isDirMarker;
        });
        if (matchesApprovedFileDispatch(event, 'change', files, target)) {
          approvedFileDispatch = null;
          return;
        }
        if (files.length > 0) {
          stopEvent(event);
          processFileGovernance(files, target, 'change');
        }
      }
    } catch (err) {
      stopEvent(event);
      showInspectionFailureWarning('File extraction error', err?.message || String(err));
    }
  }

  function handleDragOver(event) {
    if (event.dataTransfer && event.dataTransfer.types && event.dataTransfer.types.includes('Files')) {
      // Allow drag visually
    }
  }

  async function handleFileDrop(event) {
    try {
      // Snapshot approval synchronously BEFORE any await, strictly requiring scripted event.isTrusted === false
      const syncApproval = (event && event.isTrusted === false && approvedFileDispatch &&
        approvedFileDispatch.eventType === 'drop' && Date.now() <= approvedFileDispatch.expiresAt)
        ? { ...approvedFileDispatch }
        : null;

      if (event.dataTransfer) {
        const files = await resolveTransferFiles(event.dataTransfer);
        if (syncApproval && createFileSignature(files) === syncApproval.fileSignature) {
          approvedFileDispatch = null;
          return;
        }
        if (files.length > 0) {
          stopEvent(event);
          processFileGovernance(files, event.target, 'drop');
        }
      }
    } catch (err) {
      stopEvent(event);
      showInspectionFailureWarning('Dropped file extraction error', err?.message || String(err));
    }
  }

  function handleFilePaste(event) {
    try {
      if (event.clipboardData && event.clipboardData.files && event.clipboardData.files.length > 0) {
        const files = Array.from(event.clipboardData.files).filter(f => {
          const isDirMarker = (!f.name || !f.name.includes('.')) && (f.size === 0 || f.name.toLowerCase() === 'downloads');
          return !isDirMarker;
        });
        if (matchesApprovedFileDispatch(event, 'paste', files, event.target)) {
          approvedFileDispatch = null;
          return;
        }
        if (files.length > 0) {
          stopEvent(event);
          processFileGovernance(files, event.target, 'paste');
        }
      }
    } catch (err) {
      stopEvent(event);
      showInspectionFailureWarning('Pasted file extraction error', err?.message || String(err));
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
        try {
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
        } catch (extractErr) {
          unlockScanningState();
          showInspectionFailureWarning(
            `Error extracting text from '${file.name}'`,
            extractErr?.message || String(extractErr)
          );
          return;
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
    const fileInput = findSingleBestFileInput(targetElement, files);
    approvedFileDispatch = {
      eventType,
      targetElement,
      fileInput,
      fileSignature: createFileSignature(files),
      expiresAt: Date.now() + 250
    };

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
    } finally {
      approvedFileDispatch = null;
    }
  }

  /**
   * Prompts user for text pre-flight processing with strictly in-flight deduplication.
   */
  function processPromptSubmission(promptText, inputEl, options = {}) {
    const { kind = 'prompt', submitButton = null } = options || {};
    const now = Date.now();
    const requestKey = `${kind}:${promptText}`;
    if (activePromptInspectionKey === requestKey && (now - activePromptInspectionAt) < 1500) {
      console.log('[AI Governance] Skipping duplicate in-flight evaluation request.');
      return;
    }
    activePromptInspectionKey = requestKey;
    activePromptInspectionAt = now;

    const clearInFlight = () => {
      if (activePromptInspectionKey === requestKey) {
        activePromptInspectionKey = '';
      }
    };

    try {
      safeSendMessage(
        {
          type: 'ANALYZE_PROMPT',
          payload: {
            promptText: promptText,
            destinationDomain: window.location.hostname
          }
        },
        (response) => {
          clearInFlight();
          try {
            if (!response || !response.success || !response.data) {
              showInspectionFailureWarning(
                'Security inspection failed',
                response?.error || 'Prompt inspection returned an invalid response.',
                inputEl
              );
              return;
            }

            const data = response.data;

            const handleSyntheticReplace = () => {
              try {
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
                    decision: 'synthetic_replace',
                    outboundAction: 'synthetic_replace',
                    categories: Array.from(new Set((data.regexMatches || []).map(m => m.category).filter(Boolean))),
                    maskedValues: ['[REDACTED_SYNTHETIC_REPLACE]']
                  }
                }, () => {});

                setTimeout(() => {
                  dispatchOriginalSubmission(activeInput, {
                    kind,
                    submitButton,
                    expectedText: syntheticText
                  });
                }, 150);
              } catch (replaceErr) {
                showInspectionFailureWarning('Synthetic replacement error', replaceErr?.message || String(replaceErr), inputEl);
              }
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
                  try {
                    const textToSubmit = data.redactedText || redactSensitiveText(promptText, data.regexMatches);
                    const activeInput = (inputEl && document.contains(inputEl)) ? inputEl : findPromptInput();
                    setInputValue(activeInput, textToSubmit);
                    // Allow React 18 / Lexical 120ms to process state reconciliation and update composer state
                    setTimeout(() => {
                      dispatchOriginalSubmission(activeInput, {
                        kind,
                        submitButton,
                        expectedText: textToSubmit
                      });
                    }, 120);
                  } catch (redactErr) {
                    showInspectionFailureWarning('Redaction error', redactErr?.message || String(redactErr), inputEl);
                  }
                },
                onDismiss: () => {
                  if (inputEl && typeof inputEl.focus === 'function') inputEl.focus();
                }
              });
            } else {
              // Action = 'allow'
              dispatchOriginalSubmission(inputEl, {
                kind,
                submitButton,
                expectedText: promptText
              });
            }
          } catch (cbErr) {
            showInspectionFailureWarning('Governance handling error', cbErr?.message || String(cbErr), inputEl);
          }
        }
      );
    } catch (sendErr) {
      clearInFlight();
      showInspectionFailureWarning('Inspection dispatch error', sendErr?.message || String(sendErr), inputEl);
    }
  }

  /**
   * Rechecks that the earlier turn's text is still unchanged before arming and firing Regenerate.
   */
  function recheckAndDispatchRegenerate(regenCtx) {
    try {
      const latestCtx = extractRegenerateContext(regenCtx.button);
      if (!latestCtx || latestCtx.sourceText !== regenCtx.sourceText) {
        if (latestCtx && latestCtx.sourceText) {
          // Source text changed while modal/inspection was open: refuse stale approval and re-inspect new text
          showStatusChip('⚠ Source prompt changed — re-inspecting before Regenerate');
          setTimeout(removeStatusChip, 2500);
          processRegenerateSubmission(latestCtx);
          return;
        }
        showInspectionFailureWarning(
          'Regenerate aborted',
          'The earlier user prompt changed or could no longer be read before approval dispatch.'
        );
        return;
      }

      dispatchOriginalSubmission(null, {
        kind: 'regenerate',
        submitButton: regenCtx.button,
        expectedText: latestCtx.sourceText,
        userTurnNode: latestCtx.userTurnNode
      });
    } catch (err) {
      showInspectionFailureWarning('Regenerate recheck error', err?.message || String(err));
    }
  }

  function processRegenerateSubmission(regenCtx) {
    const promptText = regenCtx.sourceText || '';
    const attachNote = regenCtx.hasUnreadableAttachment
      ? `Earlier turn contains unreadable attachment(s): ${regenCtx.attachmentLabels.join(', ')}. Attachment contents cannot be re-verified from page DOM.`
      : '';

    const handleConfirmedAttachmentRegen = () => {
      recheckAndDispatchRegenerate(regenCtx);
    };

    if (!promptText && regenCtx.hasUnreadableAttachment) {
      showGovernanceModal({
        action: 'redact',
        riskScore: 60,
        explanation: `${attachNote} Please confirm you want to regenerate this turn.`,
        reasons: ['Unreadable earlier turn attachment cannot be automatically screened before Regenerate.'],
        confirmLabel: 'Confirm & Regenerate',
        dismissLabel: 'Cancel Regenerate',
        onConfirmProceed: handleConfirmedAttachmentRegen,
        onDismiss: () => {}
      });
      return;
    }

    try {
      safeSendMessage(
        {
          type: 'ANALYZE_PROMPT',
          payload: {
            promptText,
            destinationDomain: window.location.hostname
          }
        },
        (response) => {
          try {
            if (!response || !response.success || !response.data) {
              showInspectionFailureWarning(
                'Regenerate inspection failed',
                response?.error || 'Could not inspect earlier turn text before regenerating.'
              );
              return;
            }

            const data = response.data;
            if (data.action === 'block' || data.action === 'redact') {
              const reasons = Array.isArray(data.reasons) ? [...data.reasons] : [];
              if (regenCtx.hasUnreadableAttachment) {
                reasons.push(attachNote);
              }
              showGovernanceModal({
                action: 'block',
                riskScore: data.riskScore,
                explanation: `${data.explanation} Regenerate was blocked so flagged content from the earlier turn is not resent unchecked. Edit the original message to sanitize it first.`,
                reasons,
                regexMatches: data.regexMatches,
                dismissLabel: 'Cancel Regenerate',
                onDismiss: () => {}
              });
              return;
            }

            if (regenCtx.hasUnreadableAttachment) {
              showGovernanceModal({
                action: 'redact',
                riskScore: Math.max(data.riskScore || 0, 55),
                explanation: `${attachNote} The turn text passed screening, but attached content cannot be re-checked before Regenerate. Confirm to proceed.`,
                reasons: [attachNote],
                confirmLabel: 'Confirm & Regenerate',
                dismissLabel: 'Cancel Regenerate',
                onConfirmProceed: handleConfirmedAttachmentRegen,
                onDismiss: () => {}
              });
              return;
            }

            recheckAndDispatchRegenerate(regenCtx);
          } catch (cbErr) {
            showInspectionFailureWarning('Regenerate inspection error', cbErr?.message || String(cbErr));
          }
        }
      );
    } catch (err) {
      showInspectionFailureWarning('Regenerate dispatch error', err?.message || String(err));
    }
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

  function dispatchOriginalSubmission(inputEl, options = {}) {
    const {
      kind = 'prompt',
      submitButton = null,
      expectedText = (kind === 'regenerate' ? '' : getInputValue(inputEl)),
      userTurnNode = null
    } = options || {};

    const resolveButton = () => {
      if (submitButton && document.contains(submitButton)) {
        return submitButton;
      }
      if (kind === 'regenerate') return null;
      return findSendButton(inputEl);
    };

    const triggerButtonClick = () => {
      const btn = resolveButton();
      if (!btn || btn.disabled || (btn.getAttribute && btn.getAttribute('aria-disabled') === 'true')) {
        return false;
      }

      if (kind === 'regenerate') {
        try {
          const latest = extractRegenerateContext(btn);
          if (!latest || latest.sourceText !== expectedText) {
            return false;
          }
        } catch (_) {
          return false;
        }
      } else if (inputEl && getInputValue(inputEl) !== expectedText) {
        return false;
      }

      approvedPromptDispatch = {
        kind,
        inputEl: inputEl || null,
        submitButton: btn,
        expectedText,
        userTurnNode: userTurnNode || null,
        allowClick: true,
        allowSubmit: kind !== 'regenerate',
        allowEnter: false,
        expiresAt: Date.now() + 250
      };

      try {
        btn.click();
      } finally {
        if (approvedPromptDispatch) {
          approvedPromptDispatch.allowClick = false;
        }
        setTimeout(() => {
          approvedPromptDispatch = null;
        }, 0);
      }
      return true;
    };

    const triggerEnterKey = () => {
      if (!inputEl || kind === 'regenerate') return false;
      if (getInputValue(inputEl) !== expectedText) return false;

      approvedPromptDispatch = {
        kind,
        inputEl,
        submitButton: resolveButton(),
        expectedText,
        userTurnNode: null,
        allowClick: false,
        allowSubmit: true,
        allowEnter: true,
        expiresAt: Date.now() + 250
      };

      try {
        const enterEvent = new KeyboardEvent('keydown', {
          key: 'Enter', code: 'Enter', keyCode: 13, which: 13,
          bubbles: true, cancelable: true
        });
        inputEl.dispatchEvent(enterEvent);
      } finally {
        if (approvedPromptDispatch) {
          approvedPromptDispatch.allowEnter = false;
        }
        setTimeout(() => {
          approvedPromptDispatch = null;
        }, 0);
      }
      return true;
    };

    if (!triggerButtonClick() && kind !== 'regenerate') {
      setTimeout(() => {
        if (!triggerButtonClick()) {
          triggerEnterKey();
        }
      }, 100);
    }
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

  function showGovernanceModal({ action, fileName, riskScore, explanation, reasons, regexMatches, onRedactAndResend, onReplaceWithSynthetic, confirmLabel, onConfirmProceed, dismissLabel, onDismiss }) {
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
    let secondaryButtonText = dismissLabel || 'Understand & Edit Prompt';
    const isImageAttachment = fileName && /\.(png|jpe?g|webp)$/i.test(fileName);

    if (fileName && !dismissLabel) {
      primaryButtonText = isImageAttachment ? 'Blackout Sensitive Data & Upload' : 'Proceed with Upload';
      secondaryButtonText = isBlock ? 'Understand & Cancel Attachment' : 'Cancel Attachment';
    } else if (!isBlock && !dismissLabel) {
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
          ${onConfirmProceed ? `
            <button id="ai-gov-btn-confirm" class="ai-gov-btn ai-gov-btn-primary">${escapeHtml(confirmLabel || 'Confirm & Proceed')}</button>
          ` : ''}
          <button id="ai-gov-btn-close" class="ai-gov-btn ai-gov-btn-secondary">${escapeHtml(secondaryButtonText)}</button>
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

    const confirmBtn = document.getElementById('ai-gov-btn-confirm');
    if (confirmBtn && onConfirmProceed) {
      confirmBtn.addEventListener('click', () => {
        overlay.remove();
        onConfirmProceed();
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
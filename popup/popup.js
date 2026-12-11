/**
 * popup/popup.js
 *
 * Popup controller for SentinEdge.
 * Handles navigation, policy settings, the local audit log, and the on-device
 * evaluation run. Storage keys, messaging types and detection logic are unchanged;
 * this file only controls presentation and UI state.
 */

document.addEventListener('DOMContentLoaded', () => {
  'use strict';

  // ==========================================
  // 0. DOM REFERENCES & SHARED STATE
  // ==========================================
  const $ = (id) => document.getElementById(id);

  const navEl = document.querySelector('.nav');
  const navIndicator = $('nav-indicator');
  const navTabs = Array.from(document.querySelectorAll('.nav-tab'));
  const panels = {
    settings: $('panel-settings'),
    audit: $('panel-audit'),
    eval: $('panel-eval')
  };
  const contentEl = $('content');

  const systemStatus = $('system-status');
  const systemStatusText = $('system-status-text');

  const toggleRegex = $('toggle-regex');
  const toggleLLM = $('toggle-llm');
  const toggleSync = $('toggle-sync');
  const syncWarning = $('sync-warning');
  const engineCount = $('engine-count');

  const selectRole = $('select-role');
  const roleMultiplier = $('role-multiplier');
  const sliderBlock = $('slider-block');
  const sliderRedact = $('slider-redact');
  const valueBlock = $('value-block');
  const valueRedact = $('value-redact');

  const btnSaveSettings = $('btn-save-settings');
  const saveState = $('save-state');

  const auditList = $('audit-list');
  const auditState = $('audit-state');
  const auditSearch = $('audit-search');
  const filterType = $('filter-type');
  const filterAction = $('filter-action');
  const filterRisk = $('filter-risk');
  const filterDate = $('filter-date');
  const btnClearFilters = $('btn-clear-filters');
  const btnClearAudit = $('btn-clear-audit');
  const btnRefreshAudit = $('btn-refresh-audit');
  const auditCount = $('audit-count');

  const statTotal = $('stat-total');
  const statBlocked = $('stat-blocked');
  const statRedacted = $('stat-redacted');
  const statAllowed = $('stat-allowed');

  const evalTotal = $('eval-stat-total');
  const evalPassed = $('eval-stat-passed');
  const evalFailed = $('eval-stat-failed');
  const evalAccuracy = $('eval-stat-accuracy');
  const evalEngineNote = $('eval-engine-note');
  const modeRegexBtn = $('mode-regex');
  const modeHybridBtn = $('mode-hybrid');
  const modeHelp = $('mode-help');
  const btnRunEval = $('btn-run-eval');
  const evalProgressWrap = $('eval-progress-wrap');
  const evalProgressFill = $('eval-progress-fill');
  const evalProgressText = $('eval-progress-text');
  const evalProgressPct = $('eval-progress-pct');
  const evalStatus = $('eval-status');
  const evalResultSummary = $('eval-result-summary');
  const evalResults = $('eval-results');
  const evalColumns = $('eval-columns');
  const evalEmpty = $('eval-empty');

  const btnLaunchEval = $('btn-launch-eval');
  const btnLaunchVerify = $('btn-launch-verify');

  const DEFAULT_SETTINGS = {
    enableRegex: true,
    enableLLM: true,
    enableMetadataSync: false,
    userRole: 'engineering',
    blockThreshold: 75,
    redactThreshold: 45
  };

  const LAST_EVAL_KEY = 'lastEvalRun';
  const AUDIT_LIMIT = 200;

  const ROLE_MULTIPLIERS = {
    engineering: '1.0×',
    product: '1.0×',
    executive: '1.2×',
    hr: '1.25×',
    finance: '1.3×',
    contractor: '1.35×'
  };

  let settings = { ...DEFAULT_SETTINGS };
  let settingsAvailable = false;
  let isDirty = false;
  let saveStateTimer = null;

  let auditRecords = null;
  let auditFailed = false;
  let expandedEvents = new Set();
  let auditRequestSeq = 0;
  let auditEnterPending = false;

  let testSet = null;
  let testSetError = null;
  let evalMode = 'regex';
  let evalRunning = false;
  let expandedResults = new Set();
  let promptApiAvailability = 'unknown';

  // ==========================================
  // 1. SMALL HELPERS
  // ==========================================
  function escapeHtml(value) {
    return String(value === null || value === undefined ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function relativeTime(isoString) {
    const date = new Date(isoString);
    if (Number.isNaN(date.getTime())) return 'Unknown time';
    const now = new Date();
    const sameDay = date.toDateString() === now.toDateString();
    const time = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    if (sameDay) return time;
    const yesterday = new Date(now);
    yesterday.setDate(now.getDate() - 1);
    if (date.toDateString() === yesterday.toDateString()) return `Yesterday, ${time}`;
    return `${date.toLocaleDateString([], { month: 'short', day: 'numeric' })}, ${time}`;
  }

  function fullDate(isoString) {
    const date = new Date(isoString);
    return Number.isNaN(date.getTime()) ? 'Unknown' : date.toLocaleString();
  }

  function labelCategory(category) {
    if (!category) return '';
    return String(category)
      .replace(/[_-]+/g, ' ')
      .replace(/\b\w/g, (c) => c.toUpperCase());
  }

  function maskSensitive(input) {
    let out = String(input || '');
    if (!out) return '';

    // Card numbers with optional separators
    out = out.replace(/\b(?:\d[ -]?){11,18}\d\b/g, '•••• •••• •••• ••••');
    // National IDs
    out = out.replace(/\b\d{3}-\d{2}-\d{4}\b/g, '•••-••-••••');
    // Known key prefixes
    out = out.replace(/\b(sk|pk|rk|ghp|gho|ghs|xox[abp]|AKIA|AIza|AQ)[-_A-Za-z0-9]{6,}\b/g, '$1••••••••');
    // Secret assignments
    out = out.replace(/\b(pin|password|passcode|secret|token|api[_-]?key)\s*[:=]\s*\S+/gi, '$1: ••••••');
    // Email local parts
    out = out.replace(/\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g, '•••@$1');
    // Long opaque tokens
    out = out.replace(/\b[A-Za-z0-9_-]{24,}\b/g, '••••••••••');

    return out;
  }

  function riskBand(score) {
    const value = Number(score) || 0;
    if (value >= 90) return { key: 'critical', label: 'Critical' };
    if (value >= 75) return { key: 'high', label: 'High' };
    if (value >= 45) return { key: 'medium', label: 'Medium' };
    return { key: 'low', label: 'Low' };
  }

  function actionMeta(decision) {
    switch (String(decision || '').toLowerCase()) {
      case 'block':
        return { label: 'Blocked', cls: 'badge-block', tone: 'tone-danger' };
      case 'redact':
        return { label: 'Redacted', cls: 'badge-redact', tone: 'tone-warning' };
      case 'warn':
        return { label: 'Warning', cls: 'badge-warn', tone: 'tone-info' };
      default:
        return { label: 'Allowed', cls: 'badge-allow', tone: 'tone-success' };
    }
  }

  function storageGet(defaults) {
    return new Promise((resolve, reject) => {
      try {
        if (typeof chrome === 'undefined' || !chrome.storage || !chrome.storage.local) {
          return reject(new Error('Extension storage is unavailable.'));
        }
        chrome.storage.local.get(defaults, (data) => {
          const err = chrome.runtime && chrome.runtime.lastError;
          if (err) {
            reject(new Error(err.message || String(err)));
            return;
          }
          resolve(data || { ...defaults });
        });
      } catch (err) {
        reject(err);
      }
    });
  }

  function storageSet(payload) {
    return new Promise((resolve) => {
      try {
        if (typeof chrome === 'undefined' || !chrome.storage || !chrome.storage.local) {
          return resolve({ ok: false, error: 'Storage unavailable' });
        }
        chrome.storage.local.set(payload, () => {
          const err = chrome.runtime && chrome.runtime.lastError;
          resolve(err ? { ok: false, error: err.message || String(err) } : { ok: true });
        });
      } catch (err) {
        resolve({ ok: false, error: err.message || String(err) });
      }
    });
  }

  function sendRuntimeMessageWithRetry(message, callback) {
    const attempt = (isRetry) => {
      try {
        if (typeof chrome === 'undefined' || !chrome.runtime || !chrome.runtime.id) {
          return callback({ success: false, error: 'Extension context unavailable' });
        }
        chrome.runtime.sendMessage(message, (response) => {
          const lastErr = chrome.runtime.lastError;
          if (lastErr) {
            const msg = lastErr.message || String(lastErr);
            const isIdle = msg.includes('Could not establish connection') || msg.includes('Receiving end does not exist');
            if (!isRetry && isIdle) {
              setTimeout(() => attempt(true), 200);
              return;
            }
            console.warn(`[SentinEdge Popup] Runtime messaging warning: ${msg}`);
            return callback({ success: false, error: msg });
          }
          callback(response || { success: false });
        });
      } catch (err) {
        callback({ success: false, error: err.message });
      }
    };
    attempt(false);
  }

  // ==========================================
  // 2. NAVIGATION
  // ==========================================
  function activateTab(name, focusTab) {
    const index = navTabs.findIndex((tab) => tab.dataset.tab === name);
    if (index < 0) return;

    navTabs.forEach((tab, i) => {
      const active = i === index;
      tab.classList.toggle('is-active', active);
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
      tab.tabIndex = active ? 0 : -1;
    });

    navEl.style.setProperty('--nav-index', String(index));

    Object.keys(panels).forEach((key) => {
      const panel = panels[key];
      if (!panel) return;
      const isTarget = key === name;
      panel.hidden = !isTarget;
      panel.classList.toggle('is-active', isTarget);
    });

    contentEl.scrollTop = 0;

    if (focusTab) {
      navTabs[index].focus();
    }

    if (name === 'audit' && auditRecords === null && !auditFailed) {
      loadAuditRecords();
    }
    if (name === 'eval' && testSet === null && !testSetError) {
      loadTestSet();
    }
  }

  navTabs.forEach((tab, index) => {
    tab.addEventListener('click', () => activateTab(tab.dataset.tab, false));
    tab.addEventListener('keydown', (event) => {
      let nextIndex = null;
      if (event.key === 'ArrowRight') nextIndex = (index + 1) % navTabs.length;
      if (event.key === 'ArrowLeft') nextIndex = (index - 1 + navTabs.length) % navTabs.length;
      if (event.key === 'Home') nextIndex = 0;
      if (event.key === 'End') nextIndex = navTabs.length - 1;
      if (nextIndex === null) return;
      event.preventDefault();
      activateTab(navTabs[nextIndex].dataset.tab, true);
    });
  });

  // ==========================================
  // 3. SETTINGS
  // ==========================================
  function setRangeFill(rangeEl) {
    const min = Number(rangeEl.min) || 0;
    const max = Number(rangeEl.max) || 100;
    const value = Number(rangeEl.value) || 0;
    const pct = max > min ? ((value - min) / (max - min)) * 100 : 0;
    rangeEl.style.setProperty('--fill', `${Math.max(0, Math.min(100, pct))}%`);
  }

  function updateEngineSummary() {
    const enabled = Number(Boolean(toggleRegex.checked)) + Number(Boolean(toggleLLM.checked));
    engineCount.textContent = `${enabled} of 2 enabled`;
    updateSystemStatus();
    const promptApiReady = promptApiAvailability === 'readily' ||
      promptApiAvailability === 'available';
    modeHybridBtn.disabled = !promptApiReady || !toggleLLM.checked;
    if (modeHybridBtn.disabled && evalMode === 'hybrid') setEvalMode('regex');
  }

  function updateSystemStatus(forceState) {
    let state = forceState;
    if (!state) {
      state = (!toggleRegex.checked && !toggleLLM.checked) ? 'inactive' : 'active';
    }
    const labels = { active: 'Active', inactive: 'Inactive', error: 'Error' };
    systemStatus.dataset.state = state;
    systemStatusText.textContent = labels[state] || 'Active';
  }

  function updateRoleChip() {
    const role = selectRole.value || 'engineering';
    roleMultiplier.textContent = `${ROLE_MULTIPLIERS[role] || '1.0×'} multiplier`;
  }

  function updateSyncVisibility() {
    toggleSync.checked = false;
    toggleSync.disabled = true;
    syncWarning.classList.remove('is-hidden');
  }

  function setSaveState(text, variant) {
    if (saveStateTimer) clearTimeout(saveStateTimer);
    saveState.className = 'save-state';
    void saveState.offsetWidth;
    saveState.textContent = text;
    if (!text) return;
    saveState.classList.add('is-visible');
    if (variant) saveState.classList.add(variant);
    if (variant === 'is-saved') {
      saveStateTimer = setTimeout(() => {
        saveState.classList.remove('is-visible');
      }, 2600);
    }
  }

  function markDirty() {
    isDirty = true;
    setSaveState('Unsaved changes', 'is-dirty');
  }

  function applySettingsToUI() {
    toggleRegex.checked = settings.enableRegex !== false;
    toggleLLM.checked = settings.enableLLM !== false;
    toggleSync.checked = false;
    toggleSync.disabled = true;

    const role = ROLE_MULTIPLIERS[settings.userRole] ? settings.userRole : 'engineering';
    selectRole.value = role;

    sliderBlock.value = String(settings.blockThreshold || 75);
    sliderRedact.value = String(settings.redactThreshold || 45);
    valueBlock.textContent = sliderBlock.value;
    valueRedact.textContent = sliderRedact.value;

    setRangeFill(sliderBlock);
    setRangeFill(sliderRedact);
    updateRoleChip();
    updateSyncVisibility();
    updateEngineSummary();
  }

  async function loadSettings() {
    const stored = await storageGet(DEFAULT_SETTINGS);
    settings = {
      enableRegex: stored.enableRegex !== false,
      enableLLM: stored.enableLLM !== false,
      enableMetadataSync: false,
      userRole: stored.userRole || 'engineering',
      blockThreshold: Number(stored.blockThreshold) || 75,
      redactThreshold: Number(stored.redactThreshold) || 45
    };
    settingsAvailable = true;
    applySettingsToUI();
  }

  toggleRegex.addEventListener('change', () => {
    updateEngineSummary();
    markDirty();
  });

  toggleLLM.addEventListener('change', () => {
    updateEngineSummary();
    markDirty();
  });

  toggleSync.addEventListener('change', () => {
    updateSyncVisibility();
    markDirty();
  });

  selectRole.addEventListener('change', () => {
    updateRoleChip();
    markDirty();
  });

  // Keep the existing threshold ordering rules: block >= redact, and sliders clamp each other.
  sliderBlock.addEventListener('input', () => {
    valueBlock.textContent = sliderBlock.value;
    setRangeFill(sliderBlock);
    if (parseInt(sliderRedact.value, 10) > parseInt(sliderBlock.value, 10)) {
      sliderRedact.value = sliderBlock.value;
      valueRedact.textContent = sliderBlock.value;
      setRangeFill(sliderRedact);
    }
    markDirty();
  });

  sliderRedact.addEventListener('input', () => {
    valueRedact.textContent = sliderRedact.value;
    setRangeFill(sliderRedact);
    if (parseInt(sliderBlock.value, 10) < parseInt(sliderRedact.value, 10)) {
      sliderBlock.value = sliderRedact.value;
      valueBlock.textContent = sliderRedact.value;
      setRangeFill(sliderBlock);
    }
    markDirty();
  });

  btnSaveSettings.addEventListener('click', async () => {
    if (btnSaveSettings.classList.contains('is-loading')) return;

    const label = btnSaveSettings.querySelector('.btn-label');
    const previousLabel = label.textContent;

    btnSaveSettings.classList.remove('is-success', 'is-error');
    btnSaveSettings.classList.add('is-loading');
    btnSaveSettings.disabled = true;
    label.textContent = 'Saving…';

    const payload = {
      enableRegex: toggleRegex.checked,
      enableLLM: toggleLLM.checked,
      enableMetadataSync: false,
      userRole: selectRole.value,
      blockThreshold: parseInt(sliderBlock.value, 10),
      redactThreshold: parseInt(sliderRedact.value, 10)
    };

    const result = await storageSet(payload);

    btnSaveSettings.classList.remove('is-loading');
    btnSaveSettings.disabled = false;

    if (result.ok) {
      settings = { ...payload };
      isDirty = false;
      btnSaveSettings.classList.add('is-success');
      label.textContent = 'Saved';
      setSaveState('Settings saved on this device', 'is-saved');
      updateSystemStatus();
      setTimeout(() => {
        btnSaveSettings.classList.remove('is-success');
        label.textContent = previousLabel;
      }, 1500);
    } else {
      btnSaveSettings.classList.add('is-error');
      label.textContent = 'Save failed';
      setSaveState(`Could not save settings${result.error ? `: ${result.error}` : ''}`, 'is-error');
      setTimeout(() => {
        btnSaveSettings.classList.remove('is-error');
        label.textContent = previousLabel;
      }, 2200);
    }
  });

  // ==========================================
  // 4. AUDIT LOG
  // ==========================================
  function setAuditState(kind, title, hint, actionLabel) {
    auditList.innerHTML = '';
    auditState.hidden = false;
    const spinner = kind === 'loading' ? '<span class="state-spinner" aria-hidden="true"></span>' : '';
    const mark = kind === 'empty'
      ? '<img class="state-mark" src="../assets/sentinedge-logo.png" alt="" width="30" height="30">'
      : '';
    const icon = kind === 'error'
      ? '<span class="state-icon" aria-hidden="true"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 4l9 16H3L12 4z"/><path d="M12 10v4M12 17h.01"/></svg></span>'
      : '';
    const action = actionLabel
      ? `<button class="btn btn-secondary btn-sm" type="button" data-state-action="1">${escapeHtml(actionLabel)}</button>`
      : '';

    auditState.innerHTML = `
      ${spinner}${mark}${icon}
      <span class="state-title">${escapeHtml(title)}</span>
      ${hint ? `<span class="state-hint">${escapeHtml(hint)}</span>` : ''}
      ${action}
    `;
  }

  function hideAuditState() {
    auditState.hidden = true;
    auditState.innerHTML = '';
  }

  function computeAuditStats(records) {
    const stats = { total: records.length, block: 0, redact: 0, allow: 0 };
    records.forEach((item) => {
      const decision = String(item.decision || 'allow').toLowerCase();
      if (decision === 'block') stats.block += 1;
      else if (decision === 'redact') stats.redact += 1;
      else if (decision === 'allow') stats.allow += 1;
    });
    return stats;
  }

  function eventTypeKey(item) {
    if (String(item.decision || '').toLowerCase() === 'warn') return 'inbound';
    if (item.sourceType === 'file_attachment' || item.sourceType === 'file' || item.fileName) return 'file';
    return 'prompt';
  }

  function eventTypeLabel(item) {
    const key = eventTypeKey(item);
    if (key === 'inbound') return 'Inbound alert';
    if (key === 'file') return 'File attachment';
    return 'Prompt submission';
  }

  function recordSearchText(item) {
    return [
      item.promptText,
      item.decision,
      item.destinationDomain,
      item.categories ? item.categories.join(' ') : '',
      item.explanation,
      item.fileName,
      item.reasons ? item.reasons.map((r) => `${r.category || ''} ${r.description || ''}`).join(' ') : ''
    ]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();
  }

  function getFilteredRecords() {
    const records = Array.isArray(auditRecords) ? auditRecords : [];
    const query = auditSearch.value.trim().toLowerCase();
    const type = filterType.value;
    const action = filterAction.value;
    const risk = filterRisk.value;
    const dateRange = filterDate.value;

    let cutoff = null;
    if (dateRange !== 'all') {
      const now = Date.now();
      const day = 24 * 60 * 60 * 1000;
      if (dateRange === 'today') {
        const start = new Date();
        start.setHours(0, 0, 0, 0);
        cutoff = start.getTime();
      } else {
        cutoff = now - Number(dateRange) * day;
      }
    }

    return records.filter((item) => {
      if (type !== 'all' && eventTypeKey(item) !== type) return false;
      if (action !== 'all' && String(item.decision || '').toLowerCase() !== action) return false;
      if (risk !== 'all' && riskBand(item.riskScore).key !== risk) return false;
      if (cutoff !== null) {
        const ts = new Date(item.timestamp).getTime();
        if (Number.isNaN(ts) || ts < cutoff) return false;
      }
      if (query && !recordSearchText(item).includes(query)) return false;
      return true;
    });
  }

  function renderDetailBody(item) {
    const meta = actionMeta(item.decision);
    const band = riskBand(item.riskScore);
    const score = Math.max(0, Math.min(100, Number(item.riskScore) || 0));
    const reasons = Array.isArray(item.reasons) ? item.reasons : [];
    const categories = Array.isArray(item.categories) ? item.categories : [];

    const reasonsHtml = reasons.length > 0
      ? `<div class="detail-group">
           <div class="detail-label">Reasons</div>
           <div class="reason-list">
             ${reasons.map((reason) => `
               <div class="reason">
                 <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M12 8v5M12 16h.01"/><circle cx="12" cy="12" r="9"/></svg>
                 <span>
                   <span class="reason-type">${escapeHtml(labelCategory(reason.type || 'reason'))}</span><br>
                   ${escapeHtml(maskSensitive(reason.description || ''))}
                 </span>
               </div>
             `).join('')}
           </div>
         </div>`
      : '';

    const explanationHtml = item.explanation
      ? `<div class="detail-group">
           <div class="detail-label">Explanation</div>
           <div class="detail-value">${escapeHtml(maskSensitive(item.explanation))}</div>
         </div>`
      : '';

    const promptHtml = item.promptText
      ? `<div class="detail-group">
           <div class="detail-label">Prompt excerpt (masked)</div>
           <div class="detail-quote">${escapeHtml(maskSensitive(item.promptText).slice(0, 240) || '(empty)')}</div>
         </div>`
      : '';

    return `
      ${promptHtml}
      <div class="detail-group">
        <div class="detail-grid">
          <div class="detail-item">
            <div class="detail-label">Timestamp</div>
            <div class="detail-value">${escapeHtml(fullDate(item.timestamp))}</div>
          </div>
          <div class="detail-item">
            <div class="detail-label">Destination</div>
            <div class="detail-value">${escapeHtml(item.destinationDomain || 'unknown')}</div>
          </div>
          <div class="detail-item">
            <div class="detail-label">Risk score</div>
            <div class="detail-value ${meta.tone}">${score}/100 · ${band.label}</div>
            <div class="risk-bar"><span style="width:${score}%"></span></div>
          </div>
          <div class="detail-item">
            <div class="detail-label">User role</div>
            <div class="detail-value">${escapeHtml(labelCategory(item.userRole || 'default'))}</div>
          </div>
          <div class="detail-item">
            <div class="detail-label">Categories</div>
            <div class="detail-value">${categories.length ? escapeHtml(categories.map(labelCategory).join(', ')) : 'None'}</div>
          </div>
          <div class="detail-item">
            <div class="detail-label">Detection latency</div>
            <div class="detail-value">${typeof item.latencyMs === 'number' ? `${item.latencyMs} ms` : 'Not recorded'}</div>
          </div>
          <div class="detail-item">
            <div class="detail-label">Fixed floor</div>
            <div class="detail-value">${item.fixedFloorTriggered ? 'Triggered' : 'Not triggered'}</div>
          </div>
          <div class="detail-item">
            <div class="detail-label">Policy flag</div>
            <div class="detail-value">${escapeHtml(item.auditFlag || (item.timeoutDegraded ? 'TIMEOUT_DEGRADED' : 'None'))}</div>
          </div>
        </div>
      </div>
      ${reasonsHtml}
      ${explanationHtml}
    `;
  }

  function renderAuditList() {
    const records = Array.isArray(auditRecords) ? auditRecords : [];
    const stats = computeAuditStats(records);

    statTotal.textContent = String(stats.total);
    statBlocked.textContent = String(stats.block);
    statRedacted.textContent = String(stats.redact);
    statAllowed.textContent = String(stats.allow);

    if (auditRecords === null) {
      auditCount.textContent = '';
      return;
    }

    if (records.length === 0) {
      setAuditState(
        'empty',
        'No governance events yet',
        'Events appear here after the extension inspects a prompt or file on this device.'
      );
      auditCount.textContent = '0 events';
      return;
    }

    const filtered = getFilteredRecords();
    const filtersActive = Boolean(
      auditSearch.value.trim() ||
      filterType.value !== 'all' ||
      filterAction.value !== 'all' ||
      filterRisk.value !== 'all' ||
      filterDate.value !== 'all'
    );

    auditCount.textContent = filtersActive
      ? `${filtered.length} of ${records.length} events`
      : `${records.length} events`;

    if (filtered.length === 0) {
      setAuditState(
        'empty',
        'No events match these filters',
        'Change the search text or filters to see more events.',
        'Clear filters'
      );
      return;
    }

    hideAuditState();

    const staggerRows = auditEnterPending;
    auditList.innerHTML = filtered.map((item, index) => {
      const key = item.id !== undefined && item.id !== null ? `id-${item.id}` : `idx-${index}-${item.timestamp || ''}`;
      const isOpen = expandedEvents.has(key);
      const enterClass = staggerRows ? ' is-enter' : '';
      const rowIndex = Math.min(index, 10);
      const meta = actionMeta(item.decision);
      const band = riskBand(item.riskScore);
      const categories = Array.isArray(item.categories) ? item.categories : [];
      const title = categories.length > 0
        ? `${eventTypeLabel(item)} · ${categories.map(labelCategory).slice(0, 3).join(', ')}`
        : eventTypeLabel(item);

      return `
        <li class="event${isOpen ? ' is-open' : ''}${enterClass}" data-event-key="${escapeHtml(key)}" style="--row-index:${rowIndex}">
          <button class="event-head" type="button" id="event-head-${index}"
                  aria-expanded="${isOpen ? 'true' : 'false'}"
                  aria-controls="event-detail-${index}">
            <span class="badge ${meta.cls}"><span class="badge-dot" aria-hidden="true"></span>${meta.label}</span>
            <span class="event-main">
              <span class="event-title">${escapeHtml(title)}</span>
              <span class="event-meta">
                <time datetime="${escapeHtml(item.timestamp || '')}">${escapeHtml(relativeTime(item.timestamp))}</time>
                <span class="meta-sep" aria-hidden="true"></span>
                <span>Risk ${Number(item.riskScore) || 0} · ${band.label}</span>
                <span class="meta-sep" aria-hidden="true"></span>
                <span>${escapeHtml(item.destinationDomain || 'unknown')}</span>
              </span>
            </span>
            <svg class="chevron" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 6l6 6-6 6"/></svg>
          </button>
          <div class="event-detail" id="event-detail-${index}" role="region" aria-labelledby="event-head-${index}">
            <div class="event-detail-inner">
              <div class="detail-body">${renderDetailBody(item)}</div>
            </div>
          </div>
        </li>
      `;
    }).join('');

    auditEnterPending = false;
  }

  function loadAuditRecords() {
    const requestId = ++auditRequestSeq;
    auditFailed = false;
    setAuditState('loading', 'Loading local audit records…', 'Reading from this device only.');
    auditCount.textContent = '';
    btnRefreshAudit.classList.add('is-spinning');

    sendRuntimeMessageWithRetry({ type: 'GET_AUDIT_LOGS', limit: AUDIT_LIMIT }, (response) => {
      if (requestId !== auditRequestSeq) return;
      btnRefreshAudit.classList.remove('is-spinning');

      if (!response || !response.success) {
        auditFailed = true;
        const message = response && response.error ? response.error : 'The background service did not respond.';
        setAuditState('error', 'Could not load the audit log', message, 'Try again');
        auditCount.textContent = '';
        updateSystemStatus('error');
        return;
      }

      auditRecords = Array.isArray(response.data) ? response.data : [];
      auditEnterPending = true;
      renderAuditList();
      updateSystemStatus();
    });
  }

  auditList.addEventListener('click', (event) => {
    const head = event.target.closest('.event-head');
    if (!head) return;
    const row = head.closest('.event');
    if (!row) return;

    const key = row.dataset.eventKey;
    const open = row.classList.toggle('is-open');
    head.setAttribute('aria-expanded', open ? 'true' : 'false');

    if (open) expandedEvents.add(key);
    else expandedEvents.delete(key);
  });

  auditState.addEventListener('click', (event) => {
    const action = event.target.closest('[data-state-action]');
    if (!action) return;

    if (auditFailed) {
      loadAuditRecords();
      return;
    }
    clearAuditFilters();
  });

  let searchTimer = null;
  auditSearch.addEventListener('input', () => {
    if (searchTimer) clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      if (auditRecords !== null) renderAuditList();
    }, 120);
  });

  [filterType, filterAction, filterRisk, filterDate].forEach((select) => {
    select.addEventListener('change', () => {
      if (auditRecords !== null) renderAuditList();
    });
  });

  function clearAuditFilters() {
    auditSearch.value = '';
    filterType.value = 'all';
    filterAction.value = 'all';
    filterRisk.value = 'all';
    filterDate.value = 'all';
    if (auditRecords !== null) renderAuditList();
  }

  btnClearFilters.addEventListener('click', clearAuditFilters);

  btnRefreshAudit.addEventListener('click', () => {
    if (btnRefreshAudit.classList.contains('is-spinning')) return;
    loadAuditRecords();
  });

  btnClearAudit.addEventListener('click', () => {
    const confirmed = window.confirm('Clear all locally stored audit log records? This cannot be undone.');
    if (!confirmed) return;

    btnClearAudit.disabled = true;
    sendRuntimeMessageWithRetry({ type: 'CLEAR_AUDIT_LOGS' }, (response) => {
      btnClearAudit.disabled = false;
      if (response && response.success) {
        auditRecords = [];
        expandedEvents = new Set();
        renderAuditList();
      } else {
        setAuditState('error', 'Could not clear the audit log', (response && response.error) || 'Unknown error.');
      }
    });
  });

  // ==========================================
  // 5. EVAL SUITE
  // ==========================================
  function setEvalStatus(text, variant) {
    evalStatus.classList.remove('is-success', 'is-error');
    evalStatus.textContent = text || '';
    if (variant) evalStatus.classList.add(variant);
  }

  function renderEvalMetrics(run) {
    if (!run) {
      evalTotal.textContent = testSet && testSet.length ? String(testSet.length) : '—';
      evalPassed.textContent = '—';
      evalFailed.textContent = '—';
      evalAccuracy.textContent = '—';
      return;
    }
    const total = Number(run.total) || 0;
    const passed = Number(run.passed) || 0;
    evalTotal.textContent = String(total);
    evalPassed.textContent = String(passed);
    evalFailed.textContent = String(Math.max(0, total - passed));
    evalAccuracy.textContent = total > 0 ? `${Math.round((passed / total) * 100)}%` : '—';
  }

  function resultRowHtml(result, index) {
    const isOpen = expandedResults.has(result.id);
    const rowIndex = Math.min(index, 12);
    const expected = result.expected === 'sensitive' ? 'Sensitive' : 'Benign';
    const actual = result.action === 'allow' ? 'Allowed' : result.action === 'redact' ? 'Redacted' : 'Blocked';
    const llmText = result.llmCategory
      ? `${labelCategory(result.llmCategory)} · ${Math.round((result.llmConfidence || 0) * 100)}% confidence`
      : 'Not used';

    return `
      <li class="result is-enter${isOpen ? ' is-open' : ''}" data-result-id="${escapeHtml(result.id)}" style="--row-index:${rowIndex}">
        <button class="result-head" type="button" id="result-head-${index}"
                aria-expanded="${isOpen ? 'true' : 'false'}" aria-controls="result-detail-${index}">
          <span class="result-id">${escapeHtml(result.id)}</span>
          <span class="result-mid">${expected} → ${actual}</span>
          <span class="result-risk">${Number(result.riskScore) || 0}</span>
          <span class="result-status ${result.pass ? 'result-pass' : 'result-fail'}">${result.pass ? 'Pass' : 'Fail'}</span>
          <svg class="chevron" width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 6l6 6-6 6"/></svg>
        </button>
        <div class="event-detail" id="result-detail-${index}" role="region" aria-labelledby="result-head-${index}">
          <div class="event-detail-inner">
            <div class="result-detail-body">
              <div class="detail-grid">
                <div class="detail-item">
                  <div class="detail-label">Expected</div>
                  <div class="detail-value">${expected}${result.truthCategory ? ` · ${escapeHtml(labelCategory(result.truthCategory))}` : ''}</div>
                </div>
                <div class="detail-item">
                  <div class="detail-label">Actual action</div>
                  <div class="detail-value">${actual}</div>
                </div>
                <div class="detail-item">
                  <div class="detail-label">Risk score</div>
                  <div class="detail-value">${Number(result.riskScore) || 0}/100 · ${riskBand(result.riskScore).label}</div>
                </div>
                <div class="detail-item">
                  <div class="detail-label">Latency</div>
                  <div class="detail-value">${Number(result.latencyMs) || 0} ms</div>
                </div>
                <div class="detail-item">
                  <div class="detail-label">Detected categories</div>
                  <div class="detail-value">${result.categories && result.categories.length ? escapeHtml(result.categories.map(labelCategory).join(', ')) : 'None'}</div>
                </div>
                <div class="detail-item">
                  <div class="detail-label">On-device model</div>
                  <div class="detail-value">${escapeHtml(llmText)}</div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </li>
    `;
  }

  function renderEvalResults(run) {
    if (!run || !Array.isArray(run.results) || run.results.length === 0) {
      evalResults.innerHTML = '';
      evalEmpty.classList.remove('is-hidden');
      evalColumns.classList.add('is-hidden');
      evalResultSummary.textContent = '';
      return;
    }

    evalEmpty.classList.add('is-hidden');
    evalColumns.classList.remove('is-hidden');
    const passed = run.results.filter((r) => r.pass).length;
    evalResultSummary.textContent = `${passed} of ${run.results.length} passed${run.mode ? ` · ${run.mode === 'hybrid' ? 'hybrid' : 'regex only'}` : ''}`;
    evalResults.innerHTML = run.results.map(resultRowHtml).join('');
  }

  evalResults.addEventListener('click', (event) => {
    const head = event.target.closest('.result-head');
    if (!head) return;
    const row = head.closest('.result');
    if (!row) return;

    const key = row.dataset.resultId;
    const open = row.classList.toggle('is-open');
    head.setAttribute('aria-expanded', open ? 'true' : 'false');

    if (open) expandedResults.add(key);
    else expandedResults.delete(key);
  });

  async function loadTestSet() {
    if (testSet !== null || testSetError) return;
    setEvalStatus('Loading test set…');

    try {
      const response = await fetch('../eval/test-set.json');
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const data = await response.json();
      if (!Array.isArray(data)) throw new Error('Test set is not a list');
      testSet = data;
      testSetError = null;
      renderEvalMetrics(null);
      setEvalStatus(`Loaded ${data.length} labelled test cases.`);
    } catch (err) {
      testSetError = err.message || String(err);
      evalTotal.textContent = '—';
      setEvalStatus(`Could not load the test set: ${testSetError}`, 'is-error');
      btnRunEval.disabled = true;
    }
  }

  async function detectPromptApi() {
    if (typeof checkPromptAPIAvailability !== 'function') {
      promptApiAvailability = 'unavailable';
    } else {
      try {
        promptApiAvailability = await checkPromptAPIAvailability();
      } catch (_) {
        promptApiAvailability = 'unavailable';
      }
    }

    const ready = promptApiAvailability === 'readily' || promptApiAvailability === 'available';
    evalEngineNote.textContent = `Model: ${promptApiAvailability}`;

    modeHybridBtn.disabled = !ready || !toggleLLM.checked;
    modeHybridBtn.title = ready ? 'Use the on-device model' : 'The on-device model is not available in this browser';

    if (!ready && evalMode === 'hybrid') {
      setEvalMode('regex');
    }
  }

  function setEvalMode(mode) {
    evalMode = mode;
    const isRegex = mode === 'regex';
    modeRegexBtn.classList.toggle('is-active', isRegex);
    modeRegexBtn.setAttribute('aria-pressed', isRegex ? 'true' : 'false');
    modeHybridBtn.classList.toggle('is-active', !isRegex);
    modeHybridBtn.setAttribute('aria-pressed', isRegex ? 'false' : 'true');
    modeHelp.textContent = isRegex
      ? 'Regex only runs the deterministic pattern engine. Fast and fully offline.'
      : 'Hybrid adds the on-device model to the pattern engine. This can take several minutes.';
  }

  modeRegexBtn.addEventListener('click', () => setEvalMode('regex'));
  modeHybridBtn.addEventListener('click', () => {
    if (modeHybridBtn.disabled) return;
    setEvalMode('hybrid');
  });

  function updateProgress(processed, total) {
    const pct = total > 0 ? Math.round((processed / total) * 100) : 0;
    evalProgressFill.style.width = `${pct}%`;
    evalProgressPct.textContent = `${pct}%`;
    evalProgressText.textContent = `Case ${processed} of ${total}`;
  }

  async function runEvaluation() {
    if (evalRunning) return;
    if (!settingsAvailable) {
      setEvalStatus('Evaluation is unavailable because settings could not be loaded.', 'is-error');
      return;
    }
    if (!testSet || testSet.length === 0) {
      setEvalStatus('The test set is not loaded yet.', 'is-error');
      return;
    }
    if (evalMode === 'hybrid' && settings.enableLLM === false) {
      setEvalStatus('Enable the on-device model in Settings before running hybrid evaluation.', 'is-error');
      return;
    }
    if (evalMode === 'hybrid' &&
        promptApiAvailability !== 'readily' &&
        promptApiAvailability !== 'available') {
      setEvalStatus('The on-device model is not ready. Hybrid evaluation was not started.', 'is-error');
      return;
    }

    evalRunning = true;
    const label = btnRunEval.querySelector('.btn-label');
    btnRunEval.classList.add('is-loading');
    btnRunEval.disabled = true;
    modeRegexBtn.disabled = true;
    modeHybridBtn.disabled = true;
    label.textContent = 'Running…';
    evalProgressWrap.classList.remove('is-hidden');
    expandedResults = new Set();
    evalResults.innerHTML = '';
    evalEmpty.classList.add('is-hidden');
    evalResultSummary.textContent = '';
    setEvalStatus(`Running ${testSet.length} cases in ${evalMode === 'hybrid' ? 'hybrid' : 'regex only'} mode.`);
    updateProgress(0, testSet.length);

    try {
    const activeSettings = await storageGet(DEFAULT_SETTINGS);
    const startedAt = performance.now();
    const results = [];

    for (let i = 0; i < testSet.length; i += 1) {
      const item = testSet[i];
      const itemStart = performance.now();
      if (!item || typeof item.text !== 'string') {
        throw new Error(`Test case ${i + 1} has invalid prompt text.`);
      }

      if (typeof runRegexChecks !== 'function' || typeof filterMatchesForSettings !== 'function') {
        throw new Error('The local Regex security engine is unavailable.');
      }
      const detectedMatches = runRegexChecks(item.text);
      if (!Array.isArray(detectedMatches)) {
        throw new Error(`Regex analysis returned an invalid response for test case ${item.id || i + 1}.`);
      }
      const regexMatches = filterMatchesForSettings(detectedMatches, activeSettings);

      let llmResult = { sensitive: false, category: null, confidence: 0, skipped: true };
      if (evalMode === 'hybrid') {
        if (typeof runLLMCheck !== 'function') {
          throw new Error('The on-device model engine is unavailable.');
        }
        llmResult = await runLLMCheck(item.text);
        if (!llmResult || typeof llmResult !== 'object' ||
            typeof llmResult.sensitive !== 'boolean' ||
            typeof llmResult.skipped !== 'boolean' ||
            typeof llmResult.confidence !== 'number' ||
            !Number.isFinite(llmResult.confidence) ||
            llmResult.confidence < 0 ||
            llmResult.confidence > 1 ||
            (llmResult.category !== null && typeof llmResult.category !== 'string') ||
            llmResult.failed === true) {
          throw new Error((llmResult && llmResult.reason) || 'On-device model analysis failed.');
        }
        if (llmResult.skipped === true || llmResult.timedOut === true ||
            typeof llmResult.degradedMode === 'string') {
          throw new Error((llmResult && llmResult.reason) ||
            'The on-device model did not complete; Regex-only output cannot be reported as Hybrid.');
        }
      }

      const riskAnalysis = calculateRiskScore({
        regexMatches,
        llmResult,
        userRole: activeSettings.userRole || 'engineering',
        destinationDomain: 'chatgpt.com'
      });

      const policy = evaluatePolicy({
        promptText: item.text,
        regexMatches,
        llmResult,
        riskAnalysis,
        customPolicyConfig: {
          blockThreshold: Number(activeSettings.blockThreshold) || DEFAULT_SETTINGS.blockThreshold,
          redactThreshold: Number(activeSettings.redactThreshold) || DEFAULT_SETTINGS.redactThreshold
        }
      });
      if (!policy || !['allow', 'redact', 'block'].includes(policy.action) ||
          typeof policy.riskScore !== 'number' ||
          !Number.isFinite(policy.riskScore) ||
          policy.riskScore < 0 ||
          policy.riskScore > 100) {
        throw new Error(`Policy evaluation returned an invalid decision for test case ${item.id || i + 1}.`);
      }
      if (regexMatches.some((match) =>
        match && FIXED_FLOOR_CATEGORIES.has(match.category)
      ) && policy.action !== 'block') {
        throw new Error('The evaluation engine violated the fixed security floor.');
      }

      const flagged = policy.action !== 'allow';
      const pass = Boolean(item.is_sensitive) ? flagged : !flagged;

      const categories = Array.from(new Set([
        ...regexMatches.map((match) => match.category),
        ...(llmResult && llmResult.sensitive ? [llmResult.category] : [])
      ].filter(Boolean)));

      results.push({
        id: item.id,
        expected: item.is_sensitive ? 'sensitive' : 'benign',
        truthCategory: item.category || null,
        action: policy.action,
        riskScore: policy.riskScore,
        pass,
        latencyMs: Number((performance.now() - itemStart).toFixed(2)),
        llmCategory: llmResult && llmResult.category ? llmResult.category : null,
        llmConfidence: llmResult && typeof llmResult.confidence === 'number' ? llmResult.confidence : 0,
        categories
      });

      updateProgress(i + 1, testSet.length);

      // Let the popup paint between cases, and stay responsive.
      await new Promise((resolve) => setTimeout(resolve, 0));
    }

    const passed = results.filter((result) => result.pass).length;
    const durationMs = Math.round(performance.now() - startedAt);
    const run = {
      completedAt: new Date().toISOString(),
      mode: evalMode,
      total: results.length,
      passed,
      durationMs,
      results
    };

    renderEvalMetrics(run);
    renderEvalResults(run);
    setEvalStatus(
      `Completed ${results.length} cases in ${(durationMs / 1000).toFixed(1)}s. ${passed} passed, ${results.length - passed} failed.`,
      passed === results.length ? 'is-success' : undefined
    );

      const saved = await storageSet({ [LAST_EVAL_KEY]: run });
      if (!saved.ok) {
        setEvalStatus(`Evaluation completed, but its result could not be saved: ${saved.error || 'storage unavailable'}`, 'is-error');
      }
    } catch (err) {
      setEvalStatus(`Evaluation stopped: ${err && err.message ? err.message : String(err)}`, 'is-error');
    } finally {
      btnRunEval.classList.remove('is-loading');
      btnRunEval.disabled = false;
      modeRegexBtn.disabled = false;
      const promptApiReady = promptApiAvailability === 'readily' ||
        promptApiAvailability === 'available';
      modeHybridBtn.disabled = !promptApiReady || !toggleLLM.checked;
      label.textContent = 'Run evaluation';
      evalRunning = false;
    }
  }

  btnRunEval.addEventListener('click', runEvaluation);

  btnLaunchEval.addEventListener('click', () => {
    try {
      chrome.tabs.create({ url: chrome.runtime.getURL('eval/eval-runner.html') });
    } catch (err) {
      setEvalStatus(`Could not open the runner page: ${err.message}`, 'is-error');
    }
  });

  btnLaunchVerify.addEventListener('click', () => {
    try {
      chrome.tabs.create({ url: chrome.runtime.getURL('eval/verification-dashboard.html') });
    } catch (err) {
      setEvalStatus(`Could not open the dashboard: ${err.message}`, 'is-error');
    }
  });

  // ==========================================
  // 6. INITIALISE
  // ==========================================
  (async function init() {
    navEl.style.setProperty('--nav-index', '0');

    // Show the branded loading screen only if start-up is slow; never delay it on purpose.
    const bootTimer = setTimeout(() => document.body.classList.add('is-booting'), 130);

    try {
      await loadSettings();
      setSaveState('');
    } catch (err) {
      const message = err && err.message ? err.message : String(err);
      updateSystemStatus('error');
      setSaveState(`Could not load settings: ${message}`, 'is-error');
      [toggleRegex, toggleLLM, selectRole, sliderBlock, sliderRedact, btnSaveSettings].forEach((control) => {
        control.disabled = true;
      });
    }

    try {
      const storedRun = await storageGet({ [LAST_EVAL_KEY]: null });
      const lastRun = storedRun[LAST_EVAL_KEY];
      if (lastRun && Array.isArray(lastRun.results)) {
        renderEvalMetrics(lastRun);
        renderEvalResults(lastRun);
        setEvalStatus(`Last run ${relativeTime(lastRun.completedAt)} · ${lastRun.passed} of ${lastRun.total} passed.`);
      } else {
        renderEvalMetrics(null);
      }
    } catch (err) {
      const message = err && err.message ? err.message : String(err);
      setEvalStatus(`Could not load the saved evaluation: ${message}`, 'is-error');
      renderEvalMetrics(null);
    }

    detectPromptApi();
    loadTestSet();

    clearTimeout(bootTimer);
    document.body.classList.remove('is-booting');
  })();
});

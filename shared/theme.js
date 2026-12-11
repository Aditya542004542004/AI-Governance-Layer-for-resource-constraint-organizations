/**
 * shared/theme.js
 *
 * Theme controller for every SentinEdge extension page.
 * Modes: "light", "dark" and "system" (follows the operating system).
 *
 * Storage: chrome.storage.local key `themeMode`, the same storage area the
 * popup already uses for its settings. A localStorage mirror is read
 * synchronously so the correct theme paints on the first frame, before the
 * asynchronous extension storage lookup resolves.
 *
 * Controls:
 *   [data-theme-set="light|dark|system"]  three-way switch (aria-pressed)
 *   [data-theme-flip]                     single icon button, toggles light/dark
 */

(function () {
  'use strict';

  var KEY = 'themeMode';
  var CACHE_KEY = 'se-theme-mode';
  var MODES = ['light', 'dark', 'system'];

  var root = document.documentElement;
  var media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: light)') : null;

  var mode = 'system';
  var animTimer = null;
  var storage = null;

  try {
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      storage = chrome.storage.local;
    }
  } catch (_) {
    storage = null;
  }

  function normalize(value) {
    return MODES.indexOf(value) >= 0 ? value : 'system';
  }

  function resolvedFor(candidate) {
    if (candidate === 'system') {
      return media && media.matches ? 'light' : 'dark';
    }
    return candidate;
  }

  function readCache() {
    try {
      return window.localStorage.getItem(CACHE_KEY);
    } catch (_) {
      return null;
    }
  }

  function writeCache(value) {
    try {
      window.localStorage.setItem(CACHE_KEY, value);
    } catch (_) {
      /* storage can be blocked; the theme still applies for this session */
    }
  }

  function syncControls() {
    var resolved = resolvedFor(mode);

    var switches = document.querySelectorAll('[data-theme-set]');
    for (var i = 0; i < switches.length; i += 1) {
      var btn = switches[i];
      var active = btn.getAttribute('data-theme-set') === mode;
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      btn.classList.toggle('is-active', active);
    }

    var flips = document.querySelectorAll('[data-theme-flip]');
    for (var j = 0; j < flips.length; j += 1) {
      var next = resolved === 'dark' ? 'light' : 'dark';
      var label = 'Switch to ' + next + ' theme';
      flips[j].setAttribute('aria-label', label);
      flips[j].setAttribute('title', label);
      flips[j].setAttribute('data-next', next);
    }
  }

  function paint(withTransition) {
    var resolved = resolvedFor(mode);

    if (withTransition) {
      root.classList.add('se-theme-anim');
      if (animTimer) window.clearTimeout(animTimer);
      animTimer = window.setTimeout(function () {
        root.classList.remove('se-theme-anim');
      }, 280);
    }

    root.setAttribute('data-theme', resolved);
    root.setAttribute('data-theme-mode', mode);
    root.style.colorScheme = resolved;
    syncControls();
  }

  function setTheme(next, withTransition) {
    mode = normalize(next);
    writeCache(mode);
    paint(withTransition !== false);

    if (storage) {
      try {
        storage.set({ [KEY]: mode });
      } catch (_) {
        /* ignore write failures */
      }
    }
  }

  function toggleTheme() {
    setTheme(resolvedFor(mode) === 'dark' ? 'light' : 'dark', true);
  }

  // ---- initial paint (synchronous, before first frame) ----
  var cached = readCache();
  if (cached) mode = normalize(cached);
  paint(false);

  // ---- read the stored preference ----
  if (storage) {
    try {
      storage.get({ [KEY]: 'system' }, function (data) {
        var stored = normalize(data && data[KEY]);
        if (stored === mode) {
          syncControls();
          return;
        }
        mode = stored;
        writeCache(mode);
        paint(false);
      });
    } catch (_) {
      /* ignore */
    }

    try {
      if (chrome.storage.onChanged) {
        chrome.storage.onChanged.addListener(function (changes, area) {
          if (area !== 'local' || !changes[KEY]) return;
          var incoming = normalize(changes[KEY].newValue);
          if (incoming === mode) return;
          mode = incoming;
          writeCache(mode);
          paint(true);
        });
      }
    } catch (_) {
      /* ignore */
    }
  }

  // ---- follow the operating system while in system mode ----
  if (media) {
    var onSchemeChange = function () {
      if (mode === 'system') paint(true);
    };
    if (media.addEventListener) media.addEventListener('change', onSchemeChange);
    else if (media.addListener) media.addListener(onSchemeChange);
  }

  // ---- controls (delegated so late-rendered controls also work) ----
  document.addEventListener('click', function (event) {
    var target = event.target instanceof Element ? event.target : null;
    if (!target) return;

    var picker = target.closest('[data-theme-set]');
    if (picker) {
      event.preventDefault();
      setTheme(picker.getAttribute('data-theme-set'), true);
      return;
    }

    var flip = target.closest('[data-theme-flip]');
    if (flip) {
      event.preventDefault();
      toggleTheme();
    }
  });

  document.addEventListener('DOMContentLoaded', syncControls);

  window.SETheme = {
    get mode() { return mode; },
    get resolved() { return resolvedFor(mode); },
    set: function (next) { setTheme(next, true); },
    toggle: toggleTheme
  };
})();

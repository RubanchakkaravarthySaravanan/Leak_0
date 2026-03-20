/**
 * PromptLeak Guard
 * - Scans user typing in real-time across all sites.
 * - Detects likely secrets / sensitive identifiers and shows a floating alert.
 * - Optional ChatGPT protection: blocks "Send" when risk > 80.
 *
 * Security principles:
 * - Never inject user-derived strings with innerHTML.
 * - Only display masked findings in the UI.
 * - Avoid storing full user input.
 */

'use strict';

const DEBUG = false; // set true during development if you want verbose logs

const CONFIG = {
  // Detection
  scanMaxChars: 2000, // analyze last N chars for performance
  debounceMs: 80,

  // Findings UI limits
  findingsMax: 5,

  // UI timing
  alertDurationMs: 3000,
  fadeOutMs: 350,

  // Auto-fix
  maskingMaxChars: 12000,
  showFixRiskThreshold: 30,

  // ChatGPT protection
  chatGPT: {
    // Block send when risk exceeds this threshold.
    // (CRITICAL always blocks.)
    blockRiskThreshold: 80
  },

  // Duplicate alerts throttling
  duplicate: {
    signatureCooldownMs: 2500
  }
};

// Enable/disable state (controlled by popup).
let extensionEnabled = true;
const TOGGLE_KEY = 'plgEnabled';

function initExtensionEnabled() {
  return new Promise((resolve) => {
    try {
      chrome.storage.local.get([TOGGLE_KEY], (res) => {
        extensionEnabled = !(res && typeof res[TOGGLE_KEY] === 'boolean') ? true : res[TOGGLE_KEY];
        resolve(extensionEnabled);
      });
    } catch {
      extensionEnabled = true;
      resolve(extensionEnabled);
    }
  });
}

function startEnabledListener() {
  try {
    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName !== 'local') return;
      if (!changes || !changes[TOGGLE_KEY]) return;
      extensionEnabled = !!changes[TOGGLE_KEY].newValue;
      if (!extensionEnabled) {
        // When disabled, hide UI and unblock send.
        hideAlertUI();
        currentAction = 'NONE';
        currentRisk = 0;
        currentSeverity = 'LOW';
        applyChatGPTBlocking();
        fixState.maskedApplied = false;
        fixState.sendAttempted = false;
        fixState.originalByEl.clear();
      } else {
        applyChatGPTBlocking();
      }
    });
  } catch {
    // ignore
  }
}

// Sensitive variable names / keywords (case-insensitive)
const SECRET_VAR_KEYWORDS = [
  'secret',
  'api_key',
  'apikey',
  'private_key',
  'privkey',
  'access_token',
  'accesstoken',
  'refresh_token',
  'bearer',
  'password',
  'token'
];

const SENSITIVE_ASSIGNMENT_KEYWORDS = [
  'secret',
  'api',
  'apikey',
  'token',
  'password',
  'private',
  'credential',
  'confidential',
  'key'
];

function isProbablySecureVarName(keyLower) {
  return SECRET_VAR_KEYWORDS.some((k) => keyLower.includes(k));
}

function isSensitiveEnvVarName(keyLower) {
  return SENSITIVE_ASSIGNMENT_KEYWORDS.some((k) => keyLower.includes(k));
}

function maskValue(value) {
  // Generic masking fallback.
  return maskForKind(value, 'generic');
}

function uniquePush(arr, item, keyFn) {
  const k = keyFn(item);
  if (arr.some((x) => keyFn(x) === k)) return;
  arr.push(item);
}

function getSeverityDotClass(severity) {
  const s = String(severity || '').toLowerCase();
  // Expected: critical/high/medium/low
  return `plg--${s}`;
}

function maskForKind(value, kind) {
  const str = String(value ?? '');
  if (!str) return '';

  // IMPORTANT: masked outputs should not re-match our detection regexes.
  switch (kind) {
    case 'api_key': {
      // Avoid preserving `sk-<8+>` / `AKIA<16>` patterns.
      return 'REDACTED_API';
    }
    case 'jwt': {
      return 'REDACTED_JWT';
    }
    case 'private_key': {
      return 'REDACTED_KEY';
    }
    case 'bearer_token':
    case 'access_token': {
      return 'REDACTED_TOKEN';
    }
    case 'env_key': {
      return 'REDACTED_ENV';
    }
    case 'env_value': {
      return 'REDACTED_VALUE';
    }
    case 'long_token': {
      // Must stay short to avoid re-matching the long-token regex.
      return 'REDACTED_TOKEN';
    }
    case 'recaptcha_site_key': {
      return 'REDACTED_TOKEN';
    }
    case 'pan': {
      return 'REDACTED_PAN';
    }
    case 'aadhaar': {
      // Replace digits so Aadhaar regex (12 digits) will not match again.
      const digits = str.replace(/\D/g, '');
      const last4 = digits.slice(-4);
      return last4 ? `**** **** ${last4}` : 'REDACTED_AADHAAR';
    }
    case 'credit_card': {
      // Replace digits so credit-card regex will not match again.
      const digits = str.replace(/\D/g, '');
      const last4 = digits.slice(-4);
      return last4 ? `**** **** **** ${last4}` : 'REDACTED_CARD';
    }
    case 'email': {
      return 'REDACTED_EMAIL';
    }
    case 'phone': {
      return 'REDACTED_PHONE';
    }
    case 'ip': {
      return 'REDACTED_IP';
    }
    default: {
      // Generic: preserve a bit of context without leaking.
      if (str.length <= 8) return 'REDACTED';
      const head = Math.min(4, Math.floor(str.length * 0.35));
      const tail = Math.min(4, Math.floor(str.length * 0.25));
      return `${str.slice(0, head)}...${str.slice(-tail)}`;
    }
  }
}

function severityRank(severity) {
  const s = String(severity || '').toUpperCase();
  if (s === 'CRITICAL') return 4;
  if (s === 'HIGH') return 3;
  if (s === 'MEDIUM') return 2;
  return 1; // LOW or unknown
}

function severityToAction({ risk, severity }) {
  const sev = String(severity || '').toUpperCase();
  if (sev === 'CRITICAL') return 'BLOCK';
  if (sev === 'HIGH') {
    return risk > CONFIG.chatGPT.blockRiskThreshold ? 'BLOCK' : 'WARN';
  }
  if (sev === 'MEDIUM') return 'WARNING';
  return 'NONE';
}

function maskSensitiveValues(text) {
  const rules = getDetectionRulesSafe();
  if (!rules.length) return String(text ?? '');

  // Sort by descending severity so earlier replacements don't get re-overwritten.
  rules.sort((a, b) => (severityRank(b.severity) - severityRank(a.severity)) || (b.risk - a.risk));

  const input = String(text ?? '');
  const slice = input.length > CONFIG.maskingMaxChars ? input.slice(-CONFIG.maskingMaxChars) : input;

  // Pass masking into rules. Rules will only output masked strings.
  let out = slice;
  for (const rule of rules) {
    if (typeof rule.replace !== 'function') continue;
    try {
      out = rule.replace(out, {
        maskForKind
      });
    } catch (e) {
      // If a rule misbehaves, keep scanning with best-effort.
      DEBUG && console.warn('[PLG] maskSensitiveValues rule failed:', rule.id, e);
    }
  }

  // If we masked only the tail (performance), keep non-scanned prefix as-is.
  if (input.length > CONFIG.maskingMaxChars) {
    return input.slice(0, input.length - CONFIG.maskingMaxChars) + out;
  }
  return out;
}

function getDetectionRulesSafe() {
  const raw = globalThis.PLG_DETECTION_RULES;
  if (!Array.isArray(raw)) return [];

  const allowedSev = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
  return raw.filter((r) => {
    try {
      if (!r || typeof r !== 'object') return false;
      if (typeof r.id !== 'string') return false;
      if (!allowedSev.has(String(r.severity).toUpperCase())) return false;
      if (typeof r.risk !== 'number' && typeof r.risk !== 'string') return false;
      if (typeof r.detect !== 'function') return false;
      if (typeof r.replace !== 'function') return false;
      return true;
    } catch {
      return false;
    }
  });
}

function createAlertUIIfMissing() {
  let el = document.getElementById('plg-alert');
  if (el) return el;

  el = document.createElement('div');
  el.id = 'plg-alert';
  el.className = 'plg-alert';

  const title = document.createElement('div');
  title.className = 'plg-title';
  const dot = document.createElement('div');
  dot.className = 'plg-dot';
  const titleText = document.createElement('div');
  titleText.className = 'plg-title-text';

  title.appendChild(dot);
  title.appendChild(titleText);

  const message = document.createElement('div');
  message.className = 'plg-message';

  const score = document.createElement('div');
  score.className = 'plg-score';

  const findings = document.createElement('ul');
  findings.className = 'plg-findings';

  el.appendChild(title);
  el.appendChild(message);
  el.appendChild(score);
  el.appendChild(findings);

  // Actions row (Fix & Send / Fix)
  const actions = document.createElement('div');
  actions.className = 'plg-actions';
  const fixBtn = document.createElement('button');
  fixBtn.id = 'plg-fix-btn';
  fixBtn.className = 'plg-fix-btn';
  fixBtn.type = 'button';
  fixBtn.textContent = 'Fix';
  fixBtn.style.display = 'none';
  fixBtn.addEventListener('click', handleFixAndSend, true);
  actions.appendChild(fixBtn);

  const cancelBtn = document.createElement('button');
  cancelBtn.id = 'plg-cancel-btn';
  cancelBtn.className = 'plg-cancel-btn';
  cancelBtn.type = 'button';
  cancelBtn.textContent = 'Cancel';
  cancelBtn.style.display = 'none';
  cancelBtn.addEventListener('click', handleCancelFix, true);
  actions.appendChild(cancelBtn);

  el.appendChild(actions);

  document.documentElement.appendChild(el);
  return el;
}

function setAlertContent({ risk, severity, findings, action }) {
  const el = createAlertUIIfMissing();

  // Update color classes
  el.classList.remove(
    'plg--critical',
    'plg--high',
    'plg--medium',
    'plg--low',
    'plg--show',
    'plg--fade-out'
  );
  el.classList.add(getSeverityDotClass(severity));

  const titleText = el.querySelector('.plg-title-text');
  const message = el.querySelector('.plg-message');
  const score = el.querySelector('.plg-score');
  const findingsUl = el.querySelector('.plg-findings');
  const fixBtn = el.querySelector('#plg-fix-btn');
  const cancelBtn = el.querySelector('#plg-cancel-btn');

  const actionMsg =
    action === 'BLOCK'
      ? 'Sensitive secret detected. Sending is blocked.'
      : action === 'WARN'
        ? 'Sensitive pattern detected. Review and fix before sending.'
        : action === 'WARNING'
          ? 'Potential sensitive pattern detected.'
          : 'Input looks safe so far.';

  titleText.textContent = `PromptLeak Guard: ${severity.toUpperCase()}`;
  message.textContent = actionMsg;
  score.textContent = `Risk score: ${risk}/100`;

  // Sanitize: use textContent only (no innerHTML with user input).
  findingsUl.textContent = '';
  for (const f of (findings || []).slice(0, CONFIG.findingsMax)) {
    const li = document.createElement('li');
    li.textContent = f;
    findingsUl.appendChild(li);
  }

  // Fix button visibility/label.
  if (fixBtn) {
    const inFixMode = !!fixState.maskedApplied;
    const shouldShowFix = (risk >= CONFIG.showFixRiskThreshold && action !== 'NONE') || inFixMode;
    fixBtn.style.display = shouldShowFix ? 'block' : 'none';
    fixBtn.textContent = inFixMode ? 'Send' : isLikelyAIToolPage() ? 'Fix & Send' : 'Fix';
    // Disable when we don't have a known editable target.
    fixBtn.disabled = !lastEditableEl;
    fixBtn.setAttribute('aria-disabled', fixBtn.disabled ? 'true' : 'false');
  }

  if (cancelBtn) {
    const shouldShowCancel = (risk >= CONFIG.showFixRiskThreshold && action !== 'NONE') || fixState.maskedApplied;
    cancelBtn.style.display = shouldShowCancel ? 'block' : 'none';
    cancelBtn.disabled = false;
    cancelBtn.setAttribute('aria-disabled', 'false');
  }
}

let alertState = {
  lastSignature: '',
  lastShownAt: 0,
  fadeTimer: null,
  hideTimer: null
};

function showAlert({ risk, severity, findings, action }) {
  const now = Date.now();
  const shouldKeepUntilUserAction = fixState.maskedApplied || (action !== 'NONE' && risk >= CONFIG.showFixRiskThreshold);

  const signature = JSON.stringify({
    risk,
    severity,
    action,
    findings
  });

  // Avoid duplicate spam for the same findings.
  const isDuplicate = signature === alertState.lastSignature && now - alertState.lastShownAt < CONFIG.duplicate.signatureCooldownMs;
  if (isDuplicate) return;

  alertState.lastSignature = signature;
  alertState.lastShownAt = now;

  if (alertState.fadeTimer) clearTimeout(alertState.fadeTimer);
  if (alertState.hideTimer) clearTimeout(alertState.hideTimer);

  setAlertContent({ risk, severity, findings, action });

  const el = createAlertUIIfMissing();
  el.classList.remove('plg--fade-out');
  el.classList.add('plg--show');
  el.style.display = 'block';

  // Schedule fade-out after 3s (smooth transition defined in CSS).
  if (!shouldKeepUntilUserAction) {
    alertState.hideTimer = setTimeout(() => {
      el.classList.add('plg--fade-out');
      alertState.fadeTimer = setTimeout(() => {
        // Keep it lightweight; hide after fade finishes.
        el.style.display = 'none';
      }, CONFIG.fadeOutMs);
    }, CONFIG.alertDurationMs);
  }
}

function getClosestEditableTarget(start) {
  let el = start;
  while (el && el !== document.documentElement) {
    const tag = (el.tagName || '').toLowerCase();
    if (tag === 'textarea' || tag === 'input') return el;
    if (el.isContentEditable) return el;
    if (el.getAttribute && el.getAttribute('contenteditable') !== null) return el;
    if (el.getAttribute?.('aria-multiline') === 'true') return el;
    if (el.getAttribute) {
      const role = (el.getAttribute('role') || '').toLowerCase();
      if (role === 'textbox') return el;
    }
    el = el.parentElement;
  }
  return null;
}

function getTextForElement(el) {
  if (!el) return '';
  const tag = (el.tagName || '').toLowerCase();
  if (tag === 'textarea' || tag === 'input') return el.value || '';
  // For contentEditable: innerText is closer to what user sees.
  return el.innerText || el.textContent || '';
}

function analyzeText(text) {
  const raw = String(text || '');
  const slice = raw.length > CONFIG.scanMaxChars ? raw.slice(-CONFIG.scanMaxChars) : raw;

  const rules = getDetectionRulesSafe();
  const ctx = {
    maxPerRule: 3,
    maskForKind
  };

  const findings = [];
  const seen = new Set();

  let risk = 0;
  let severity = 'LOW';

  for (const rule of rules) {
    if (!rule || typeof rule.detect !== 'function') continue;
    let matches = [];
    try {
      matches = rule.detect(slice, ctx) || [];
    } catch (e) {
      DEBUG && console.warn('[PLG] detect failed:', rule.id, e);
      matches = [];
    }
    if (!matches.length) continue;

    // Aggregate risk: count a rule once per analysis if it matches at least one finding.
    risk += Number(rule.risk) || 0;

    // Severity: pick the highest severity among matched rules.
    if (severityRank(rule.severity) > severityRank(severity)) {
      severity = rule.severity;
    }

    for (const m of matches) {
      const msg = m && m.text ? String(m.text) : '';
      if (!msg) continue;
      if (seen.has(msg)) continue;
      seen.add(msg);
      findings.push(msg);
      if (findings.length >= CONFIG.findingsMax) break;
    }

    if (findings.length >= CONFIG.findingsMax && risk >= 100 && severityRank(severity) >= 4) break;
  }

  risk = Math.max(0, Math.min(100, risk));
  // Ensure final severity matches the aggregated risk band.
  // This preserves the action system contract (e.g., MEDIUM should not BLOCK).
  const derivedSeverity = risk > CONFIG.chatGPT.blockRiskThreshold ? 'CRITICAL' : risk >= 60 ? 'HIGH' : '';
  if (derivedSeverity && severityRank(derivedSeverity) > severityRank(severity)) {
    severity = derivedSeverity;
  }

  const action = severityToAction({ risk, severity });

  // No match -> return safe LOW.
  if (!findings.length) {
    return { risk: 0, findings: [], severity: 'LOW', action: 'NONE' };
  }

  // Cap findings for a clean UI.
  return { risk, findings: findings.slice(0, CONFIG.findingsMax), severity, action };
}

function isChatGPTHost() {
  const h = (location.hostname || '').toLowerCase();
  return (
    h.includes('chatgpt.com') ||
    h.includes('chat.openai.com') ||
    (h.includes('openai.com') && h.includes('chat'))
  );
}

function isLikelyAIToolPage() {
  // Always allow ChatGPT-specific behavior.
  if (isChatGPTHost()) return true;

  const hasEditable = !!document.querySelector('textarea,[contenteditable="true"],[role="textbox"]');
  if (!hasEditable) return false;

  // Prefer a localized check when we have a known editable field.
  if (lastEditableEl) {
    const root = lastEditableEl.closest?.('form') || lastEditableEl.parentElement;
    if (root && typeof root.querySelectorAll === 'function') {
      // If we see a clear submit control nearby, treat as AI-like.
      if (root.querySelector('button[type="submit"],input[type="submit"]')) return true;

      const local = root.querySelectorAll('button,input[type="button"],input[type="submit"]');
      for (const el of local) {
        if (isSendButtonElement(el)) return true;
      }
    }
  }

  // Fallback to global heuristic.
  const sendTargets = getChatGPTRiskSendTargets();
  return !!(sendTargets && sendTargets.length > 0);
}

function getChatGPTRiskSendTargets() {
  // Conservative selectors: if they exist, they're likely the send button.
  return document.querySelectorAll(
    'button[data-testid*="send" i], button[data-testid*="submit" i], button[data-testid*="message" i], button[type="submit"], button[aria-label*="Send" i], button[aria-label*="submit" i], button[aria-label*="Message" i], button[aria-label*="Ask" i], input[type="submit"], input[type="button"], [role="button"][aria-label*="send" i], [role="button"][aria-label*="submit" i], [role="button"][aria-label*="message" i], [role="button"][aria-label*="ask" i]'
  );
}

function isSendButtonElement(el) {
  if (!el || !el.tagName) return false;
  const tag = el.tagName.toLowerCase();

  if (tag === 'button') {
    if (el.getAttribute('data-testid') === 'send-button') return true;
    const dataTestId = (el.getAttribute('data-testid') || '').toLowerCase();
    if (dataTestId.includes('send') || dataTestId.includes('submit') || dataTestId.includes('message') || dataTestId.includes('ask'))
      return true;

    const aria = (el.getAttribute('aria-label') || '').toLowerCase();
    const txt = (el.textContent || '').toLowerCase();
    if (aria.includes('send') || txt.includes('send')) return true;
    if (aria.includes('message') || txt.includes('message')) return true;
    if (aria.includes('ask') || txt.includes('ask')) return true;

    // Class-based heuristic (common in UI frameworks).
    const cls = (el.className || '').toLowerCase();
    if (cls.includes('send') || cls.includes('submit') || cls.includes('message') || cls.includes('ask')) return true;
    return false;
  }

  if (tag === 'input') {
    const aria = (el.getAttribute('aria-label') || '').toLowerCase();
    const val = (el.value || '').toLowerCase();
    const type = (el.getAttribute('type') || '').toLowerCase();
    if (type === 'submit' || type === 'button') {
      if (aria.includes('send') || val.includes('send')) return true;
      if (aria.includes('message') || val.includes('message')) return true;
      if (aria.includes('ask') || val.includes('ask')) return true;
    }
    return false;
  }

  return false;
}

function isSendControlElement(el) {
  if (!el) return false;
  if (isSendButtonElement(el)) return true;

  const tag = (el.tagName || '').toLowerCase();
  const aria = (el.getAttribute?.('aria-label') || '').toLowerCase();
  const txt = (el.textContent || '').toLowerCase();
  const cls = (el.className || '').toLowerCase();
  const role = (el.getAttribute?.('role') || '').toLowerCase();

  // Only trust text/aria for elements that are actually likely interactive.
  // This avoids misclassifying parent containers (which contain "Fix & Send" text).
  if (role === 'button') {
    if (aria.includes('send') || txt.includes('send')) return true;
    if (aria.includes('message') || txt.includes('message')) return true;
    if (aria.includes('ask') || txt.includes('ask')) return true;
    if (cls.includes('send') || cls.includes('message') || cls.includes('ask') || cls.includes('submit')) return true;
  }

  if (tag === 'button' || tag === 'input' || tag === 'a') {
    if (aria.includes('send') || aria.includes('submit') || aria.includes('message') || aria.includes('ask')) return true;
    if (txt.includes('send') || txt.includes('submit') || txt.includes('message') || txt.includes('ask')) return true;
    if (cls.includes('send') || cls.includes('submit') || cls.includes('message') || cls.includes('ask')) return true;
  }

  // Sometimes send is implemented as an anchor.
  if (el.tagName && el.tagName.toLowerCase() === 'a') {
    if (aria.includes('send') || txt.includes('send')) return true;
    if (aria.includes('message') || txt.includes('message')) return true;
    if (aria.includes('ask') || txt.includes('ask')) return true;
    if (cls.includes('send') || cls.includes('message') || cls.includes('ask') || cls.includes('submit')) return true;
  }

  return false;
}

let currentRisk = 0;
let currentSeverity = 'LOW';
let currentAction = 'NONE';
let lastEditableEl = null;
// Fix flow state (used only in-memory, not persisted).
let fixState = {
  maskedApplied: false,
  sendAttempted: false,
  sendingUntil: 0,
  originalByEl: new Map()
};

function getLocalSendTargets() {
  if (!lastEditableEl) return [];
  const root = lastEditableEl.closest?.('form') || lastEditableEl.parentElement;
  if (!root || typeof root.querySelectorAll !== 'function') return [];

  const candidates = root.querySelectorAll('button,input[type="submit"],input[type="button"]');
  const out = [];
  for (const el of candidates) {
    if (isSendButtonElement(el)) out.push(el);
  }
  return out;
}

function applyChatGPTBlocking() {
  if (!extensionEnabled) return;
  // Only manage controls when we're on a likely AI page, OR we can clearly
  // find nearby send controls around the active input.
  const localBroadTargets = getLocalSendControlsBroad();
  if (!isLikelyAIToolPage() && localBroadTargets.length === 0) return;

  const shouldBlock = currentAction === 'BLOCK';
  const targets = new Set();
  for (const btn of getChatGPTRiskSendTargets()) targets.add(btn);
  for (const btn of getLocalSendTargets()) targets.add(btn);
  for (const btn of localBroadTargets) targets.add(btn);

  for (const btn of targets) {
    if (shouldBlock) {
      btn.setAttribute('aria-disabled', 'true');
      btn.disabled = true;
      btn.classList.add('plg-send-blocked');
      btn.classList.remove('plg-send-warning');
    } else {
      btn.removeAttribute('aria-disabled');
      btn.disabled = false;
      btn.classList.remove('plg-send-blocked');
      if (currentAction === 'WARN') btn.classList.add('plg-send-warning');
      else btn.classList.remove('plg-send-warning');
    }
  }
}

function addChatGPTGlobalInterceptors() {
  if (window.__plgChatGPTInterceptorsAdded) return;
  window.__plgChatGPTInterceptorsAdded = true;

  document.addEventListener(
    'click',
    (ev) => {
      // Never intercept clicks inside our own UI overlay.
      const t = ev && ev.target;
      if (t && t.closest && t.closest('#plg-alert')) return;

      const localBroadTargets = getLocalSendControlsBroad();
      if (!isLikelyAIToolPage() && localBroadTargets.length === 0) return;
      const shouldBlock = currentAction === 'BLOCK';
      if (!shouldBlock) return;
      let node = ev.target;
      let steps = 0;
      while (node && steps < 12) {
        if (node !== document && isSendControlElement(node)) {
          ev.preventDefault();
          ev.stopPropagation();
          break;
        }
        node = node.parentElement;
        steps++;
      }
    },
    true
  );

  document.addEventListener(
    'keydown',
    (ev) => {
      if (ev && ev.target && ev.target.closest && ev.target.closest('#plg-alert')) return;
      const localBroadTargets = getLocalSendControlsBroad();
      if (!isLikelyAIToolPage() && localBroadTargets.length === 0) return;
      const shouldBlock = currentAction === 'BLOCK';
      if (!shouldBlock) return;
      if (ev.key !== 'Enter') return;
      if (ev.shiftKey) return; // allow multiline if possible
      const active = document.activeElement;
      const isEditable =
        active &&
        ((active.tagName && ['textarea', 'input'].includes(active.tagName.toLowerCase())) || active.isContentEditable);
      if (!isEditable) return;
      // Prevent ChatGPT from sending on Enter when risk is high.
      ev.preventDefault();
      ev.stopPropagation();
    },
    true
  );
}

function setRiskHighlight(el, severity) {
  const prev = document.querySelector('.plg-risk-field');
  if (prev) prev.classList.remove('plg-risk-field', 'plg-risk--low', 'plg-risk--medium', 'plg-risk--high', 'plg-risk--critical');

  if (!el) return;

  // Only highlight inputs/contentEditable
  const tag = (el.tagName || '').toLowerCase();
  const isText = tag === 'textarea' || tag === 'input';
  const isEditable = el.isContentEditable || el.getAttribute?.('contenteditable') === 'true';
  if (!isText && !isEditable) return;

  el.classList.add('plg-risk-field');
  if (severity === 'LOW') el.classList.add('plg-risk--low');
  if (severity === 'MEDIUM') el.classList.add('plg-risk--medium');
  if (severity === 'HIGH') el.classList.add('plg-risk--high');
  if (severity === 'CRITICAL') el.classList.add('plg-risk--critical');
}

function hideAlertUI() {
  const el = document.getElementById('plg-alert');
  if (!el) return;
  el.style.display = 'none';
  el.classList.add('plg--fade-out');
}

function isMaskableEditableElement(el) {
  if (!el) return false;
  const tag = (el.tagName || '').toLowerCase();
  const isTextInput = tag === 'textarea' || tag === 'input';
  const isEditable = el.isContentEditable || el.getAttribute?.('contenteditable') === 'true';
  const ariaMultiline = el.getAttribute?.('aria-multiline') === 'true';
  const role = (el.getAttribute?.('role') || '').toLowerCase();
  const isTextbox = role === 'textbox';
  return isTextInput || isEditable || isTextbox || ariaMultiline;
}

function getLocalSendControlsBroad() {
  if (!lastEditableEl) return [];
  const root = lastEditableEl.closest?.('form') || lastEditableEl.parentElement;
  if (!root || typeof root.querySelectorAll !== 'function') return [];

  const candidates = root.querySelectorAll(
    'button,[role="button"],a,input[type="submit"],input[type="button"],[data-testid*="send" i],[aria-label*="send" i],[class*="send" i],[data-testid*="submit" i]'
  );
  const out = [];
  for (const el of candidates) {
    if (isSendControlElement(el)) out.push(el);
  }
  return out;
}

function applyAnalysisToUI(el, analysis) {
  if (!el || !analysis) return;

  currentRisk = analysis.risk;
  currentSeverity = analysis.severity;
  currentAction = analysis.action;
  lastEditableEl = el;

  // During a send attempt, suppress the alert to prevent flicker.
  if (fixState.sendingUntil && Date.now() < fixState.sendingUntil) {
    hideAlertUI();
    applyChatGPTBlocking();
    setRiskHighlight(el, analysis.severity);
    return;
  }

  setRiskHighlight(el, analysis.severity);

  const shouldShow = analysis.risk > 0 || (analysis.findings && analysis.findings.length > 0);
  if (shouldShow) {
    showAlert({
      risk: analysis.risk,
      severity: analysis.severity,
      findings: analysis.findings,
      action: analysis.action
    });
  } else {
    if (fixState.maskedApplied) {
      // Keep alert visible in fix-mode so user can cancel/restore.
      const alertEl = createAlertUIIfMissing();
      if (alertState.fadeTimer) clearTimeout(alertState.fadeTimer);
      if (alertState.hideTimer) clearTimeout(alertState.hideTimer);

      setAlertContent({ risk: 0, severity: 'LOW', findings: [], action: 'NONE' });
      alertEl.classList.remove('plg--fade-out');
      alertEl.classList.add('plg--show');
      alertEl.style.display = 'block';
    } else {
      hideAlertUI();
    }
  }

  applyChatGPTBlocking();
}

function handleFixAndSend() {
  // Single-shot handler for the Fix & Send / Fix button.
  // Applies masking to the current editable UI, then attempts submission if allowed.
  const active = document.activeElement;
  const primary = isMaskableEditableElement(active) ? active : lastEditableEl;
  if (!primary) return;
  if (!isMaskableEditableElement(primary)) return;

  lastEditableEl = primary;

  const raw = getTextForElement(primary);
  let masked = maskSensitiveValues(raw);

  // Collect edit targets around the primary element.
  const editTargets = [];
  {
    const root = primary.closest?.('form') || primary.parentElement;
    if (root && typeof root.querySelectorAll === 'function') {
      for (const t of root.querySelectorAll('textarea,input,[contenteditable="true"],[role="textbox"]')) {
        if (t && t !== document.getElementById('plg-alert') && isMaskableEditableElement(t)) editTargets.push(t);
        if (editTargets.length >= 20) break;
      }
    }
    if (!editTargets.includes(primary)) editTargets.unshift(primary);
  }

  // Save originals for Cancel (in-memory only).
  if (!fixState.maskedApplied) {
    fixState.originalByEl.clear();
    for (const t of editTargets) {
      try {
        fixState.originalByEl.set(t, getTextForElement(t));
      } catch {
        // ignore
      }
    }
  }

  // Apply masking (Fix).
  for (const t of editTargets) {
    try {
      const tag = (t.tagName || '').toLowerCase();
      if (tag === 'textarea' || tag === 'input') {
        t.value = masked;
      } else {
        const isCE = t.isContentEditable || t.getAttribute?.('contenteditable') === 'true';
        // Prefer innerText for contenteditable nodes to avoid breaking markup.
        if (isCE) t.innerText = masked;
        else t.textContent = masked; // role="textbox" fallback
      }

      // Notify framework.
      try {
        t.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
      } catch {
        // ignore
      }
    } catch {
      // ignore
    }
  }

  fixState.maskedApplied = true;
  fixState.sendAttempted = false;

  // Re-analyze after masking (post-fix risk/action).
  // Note: we analyze after initial mask; if we stabilize/mask again,
  // `analysis` might be slightly stale until we re-run later.
  let postText = getTextForElement(primary);
  let analysis = analyzeText(postText);
  // Do not render UI yet; wait for stabilization decision.

  // Stabilize: re-mask what the tool actually stored.
  // This helps when the site normalizes content or wraps it, which can re-trigger detections.
  try {
    const currentText = getTextForElement(primary);
    const currentMasked = maskSensitiveValues(currentText);
    if (currentMasked !== currentText) {
      masked = currentMasked;
      for (const t of editTargets) {
        try {
          const tag = (t.tagName || '').toLowerCase();
          if (tag === 'textarea' || tag === 'input') t.value = masked;
          else {
            const isCE = t.isContentEditable || t.getAttribute?.('contenteditable') === 'true';
            if (isCE) t.innerText = masked;
            else t.textContent = masked;
          }
          t.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
        } catch {
          // ignore
        }
      }
      // Re-run analysis because masking changed.
      postText = getTextForElement(primary);
      analysis = analyzeText(postText);
    }
  } catch {
    // ignore
  }

  // Attempt to send only when post-fix is not blocked.
  if (analysis.action === 'BLOCK') {
    currentRisk = analysis.risk;
    currentSeverity = analysis.severity;
    currentAction = analysis.action;
    lastEditableEl = primary;
    applyAnalysisToUI(primary, analysis);
    return;
  }

  // Update highlight state, but don't show the alert during send.
  currentRisk = analysis.risk;
  currentSeverity = analysis.severity;
  lastEditableEl = primary;
  setRiskHighlight(primary, analysis.severity);

  // Temporarily relax our own blocking/interceptors for the click window.
  const prevCurrentAction = currentAction;
  currentAction = 'NONE';
  // Hide the overlay during the send click window to avoid UI flicker.
  fixState.sendingUntil = Date.now() + 2600;
  hideAlertUI();

  // Gather send controls near the primary input.
  const sendControls = [];
  {
    for (const el of getChatGPTRiskSendTargets()) sendControls.push(el);
    for (const el of getLocalSendControlsBroad()) sendControls.push(el);

    const root = primary.closest?.('form') || primary.parentElement;
    if (root && typeof root.querySelectorAll === 'function') {
      for (const el of root.querySelectorAll('button,[role="button"],a,input[type="submit"],input[type="button"]')) {
        if (el && isSendControlElement(el)) sendControls.push(el);
        if (sendControls.length >= 10) break;
      }
    }
  }

  function elementDistanceToRef(el, ref) {
    try {
      if (!el || !ref || typeof el.getBoundingClientRect !== 'function' || typeof ref.getBoundingClientRect !== 'function') return 999999;
      const a = el.getBoundingClientRect();
      const b = ref.getBoundingClientRect();
      const ax = a.left + a.width / 2;
      const ay = a.top + a.height / 2;
      const bx = b.left + b.width / 2;
      const by = b.top + b.height / 2;
      const dx = ax - bx;
      const dy = ay - by;
      return Math.sqrt(dx * dx + dy * dy);
    } catch {
      return 999999;
    }
  }

  // Deduplicate and sort by proximity to the primary input.
  const dedup = new Set();
  const uniqueControls = [];
  for (const c of sendControls) {
    if (!c) continue;
    if (dedup.has(c)) continue;
    dedup.add(c);
    uniqueControls.push(c);
  }
  uniqueControls.sort((a, b) => elementDistanceToRef(a, primary) - elementDistanceToRef(b, primary));

  // Click send-like control that looks actionable.
  let scheduledSendControl = false;
  for (const ctrl of uniqueControls) {
    if (!ctrl) continue;
    if (typeof ctrl.click !== 'function') continue;

    // Best-effort: if it is disabled but we are allowed to send, temporarily enable.
    const prevDisabled = !!ctrl.disabled;
    const prevAriaDisabled = ctrl.getAttribute?.('aria-disabled') === 'true';
    if (prevDisabled) {
      try {
        ctrl.disabled = false;
        ctrl.setAttribute?.('aria-disabled', 'false');
      } catch {
        // ignore
      }
    }
    if (prevAriaDisabled) {
      try {
        ctrl.setAttribute?.('aria-disabled', 'false');
      } catch {
        // ignore
      }
    }

    scheduledSendControl = true;
    setTimeout(() => {
      try {
        // Some UIs rely on pointer/mouse sequence before click.
        ctrl.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, cancelable: true, view: window }));
        ctrl.dispatchEvent(new MouseEvent('mouseup', { bubbles: true, cancelable: true, view: window }));
        ctrl.click();
      } catch {
        // ignore
      } finally {
        // Restore action policy after best-effort click.
        try {
          currentAction = prevCurrentAction;
        } catch {
          // ignore
        }
        if (prevDisabled) {
          try {
            ctrl.disabled = true;
          } catch {
            // ignore
          }
        }
        if (prevAriaDisabled) {
          try {
            ctrl.setAttribute?.('aria-disabled', 'true');
          } catch {
            // ignore
          }
        }
      }
    }, 200);
    break;
  }

  // Fallback: try submitting the nearest form.
  // (Works for some AI tools that wire send to form submit.)
  try {
    const form = primary.closest?.('form');
    if (form && typeof form.requestSubmit === 'function' && !scheduledSendControl) {
      form.requestSubmit();
      scheduledSendControl = true;
    }
  } catch {
    // ignore
  }

  // If we attempted to submit, hide the alert after send if the prompt clears/changes.
  if (scheduledSendControl) {
    const maskedSnapshot = masked;
    const snapPrimary = primary;
    const finalize = () => {
      try {
        const nowText = getTextForElement(snapPrimary);
        const changed = !nowText || nowText === '' || nowText !== maskedSnapshot;
        if (changed) {
          fixState.maskedApplied = false;
          fixState.sendAttempted = false;
          fixState.originalByEl.clear();
          hideAlertUI();
        }
      } catch {
        // ignore
      }
    };

    // Give UI time to apply the send; also do a best-effort secondary check.
    setTimeout(finalize, 900);
    setTimeout(finalize, 2000);
  }
}

function handleCancelFix() {
  // Restore original prompt (in-memory only) and clear Fix mode.
  if (!fixState.maskedApplied) {
    hideAlertUI();
    fixState.originalByEl.clear();
    return;
  }

  const entries = Array.from(fixState.originalByEl.entries());
  if (!entries.length) {
    fixState.maskedApplied = false;
    fixState.sendAttempted = false;
    hideAlertUI();
    return;
  }

  for (const [t, original] of entries) {
    try {
      const tag = (t.tagName || '').toLowerCase();
      if (tag === 'textarea' || tag === 'input') {
        t.value = original;
      } else {
        const isCE = t.isContentEditable || t.getAttribute?.('contenteditable') === 'true';
        if (isCE) t.innerText = original;
        else t.textContent = original;
      }
      try {
        t.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
      } catch {
        // ignore
      }
    } catch {
      // ignore
    }
  }

  fixState.maskedApplied = false;
  fixState.sendAttempted = false;
  fixState.originalByEl.clear();

  // Re-run analysis on the primary target if available.
  const primary = document.activeElement && isMaskableEditableElement(document.activeElement) ? document.activeElement : lastEditableEl;
  if (primary) {
    const analysis = analyzeText(getTextForElement(primary));
    applyAnalysisToUI(primary, analysis);
  } else {
    hideAlertUI();
  }
}

let lastAnalyzedSignature = '';
let debounceTimer = null;

function signatureFromAnalysis({ risk, severity, action, findings }) {
  return JSON.stringify({ risk, severity, action, findings });
}

function scheduleAnalyzeForEvent(target) {
  if (!extensionEnabled) return;
  const el = getClosestEditableTarget(target);
  if (!el) return;

  const text = getTextForElement(el);
  const analysis = analyzeText(text);

  const sig = signatureFromAnalysis(analysis);
  const now = Date.now();
  // Extra duplicate guard for back-to-back identical scans.
  if (sig === lastAnalyzedSignature && now - alertState.lastShownAt < CONFIG.duplicate.signatureCooldownMs) return;
  lastAnalyzedSignature = sig;

  currentRisk = analysis.risk;
  currentSeverity = analysis.severity;
  currentAction = analysis.action;
  lastEditableEl = el;

  // UI: show only when some risk/finding exists.
  if (analysis.risk > 0 || analysis.findings.length > 0) {
    showAlert({
      risk: analysis.risk,
      severity: analysis.severity,
      action: analysis.action,
      findings: analysis.findings
    });
  }

  setRiskHighlight(el, analysis.severity);
  applyChatGPTBlocking();
}

function attachGlobalListeners() {
  document.addEventListener(
    'input',
    (ev) => {
      if (!extensionEnabled) return;
      const target = ev.target;
      if (!target) return;
      const el = getClosestEditableTarget(target);
      if (!el) {
        const active = document.activeElement;
        const fallback = getClosestEditableTarget(active);
        if (!fallback) return;
        scheduleAnalyzeForEvent(active);
        return;
      }

      // Debounce to avoid scanning on every keystroke burst.
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        scheduleAnalyzeForEvent(target);
      }, CONFIG.debounceMs);
    },
    true
  );

  // Some inputs trigger paste/insert without a normal 'input' event.
  document.addEventListener(
    'paste',
    (ev) => {
      if (!extensionEnabled) return;
      const target = ev.target;
      if (!target) return;
      const el = getClosestEditableTarget(target);
      if (!el) {
        const active = document.activeElement;
        const fallback = getClosestEditableTarget(active);
        if (!fallback) return;
        scheduleAnalyzeForEvent(active);
        return;
      }

      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => scheduleAnalyzeForEvent(target), CONFIG.debounceMs);
    },
    true
  );

  // Some UIs submit via form POST instead of Enter->click.
  document.addEventListener(
    'submit',
    (ev) => {
      if (!extensionEnabled) return;
      if (!isLikelyAIToolPage()) return;
      if (currentAction !== 'BLOCK') return;
      // Don't interfere with our own UI.
      const t = ev && ev.target;
      if (t && t.closest && t.closest('#plg-alert')) return;
      const form = ev.target;
      if (!form || typeof form.querySelector !== 'function') return;
      const hasChatInputInside = !!form.querySelector('textarea,[contenteditable="true"],[role="textbox"]');
      if (!hasChatInputInside) return;
      ev.preventDefault();
      ev.stopPropagation();
    },
    true
  );

  // Some editors update without firing `input` (or only on key events).
  // Debounced keyup helps detect those div/p based editors.
  document.addEventListener(
    'keyup',
    (ev) => {
      if (!extensionEnabled) return;
      const target = ev.target;
      if (!target) return;
      const el = getClosestEditableTarget(target) || getClosestEditableTarget(document.activeElement);
      if (!el) return;
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => scheduleAnalyzeForEvent(el), CONFIG.debounceMs);
    },
    true
  );
}

function startMutationObserverForAI() {
  if (window.__plgAIObserverAdded) return;
  window.__plgAIObserverAdded = true;

  // Throttle observer callbacks to keep overhead low.
  let lastRun = 0;
  const obs = new MutationObserver(() => {
    const now = Date.now();
    if (now - lastRun < 500) return;
    lastRun = now;
    // Buttons/inputs can re-mount; re-apply blocking state if needed.
    applyChatGPTBlocking();
  });
  obs.observe(document.documentElement, { childList: true, subtree: true });
}

(function init() {
  DEBUG && console.debug('[PLG] content.js init');

  createAlertUIIfMissing();

  initExtensionEnabled()
    .then((enabled) => {
      // Always start listeners, but gating via `extensionEnabled` will prevent scanning/blocking.
      addChatGPTGlobalInterceptors();
      attachGlobalListeners();
      startEnabledListener();
      startMutationObserverForAI();

      // Hide initial UI until we detect something.
      const el = document.getElementById('plg-alert');
      if (el) el.style.display = 'none';

      if (!enabled) {
        hideAlertUI();
        currentAction = 'NONE';
        currentRisk = 0;
        currentSeverity = 'LOW';
      }
    })
    .catch(() => {
      addChatGPTGlobalInterceptors();
      attachGlobalListeners();
      startEnabledListener();
      startMutationObserverForAI();
    });
})();


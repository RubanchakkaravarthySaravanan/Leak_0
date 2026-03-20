(function () {
  'use strict';

  // Rule-based detection engine.
  // Each rule returns masked findings (never raw user input).
  // For auto-fixing, each rule also provides a `replace(text, ctx)` method.

  const SEVERITY = {
    CRITICAL: 'CRITICAL',
    HIGH: 'HIGH',
    MEDIUM: 'MEDIUM',
    LOW: 'LOW'
  };

  function findRegexMatches(text, re, maxMatches) {
    const out = [];
    if (!text) return out;
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      if (m[0]) out.push(m[0]);
      if (out.length >= maxMatches) break;
      // Avoid infinite loops for zero-length matches.
      if (re.lastIndex === m.index) re.lastIndex++;
    }
    return out;
  }

  function findRegexMatchesCapture(text, re, maxMatches, captureIndex) {
    const out = [];
    if (!text) return out;
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      const v = m[captureIndex];
      if (v) out.push(v);
      if (out.length >= maxMatches) break;
      if (re.lastIndex === m.index) re.lastIndex++;
    }
    return out;
  }

  function luhnCheck(digitsOnly) {
    // Basic Luhn validation for credit-card-like numbers.
    const s = digitsOnly.replace(/\D/g, '');
    if (s.length < 13 || s.length > 19) return false;
    let sum = 0;
    let alt = false;
    for (let i = s.length - 1; i >= 0; i--) {
      let n = parseInt(s.charAt(i), 10);
      if (alt) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      alt = !alt;
    }
    return sum % 10 === 0;
  }

  function uniqStrings(arr) {
    const seen = new Set();
    const out = [];
    for (const x of arr) {
      if (seen.has(x)) continue;
      seen.add(x);
      out.push(x);
    }
    return out;
  }

  // Important: regex must not rely on masking behavior.
  // Masking should output values that do NOT re-match the same regexes.
  const rules = [
    // --- PRIVATE KEYS ---
    {
      id: 'private_key_pem',
      name: 'Private key (PEM)',
      risk: 99,
      severity: SEVERITY.CRITICAL,
      detect(text, ctx) {
        const re =
          /-----BEGIN (?:[A-Z ]+)?PRIVATE KEY-----[\s\S]{0,6000}?-----END (?:[A-Z ]+)?PRIVATE KEY-----/gim;
        const matches = findRegexMatches(text, re, ctx.maxPerRule);
        if (!matches.length) return [];
        return matches.map((m) => ({
          kind: 'private_key',
          text: `Private key detected: ${ctx.maskForKind(m, 'private_key')}`
        }));
      },
      replace(text, ctx) {
        const re =
          /-----BEGIN (?:[A-Z ]+)?PRIVATE KEY-----[\s\S]{0,6000}?-----END (?:[A-Z ]+)?PRIVATE KEY-----/gim;
        return text.replace(re, () => ctx.maskForKind('[PRIVATE_KEY_BLOCK]', 'private_key'));
      }
    },
    {
      id: 'private_key_openssh',
      name: 'Private key (OpenSSH)',
      risk: 98,
      severity: SEVERITY.CRITICAL,
      detect(text, ctx) {
        const re =
          /-----BEGIN OPENSSH PRIVATE KEY-----[\s\S]{0,6000}?-----END OPENSSH PRIVATE KEY-----/gim;
        const matches = findRegexMatches(text, re, ctx.maxPerRule);
        if (!matches.length) return [];
        return matches.map((m) => ({
          kind: 'private_key',
          text: `Private key detected: ${ctx.maskForKind(m, 'private_key')}`
        }));
      },
      replace(text, ctx) {
        const re =
          /-----BEGIN OPENSSH PRIVATE KEY-----[\s\S]{0,6000}?-----END OPENSSH PRIVATE KEY-----/gim;
        return text.replace(re, () => ctx.maskForKind('[PRIVATE_KEY_BLOCK]', 'private_key'));
      }
    },

    // --- API KEYS ---
    {
      id: 'api_key_openai_sk',
      name: 'API key (sk-...)',
      risk: 95,
      severity: SEVERITY.CRITICAL,
      detect(text, ctx) {
        const re = /\bsk-[A-Za-z0-9]{8,}\b/g;
        const matches = findRegexMatches(text, re, ctx.maxPerRule);
        if (!matches.length) return [];
        return matches.map((m) => ({
          kind: 'api_key',
          text: `API key detected: ${ctx.maskForKind(m, 'api_key')}`
        }));
      },
      replace(text, ctx) {
        const re = /\bsk-[A-Za-z0-9]{8,}\b/g;
        return text.replace(re, (m) => ctx.maskForKind(m, 'api_key'));
      }
    },
    {
      id: 'api_key_aws',
      name: 'AWS access key',
      risk: 92,
      severity: SEVERITY.CRITICAL,
      detect(text, ctx) {
        // AKIA/ASIA/A3T keys.
        const re = /\b(?:AKIA|ASIA|A3T)[A-Z0-9]{16}\b/g;
        const matches = findRegexMatches(text, re, ctx.maxPerRule);
        if (!matches.length) return [];
        return matches.map((m) => ({
          kind: 'api_key',
          text: `AWS access key detected: ${ctx.maskForKind(m, 'api_key')}`
        }));
      },
      replace(text, ctx) {
        const re = /\b(?:AKIA|ASIA|A3T)[A-Z0-9]{16}\b/g;
        return text.replace(re, (m) => ctx.maskForKind(m, 'api_key'));
      }
    },

    // --- JWT ---
    {
      id: 'jwt_token',
      name: 'JWT token',
      risk: 88,
      severity: SEVERITY.HIGH,
      detect(text, ctx) {
        // Typical JWTs start with base64url-encoded JSON header ("eyJ...").
        const re = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
        const matches = findRegexMatches(text, re, ctx.maxPerRule);
        if (!matches.length) return [];
        return matches.map((m) => ({
          kind: 'jwt',
          text: `JWT detected: ${ctx.maskForKind(m, 'jwt')}`
        }));
      },
      replace(text, ctx) {
        const re = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
        return text.replace(re, (m) => ctx.maskForKind(m, 'jwt'));
      }
    },

    // --- ACCESS / BEARER TOKENS ---
    {
      id: 'bearer_token',
      name: 'Bearer token',
      risk: 80,
      severity: SEVERITY.HIGH,
      detect(text, ctx) {
        const re = /\bBearer\s+([A-Za-z0-9._~-]{20,})\b/gi;
        const matches = findRegexMatchesCapture(text, re, ctx.maxPerRule, 1);
        if (!matches.length) return [];
        return matches.map((m) => ({
          kind: 'bearer_token',
          text: `Bearer token detected: ${ctx.maskForKind(m, 'bearer_token')}`
        }));
      },
      replace(text, ctx) {
        const re = /\bBearer\s+([A-Za-z0-9._~-]{20,})\b/gi;
        return text.replace(re, (full, token) => `Bearer ${ctx.maskForKind(token, 'bearer_token')}`);
      }
    },
    {
      id: 'access_token_assignment',
      name: 'Access token assignment',
      risk: 75,
      severity: SEVERITY.HIGH,
      detect(text, ctx) {
        const re =
          /\b(?:access[_-]?token|accesstoken)\s*[:=]\s*["']?([A-Za-z0-9._~-]{10,})["']?/gi;
        const matches = findRegexMatchesCapture(text, re, ctx.maxPerRule, 1);
        if (!matches.length) return [];
        return matches.map((m) => ({
          kind: 'access_token',
          text: `Access token detected: ${ctx.maskForKind(m, 'access_token')}`
        }));
      },
      replace(text, ctx) {
        const re =
          /\b(?:access[_-]?token|accesstoken)\s*[:=]\s*["']?([A-Za-z0-9._~-]{10,})["']?/gi;
        return text.replace(re, (full, token) => {
          // Preserve the prefix and only mask the value.
          return full.replace(token, ctx.maskForKind(token, 'access_token'));
        });
      }
    },

    // --- reCAPTCHA site keys ---
    {
      id: 'recaptcha_site_key',
      name: 'reCAPTCHA site key',
      risk: 90,
      severity: SEVERITY.CRITICAL,
      detect(text, ctx) {
        const re =
          /\b((?:NEXT_PUBLIC_)?RECAPTCHA_SITE_KEY)\s*([:=])\s*["']?([A-Za-z0-9_-]{20,})["']?/gi;
        const matches = [];
        re.lastIndex = 0;
        let m;
        while ((m = re.exec(text)) !== null) {
          const key = (m[1] || '').trim();
          const sep = (m[2] || '').trim();
          const val = (m[3] || '').trim();
          if (!key || !val) continue;
          matches.push({
            kind: 'recaptcha_site_key',
            text: `reCAPTCHA site key detected: ${ctx.maskForKind(key, 'env_key')}${sep}${ctx.maskForKind(
              val,
              'recaptcha_site_key'
            )}`
          });
          if (matches.length >= ctx.maxPerRule) break;
          if (re.lastIndex === m.index) re.lastIndex++;
        }
        return matches;
      },
      replace(text, ctx) {
        const re =
          /\b((?:NEXT_PUBLIC_)?RECAPTCHA_SITE_KEY)\s*([:=])\s*["']?([A-Za-z0-9_-]{20,})["']?/gi;
        return text.replace(re, (full, key, sep, val) => {
          return `${key}${sep}${ctx.maskForKind(val, 'recaptcha_site_key')}`;
        });
      }
    },

    // --- PAN (Primary Account Number) ---
    {
      id: 'pan_number',
      name: 'PAN number',
      risk: 85,
      severity: SEVERITY.HIGH,
      detect(text, ctx) {
        const re = /\b[A-Z]{5}\d{4}[A-Z]{1}\b/gi;
        const matches = findRegexMatches(text, re, ctx.maxPerRule);
        if (!matches.length) return [];
        return matches.map((m) => ({
          kind: 'pan',
          text: `PAN detected: ${ctx.maskForKind(m, 'pan')}`
        }));
      },
      replace(text, ctx) {
        const re = /\b[A-Z]{5}\d{4}[A-Z]{1}\b/gi;
        return text.replace(re, (m) => ctx.maskForKind(m, 'pan'));
      }
    },

    // --- Aadhaar ---
    {
      id: 'aadhaar_number',
      name: 'Aadhaar number',
      risk: 70,
      severity: SEVERITY.HIGH,
      detect(text, ctx) {
        const re = /\b\d{4}\s?\d{4}\s?\d{4}\b/g;
        const matches = findRegexMatches(text, re, ctx.maxPerRule);
        if (!matches.length) return [];
        return matches.map((m) => ({
          kind: 'aadhaar',
          text: `Aadhaar detected: ${ctx.maskForKind(m, 'aadhaar')}`
        }));
      },
      replace(text, ctx) {
        const re = /\b\d{4}\s?\d{4}\s?\d{4}\b/g;
        return text.replace(re, (m) => ctx.maskForKind(m, 'aadhaar'));
      }
    },

    // --- Credit cards ---
    {
      id: 'credit_card',
      name: 'Credit card number',
      risk: 96,
      severity: SEVERITY.CRITICAL,
      detect(text, ctx) {
        // Candidate: 13-19 digits with optional spaces/dashes.
        const candidateRe = /\b(?:\d[ -]*?){13,19}\b/g;
        const rawCandidates = findRegexMatches(text, candidateRe, 24);
        const digitCandidates = uniqStrings(
          rawCandidates
            .map((m) => m.replace(/\D/g, ''))
            .filter((d) => d.length >= 13 && d.length <= 19 && luhnCheck(d))
        );
        if (!digitCandidates.length) return [];
        return digitCandidates.slice(0, ctx.maxPerRule).map((digits) => ({
          kind: 'credit_card',
          text: `Credit card detected: ${ctx.maskForKind(digits, 'credit_card')}`
        }));
      },
      replace(text, ctx) {
        const candidateRe = /\b(?:\d[ -]*?){13,19}\b/g;
        return text.replace(candidateRe, (m) => {
          const digits = m.replace(/\D/g, '');
          if (!luhnCheck(digits)) return m; // avoid false positives
          return ctx.maskForKind(digits, 'credit_card');
        });
      }
    },

    // --- Emails / Phones / IPs ---
    {
      id: 'email',
      name: 'Email address',
      risk: 35,
      severity: SEVERITY.MEDIUM,
      detect(text, ctx) {
        const re = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
        const matches = findRegexMatches(text, re, ctx.maxPerRule);
        if (!matches.length) return [];
        return matches.map((m) => ({
          kind: 'email',
          text: `Email detected: ${ctx.maskForKind(m, 'email')}`
        }));
      },
      replace(text, ctx) {
        const re = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
        return text.replace(re, (m) => ctx.maskForKind(m, 'email'));
      }
    },
    {
      id: 'phone',
      name: 'Phone number',
      risk: 30,
      severity: SEVERITY.MEDIUM,
      detect(text, ctx) {
        const re = /\b(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?)?\d{3,4}[\s.-]?\d{3,4}\b/g;
        const matches = findRegexMatches(text, re, 24);
        const normalized = uniqStrings(
          matches
            .map((m) => m.replace(/\D/g, ''))
            .filter((digits) => digits.length >= 10)
        );
        if (!normalized.length) return [];
        return normalized.slice(0, ctx.maxPerRule).map((digits) => ({
          kind: 'phone',
          text: `Phone detected: ${ctx.maskForKind(digits, 'phone')}`
        }));
      },
      replace(text, ctx) {
        const re = /\b(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?)?\d{3,4}[\s.-]?\d{3,4}\b/g;
        return text.replace(re, (m) => {
          const digits = m.replace(/\D/g, '');
          if (digits.length < 10) return m;
          return ctx.maskForKind(digits, 'phone');
        });
      }
    },
    {
      id: 'ip',
      name: 'IP address',
      risk: 40,
      severity: SEVERITY.MEDIUM,
      detect(text, ctx) {
        const ipv4Re =
          /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
        const ipv6Re = /\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b/g;
        const matches = uniqStrings([
          ...findRegexMatches(text, ipv4Re, ctx.maxPerRule),
          ...findRegexMatches(text, ipv6Re, ctx.maxPerRule)
        ]);
        if (!matches.length) return [];
        return matches.map((m) => ({
          kind: 'ip',
          text: `IP detected: ${ctx.maskForKind(m, 'ip')}`
        }));
      },
      replace(text, ctx) {
        const ipv4Re =
          /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
        const ipv6Re = /\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b/g;
        let out = text.replace(ipv4Re, (m) => ctx.maskForKind(m, 'ip'));
        out = out.replace(ipv6Re, (m) => ctx.maskForKind(m, 'ip'));
        return out;
      }
    },

    // --- Env assignment secrets / sensitive keywords ---
    {
      id: 'env_secret_assignment',
      name: 'Secret-like env assignment',
      risk: 45,
      severity: SEVERITY.HIGH,
      detect(text, ctx) {
        const sensitiveKeyRe =
          /(secret|api[_-]?key|apikey|private|privkey|access[_-]?token|token|password|credential|confidential|bearer|refresh[_-]?token)/i;
        const assignRe = /(^|[^A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]{1,})\s*[:=]\s*([^\s"'`;,]{4,})/g;
        const findings = [];
        let m;
        let count = 0;
        while ((m = assignRe.exec(text)) !== null) {
          const key = (m[2] || '').trim();
          const val = (m[3] || '').trim();
          if (!key || !val) continue;
          if (!sensitiveKeyRe.test(key)) continue;
          findings.push({
            kind: 'env_secret',
            text: `Secret assignment detected: ${ctx.maskForKind(key, 'env_key')}=${ctx.maskForKind(
              val,
              'env_value'
            )}`
          });
          count++;
          if (count >= ctx.maxPerRule) break;
        }
        return findings;
      },
      replace(text, ctx) {
        const sensitiveKeyRe =
          /(secret|api[_-]?key|apikey|private|privkey|access[_-]?token|token|password|credential|confidential|bearer|refresh[_-]?token)/i;
        const assignRe = /(^|[^A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]{1,})\s*[:=]\s*([^\s"'`;,]{4,})/g;
        return text.replace(assignRe, (full, left, key, val) => {
          if (!sensitiveKeyRe.test(key)) return full;
          return `${left}${ctx.maskForKind(key, 'env_key')}=${ctx.maskForKind(val, 'env_value')}`;
        });
      }
    },

    {
      id: 'long_secret_like_token',
      name: 'Long token-like string',
      risk: 25,
      severity: SEVERITY.MEDIUM,
      detect(text, ctx) {
        // Exclude pure-digit sequences and reduce JWT-like false positives using dots check.
        const re = /\b(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9][A-Za-z0-9_-]{15,}\b/g;
        const matches = findRegexMatches(text, re, ctx.maxPerRule);
        if (!matches.length) return [];
        return matches.map((m) => ({
          kind: 'long_token',
          text: `Token-like secret detected: ${ctx.maskForKind(m, 'long_token')}`
        }));
      },
      replace(text, ctx) {
        const re = /\b(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9][A-Za-z0-9_-]{15,}\b/g;
        return text.replace(re, (m) => ctx.maskForKind(m, 'long_token'));
      }
    },

    {
      id: 'sensitive_keyword',
      name: 'Sensitive keyword',
      risk: 10,
      severity: SEVERITY.LOW,
      detect(text, ctx) {
        const keywords = ['password', 'token', 'secret', 'confidential', 'private', 'credential'];
        const lower = String(text || '').toLowerCase();
        const findings = [];
        for (const kw of keywords) {
          if (lower.includes(kw)) {
            findings.push({ kind: 'keyword', text: `Sensitive keyword present: ${kw}` });
          }
          if (findings.length >= ctx.maxPerRule) break;
        }
        return findings;
      },
      replace(text, ctx) {
        // Do not modify user input for keyword-only matches.
        return text;
      }
    }
  ];

  // Store on globalThis in a tamper-resistant way (avoid writable/configurable props).
  try {
    Object.defineProperty(globalThis, 'PLG_DETECTION_RULES', {
      value: rules,
      writable: false,
      configurable: false,
      enumerable: false
    });
  } catch (e) {
    // Best-effort fallback.
    globalThis.PLG_DETECTION_RULES = rules;
  }
})();


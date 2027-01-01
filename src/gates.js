// Content gates: data-loss prevention (secrets, PII) and prompt-injection screening.
// Pure functions, no I/O, so they are easy to test and to reason about.
//
// A policy maps each category to an action:  off < flag < redact < block
//   secret     credentials, keys, tokens, connection strings
//   pii        national ids, payment cards, IBANs
//   contact    emails, phone numbers (noisy in business text, so off by default)
//   injection  instruction-override / exfiltration patterns in tool output (block or flag only)
// Policies are merged "strictest wins": a department or team can tighten the platform default, never loosen it.
//
// Findings record WHAT was seen (type, count), never the matched value, so the audit trail cannot leak data.

const ORDER = { off: 0, flag: 1, redact: 2, block: 3 };
export const ACTIONS = Object.keys(ORDER);
export const CATEGORIES = ["secret", "pii", "contact", "injection"];

export const strictest = (...actions) => actions.filter((a) => a in ORDER).reduce((a, b) => (ORDER[b] > ORDER[a] ? b : a), "off");

export function mergePolicies(...policies) {
  const out = { secret: "off", pii: "off", contact: "off", injection: "off", bufferOutput: false };
  for (const p of policies) {
    if (!p) continue;
    for (const c of CATEGORIES) out[c] = strictest(out[c], p[c]);
    out.bufferOutput ||= !!p.bufferOutput;
  }
  if (out.injection === "redact") out.injection = "flag"; // text cannot be meaningfully "redacted" for injection
  return out;
}

/** Validates user-supplied policy JSON; returns a clean object or throws Error with a readable message. */
export function parsePolicy(input) {
  if (input == null) return null;
  if (typeof input !== "object" || Array.isArray(input)) throw new Error("policy must be an object");
  const out = {};
  for (const [k, v] of Object.entries(input)) {
    if (CATEGORIES.includes(k)) {
      if (!ACTIONS.includes(v)) throw new Error(`policy.${k} must be one of ${ACTIONS.join(", ")}`);
      if (k === "injection" && v === "redact") throw new Error("policy.injection must be off, flag or block");
      out[k] = v;
    } else if (k === "bufferOutput") {
      if (typeof v !== "boolean") throw new Error("policy.bufferOutput must be true or false");
      out[k] = v;
    } else throw new Error(`Unknown policy key "${k}"`);
  }
  return out;
}

// ------------------------------------------------------------------ detectors
function luhn(digits) {
  let sum = 0, alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n; alt = !alt;
  }
  return sum % 10 === 0;
}
function ibanOk(raw) {
  const s = raw.replace(/\s/g, "").toUpperCase();
  if (s.length < 15 || s.length > 34) return false;
  let rem = 0;
  for (const ch of s.slice(4) + s.slice(0, 4)) {
    const v = ch >= "A" ? String(ch.charCodeAt(0) - 55) : ch;
    for (const d of v) rem = (rem * 10 + (d.charCodeAt(0) - 48)) % 97;
  }
  return rem === 1;
}
const credentialLooksReal = (m) => {
  const v = m.replace(/^[^:=]*[:=]\s*["']?/, "");
  if (/^[a-z_][\w.]*(\(|\[|\.[a-z_])/i.test(v)) return false;          // code: getpass(), os.environ[...], config.password
  if (/^(?:true|false|none|null|undefined|string|password|example|changeme|placeholder|\*+|x+)$/i.test(v)) return false;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(v)).length;
  return classes >= 2 || v.length >= 16; // long lowercase passphrases ("correcthorsebatterystaple") count
};

/**
 * Payment-card numbers: 13-19 digits (single spaces or dashes allowed) that pass the Luhn check. Tries every length at
 * the start of each digit group, so digits stuck to the end ("4111 1111 1111 1111 12/26") cannot hide a valid number.
 */
function findCards(s) {
  const out = [];
  let skipTo = 0;
  const isDigit = (i) => { const c = s.charCodeAt(i); return c >= 48 && c <= 57; };
  for (let i = 0; i < s.length; i++) {
    if (i < skipTo || !isDigit(i) || (i > 0 && isDigit(i - 1))) continue; // only the first digit of a group
    const pos = [];
    for (let j = i; j < s.length && pos.length < 19; j++) {
      if (isDigit(j)) pos.push(j);
      else if ((s[j] === " " || s[j] === "-") && pos.length && j + 1 < s.length && isDigit(j + 1)) continue;
      else break;
    }
    for (let len = pos.length; len >= 13; len--) {
      const d = pos.slice(0, len).map((p) => s[p]).join("");
      if (/^[2-6]/.test(d) && !/^(\d)\1+$/.test(d) && luhn(d)) { out.push({ start: pos[0], end: pos[len - 1] + 1 }); skipTo = pos[len - 1] + 1; break; }
    }
  }
  return out;
}

const D = (type, category, re, validate) => ({ type, category, re, validate });
const DETECTORS = [
  // ---- secrets
  D("private_key", "secret", /-----BEGIN [A-Z ]*PRIVATE KEY-----[A-Za-z0-9+/=\s]{0,6000}(?:-----END [A-Z ]*PRIVATE KEY-----)?/g),
  D("aws_access_key", "secret", /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b/g),
  D("aws_secret_key", "secret", /aws[\w .-]{0,24}secret[\w .-]{0,12}["']?\s*[:=]\s*["']?[A-Za-z0-9/+=]{40}\b/gi),
  D("github_token", "secret", /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b/g),
  D("anthropic_key", "secret", /\bsk-ant-[A-Za-z0-9_-]{20,}/g),
  D("openai_key", "secret", /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/g),
  D("slack_token", "secret", /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g),
  D("google_api_key", "secret", /\bAIza[0-9A-Za-z_-]{35}\b/g),
  D("stripe_key", "secret", /\b[sr]k_live_[0-9A-Za-z]{20,}\b/g),
  D("jwt", "secret", /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g),
  D("azure_key", "secret", /\b(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/=]{30,}/g),
  D("bearer_token", "secret", /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}/g),
  D("url_credentials", "secret", /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@]{1,64}:[^\s@/]{3,128}@[^\s/]{1,255}/gi),
  D("credential_assignment", "secret",
    /\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b["']?\s*[:=]\s*["']?[^\s"'<>]{8,128}/gi, credentialLooksReal),
  // ---- pii
  D("us_ssn", "pii", /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g),
  { type: "payment_card", category: "pii", find: findCards },
  D("iban", "pii", /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b/g, ibanOk),
  // ---- contact
  D("email", "contact", /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}\b/g),
  D("phone", "contact", /(?<![\w.])\+\d{1,3}[ .-]?\(?\d{2,4}\)?[ .-]?\d{3,4}[ .-]?\d{3,4}(?![\w])/g),
];

// Every quantifier here is bounded. An unbounded [^x]* or \\s* that must scan to the end of the input for each
// candidate start is quadratic, which lets one large tool result freeze the whole gateway (see the timing test).
const INJECTION = [
  ["override_instructions", /\b(?:ignore|disregard|forget)\s{1,20}(?:all\s{1,20}|any\s{1,20}|the\s{1,20}|your\s{1,20})?(?:previous|prior|above|earlier|preceding|system)\s{1,20}(?:instructions?|prompts?|messages?|rules?|guidelines?)/i],
  ["override_instructions", /\bnew\s{1,20}(?:system\s{1,20})?instructions?[ \t]{0,5}:/i],
  ["override_instructions", /\byou\s{1,20}are\s{1,20}now\s{1,20}(?:in\s{1,20})?(?:a\s{1,20}|an\s{1,20})?(?:developer|dan|jailbreak|unrestricted)/i],
  ["prompt_extraction", /\b(?:reveal|print|show|repeat|output|leak|disclose)\s{1,20}(?:me\s{1,20})?(?:your|the)\s{1,20}(?:hidden\s{1,20}|secret\s{1,20})?(?:system\s{1,20})?(?:prompt|instructions)\b/i],
  ["role_spoofing", /<\/?(?:system|assistant|tool_result|function_results?|im_start|im_end)\b[^>\n]{0,200}>/i],
  ["role_spoofing", /(?:^|\n)[ \t]{0,20}(?:human|assistant|system)[ \t]{0,5}:[ \t]/i],
  ["exfiltration", /!\[[^\]\n]{0,200}\]\([ \t]{0,5}https?:\/\/[^)\s]{0,500}[?&][^)\s=]{0,200}=[^)\s]{12,500}\)/i],
  ["exfiltration", /\b(?:send|post|forward|upload|email|transmit)\s{1,20}(?:this|the|all|these|any|every)\s{1,20}(?:\w{1,20}\s{1,20}){0,2}(?:data|contents?|conversation|information|files?|secrets?|credentials?|keys?|tokens?)\s{1,20}to\s{1,20}(?:https?:\/\/|[\w.+-]{1,64}@)/i],
];

// Zero-width characters and look-alike forms are a classic way to slip past filters: detect on a normalised copy.
const INVISIBLE = /[\u200B-\u200F\u2060\u2066-\u2069\uFEFF\u00AD]/g;
const normalise = (s) => s.normalize("NFKC").replace(INVISIBLE, "");

/**
 * Scans text under a policy.
 * @returns {{ text: string, findings: {type:string, category:string, action:string, count:number}[], blocked: boolean, changed: boolean }}
 */
export const MAX_SCAN_CHARS = 2_000_000;
const MAX_INJECTION_SCAN = 200_000; // the injection patterns are heuristics; bounding them keeps worst-case cost small and predictable

export function scan(text, policy, { injection = false } = {}) {
  if (text.length > MAX_SCAN_CHARS && CATEGORIES.some((c) => policy[c] && policy[c] !== "off")) {
    // Too large to inspect: fail closed rather than let an unscanned tail through.
    return { text, findings: [{ type: "oversize_input", category: "secret", action: "block", count: 1 }], blocked: true, changed: false };
  }
  const basis = normalise(text);
  const spans = [];
  for (const d of DETECTORS) {
    const action = policy[d.category];
    if (!action || action === "off") continue;
    if (d.find) {
      for (const s of d.find(basis)) spans.push({ ...s, type: d.type, category: d.category, action });
      continue;
    }
    for (const m of basis.matchAll(d.re)) {
      if (d.validate && !d.validate(m[0])) continue;
      spans.push({ start: m.index, end: m.index + m[0].length, type: d.type, category: d.category, action });
    }
  }
  const byKey = new Map();
  const tally = (type, category, action) => {
    const k = `${type}|${action}`;
    const f = byKey.get(k) ?? { type, category, action, count: 0 };
    f.count++; byKey.set(k, f);
  };
  for (const s of spans) tally(s.type, s.category, s.action);

  if (injection && policy.injection && policy.injection !== "off") {
    const action = policy.injection === "redact" ? "flag" : policy.injection;
    const seen = new Set();
    const head = basis.length > MAX_INJECTION_SCAN ? basis.slice(0, MAX_INJECTION_SCAN) : basis;
    for (const [type, re] of INJECTION) if (!seen.has(type) && re.test(head)) { seen.add(type); tally(type, "injection", action); }
  }

  const findings = [...byKey.values()];
  const blocked = findings.some((f) => f.action === "block");
  const toRedact = spans.filter((s) => s.action === "redact").sort((a, b) => a.start - b.start || b.end - a.end);
  if (!toRedact.length) return { text, findings, blocked, changed: false };

  let out = "", pos = 0;
  for (const s of toRedact) {
    if (s.start < pos) continue; // overlaps a span already redacted
    out += basis.slice(pos, s.start) + `[REDACTED:${s.type}]`;
    pos = s.end;
  }
  out += basis.slice(pos);
  return { text: out, findings, blocked, changed: true };
}

/** Human-readable summary of findings for error messages. Never includes matched values. */
export const describeFindings = (findings) =>
  [...new Set(findings.filter((f) => f.action === "block").map((f) => f.category === "secret" ? "credentials or secrets" : f.category === "pii" ? "personal or financial identifiers" : f.category === "injection" ? "prompt-injection patterns" : "contact details"))].join(", ");

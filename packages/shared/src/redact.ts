/**
 * §9.5 Redaction — applied to stored/WS-published arguments, results and any log-adjacent data.
 * The real forwarded request/response to the upstream is NOT redacted (it is the actual call); only
 * what we persist/publish is scrubbed. Values matching built-in secret shapes, or located under
 * secret-typed keys, are replaced with a marker. The forwarded request is not affected unless a
 * user rule blocks calls containing secrets.
 *
 * Patterns are ON by default for stored logs (§9.5). Anything redacted is flagged `redacted`.
 */

const SECRET_KEY_RE =
  /(^|[._-])(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|secret[_-]?key|private[_-]?key|client[_-]?secret|authorization|cookie|session)/i;

const REDACT_MARKER = '[REDACTED]';

// Value-level secret shapes (regex). Kept conservative to avoid over-redaction while covering the
// §9.5 list. The MCProxy-style key shape is the primary target.
const VALUE_PATTERNS: { re: RegExp; label: string }[] = [
  { re: /\b(mcp_live|mcp_test)_[A-Za-z0-9]{24,}\b/g, label: 'api-key' },
  { re: /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b/gi, label: 'bearer-token' },
  { re: /\b(?:sk|ghp|AKIA)[A-Za-z0-9_-]{16,}\b/g, label: 'provider-key' },
  // credit-card-like numbers (13-16 digits, optional spaces/dashes)
  { re: /\b(?:\d[ -]?){13,16}\b/g, label: 'card-number' },
];

export interface RedactResult {
  value: unknown;
  redacted: boolean;
  matched: string[]; // pattern/field labels hit (for the audit badge), never the value
}

function redactString(input: string): { output: string; matched: string[] } {
  const matched: string[] = [];
  let out = input;
  for (const { re, label } of VALUE_PATTERNS) {
    if (re.test(out)) {
      matched.push(label);
      out = out.replace(re, REDACT_MARKER);
    }
    re.lastIndex = 0;
  }
  return { output: out, matched };
}

function isSensitiveKey(key: string): boolean {
  return SECRET_KEY_RE.test(key);
}

/**
 * Recursively redact a JSON-safe value. Keyword/number leaves are returned unchanged; strings are
 * scrubbed against value patterns; object keys that look like secrets have their value replaced.
 */
export function redactValue(
  input: unknown,
  _depth = 0,
  redacted = false,
  matched: string[] = [],
): RedactResult {
  if (input === null || input === undefined) return { value: input, redacted, matched };
  if (typeof input === 'string') {
    if (input.length === 0) return { value: input, redacted, matched };
    const { output, matched: m } = redactString(input);
    return { value: output, redacted: redacted || m.length > 0, matched: matched.concat(m) };
  }
  if (typeof input === 'number' || typeof input === 'boolean') {
    return { value: input, redacted, matched };
  }
  if (Array.isArray(input)) {
    let anyRed = redacted;
    const out = input.map((v) => {
      const r = redactValue(v, _depth + 1, anyRed, matched);
      anyRed = anyRed || r.redacted;
      matched.push(...r.matched);
      return r.value;
    });
    return { value: out, redacted: anyRed, matched: matched.filter((x, i, a) => a.indexOf(x) === i) };
  }
  if (typeof input === 'object') {
    const obj = input as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    let anyRed = redacted;
    for (const [k, v] of Object.entries(obj)) {
      if (isSensitiveKey(k)) {
        matched.push(`key:${k}`);
        out[k] = REDACT_MARKER;
        anyRed = true;
      } else {
        const r = redactValue(v, _depth + 1, anyRed, matched);
        anyRed = anyRed || r.redacted;
        matched.push(...r.matched);
        out[k] = r.value;
      }
    }
    return { value: out, redacted: anyRed, matched: matched.filter((x, i, a) => a.indexOf(x) === i) };
  }
  return { value: input, redacted, matched };
}

export { REDACT_MARKER };

/** Redact the string form of a log line (operational logs) to catch keys that slipped through. */
export function redactLogLine(line: string): string {
  return line.replace(/(apiKey=|api_key=)[^&\s]+/gi, '$1[REDACTED]').replace(/\b(Authorization:?\s*)\S+/gi, '$1[REDACTED]');
}
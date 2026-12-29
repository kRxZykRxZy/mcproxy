/**
 * Policy model (§9). Stored as versioned jsonb on user_policies (global default) and optionally
 * per endpoint (endpoints.policy). The proxy core evaluates this BEFORE any upstream fetch.
 *
 * v1 shape:
 * {
 *   version: 1,
 *   mode: 'blocklist' | 'allowlist',      // default 'blocklist'
 *   toolBlocklist: string[],              // tools blocked (blocklist mode)
 *   toolAllowlist: string[],              // tools allowed (allowlist mode); empty => block all
 *   argumentRules: Array<{
 *     id: string,
 *     path: string,                        // dotted arg path, e.g. 'command'
 *     op: 'equals' | 'contains' | 'regex',
 *     value: string
 *   }>,
 *   approveTools: string[],               // these tools require human approval ($9.4)
 *   killSwitch: boolean,
 *   monitorMode: boolean                  // log what would be blocked, allow through
 * }
 */

export interface ArgumentRule {
  id: string;
  path: string;
  op: 'equals' | 'contains' | 'regex';
  value: string;
}

export interface PolicyV1 {
  version?: 1;
  mode?: 'blocklist' | 'allowlist';
  toolBlocklist?: string[];
  toolAllowlist?: string[];
  argumentRules?: ArgumentRule[];
  approveTools?: string[];
  killSwitch?: boolean;
  monitorMode?: boolean;
}

export type Policy = PolicyV1;

export const DEFAULT_POLICY: Policy = {
  version: 1,
  mode: 'blocklist',
  toolBlocklist: [],
  toolAllowlist: [],
  argumentRules: [],
  approveTools: [],
  killSwitch: false,
  monitorMode: false,
};

export type PolicyAction =
  | { action: 'allow'; ruleId: string | null; reason: string; monitor?: boolean }
  | { action: 'block'; ruleId: string; reason: string; monitor: boolean }
  | { action: 'approve'; ruleId: string; reason: string };

/** ReDoS guard wrapper: refuses regexes that are pathological subject/pattern length pairs. */
export function safeRegex(pattern: string, subject: string, maxPatternLen = 256, maxSubjectLen = 4096): boolean {
  if (pattern.length > maxPatternLen) return false;
  if (subject.length > maxSubjectLen) return false;
  try {
    return new RegExp(pattern).test(subject);
  } catch {
    return false;
  }
}

function getByPath(obj: unknown, path: string): unknown {
  return path
    .split('.')
    .reduce<unknown>((acc, key) => (acc && typeof acc === 'object' ? (acc as Record<string, unknown>)[key] : undefined), obj);
}

export function matchArgumentRule(rule: ArgumentRule, args: Record<string, unknown>): boolean {
  const value = getByPath(args, rule.path);
  if (typeof value !== 'string') {
    // allow numeric/boolean compare via String() so e.g. {a:1} matches equals "1"
    if (value === undefined || value === null) return false;
    if (rule.op === 'equals' && String(value) === rule.value) return true;
    return false;
  }
  switch (rule.op) {
    case 'equals':
      return value === rule.value;
    case 'contains':
      return value.includes(rule.value);
    case 'regex':
      return safeRegex(rule.value, value);
    default:
      return false;
  }
}

/**
 * Evaluate a tools/call against a policy. Returns allow/block/approve with the matching rule id.
 * First-match-wins; decisions + rule ids are logged (§5.2). monitorMode downgrades blocks to
 * allow-with-monitor so users can tune rules safely (§9.1).
 */
export function evaluateToolCallPolicy(
  policy: Policy | undefined | null,
  toolName: string,
  arguments_: Record<string, unknown>,
): PolicyAction {
  const p: Policy = { ...DEFAULT_POLICY, ...(policy ?? {}) };

  if (p.killSwitch) return { action: 'block', ruleId: 'kill_switch', reason: 'kill switch is on', monitor: false };

  const mode = p.mode ?? 'blocklist';
  const monitor = p.monitorMode ?? false;

  const decision = (ruleId: string, reason: string): PolicyAction =>
    monitor
      ? { action: 'allow', ruleId, reason, monitor: true }
      : { action: 'block', ruleId, reason, monitor: false };

  if (mode === 'allowlist') {
    if (!(p.toolAllowlist ?? []).includes(toolName)) {
      return decision('allowlist', `tool ${toolName} is not in the allowlist`);
    }
  } else {
    if ((p.toolBlocklist ?? []).includes(toolName)) {
      return decision('blocklist', `tool ${toolName} is blocklisted`);
    }
  }

  for (const rule of p.argumentRules ?? []) {
    if (matchArgumentRule(rule, arguments_)) {
      return decision(`arg:${rule.id}`, `argument rule ${rule.path} ${rule.op} matched`);
    }
  }

  if ((p.approveTools ?? []).includes(toolName)) {
    return { action: 'approve', ruleId: 'approve', reason: `tool ${toolName} requires approval` };
  }

  return { action: 'allow', ruleId: null, reason: 'ok' };
}

/** Ship a small set of sensible, OFF-by-default preset rules (§9.1). */
export const PRESET_ARGUMENT_RULES: ArgumentRule[] = [
  { id: 'preset-path-traversal', path: 'path', op: 'contains', value: '..' },
  { id: 'preset-destructive-shell', path: 'command', op: 'regex', value: 'rm\\s+-rf' },
  { id: 'preset-cred-exfil', path: 'command', op: 'regex', value: 'curl\\s+.*(api[_-]?key|secret|token|password)' },
];

export function applyPresetDefaults(policy: Policy): Policy {
  return { ...policy, argumentRules: [...(policy.argumentRules ?? []), ...PRESET_ARGUMENT_RULES] };
}
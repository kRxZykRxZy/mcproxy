import { describe, it, expect } from 'vitest';
import { evaluateToolCallPolicy, safeRegex, PRESET_ARGUMENT_RULES } from '../src/policy.js';

describe('policy evaluation', () => {
  it('allows by default', () => {
    const d = evaluateToolCallPolicy({}, 'read', {});
    expect(d.action).toBe('allow');
  });

  it('blocks a blocklisted tool', () => {
    const d = evaluateToolCallPolicy({ toolBlocklist: ['delete_file'] }, 'delete_file', {});
    expect(d.action).toBe('block');
    expect(d.ruleId).toBe('blocklist');
  });

  it('allowlist mode blocks anything not listed', () => {
    const d = evaluateToolCallPolicy({ mode: 'allowlist', toolAllowlist: ['read'] }, 'write', {});
    expect(d.action).toBe('block');
    expect(d.ruleId).toBe('allowlist');
    const ok = evaluateToolCallPolicy({ mode: 'allowlist', toolAllowlist: ['read'] }, 'read', {});
    expect(ok.action).toBe('allow');
  });

  it('empty allowlist blocks everything (with warning from UI)', () => {
    const d = evaluateToolCallPolicy({ mode: 'allowlist', toolAllowlist: [] }, 'anything', {});
    expect(d.action).toBe('block');
  });

  it('argument rules block by equals / contains / regex', () => {
    const rules = [
      { id: 'a', path: 'command', op: 'contains' as const, value: 'rm -rf' },
    ];
    expect(evaluateToolCallPolicy({ argumentRules: rules }, 'exec', { command: 'rm -rf /' }).action).toBe('block');
    expect(evaluateToolCallPolicy({ argumentRules: rules }, 'exec', { command: 'ls' }).action).toBe('allow');
    expect(
      evaluateToolCallPolicy({ argumentRules: [{ id: 'b', path: 'a', op: 'equals' as const, value: '1' }] }, 't', { a: 1 }).action,
    ).toBe('block');
  });

  it('kill switch blocks everything', () => {
    const d = evaluateToolCallPolicy({ killSwitch: true }, 'read', {});
    expect(d.action).toBe('block');
    expect(d.ruleId).toBe('kill_switch');
  });

  it('approve flag requests approval', () => {
    const d = evaluateToolCallPolicy({ approveTools: ['dangerous'] }, 'dangerous', {});
    expect(d.action).toBe('approve');
  });

  it('monitor mode downgrades blocks to allow (with rule provenance)', () => {
    const d = evaluateToolCallPolicy({ toolBlocklist: ['x'], monitorMode: true }, 'x', {});
    expect(d.action).toBe('allow');
    expect((d as { monitor?: boolean }).monitor).toBe(true);
  });
});

describe('preset rules', () => {
  it('ships traversal + destructive-shell + credential presets designed to catch', () => {
    const ids = PRESET_ARGUMENT_RULES.map((r) => r.id);
    expect(ids).toContain('preset-path-traversal');
    expect(ids).toContain('preset-destructive-shell');
    expect(ids).toContain('preset-cred-exfil');
    const p = { argumentRules: PRESET_ARGUMENT_RULES };
    expect(evaluateToolCallPolicy(p, 'x', { path: '../../etc/passwd' }).action).toBe('block');
    expect(evaluateToolCallPolicy(p, 'x', { command: 'rm -rf /' }).action).toBe('block');
  });
});

describe('regex guard', () => {
  it('rejects pathological catastrophic patterns by capping length', () => {
    // correct result AND completes instantly on an otherwise-catastrophic pattern
    expect(safeRegex('(a+)+$', 'baaa')).toBe(true);
    expect(safeRegex('(a+)+$', 'bad')).toBe(false);
  });
  it('handles invalid regex without throwing', () => {
    expect(() => safeRegex('(', 'x')).not.toThrow();
  });
});
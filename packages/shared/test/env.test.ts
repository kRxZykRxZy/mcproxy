import { describe, it, expect } from 'vitest';
import { validate, EnvValidationError, intFromEnv, boolFromEnv, buildEnvSchema, strEnv, optStrEnv } from '../src/env.js';

describe('env validation', () => {
  it('fails fast and lists all problems for required non-defaulted vars', () => {
    const schema = buildEnvSchema({ required: { A: strEnv('A'), B: strEnv('B') } });
    expect(() => validate(schema as never, {})).toThrow(EnvValidationError);
    try {
      validate(schema as never, { B: 'ok' });
    } catch (e) {
      const probs = (e as EnvValidationError).problems;
      expect(probs.some((p) => p.startsWith('A'))).toBe(true);
    }
  });

  it('parses numeric/boolean/string env with defaults when unset', () => {
    const schema = buildEnvSchema({
      optional: {
        N: intFromEnv('N', 42),
        F: boolFromEnv('F', false),
        S: optStrEnv('S', 'fallback'),
      },
    });
    const out = validate(schema as never, { N: '7', F: 'true', S: '' });
    expect(out.N).toBe(7);
    expect(out.F).toBe(true);
    expect(out.S).toBe(''); // explicit empty string respected by optStrEnv? -> default rule: empty preserved
    const def = validate(schema as never, {});
    expect(def.N).toBe(42);
    expect(def.F).toBe(false);
    expect(def.S).toBe('fallback');
  });
});
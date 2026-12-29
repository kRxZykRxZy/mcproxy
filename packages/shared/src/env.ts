/**
 * Boot-time env validation helpers (fail fast). Per-app schemas are composed from
 * required/optional maps; each app calls validateEnv and exits with a clear list of
 * missing/invalid vars if validation fails.
 */
import { z } from 'zod';

export { z };

export class EnvValidationError extends Error {
  constructor(public problems: string[]) {
    super(`Invalid environment: ${problems.join('; ')}`);
  }
}

/**
 * Build a schema from loose specs. Both required and optional props are added directly.
 * The helper parsers (intFromEnv/boolFromEnv/optStrEnv) already carry defaults and coerce
 * `undefined`, so a missing env key simply yields the default. Marking a key as `required`
 * is for parsers that have NO default and must be present (e.g. strEnv / z.string().min(1)).
 */
export function buildEnvSchema(cfg: {
  required?: Record<string, z.ZodTypeAny>;
  optional?: Record<string, z.ZodTypeAny>;
}): z.ZodObject<Record<string, z.ZodTypeAny>> {
  const shape: Record<string, z.ZodTypeAny> = {};
  for (const [k, v] of Object.entries(cfg.required ?? {})) shape[k] = v;
  for (const [k, v] of Object.entries(cfg.optional ?? {})) shape[k] = v;
  return z.object(shape);
}

/** Required non-empty string env var (fails fast if missing/empty). */
export const strEnv = (name: string) => z.string().min(1, `${name} is required`);

/** Optional string with a default. */
export const optStrEnv = (name: string, def = '') => z.string().default(def);

/** Optional int with a default and optional bounds; coerces from env strings. */
export const intFromEnv = (name: string, def: number, min?: number, max?: number) =>
  z.preprocess(
    (v) => (v === undefined || v === '' ? def : Number(v)),
    z.number().int().min(min ?? -Infinity).max(max ?? Infinity),
  );

/** Optional boolean; treats 'true'/'1' as true, anything else as false, default when unset. */
export const boolFromEnv = (name: string, def: boolean) =>
  z.preprocess((v) => {
    if (v === undefined || v === '') return def;
    return v === 'true' || v === '1';
  }, z.boolean());

/** Validate an env object against a schema. Throws EnvValidationError listing all problems. */
export function validate<T extends Record<string, unknown>>(
  schema: z.ZodType<T>,
  env: Record<string, unknown> = process.env,
): T {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const problems = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`);
    throw new EnvValidationError(problems);
  }
  return parsed.data as T;
}
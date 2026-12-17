/** Canonical runtime guard for JSON objects (narrows to Record<string, unknown>). */
export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** Runtime boundary for JSON-shaped objects (arrays and null are not records). */
export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Read only data owned by a record; prototype names are unknown unless explicit. */
export function ownProperty<T>(object: Record<string, T>, key: string): T | undefined {
  return Object.hasOwn(object, key) ? object[key] : undefined;
}

/** Copy an external key without invoking Object.prototype.__proto__'s setter. */
export function setOwn(object: object, key: string, value: unknown): void {
  Object.defineProperty(object, key, { value, enumerable: true, configurable: true, writable: true });
}

export function requireRecord(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) throw new TypeError("Expected a JSON object");
  return value;
}

export function errorText(error: unknown): string {
  return isRecord(error) && typeof error.message === "string" ? error.message : String(error);
}

/**
 * The options of these names that the program gave (null is none), but that a copy of
 * them lacks: they may come from a class, say. Each is read once then, here or for the
 * copy. Taking them out by name, beside a rest, does not do that: Node 20 and 22 may
 * read a getter twice.
 */
export function leftBehind<T extends object, K extends keyof T>(options: T, copy: object, ...names: K[]): Partial<Pick<T, K>> {
  const found: Partial<Pick<T, K>> = {};
  for (const name of names) {
    if (Object.hasOwn(copy, name)) continue;
    const value = options[name];
    if (value != null) found[name] = value;
  }
  return found;
}

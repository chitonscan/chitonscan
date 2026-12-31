// A storage location's settings, as PUT takes them and GET gives them.

export interface Storage {
  url?: string;
  credentials?: string;
  path?: string;
}
export type Setting = 'keep' | 'delete' | Storage | null;
export type Result = 'clean' | 'pua' | 'infected' | 'unsure';
export type Flow = 'tag' | 'move';

export interface LocationConfig {
  user?: string;
  group?: string;
  flow: Flow;
  store?: Storage;
  clean: Setting;
  pua: Setting;
  infected: Setting;
  unsure: Setting;
}

export const results: [Result, string][] = [['clean', 'Clean'], ['pua', 'PUA'], ['infected', 'Infected'], ['unsure', 'Unsure']];

/** key is a destination by every field of it, as the service compares them. */
export const key = (s: Storage) => JSON.stringify([s.url ?? '', s.credentials ?? '', s.path ?? '']);

/** destinations is each storage the results of a move location use, once. */
export function destinations(c: LocationConfig): Storage[] {
  const found = new Map<string, Storage>();
  for (const [r] of results) {
    const s = c[r];
    if (s && typeof s === 'object') found.set(key(s), s);
  }
  return [...found.values()];
}

/** place names a destination among others: its url or path, and its credentials file where another has the same. */
export function place(s: Storage, all: Storage[]): string {
  const at = s.url || s.path || '';
  return all.filter((o) => (o.url || o.path || '') === at).length > 1 && s.credentials ? `${at} (${s.credentials})` : at;
}

/** Outcome is what became of the last change made from a form: a problem, or what to say when it worked. */
export type Outcome = { error: unknown } | { done: string };

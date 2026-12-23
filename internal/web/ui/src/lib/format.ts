const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const timeOfDay = new Intl.DateTimeFormat(undefined, { timeStyle: 'medium', hourCycle: 'h23' });
const exact = new Intl.DateTimeFormat(undefined, { dateStyle: 'full', timeStyle: 'long' });

/** when is a time as the browser's locale shows it, in the browser's time zone. */
export function when(iso: string | null | undefined): string {
  if (!iso) return '';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : dateTime.format(d);
}

/** clock is the time of day alone, for a list of events that are close together. */
export function clock(iso: string | null | undefined): string {
  if (!iso) return '';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : timeOfDay.format(d);
}

/** whenExact is the same time with its seconds and zone, for a tooltip. */
export function whenExact(iso: string | null | undefined): string {
  if (!iso) return '';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : exact.format(d);
}

const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];

/** bytes is a size in binary units. */
export function bytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return '';
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${i === 0 ? v : v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

/** words turns snake_case into words. */
export function words(s: string | null | undefined): string {
  return (s ?? '').replaceAll('_', ' ');
}

/** What a scan belongs to, from its metadata, as text. repository, component and version, in that order, are joined with
 * " / ", and a digest is shortened to its algorithm and the first 12 characters of the rest. A scan with none has an
 * empty text. Every value is text from the submitter: it is shown, never read as markup or as a link. */
export function belongsTo(m: Record<string, string> | null | undefined): { names: string; digest: string } {
  const get = (k: string) => m?.[k] ?? '';
  const names = ['repository', 'component', 'version'].map(get).filter(Boolean).join(' / ');
  const full = get('digest');
  const at = full.indexOf(':');
  const digest = at < 0 ? full.slice(0, 12) : full.slice(0, at + 1) + full.slice(at + 1, at + 13);
  return { names, digest };
}

/** metadataRows is every key and value of a scan's metadata, the keys in alphabetical order. */
export function metadataRows(m: Record<string, string> | null | undefined): [string, string][] {
  return Object.entries(m ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
}

/** localInput is the value a datetime-local input takes for a time, in local time. */
export function localInput(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

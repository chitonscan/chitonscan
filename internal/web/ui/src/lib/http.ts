import type { ProblemBody } from '../api/types';

/** A refusal from the service: the status and the problem document it came with. */
export class ProblemError extends Error {
  status: number;
  code: string;
  detail: string;
  violations: { rule: string; message: string }[];
  retryAfter?: number;

  constructor(status: number, body: Partial<ProblemBody> | undefined) {
    super(body?.title ?? `HTTP ${status}`);
    this.status = status;
    this.code = body?.code ?? '';
    this.detail = body?.detail ?? '';
    this.violations = body?.violations ?? [];
    this.retryAfter = body?.retryAfter;
  }

  /** The text a page shows: the title, then what it says of the refusal. */
  get text(): string {
    return this.detail ? `${this.message}: ${this.detail}` : this.message;
  }
}

type Hook = (e: ProblemError) => void;
let onProblem: Hook = () => {};
let onOk: () => void = () => {};

/** setHooks sets what is told of every refusal, before the caller sees it (the session uses it for 401), and of every
 * answer that was fine. */
export function setHooks(problem: Hook, ok: () => void): void {
  onProblem = problem;
  onOk = ok;
}

export interface Options {
  /** A JSON body, or text for a text/plain one. */
  body?: unknown;
  query?: Record<string, string | number | undefined>;
  /** Refusals that are the caller's to handle, not the session's. */
  quiet?: boolean;
  /** Aborting it gives the request up: the call fails with the abort, which is no problem of the service's. */
  signal?: AbortSignal;
}

function url(path: string, query?: Options['query']): string {
  if (!query) return path;
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) if (v !== undefined && v !== '') q.set(k, String(v));
  const s = q.toString();
  return s ? `${path}?${s}` : path;
}

/** call is one request to the service, same origin. It answers the JSON of the response, or undefined for no content. */
export async function call<T = void>(method: string, path: string, o: Options = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  let body: string | undefined;
  if (typeof o.body === 'string') {
    headers['Content-Type'] = 'text/plain';
    body = o.body;
  } else if (o.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(o.body);
  }
  let res: Response;
  try {
    res = await fetch(url(path, o.query), { method, headers, body, credentials: 'same-origin', signal: o.signal });
  } catch (cause) {
    if (o.signal?.aborted) throw cause;
    const e = new ProblemError(0, { title: 'The service cannot be reached', code: 'dependency_unavailable' });
    if (!o.quiet) onProblem(e);
    throw e;
  }
  if (res.ok) {
    onOk();
    // A 202 and a 204 may come with no body at all.
    const text = await res.text();
    return (text === '' ? undefined : JSON.parse(text)) as T;
  }
  let doc: Partial<ProblemBody> | undefined;
  try {
    doc = (await res.json()) as Partial<ProblemBody>;
  } catch {
    doc = undefined;
  }
  const e = new ProblemError(res.status, doc);
  if (!o.quiet) onProblem(e);
  throw e;
}

export const get = <T>(path: string, query?: Options['query'], signal?: AbortSignal) => call<T>('GET', path, { query, signal });
export const post = <T = void>(path: string, body?: unknown, o: Options = {}) => call<T>('POST', path, { ...o, body });
export const put = <T = void>(path: string, body?: unknown) => call<T>('PUT', path, { body });
export const patch = <T = void>(path: string, body?: unknown) => call<T>('PATCH', path, { body });
export const del = <T = void>(path: string) => call<T>('DELETE', path);

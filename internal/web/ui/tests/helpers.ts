import { vi } from 'vitest';

export interface Call {
  method: string;
  url: string;
  body: unknown;
}

type Answer = { status?: number; body?: unknown } | ((c: Call) => { status?: number; body?: unknown });

/** serve stands in for the service: each route is "METHOD /path" (the query is left out), and every call is kept. */
export function serve(routes: Record<string, Answer>): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET';
      const raw = typeof init?.body === 'string' ? init.body : undefined;
      let body: unknown = raw;
      try {
        body = raw === undefined ? undefined : JSON.parse(raw);
      } catch {
        body = raw;
      }
      const call: Call = { method, url: String(input), body };
      calls.push(call);
      const key = `${method} ${String(input).split('?')[0]}`;
      const route = routes[key];
      if (!route) return new Response(JSON.stringify({ title: `no route ${key}`, code: 'not_found', status: 404, type: '' }), { status: 404 });
      const a = typeof route === 'function' ? route(call) : route;
      const status = a.status ?? (a.body === undefined ? 204 : 200);
      return new Response(a.body === undefined ? null : JSON.stringify(a.body), { status, headers: { 'Content-Type': 'application/json' } });
    }),
  );
  return calls;
}

export const problem = (status: number, code: string, title = code, extra: object = {}) => ({
  status,
  body: { type: `https://chitonscan.io/problems/${code}`, title, status, code, ...extra },
});

export const scan = (over: Record<string, unknown> = {}) => ({
  id: 's1',
  state: 'running',
  via: 'api',
  submitter: 'ann',
  receivedAt: '2026-12-01T10:00:00Z',
  placement: 'none',
  caution: false,
  ...over,
});

export const me = (over: Record<string, unknown> = {}) => ({
  id: 'u1',
  username: 'ann',
  displayName: 'Ann',
  isAdmin: false,
  isAccountAdmin: false,
  groups: [{ groupId: 'g1', group: 'team', permission: 'submit', membersMustAssign: false }],
  mfaEnrolled: false,
  mfaRequired: false,
  passwordChange: false,
  local: true,
  version: 'v1.2.3',
  ...over,
});

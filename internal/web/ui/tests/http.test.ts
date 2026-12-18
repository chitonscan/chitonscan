import { beforeEach, describe, expect, it, vi } from 'vitest';
import { call, ProblemError, setHooks } from '../src/lib/http';
import { problem, serve } from './helpers';

describe('call', () => {
  const seen = vi.fn();
  const ok = vi.fn();
  beforeEach(() => {
    seen.mockReset();
    ok.mockReset();
    setHooks(seen, ok);
  });

  it('answers the JSON of a success and tells the hook', async () => {
    serve({ 'GET /ui/api/me': { body: { id: 'u1' } } });
    expect(await call('GET', '/ui/api/me')).toEqual({ id: 'u1' });
    expect(ok).toHaveBeenCalledOnce();
  });

  it('leaves out empty query values and sends a JSON body', async () => {
    const calls = serve({ 'POST /x': { status: 204 } });
    await call('POST', '/x', { query: { a: 'b', c: '', d: undefined, e: 5 }, body: { k: 1 } });
    expect(calls[0]?.url).toBe('/x?a=b&e=5');
    expect(calls[0]?.body).toEqual({ k: 1 });
  });

  it('makes a ProblemError of a problem document, with its violations', async () => {
    serve({ 'PATCH /y': problem(422, 'invalid_config', 'The configuration is refused', { violations: [{ rule: 'session_idle', message: 'too long' }] }) });
    const err = await call('PATCH', '/y', { body: {} }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ProblemError);
    const p = err as ProblemError;
    expect([p.status, p.code, p.violations[0]?.rule]).toEqual([422, 'invalid_config', 'session_idle']);
    expect(seen).toHaveBeenCalledWith(p);
  });

  it('keeps a refusal the caller handles from the hook when quiet', async () => {
    serve({ 'POST /auth/local': problem(401, 'invalid_credentials') });
    await expect(call('POST', '/auth/local', { quiet: true, body: {} })).rejects.toBeInstanceOf(ProblemError);
    expect(seen).not.toHaveBeenCalled();
  });

  it('reports a service that cannot be reached as status 0', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => Promise.reject(new TypeError('down'))));
    const err = (await call('GET', '/z').catch((e: unknown) => e)) as ProblemError;
    expect(err.status).toBe(0);
    expect(seen).toHaveBeenCalledOnce();
  });
});

describe('call with no body', () => {
  it('answers nothing for a 202 with no body, which is what cancelling gives', async () => {
    setHooks(() => {}, () => {});
    serve({ 'POST /ui/api/scans/s1/cancel': { status: 202 } });
    expect(await call('POST', '/ui/api/scans/s1/cancel')).toBeUndefined();
  });
});

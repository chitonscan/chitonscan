import { describe, expect, it } from 'vitest';
import { match, route, safeNext, start } from '../src/lib/router.svelte';

describe('match', () => {
  it('gives the parameters of a path that fits', () => {
    expect(match('/scans/:id', '/scans/a%20b')).toEqual({ id: 'a b' });
    expect(match('/upload', '/upload')).toEqual({});
  });
  it('gives null for a path that does not', () => {
    expect(match('/scans/:id', '/scans')).toBeNull();
    expect(match('/scans/:id', '/keys/x')).toBeNull();
    expect(match('/scans/:id', '/scans/a/b')).toBeNull();
  });
});

describe('safeNext', () => {
  it('keeps a path of this application', () => {
    expect(safeNext('/scans/s1?x=1')).toBe('/scans/s1?x=1');
  });
  it.each(['//evil.example', '/\\evil.example', 'https://evil.example', 'evil', '', null, undefined, '/auth/logout', '/ui/api/me', '/v1/scans'])(
    'sends %j to the start',
    (next) => {
      expect(safeNext(next)).toBe('/');
    },
  );
});

describe('links', () => {
  function click(href: string): boolean {
    const a = document.createElement('a');
    a.setAttribute('href', href);
    document.body.append(a);
    const e = new MouseEvent('click', { bubbles: true, cancelable: true, button: 0 });
    a.dispatchEvent(e);
    a.remove();
    return e.defaultPrevented;
  }

  it('takes a link of the application over, and leaves the others to the browser', () => {
    start();
    expect(click('/keys')).toBe(true);
    expect(route.path).toBe('/keys');
    for (const other of ['/auth/oidc/login', '/ui/api/me', '/v1/scans', 'https://elsewhere.example/keys']) {
      expect(click(other), other).toBe(false);
    }
    expect(route.path).toBe('/keys');
  });
});

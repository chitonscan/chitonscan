import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import Keys from '../src/pages/Keys.svelte';
import Login from '../src/pages/Login.svelte';
import Mfa from '../src/pages/Mfa.svelte';
import ScanDetail from '../src/pages/ScanDetail.svelte';
import Scans from '../src/pages/Scans.svelte';
import Upload from '../src/pages/Upload.svelte';
import { route } from '../src/lib/router.svelte';
import { refresh, reset, session } from '../src/lib/session.svelte';
import { me, problem, scan, serve } from './helpers';
import App from '../src/App.svelte';

beforeEach(() => {
  reset();
  session.phase = 'in';
  session.me = me() as never;
});

describe('the session', () => {
  it('remembers the page asked for when nobody is signed in, to come back to after signing in', async () => {
    serve({ 'GET /ui/api/me': problem(401, 'missing_credentials') });
    history.pushState(null, '', '/keys');
    route.path = '/keys';
    session.phase = 'loading';
    await refresh();
    expect([session.phase, session.next]).toEqual(['out', '/keys']);
    history.pushState(null, '', '/');
  });

  it.each([
    [401, 'missing_credentials', 'out'],
    [403, 'mfa_required', 'mfa'],
    [403, 'password_change_required', 'password'],
  ])('is %i %s: %s', async (status, code, phase) => {
    serve({ 'GET /ui/api/me': problem(status, code) });
    session.phase = 'loading';
    await refresh();
    expect(session.phase).toBe(phase);
    expect(session.me).toBeNull();
  });

  it('is in with a user', async () => {
    serve({ 'GET /ui/api/me': { body: me() } });
    session.phase = 'loading';
    await refresh();
    expect([session.phase, session.me?.username]).toEqual(['in', 'ann']);
  });
});

describe('Login', () => {
  it('offers only what the installation has on', async () => {
    serve({ 'GET /auth/options': { body: { oidc: true, local: false } } });
    render(Login);
    expect(await screen.findByRole('link', { name: 'Sign in with SSO' })).toHaveAttribute('href', '/auth/oidc/login');
    expect(screen.queryByLabelText('Password')).toBeNull();
  });

  it('puts single sign-on first and the local form behind a link when both are on', async () => {
    serve({ 'GET /auth/options': { body: { oidc: true, local: true } } });
    render(Login);
    expect(await screen.findByRole('link', { name: 'Sign in with SSO' })).toBeInTheDocument();
    expect(screen.queryByLabelText('Password')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Use a local account instead' }));
    expect(await screen.findByLabelText('Password')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Sign in with a local account' })).toBeInTheDocument();
  });

  it('offers a local sign-in alone when there is no provider', async () => {
    serve({ 'GET /auth/options': { body: { oidc: false, local: true } } });
    render(Login);
    expect(await screen.findByLabelText('Password')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /SSO/ })).toBeNull();
  });

  it('says so when nothing is on', async () => {
    serve({ 'GET /auth/options': { body: { oidc: false, local: false } } });
    render(Login);
    expect(await screen.findByText(/No way to sign in is on/)).toBeInTheDocument();
  });

  it('goes on to the second factor, and clears the password it was given', async () => {
    const calls = serve({
      'GET /auth/options': { body: { oidc: false, local: true } },
      'POST /auth/local': { body: { mfaPending: true, enrol: true, passwordChange: false } },
    });
    render(Login);
    await fireEvent.input(await screen.findByLabelText('Username'), { target: { value: 'ann' } });
    const pw = screen.getByLabelText('Password') as HTMLInputElement;
    await fireEvent.input(pw, { target: { value: 'hunter2 hunter2' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => expect(session.phase).toBe('mfa'));
    expect(session.enrol).toBe(true);
    expect(calls.find((c) => c.url === '/auth/local')?.body).toEqual({ username: 'ann', password: 'hunter2 hunter2' });
    expect(pw.value).toBe('');
  });

  it('asks for the code, not for a setup, when the second factor is already set up', async () => {
    serve({
      'GET /auth/options': { body: { oidc: false, local: true } },
      'POST /auth/local': { body: { mfaPending: true, enrol: false, passwordChange: false } },
    });
    render(Login);
    await fireEvent.input(await screen.findByLabelText('Username'), { target: { value: 'ann' } });
    await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'x' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => expect(session.phase).toBe('mfa'));
    expect(session.enrol).toBe(false);
  });

  it('shows a wrong password and the wait a throttled one is given', async () => {
    serve({
      'GET /auth/options': { body: { oidc: false, local: true } },
      'POST /auth/local': problem(429, 'too_many_attempts', 'Too many attempts', { retryAfter: 30 }),
    });
    render(Login);
    await fireEvent.input(await screen.findByLabelText('Username'), { target: { value: 'ann' } });
    await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'x' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Try again in 30 seconds');
    expect(session.phase).toBe('in'); // the page's own refusal leaves the session alone
  });
});

describe('Mfa', () => {
  it('sets up a second factor, then shows the recovery codes once', async () => {
    session.phase = 'mfa';
    session.enrol = true;
    const calls = serve({
      'POST /auth/mfa/enrol': { body: { secret: 'JBSWY3DPEHPK3PXP', uri: 'otpauth://totp/ChitonScan:ann?secret=JBSWY3DPEHPK3PXP' } },
      'POST /auth/mfa/confirm': { body: { recoveryCodes: ['aaaa-bbbb', 'cccc-dddd'] } },
      'GET /ui/api/me': { body: me() },
    });
    render(Mfa);
    expect(await screen.findByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: /QR code/ })).toBeInTheDocument();
    await fireEvent.input(screen.getByLabelText('Code'), { target: { value: '123456' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
    expect(await screen.findByText('aaaa-bbbb')).toBeInTheDocument();
    expect(calls.find((c) => c.url === '/auth/mfa/confirm')?.body).toEqual({ code: '123456' });
  });

  it('asks for the code of a second factor that is set up', async () => {
    session.phase = 'mfa';
    const calls = serve({ 'POST /auth/mfa': { status: 204 }, 'GET /ui/api/me': { body: me() } });
    render(Mfa);
    await fireEvent.input(screen.getByLabelText('Code'), { target: { value: '654321' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    await waitFor(() => expect(session.phase).toBe('in'));
    expect(calls[0]?.body).toEqual({ code: '654321' });
  });
});

describe('Scans', () => {
  const rows = [
    scan({ id: 'a', fileName: 'one.zip', stage: 'scan', part: { done: 1, total: 4 } }),
    scan({ id: 'b', fileName: 'two.zip', state: 'awaiting_password' }),
    scan({ id: 'c', fileName: 'three.zip', state: 'completed', outcome: 'infected', reason: 'virus_found' }),
  ];

  it('lists the scans with their progress, the wait for a password and the outcome', async () => {
    serve({ 'GET /ui/api/scans': { body: { items: rows } } });
    render(Scans);
    expect(await screen.findByRole('link', { name: 'one.zip' })).toHaveAttribute('href', '/scans/a');
    const row = (name: string) => screen.getByRole('link', { name }).closest('tr') as HTMLElement;
    expect(within(row('one.zip')).getByRole('progressbar')).toHaveAttribute('value', '1');
    expect(within(row('two.zip')).getByText('awaiting password')).toBeInTheDocument();
    expect(within(row('three.zip')).getByText('infected')).toBeInTheDocument();
    expect(within(row('three.zip')).getByText('virus found')).toBeInTheDocument();
  });

  it('marks an upload that is held and waits for its user', async () => {
    serve({
      'GET /ui/api/scans': {
        body: { items: [scan({ id: 'h', fileName: 'held.bin', state: 'completed', outcome: 'failed', placement: 'held' }), rows[2]] },
      },
    });
    render(Scans);
    const row = (await screen.findByRole('link', { name: 'held.bin' })).closest('tr') as HTMLElement;
    expect(within(row).getByText('held')).toBeInTheDocument();
    expect(within(screen.getByRole('link', { name: 'three.zip' }).closest('tr') as HTMLElement).queryByText('held')).toBeNull();
  });

  it('asks for the group and outcome chosen, and for older scans by cursor', async () => {
    const calls = serve({
      'GET /ui/api/scans': (c) => ({ body: c.url.includes('before=') ? { items: [] } : { items: rows.slice(0, 1), next: 'cur1' } }),
    });
    render(Scans);
    await screen.findByRole('link', { name: 'one.zip' });
    await fireEvent.change(screen.getByLabelText('Outcome'), { target: { value: 'infected' } });
    await fireEvent.change(screen.getByLabelText('Group'), { target: { value: 'g1' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Show' }));
    await waitFor(() => expect(calls.at(-1)?.url).toBe('/ui/api/scans?group=g1&outcome=infected&limit=50'));
    await fireEvent.click(await screen.findByRole('button', { name: 'Older scans' }));
    await waitFor(() => expect(calls.at(-1)?.url).toContain('before=cur1'));
  });

  it('shows what a scan belongs to under its file name, as text, with the digest shortened', async () => {
    const metadata = {
      repository: 'example/app',
      component: '<b>web</b>',
      version: '1.4.2',
      digest: 'sha256:0123456789abcdef0123456789',
    };
    serve({ 'GET /ui/api/scans': { body: { items: [scan({ id: 'm', fileName: 'layer.tar.gz', metadata }), rows[1]] } } });
    render(Scans);
    const row = (await screen.findByRole('link', { name: 'layer.tar.gz' })).closest('tr') as HTMLElement;
    expect(within(row).getByText(/example\/app \/ <b>web<\/b> \/ 1\.4\.2/)).toBeInTheDocument();
    expect(within(row).getByText('sha256:0123456789ab')).toBeInTheDocument();
    expect(row.querySelector('b')).toBeNull(); // markup is shown, never read
    const none = screen.getByRole('link', { name: 'two.zip' }).closest('tr') as HTMLElement;
    expect(none.querySelector('.belongs')).toBeNull();
  });

  it('sends the search as it was written, trimmed, and nothing when it is empty', async () => {
    const calls = serve({ 'GET /ui/api/scans': { body: { items: rows } } });
    render(Scans);
    await screen.findByRole('link', { name: 'one.zip' });
    expect(calls.at(-1)?.url).not.toContain('q=');
    const box = screen.getByLabelText('Search');
    expect(box).toHaveAttribute('maxlength', '100');
    await fireEvent.input(box, { target: { value: '  Example/App 100%_x  ' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Show' }));
    await waitFor(() => expect(calls.at(-1)?.url).toContain('q=Example%2FApp+100%25_x'));
  });

  it('reads again what was asked for when Show was pressed, not what was typed since', async () => {
    const calls = serve({
      'GET /ui/api/scans': (c) => ({ body: c.url.includes('before=') ? { items: rows.slice(1, 2) } : { items: rows.slice(0, 1), next: 'cur1' } }),
    });
    render(Scans);
    await screen.findByRole('link', { name: 'one.zip' });
    await fireEvent.input(screen.getByLabelText('Search'), { target: { value: 'layer' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Show' }));
    await waitFor(() => expect(calls.at(-1)?.url).toContain('q=layer'));
    await fireEvent.input(screen.getByLabelText('Search'), { target: { value: 'typed later' } });
    await fireEvent.change(screen.getByLabelText('Outcome'), { target: { value: 'infected' } });
    await fireEvent.click(await screen.findByRole('button', { name: 'Older scans' }));
    await waitFor(() => expect(calls.at(-1)?.url).toContain('before=cur1'));
    expect(calls.at(-1)?.url).toContain('q=layer');
    expect(calls.at(-1)?.url).not.toContain('typed');
    expect(calls.at(-1)?.url).not.toContain('outcome=');
  });

  // fetch that answers each request when the test says so, with the page that the request asks for.
  function held(pages: (url: string) => unknown) {
    const open: { url: string; answer: () => void }[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(
        (url: string) =>
          new Promise<Response>((resolve) => {
            const reply = (body: unknown) => resolve(new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } }));
            // The storage filter's choices are not rows: they are answered at once, with none.
            if (url.startsWith('/ui/api/storage')) reply([]);
            else open.push({ url, answer: () => reply(pages(url)) });
          }),
      ),
    );
    return open;
  }
  const settle = () => new Promise((r) => setTimeout(r, 0));

  it('asks for older scans once, however often the button is pressed while they load', async () => {
    const asked = held((url) => (url.includes('before=') ? { items: [rows[1]] } : { items: [rows[0]], next: 'cur1' }));
    render(Scans);
    await settle();
    asked[0]?.answer();
    const more = await screen.findByRole('button', { name: 'Older scans' });
    await fireEvent.click(more);
    await fireEvent.click(more);
    await fireEvent.click(more);
    expect(more).toBeDisabled();
    expect(asked.filter((a) => a.url.includes('before='))).toHaveLength(1);
    asked[1]?.answer();
    expect(await screen.findByRole('link', { name: 'two.zip' })).toBeInTheDocument();
    expect(screen.getAllByRole('link', { name: 'one.zip' })).toHaveLength(1);
    expect(screen.queryByText(/each_key_duplicate/)).toBeNull();
    await settle();
    expect(screen.queryByRole('button', { name: 'Older scans' })).toBeNull(); // no next page
  });

  it('drops older scans that arrive after Show was pressed again', async () => {
    const asked = held((url) => {
      if (url.includes('before=')) return { items: [rows[1]] };
      return url.includes('q=three') ? { items: [rows[2]] } : { items: [rows[0]], next: 'cur1' };
    });
    render(Scans);
    await settle();
    asked[0]?.answer();
    await fireEvent.click(await screen.findByRole('button', { name: 'Older scans' }));
    await fireEvent.input(screen.getByLabelText('Search'), { target: { value: 'three' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Show' }));
    const shownNow = asked.find((a) => a.url.includes('q=three'));
    shownNow?.answer();
    expect(await screen.findByRole('link', { name: 'three.zip' })).toBeInTheDocument();
    asked.find((a) => a.url.includes('before='))?.answer(); // the old request answers last
    await settle();
    expect(screen.queryByRole('link', { name: 'two.zip' })).toBeNull();
    expect(screen.queryByRole('link', { name: 'one.zip' })).toBeNull();
    expect(screen.getAllByRole('link', { name: 'three.zip' })).toHaveLength(1);
  });

  it('reads the list again when an event comes, and when the stream reconnects', async () => {
    const sources: { onopen: (() => void) | null; onmessage: ((m: MessageEvent<string>) => void) | null }[] = [];
    vi.stubGlobal(
      'EventSource',
      class {
        onopen: (() => void) | null = null;
        onmessage: ((m: MessageEvent<string>) => void) | null = null;
        constructor() {
          sources.push(this);
        }
        close() {}
      },
    );
    let answer = [rows[0]];
    const calls = serve({ 'GET /ui/api/scans': () => ({ body: { items: answer } }) });
    render(Scans);
    await screen.findByRole('link', { name: 'one.zip' });
    answer = [rows[0], rows[2]];
    sources[0]?.onmessage?.(new MessageEvent('message', { data: JSON.stringify({ type: 'completed', scanId: 'c' }) }));
    expect(await screen.findByRole('link', { name: 'three.zip' })).toBeInTheDocument();
    const seen = calls.length;
    sources[0]?.onopen?.(); // the first connection
    sources[0]?.onopen?.(); // a reconnection
    await waitFor(() => expect(calls.length).toBeGreaterThan(seen));
    sources[0]?.onmessage?.(new MessageEvent('message', { data: 'not an event' })); // ignored
  });

  describe('reading the rows again', () => {
    // A service whose answers to the list wait for the test, with an event stream the test drives.
    function slow() {
      const reads: { url: string; signal: AbortSignal; answer: (items?: unknown[]) => Promise<void> }[] = [];
      const sources: { onopen: (() => void) | null; onmessage: ((m: MessageEvent<string>) => void) | null }[] = [];
      vi.stubGlobal(
        'EventSource',
        class {
          onopen: (() => void) | null = null;
          onmessage: ((m: MessageEvent<string>) => void) | null = null;
          constructor() {
            sources.push(this);
          }
          close() {}
        },
      );
      const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
      vi.stubGlobal(
        'fetch',
        vi.fn((url: string, init: RequestInit) => {
          if (url.startsWith('/ui/api/ops/groups')) return Promise.resolve(json([]));
          const signal = init.signal as AbortSignal;
          return new Promise<Response>((resolve, reject) => {
            signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
            reads.push({
              url,
              signal,
              answer: async (items = [rows[2]]) => { // a finished scan, so the poll asks for nothing
                resolve(json({ items }));
                await vi.advanceTimersByTimeAsync(0);
              },
            });
          });
        }),
      );
      const event = () => sources[0]?.onmessage?.(new MessageEvent('message', { data: '{"type":"completed","scanId":"a"}' }));
      const reconnect = () => {
        sources[0]?.onopen?.();
        sources[0]?.onopen?.();
      };
      return { reads, event, reconnect };
    }
    const after = (ms: number) => vi.advanceTimersByTimeAsync(ms);

    beforeEach(() => vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] }));
    afterEach(() => vi.useRealTimers());

    async function shownAs(isAdmin: boolean) {
      session.me = me({ isAdmin }) as never;
      const s = slow();
      render(Scans);
      await after(0);
      await s.reads[0]?.answer();
      await after(10_000); // past any gap after the first read
      expect(s.reads).toHaveLength(1);
      return s;
    }

    it('never has two automatic reads going, whatever asks for one', async () => {
      session.me = me() as never;
      const { reads, event, reconnect } = slow();
      render(Scans);
      await after(0);
      await reads[0]?.answer([rows[0]]); // unfinished, so the 5 second poll asks too
      await after(5001);
      expect(reads).toHaveLength(2);
      event();
      reconnect();
      await after(20_000);
      event();
      await after(20_000);
      expect(reads).toHaveLength(2);
    });

    it.each([
      ['anyone else, 300 ms', false, 100, 300],
      ['anyone else after a slow read, still 300 ms', false, 3800, 300],
      ['an administrator, 2 seconds', true, 100, 2000],
      ['an administrator after a slow read, as long as it took', true, 3800, 3800],
    ])('leaves %s between one read and the next', async (_, isAdmin, took, gap) => {
      const { reads, event } = await shownAs(isAdmin);
      event();
      await after(300);
      expect(reads).toHaveLength(2);
      event();
      await after(took);
      await reads[1]?.answer();
      await after(gap - 1);
      expect(reads).toHaveLength(2);
      await after(1);
      expect(reads).toHaveLength(3);
    });

    it.each([
      ['during a read', false],
      ['during the wait', true],
    ])('reads exactly once more for what arrives %s', async (_, waiting) => {
      const { reads, event, reconnect } = await shownAs(true);
      event();
      await after(300);
      if (waiting) await reads[1]?.answer();
      event();
      event();
      reconnect();
      if (!waiting) await reads[1]?.answer();
      await after(2000);
      expect(reads).toHaveLength(3);
      await reads[2]?.answer();
      await after(60_000);
      expect(reads).toHaveLength(3);
    });

    it('does not make Show wait: it gives up the read in hand and drops a stale answer', async () => {
      const { reads, event } = await shownAs(true);
      event();
      await after(300);
      await fireEvent.input(screen.getByLabelText('Search'), { target: { value: 'three' } });
      await fireEvent.click(screen.getByRole('button', { name: 'Show' }));
      await after(0);
      expect(reads).toHaveLength(3); // at once
      expect(reads[1]?.signal.aborted).toBe(true);
      expect(reads[2]?.url).toContain('q=three');
      await reads[2]?.answer([rows[2]]);
      await reads[1]?.answer([rows[1]]); // too late
      expect(screen.getByRole('link', { name: 'three.zip' })).toBeInTheDocument();
      expect(screen.queryByRole('link', { name: 'two.zip' })).toBeNull();
      expect(screen.queryByText(/cannot be reached/)).toBeNull();
    });

    it('does not start an automatic read while Show is still reading', async () => {
      const { reads, event } = await shownAs(true);
      await fireEvent.click(screen.getByRole('button', { name: 'Show' }));
      await after(0);
      event();
      await after(10_000);
      expect(reads).toHaveLength(2);
      await reads[1]?.answer();
      await after(10_000);
      expect(reads).toHaveLength(3);
    });
  });

  it('shows an administrator the submitter of every scan, and a filter of every group and of none', async () => {
    session.me = me({ isAdmin: true }) as never;
    const calls = serve({
      'GET /ui/api/scans': { body: { items: [scan({ id: 'a', fileName: 'one.zip', submitter: 'bob', groupId: 'g2' })] } },
      'GET /ui/api/ops/groups': { body: [{ id: 'g2', name: 'others', retired: false }, { id: 'g3', name: 'old', retired: true }] },
    });
    render(Scans);
    const row = (await screen.findByRole('link', { name: 'one.zip' })).closest('tr') as HTMLElement;
    expect(within(row).getByText('bob')).toBeInTheDocument();
    expect(await within(row).findByText('others')).toBeInTheDocument();
    expect(screen.getByRole('columnheader', { name: 'Submitter' })).toBeInTheDocument();
    const options = within(screen.getByLabelText('Group')).getAllByRole('option').map((o) => o.textContent);
    expect(options).toEqual(['All', 'No group', 'others', 'old (retired)']);
    await fireEvent.change(screen.getByLabelText('Group'), { target: { value: 'none' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Show' }));
    await waitFor(() => expect(calls.at(-1)?.url).toBe('/ui/api/scans?group=none&limit=50'));
  });

  it('gives anyone else neither the submitter column nor the No group filter', async () => {
    const calls = serve({ 'GET /ui/api/scans': { body: { items: rows } } });
    render(Scans);
    await screen.findByRole('link', { name: 'one.zip' });
    expect(screen.queryByRole('columnheader', { name: 'Submitter' })).toBeNull();
    expect(within(screen.getByLabelText('Group')).queryByRole('option', { name: 'No group' })).toBeNull();
    expect(calls.some((c) => c.url.includes('/ops/'))).toBe(false);
  });

  it('says so when nothing matches', async () => {
    serve({ 'GET /ui/api/scans': { body: { items: [] } } });
    render(Scans);
    expect(await screen.findByText('No scans match.')).toBeInTheDocument();
  });
});

describe('ScanDetail', () => {
  const detail = (over: Record<string, unknown>, scanOver: Record<string, unknown> = {}) => ({
    scan: scan(scanOver),
    findings: [],
    timeline: [{ at: '2026-12-01T10:00:00Z', event: 'received' }],
    ...over,
  });

  it('lists everything a scan belongs to in Details, the keys in order, as text', async () => {
    const metadata = { version: '1.4.2', 'a key': '<script>x</script>', repository: 'example/app' };
    serve({ 'GET /ui/api/scans/s1': { body: detail({}, { state: 'completed', outcome: 'clean', fileName: 'x.zip', metadata }) } });
    render(ScanDetail, { id: 's1' });
    expect(await screen.findByText('Belongs to')).toBeInTheDocument();
    const items = Array.from(document.querySelectorAll('ul.belongs-to li')).map((li) => li.textContent);
    expect(items).toEqual(['a key: <script>x</script>', 'repository: example/app', 'version: 1.4.2']);
    expect(document.querySelector('ul.belongs-to script')).toBeNull();
  });

  it('has no Belongs to when the scan has none', async () => {
    serve({ 'GET /ui/api/scans/s1': { body: detail({}, { state: 'completed', outcome: 'clean', fileName: 'x.zip' }) } });
    render(ScanDetail, { id: 's1' });
    await screen.findByText('Received');
    expect(screen.queryByText('Belongs to')).toBeNull();
  });

  it('asks the submitter of a scan that waits for the archive password', async () => {
    serve({ 'GET /ui/api/scans/s1': { body: detail({ canCancel: true, canSupplyPassword: true }, { state: 'awaiting_password', fileName: 'x.zip' }) } });
    render(ScanDetail, { id: 's1' });
    expect(await screen.findByRole('heading', { name: 'This archive needs a password' })).toBeInTheDocument();
  });

  it('does not ask an administrator, who may cancel the scan but did not submit it', async () => {
    serve({ 'GET /ui/api/scans/s1': { body: detail({ canCancel: true, canSupplyPassword: false }, { state: 'awaiting_password', fileName: 'x.zip' }) } });
    render(ScanDetail, { id: 's1' });
    expect(await screen.findByRole('button', { name: 'Cancel scan' })).toBeInTheDocument();
    expect(screen.queryByLabelText('Archive password')).toBeNull();
    expect(screen.getByText(/only the person who submitted it can give/)).toBeInTheDocument();
  });

  it('does not ask someone who only sees it', async () => {
    serve({ 'GET /ui/api/scans/s1': { body: detail({ canCancel: false }, { state: 'awaiting_password', fileName: 'x.zip' }) } });
    render(ScanDetail, { id: 's1' });
    expect(await screen.findByText(/only the person who submitted it can give/)).toBeInTheDocument();
    expect(screen.queryByLabelText('Archive password')).toBeNull();
  });

  it('cancels after a second click, then reads the scan again', async () => {
    let cancelled = false;
    const calls = serve({
      'GET /ui/api/scans/s1': () => ({ body: detail({ canCancel: !cancelled }, cancelled ? { state: 'completed', outcome: 'failed', reason: 'cancelled' } : {}) }),
      'POST /ui/api/scans/s1/cancel': () => {
        cancelled = true;
        return { status: 202 };
      },
    });
    render(ScanDetail, { id: 's1' });
    await fireEvent.click(await screen.findByRole('button', { name: 'Cancel scan' }));
    expect(calls.some((c) => c.method === 'POST')).toBe(false);
    await fireEvent.click(screen.getByRole('button', { name: 'Yes, cancel it' }));
    expect(await screen.findByText('cancelled')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Cancel scan' })).toBeNull();
  });

  it('says it is cancelling while the scan has not ended yet, and offers no second click', async () => {
    serve({
      'GET /ui/api/scans/s1': { body: detail({ canCancel: true }) },
      'POST /ui/api/scans/s1/cancel': { status: 202 },
    });
    render(ScanDetail, { id: 's1' });
    await fireEvent.click(await screen.findByRole('button', { name: 'Cancel scan' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Yes, cancel it' }));
    expect(await screen.findByText(/Cancelling\./)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Cancel scan' })).toBeNull();
  });

  it('tells an administrator that a held upload may not be theirs, and that acting on it is recorded', async () => {
    serve({ 'GET /ui/api/scans/s1': { body: held() } });
    session.me = me({ username: 'root', isAdmin: true }) as never;
    render(ScanDetail, { id: 's1' });
    expect(await screen.findByRole('heading', { name: 'This upload is held' })).toBeInTheDocument();
    expect(screen.getByText(/recorded in the audit log/)).toBeInTheDocument();
  });

  it('offers no location when there is none to choose', async () => {
    serve({ 'GET /ui/api/scans/s1': { body: held({ destinations: [] }) } });
    session.me = me({ username: 'root', isAdmin: true }) as never;
    render(ScanDetail, { id: 's1' });
    expect(await screen.findByText(/no location to choose/)).toBeInTheDocument();
    expect(screen.queryByLabelText('Move it to')).toBeNull();
    expect(screen.getByRole('button', { name: 'Discard' })).toBeInTheDocument();
  });

  const held = (over: Record<string, unknown> = {}) =>
    detail(
      {
        canAct: true,
        placementReason: 'target_exists',
        destinations: [
          { storage: 'builds', to: 'keep' },
          { storage: 'drop', to: 'delete' },
        ],
        ...over,
      },
      { state: 'completed', outcome: 'failed', reason: 'cancelled', placement: 'held', fileName: 'x.bin' },
    );

  it('shows where a held upload will land before the user confirms, and moves it on the second step', async () => {
    const calls = serve({
      'GET /ui/api/scans/s1': { body: held() },
      'POST /ui/api/scans/s1/place': () => ({
        status: 202,
        body: detail({}, { state: 'completed', outcome: 'failed', placement: 'pending', fileName: 'x.bin' }),
      }),
    });
    render(ScanDetail, { id: 's1' });
    await screen.findByRole('heading', { name: 'This upload is held for you' });
    await fireEvent.change(screen.getByLabelText('Move it to'), { target: { value: 'builds' } });
    expect(screen.getByRole('status')).toHaveTextContent('It will be kept in builds');
    expect(calls.some((c) => c.method === 'POST')).toBe(false);
    await fireEvent.input(screen.getByLabelText('Name (optional)'), { target: { value: ' mine.bin ' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Move it' }));
    expect(await screen.findByText('Placing this upload.')).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ storage: 'builds', name: 'mine.bin' });
  });

  it('says a location whose target is delete discards the upload', async () => {
    serve({ 'GET /ui/api/scans/s1': { body: held() } });
    render(ScanDetail, { id: 's1' });
    await fireEvent.change(await screen.findByLabelText('Move it to'), { target: { value: 'drop' } });
    expect(screen.getByRole('status')).toHaveTextContent('discards it');
    expect(screen.getByRole('button', { name: 'Discard it' })).toBeInTheDocument();
  });

  it('discards after a second click', async () => {
    const calls = serve({
      'GET /ui/api/scans/s1': { body: held() },
      'POST /ui/api/scans/s1/discard': () => ({ status: 202, body: detail({}, { state: 'completed', placement: 'pending' }) }),
    });
    render(ScanDetail, { id: 's1' });
    await fireEvent.click(await screen.findByRole('button', { name: 'Discard' }));
    expect(calls.some((c) => c.method === 'POST')).toBe(false);
    await fireEvent.click(screen.getByRole('button', { name: 'Yes, discard it' }));
    expect(await screen.findByText('Placing this upload.')).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'POST')).toHaveLength(1);
  });

  it('reads the scan again when another request has already taken the upload', async () => {
    let taken = false;
    serve({
      'GET /ui/api/scans/s1': () => ({ body: taken ? detail({}, { state: 'completed', placement: 'done', fileName: 'x.bin' }) : held() }),
      'POST /ui/api/scans/s1/discard': () => {
        taken = true;
        return problem(409, 'not_held');
      },
    });
    render(ScanDetail, { id: 's1' });
    await fireEvent.click(await screen.findByRole('button', { name: 'Discard' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Yes, discard it' }));
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'This upload is held for you' })).toBeNull());
  });

  it('reads a placement that is under way again every 2 seconds, until it ends', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    try {
      let reads = 0;
      serve({
        'GET /ui/api/scans/s1': () => {
          reads++;
          return { body: detail({}, { state: 'completed', placement: reads < 3 ? 'pending' : 'done', fileName: 'x.bin' }) };
        },
      });
      render(ScanDetail, { id: 's1' });
      await screen.findByText('Placing this upload.');
      await vi.advanceTimersByTimeAsync(2000);
      await vi.advanceTimersByTimeAsync(2000);
      await waitFor(() => expect(screen.queryByText('Placing this upload.')).toBeNull());
      const after = reads;
      await vi.advanceTimersByTimeAsync(2000);
      expect(reads).toBe(after);
    } finally {
      vi.useRealTimers();
    }
  });

  it('offers nothing to someone who only sees a held upload', async () => {
    serve({ 'GET /ui/api/scans/s1': { body: held({ canAct: undefined, destinations: undefined }) } });
    render(ScanDetail, { id: 's1' });
    await screen.findByText('Placement');
    expect(screen.queryByRole('heading', { name: 'This upload is held for you' })).toBeNull();
  });

  it('shows the findings and where each was found', async () => {
    serve({
      'GET /ui/api/scans/s1': {
        body: detail(
          { findings: [{ signature: 'Eicar-Test', kind: 'virus', severity: 'high', location: ['a.zip', 'b.txt'] }] },
          { state: 'completed', outcome: 'infected' },
        ),
      },
    });
    render(ScanDetail, { id: 's1' });
    expect(await screen.findByText('Eicar-Test')).toBeInTheDocument();
    expect(screen.getByText('a.zip › b.txt')).toBeInTheDocument();
  });

  const flagged = (over: Record<string, unknown>) => {
    serve({ 'GET /ui/api/scans/s1': { body: detail(over, { state: 'completed', outcome: 'clean', caution: true }) } });
    render(ScanDetail, { id: 's1' });
    return screen.findByRole('heading', { name: 'Cautions' });
  };
  const items = () => Array.from(document.querySelectorAll('ul.cautions li')).map((li) => li.textContent ?? '');

  it.each([
    ['type_disagreement', {}, 'named different types', ['Magicpng', 'Content modelnothing']],
    ['polyglot', { found: 'zip', offset: 41 }, 'can be read as either', ['FoundZIP at byte 41']],
    ['embedded', { found: 'sevenzip', offset: 41 }, 'found part-way through', ['Found7-Zip at byte 41']],
    ['type_unknown', { entropy: 7.987, threshold: 7 }, 'compressed or encrypted', ['Entropy7.99 bits', 'from 7.0']],
    ['nested_unopenable', { format: 'zip' }, 'could not be opened', ['Could not readZIP']],
  ])('explains %s with its file and evidence', async (reason, evidence, sentence, shown) => {
    await flagged({
      cautionReasons: [reason],
      cautions: { total: 1, items: [{ reason, location: ['a.zip', 'b.bin'], magic: 'png', ...evidence }] },
    });
    expect(items()).toHaveLength(1);
    for (const text of ['a.zip › b.bin', sentence, ...shown]) expect(items()[0]).toContain(text);
    expect(document.body.textContent).not.toContain(reason);
    expect(document.body.textContent).not.toContain(reason.replaceAll('_', ' '));
    // Above the findings.
    const headings = screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent);
    expect(headings.indexOf('Cautions')).toBe(headings.indexOf('Findings') - 1);
  });

  it('names the artefact itself, and says when the list is cut', async () => {
    await flagged({
      cautionReasons: ['polyglot', 'embedded'],
      cautions: { total: 230, items: [{ reason: 'polyglot', location: [] }] },
    });
    expect(screen.getByText('The file itself')).toBeInTheDocument();
    expect(screen.getByText('Showing the first 1 of 230.')).toBeInTheDocument();
    // The other reason may be among the rest, so it is not said to be unrecorded.
    expect(items()).toHaveLength(1);
  });

  it('says the file was not recorded for an old scan, and explains a reason no longer used', async () => {
    await flagged({ cautionReasons: ['chunked_unidentified', 'type_unknown'] });
    expect(items()).toHaveLength(2);
    expect(items()[0]).toContain('for a reason it no longer uses');
    expect(items()[1]).toContain('compressed or encrypted');
    for (const item of items()) expect(item).toContain("The file wasn't recorded.");
    expect(document.body.textContent).not.toMatch(/chunked|type.unknown/);
  });

  it('shows who corrected the result, when, to what and why', async () => {
    const correction = { result: 'clean', by: 'alice', at: '2026-12-01T10:00:00Z', note: 'a test file' };
    const findings = [{ signature: 'Eicar-Test', kind: 'malware', severity: 'critical', location: [] }];
    serve({
      'GET /ui/api/scans/s1': {
        body: detail({ correctedTo: 'clean', correction, findings }, { state: 'completed', outcome: 'infected' }),
      },
    });
    render(ScanDetail, { id: 's1' });
    expect(await screen.findByText(/^Infected, corrected to Clean by alice on /)).toBeInTheDocument();
    expect(screen.getByText('a test file')).toBeInTheDocument();
    // The scan's own findings stay as they were.
    expect(screen.queryByText('Corrected')).toBeNull();
  });

  it('marks what a later scan did not count, and says who accepted it', async () => {
    const correction = { result: 'clean', by: 'alice', at: '2026-12-01T10:00:00Z' };
    const findings = [{ signature: 'Eicar-Test', kind: 'malware', severity: 'critical', location: [], corrected: true }];
    const cautions = { total: 1, items: [{ reason: 'polyglot', location: [], corrected: true }] };
    serve({
      'GET /ui/api/scans/s1': {
        body: detail({ correction, findings, cautions, cautionReasons: [] }, { state: 'completed', outcome: 'clean' }),
      },
    });
    render(ScanDetail, { id: 's1' });
    expect(await screen.findByText(/were accepted by alice on /)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Cautions' })).toBeInTheDocument();
    expect(screen.getAllByText('Corrected')).toHaveLength(2);
  });

  it('has no cautions section for a scan with none', async () => {
    serve({ 'GET /ui/api/scans/s1': { body: detail({ cautionReasons: [] }, { state: 'completed', outcome: 'clean' }) } });
    render(ScanDetail, { id: 's1' });
    expect(await screen.findByRole('heading', { name: 'Findings' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Cautions' })).toBeNull();
  });
});

describe('Keys', () => {
  it('makes a group key for the group and level chosen', async () => {
    const calls = serve({
      'GET /ui/api/tokens': { body: [] },
      'POST /ui/api/tokens': { status: 201, body: { token: 'cs_tok_g', callbackSecret: 'cb_g' } },
    });
    render(Keys);
    await fireEvent.input(screen.getByLabelText('Label'), { target: { value: 'team ci' } });
    await fireEvent.change(screen.getByLabelText('For'), { target: { value: 'g1' } });
    await fireEvent.input(await screen.findByLabelText('Permission'), { target: { value: 'submit' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Make key' }));
    await screen.findByText('cs_tok_g');
    expect(calls.find((c) => c.method === 'POST')?.body).toMatchObject({ label: 'team ci', groupId: 'g1', permission: 'submit' });
  });

  it('shows a made key and its callback secret once', async () => {
    const calls = serve({
      'GET /ui/api/tokens': { body: [] },
      'POST /ui/api/tokens': { status: 201, body: { token: 'cs_tok_abc', callbackSecret: 'cb_secret_xyz' } },
    });
    render(Keys);
    await fireEvent.input(screen.getByLabelText('Label'), { target: { value: 'ci' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Make key' }));
    expect(await screen.findByText('cs_tok_abc')).toBeInTheDocument();
    expect(screen.getByText('cb_secret_xyz')).toBeInTheDocument();
    const body = calls.find((c) => c.method === 'POST')?.body as Record<string, string>;
    expect(body.label).toBe('ci');
    expect(body).not.toHaveProperty('groupId');
    await fireEvent.click(screen.getByRole('button', { name: 'I have kept them' }));
    expect(screen.queryByText('cs_tok_abc')).toBeNull();
  });
});

describe('Upload', () => {
  it('offers the locations the service lists for the user', async () => {
    const calls = serve({
      'GET /ui/api/storage': { status: 200, body: [{ name: 'builds', flow: 'move', clean: 'keep', pua: 'keep', infected: 'delete', unsure: 'keep' }] },
    });
    render(Upload);
    expect(await screen.findByRole('option', { name: 'builds' })).toBeInTheDocument();
    expect(calls.map((c) => `${c.method} ${c.url}`)).toContain('GET /ui/api/storage');
    expect(screen.queryByText(/No destination is offered to you yet/)).toBeNull();
  });

  it('says so when nothing is offered', async () => {
    serve({ 'GET /ui/api/storage': { status: 200, body: [] } });
    render(Upload);
    expect(await screen.findByText(/No destination is offered to you yet/)).toBeInTheDocument();
  });

  it('shows why the locations could not be read', async () => {
    serve({ 'GET /ui/api/storage': problem(503, 'dependency_unavailable') });
    render(Upload);
    expect(await screen.findByRole('alert')).toBeInTheDocument();
  });
});

describe('the version', () => {
  it('is shown by the shell of a signed-in page', async () => {
    serve({ 'GET /ui/api/me': { body: me() }, 'GET /ui/api/scans': { body: { scans: [] } } });
    render(App);
    expect(await screen.findByText('ChitonScan v1.2.3')).toBeInTheDocument();
  });

  it('is not on the sign-in page', async () => {
    serve({ 'GET /ui/api/me': problem(401, 'missing_credentials'), 'GET /auth/options': { body: { local: true, oidc: false } } });
    render(App);
    await screen.findByLabelText(/password/i);
    expect(screen.queryByText(/ChitonScan v/)).not.toBeInTheDocument();
  });
});

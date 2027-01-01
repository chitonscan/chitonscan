import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { beforeEach, describe, expect, it } from 'vitest';
import CorrectScan from '../src/components/CorrectScan.svelte';
import ScanDetail from '../src/pages/ScanDetail.svelte';
import Scans from '../src/pages/Scans.svelte';
import { reset, session } from '../src/lib/session.svelte';
import { me, scan, serve } from './helpers';

beforeEach(() => {
  reset();
  session.phase = 'in';
  session.me = me({ isAdmin: true }) as never;
});

const actions = (over: Record<string, unknown> = {}) => ({
  clean: { action: 'move', to: 's3://builds/clean' },
  pua: { action: 'keep' },
  infected: { action: 'delete' },
  unsure: { action: 'retag' },
  delete: true,
  shared: false,
  ...over,
});

const detail = (over: Record<string, unknown> = {}) => ({
  scan: scan({ state: 'completed', outcome: 'infected', fileName: 'a.tar', placement: 'done' }),
  findings: [],
  timeline: [],
  fileActions: actions(),
  ...over,
});

const accepts = 'Later scans of the same content will accept these findings and cautions. Anything new is still reported.';
const again = "This isn't remembered: a later scan of the same content is judged again.";

// The sentences the Correct dialog says for a result.
async function said(result: string) {
  await fireEvent.click(screen.getByRole('radio', { name: result }));
  return [...screen.getByRole('status').querySelectorAll('p')].map((p) => p.textContent);
}

describe('Correct and delete', () => {
  it('says what each result does, and sends nothing until confirmed', async () => {
    const calls = serve({ 'POST /ui/api/scans/s1/correct': { status: 202, body: detail() } });
    let got: unknown;
    render(CorrectScan, { d: detail() as never, changed: (next: unknown) => (got = next) });
    await fireEvent.click(screen.getByRole('button', { name: 'Correct' }));
    const dialog = screen.getByRole('dialog');
    expect(within(dialog).queryByRole('status')).toBeNull();
    expect(within(dialog).getByRole('button', { name: 'Correct' })).toBeDisabled();
    for (const radio of within(dialog).getAllByRole('radio')) expect(radio).not.toBeChecked();

    expect(await said('Clean')).toEqual([accepts, 'The file is moved to s3://builds/clean.']);
    expect(await said('PUA')).toEqual([`${again} To block the content, add its SHA-256 to a blocklist.`, 'The file stays where it is.']);
    expect(await said('Infected')).toEqual([
      `${again} To block the content, add its SHA-256 to a blocklist.`,
      "The file is deleted. This can't be undone.",
    ]);
    expect(await said('Unsure')).toEqual([again, 'The file stays where it is and is re-tagged.']);
    expect(calls).toHaveLength(0);

    await said('Clean');
    await fireEvent.input(screen.getByLabelText('Note (optional)'), { target: { value: ' our own tool ' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Correct to Clean' }));
    await waitFor(() => expect(got).toBeDefined());
    expect(calls.map((c) => [c.method, c.body])).toEqual([['POST', { result: 'clean', note: 'our own tool' }]]);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('says what a shared file, a release, a rejection and a file that stays mean', async () => {
    serve({});
    const d = detail({
      scan: scan({ state: 'completed', outcome: 'rejected', placement: 'done' }),
      released: true,
      fileActions: actions({ shared: true, pua: { action: 'stays' }, unsure: { action: 'none' } }),
    });
    render(CorrectScan, { d: d as never, changed: () => {} });
    await fireEvent.click(screen.getByRole('button', { name: 'Correct' }));
    expect(await said('Clean')).toEqual([
      accepts,
      "Why it was rejected, or why it failed, isn't remembered.",
      'The file is copied to s3://builds/clean; the old one is left, because another scan uses it.',
    ]);
    expect((await said('PUA')).slice(1)).toEqual(['An earlier release of this content is removed.', "The file can't be changed and stays as it is."]);
    expect((await said('Infected')).at(-1)).toBe('This scan gives up the file, and another scan still uses it.');
    expect((await said('Unsure')).at(-1)).toBe('There is no file to change.');
  });

  it('deletes only when confirmed, and offers no delete where there is no file', async () => {
    const calls = serve({ 'POST /ui/api/scans/s1/delete': { status: 202, body: detail() } });
    const view = render(CorrectScan, { d: detail() as never, changed: () => {} });
    await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    expect(screen.getByRole('dialog')).toHaveTextContent("The file is deleted. This can't be undone.");
    expect(screen.getByRole('dialog')).toHaveTextContent('The scan and its result stay.');
    await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(calls).toHaveLength(0);
    await fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Delete it' }));
    await waitFor(() => expect(calls.map((c) => c.method)).toEqual(['POST']));
    view.unmount();

    render(CorrectScan, { d: detail({ fileActions: actions({ delete: false }) }) as never, changed: () => {} });
    expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
  });

  it('is offered on the scan page to an administrator only', async () => {
    serve({ 'GET /ui/api/scans/s1': { body: detail() } });
    const view = render(ScanDetail, { id: 's1' });
    expect(await screen.findByRole('button', { name: 'Correct' })).toBeInTheDocument();
    view.unmount();
    session.me = me() as never;
    render(ScanDetail, { id: 's1' });
    await screen.findByRole('heading', { name: 'a.tar' });
    expect(screen.queryByRole('button', { name: 'Correct' })).toBeNull();
  });
});

describe('the notice of a corrected scan', () => {
  it.each([
    ['infected', false, 'Infected, corrected to Clean by boss on '],
    ['clean', true, 'Clean with a caution, corrected to Clean by boss on '],
  ])('names the original result: %s, caution %s', async (outcome, caution, said) => {
    const d = detail({
      scan: scan({ state: 'completed', outcome, caution, correctedTo: 'clean', fileName: 'a.tar', placement: 'done' }),
      correctedTo: 'clean',
      correction: { result: 'clean', by: 'boss', at: '2026-12-31T09:00:00Z' },
    });
    serve({ 'GET /ui/api/scans/s1': { body: d } });
    render(ScanDetail, { id: 's1' });
    expect(await screen.findByText((text) => text.startsWith(said))).toBeInTheDocument();
  });
});

describe('the scan list', () => {
  const completed = (over: Record<string, unknown>) => scan({ state: 'completed', outcome: 'infected', fileName: 'a.tar', caution: true, ...over });

  it('says on the scan page that a shared file was kept', async () => {
    serve({ 'GET /ui/api/scans/s1': { body: detail({ placementReason: 'shared', fileActions: actions({ delete: false }) }) } });
    render(ScanDetail, { id: 's1' });
    expect(await screen.findByText('The file was kept, because another scan was using it.')).toBeInTheDocument();
    expect(screen.queryByText('(shared)', { exact: false })).toBeNull();
  });

  it('shows a corrected result, and filters by the storage chosen', async () => {
    const calls = serve({
      'GET /ui/api/scans': { body: { items: [completed({ correctedTo: 'unsure' })] } },
      'GET /ui/api/admin/storage': { body: [{ name: 'builds' }, { name: 'releases' }] },
      'GET /ui/api/ops/groups': { body: [] },
    });
    render(Scans);
    const row = (await screen.findByRole('link', { name: 'a.tar' })).closest('tr')!;
    expect(within(row).getByText('unsure')).toHaveClass('badge', 'unsure');
    expect(within(row).getByText('Corrected')).toBeInTheDocument();
    expect(within(row).queryByText('infected')).toBeNull();
    expect(within(row).queryByText('caution')).toBeNull();

    await fireEvent.change(await screen.findByLabelText('Storage'), { target: { value: 'releases' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Show' }));
    await waitFor(() => expect(calls.at(-1)?.url).toContain('storage=releases'));
  });

  it('offers the user their own locations, and no filter with none', async () => {
    session.me = me() as never;
    const calls = serve({ 'GET /ui/api/scans': { body: { items: [] } }, 'GET /ui/api/storage': { body: [] } });
    render(Scans);
    await screen.findByText('No scans match.');
    await waitFor(() => expect(calls.map((c) => c.url)).toContain('/ui/api/storage'));
    expect(screen.queryByLabelText('Storage')).toBeNull();
  });
});

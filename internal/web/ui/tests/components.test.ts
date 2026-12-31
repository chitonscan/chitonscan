import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import PasswordForm from '../src/components/PasswordForm.svelte';
import PasswordPrompt from '../src/components/PasswordPrompt.svelte';
import Qr from '../src/components/Qr.svelte';
import ScanProgress from '../src/components/ScanProgress.svelte';
import StateBadge from '../src/components/StateBadge.svelte';
import UploadForm from '../src/components/UploadForm.svelte';
import Users from '../src/components/admin/Users.svelte';
import { setHooks } from '../src/lib/http';
import { problem, scan, serve } from './helpers';

const upload = vi.hoisted(() => vi.fn());
vi.mock('../src/lib/upload', () => ({ upload }));

beforeEach(() => {
  setHooks(() => {}, () => {});
  upload.mockReset();
});

const clean = { name: 'clean', flow: 'move', clean: 'keep', pua: 'keep', infected: 'delete', unsure: 'keep' } as const;
const groups = [{ groupId: 'g1', group: 'team', permission: 'submit', membersMustAssign: false }];

describe('UploadForm', () => {
  it('greys the file control out, with the reason, when no destination is offered', () => {
    render(UploadForm, { targets: [], groups, uploaded: () => {} });
    expect(screen.getByLabelText('File')).toBeDisabled();
    expect(screen.getByLabelText(/Archive password/)).toBeDisabled();
    expect(screen.getByText(/No destination is offered to you yet/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Upload and scan' })).toBeDisabled();
  });

  it('turns the file control on once a destination is chosen', async () => {
    render(UploadForm, { targets: [clean], groups, uploaded: () => {} });
    expect(screen.getByLabelText('File')).toBeDisabled();
    await fireEvent.change(screen.getByLabelText(/Send the file to/), { target: { value: 'clean' } });
    expect(screen.getByLabelText('File')).toBeEnabled();
  });

  it('says whether each kind of result is kept, once a destination is chosen', async () => {
    render(UploadForm, { targets: [clean], groups, uploaded: () => {} });
    expect(screen.queryByText(/by its result/)).toBeNull();
    await fireEvent.change(screen.getByLabelText(/Send the file to/), { target: { value: 'clean' } });
    expect(screen.getByText('What happens to the file at clean, by its result:')).toBeInTheDocument();
    const said = screen.getAllByRole('term').map((t) => `${t.textContent}: ${t.nextElementSibling?.textContent}`);
    expect(said).toEqual(['Clean: kept', 'PUA: kept', 'Infected: deleted', 'Unsure (flagged with a caution, rejected or failed): kept']);
  });

  it('preselects the default group', () => {
    render(UploadForm, { targets: [clean], groups, defaultGroupId: 'g1', uploaded: () => {} });
    expect((screen.getByLabelText('Group') as HTMLSelectElement).value).toBe('g1');
  });

  it('sends the password before the file, to the chosen destination and group', async () => {
    const uploaded = vi.fn();
    upload.mockResolvedValue({ scanId: 'new1' });
    render(UploadForm, { targets: [clean], groups, defaultGroupId: 'g1', uploaded });
    await fireEvent.change(screen.getByLabelText(/Send the file to/), { target: { value: 'clean' } });
    const file = new File(['x'], 'a.zip');
    await fireEvent.change(screen.getByLabelText('File'), { target: { files: [file] } });
    await fireEvent.input(screen.getByLabelText(/Archive password/), { target: { value: 'sec ret' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Upload and scan' }));
    await waitFor(() => expect(uploaded).toHaveBeenCalledWith('new1'));
    const [path, form] = upload.mock.calls[0] as [string, FormData];
    expect(path).toBe('/v1/scans?async=true&storage=clean&name=a.zip&group=g1');
    expect([...form.keys()]).toEqual(['archivePassword', 'file']);
    expect(form.get('archivePassword')).toBe('sec ret');
  });

  it('shows what the service refuses with', async () => {
    const { ProblemError } = await import('../src/lib/http');
    upload.mockRejectedValue(new ProblemError(403, { title: 'Not allowed', code: 'group_forbidden' }));
    render(UploadForm, { targets: [clean], groups, uploaded: () => {} });
    await fireEvent.change(screen.getByLabelText(/Send the file to/), { target: { value: 'clean' } });
    await fireEvent.change(screen.getByLabelText('File'), { target: { files: [new File(['x'], 'a.zip')] } });
    await fireEvent.click(screen.getByRole('button', { name: 'Upload and scan' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Not allowed');
  });
});

describe('PasswordPrompt', () => {
  it('posts the password for the scan and forgets it', async () => {
    const calls = serve({ 'POST /v1/scans/s1/password': { status: 202, body: {} } });
    const sent = vi.fn();
    render(PasswordPrompt, { scanId: 's1', sent });
    const field = screen.getByLabelText('Archive password') as HTMLInputElement;
    expect(field.type).toBe('password');
    expect(field.autocomplete).toBe('off');
    await fireEvent.input(field, { target: { value: 'sec ret' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Continue the scan' }));
    await waitFor(() => expect(sent).toHaveBeenCalled());
    expect(calls[0]?.body).toEqual({ password: 'sec ret' });
    expect(field.value).toBe('');
  });

  it('reads the scan again when it no longer waits', async () => {
    serve({ 'POST /v1/scans/s1/password': problem(409, 'not_awaiting_password', 'The scan is not waiting for a password') });
    const sent = vi.fn();
    render(PasswordPrompt, { scanId: 's1', sent });
    await fireEvent.input(screen.getByLabelText('Archive password'), { target: { value: 'x' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Continue the scan' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('not waiting');
    expect(sent).toHaveBeenCalled();
  });
});

describe('scan state', () => {
  it('names a scan that waits for a password', () => {
    render(StateBadge, { scan: scan({ state: 'awaiting_password' }) as never });
    expect(screen.getByText('awaiting password')).toBeInTheDocument();
  });
  it('names the outcome of a completed scan', () => {
    render(StateBadge, { scan: scan({ state: 'completed', outcome: 'infected' }) as never });
    expect(screen.getByText('infected')).toBeInTheDocument();
  });
  it('shows the parts of a scan in parts as a bar and a scan of one part as its stage', () => {
    const { unmount } = render(ScanProgress, { scan: scan({ stage: 'scan', part: { done: 2, total: 5 } }) as never });
    const bar = screen.getByRole('progressbar');
    expect([bar.getAttribute('max'), bar.getAttribute('value')]).toEqual(['5', '2']);
    expect(screen.getByText('2 / 5')).toBeInTheDocument();
    unmount();
    render(ScanProgress, { scan: scan({ stage: 'prepare' }) as never });
    expect(screen.queryByRole('progressbar')).toBeNull();
    expect(screen.getByText('prepare')).toBeInTheDocument();
  });
  it('shows the stage, not a bar, for a scan that has one part so far', () => {
    render(ScanProgress, { scan: scan({ stage: 'prepare', part: { done: 0, total: 1 } }) as never });
    expect(screen.queryByRole('progressbar')).toBeNull();
    expect(screen.getByText('prepare')).toBeInTheDocument();
  });
  it('shows no progress for a completed scan', () => {
    render(ScanProgress, { scan: scan({ state: 'completed', stage: 'finish' }) as never });
    expect(screen.queryByText('finish')).toBeNull();
  });
});

describe('Qr', () => {
  it('draws an SVG with no inline style, which the page policy would refuse', () => {
    const { container } = render(Qr, { text: 'otpauth://totp/ChitonScan:a?secret=ABC' });
    const svg = container.querySelector('svg');
    expect(svg).not.toBeNull();
    expect(container.querySelector('[style]')).toBeNull();
    expect(svg?.querySelector('path')?.getAttribute('d')?.length).toBeGreaterThan(100);
  });
});

describe('PasswordForm', () => {
  it('sends nothing while the two new passwords differ', async () => {
    const calls = serve({ 'POST /ui/api/me/password': { status: 204 } });
    const done = vi.fn();
    render(PasswordForm, { done });
    await fireEvent.input(screen.getByLabelText('Current password'), { target: { value: 'old old old old' } });
    await fireEvent.input(screen.getByLabelText('New password', { selector: 'input[name=new]' }), { target: { value: 'new new new new' } });
    await fireEvent.input(screen.getByLabelText('New password again'), { target: { value: 'another one' } });
    expect(screen.getByText('The two new passwords differ.')).toBeInTheDocument();
    await fireEvent.submit(screen.getByRole('button', { name: 'Change password' }).closest('form') as HTMLFormElement);
    expect(calls).toHaveLength(0);
    expect(done).not.toHaveBeenCalled();
  });

  it('sends the current and the new password, and forgets them', async () => {
    const calls = serve({ 'POST /ui/api/me/password': { status: 204 } });
    const done = vi.fn();
    render(PasswordForm, { done });
    const cur = screen.getByLabelText('Current password') as HTMLInputElement;
    await fireEvent.input(cur, { target: { value: 'old old old old' } });
    await fireEvent.input(screen.getByLabelText('New password', { selector: 'input[name=new]' }), { target: { value: 'new new new new' } });
    await fireEvent.input(screen.getByLabelText('New password again'), { target: { value: 'new new new new' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Change password' }));
    await waitFor(() => expect(done).toHaveBeenCalled());
    expect(calls[0]?.body).toEqual({ current: 'old old old old', new: 'new new new new' });
    expect(cur.value).toBe('');
  });
});

describe('Users', () => {
  it('makes a role the provider gave read-only, and leaves one set by hand editable', async () => {
    const user = {
      id: 'u1', username: 'ann@idp', displayName: 'Ann', email: null, issuer: 'https://idp', isAdmin: true, isAccountAdmin: true,
      isAdminFromProvider: true, isAccountAdminFromProvider: false, disabled: false, defaultGroupId: null, mfaEnrolled: false,
      createdAt: '2026-12-01T10:00:00Z',
    };
    serve({ 'GET /ui/api/admin/users': { body: [user] }, 'GET /ui/api/admin/groups': { body: [] } });
    render(Users);
    const given = await screen.findByRole('checkbox', { name: 'Administrator (provider)' });
    expect(given).toBeChecked();
    expect(given).toBeDisabled();
    expect(screen.getByRole('checkbox', { name: 'Account administrator' })).toBeEnabled();
  });
});

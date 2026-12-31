import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { beforeEach, describe, expect, it } from 'vitest';
import Storage from '../src/components/config/Storage.svelte';
import GroupStorage from '../src/pages/Storage.svelte';
import { reset, session } from '../src/lib/session.svelte';
import { me, problem, serve, type Call } from './helpers';

beforeEach(() => {
  reset();
  session.phase = 'in';
});

const groups = [{ id: 'g1', name: 'team', retired: false }];
const sent = (calls: Call[]) => calls.filter((c) => c.method === 'PUT').map((c) => [c.url, (c.body as { config: unknown }).config]);
const admin = async (locations: unknown[] = []) => {
  const calls = serve({
    'GET /ui/api/admin/storage': { body: locations },
    'GET /ui/api/ops/groups': { body: groups },
    'PUT /ui/api/admin/storage/new': { status: 204 },
    'PUT /ui/api/admin/storage/builds': { status: 204 },
  });
  render(Storage);
  await screen.findByRole('option', { name: 'team' });
  return calls;
};
const result = (name: string) => within(screen.getByRole('group', { name }));
const type = (el: HTMLElement, value: string) => fireEvent.input(el, { target: { value } });
const choose = (el: HTMLElement, value: string) => fireEvent.change(el, { target: { value } });

describe("the administrator's location form", () => {
  it('writes a move location, with a bucket, a volume and a delete, Infected deleted at first', async () => {
    const calls = await admin();
    await type(screen.getByLabelText('Name'), 'new');
    await choose(screen.getByLabelText('Group'), 'g1');
    expect(result('Infected').getByLabelText('Goes to')).toHaveValue('delete');
    expect(result('Clean').queryByRole('option', { name: 'Delete' })).toBeNull();
    for (const r of ['Clean', 'PUA']) {
      await type(result(r).getByLabelText('URL'), `s3://${r}`);
      await type(result(r).getByLabelText('Credentials file'), 'keys');
    }
    await choose(result('Unsure').getByLabelText('Goes to'), 'volume');
    await type(result('Unsure').getByLabelText('Path'), '/review');
    await fireEvent.click(screen.getByRole('button', { name: 'Add location' }));
    await waitFor(() => expect(sent(calls)).toHaveLength(1));
    expect(sent(calls)[0]).toEqual([
      '/ui/api/admin/storage/new',
      { group: 'g1', flow: 'move', clean: { url: 's3://Clean', credentials: 'keys' }, pua: { url: 's3://PUA', credentials: 'keys' },
        infected: 'delete', unsure: { path: '/review' } },
    ]);
  });

  it('writes a tag location of a user, whose results are kept or deleted', async () => {
    const calls = await admin();
    await type(screen.getByLabelText('Name'), 'new');
    await fireEvent.click(screen.getByRole('radio', { name: 'A user' }));
    await type(screen.getByLabelText('Username'), 'bo');
    await fireEvent.click(screen.getByRole('radio', { name: 'Tag in place' }));
    await type(screen.getByLabelText('URL'), 's3://in');
    await type(screen.getByLabelText('Credentials file'), 'keys');
    expect(result('Clean').queryByRole('option', { name: 'Deleted' })).toBeNull();
    await choose(result('PUA').getByLabelText('The file is'), 'delete');
    await fireEvent.click(screen.getByRole('button', { name: 'Add location' }));
    await waitFor(() => expect(sent(calls)).toHaveLength(1));
    expect(sent(calls)[0]?.[1]).toEqual({ user: 'bo', flow: 'tag', store: { url: 's3://in', credentials: 'keys' },
      clean: 'keep', pua: 'delete', infected: 'delete', unsure: 'keep' });
  });

  it('saves a location that exists as it was, and does not let a new one take its name', async () => {
    const config = { group: 'g1', flow: 'move', clean: { path: '/clean' }, pua: { path: '/clean' }, infected: 'delete', unsure: { path: '/review' } };
    const calls = await admin([{ name: 'builds', config }]);
    await fireEvent.click(await screen.findByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sent(calls)).toEqual([['/ui/api/admin/storage/builds', config]]));

    const add = within(screen.getByRole('form', { name: 'Add a location' }));
    await type(add.getByLabelText('Name'), 'builds');
    await choose(add.getByLabelText('Group'), 'g1');
    await fireEvent.submit(screen.getByRole('form', { name: 'Add a location' }));
    const adding = within(screen.getByRole('form', { name: 'Add a location' }));
    expect(await adding.findByRole('alert')).toHaveTextContent('There is already a location named builds.');
    expect(sent(calls)).toHaveLength(1);
  });

  it('says beside each form what became of its save or removal', async () => {
    const config = { group: 'g1', flow: 'move', clean: { path: '/clean' }, pua: { path: '/clean' }, infected: 'delete', unsure: { path: '/review' } };
    let locations = [{ name: 'builds', config }, { name: 'releases', config }];
    serve({
      'GET /ui/api/admin/storage': () => ({ body: locations }),
      'GET /ui/api/ops/groups': { body: groups },
      'PUT /ui/api/admin/storage/builds': { status: 204 },
      'PUT /ui/api/admin/storage/releases': problem(400, 'invalid', 'The configuration is refused'),
      'DELETE /ui/api/admin/storage/builds': () => {
        locations = locations.slice(1);
        return { status: 204 };
      },
      'DELETE /ui/api/admin/storage/releases': problem(409, 'in_use', 'The location is in use'),
    });
    render(Storage);
    const form = async (name: string) => within(await screen.findByRole('form', { name }));

    await fireEvent.click((await form('releases')).getByRole('button', { name: 'Save' }));
    expect(await (await form('releases')).findByRole('alert')).toBeInTheDocument();
    await fireEvent.click((await form('builds')).getByRole('button', { name: 'Save' }));
    expect(await (await form('builds')).findByRole('status')).toHaveTextContent('Saved');
    // Each form says only its own.
    expect((await form('builds')).queryByRole('alert')).toBeNull();
    expect((await form('releases')).queryByRole('status')).toBeNull();

    await fireEvent.click((await form('releases')).getByRole('button', { name: 'Remove' }));
    expect(await (await form('releases')).findByRole('alert')).toBeInTheDocument();
    await fireEvent.click((await form('builds')).getByRole('button', { name: 'Remove' }));
    expect(await screen.findByText('Removed builds.')).toBeInTheDocument();
    expect(screen.queryByRole('form', { name: 'builds' })).toBeNull();
  });
});

describe("the group administrator's page", () => {
  const offered = [
    { name: 'builds', flow: 'move', config: { group: 'g1', flow: 'move', clean: { url: 's3://clean', credentials: 'k' },
      pua: { url: 's3://clean', credentials: 'k' }, infected: 'delete', unsure: { path: '/review' } } },
    { name: 'tagged', flow: 'tag', config: { group: 'g1', flow: 'tag', store: { url: 's3://in', credentials: 'k' }, clean: 'keep',
      pua: 'keep', infected: 'delete', unsure: 'keep' } },
    { name: 'mine', flow: 'tag' },
  ];

  it('offers only what happens to each result, and warns before a destination is dropped', async () => {
    session.me = me({ groups: [{ groupId: 'g1', group: 'team', permission: 'admin', membersMustAssign: false }] }) as never;
    const calls = serve({ 'GET /ui/api/storage': { body: offered }, 'PUT /ui/api/storage/builds': { status: 204 } });
    render(GroupStorage);
    const builds = within(await screen.findByRole('form', { name: 'builds' }));
    expect(builds.queryByRole('textbox')).toBeNull();
    expect(screen.queryByRole('form', { name: 'mine' })).toBeNull();
    expect(screen.getByRole('form', { name: 'tagged' })).toHaveTextContent('files are tagged in s3://in');
    const options = (label: string) => within(builds.getByLabelText(label)).getAllByRole('option').map((o) => o.textContent);
    expect(options('Clean')).toEqual(['s3://clean', '/review']);
    expect(options('Unsure')).toEqual(['s3://clean', '/review', 'Delete']);
    expect(builds.queryByRole('status')).toBeNull();

    await choose(builds.getByLabelText('Unsure'), 'delete');
    expect(builds.getByRole('status')).toHaveTextContent(
      '/review would no longer be used by any result. Once saved, only an administrator can add it back.',
    );
    expect(sent(calls)).toHaveLength(0);
    await fireEvent.click(builds.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sent(calls)).toHaveLength(1));
    expect(sent(calls)[0]).toEqual(['/ui/api/storage/builds', { ...offered[0]!.config, unsure: 'delete' }]);
  });

  it('says beside the form that a save was refused, or that it worked', async () => {
    session.me = me({ groups: [{ groupId: 'g1', group: 'team', permission: 'admin', membersMustAssign: false }] }) as never;
    serve({
      'GET /ui/api/storage': { body: offered },
      'PUT /ui/api/storage/builds': { status: 204 },
      'PUT /ui/api/storage/tagged': problem(403, 'permission_insufficient', 'Not allowed'),
    });
    render(GroupStorage);
    const builds = within(await screen.findByRole('form', { name: 'builds' }));
    const tagged = within(screen.getByRole('form', { name: 'tagged' }));
    await fireEvent.click(tagged.getByRole('button', { name: 'Save' }));
    expect(await tagged.findByRole('alert')).toBeInTheDocument();
    expect(builds.queryByRole('alert')).toBeNull();
    await fireEvent.click(builds.getByRole('button', { name: 'Save' }));
    expect(await builds.findByRole('status')).toHaveTextContent('Saved');
    expect(tagged.queryByRole('status')).toBeNull();
  });
});

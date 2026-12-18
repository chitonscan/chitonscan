<script lang="ts">
  import { onMount } from 'svelte';
  import type { Group, Member, User } from '../../api/types';
  import ProblemText from '../ProblemText.svelte';
  import { del, get, patch, post, put } from '../../lib/http';

  let groups = $state<Group[]>([]);
  let error = $state<unknown>(null);
  let name = $state('');
  let open = $state('');
  let members = $state<Member[]>([]);
  let who = $state('');
  let level = $state('');
  let confirmRetire = $state('');

  async function load() {
    try {
      groups = await get<Group[]>('/ui/api/admin/groups');
      error = null;
    } catch (e) {
      error = e;
    }
  }
  onMount(() => void load());

  async function act(f: () => Promise<unknown>) {
    error = null;
    try {
      await f();
      await load();
    } catch (e) {
      error = e;
    }
  }

  async function show(g: Group) {
    open = open === g.id ? '' : g.id;
    if (open) await act(async () => (members = await get<Member[]>(`/ui/api/admin/groups/${encodeURIComponent(g.id)}/members`)));
  }

  // A member is named by username; the user is found by it, exactly.
  async function add(g: Group, e: SubmitEvent) {
    e.preventDefault();
    await act(async () => {
      const found = (await get<User[]>('/ui/api/admin/users', { prefix: who, limit: 20 })).find((u) => u.username === who);
      if (!found) throw new Error(`No user is called ${who}.`);
      await put(`/ui/api/admin/groups/${encodeURIComponent(g.id)}/members/${encodeURIComponent(found.id)}`, { permission: level });
      members = await get<Member[]>(`/ui/api/admin/groups/${encodeURIComponent(g.id)}/members`);
      who = '';
    });
  }

  const removeMember = (g: Group, m: Member) =>
    act(async () => {
      await del(`/ui/api/admin/groups/${encodeURIComponent(g.id)}/members/${encodeURIComponent(m.userId)}`);
      members = await get<Member[]>(`/ui/api/admin/groups/${encodeURIComponent(g.id)}/members`);
    });
</script>

<form class="panel row" onsubmit={(e) => { e.preventDefault(); void act(async () => { await post('/ui/api/admin/groups', { name }); name = ''; }); }}>
  <label>New group <input bind:value={name} required /></label>
  <button class="primary">Make group</button>
</form>

<ProblemText {error} />

{#each groups as g (g.id)}
  <section class="panel">
    <div class="row">
      <h2 class="mono">{g.name}</h2>
      <span class="muted">{g.members} member{g.members === 1 ? '' : 's'}</span>
      <label class="check">
        <input type="checkbox" checked={g.membersMustAssign} onchange={(e) => act(() => patch(`/ui/api/admin/groups/${encodeURIComponent(g.id)}`, { membersMustAssign: e.currentTarget.checked }))} />
        Members must assign their scans
      </label>
      <button onclick={() => show(g)} aria-expanded={open === g.id}>{open === g.id ? 'Hide members' : 'Members'}</button>
      {#if confirmRetire === g.id}
        <button class="danger" onclick={() => act(async () => { await del(`/ui/api/admin/groups/${encodeURIComponent(g.id)}`); confirmRetire = ''; })}>Retire {g.name}</button>
        <button onclick={() => (confirmRetire = '')}>Keep</button>
      {:else}
        <button class="danger" onclick={() => (confirmRetire = g.id)}>Retire</button>
      {/if}
    </div>
    {#if open === g.id}
      <div class="scroll">
        <table>
          <thead><tr><th>User</th><th>Permission</th><th>Given by</th><th></th></tr></thead>
          <tbody>
            {#each members as m (m.userId)}
              <tr>
                <td>{m.username}</td><td>{m.permission}</td><td>{m.source === 'oidc' ? 'the provider' : 'an administrator'}</td>
                <td>{#if m.source === 'local'}<button onclick={() => removeMember(g, m)} aria-label="Remove {m.username}">Remove</button>{/if}</td>
              </tr>
            {:else}
              <tr><td colspan="4" class="muted">No members.</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
      <form class="row" onsubmit={(e) => add(g, e)}>
        <label>Username <input bind:value={who} required /></label>
        <label>Permission <input bind:value={level} required placeholder="for example submit" /></label>
        <button class="primary">Add or change</button>
      </form>
    {/if}
  </section>
{:else}
  <p class="muted">No group.</p>
{/each}

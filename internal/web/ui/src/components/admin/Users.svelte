<script lang="ts">
  import { onMount } from 'svelte';
  import type { Group, User } from '../../api/types';
  import Once from '../Once.svelte';
  import ProblemText from '../ProblemText.svelte';
  import { when, whenExact } from '../../lib/format';
  import { del, get, patch, post } from '../../lib/http';

  const pageSize = 50;
  let users = $state<User[]>([]);
  let groups = $state<Group[]>([]);
  let prefix = $state('');
  let more = $state(false);
  let error = $state<unknown>(null);
  let shown = $state<{ what: string; password: string } | null>(null);
  let username = $state('');
  let displayName = $state('');
  let email = $state('');
  let confirmDelete = $state('');

  async function load(after?: string) {
    try {
      const page = await get<User[]>('/ui/api/admin/users', { prefix, after, limit: pageSize });
      users = after ? [...users, ...page] : page;
      more = page.length === pageSize;
      error = null;
    } catch (e) {
      error = e;
    }
  }
  onMount(async () => {
    void load();
    try {
      groups = await get<Group[]>('/ui/api/admin/groups');
    } catch {
      groups = [];
    }
  });

  async function act(f: () => Promise<unknown>) {
    error = null;
    try {
      await f();
      await load();
    } catch (e) {
      error = e;
    }
  }

  const create = (e: SubmitEvent) => {
    e.preventDefault();
    return act(async () => {
      const r = await post<{ id: string; password: string }>('/ui/api/admin/users', { username, displayName, ...(email ? { email } : {}) });
      shown = { what: `Initial password for ${username}`, password: r.password };
      username = displayName = email = '';
    });
  };
  const flag = (u: User, change: Record<string, unknown>) => act(() => patch(`/ui/api/admin/users/${encodeURIComponent(u.id)}`, change));
  const reset = (u: User) =>
    act(async () => {
      const r = await post<{ password: string }>(`/ui/api/admin/users/${encodeURIComponent(u.id)}/password-reset`);
      shown = { what: `New password for ${u.username}`, password: r.password };
    });
  const resetMfa = (u: User) => act(() => post(`/ui/api/admin/users/${encodeURIComponent(u.id)}/mfa-reset`));
  const remove = (u: User) =>
    act(async () => {
      await del(`/ui/api/admin/users/${encodeURIComponent(u.id)}`);
      confirmDelete = '';
    });
</script>

<form class="row panel" onsubmit={(e) => { e.preventDefault(); void load(); }}>
  <label>Username starts with <input type="search" bind:value={prefix} /></label>
  <button>Find</button>
</form>

<form class="panel stack" onsubmit={create} aria-labelledby="new-user">
  <h2 id="new-user">Make a local user</h2>
  <div class="row">
    <label>Username <input bind:value={username} required /></label>
    <label>Name <input bind:value={displayName} required /></label>
    <label>Email <input type="text" inputmode="email" bind:value={email} /></label>
    <button class="primary">Make user</button>
  </div>
</form>

{#if shown}
  <div class="panel stack" role="status">
    <strong>Give this to the person now. It is not shown again, and they must change it at their first sign-in.</strong>
    <Once label={shown.what} value={shown.password} />
    <div><button onclick={() => (shown = null)}>Done</button></div>
  </div>
{/if}

<ProblemText {error} />

<div class="scroll">
  <table>
    <thead>
      <tr><th>User</th><th>Source</th><th>Roles</th><th>Default group</th><th>Created</th><th>Actions</th></tr>
    </thead>
    <tbody>
      {#each users as u (u.id)}
        <tr>
          <td>
            {u.username}{#if u.disabled} <span class="badge">disabled</span>{/if}
            <div class="muted">{u.displayName}{u.email ? `, ${u.email}` : ''}</div>
          </td>
          <td>{u.issuer ? 'provider' : 'local'}{u.mfaEnrolled ? ', second factor' : ''}</td>
          <td>
            <label class="check"><input type="checkbox" checked={u.isAdmin} disabled={u.isAdminFromProvider} onchange={(e) => flag(u, { isAdmin: e.currentTarget.checked })} /> Administrator{#if u.isAdminFromProvider}{' '}<span class="muted">(provider)</span>{/if}</label>
            <label class="check"><input type="checkbox" checked={u.isAccountAdmin} disabled={u.isAccountAdminFromProvider} onchange={(e) => flag(u, { isAccountAdmin: e.currentTarget.checked })} /> Account administrator{#if u.isAccountAdminFromProvider}{' '}<span class="muted">(provider)</span>{/if}</label>
          </td>
          <td>
            <select aria-label="Default group of {u.username}" value={u.defaultGroupId ?? ''} onchange={(e) => flag(u, { defaultGroupId: e.currentTarget.value || null })}>
              <option value="">None</option>
              {#each groups as g (g.id)}<option value={g.id}>{g.name}</option>{/each}
            </select>
          </td>
          <td title={whenExact(u.createdAt)}>{when(u.createdAt)}</td>
          <td>
            <div class="row">
              <button onclick={() => flag(u, { disabled: !u.disabled })}>{u.disabled ? 'Enable' : 'Disable'}</button>
              {#if !u.issuer}
                <button onclick={() => reset(u)}>New password</button>
                {#if u.mfaEnrolled}<button onclick={() => resetMfa(u)}>Remove second factor</button>{/if}
              {/if}
              {#if confirmDelete === u.id}
                <button class="danger" onclick={() => remove(u)}>Delete {u.username}</button>
                <button onclick={() => (confirmDelete = '')}>Keep</button>
              {:else}
                <button class="danger" onclick={() => (confirmDelete = u.id)}>Delete</button>
              {/if}
            </div>
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>
{#if more}<p><button onclick={() => load(users.at(-1)?.username)}>More users</button></p>{/if}

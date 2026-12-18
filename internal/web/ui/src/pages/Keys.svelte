<script lang="ts">
  import { onMount } from 'svelte';
  import type { Group, Token, TokenCreated } from '../api/types';
  import Once from '../components/Once.svelte';
  import ProblemText from '../components/ProblemText.svelte';
  import { localInput, when, whenExact } from '../lib/format';
  import { del, get, post } from '../lib/http';
  import { session } from '../lib/session.svelte';

  let tokens = $state<Token[]>([]);
  let error = $state<unknown>(null);
  let created = $state<TokenCreated | null>(null);
  let label = $state('');
  let expires = $state(localInput(new Date(Date.now() + 90 * 86400_000)));
  let groupId = $state('');
  let permission = $state('');
  let allGroups = $state<Group[]>([]);
  let formError = $state<unknown>(null);
  let busy = $state(false);
  const me = $derived(session.me);
  const groups = $derived(me?.isAccountAdmin ? allGroups.map((g) => ({ groupId: g.id, group: g.name })) : (me?.groups ?? []));

  async function load() {
    try {
      tokens = await get<Token[]>('/ui/api/tokens');
      error = null;
    } catch (e) {
      error = e;
    }
  }

  onMount(async () => {
    void load();
    if (session.me?.isAccountAdmin) {
      try {
        allGroups = await get<Group[]>('/ui/api/admin/groups');
      } catch {
        allGroups = [];
      }
    }
  });

  async function create(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    formError = null;
    created = null;
    try {
      const body: Record<string, string> = { label, expiresAt: new Date(expires).toISOString() };
      if (groupId) {
        body.groupId = groupId;
        body.permission = permission;
      }
      created = await post<TokenCreated>('/ui/api/tokens', body);
      label = '';
      await load();
    } catch (err) {
      formError = err;
    } finally {
      busy = false;
    }
  }

  async function revoke(t: Token) {
    try {
      await del(`/ui/api/tokens/${encodeURIComponent(t.id)}`);
      await load();
    } catch (e) {
      error = e;
    }
  }
</script>

<h1>API keys</h1>

<form class="panel stack" onsubmit={create} aria-labelledby="new-key">
  <h2 id="new-key">Make a key</h2>
  <div class="row">
    <label>
      Label
      <input name="label" bind:value={label} required maxlength="100" />
    </label>
    <label>
      Expires
      <input name="expires" type="datetime-local" bind:value={expires} required />
    </label>
    <label>
      For
      <select bind:value={groupId}>
        <option value="">Me, with my own access</option>
        {#each groups as g (g.groupId)}<option value={g.groupId}>Group {g.group}</option>{/each}
      </select>
    </label>
    {#if groupId}
      <label>
        Permission
        <input name="permission" bind:value={permission} required placeholder="for example submit" />
      </label>
    {/if}
    <button class="primary" disabled={busy}>Make key</button>
  </div>
  <ProblemText error={formError} />
</form>

{#if created}
  <div class="panel stack" role="status">
    <strong>Keep these now. They are not shown again.</strong>
    <Once label="Key" value={created.token} />
    <Once label="Callback secret" value={created.callbackSecret} />
    <div><button onclick={() => (created = null)}>I have kept them</button></div>
  </div>
{/if}

<ProblemText {error} />

{#if tokens.length === 0 && !error}
  <p class="muted">No keys.</p>
{:else}
  <div class="scroll">
    <table>
      <thead>
        <tr><th>Label</th><th>Kind</th><th>For</th><th>Expires</th><th>Last used</th><th></th></tr>
      </thead>
      <tbody>
        {#each tokens as t (t.id)}
          <tr>
            <td>{t.label}<div class="mono muted">{t.ident}</div></td>
            <td>{t.kind}</td>
            <td>{t.kind === 'group' ? `${t.group} (${t.permission})` : (t.owner ?? 'you')}</td>
            <td title={whenExact(t.expiresAt)}>{when(t.expiresAt)}</td>
            <td title={whenExact(t.lastUsedAt)}>{t.lastUsedAt ? when(t.lastUsedAt) : 'never'}</td>
            <td>
              <button class="danger" onclick={() => revoke(t)} aria-label="Revoke {t.label}">Revoke</button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<script lang="ts">
  import { onMount } from 'svelte';
  import type { Token } from '../../api/types';
  import ProblemText from '../ProblemText.svelte';
  import { when, whenExact } from '../../lib/format';
  import { del, get } from '../../lib/http';

  const pageSize = 50;
  let tokens = $state<Token[]>([]);
  let group = $state('');
  let user = $state('');
  let more = $state(false);
  let error = $state<unknown>(null);

  async function load(after?: string) {
    try {
      const page = await get<Token[]>('/ui/api/admin/tokens', { group, user, after, limit: pageSize });
      tokens = after ? [...tokens, ...page] : page;
      more = page.length === pageSize;
      error = null;
    } catch (e) {
      error = e;
    }
  }
  onMount(() => void load());

  async function revoke(t: Token) {
    try {
      await del(`/ui/api/admin/tokens/${encodeURIComponent(t.id)}`);
      await load();
    } catch (e) {
      error = e;
    }
  }
</script>

<form class="row panel" onsubmit={(e) => { e.preventDefault(); void load(); }}>
  <label>Group id <input bind:value={group} /></label>
  <label>User id <input bind:value={user} /></label>
  <button>Show</button>
</form>
<ProblemText {error} />
<div class="scroll">
  <table>
    <thead><tr><th>Label</th><th>Kind</th><th>For</th><th>Expires</th><th>Last used</th><th></th></tr></thead>
    <tbody>
      {#each tokens as t (t.id)}
        <tr>
          <td>{t.label}<div class="mono muted">{t.ident}</div></td>
          <td>{t.kind}</td>
          <td>{t.kind === 'group' ? `${t.group} (${t.permission})` : t.owner}</td>
          <td title={whenExact(t.expiresAt)}>{when(t.expiresAt)}</td>
          <td>{t.lastUsedAt ? when(t.lastUsedAt) : 'never'}</td>
          <td>{#if t.revokedAt}<span class="badge">revoked</span>{:else}<button class="danger" onclick={() => revoke(t)} aria-label="Revoke {t.label}">Revoke</button>{/if}</td>
        </tr>
      {:else}
        <tr><td colspan="6" class="muted">No keys.</td></tr>
      {/each}
    </tbody>
  </table>
</div>
{#if more}<p><button onclick={() => load(tokens.at(-1)?.id)}>More keys</button></p>{/if}

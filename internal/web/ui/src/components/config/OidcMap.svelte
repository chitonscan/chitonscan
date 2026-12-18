<script lang="ts">
  import { onMount } from 'svelte';
  import type { Group, OIDCMapRow } from '../../api/types';
  import ProblemText from '../ProblemText.svelte';
  import { get, put } from '../../lib/http';
  import { session } from '../../lib/session.svelte';

  let rows = $state<OIDCMapRow[]>([]);
  let groups = $state<Group[]>([]);
  let error = $state<unknown>(null);
  let saved = $state(false);

  onMount(async () => {
    try {
      rows = (await get<{ rows: OIDCMapRow[] }>('/ui/api/admin/oidc-map')).rows;
      // Only an account administrator may list the groups; an administrator names a group by its id.
      if (session.me?.isAccountAdmin) groups = await get<Group[]>('/ui/api/admin/groups');
    } catch (e) {
      error = e;
    }
  });

  async function save(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    saved = false;
    try {
      await put('/ui/api/admin/oidc-map', { rows });
      saved = true;
    } catch (err) {
      error = err;
    }
  }
</script>

<p class="muted">Each row gives everyone whose provider claim holds the value a level in the group. The provider is the authority for the groups named here.</p>
<form class="stack" onsubmit={save}>
  <ProblemText {error} />
  {#if saved}<div class="notice" role="status">Saved.</div>{/if}
  <div class="scroll">
    <table>
      <thead><tr><th>Claim value</th><th>Group</th><th>Permission</th><th></th></tr></thead>
      <tbody>
        {#each rows as r, i (i)}
          <tr>
            <td><input aria-label="Claim value" bind:value={r.claimValue} required /></td>
            <td>
              {#if groups.length}
                <select aria-label="Group" bind:value={r.groupId} required>
                  <option value="">Choose</option>
                  {#each groups as g (g.id)}<option value={g.id}>{g.name}</option>{/each}
                </select>
              {:else}
                <input aria-label="Group id" bind:value={r.groupId} required />
              {/if}
            </td>
            <td><input aria-label="Permission" bind:value={r.permission} required /></td>
            <td><button type="button" onclick={() => (rows = rows.filter((_, j) => j !== i))}>Remove row</button></td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  <div class="row">
    <button type="button" onclick={() => (rows = [...rows, { claimValue: '', groupId: '', permission: '' }])}>Add a row</button>
    <button class="primary">Save the map</button>
  </div>
</form>

<script lang="ts">
  import { onMount } from 'svelte';
  import type { AuditRow } from '../../api/types';
  import ProblemText from '../ProblemText.svelte';
  import { when, whenExact } from '../../lib/format';
  import { get } from '../../lib/http';

  const pageSize = 100;
  let rows = $state<AuditRow[]>([]);
  let actor = $state('');
  let action = $state('');
  let target = $state('');
  let more = $state(false);
  let error = $state<unknown>(null);

  async function load(before?: number) {
    try {
      const page = await get<AuditRow[]>('/ui/api/admin/audit', { actor, action, target, before, limit: pageSize });
      rows = before ? [...rows, ...page] : page;
      more = page.length === pageSize;
      error = null;
    } catch (e) {
      error = e;
    }
  }
  onMount(() => void load());
</script>

<form class="row panel" onsubmit={(e) => { e.preventDefault(); void load(); }}>
  <label>Actor <input bind:value={actor} /></label>
  <label>Action <input bind:value={action} /></label>
  <label>Target <input bind:value={target} /></label>
  <button>Show</button>
</form>
<ProblemText {error} />
<div class="scroll">
  <table>
    <thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th><th>From</th></tr></thead>
    <tbody>
      {#each rows as r (r.id)}
        <tr>
          <td title={whenExact(r.at)}>{when(r.at)}</td><td>{r.actorName}</td><td class="mono">{r.action}</td><td class="mono">{r.target}</td>
          <td class="mono">{Object.keys(r.detail).length ? JSON.stringify(r.detail) : ''}</td><td class="mono">{r.sourceIp ?? ''}</td>
        </tr>
      {:else}
        <tr><td colspan="6" class="muted">No rows.</td></tr>
      {/each}
    </tbody>
  </table>
</div>
{#if more}<p><button onclick={() => load(rows.at(-1)?.id)}>Older rows</button></p>{/if}

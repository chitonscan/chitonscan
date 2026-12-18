<script lang="ts">
  import { onMount } from 'svelte';
  import type { Blocklist } from '../../api/types';
  import ProblemText from '../ProblemText.svelte';
  import { del, get, put } from '../../lib/http';

  const maxBytes = 8 * 1024 * 1024;
  let lists = $state<Blocklist[]>([]);
  let error = $state<unknown>(null);
  let name = $state('');
  let text = $state('');
  let tooBig = $state(false);

  async function load() {
    lists = await get<Blocklist[]>('/ui/api/admin/blocklists');
  }
  onMount(async () => {
    try {
      await load();
    } catch (e) {
      error = e;
    }
  });

  async function pick(e: Event & { currentTarget: HTMLInputElement }) {
    const f = e.currentTarget.files?.[0];
    tooBig = !!f && f.size > maxBytes;
    if (f && !tooBig) text = await f.text();
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    try {
      await put(`/ui/api/admin/blocklists/${encodeURIComponent(name)}`, text);
      name = '';
      text = '';
      await load();
    } catch (err) {
      error = err;
    }
  }

  async function remove(n: string) {
    error = null;
    try {
      await del(`/ui/api/admin/blocklists/${encodeURIComponent(n)}`);
      await load();
    } catch (e) {
      error = e;
    }
  }
</script>

<ProblemText {error} />
<div class="scroll">
  <table>
    <thead><tr><th>List</th><th>Entries</th><th></th></tr></thead>
    <tbody>
      {#each lists as l (l.name)}
        <tr>
          <td class="mono">{l.name}</td><td>{l.entries}</td>
          <td><button class="danger" onclick={() => remove(l.name)} aria-label="Remove {l.name}">Remove</button></td>
        </tr>
      {:else}
        <tr><td colspan="3" class="muted">No list.</td></tr>
      {/each}
    </tbody>
  </table>
</div>

<form class="panel stack" onsubmit={save}>
  <h2>Replace or add a list</h2>
  <p class="muted">One SHA-256 per line, with an optional size after a space. The whole list is replaced, and a line that is not a hash refuses all of it. Up to 8 MiB.</p>
  <label>Name <input bind:value={name} required /></label>
  <label>From a file <input type="file" onchange={pick} /></label>
  {#if tooBig}<div class="error" role="alert">That file is over 8 MiB.</div>{/if}
  <label>Entries <textarea class="mono" bind:value={text}></textarea></label>
  <div><button class="primary" disabled={tooBig}>Save list</button></div>
</form>

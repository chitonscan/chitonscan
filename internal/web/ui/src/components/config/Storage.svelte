<script lang="ts">
  import { onMount } from 'svelte';
  import type { StorageLocation } from '../../api/types';
  import ProblemText from '../ProblemText.svelte';
  import { del, get, put } from '../../lib/http';

  let locations = $state<StorageLocation[]>([]);
  let config = $state<Record<string, string>>({});
  let credentials = $state<Record<string, string>>({});
  let error = $state<unknown>(null);
  let newName = $state('');
  let newConfig = $state('{}');
  let newCredentials = $state('');

  async function load() {
    locations = await get<StorageLocation[]>('/ui/api/admin/storage');
    config = Object.fromEntries(locations.map((l) => [l.name, JSON.stringify(l.config, null, 2)]));
    credentials = {};
  }
  onMount(async () => {
    try {
      await load();
    } catch (e) {
      error = e;
    }
  });

  function parse(t: string, what: string): Record<string, unknown> {
    try {
      const v: unknown = JSON.parse(t);
      if (v && typeof v === 'object' && !Array.isArray(v)) return v as Record<string, unknown>;
    } catch {
      // Said below.
    }
    throw new Error(`${what} must be a JSON object.`);
  }

  async function save(name: string, cfg: string, cred: string) {
    error = null;
    try {
      const body: Record<string, unknown> = { config: parse(cfg, 'The configuration') };
      if (cred.trim()) body.credentials = parse(cred, 'The credentials');
      await put(`/ui/api/admin/storage/${encodeURIComponent(name)}`, body);
      await load();
    } catch (e) {
      error = e;
    }
  }

  async function remove(name: string) {
    error = null;
    try {
      await del(`/ui/api/admin/storage/${encodeURIComponent(name)}`);
      await load();
    } catch (e) {
      error = e;
    }
  }
</script>

<ProblemText {error} />

{#each locations as l (l.name)}
  <form class="panel stack" onsubmit={(e) => { e.preventDefault(); void save(l.name, config[l.name] ?? '{}', credentials[l.name] ?? ''); }}>
    <h2 class="mono">{l.name}</h2>
    <label>
      Configuration
      <textarea class="mono" bind:value={config[l.name]}></textarea>
    </label>
    <label>
      New credentials ({l.hasCredentials ? 'some are set; leave empty to keep them' : 'none are set'})
      <textarea class="mono" placeholder={'{"accessKey": "…", "secretKey": "…"}'} bind:value={credentials[l.name]}></textarea>
    </label>
    <div class="row">
      <button class="primary">Save</button>
      <button type="button" class="danger" onclick={() => remove(l.name)}>Remove</button>
    </div>
  </form>
{:else}
  <p class="muted">No location is set up.</p>
{/each}

<form class="panel stack" onsubmit={(e) => { e.preventDefault(); void save(newName, newConfig, newCredentials); }}>
  <h2>Add a location</h2>
  <label>Name <input bind:value={newName} required /></label>
  <label>Configuration <textarea class="mono" bind:value={newConfig}></textarea></label>
  <label>Credentials <textarea class="mono" bind:value={newCredentials}></textarea></label>
  <div><button class="primary">Add</button></div>
</form>

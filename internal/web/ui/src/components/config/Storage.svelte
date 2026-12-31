<script lang="ts">
  import { onMount } from 'svelte';
  import type { ScanGroup, StorageLocation } from '../../api/types';
  import type { LocationConfig, Outcome } from '../../lib/locations';
  import ProblemText from '../ProblemText.svelte';
  import { del, get, put } from '../../lib/http';
  import LocationForm from './LocationForm.svelte';
  import SaveOutcome from '../SaveOutcome.svelte';

  let locations = $state<StorageLocation[]>([]);
  let groups = $state<ScanGroup[]>([]);
  let error = $state<unknown>(null);
  // Counts the locations added, so that the form of the next one starts empty.
  let added = $state(0);
  // What became of the last change from each form. It is kept here, as a form is made again once it is saved.
  let outcomes = $state<Record<string, Outcome>>({});
  let addOutcome = $state<Outcome>();
  // The locations removed here, each with the place its form had, where that it was removed is said.
  let removed = $state<{ name: string; at: number }[]>([]);
  const rows = $derived.by(() => {
    const out: { name: string; location?: StorageLocation }[] = locations.map((l) => ({ name: l.name, location: l }));
    for (const r of removed) if (!locations.some((l) => l.name === r.name)) out.splice(r.at, 0, { name: r.name });
    return out;
  });

  const settings = (l: StorageLocation) => l.config as unknown as LocationConfig;
  const path = (name: string) => `/ui/api/admin/storage/${encodeURIComponent(name)}`;

  async function load() {
    locations = await get<StorageLocation[]>('/ui/api/admin/storage');
  }
  onMount(async () => {
    try {
      groups = await get<ScanGroup[]>('/ui/api/ops/groups');
      await load();
    } catch (e) {
      error = e;
    }
  });

  async function save(name: string, config: LocationConfig) {
    delete outcomes[name];
    try {
      await put(path(name), { config });
      await load();
      outcomes[name] = { done: 'Saved' };
    } catch (e) {
      outcomes[name] = { error: e };
    }
  }

  async function add(name: string, config: LocationConfig) {
    addOutcome = undefined;
    try {
      // A name already in use would be a change of that location.
      if (locations.some((l) => l.name === name)) throw new Error(`There is already a location named ${name}.`);
      await put(path(name), { config });
      await load();
      removed = removed.filter((r) => r.name !== name);
      added++;
      addOutcome = { done: 'Saved' };
    } catch (e) {
      addOutcome = { error: e };
    }
  }

  async function remove(name: string) {
    delete outcomes[name];
    try {
      await del(path(name));
      const at = rows.findIndex((r) => r.name === name);
      await load();
      removed = [...removed, { name, at }];
    } catch (e) {
      outcomes[name] = { error: e };
    }
  }
</script>

<ProblemText {error} />

{#each rows as r (`${r.name} ${JSON.stringify(r.location?.config)}`)}
  {#if r.location}
    <LocationForm title={r.name} config={settings(r.location)} {groups} outcome={outcomes[r.name]} save={(_, c) => save(r.name, c)}>
      <button type="button" class="danger" onclick={() => remove(r.name)}>Remove</button>
    </LocationForm>
  {:else}
    <div class="panel"><SaveOutcome outcome={{ done: `Removed ${r.name}.` }} /></div>
  {/if}
{:else}
  <p class="muted">No location is set up.</p>
{/each}

{#key added}
  <LocationForm title="Add a location" {groups} save={add} outcome={addOutcome} />
{/key}

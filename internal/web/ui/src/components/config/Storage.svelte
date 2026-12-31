<script lang="ts">
  import { onMount } from 'svelte';
  import type { ScanGroup, StorageLocation } from '../../api/types';
  import type { LocationConfig } from '../../lib/locations';
  import ProblemText from '../ProblemText.svelte';
  import { del, get, put } from '../../lib/http';
  import LocationForm from './LocationForm.svelte';

  let locations = $state<StorageLocation[]>([]);
  let groups = $state<ScanGroup[]>([]);
  let error = $state<unknown>(null);
  // Counts the locations added, so that the form of the next one starts empty.
  let added = $state(0);

  const settings = (l: StorageLocation) => l.config as unknown as LocationConfig;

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

  async function save(name: string, config: LocationConfig, isNew = false) {
    error = null;
    try {
      // A name already in use would be a change of that location.
      if (isNew && locations.some((l) => l.name === name)) throw new Error(`There is already a location named ${name}.`);
      await put(`/ui/api/admin/storage/${encodeURIComponent(name)}`, { config });
      await load();
      if (isNew) added++;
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

{#each locations as l (`${l.name} ${JSON.stringify(l.config)}`)}
  <LocationForm title={l.name} config={settings(l)} {groups} save={(_, c) => save(l.name, c)}>
    <button type="button" class="danger" onclick={() => remove(l.name)}>Remove</button>
  </LocationForm>
{:else}
  <p class="muted">No location is set up.</p>
{/each}

{#key added}
  <LocationForm title="Add a location" {groups} save={(name, c) => save(name, c, true)} />
{/key}

<script lang="ts">
  import { onMount } from 'svelte';
  import type { OfferedLocation } from '../api/types';
  import GroupLocation from '../components/GroupLocation.svelte';
  import ProblemText from '../components/ProblemText.svelte';
  import { get, put } from '../lib/http';
  import type { LocationConfig, Outcome } from '../lib/locations';
  import { session } from '../lib/session.svelte';

  let offered = $state<OfferedLocation[]>([]);
  let loaded = $state(false);
  let error = $state<unknown>(null);
  // What became of the last save of each location, by name. It is kept here, as a form is made again once it is saved.
  let outcomes = $state<Record<string, Outcome>>({});

  // The groups the user administers, by id.
  const administered = $derived(
    new Map((session.me?.groups ?? []).filter((g) => g.permission === 'admin').map((g) => [g.groupId, g.group])),
  );
  const locations = $derived(
    offered.flatMap((l) => {
      const config = l.config as unknown as LocationConfig | undefined;
      const group = config?.group ? administered.get(config.group) : undefined;
      return config && group ? [{ name: l.name, group, config }] : [];
    }),
  );

  async function load() {
    offered = await get<OfferedLocation[]>('/ui/api/storage');
  }
  onMount(async () => {
    try {
      await load();
    } catch (e) {
      error = e;
    } finally {
      loaded = true;
    }
  });

  async function save(name: string, config: LocationConfig) {
    delete outcomes[name];
    try {
      await put(`/ui/api/storage/${encodeURIComponent(name)}`, { config });
      await load();
      outcomes[name] = { done: 'Saved' };
    } catch (e) {
      outcomes[name] = { error: e };
    }
  }
</script>

<p class="eyebrow">Your groups</p>
<h1>Storage</h1>
<ProblemText {error} />
{#each locations as l (`${l.name} ${JSON.stringify(l.config)}`)}
  <GroupLocation name={l.name} group={l.group} config={l.config} save={(c) => save(l.name, c)} outcome={outcomes[l.name]} />
{:else}
  {#if loaded && !error}<p class="muted">Your groups have no location.</p>{/if}
{/each}

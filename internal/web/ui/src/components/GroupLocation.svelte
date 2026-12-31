<script lang="ts">
  import { untrack } from 'svelte';
  import { destinations, key, place, results, type LocationConfig, type Outcome, type Result, type Setting } from '../lib/locations';
  import SaveOutcome from './SaveOutcome.svelte';

  // One location of a group, as its administrator may change it: what happens to each result, and nothing else.
  let { name, group, config, save, outcome }: {
    outcome?: Outcome;
    name: string;
    group: string;
    config: LocationConfig;
    save: (config: LocationConfig) => void;
  } = $props();

  const uid = $props.id();
  // The form starts from the settings it was made with: the page makes it again when they change.
  const was = untrack(() => config);
  const kept = destinations(was);
  // A choice is "keep", "delete", or a destination by its place in kept.
  const choiceOf = (s: Setting) => (s && typeof s === 'object' ? String(kept.findIndex((d) => key(d) === key(s))) : (s ?? ''));
  let chosen = $state<Record<Result, string>>({
    clean: choiceOf(was.clean),
    pua: choiceOf(was.pua),
    infected: choiceOf(was.infected),
    unsure: choiceOf(was.unsure),
  });
  const setting = (c: string): Setting => (c === 'keep' || c === 'delete' ? c : (kept[Number(c)] ?? null));
  // The destinations that no result would use once saved.
  const dropped = $derived(kept.filter((_, i) => !results.some(([r]) => chosen[r] === String(i))));

  function submit(e: SubmitEvent) {
    e.preventDefault();
    save({ ...was, clean: setting(chosen.clean), pua: setting(chosen.pua), infected: setting(chosen.infected), unsure: setting(chosen.unsure) });
  }
</script>

<form class="panel stack" onsubmit={submit} aria-labelledby="{uid}-title">
  <h2 id="{uid}-title" class="mono">{name}</h2>
  <p class="muted">{group} · {was.flow === 'tag' ? `files are tagged in ${was.store?.url ?? ''}` : 'files are moved'}</p>
  {#each results as [r, label] (r)}
    <label>
      {label}
      <select bind:value={chosen[r]} required>
        {#if was.flow === 'tag'}
          <option value="keep">Kept</option>
          {#if r !== 'clean'}<option value="delete">Deleted</option>{/if}
        {:else}
          {#each kept as d, i (i)}<option value={String(i)}>{place(d, kept)}</option>{/each}
          {#if r !== 'clean'}<option value="delete">Delete</option>{/if}
        {/if}
      </select>
    </label>
  {/each}
  {#each dropped as d (key(d))}
    <p class="notice" role="status">
      {place(d, kept)} would no longer be used by any result. Once saved, only an administrator can add it back.
    </p>
  {/each}
  <div><button class="primary">Save</button></div>
  <SaveOutcome {outcome} />
</form>

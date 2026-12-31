<script lang="ts">
  import type { Snippet } from 'svelte';
  import { untrack } from 'svelte';
  import type { ScanGroup } from '../../api/types';
  import { results, type Flow, type LocationConfig, type Outcome, type Result, type Setting } from '../../lib/locations';
  import SaveOutcome from '../SaveOutcome.svelte';

  // The administrator's form of one location: a new one, with its name, or one that exists. save is given the whole
  // settings, as PUT takes them.
  interface Props {
    config?: LocationConfig;
    groups: ScanGroup[];
    save: (name: string, config: LocationConfig) => void;
    /** Buttons beside Save. */
    children?: Snippet;
    title: string;
    outcome?: Outcome;
  }
  let { config, groups, save, children, title, outcome }: Props = $props();

  const uid = $props.id();
  type Kind = 'keep' | 'delete' | 's3' | 'volume';
  interface Row {
    kind: Kind;
    url: string;
    credentials: string;
    path: string;
  }

  function row(s: Setting | undefined, fallback: Kind): Row {
    const empty = { url: '', credentials: '', path: '' };
    if (s === 'keep' || s === 'delete') return { ...empty, kind: s };
    if (s) return { ...empty, ...s, kind: s.path ? 'volume' : 's3' };
    return { ...empty, kind: fallback };
  }

  // The form starts from the settings it was made with: the list makes it again when they change.
  const was = untrack(() => config);
  let name = $state('');
  let ownerIs = $state<'group' | 'user'>(was?.user ? 'user' : 'group');
  let group = $state(was?.group ?? '');
  let user = $state(was?.user ?? '');
  let flow = $state<Flow>(was?.flow ?? 'move');
  let store = $state({ url: was?.store?.url ?? '', credentials: was?.store?.credentials ?? '' });
  let rows = $state<Record<Result, Row>>({
    clean: row(was?.clean, 's3'),
    pua: row(was?.pua, 's3'),
    infected: row(was?.infected, was ? 's3' : 'delete'),
    unsure: row(was?.unsure, 's3'),
  });

  // What a result's choice is under the flow chosen: a tag location only keeps or deletes, and a move location never
  // keeps. Clean is never deleted.
  function kind(r: Result): Kind {
    const k = rows[r].kind;
    if (flow === 'tag') return r !== 'clean' && k === 'delete' ? 'delete' : 'keep';
    if (k === 'keep' || (r === 'clean' && k === 'delete')) return 's3';
    return k;
  }

  function setting(r: Result): Setting {
    const { url, credentials, path } = rows[r];
    const k = kind(r);
    if (k === 'keep' || k === 'delete') return k;
    return k === 'volume' ? { path } : { url, credentials };
  }

  function submit(e: SubmitEvent) {
    e.preventDefault();
    save(name, {
      ...(ownerIs === 'group' ? { group } : { user }),
      flow,
      ...(flow === 'tag' ? { store: { ...store } } : {}),
      clean: setting('clean'),
      pua: setting('pua'),
      infected: setting('infected'),
      unsure: setting('unsure'),
    });
  }
</script>

<form class="panel stack" onsubmit={submit} aria-labelledby="{uid}-title">
  <h2 id="{uid}-title" class={{ mono: config }}>{title}</h2>
  {#if !config}<label>Name <input bind:value={name} required autocomplete="off" /></label>{/if}
  <fieldset>
    <legend>Owner</legend>
    <div class="row">
      <label class="check"><input type="radio" name="{uid}-owner" value="group" bind:group={ownerIs} /> A group</label>
      <label class="check"><input type="radio" name="{uid}-owner" value="user" bind:group={ownerIs} /> A user</label>
    </div>
    {#if ownerIs === 'group'}
      <label>
        Group
        <select bind:value={group} required>
          <option value="" disabled>Choose a group</option>
          {#each groups.filter((g) => !g.retired || g.id === group) as g (g.id)}<option value={g.id}>{g.name}</option>{/each}
        </select>
      </label>
    {:else}
      <label>Username <input bind:value={user} required autocomplete="off" /></label>
    {/if}
  </fieldset>
  <fieldset>
    <legend>Flow</legend>
    <div class="row">
      <label class="check"><input type="radio" name="{uid}-flow" value="tag" bind:group={flow} /> Tag in place</label>
      <label class="check"><input type="radio" name="{uid}-flow" value="move" bind:group={flow} /> Move</label>
    </div>
    {#if flow === 'tag'}
      <p class="muted">The file stays where it is uploaded to, and is tagged with its result.</p>
      <div class="pair">
        <label>URL <input bind:value={store.url} required /></label>
        <label>Credentials file <input bind:value={store.credentials} required /></label>
      </div>
    {:else}
      <p class="muted">The file is copied to the destination for its result.</p>
    {/if}
  </fieldset>
  <fieldset>
    <legend>What happens to each result</legend>
    {#each results as [r, label] (r)}
      <div class="result" role="group" aria-label={label}>
        <strong>{label}</strong>
        <label>
          {flow === 'tag' ? 'The file is' : 'Goes to'}
          <select bind:value={() => kind(r), (v) => (rows[r].kind = v)}>
            {#if flow === 'tag'}
              <option value="keep">Kept</option>
              {#if r !== 'clean'}<option value="delete">Deleted</option>{/if}
            {:else}
              <option value="s3">S3 bucket</option>
              <option value="volume">Volume</option>
              {#if r !== 'clean'}<option value="delete">Delete</option>{/if}
            {/if}
          </select>
        </label>
        {#if kind(r) === 's3'}
          <label>URL <input bind:value={rows[r].url} required /></label>
          <label>Credentials file <input bind:value={rows[r].credentials} required /></label>
        {:else if kind(r) === 'volume'}
          <label>Path <input bind:value={rows[r].path} required /></label>
        {/if}
      </div>
    {/each}
  </fieldset>
  <div class="row">
    <button class="primary">{config ? 'Save' : 'Add location'}</button>
    {@render children?.()}
  </div>
  <SaveOutcome {outcome} />
</form>

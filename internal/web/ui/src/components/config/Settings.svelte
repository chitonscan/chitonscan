<script lang="ts">
  import { onMount } from 'svelte';
  import type { Setting } from '../../api/types';
  import ProblemText from '../ProblemText.svelte';
  import { get, patch } from '../../lib/http';

  let settings = $state<Setting[]>([]);
  let text = $state<Record<string, string>>({});
  let error = $state<unknown>(null);
  let saved = $state('');

  const show = (v: unknown) => (typeof v === 'string' ? v : JSON.stringify(v));

  async function load() {
    settings = await get<Setting[]>('/ui/api/admin/settings');
    text = Object.fromEntries(settings.map((s) => [s.key, show(s.value)]));
  }
  onMount(async () => {
    try {
      await load();
    } catch (e) {
      error = e;
    }
  });

  /** The value a text means for a setting: the kind of what it holds now decides, the server checks the rest. */
  function typed(s: Setting, t: string): unknown {
    const kind = typeof (s.default ?? s.value);
    if (kind === 'number') return Number(t);
    if (kind === 'boolean') return t === 'true' ? true : t === 'false' ? false : t;
    if (kind === 'string') return t;
    try {
      return JSON.parse(t);
    } catch {
      return t;
    }
  }

  const changed = $derived(settings.filter((s) => text[s.key] !== show(s.value)));

  async function save(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    saved = '';
    try {
      await patch('/ui/api/admin/settings', Object.fromEntries(changed.map((s) => [s.key, typed(s, text[s.key] ?? '')])));
      await load();
      saved = 'Saved.';
    } catch (err) {
      error = err;
    }
  }

  async function reset(s: Setting) {
    error = null;
    saved = '';
    try {
      await patch('/ui/api/admin/settings', { [s.key]: null });
      await load();
      saved = 'Put back to its default.';
    } catch (err) {
      error = err;
    }
  }
</script>

<form class="stack" onsubmit={save}>
  <ProblemText {error} />
  {#if saved}<div class="notice" role="status">{saved}</div>{/if}
  <div class="scroll">
    <table>
      <thead><tr><th>Setting</th><th>Value</th><th>Default</th><th></th></tr></thead>
      <tbody>
        {#each settings as s (s.key)}
          <tr>
            <td class="mono"><label for="set-{s.key}">{s.key}</label></td>
            <td><input id="set-{s.key}" bind:value={text[s.key]} /></td>
            <td class="mono muted">{show(s.default)}</td>
            <td>{#if s.set}<button type="button" onclick={() => reset(s)} aria-label="Put {s.key} back to its default">Use default</button>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  <div><button class="primary" disabled={changed.length === 0}>Save {changed.length || ''} change{changed.length === 1 ? '' : 's'}</button></div>
</form>

<script lang="ts">
  import type { Membership, OfferedLocation } from '../api/types';
  import ProblemText from './ProblemText.svelte';
  import { bytes } from '../lib/format';
  import { upload } from '../lib/upload';

  interface Props {
    /** The locations offered to the user; none greys the file control out, with the reason. */
    targets: OfferedLocation[];
    groups: Membership[];
    defaultGroupId?: string | null;
    uploaded: (scanId: string) => void;
  }
  let { targets, groups, defaultGroupId = null, uploaded }: Props = $props();

  let target = $state('');
  let chosen = $state<string | null>(null);
  const group = $derived(chosen ?? defaultGroupId ?? '');
  let password = $state('');
  let file = $state<File | null>(null);
  let sent = $state(0);
  let total = $state(0);
  let busy = $state(false);
  let error = $state<unknown>(null);
  let over = $state(false);
  let input: HTMLInputElement | undefined = $state();
  const ready = $derived(target !== '');
  const where = $derived(targets.find((t) => t.name === target));

  // A file dropped on the zone becomes the file of the same input, as if it had been chosen there.
  function drop(e: DragEvent) {
    e.preventDefault();
    over = false;
    const files = e.dataTransfer?.files;
    if (!ready || !files?.length || !input) return;
    input.files = files;
    file = files[0] ?? null;
  }

  function dragging(e: DragEvent, on: boolean) {
    e.preventDefault();
    over = on && ready;
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (!file || !ready) return;
    busy = true;
    error = null;
    sent = 0;
    // The password goes before the file, as the API reads the form in order.
    const form = new FormData();
    if (password) form.append('archivePassword', password);
    form.append('file', file);
    const query = new URLSearchParams({ async: 'true', storage: target, name: file.name });
    if (group) query.set('group', group);
    try {
      const r = await upload<{ scanId: string }>(`/v1/scans?${query}`, form, (s, t) => {
        sent = s;
        total = t;
      });
      password = '';
      uploaded(r.scanId);
    } catch (err) {
      error = err;
    } finally {
      busy = false;
    }
  }
</script>

<form class="panel stack upload" onsubmit={submit}>
  {#if targets.length === 0}
    <p class="notice" id="no-targets">
      No destination is offered to you yet, so a file cannot be uploaded. Ask your administrator to set one up for your
      group.
    </p>
  {/if}
  <label>
    Send the file to
    <select bind:value={target} disabled={targets.length === 0} required>
      <option value="">Choose a destination</option>
      {#each targets as t (t.name)}<option value={t.name}>{t.name}</option>{/each}
    </select>
  </label>
  {#if where}
    <div class="muted" id="where">
      <p>What happens to the file at {where.name}, by its result:</p>
      <dl class="becomes">
        {#each [['Clean', where.clean], ['PUA', where.pua], ['Infected', where.infected], ['Unsure (flagged with a caution, rejected or failed)', where.unsure]] as [result, to] (result)}
          <dt>{result}</dt>
          <dd>{to === 'delete' ? 'deleted' : 'kept'}</dd>
        {/each}
      </dl>
    </div>
  {/if}
  <label>
    Group
    <select bind:value={() => group, (v) => (chosen = v)}>
      <option value="">No group</option>
      {#each groups as g (g.groupId)}<option value={g.groupId}>{g.group}</option>{/each}
    </select>
  </label>
  <div class="field">
    <label for="upload-file">File</label>
    <div
      class="drop"
      class:over
      class:disabled={!ready}
      role="presentation"
      ondragover={(e) => dragging(e, true)}
      ondragleave={(e) => dragging(e, false)}
      ondrop={drop}
    >
      <input
        id="upload-file"
        type="file"
        name="file"
        bind:this={input}
        disabled={!ready}
        aria-describedby={targets.length === 0 ? 'no-targets' : 'drop-hint'}
        onchange={(e) => (file = e.currentTarget.files?.[0] ?? null)}
      />
      <svg aria-hidden="true" viewBox="0 0 20 20" width="28" height="28" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13V4M6 8l4-4 4 4M4 16h12" /></svg>
      {#if file}
        <span class="chosen">{file.name}</span>
        <span id="drop-hint">{bytes(file.size)}. Drop or choose another to replace it.</span>
      {:else}
        <strong>Drop a file here</strong>
        <span id="drop-hint">or choose one from your computer</span>
      {/if}
    </div>
  </div>
  <label>
    Archive password, if you know it
    <input type="password" name="archivePassword" autocomplete="off" maxlength="1024" disabled={!ready} bind:value={password} />
  </label>
  {#if busy}
    <div class="busy">
      <progress class="wide" max={total || 1} value={sent} aria-label="Upload"></progress>
      <span class="muted">{bytes(sent)} of {bytes(total)}</span>
    </div>
  {/if}
  <ProblemText {error} />
  <div><button class="primary" disabled={!ready || !file || busy}>Upload and scan</button></div>
</form>

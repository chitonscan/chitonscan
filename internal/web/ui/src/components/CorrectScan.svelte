<script lang="ts">
  import type { FileAction, ScanDetail } from '../api/types';
  import { words } from '../lib/format';
  import { post, ProblemError } from '../lib/http';
  import ProblemText from './ProblemText.svelte';

  // The Correct and Delete buttons of an administrator's scan page, and their dialogs. Nothing is sent until the dialog's
  // confirm button is pressed. changed is given the scan as the answer has it, or null when it must be read again.
  let { d, changed }: { d: ScanDetail; changed: (next: ScanDetail | null) => void } = $props();

  type Result = 'clean' | 'pua' | 'infected' | 'unsure';
  const results: [Result, string][] = [['clean', 'Clean'], ['pua', 'PUA'], ['infected', 'Infected'], ['unsure', 'Unsure']];

  const actions = $derived(d.fileActions!);
  const path = $derived(`/ui/api/scans/${encodeURIComponent(d.scan.id)}`);
  let open = $state<'correct' | 'delete' | null>(null);
  let result = $state<Result | ''>('');
  let note = $state('');
  let busy = $state(false);
  let error = $state<unknown>(null);
  const chosen = $derived(results.find(([r]) => r === result)?.[1]);
  const now = $derived.by(() => {
    const was = d.correctedTo ?? d.scan.outcome ?? '';
    return results.find(([r]) => r === was)?.[1] ?? words(was).replace(/^./, (c) => c.toUpperCase());
  });

  function file(a: FileAction): string {
    switch (a.action) {
      case 'retag':
        return 'The file stays where it is and is re-tagged.';
      case 'move':
        return actions.shared
          ? `The file is copied to ${a.to}; the old one is left, because another scan uses it.`
          : `The file is moved to ${a.to}.`;
      case 'delete':
        return deleted();
      case 'keep':
        return 'The file stays where it is.';
      case 'stays':
        return "The file can't be changed and stays as it is.";
      default:
        return 'There is no file to change.';
    }
  }

  function deleted(): string {
    return actions.shared ? 'This scan gives up the file, and another scan still uses it.' : "The file is deleted. This can't be undone.";
  }

  function sentences(r: Result): string[] {
    const out: string[] = [];
    const again = "This isn't remembered: a later scan of the same content is judged again.";
    if (r === 'clean') out.push('Later scans of the same content will accept these findings and cautions. Anything new is still reported.');
    else if (r === 'unsure') out.push(again);
    else out.push(`${again} To block the content, add its SHA-256 to a blocklist.`);
    if (r !== 'clean' && d.released) out.push('An earlier release of this content is removed.');
    if (r === 'clean' && (d.scan.outcome === 'rejected' || d.scan.outcome === 'failed')) {
      out.push("Why it was rejected, or why it failed, isn't remembered.");
    }
    out.push(file(actions[r]));
    return out;
  }

  function show(which: 'correct' | 'delete') {
    result = '';
    note = '';
    error = null;
    open = which;
  }

  // A dialog is modal where the browser has it, so that the page behind cannot be used.
  function modal(el: HTMLDialogElement) {
    if (el.showModal) el.showModal();
    else el.open = true;
  }

  async function send(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = null;
    try {
      const next = await post<ScanDetail>(
        `${path}/${open}`,
        open === 'correct' ? { result, ...(note.trim() ? { note: note.trim() } : {}) } : undefined,
      );
      open = null;
      changed(next);
    } catch (err) {
      error = err;
      // It may have changed meanwhile: read what it is now.
      if (err instanceof ProblemError && (err.code === 'placement_pending' || err.code === 'not_placed')) changed(null);
    } finally {
      busy = false;
    }
  }
</script>

<div class="actions">
  <button onclick={() => show('correct')}>Correct</button>
  {#if actions.delete}<button class="danger" onclick={() => show('delete')}>Delete</button>{/if}
</div>

{#if open}
  <dialog {@attach modal} aria-labelledby="change-title" onclose={() => (open = null)}>
    <form class="stack" onsubmit={send}>
      <div>
        <h2 id="change-title">{open === 'correct' ? 'Correct the result' : 'Delete the file'}</h2>
        <p class="mono faint">{d.scan.fileName || d.scan.id}{#if open === 'correct' && now}{' · '}now {now}{/if}</p>
      </div>
      {#if open === 'correct'}
        <fieldset>
          <legend>Correct to</legend>
          <div class="row">
            {#each results as [value, name] (value)}
              <label class="check"><input type="radio" name="result" {value} bind:group={result} /> {name}</label>
            {/each}
          </div>
        </fieldset>
        {#if result}
          <div class="notice" role="status">
            {#each sentences(result) as s (s)}<p>{s}</p>{/each}
          </div>
        {/if}
        <label>Note (optional)<textarea rows="3" maxlength="1000" bind:value={note}></textarea></label>
      {:else}
        <div class="notice">
          <p>{deleted()}</p>
          <p>The scan and its result stay.</p>
        </div>
      {/if}
      <ProblemText {error} />
      <div class="row">
        {#if open === 'correct'}
          <button class="primary" disabled={busy || !result}>{chosen ? `Correct to ${chosen}` : 'Correct'}</button>
        {:else}
          <button class="danger" disabled={busy}>Delete it</button>
        {/if}
        <button type="button" onclick={() => (open = null)}>Cancel</button>
      </div>
    </form>
  </dialog>
{/if}

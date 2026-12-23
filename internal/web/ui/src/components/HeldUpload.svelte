<script lang="ts">
  import type { Destination, ScanDetail } from '../api/types';
  import ProblemText from './ProblemText.svelte';
  import { words } from '../lib/format';
  import { post, ProblemError } from '../lib/http';

  // administrator: the person looking may be acting on an upload that is not theirs.
  let { scanId, destinations, reason, sent, administrator = false }: {
    administrator?: boolean;
    scanId: string;
    destinations: Destination[];
    reason?: string | null;
    sent: (d: ScanDetail | null) => void;
  } = $props();

  let storage = $state('');
  let name = $state('');
  let busy = $state(false);
  let confirmDiscard = $state(false);
  let error = $state<unknown>(null);
  const landing = $derived(destinations.find((x) => x.storage === storage)?.to);
  const path = $derived(`/ui/api/scans/${encodeURIComponent(scanId)}`);

  async function act(what: 'place' | 'discard') {
    busy = true;
    error = null;
    try {
      const d = await post<ScanDetail>(`${path}/${what}`, what === 'place' ? { storage, ...(name.trim() ? { name: name.trim() } : {}) } : undefined);
      confirmDiscard = false;
      sent(d);
    } catch (e) {
      // Someone else's request, or its expiry, has settled it: the page reads the scan again.
      if (e instanceof ProblemError && e.code === 'not_held') sent(null);
      error = e;
    } finally {
      busy = false;
    }
  }

  function move(e: SubmitEvent) {
    e.preventDefault();
    void act('place');
  }
</script>

<section class="panel clean-panel stack" aria-labelledby="held-title">
  <h2 id="held-title">{administrator ? 'This upload is held' : 'This upload is held for you'}</h2>
  <p>
    It was not delivered{#if reason}{' '}({words(reason)}){/if}. It is kept until {administrator ? 'it is moved or discarded' : 'you move or discard it'},
    or until the storage removes it.
  </p>
  {#if administrator}
    <p class="muted">
      The locations are those offered to whoever submitted it. If that was not you, what you do here is recorded in the audit
      log.
    </p>
  {/if}
  {#if destinations.length === 0}
    <p class="notice">There is no location to move it to, so it can only be discarded.</p>
  {:else}
    <form class="stack" onsubmit={move}>
      <label>
        Move it to
        <select name="storage" bind:value={storage} required>
          <option value="" disabled>Choose a location</option>
          {#each destinations as dest (dest.storage)}
            <option value={dest.storage}>{dest.storage}</option>
          {/each}
        </select>
      </label>
      <label>
        Name (optional)
        <input name="name" type="text" maxlength="1024" bind:value={name} autocomplete="off" />
      </label>
      {#if storage}
        <p role="status" class="notice">
          {#if landing === 'delete'}
            Choosing {storage} discards it: its result is not kept there.
          {:else}
            It will be placed in {landing}{#if landing !== storage}, which is {storage}'s target for this result{/if}.
          {/if}
        </p>
      {/if}
      <div class="row">
        <button class="primary" disabled={busy || !storage}>{landing === 'delete' ? 'Discard it' : 'Move it'}</button>
      </div>
    </form>
  {/if}
  <div class="row">
    {#if confirmDiscard}
      <span>Discard this upload?</span>
      <button class="danger" onclick={() => act('discard')} disabled={busy}>Yes, discard it</button>
      <button onclick={() => (confirmDiscard = false)}>No</button>
    {:else}
      <button onclick={() => (confirmDiscard = true)}>Discard</button>
    {/if}
  </div>
  <ProblemText {error} />
</section>

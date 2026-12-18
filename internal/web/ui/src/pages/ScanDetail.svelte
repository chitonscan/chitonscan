<script lang="ts">
  import { onMount } from 'svelte';
  import type { ScanDetail } from '../api/types';
  import HeldUpload from '../components/HeldUpload.svelte';
  import PasswordPrompt from '../components/PasswordPrompt.svelte';
  import ProblemText from '../components/ProblemText.svelte';
  import ScanProgress from '../components/ScanProgress.svelte';
  import StateBadge from '../components/StateBadge.svelte';
  import { watch } from '../lib/events';
  import { bytes, when, whenExact, words } from '../lib/format';
  import { get, post, ProblemError } from '../lib/http';
  import { every } from '../lib/poll';

  let { id }: { id: string } = $props();

  let d = $state<ScanDetail | null>(null);
  let error = $state<unknown>(null);
  let cancelling = $state(false);
  let cancelRequested = $state(false);
  let confirm = $state(false);
  let cancelError = $state<unknown>(null);
  const scan = $derived(d?.scan);

  async function load() {
    try {
      d = await get<ScanDetail>(`/ui/api/scans/${encodeURIComponent(id)}`);
      error = null;
    } catch (e) {
      error = e;
    }
  }

  onMount(() => {
    void load();
    const stopEvents = watch((e) => (e.scanId === id ? void load() : undefined), () => void load());
    const stopPoll = every(5000, () => (!d || d.scan.state !== 'completed' ? load() : undefined));
    // Events carry no progress: a placement that is under way is read again until it ends.
    const stopPlacing = every(2000, () => (d?.scan.placement === 'pending' ? load() : undefined));
    return () => {
      stopEvents();
      stopPoll();
      stopPlacing();
    };
  });

  // The answer of a move or discard is the scan with its placement pending; null is a scan that must be read again.
  function placed(next: ScanDetail | null) {
    if (next) d = next;
    else void load();
  }

  async function cancel() {
    cancelling = true;
    cancelError = null;
    try {
      await post(`/ui/api/scans/${encodeURIComponent(id)}/cancel`);
      confirm = false;
      cancelRequested = true;
      await load();
    } catch (e) {
      cancelError = e;
      // It may have ended meanwhile: say what it is now.
      if (e instanceof ProblemError && e.code === 'already_completed') await load();
    } finally {
      cancelling = false;
    }
  }
</script>

<p><a href="/">&larr; All scans</a></p>

{#if error && !d}
  <h1>Scan</h1>
  <ProblemText {error} />
{:else if d && scan}
  <h1>{scan.fileName || scan.id}</h1>
  <ProblemText {error} />

  <div class="panel">
    <div class="row">
      <StateBadge scan={scan} />
      <ScanProgress {scan} />
      {#if scan.reason}<span class="muted">{words(scan.reason)}</span>{/if}
    </div>
    {#if d.detail}<p>{d.detail}</p>{/if}
    {#if d.cautionReasons?.length}
      <p>Caution: {d.cautionReasons.map(words).join(', ')}</p>
    {/if}
    {#if d.canCancel}
      <div class="row">
        {#if cancelRequested}
          <span role="status">Cancelling. The scan ends when its running work stops.</span>
        {:else if confirm}
          <span>Cancel this scan?</span>
          <button class="danger" onclick={cancel} disabled={cancelling}>Yes, cancel it</button>
          <button onclick={() => (confirm = false)}>No</button>
        {:else}
          <button onclick={() => (confirm = true)}>Cancel scan</button>
        {/if}
      </div>
      <ProblemText error={cancelError} />
    {/if}
  </div>

  {#if d.canAct && d.destinations}
    <HeldUpload scanId={scan.id} destinations={d.destinations} reason={d.placementReason} sent={placed} />
  {:else if scan.placement === 'pending'}
    <p class="notice" role="status">Placing this upload.</p>
  {/if}

  {#if scan.state === 'awaiting_password' && d.canCancel}
    <PasswordPrompt scanId={scan.id} sent={load} />
  {:else if scan.state === 'awaiting_password'}
    <p class="notice">This scan waits for its archive password, which only the person who submitted it can give.</p>
  {/if}

  <h2>Details</h2>
  <dl class="facts panel">
    <dt>Scan</dt><dd class="mono">{scan.id}</dd>
    <dt>Received</dt><dd title={whenExact(scan.receivedAt)}>{when(scan.receivedAt)}</dd>
    {#if scan.completedAt}<dt>Completed</dt><dd title={whenExact(scan.completedAt)}>{when(scan.completedAt)}</dd>{/if}
    <dt>Submitted by</dt><dd>{scan.submitter} through {words(scan.via)}</dd>
    {#if scan.size != null}<dt>Size</dt><dd>{bytes(scan.size)}</dd>{/if}
    {#if d.sha256}<dt>SHA-256</dt><dd class="mono">{d.sha256}</dd>{/if}
    {#if d.detectedType}<dt>Type</dt><dd>{d.detectedType}</dd>{/if}
    {#if d.mode}<dt>Mode</dt><dd>{words(d.mode)}</dd>{/if}
    {#if d.coverage}<dt>Coverage</dt><dd>{words(d.coverage)}</dd>{/if}
    {#if d.signatureVersion}<dt>Signatures</dt><dd>{d.signatureVersion}</dd>{/if}
    <dt>Placement</dt>
    <dd>
      {words(scan.placement)}{#if d.placedTo}: {d.placedTo}{/if}{#if d.placementReason} ({words(d.placementReason)}){/if}
      {#if d.heldUntil}<div class="muted">Held until {when(d.heldUntil)}</div>{/if}
    </dd>
  </dl>

  <h2>Findings</h2>
  {#if d.findings.length === 0}
    <p class="muted">None.</p>
  {:else}
    <div class="scroll">
      <table>
        <thead><tr><th>Signature</th><th>Kind</th><th>Severity</th><th>Where</th></tr></thead>
        <tbody>
          {#each d.findings as f, i (i)}
            <tr>
              <td class="mono">{f.signature}</td>
              <td>{words(f.kind)}</td>
              <td>{words(f.severity)}</td>
              <td class="mono">{f.location.join(' › ')}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  <h2>Timeline</h2>
  <div class="scroll">
    <table>
      <thead><tr><th>When</th><th>Event</th><th>Detail</th></tr></thead>
      <tbody>
        {#each d.timeline as t, i (i)}
          <tr>
            <td title={whenExact(t.at)}>{when(t.at)}</td>
            <td>{words(t.event)}</td>
            <td class="mono">{t.detail ? JSON.stringify(t.detail) : ''}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{:else}
  <p class="muted">Loading</p>
{/if}

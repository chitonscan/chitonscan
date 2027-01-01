<script lang="ts">
  import { onMount } from 'svelte';
  import type { ScanDetail } from '../api/types';
  import Cautions from '../components/Cautions.svelte';
  import CorrectScan from '../components/CorrectScan.svelte';
  import HeldUpload from '../components/HeldUpload.svelte';
  import PasswordPrompt from '../components/PasswordPrompt.svelte';
  import ProblemText from '../components/ProblemText.svelte';
  import ScanProgress from '../components/ScanProgress.svelte';
  import StateBadge from '../components/StateBadge.svelte';
  import { watch } from '../lib/events';
  import { bytes, clock, metadataRows, when, whenExact, words } from '../lib/format';
  import { get, post, ProblemError } from '../lib/http';
  import { every } from '../lib/poll';
  import { session } from '../lib/session.svelte';

  let { id }: { id: string } = $props();

  const resultNames: Record<string, string> = { clean: 'Clean', pua: 'PUA', infected: 'Infected', unsure: 'Unsure' };

  // The result a scan had before any correction, as its notice names it.
  const outcomeNames: Record<string, string> = { ...resultNames, rejected: 'Rejected', failed: 'Failed' };
  const original = (s: ScanDetail['scan']) =>
    (outcomeNames[s.outcome ?? ''] ?? words(s.outcome)) + (s.caution ? ' with a caution' : '');

  let d = $state<ScanDetail | null>(null);
  let error = $state<unknown>(null);
  let cancelling = $state(false);
  let cancelRequested = $state(false);
  let confirm = $state(false);
  let cancelError = $state<unknown>(null);
  const scan = $derived(d?.scan);
  const label = $derived(
    scan ? (scan.correctedTo ?? (scan.state === 'completed' ? (scan.outcome ?? 'completed') : scan.state)) : '',
  );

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

<a class="back" href="/">
  <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 15l-5-5 5-5" /></svg>
  All scans
</a>

{#if error && !d}
  <h1>Scan</h1>
  <ProblemText {error} />
{:else if d && scan}
  <ProblemText {error} />

  <div class="result-banner {label}">
    <div>
      <p class="mono faint">{scan.id}</p>
      <h1>{scan.fileName || scan.id}</h1>
      <div class="row center">
        <ScanProgress {scan} />
        {#if scan.reason}<span class="muted">{words(scan.reason)}</span>{/if}
      </div>
      {#if d.detail}<p>{d.detail}</p>{/if}
      {#if d.canCancel}
        <div class="actions">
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
      {#if d.fileActions && session.me?.isAdmin}
        <CorrectScan {d} changed={placed} />
      {/if}
    </div>
    <StateBadge scan={scan} large />
  </div>

  {#if d.correction}
    <div class="notice correction">
      {#if d.correctedTo}
        <p>{original(scan)}, corrected to {resultNames[d.correctedTo] ?? d.correctedTo} by {d.correction.by} on {when(d.correction.at)}.</p>
      {:else}
        <p>Corrected findings and cautions below were accepted by {d.correction.by} on {when(d.correction.at)}.</p>
      {/if}
      {#if d.correction.note}<p>{d.correction.note}</p>{/if}
    </div>
  {/if}

  {#if d.canAct && d.destinations}
    <HeldUpload scanId={scan.id} destinations={d.destinations} reason={d.placementReason} sent={placed}
      administrator={session.me?.isAdmin} />
  {:else if scan.placement === 'pending'}
    <p class="notice" role="status">Placing this upload.</p>
  {/if}

  {#if d.canSupplyPassword}
    <PasswordPrompt scanId={scan.id} sent={load} />
  {:else if scan.state === 'awaiting_password'}
    <p class="notice">This scan waits for its archive password, which only the person who submitted it can give.</p>
  {/if}

  <div class="detail-cols">
    <section class="panel side">
      <h2>Details</h2>
      <dl class="facts">
        {#if metadataRows(scan.metadata).length}
          <dt>Belongs to</dt>
          <dd>
            <ul class="belongs-to mono">
              {#each metadataRows(scan.metadata) as [k, v] (k)}<li>{k}: {v}</li>{/each}
            </ul>
          </dd>
        {/if}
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
          {words(scan.placement)}{#if d.placedTo}: {d.placedTo}{/if}{#if d.placementReason && d.placementReason !== 'shared'}{' '}({words(d.placementReason)}){/if}
          {#if d.placementReason === 'shared'}<div class="muted">The file was kept, because another scan was using it.</div>{/if}
          {#if d.heldUntil}<div class="muted">Held until {when(d.heldUntil)}</div>{/if}
        </dd>
      </dl>
    </section>

    <div class="main">
      {#if d.cautionReasons?.length || d.cautions?.items.some((c) => c.corrected)}
        <Cautions reasons={d.cautionReasons ?? []} cautions={d.cautions} />
      {/if}

      <section class="panel">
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
                    <td class="mono finding-sig">{f.signature}{#if f.corrected}{' '}<span class="tag">Corrected</span>{/if}</td>
                    <td>{words(f.kind)}</td>
                    <td>{words(f.severity)}</td>
                    <td class="mono">{f.location.join(' › ')}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </section>

      <section class="panel">
        <h2>Timeline</h2>
        <ol class="timeline">
          {#each d.timeline as t, i (i)}
            <li>
              <time datetime={t.at} title={whenExact(t.at)}>{clock(t.at)}</time>
              <span class="track"><span class="dot {t.event === scan.outcome ? t.event : ''}"></span><span class="line"></span></span>
              <div class="what">
                <strong>{words(t.event)}</strong>
                {#if t.detail}<span class="mono">{JSON.stringify(t.detail)}</span>{/if}
              </div>
            </li>
          {/each}
        </ol>
      </section>
    </div>
  </div>
{:else}
  <p class="muted">Loading</p>
{/if}

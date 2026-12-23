<script lang="ts">
  import { onMount } from 'svelte';
  import type { OpsQueue, OpsWorkers, SignatureVersion } from '../api/types';
  import ProblemText from '../components/ProblemText.svelte';
  import { when, whenExact } from '../lib/format';
  import { get } from '../lib/http';
  import { every } from '../lib/poll';

  let queue = $state<OpsQueue | null>(null);
  let workers = $state<OpsWorkers | null>(null);
  let signatures = $state<SignatureVersion[]>([]);
  let error = $state<unknown>(null);

  async function load() {
    try {
      [queue, workers, signatures] = await Promise.all([
        get<OpsQueue>('/ui/api/ops/queue'),
        get<OpsWorkers>('/ui/api/ops/workers'),
        get<SignatureVersion[]>('/ui/api/ops/signatures'),
      ]);
      error = null;
    } catch (e) {
      error = e;
    }
  }

  onMount(() => {
    void load();
    return every(10_000, load);
  });

  const number = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
  const figures = $derived.by(() => {
    const st = queue?.ingress.status ?? {};
    const rate = number(st.requestsPerSecond);
    const demand = number(st.demand);
    const sum = (key: 'pending' | 'active') => queue?.queues.reduce((n, q) => n + q[key], 0) ?? 0;
    const oldest = queue?.queues.reduce((n, q) => Math.max(n, q.latencySeconds), 0) ?? 0;
    return [
      { label: 'Waiting', value: String(sum('pending')) },
      { label: 'Running', value: String(sum('active')) },
      { label: 'Oldest wait', value: `${oldest.toFixed(1)} s` },
      { label: 'Workers wanted', value: demand === null ? 'unknown' : String(demand) },
      { label: 'Requests per second', value: rate === null ? 'unknown' : rate.toLocaleString(undefined, { maximumFractionDigits: 1 }) },
    ];
  });

  const sampled = (s: { configured: boolean; reachable?: boolean; error?: string }) =>
    !s.configured ? 'not configured' : s.reachable ? 'reachable' : `not reachable${s.error ? `: ${s.error}` : ''}`;
</script>

<div class="page-head">
  <div>
    <p class="eyebrow">Administrators</p>
    <h1>Operations</h1>
  </div>
  {#if queue}<p class="sampled">Ingress: {sampled(queue.ingress)}</p>{/if}
</div>
<ProblemText {error} />

{#if queue}
  <h2>Ingress</h2>
  {#if queue.queues.length || queue.ingress.status}
    <dl class="figures">
      {#each figures as f (f.label)}
        <div class="figure"><dt>{f.label}</dt><dd>{f.value}</dd></div>
      {/each}
    </dl>
  {/if}
  {#if queue.ingress.status}
    <details class="raw">
      <summary>Ingress status as received</summary>
      <pre class="mono">{JSON.stringify(queue.ingress.status, null, 2)}</pre>
    </details>
  {/if}

  <h2>Queues</h2>
  <div class="scroll">
    <table>
      <thead>
        <tr>
          <th>Queue</th><th class="num">Pending</th><th class="num">Active</th><th class="num">Scheduled</th><th class="num">Retry</th><th class="num">Archived</th><th class="num">Latency</th>
        </tr>
      </thead>
      <tbody>
        {#each queue.queues as q (q.queue)}
          <tr>
            <td class="mono">{q.queue}</td><td class="num">{q.pending}</td><td class="num">{q.active}</td><td class="num">{q.scheduled}</td>
            <td class="num" class:warn={q.retry > 0}>{q.retry}</td><td class="num">{q.archived}</td>
            <td class="num">{q.latencySeconds.toFixed(1)} s</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

{#if workers}
  <h2>Workers</h2>
  {#if workers.workers.length === 0}
    <p class="muted">No worker is reporting.</p>
  {:else}
    <div class="scroll">
      <table>
        <thead>
          <tr><th>Pod</th><th>Busy</th><th>Signatures</th><th>Profile</th><th>Loaded</th><th>Seen</th></tr>
        </thead>
        <tbody>
          {#each workers.workers as w (w.pod)}
            <tr>
              <td class="mono">{w.pod}</td><td>
                <span class="busy"><progress max={w.slots || 1} value={w.busy} aria-label="Busy slots"></progress>{w.busy} / {w.slots}</span>
              </td><td>{w.signatureVersion}</td><td>{w.profile}</td>
              <td title={whenExact(w.loadedAt)}>{when(w.loadedAt)}</td><td title={whenExact(w.seen)}>{when(w.seen)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  <p class="sampled">One worker's status: {sampled(workers.sample)}</p>
  {#if workers.sample.status}
    <details class="raw">
      <summary>Worker status as received</summary>
      <pre class="mono">{JSON.stringify(workers.sample.status, null, 2)}</pre>
    </details>
  {/if}
{/if}

{#if signatures.length}
  <h2>Signatures in use</h2>
  <div class="scroll clean-panel">
    <table>
      <thead><tr><th>Version</th><th>Pods</th><th>Oldest loaded</th></tr></thead>
      <tbody>
        {#each signatures as s (s.version)}
          <tr><td>{s.version}</td><td>{s.pods}</td><td title={whenExact(s.oldestLoadedAt)}>{when(s.oldestLoadedAt)}</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

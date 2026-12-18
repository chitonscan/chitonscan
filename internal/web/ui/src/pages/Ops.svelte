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

  const sampled = (s: { configured: boolean; reachable?: boolean; error?: string }) =>
    !s.configured ? 'not configured' : s.reachable ? 'reachable' : `not reachable${s.error ? `: ${s.error}` : ''}`;
</script>

<h1>Operations</h1>
<ProblemText {error} />

{#if queue}
  <h2>Queues</h2>
  <div class="scroll">
    <table>
      <thead>
        <tr><th>Queue</th><th>Pending</th><th>Active</th><th>Scheduled</th><th>Retry</th><th>Archived</th><th>Latency</th></tr>
      </thead>
      <tbody>
        {#each queue.queues as q (q.queue)}
          <tr>
            <td>{q.queue}</td><td>{q.pending}</td><td>{q.active}</td><td>{q.scheduled}</td><td>{q.retry}</td><td>{q.archived}</td>
            <td>{q.latencySeconds.toFixed(1)} s</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  <h2>Ingress</h2>
  <p>{sampled(queue.ingress)}</p>
  {#if queue.ingress.status}<pre class="panel mono">{JSON.stringify(queue.ingress.status, null, 2)}</pre>{/if}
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
              <td class="mono">{w.pod}</td><td>{w.busy} / {w.slots}</td><td>{w.signatureVersion}</td><td>{w.profile}</td>
              <td title={whenExact(w.loadedAt)}>{when(w.loadedAt)}</td><td title={whenExact(w.seen)}>{when(w.seen)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  <p>One worker's status: {sampled(workers.sample)}</p>
  {#if workers.sample.status}<pre class="panel mono">{JSON.stringify(workers.sample.status, null, 2)}</pre>{/if}
{/if}

{#if signatures.length}
  <h2>Signatures in use</h2>
  <div class="scroll">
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

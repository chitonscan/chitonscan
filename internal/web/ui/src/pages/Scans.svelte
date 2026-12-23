<script lang="ts">
  import { onMount } from 'svelte';
  import type { Scan, ScanGroup, ScanList } from '../api/types';
  import ProblemText from '../components/ProblemText.svelte';
  import ScanProgress from '../components/ScanProgress.svelte';
  import StateBadge from '../components/StateBadge.svelte';
  import { watch } from '../lib/events';
  import { belongsTo, bytes, when, whenExact, words } from '../lib/format';
  import { get } from '../lib/http';
  import { every } from '../lib/poll';
  import { session } from '../lib/session.svelte';

  const pageSize = 50;
  const refreshEvery = 5000;

  let items = $state<Scan[]>([]);
  let next = $state<string | undefined>();
  let group = $state('');
  let outcome = $state('');
  let search = $state('');
  // What the rows shown were asked for: the form's fields as they were when Show was pressed. Reading the rows again, and
  // older ones, asks for these, so that text typed since is not mixed in.
  let shown = { group: '', outcome: '', q: '' };
  let error = $state<unknown>(null);
  let loaded = $state(false);
  // An administrator sees every scan, so their names and filter are of every group, not only those they belong to.
  const admin = $derived(session.me?.isAdmin ?? false);
  let everyGroup = $state<ScanGroup[]>([]);
  const groups = $derived(
    admin
      ? everyGroup.map((g) => ({ id: g.id, name: g.retired ? `${g.name} (retired)` : g.name }))
      : (session.me?.groups ?? []).map((g) => ({ id: g.groupId, name: g.group })),
  );
  const groupName = (id: string | null | undefined) => groups.find((g) => g.id === id)?.name ?? '';
  const unfinished = $derived(items.some((s) => s.state !== 'completed'));

  // Counts the times Show was pressed. An answer to a request sent before the last press is of rows that are not the ones
  // asked for now, and is dropped.
  let epoch = 0;
  let loadingMore = $state(false);

  async function load(more = false) {
    if (more && loadingMore) return;
    if (!more) {
      epoch++;
      loadingMore = false;
      shown = { group, outcome, q: search.trim() };
    }
    const mine = epoch;
    loadingMore = more;
    try {
      const page = await get<ScanList>('/ui/api/scans', { ...shown, limit: pageSize, before: more ? next : undefined });
      if (mine !== epoch) return;
      items = more ? [...items, ...page.items] : page.items;
      next = page.next;
      error = null;
    } catch (e) {
      if (mine === epoch) error = e;
    } finally {
      if (mine === epoch) {
        loaded = true;
        loadingMore = false;
      }
    }
  }

  // Read again what is shown, as one request for the rows already loaded (up to the most a request gives), and keep the
  // older rows after them.
  async function reread() {
    const mine = epoch;
    try {
      const page = await get<ScanList>('/ui/api/scans', { ...shown, limit: Math.min(Math.max(items.length, pageSize), 200) });
      if (mine !== epoch) return;
      const fresh = new Set(page.items.map((s) => s.id));
      const last = page.items.at(-1);
      const older = page.next === undefined || !last ? [] : items.filter((s) => !fresh.has(s.id) && Date.parse(s.receivedAt) < Date.parse(last.receivedAt));
      items = [...page.items, ...older];
      if (older.length === 0) next = page.next;
      error = null;
    } catch (e) {
      if (mine === epoch) error = e;
    }
  }

  // Events that keep coming, as every scan's do to an administrator, must not put the read off for ever: the first
  // sets the time, and the others that arrive before it are covered by that read.
  let timer: ReturnType<typeof setTimeout> | undefined;
  function soon() {
    timer ??= setTimeout(() => {
      timer = undefined;
      void reread();
    }, 300);
  }

  async function loadGroups() {
    try {
      everyGroup = await get<ScanGroup[]>('/ui/api/ops/groups');
    } catch (e) {
      error = e;
    }
  }

  onMount(() => {
    void load();
    if (admin) void loadGroups();
    const stopEvents = watch(soon, () => void reread());
    const stopPoll = every(refreshEvery, () => (unfinished ? reread() : undefined));
    return () => {
      stopEvents();
      stopPoll();
      clearTimeout(timer);
    };
  });

  function filter(e: SubmitEvent) {
    e.preventDefault();
    void load();
  }
</script>

<div class="page-head">
  <div>
    <p class="eyebrow">{admin ? 'Every scan' : 'Your scans'}</p>
    <h1>Scans</h1>
  </div>
  <a class="button primary" href="/upload">
    <svg aria-hidden="true" viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13V4M6 8l4-4 4 4M4 16h12" /></svg>
    Upload a file
  </a>
</div>

<form class="row panel" onsubmit={filter}>
  <label>
    Group
    <select bind:value={group}>
      <option value="">All</option>
      {#if admin}<option value="none">No group</option>{/if}
      {#each groups as g (g.id)}<option value={g.id}>{g.name}</option>{/each}
    </select>
  </label>
  <label>
    Outcome
    <select bind:value={outcome}>
      <option value="">All</option>
      {#each ['clean', 'infected', 'pua', 'rejected', 'failed'] as o (o)}<option value={o}>{o}</option>{/each}
    </select>
  </label>
  <label>
    Search
    <input type="search" name="q" maxlength="100" autocomplete="off" bind:value={search} />
  </label>
  <button>Show</button>
</form>

<ProblemText {error} />

{#if loaded && items.length === 0 && !error}
  <p class="muted">No scans match.</p>
{:else if items.length}
  <div class="scroll scans">
    <table>
      <thead>
        <tr><th>File</th><th>Result</th><th>Progress</th>{#if admin}<th>Submitter</th>{/if}<th>Group</th><th class="num">Size</th><th>Received</th></tr>
      </thead>
      <tbody>
        {#each items as s (s.id)}
          {@const b = belongsTo(s.metadata)}
          <tr>
            <td>
              <a href="/scans/{s.id}" class="file">{s.fileName || s.id}</a>
              {#if b.names || b.digest}
                <div class="belongs muted">{b.names}{#if b.names && b.digest}{' '}{/if}<span class="mono">{b.digest}</span></div>
              {/if}
            </td>
            <td>
              <StateBadge scan={s} />
              {#if s.reason}<div class="muted">{words(s.reason)}</div>{/if}
              {#if s.placement === 'held'}<div><span class="badge caution" title="The upload was not delivered and waits for its user">held</span></div>{/if}
            </td>
            <td><ScanProgress scan={s} /></td>
            {#if admin}<td>{s.submitter}</td>{/if}
            <td>{groupName(s.groupId)}</td>
            <td class="num">{bytes(s.size)}</td>
            <td title={whenExact(s.receivedAt)}>{when(s.receivedAt)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  {#if next}
    <p class="more"><button onclick={() => load(true)} disabled={loadingMore}>Older scans</button></p>
  {/if}
{/if}

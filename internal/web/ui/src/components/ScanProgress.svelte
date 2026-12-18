<script lang="ts">
  import type { Scan } from '../api/types';
  import { words } from '../lib/format';

  let { scan }: { scan: Scan } = $props();
  const part = $derived(scan.part);
</script>

{#if scan.state !== 'completed'}
  {#if part && part.total > 1}
    <progress max={part.total} value={part.done} aria-label="Parts scanned"></progress>
    <span class="muted"> {part.done} / {part.total}</span>
  {:else if scan.stage}
    <span class="muted">{words(scan.stage)}</span>
  {/if}
{/if}

<script lang="ts">
  import type { Scan } from '../api/types';
  import { words } from '../lib/format';

  let { scan }: { scan: Scan } = $props();
  const label = $derived(scan.state === 'completed' ? (scan.outcome ?? 'completed') : scan.state);
</script>

<span class="badge {label}">{words(label)}</span>{#if scan.caution}
  {' '}<span class="badge caution" title="The scan completed with a caution">caution</span>{/if}

<script lang="ts">
  import type { Scan } from '../api/types';
  import { words } from '../lib/format';

  let { scan, large = false }: { scan: Scan; large?: boolean } = $props();
  const label = $derived(scan.state === 'completed' ? (scan.outcome ?? 'completed') : scan.state);
</script>

<span class="badge {label}" class:large>{words(label)}</span>{#if scan.caution}
  {' '}<span class="badge caution" class:large title="The scan completed with a caution">caution</span>{/if}

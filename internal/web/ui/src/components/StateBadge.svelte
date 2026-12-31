<script lang="ts">
  import type { Scan } from '../api/types';
  import { words } from '../lib/format';

  let { scan, large = false }: { scan: Scan; large?: boolean } = $props();
  // A corrected scan shows the result it was corrected to; its caution is what that correction answered.
  const label = $derived(scan.correctedTo ?? (scan.state === 'completed' ? (scan.outcome ?? 'completed') : scan.state));
</script>

<!-- One box, so that "Corrected" stays under its pill wherever the pill is put. -->
<span class={{ verdict: scan.correctedTo }}><span class="badge {label}" class:large>{words(label)}</span>{#if scan.correctedTo}
    <span class="corrected">Corrected</span>
  {:else if scan.caution}
    {' '}<span class="badge caution" class:large title="The scan completed with a caution">caution</span>{/if}</span>

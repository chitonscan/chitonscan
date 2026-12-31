<script lang="ts">
  import type { Outcome } from '../lib/locations';
  import ProblemText from './ProblemText.svelte';

  // Beside the buttons of the form a change came from.
  let { outcome }: { outcome?: Outcome } = $props();
</script>

{#if outcome && 'error' in outcome}
  <ProblemText error={outcome.error} />
{:else if outcome}
  <p role="status">{outcome.done}</p>
{/if}

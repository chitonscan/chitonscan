<script lang="ts">
  import { ProblemError } from '../lib/http';

  let { error }: { error: unknown } = $props();
</script>

{#if error}
  <div class="error" role="alert">
    {#if error instanceof ProblemError}
      <div>{error.text}{error.retryAfter ? ` Try again in ${error.retryAfter} seconds.` : ''}</div>
      {#if error.violations.length}
        <ul>
          {#each error.violations as v (v.rule)}
            <li><span class="mono">{v.rule}</span>: {v.message}</li>
          {/each}
        </ul>
      {/if}
    {:else if error instanceof Error}
      <div>{error.message}</div>
    {:else}
      <div>Something went wrong.</div>
    {/if}
  </div>
{/if}

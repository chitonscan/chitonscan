<script lang="ts">
  import ProblemText from './ProblemText.svelte';
  import { post } from '../lib/http';

  let { done }: { done: () => void | Promise<void> } = $props();
  let current = $state('');
  let next = $state('');
  let again = $state('');
  let error = $state<unknown>(null);
  let busy = $state(false);
  const mismatch = $derived(again !== '' && again !== next);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (mismatch) return;
    busy = true;
    error = null;
    try {
      await post('/ui/api/me/password', { current, new: next }, { quiet: true });
      current = next = again = '';
      await done();
    } catch (err) {
      error = err;
    } finally {
      busy = false;
    }
  }
</script>

<form class="stack" onsubmit={submit}>
  <label>
    Current password
    <input name="current" type="password" autocomplete="current-password" bind:value={current} required />
  </label>
  <label>
    New password
    <input name="new" type="password" autocomplete="new-password" bind:value={next} required />
  </label>
  <label>
    New password again
    <input name="again" type="password" autocomplete="new-password" bind:value={again} required />
  </label>
  {#if mismatch}<div class="error" role="alert">The two new passwords differ.</div>{/if}
  <ProblemText {error} />
  <button class="primary" disabled={busy || mismatch}>Change password</button>
</form>

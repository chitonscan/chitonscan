<script lang="ts">
  import ProblemText from './ProblemText.svelte';
  import { ProblemError, post } from '../lib/http';

  let { scanId, sent }: { scanId: string; sent: () => void } = $props();
  let password = $state('');
  let error = $state<unknown>(null);
  let busy = $state(false);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = null;
    try {
      await post(`/v1/scans/${encodeURIComponent(scanId)}/password`, { password });
      sent();
    } catch (err) {
      // Someone else's answer, or the scan's end, has already settled it: the page reads the scan again.
      if (err instanceof ProblemError && err.code === 'not_awaiting_password') sent();
      error = err;
    } finally {
      password = '';
      busy = false;
    }
  }
</script>

<form class="panel stack" onsubmit={submit} aria-labelledby="pw-title">
  <h2 id="pw-title">This archive needs a password</h2>
  <p>The scan waits until you give it. The password is used for this scan only.</p>
  <label>
    Archive password
    <input name="archive-password" type="password" autocomplete="off" maxlength="1024" bind:value={password} required />
  </label>
  <ProblemText {error} />
  <div><button class="primary" disabled={busy}>Continue the scan</button></div>
</form>

<script lang="ts">
  import type { Enrolment } from '../api/types';
  import ProblemText from '../components/ProblemText.svelte';
  import Qr from '../components/Qr.svelte';
  import { post } from '../lib/http';
  import { finish, refresh, session } from '../lib/session.svelte';

  let code = $state('');
  let error = $state<unknown>(null);
  let busy = $state(false);
  let enrolment = $state<Enrolment | null>(null);
  let recovery = $state<string[] | null>(null);

  async function start() {
    error = null;
    try {
      enrolment = await post<Enrolment>('/auth/mfa/enrol', undefined, { quiet: true });
    } catch (e) {
      error = e;
    }
  }

  // A sign-in that said a second factor is to be set up goes straight to it.
  $effect(() => {
    if (session.enrol && !enrolment && !recovery) void start();
  });

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = null;
    try {
      if (enrolment) {
        const r = await post<{ recoveryCodes: string[] }>('/auth/mfa/confirm', { code }, { quiet: true });
        recovery = r.recoveryCodes;
      } else {
        await post('/auth/mfa', { code }, { quiet: true });
        await refresh();
        finish();
      }
      code = '';
    } catch (err) {
      error = err;
    } finally {
      busy = false;
    }
  }

  async function carryOn() {
    recovery = null;
    session.enrol = false;
    await refresh();
    finish();
  }
</script>

<div class="panel narrow">
  {#if recovery}
    <h1>Keep your recovery codes</h1>
    <p>Each code works once if you lose your authenticator. They are shown only now.</p>
    <ul class="mono" aria-label="Recovery codes">
      {#each recovery as c (c)}<li>{c}</li>{/each}
    </ul>
    <button class="primary" onclick={carryOn}>I have kept them</button>
  {:else}
    <h1>{enrolment ? 'Set up a second factor' : 'Second factor'}</h1>
    {#if enrolment}
      <p>Scan this code with an authenticator app, or enter the key by hand, then give the code it shows.</p>
      <Qr text={enrolment.uri} />
      <p>Key: <span class="mono">{enrolment.secret}</span></p>
    {:else}
      <p>Give the code from your authenticator, or a recovery code.</p>
    {/if}
    <form class="stack" onsubmit={submit}>
      <label>
        Code
        <input name="code" inputmode="numeric" autocomplete="one-time-code" bind:value={code} required />
      </label>
      <ProblemText {error} />
      <button class="primary" disabled={busy}>{enrolment ? 'Confirm' : 'Verify'}</button>
    </form>
    {#if !enrolment}
      <p><button type="button" onclick={start}>I have not set up a second factor yet</button></p>
    {/if}
  {/if}
</div>

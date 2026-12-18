<script lang="ts">
  import { onMount } from 'svelte';
  import type { AuthOptions, SignedIn } from '../api/types';
  import ProblemText from '../components/ProblemText.svelte';
  import { get, post } from '../lib/http';
  import { signedIn } from '../lib/session.svelte';

  let options = $state<AuthOptions | null>(null);
  let username = $state('');
  let password = $state('');
  let error = $state<unknown>(null);
  let busy = $state(false);

  onMount(async () => {
    try {
      options = await get<AuthOptions>('/auth/options');
    } catch (e) {
      error = e;
    }
  });

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = null;
    try {
      const s = await post<SignedIn>('/auth/local', { username, password }, { quiet: true });
      password = '';
      await signedIn(s);
    } catch (err) {
      password = '';
      error = err;
    } finally {
      busy = false;
    }
  }
</script>

<div class="panel narrow">
  <h1>Sign in to ChitonScan</h1>
  {#if options && !options.oidc && !options.local}
    <p>No way to sign in is on. Ask the person who runs this installation.</p>
  {/if}
  {#if options?.oidc}
    <p><a class="button" href="/auth/oidc/login">Sign in with your organisation</a></p>
  {/if}
  {#if options?.local}
    <form class="stack" onsubmit={submit}>
      <label>
        Username
        <input name="username" autocomplete="username" bind:value={username} required />
      </label>
      <label>
        Password
        <input name="password" type="password" autocomplete="current-password" bind:value={password} required />
      </label>
      <ProblemText {error} />
      <button class="primary" disabled={busy}>Sign in</button>
    </form>
  {:else}
    <ProblemText {error} />
  {/if}
</div>

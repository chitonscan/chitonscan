<script lang="ts">
  import { onMount, tick } from 'svelte';
  import type { AuthOptions, SignedIn } from '../api/types';
  import Logo from '../components/Logo.svelte';
  import ProblemText from '../components/ProblemText.svelte';
  import { get, post } from '../lib/http';
  import { signedIn } from '../lib/session.svelte';

  let options = $state<AuthOptions | null>(null);
  let username = $state('');
  let password = $state('');
  let error = $state<unknown>(null);
  let busy = $state(false);
  let opened = $state(false);
  let userInput: HTMLInputElement | undefined = $state();
  // With a provider, single sign-on comes first and the local form waits behind a link; without one it shows at once.
  const local = $derived(!!options?.local && (!options.oidc || opened));

  async function openLocal() {
    opened = true;
    await tick();
    userInput?.focus();
  }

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

<div class="signin">
  <section class="side">
    <span class="brand"><Logo />ChitonScan</span>
    <svg class="art" aria-hidden="true" viewBox="0 0 440 460">
      <ellipse cx="220" cy="230" rx="170" ry="214" fill="#0e151b" stroke="#1b262f" stroke-width="2" />
      <rect x="90" y="40" width="260" height="70" rx="35" fill="#0f1d22" stroke="#5eead4" stroke-opacity="0.35" stroke-width="2" />
      <rect x="76" y="84" width="288" height="70" rx="35" fill="#0f1f24" stroke="#5eead4" stroke-opacity="0.45" stroke-width="2" />
      <rect x="68" y="128" width="304" height="70" rx="35" fill="#102226" stroke="#5eead4" stroke-opacity="0.55" stroke-width="2" />
      <rect x="64" y="172" width="312" height="70" rx="35" fill="#112528" stroke="#5eead4" stroke-opacity="0.7" stroke-width="2" />
      <rect x="64" y="216" width="312" height="70" rx="35" fill="#12292b" stroke="#5eead4" stroke-opacity="0.85" stroke-width="2" />
      <rect x="68" y="260" width="304" height="70" rx="35" fill="#132c2d" stroke="#5eead4" stroke-width="2" />
      <rect x="76" y="304" width="288" height="70" rx="35" fill="#142f2f" stroke="#5eead4" stroke-width="2" />
      <rect x="90" y="348" width="260" height="70" rx="35" fill="#163432" stroke="#5eead4" stroke-width="2.5" />
    </svg>
    <p class="tagline">Malware scanning for your files and pipelines, built on ClamAV.</p>
  </section>

  <main class="form">
    <div>
      <h1>Sign in to ChitonScan</h1>
      {#if options && !options.oidc && !options.local}
        <p>No way to sign in is on. Ask the person who runs this installation.</p>
      {/if}
      {#if options?.oidc}
        <p class="muted">Use your organisation's single sign-on.</p>
        <a class="button primary big" href="/auth/oidc/login">Sign in with SSO</a>
        {#if options.local && !local}
          <p class="more">
            <button type="button" class="link" aria-expanded="false" aria-controls="local-form" onclick={openLocal}>Use a local account instead</button>
          </p>
        {/if}
      {/if}
      {#if options?.local && local}
        {#if options.oidc}<p class="divider">or with a local account</p>{/if}
        <form id="local-form" class="stack" onsubmit={submit}>
          <label>
            Username
            <input name="username" autocomplete="username" bind:value={username} bind:this={userInput} required />
          </label>
          <label>
            Password
            <input name="password" type="password" autocomplete="current-password" bind:value={password} required />
          </label>
          <ProblemText {error} />
          <button class="big" class:primary={!options.oidc} disabled={busy}>{options.oidc ? 'Sign in with a local account' : 'Sign in'}</button>
        </form>
      {:else}
        <ProblemText {error} />
      {/if}
    </div>
  </main>
</div>

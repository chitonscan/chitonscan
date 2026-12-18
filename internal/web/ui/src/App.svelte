<script lang="ts">
  import { onMount } from 'svelte';
  import ForcedPassword from './pages/ForcedPassword.svelte';
  import Login from './pages/Login.svelte';
  import Mfa from './pages/Mfa.svelte';
  import Shell from './Shell.svelte';
  import { start } from './lib/router.svelte';
  import { refresh, session } from './lib/session.svelte';

  onMount(() => {
    start();
    void refresh();
  });
</script>

{#if session.down}
  <div class="banner" role="status">{session.down} It will be tried again.</div>
{/if}

{#if session.phase === 'loading'}
  <main><p class="muted">Loading</p></main>
{:else if session.phase === 'out'}
  <main><Login /></main>
{:else if session.phase === 'mfa'}
  <main><Mfa /></main>
{:else if session.phase === 'password'}
  <main><ForcedPassword /></main>
{:else}
  <Shell />
{/if}

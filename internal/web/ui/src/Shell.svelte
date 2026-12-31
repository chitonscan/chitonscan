<script lang="ts">
  import Logo from './components/Logo.svelte';
  import Account from './pages/Account.svelte';
  import Admin from './pages/Admin.svelte';
  import Config from './pages/Config.svelte';
  import Keys from './pages/Keys.svelte';
  import Ops from './pages/Ops.svelte';
  import ScanDetailPage from './pages/ScanDetail.svelte';
  import Scans from './pages/Scans.svelte';
  import Storage from './pages/Storage.svelte';
  import Upload from './pages/Upload.svelte';
  import { post } from './lib/http';
  import { match, navigate, route } from './lib/router.svelte';
  import { reset, session } from './lib/session.svelte';

  const me = $derived(session.me);
  // An administrator of a group has its locations here; an administrator has every location under Configuration.
  const groupAdmin = $derived(!me?.isAdmin && (me?.groups ?? []).some((g) => g.permission === 'admin'));
  const links = $derived(
    [
      { href: '/', label: 'Scans', show: true },
      { href: '/upload', label: 'Upload', show: true },
      { href: '/keys', label: 'API keys', show: true },
      { href: '/storage', label: 'Storage', show: groupAdmin },
      { href: '/ops', label: 'Operations', show: !!me?.isAdmin },
      { href: '/config', label: 'Configuration', show: !!me?.isAdmin || !!me?.isAccountAdmin },
      { href: '/admin', label: 'Administration', show: !!me?.isAccountAdmin },
      { href: '/account', label: 'Account', show: true },
    ].filter((l) => l.show),
  );
  const scanId = $derived(match('/scans/:id', route.path)?.id);

  const initials = $derived(
    (me?.displayName || me?.username || '?')
      .split(/[\s._-]+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((w) => (w[0] ?? '').toUpperCase())
      .join(''),
  );

  function current(href: string): boolean {
    return href === '/' ? route.path === '/' || route.path.startsWith('/scans/') : route.path === href;
  }

  async function signOut() {
    try {
      await post('/auth/logout', undefined, { quiet: true });
    } finally {
      reset();
      navigate('/', true);
    }
  }
</script>

<div class="top-wrap">
  <header class="top">
    <a class="brand" href="/"><Logo />ChitonScan</a>
    <nav aria-label="Main">
      {#each links as l (l.href)}
        <a href={l.href} aria-current={current(l.href) ? 'page' : undefined}>{l.label}</a>
      {/each}
    </nav>
    <div class="who">
      <span class="avatar" aria-hidden="true">{initials}</span>
      <span class="visually-hidden">Signed in as</span>
      <span>{me?.displayName || me?.username}</span>
      <button onclick={signOut}>Sign out</button>
    </div>
  </header>
</div>

<main>
  {#if route.path === '/'}
    <Scans />
  {:else if scanId}
    {#key scanId}<ScanDetailPage id={scanId} />{/key}
  {:else if route.path === '/upload'}
    <Upload />
  {:else if route.path === '/storage' && groupAdmin}
    <Storage />
  {:else if route.path === '/keys'}
    <Keys />
  {:else if route.path === '/ops'}
    <Ops />
  {:else if route.path === '/config'}
    <Config />
  {:else if route.path === '/admin'}
    <Admin />
  {:else if route.path === '/account'}
    <Account />
  {:else}
    <h1>Not found</h1>
    <p>There is no page here. <a href="/">Back to your scans</a>.</p>
  {/if}
</main>

<footer class="version muted">ChitonScan {me?.version}</footer>

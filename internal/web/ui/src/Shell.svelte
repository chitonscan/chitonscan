<script lang="ts">
  import Logo from './components/Logo.svelte';
  import NavIcon from './components/NavIcon.svelte';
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
  // The menu's sections; one with no page for this user is left out.
  const sections = $derived(
    [
      {
        title: 'Scanning',
        links: [
          { href: '/', label: 'Scans', icon: 'scans', show: true },
          { href: '/upload', label: 'Upload', icon: 'upload', show: true },
        ],
      },
      {
        title: 'Your account',
        links: [
          { href: '/keys', label: 'API keys', icon: 'keys', show: true },
          { href: '/account', label: 'Account', icon: 'account', show: true },
        ],
      },
      {
        title: 'Manage',
        links: [
          { href: '/storage', label: 'Storage', icon: 'storage', show: groupAdmin },
          { href: '/ops', label: 'Operations', icon: 'ops', show: !!me?.isAdmin },
          { href: '/config', label: 'Configuration', icon: 'config', show: !!me?.isAdmin || !!me?.isAccountAdmin },
          { href: '/admin', label: 'Administration', icon: 'admin', show: !!me?.isAccountAdmin },
        ],
      },
    ]
      .map((s) => ({ ...s, links: s.links.filter((l) => l.show) }))
      .filter((s) => s.links.length > 0),
  );
  // At phone width the menu is closed until asked for, and closes again on going to a page.
  let open = $state(false);
  let menuButton: HTMLButtonElement | undefined = $state();
  let menu: HTMLElement | undefined = $state();
  function onkeydown(e: KeyboardEvent) {
    if (e.key !== 'Escape' || !open) return;
    // Closing hides the menu, and with it whatever in it has the focus.
    if (menu?.contains(document.activeElement)) menuButton?.focus();
    open = false;
  }
  $effect(() => {
    void route.path;
    open = false;
  });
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

<svelte:window {onkeydown} />

<div class="shell">
<header class="top">
  <button bind:this={menuButton} class="menu" aria-label="Menu" aria-expanded={open} aria-controls="side-nav" onclick={() => (open = !open)}>
    <NavIcon name="menu" />
  </button>
  <a class="brand" href="/"><Logo />ChitonScan</a>
  <div class="who">
    <span class="avatar" aria-hidden="true">{initials}</span>
    <span class="visually-hidden">Signed in as</span>
    <span class="name">{me?.displayName || me?.username}</span>
    <button onclick={signOut}>Sign out</button>
  </div>
</header>

<div class="side">
  <nav bind:this={menu} id="side-nav" class={['side-nav', { open }]} aria-label="Main">
    {#each sections as s (s.title)}
      <p>{s.title}</p>
      <ul aria-label={s.title}>
        {#each s.links as l (l.href)}
          <li>
            <a href={l.href} aria-current={current(l.href) ? 'page' : undefined} onclick={() => (open = false)}>
              <NavIcon name={l.icon} />{l.label}
            </a>
          </li>
        {/each}
      </ul>
    {/each}
  </nav>
  <footer class="version muted">ChitonScan {me?.version}</footer>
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

</div>

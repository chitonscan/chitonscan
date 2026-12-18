<script lang="ts">
  import Blocklists from '../components/config/Blocklists.svelte';
  import OidcMap from '../components/config/OidcMap.svelte';
  import Settings from '../components/config/Settings.svelte';
  import Storage from '../components/config/Storage.svelte';
  import Tabs from '../components/Tabs.svelte';
  import { session } from '../lib/session.svelte';

  const me = $derived(session.me);
  // The group map is also for account administrators; the rest is for administrators.
  const tabs = $derived(
    [
      { id: 'settings', label: 'Settings', show: !!me?.isAdmin },
      { id: 'storage', label: 'Storage', show: !!me?.isAdmin },
      { id: 'blocklists', label: 'Blocklists', show: !!me?.isAdmin },
      { id: 'map', label: 'Group map', show: !!me?.isAdmin || !!me?.isAccountAdmin },
    ].filter((t) => t.show),
  );
  let chosen = $state('');
  const active = $derived(tabs.some((t) => t.id === chosen) ? chosen : (tabs[0]?.id ?? ''));
</script>

<h1>Configuration</h1>
<Tabs {tabs} bind:active={() => active, (v) => (chosen = v)} label="Configuration" />
<div role="tabpanel" id="panel-{active}" aria-labelledby="tab-{active}">
  {#if active === 'settings'}<Settings />
  {:else if active === 'storage'}<Storage />
  {:else if active === 'blocklists'}<Blocklists />
  {:else if active === 'map'}<OidcMap />
  {:else}<p>Nothing here is open to you.</p>{/if}
</div>

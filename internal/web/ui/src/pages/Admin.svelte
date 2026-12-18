<script lang="ts">
  import Audit from '../components/admin/Audit.svelte';
  import Groups from '../components/admin/Groups.svelte';
  import Tokens from '../components/admin/Tokens.svelte';
  import Users from '../components/admin/Users.svelte';
  import Tabs from '../components/Tabs.svelte';

  const tabs = [
    { id: 'users', label: 'Users' },
    { id: 'groups', label: 'Groups' },
    { id: 'tokens', label: 'API keys' },
    { id: 'audit', label: 'Audit log' },
  ];
  let active = $state('users');
</script>

<h1>Administration</h1>
<Tabs {tabs} bind:active label="Administration" />
<div role="tabpanel" id="panel-{active}" aria-labelledby="tab-{active}">
  {#if active === 'users'}<Users />
  {:else if active === 'groups'}<Groups />
  {:else if active === 'tokens'}<Tokens />
  {:else}<Audit />{/if}
</div>

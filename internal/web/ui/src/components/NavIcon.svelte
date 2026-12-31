<script lang="ts">
  let { name }: { name: string } = $props();

  // Line drawings on a 24 by 24 grid, one for each entry of the menu and one for the button that opens it.
  const paths: Record<string, string> = {
    menu: 'M4 6h16M4 12h16M4 18h16',
    scans: 'M9 6h11M9 12h11M9 18h11M4 6h1M4 12h1M4 18h1',
    upload: 'M12 16V4M7 9l5-5 5 5M4 16v4h16v-4',
    keys: 'M12 15.5a4.5 4.5 0 1 1-9 0 4.5 4.5 0 0 1 9 0M10.7 12.3 20 3M16 7l3 3',
    account: 'M16 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0M4 21c0-4 3.6-6 8-6s8 2 8 6',
    storage: 'M4 6c0-4 16-4 16 0s-16 4-16 0v12c0 4 16 4 16 0V6M4 12c0 4 16 4 16 0',
    ops: 'M3 12h4l3-8 4 16 3-8h4',
    config: 'M4 7h9M17 7h3M4 17h3M11 17h9M17 7a2 2 0 1 1-4 0 2 2 0 0 1 4 0M11 17a2 2 0 1 1-4 0 2 2 0 0 1 4 0',
    admin: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM9 12l2 2 4-4',
  };
</script>

<svg class="nav-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
  <path d={paths[name]} />
</svg>

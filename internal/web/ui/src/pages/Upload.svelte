<script lang="ts">
  import { onMount } from 'svelte';
  import type { OfferedLocation } from '../api/types';
  import ProblemText from '../components/ProblemText.svelte';
  import UploadForm from '../components/UploadForm.svelte';
  import { get } from '../lib/http';
  import { navigate } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';

  let targets = $state<OfferedLocation[]>([]);
  let loaded = $state(false);
  let error = $state<unknown>(null);

  onMount(async () => {
    try {
      targets = await get<OfferedLocation[]>('/ui/api/storage');
    } catch (e) {
      error = e;
    } finally {
      loaded = true;
    }
  });
</script>

<p class="eyebrow">Scan a file</p>
<h1>Upload</h1>
<ProblemText {error} />
{#if loaded}
  <UploadForm
    {targets}
    groups={session.me?.groups ?? []}
    defaultGroupId={session.me?.defaultGroupId}
    uploaded={(id) => navigate(`/scans/${encodeURIComponent(id)}`)}
  />
{/if}

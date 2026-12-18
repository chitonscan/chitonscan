<script lang="ts">
  import UploadForm from '../components/UploadForm.svelte';
  import { navigate } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';

  // No endpoint says which locations a user is offered before storage is built, so none is offered here yet.
  const targets: string[] = [];
</script>

<h1>Upload</h1>
<UploadForm
  {targets}
  groups={session.me?.groups ?? []}
  defaultGroupId={session.me?.defaultGroupId}
  uploaded={(id) => navigate(`/scans/${encodeURIComponent(id)}`)}
/>

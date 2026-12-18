<script lang="ts">
  import PasswordForm from '../components/PasswordForm.svelte';
  import { finish, refresh } from '../lib/session.svelte';

  async function done() {
    await refresh();
    finish();
  }
</script>

<div class="panel narrow">
  <h1>Choose a new password</h1>
  <p>This account's password must be changed before you go on.</p>
  <PasswordForm {done} />
</div>

<script lang="ts">
  import { onMount } from 'svelte';
  import type { Enrolment, Session } from '../api/types';
  import PasswordForm from '../components/PasswordForm.svelte';
  import ProblemText from '../components/ProblemText.svelte';
  import Qr from '../components/Qr.svelte';
  import { when, whenExact } from '../lib/format';
  import { del, get, post } from '../lib/http';
  import { refresh, session } from '../lib/session.svelte';

  const me = $derived(session.me);
  let sessions = $state<Session[]>([]);
  let error = $state<unknown>(null);
  let passwordDone = $state(false);
  let enrolment = $state<Enrolment | null>(null);
  let code = $state('');
  let recovery = $state<string[] | null>(null);
  let mfaError = $state<unknown>(null);

  async function load() {
    try {
      sessions = await get<Session[]>('/ui/api/me/sessions');
    } catch (e) {
      error = e;
    }
  }
  onMount(() => void load());

  async function end(id: string) {
    try {
      await del(`/ui/api/me/sessions/${encodeURIComponent(id)}`);
      await load();
    } catch (e) {
      error = e;
    }
  }
  async function endOthers() {
    try {
      await del('/ui/api/me/sessions');
      await load();
    } catch (e) {
      error = e;
    }
  }

  async function enrol() {
    mfaError = null;
    try {
      enrolment = await post<Enrolment>('/ui/api/me/mfa/enrol');
    } catch (e) {
      mfaError = e;
    }
  }
  async function confirm(e: SubmitEvent) {
    e.preventDefault();
    mfaError = null;
    try {
      const r = await post<{ recoveryCodes: string[] }>('/ui/api/me/mfa/confirm', { code });
      recovery = r.recoveryCodes;
      enrolment = null;
      code = '';
      await refresh();
    } catch (err) {
      mfaError = err;
    }
  }
  async function removeMfa() {
    mfaError = null;
    try {
      await del('/ui/api/me/mfa');
      await refresh();
    } catch (e) {
      mfaError = e;
    }
  }
</script>

<h1>Account</h1>

{#if me}
  <dl class="facts panel">
    <dt>Username</dt><dd>{me.username}</dd>
    <dt>Name</dt><dd>{me.displayName}</dd>
    {#if me.email}<dt>Email</dt><dd>{me.email}</dd>{/if}
    <dt>Groups</dt>
    <dd>{#each me.groups as g, i (g.groupId)}{i ? ', ' : ''}{g.group} ({g.permission}){:else}none{/each}</dd>
  </dl>

  {#if me.local}
    <h2>Password</h2>
    <div class="panel">
      {#if passwordDone}<p class="notice" role="status">Your password is changed.</p>{/if}
      <PasswordForm
        done={() => {
          passwordDone = true;
        }}
      />
    </div>

    <h2>Second factor</h2>
    <div class="panel stack">
      <ProblemText error={mfaError} />
      {#if recovery}
        <p>Keep your recovery codes. Each works once, and they are shown only now.</p>
        <ul class="mono">{#each recovery as c (c)}<li>{c}</li>{/each}</ul>
        <div><button onclick={() => (recovery = null)}>I have kept them</button></div>
      {:else if enrolment}
        <Qr text={enrolment.uri} />
        <p>Key: <span class="mono">{enrolment.secret}</span></p>
        <form class="row" onsubmit={confirm}>
          <label>Code <input name="code" inputmode="numeric" autocomplete="one-time-code" bind:value={code} required /></label>
          <button class="primary">Confirm</button>
        </form>
      {:else if me.mfaEnrolled}
        <p>A second factor is on.{me.mfaRequired ? ' It is required for this account.' : ''}</p>
        <div><button class="danger" onclick={removeMfa} disabled={me.mfaRequired}>Remove it</button></div>
      {:else}
        <p>No second factor is set up.</p>
        <div><button onclick={enrol}>Set one up</button></div>
      {/if}
    </div>
  {/if}

  <h2>Sessions</h2>
  <ProblemText {error} />
  <div class="scroll">
    <table>
      <thead><tr><th>Started</th><th>Last seen</th><th></th></tr></thead>
      <tbody>
        {#each sessions as s (s.id)}
          <tr>
            <td title={whenExact(s.createdAt)}>{when(s.createdAt)}</td>
            <td title={whenExact(s.lastSeen)}>{when(s.lastSeen)}</td>
            <td>
              {#if s.current}<span class="badge">this session</span>
              {:else}<button onclick={() => end(s.id)}>End</button>{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  {#if sessions.length > 1}<p><button onclick={endOthers}>End every other session</button></p>{/if}
{/if}

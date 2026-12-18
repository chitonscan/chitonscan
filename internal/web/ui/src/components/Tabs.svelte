<script lang="ts">
  interface Props {
    tabs: { id: string; label: string }[];
    active: string;
    label: string;
  }
  let { tabs, active = $bindable(), label }: Props = $props();
</script>

<div class="tabs" role="tablist" aria-label={label}>
  {#each tabs as t (t.id)}
    <button role="tab" id="tab-{t.id}" aria-selected={active === t.id} aria-controls="panel-{t.id}" onclick={() => (active = t.id)}>
      {t.label}
    </button>
  {/each}
</div>

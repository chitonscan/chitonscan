<script lang="ts">
  let { label, value }: { label: string; value: string } = $props();
  let copied = $state(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      copied = true;
    } catch {
      copied = false;
    }
  }
</script>

<div class="secret">
  <div class="muted">{label}</div>
  <div class="mono">{value}</div>
  <button type="button" onclick={copy}>{copied ? 'Copied' : 'Copy'}</button>
</div>

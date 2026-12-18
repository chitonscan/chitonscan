<script lang="ts">
  import qrcode from 'qrcode-generator';

  let { text }: { text: string } = $props();

  // One path of the dark modules: the page's policy allows no inline style, and an SVG built here has none.
  const shape = $derived.by(() => {
    const q = qrcode(0, 'M');
    q.addData(text);
    q.make();
    const n = q.getModuleCount();
    let d = '';
    for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (q.isDark(r, c)) d += `M${c} ${r}h1v1h-1z`;
    return { n, d };
  });
</script>

<svg class="qr" viewBox="-2 -2 {shape.n + 4} {shape.n + 4}" role="img" aria-label="QR code for the second factor">
  <path d={shape.d} fill="#000" shape-rendering="crispEdges" />
</svg>

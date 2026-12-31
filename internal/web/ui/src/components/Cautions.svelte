<script lang="ts">
  import type { ScanDetail } from '../api/types';

  let { reasons, cautions }: { reasons: string[]; cautions?: ScanDetail['cautions'] } = $props();

  type Caution = NonNullable<ScanDetail['cautions']>['items'][number];

  const sentences: Record<string, string> = {
    type_disagreement: 'The detection methods named different types for this file.',
    polyglot: 'A second file format ends exactly where this file ends, so it can be read as either.',
    embedded: 'A program or archive was found part-way through this file, in a type that does not normally hold one.',
    type_unknown:
      'Part of this file looks compressed or encrypted, which its type does not explain, so the virus scanner may not see what is in it.',
    nested_unopenable:
      'This could not be opened, so it was scanned as a single file and not everything in it was checked on its own.',
  };
  const retired = 'An earlier version of ChitonScan flagged this scan for a reason it no longer uses.';
  const sentence = (reason: string) => (Object.hasOwn(sentences, reason) ? sentences[reason] : retired);

  const formats: Record<string, string> = {
    sevenzip: '7-Zip',
    gzip: 'gzip',
    bzip2: 'bzip2',
    zstd: 'Zstandard',
    zlib: 'zlib',
    squashfs: 'SquashFS',
    'partition table': 'partition table',
  };
  const format = (f: string) => (Object.hasOwn(formats, f) && formats[f]) || f.toUpperCase();

  const items = $derived(cautions?.items ?? []);
  const total = $derived(cautions?.total ?? 0);
  // A reason with no caution kept was never recorded, unless the list was cut and it may be among the rest.
  const unrecorded = $derived(total > items.length ? [] : reasons.filter((r) => !items.some((c) => c.reason === r)));

  function evidence(c: Caution): [string, string][] {
    const rows: [string, string][] = [
      ['Magic', c.magic || 'nothing'],
      ['Content model', c.model || 'nothing'],
      ['Embedded search', c.embedded || 'nothing'],
    ];
    if (c.entropy !== undefined) {
      rows.push(['Entropy', `${c.entropy.toFixed(2)} bits per byte at its densest, flagged from ${c.threshold?.toFixed(1)}`]);
    }
    if (c.found) rows.push(['Found', `${format(c.found)} at byte ${(c.offset ?? 0).toLocaleString()}`]);
    if (c.format) rows.push(['Could not read', format(c.format)]);
    return rows;
  }
</script>

<section class="panel">
  <h2>Cautions</h2>
  {#if total > items.length}
    <p class="muted">Showing the first {items.length.toLocaleString()} of {total.toLocaleString()}.</p>
  {/if}
  <ul class="cautions">
    {#each items as c, i (i)}
      <li>
        <div class={c.location.length ? 'mono' : 'whole'}>{c.location.length ? c.location.join(' › ') : 'The file itself'}</div>
        <p>{#if c.corrected}<span class="tag">Corrected</span>{' '}{/if}{sentence(c.reason)}</p>
        <dl class="facts">
          {#each evidence(c) as [name, value] (name)}<dt>{name}</dt><dd>{value}</dd>{/each}
        </dl>
      </li>
    {/each}
    {#each unrecorded as reason (reason)}
      <li>
        <p>{sentence(reason)}</p>
        <p class="muted">The file wasn't recorded.</p>
      </li>
    {/each}
  </ul>
</section>

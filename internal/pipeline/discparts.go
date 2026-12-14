package pipeline

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/chitonscan/chitonscan/internal/inspect"
)

// The partition table a disc image can carry beside its own trees, as the hybrid images of installers do. The worker
// reads its entries itself: 7-Zip does not open the table of the commonest of them, whose first partition is the whole
// disc, from its first byte.

const (
	sector = 512
	// gptMost bounds the entries read of a GPT, and gptEntry the size of one; the tools write 128 of 128 bytes.
	gptMost  = 1024
	gptEntry = 4096
	mbrGPT   = 0xee // the type of the MBR entry that guards a GPT
)

// partitions are the byte ranges that the MBR and the GPT of r name, each once, in the order they lie. An MBR's
// extended partition is one of them: what it holds is found as it is walked.
func partitions(ctx context.Context, r Reader) ([]span, error) {
	if r.Size() < 2*sector {
		return nil, nil
	}
	head, err := readRange(ctx, r, 0, 2*sector)
	if err != nil {
		return nil, err
	}
	var out []span
	add := func(first, count uint64) {
		size := uint64(r.Size()) //nolint:gosec // not negative
		if count == 0 || first >= size/sector {
			return
		}
		from := int64(first) * sector                            //nolint:gosec // within size
		to := from + int64(min(count, size/sector-first))*sector //nolint:gosec // within size
		out = append(out, span{from, to})
	}
	if string(head[510:sector]) == "\x55\xaa" {
		for e := head[446:510]; len(e) >= 16; e = e[16:] {
			if (e[0] == 0 || e[0] == 0x80) && e[4] != 0 && e[4] != mbrGPT {
				add(uint64(binary.LittleEndian.Uint32(e[8:])), uint64(binary.LittleEndian.Uint32(e[12:])))
			}
		}
	}
	if gpt := head[sector:]; string(gpt[:8]) == "EFI PART" {
		at, n, size := binary.LittleEndian.Uint64(gpt[72:]), binary.LittleEndian.Uint32(gpt[80:]),
			binary.LittleEndian.Uint32(gpt[84:])
		length := int64(n) * int64(size)
		if n > gptMost || size < 128 || size > gptEntry || at > uint64(r.Size())/sector || //nolint:gosec // not negative
			int64(at)*sector > r.Size()-length { //nolint:gosec // within size
			return out, &corrupt{errors.New("a GPT that does not lie within its disc")}
		}
		entries, err := readRange(ctx, r, int64(at)*sector, length) //nolint:gosec // within size
		if err != nil {
			return nil, err
		}
		for e := entries; len(e) >= int(size); e = e[size:] {
			first, last := binary.LittleEndian.Uint64(e[32:]), binary.LittleEndian.Uint64(e[40:])
			if [16]byte(e[:16]) != [16]byte{} && last >= first {
				add(first, last-first+1)
			}
		}
	}
	slices.SortFunc(out, func(a, b span) int { return byStart(a, b) })
	return slices.Compact(out), nil
}

// discPartitions gives the partitions of a disc image that are not the disc itself, whose own trees are walked as they
// are. One is the disc if it starts where the disc does or holds a disc's marks, or if it ends within the disc, which
// says something only where the disc, extent bytes long, ends before the file does.
func discPartitions(ctx context.Context, r Reader, extent int64, fn func(member) error) error {
	all, err := partitions(ctx, r)
	if err != nil && !errors.As(err, new(*corrupt)) {
		return err
	}
	s := &source{at: newReaderAt(ctx, r)}
	for i, p := range all {
		if p.from == 0 || extent < r.Size() && p.to <= extent {
			continue
		}
		head, err := readRange(ctx, r, p.from, min(p.to-p.from, sniffSize))
		if err != nil {
			return err
		}
		if iso, udf := inspect.Disc(head); iso || udf {
			continue
		}
		m := member{name: fmt.Sprintf("partition %d", i+1), size: p.to - p.from,
			r: content{io.NewSectionReader(s, p.from, p.to-p.from), s}}
		if err := fn(m); err != nil {
			return err
		}
	}
	return err // a table that cannot be read, once what could be is walked
}

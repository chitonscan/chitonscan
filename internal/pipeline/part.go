package pipeline

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/chitonscan/chitonscan/internal/engine"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// Part scans one part: a chunk of the artefact or of a part of a walk's own, or a bundle.
func (p *Pipeline) Part(ctx context.Context, a Artefact, part queue.Part) (PartResult, error) {
	var c partPayload
	if err := json.Unmarshal(part.Payload, &c); err != nil {
		return PartResult{}, fmt.Errorf("pipeline: part %d: %w", part.N, err)
	}
	var r PartResult
	var err error
	if c.Bundle {
		r, err = p.bundlePart(ctx, a, part, c)
	} else {
		r, err = p.rangePart(ctx, a, part, c)
	}
	if err != nil {
		return PartResult{}, err
	}
	a.Corrected.mark(&r)
	r.Detail.Walked = c.Bundle || c.Of != nil || c.Nested
	r.Detail.SignatureVersion = a.SignatureVersion
	return r, nil
}

// scan gives clamd a stream; a stream it refuses for its size is a rejection.
func (p *Pipeline) scan(ctx context.Context, body io.Reader) (engine.Reply, *PartResult, error) {
	reply, err := p.engine.Scan(ctx, body)
	switch {
	case errors.Is(err, engine.ErrSizeLimit):
		r := &PartResult{}
		r.reject(ReasonEngineLimit, "larger than clamd accepts")
		return reply, r, nil
	case err != nil:
		return reply, nil, fmt.Errorf("pipeline: scan: %w", err)
	}
	return reply, nil, nil
}

// ignored reports a reply that says nothing of a nested archive: the walk deals with what is inside it.
func ignored(reply engine.Reply) bool {
	k := classify(reply)
	return k == classEncrypted || k == classLimit
}

// rangePart scans a chunk of the artefact, or of a part of a walk's own.
func (p *Pipeline) rangePart(ctx context.Context, a Artefact, part queue.Part, c partPayload) (PartResult, error) {
	size, typ := a.Reader.Size(), a.Type
	open := a.Reader.OpenRange
	if c.Of != nil {
		size, typ = c.Size, c.Type
		open = partReader{parts: p.parts, scanID: a.ScanID, n: *c.Of, size: c.Size}.OpenRange
	}
	if c.Offset < 0 || c.Length <= 0 || c.Offset > size-c.Length {
		return PartResult{}, fmt.Errorf("pipeline: part %d covers %d bytes at %d of %d", part.N, c.Length, c.Offset,
			size)
	}
	body, err := open(ctx, c.Offset, c.Length)
	if err != nil {
		return PartResult{}, fmt.Errorf("pipeline: opening a chunk: %w", err)
	}
	defer func() { _ = body.Close() }()
	reply, refused, err := p.scan(ctx, &exact{r: body, left: c.Length})
	if err != nil {
		return PartResult{}, err
	}
	var r PartResult
	switch {
	case refused != nil:
		r = *refused
	case c.Offset > 0 && classify(reply) == classBroken:
		// A later chunk starts in the middle of the file, so clamd finding it broken says nothing.
		r.Detail.Discarded = []string{reply.Signature}
	case c.Nested && ignored(reply):
	case c.Nested && classify(reply) == classPUA:
		r.add(reply.Signature, KindPUA)
	default:
		r = whole(reply, typ, len(a.Passwords) > 0)
	}
	partial := c.Length < size
	// A disk image's chunks say that it was scanned in chunks, however many there are.
	r.Detail.Chunk = partial || c.Disk
	for i := range r.Detail.Findings {
		location := c.Location
		if partial {
			location = append(location, fmt.Sprintf("bytes=%d-%d", c.Offset, c.Offset+c.Length-1))
		}
		r.Detail.Findings[i].Location = location
	}
	return r, nil
}

// bundlePart scans a bundle and, for a finding in it, each of its entries by itself, since clamd does not say which of
// them matched.
func (p *Pipeline) bundlePart(ctx context.Context, a Artefact, part queue.Part, c partPayload) (PartResult, error) {
	var reply engine.Reply
	var refused *PartResult
	err := p.readBundle(ctx, a, part, func(body io.Reader) (err error) {
		reply, refused, err = p.scan(ctx, body)
		return err
	})
	switch {
	case err != nil:
		return PartResult{}, err
	case refused != nil:
		return *refused, nil
	case c.Nested && ignored(reply):
		return PartResult{}, nil
	}
	switch classify(reply) {
	case classClean, classMarker:
		return PartResult{}, nil
	case classEncrypted, classLimit:
		return whole(reply, "", len(a.Passwords) > 0), nil
	}

	var r PartResult
	err = p.readBundle(ctx, a, part, func(body io.Reader) error { return p.entries(ctx, body, c.Nested, &r) })
	if err != nil {
		return PartResult{}, err
	}
	if len(r.Detail.Findings) == 0 { // no entry gives it on its own
		r = found(reply)
	}
	return r, nil
}

// readBundle calls fn with the bundle, and reads what fn left of it, so that the bundle's hash is always checked.
func (p *Pipeline) readBundle(ctx context.Context, a Artefact, part queue.Part, fn func(io.Reader) error) error {
	body, err := p.parts.OpenPart(ctx, a.ScanID, part.N, part.SHA256)
	if err != nil {
		return fmt.Errorf("pipeline: opening a bundle: %w", err)
	}
	defer func() { _ = body.Close() }()
	if err := fn(body); err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, body); err != nil {
		return fmt.Errorf("pipeline: reading a bundle: %w", err)
	}
	return nil
}

// found is the finding a reply holds, without a rejection.
func found(reply engine.Reply) PartResult {
	r := whole(reply, "", false)
	r.Rejected, r.Reason, r.Detail.Text = false, "", ""
	return r
}

// entries scans each entry of a bundle, and records what is found in it with its path.
func (p *Pipeline) entries(ctx context.Context, body io.Reader, nested bool, r *PartResult) error {
	t := tar.NewReader(body)
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("pipeline: reading a bundle: %w", err)
		}
		var location []string
		if err := json.Unmarshal([]byte(h.PAXRecords[locationRecord]), &location); err != nil {
			return fmt.Errorf("pipeline: a bundle's entry: %w", err)
		}
		held, err := readUpTo(t, walkCheckMax)
		if err != nil {
			return fmt.Errorf("pipeline: reading a bundle: %w", err)
		}
		reply, refused, err := p.scan(ctx, io.MultiReader(newBytes(held), t))
		if err != nil {
			return err
		}
		if refused != nil || ignored(reply) || classify(reply) == classClean || classify(reply) == classMarker {
			continue
		}
		one := found(reply)
		for i := range one.Detail.Findings {
			one.Detail.Findings[i].Location = location
		}
		r.Infected, r.PUA = r.Infected || one.Infected, r.PUA || one.PUA
		r.Detail.Findings = append(r.Detail.Findings, one.Detail.Findings...)
		if classify(reply) == classPUA && !nested {
			// A PUA match on a container the worker does not walk can hide that clamd could not look into it.
			d, err := p.inspector.Detect(ctx, inspect.DetectInput{Size: int64(len(held)),
				EmbeddedMax: -2, Stream: newBytes(held)})
			if err != nil {
				return fmt.Errorf("pipeline: type detection: %w", err)
			}
			if walkKind(d.Type) == "" && isContainer(d.Type) {
				r.reject(ReasonEngineLimit, "pua")
			}
		}
	}
}

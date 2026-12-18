package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/chitonscan/chitonscan/internal/config"
)

// Deliver writes the working copy to the location under name, and verifies it against h. An existing destination with
// the same size and SHA-256 is an earlier attempt that got there, and is done; any other is target_exists. Every
// failure is an *Error with the system design's reason.
func (l *Locations) Deliver(ctx context.Context, src Source, to config.Location, name string, h Hashes) error {
	if err := ValidPath(name); err != nil {
		return fail(ReasonStorageUnavailable, err)
	}
	switch to.Type {
	case "s3":
		return l.deliverS3(ctx, src, to, name, h)
	case "volume":
		return l.deliverVolume(ctx, src, to, name, h)
	}
	return fail(ReasonStorageUnavailable, fmt.Errorf("location type %q", to.Type))
}

// Open finds a referenced artefact and says what it is: the reader, and the origin the recording is checked against.
// An object that is not there, or is not a regular file, is ErrGone.
func (l *Locations) Open(ctx context.Context, loc config.Location, path string) (Reader, Origin, error) {
	if err := ValidPath(path); err != nil {
		return nil, Origin{}, err
	}
	switch loc.Type {
	case "s3":
		return l.openS3(ctx, loc, path)
	case "volume":
		return l.openVolumeFile(loc, path)
	}
	return nil, Origin{}, fail(ReasonStorageUnavailable, fmt.Errorf("location type %q", loc.Type))
}

// Pinned is the reader of an artefact that was found in place by another worker, from its origin.
func (l *Locations) Pinned(loc config.Location, path string, o Origin) (Reader, error) {
	if loc.Type != "s3" || !o.InPlace() {
		return nil, errors.New("storage: only an object of a versioned bucket is read in place")
	}
	return l.pinnedS3(loc, path, o)
}

// Record writes the outcome at the origin if the object is still the one that was read: tags for an s3 location, a
// move into the outcome directory for a volume.
func (l *Locations) Record(ctx context.Context, loc config.Location, path string, o Origin, r Outcome) error {
	if err := ValidPath(path); err != nil {
		return fail(ReasonRecordFailed, err)
	}
	switch {
	case loc.Type == "s3" && loc.Record == "tag":
		return l.tagS3(ctx, loc, path, o, r)
	case loc.Type == "volume" && loc.Record == "move":
		return l.moveVolume(ctx, loc, path, o, r)
	}
	return fail(ReasonRecordFailed, fmt.Errorf("a %s location cannot record by %s", loc.Type, loc.Record))
}

// Probe is whether each location answers: HeadBucket for an s3 location, a stat of a volume's directories.
func (l *Locations) Probe(ctx context.Context) map[string]bool {
	out := map[string]bool{}
	for name, loc := range l.Config().Locations {
		switch loc.Type {
		case "s3":
			out[name] = l.probeS3(ctx, loc)
		case "volume":
			out[name] = probeVolume(loc)
		}
	}
	return out
}

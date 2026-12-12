package worker

import (
	"context"
	"sync/atomic"

	"github.com/chitonscan/chitonscan/internal/pipeline"
)

// HashSets holds the hash sets in use, for pipeline. The administrators' lists come with the blocklist apply; until
// then none is held.
type HashSets struct {
	dbDir  string
	pua    func() bool
	engine atomic.Pointer[pipeline.EngineHashes]
}

// NewHashSets returns sets that are empty until Load. pua says whether the PUA signatures are read.
func NewHashSets(dbDir string, pua func() bool) *HashSets { return &HashSets{dbDir: dbDir, pua: pua} }

// Load reads the engine's sets from the databases; on an error the sets in use stay.
func (h *HashSets) Load(ctx context.Context) error {
	set, err := pipeline.LoadEngineHashes(ctx, h.dbDir, h.pua())
	if err != nil {
		return err
	}
	h.engine.Store(set)
	return nil
}

// Engine looks an artefact up in the engine's hash signatures.
func (h *HashSets) Engine(size int64, hashes pipeline.Hashes) (signature string, pua, ok bool) {
	set := h.engine.Load()
	if set == nil {
		return "", false, false
	}
	return set.Engine(size, hashes)
}

// Blocklist looks an artefact up in the administrators' lists.
func (h *HashSets) Blocklist(int64, string) (string, bool) { return "", false }

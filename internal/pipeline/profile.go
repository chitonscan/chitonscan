package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/chitonscan/chitonscan/internal/config"
)

// Profile names everything a verdict depends on besides the content, so that a cached verdict is only reused by a
// worker that would reach it the same way: the first 16 hex characters of a SHA-256 over the system design's list, each
// value written with its name, so that adding one later changes every profile once.
func Profile(s config.Settings, version, engineVersion, signatureVersion string, blocklistVersion int64,
	tools map[string]string) string {
	h := sha256.New()
	write := func(name string, value any) {
		// %q for each, so that no value can run into the next name.
		_, _ = io.WriteString(h, fmt.Sprintf("%q=%q\n", name, fmt.Sprint(value)))
	}
	categories := slices.Sorted(slices.Values(s.ScanPUACategories))

	write("version", version)
	write("signature_version", signatureVersion)
	write("scan.pua", s.ScanPUA)
	write("scan.pua_categories", fmt.Sprintf("%q", categories))
	write("archive.depth", s.ArchiveDepth)
	write("archive.entries", s.ArchiveEntries)
	write("archive.size", int64(s.ArchiveSize))
	write("archive.ratio", s.ArchiveRatio)
	write("archive.ratio_after", int64(s.ArchiveRatioAfter))
	write("archive.decoder_memory", int64(s.ArchiveDecoderMemory))
	write("archive.walk_above", int64(s.ArchiveWalkAbove))
	write("scan.max_file_bytes", int64(s.ScanMaxFileBytes))
	write("scan.chunk_size", int64(s.ScanChunkSize))
	write("scan.chunk_overlap", int64(s.ScanChunkOverlap))
	write("scan.exec_policy", s.ScanExecPolicy)
	write("scan.exec_max_bytes", int64(s.ScanExecMaxBytes))
	write("scan.embedded_max_bytes", int64(s.ScanEmbeddedMaxBytes))
	write("blocklist_version", blocklistVersion)
	for _, name := range slices.Sorted(maps.Keys(tools)) {
		write("tool."+name, tools[name])
	}
	write("engine_version", engineVersion)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

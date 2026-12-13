package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
)

// The files clamd-config writes follow the system design's table, and the worker reads back the settings they were
// written from.
func TestClamdFiles(t *testing.T) {
	dep := &config.Deployment{}
	dep.Worker.Slots = 6
	s := config.Defaults()
	s.ScanMaxFileBytes, s.ScanChunkSize, s.ScanChunkOverlap = 100<<20, 98<<20, 2<<20
	s.ScanEngineTimeout = config.Duration(10 * time.Minute)
	s.ArchiveDepth, s.ArchiveEntries = 7, 500
	s.ScanPUA, s.ScanPUACategories = true, []string{"Win", "Doc"}

	dir := t.TempDir()
	if _, err := workerValues(dir); err == nil {
		t.Error("a worker without values.json starts")
	}
	if err := writeClamdFiles(dir, dep, s); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(filepath.Join(dir, clamdConfName)) //nolint:gosec // just written
	if err != nil {
		t.Fatal(err)
	}
	want := `LocalSocket /run/clamd/clamd.sock
DatabaseDirectory /var/lib/clamav
MaxFileSize 104857600
MaxScanSize 4293918720
StreamMaxLength 104857600
MaxRecursion 7
MaxFiles 500
DetectPUA yes
IncludePUA Win
IncludePUA Doc
AlertExceedsMax yes
AlertEncryptedArchive yes
SelfCheck 600
MaxThreads 6
MaxScanTime 600000
`
	if string(conf) != want {
		t.Errorf("clamd.conf:\n%s\nwant:\n%s", conf, want)
	}

	values, err := workerValues(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := config.NewReloader(config.RoleWorker, dep, nil, nil, slog.New(slog.DiscardHandler))
	if err := r.Pin(values); err != nil {
		t.Errorf("the worker cannot use values.json: %v\n%s", err, values)
	}
	// The worker waits for its clamd's MaxScanTime and the margin.
	if got, err := engineCeiling(values); err != nil || got != 10*time.Minute+30*time.Second {
		t.Errorf("ceiling %v, %v", got, err)
	}

	// Without PUA no category is written; an entry that would add a line of its own is refused.
	s.ScanPUA = false
	if conf, err := clamdConf(dep, s); err != nil || strings.Contains(string(conf), "IncludePUA") || !strings.Contains(string(conf), "DetectPUA no") {
		t.Errorf("without PUA: %v\n%s", err, conf)
	}
	s.ScanPUA, s.ScanPUACategories = true, []string{"Win\nLocalSocket /tmp/x"}
	if _, err := clamdConf(dep, s); err == nil {
		t.Error("a category with a line break was written")
	}
}

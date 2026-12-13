package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/db"
)

// The files clamd-config writes: clamd's configuration, and the restart settings it was written from, which the
// worker uses in place of the database's.
const (
	clamdConfName = "clamd.conf"
	valuesName    = "values.json"
)

// clamdConfig is chitond clamd-config, run in the worker pod's init container.
func clamdConfig(ctx context.Context, e env, args []string) error {
	if _, err := e.parse(flag.NewFlagSet("clamd-config", flag.ContinueOnError), args, "clamd-config", 0); err != nil {
		return err
	}
	if err := e.as(config.RoleWorker, "clamd-config"); err != nil {
		return err
	}
	dep, log, pool, err := e.open(ctx, true)
	if err != nil {
		return err
	}
	defer pool.Close()
	raw, err := db.NewConfigSource(pool).Load(ctx, e.role)
	if err != nil {
		return err
	}
	snapshot, broken, err := config.Build(raw, dep, log)
	if err != nil {
		return err
	}
	if len(broken) > 0 {
		return fmt.Errorf("the configuration breaks rule %s: %s", broken[0].Rule, broken[0].Message)
	}
	if err := writeClamdFiles(config.ClamdConfigDir, dep, snapshot.Settings); err != nil {
		return err
	}
	log.Info("clamd's configuration written")
	return nil
}

// writeClamdFiles writes clamd.conf and values.json into dir.
func writeClamdFiles(dir string, dep *config.Deployment, s config.Settings) error {
	conf, err := clamdConf(dep, s)
	if err != nil {
		return err
	}
	values, err := config.RestartValues(s)
	if err != nil {
		return err
	}
	for name, content := range map[string][]byte{clamdConfName: conf, valuesName: append(values, '\n')} {
		// Readable by clamd, which may run as another user; nothing here is secret.
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil { //nolint:gosec // as above
			return err
		}
	}
	return nil
}

// clamdConf is clamd's configuration, as the system design's table gives it (security, clamd).
func clamdConf(dep *config.Deployment, s config.Settings) ([]byte, error) {
	var b strings.Builder
	set := func(key string, value any) { _, _ = fmt.Fprintf(&b, "%s %v\n", key, value) }
	yesNo := map[bool]string{true: "yes", false: "no"}
	set("LocalSocket", config.ClamdSocket)
	set("DatabaseDirectory", config.ClamdDBDir)
	set("MaxFileSize", int64(s.ScanMaxFileBytes))
	set("MaxScanSize", int64(config.ClamdMaxScanSize))
	set("StreamMaxLength", int64(s.ScanMaxFileBytes))
	set("MaxRecursion", s.ArchiveDepth)
	set("MaxFiles", s.ArchiveEntries)
	set("DetectPUA", yesNo[s.ScanPUA])
	if s.ScanPUA {
		for _, category := range s.ScanPUACategories {
			// A line break would add a setting of its own.
			if category == "" || strings.ContainsAny(category, " \t\r\n") {
				return nil, errors.New("scan.pua_categories holds an entry that is not a category")
			}
			set("IncludePUA", category)
		}
	}
	set("AlertExceedsMax", "yes")
	set("AlertEncryptedArchive", "yes")
	set("SelfCheck", 600)
	set("MaxThreads", dep.Worker.Slots)
	set("MaxScanTime", time.Duration(s.ScanEngineTimeout).Milliseconds())
	return []byte(b.String()), nil
}

// engineCeiling is how long the worker waits for one reply of clamd's: the scan.engine_timeout in values, which its
// clamd was configured with, and the margin.
func engineCeiling(values []byte) (time.Duration, error) {
	var s config.Settings
	if err := json.Unmarshal(values, &s); err != nil {
		return 0, fmt.Errorf("%s: %w", valuesName, err)
	}
	return time.Duration(s.ScanEngineTimeout) + config.ClamdReplyMargin, nil
}

// workerValues reads the values.json beside clamd's configuration in dir.
func workerValues(dir string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(dir, valuesName)) //nolint:gosec // a fixed place
	if err != nil {
		return nil, fmt.Errorf("the worker needs the values chitond clamd-config wrote: %w", err)
	}
	if !json.Valid(b) {
		return nil, fmt.Errorf("%s is not JSON", filepath.Join(dir, valuesName))
	}
	return b, nil
}

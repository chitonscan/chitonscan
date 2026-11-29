package pipeline

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/queue"
)

// FR-30: with exceptions on, an approver can accept one password-protected archive, on record: the exact bytes, for one
// consumer, for a limited time. Anything else about the record, or no record, and it is rejected as before.

type fakeWaivers struct {
	mu      sync.Mutex
	records map[string]queue.Waiver
	err     error
}

func (f *fakeWaivers) Waiver(_ context.Context, scope, sha string) (queue.Waiver, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return queue.Waiver{}, false, f.err
	}
	w, ok := f.records[scope+":"+sha]
	return w, ok, nil
}

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// grant is a record as the console writes it, valid at now for days.
func grant(now time.Time, days int) queue.Waiver {
	return queue.Waiver{Ref: "SEC-1234", Reason: "a vendor's licence file", Ack: "v1", By: "approver@example.com", At: now, Expires: now.Add(time.Duration(days) * 24 * time.Hour)}
}

func encZip() []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	entryZip(zw, "secret.txt", []byte("abcd"), true)
	_ = zw.Close()
	return b.Bytes()
}

// runExcepted runs data with the given exceptions, in the consumer "entrepot".
func runExcepted(t *testing.T, data []byte, records map[string]queue.Waiver, mod func(*config.Worker)) (Result, *fixture) {
	t.Helper()
	f := archiveFixture(t, func(c *config.Worker) {
		c.Waivers, c.WaiverMaxDays = true, 30
		if mod != nil {
			mod(c)
		}
	})
	f.p.Waivers = &fakeWaivers{records: records}
	f.serve("/x", data)
	return f.runJob(Job{Key: "k1", ArtefactURL: f.srv.URL + "/x?token=secret-token", Name: "lodash", Version: "4.17.20", Scope: "entrepot"}), f
}

func wantAccepted(t *testing.T, res Result, pkg, ref string) {
	t.Helper()
	if res.Outcome != Clean || res.Accepted == nil || res.Accepted.Ref != ref || res.Verdict != nil ||
		!strings.Contains(res.Body, `"vulnId":"ChitonScan.EncryptedArchiveAccepted","severity":"medium","package":"`+pkg+`"`) ||
		!strings.Contains(res.Body, "Accepted without inspection: password-protected archive (exception "+ref+")") {
		t.Fatalf("outcome %s, accepted %+v, body %s\nwant accepted under %s for %s, not cached", res.Outcome, res.Accepted, res.Body, ref, pkg)
	}
}

func TestWaiverAcceptsAnArchiveWithinTheLimit(t *testing.T) {
	data := encZip()
	now := time.Unix(1_700_000_000, 0) // the fixture's clock
	res, _ := runExcepted(t, data, map[string]queue.Waiver{"entrepot:" + digest(data): grant(now, 7)}, func(c *config.Worker) { c.MaxFileBytes = 1 << 20 })
	wantAccepted(t, res, "lodash", "SEC-1234")
}

// Anything short of a good record for these bytes and this consumer is a rejection, whatever else is true.
func TestWaiverRefusals(t *testing.T) {
	data := encZip()
	now := time.Unix(1_700_000_000, 0) // the fixture's clock
	good := grant(now, 7)
	withdraw := func(w queue.Waiver) queue.Waiver { return w }
	noAck, expired, tooLong := good, good, good
	noAck.Ack = ""
	expired.Expires = now.Add(-time.Hour)
	tooLong.Expires = now.Add(40 * 24 * time.Hour)
	for name, tc := range map[string]struct {
		records map[string]queue.Waiver
		mod     func(*config.Worker)
	}{
		"no record":          {nil, nil},
		"another consumer":   {map[string]queue.Waiver{"someone-else:" + digest(data): good}, nil},
		"another digest":     {map[string]queue.Waiver{"entrepot:" + digest([]byte("other")): good}, nil},
		"no acceptance":      {map[string]queue.Waiver{"entrepot:" + digest(data): withdraw(noAck)}, nil},
		"expired":            {map[string]queue.Waiver{"entrepot:" + digest(data): expired}, nil},
		"over the maximum":   {map[string]queue.Waiver{"entrepot:" + digest(data): tooLong}, nil},
		"the feature is off": {map[string]queue.Waiver{"entrepot:" + digest(data): good}, func(c *config.Worker) { c.Waivers = false }},
	} {
		t.Run(name, func(t *testing.T) {
			mod := func(c *config.Worker) {
				c.MaxFileBytes = 1 << 20
				if tc.mod != nil {
					tc.mod(c)
				}
			}
			res, _ := runExcepted(t, data, tc.records, mod)
			wantRejected(t, res, "lodash")
		})
	}
	// A record that cannot be read is not an exception: the failure is in the safe direction.
	f := archiveFixture(t, func(c *config.Worker) { c.Waivers, c.WaiverMaxDays, c.MaxFileBytes = true, 30, 1<<20 })
	f.p.Waivers = &fakeWaivers{err: errors.New("valkey is down")}
	f.serve("/x", data)
	wantRejected(t, f.runJob(Job{Key: "k1", ArtefactURL: f.srv.URL + "/x?token=secret-token", Name: "lodash", Scope: "entrepot"}), "lodash")
}

// Above the file limit the extractor skips the encrypted entry and scans the rest, so an infection beside it is still found.
func TestWaiverScansTheRestOfAnArchive(t *testing.T) {
	build := func(extra ...ent) []byte {
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		entryZip(zw, "secret.bin", []byte("abcd"), true)
		for _, e := range extra {
			entryZip(zw, e.name, e.data, false)
		}
		_ = zw.Close()
		return b.Bytes()
	}
	now := time.Unix(1_700_000_000, 0) // the fixture's clock
	for _, m := range []string{"inline", "unpack"} {
		t.Run(m, func(t *testing.T) {
			clean := build(ent{name: "fill", data: filler(20 << 10)})
			bad := build(ent{name: "fill", data: filler(20 << 10)}, ent{name: "m", data: marker()})
			run := func(data []byte) Result {
				records := map[string]queue.Waiver{"entrepot:" + digest(data): grant(now, 7)}
				if m == "inline" {
					res, _ := runExcepted(t, data, records, nil)
					return res
				}
				f, q := unpackFixture(t, func(c *config.Worker) { c.Waivers, c.WaiverMaxDays = true, 30 })
				f.p.Waivers = &fakeWaivers{records: records}
				res := f.unpackJob("/x", data, q)
				return res
			}
			wantAccepted(t, run(clean), "lodash!secret.bin", "SEC-1234")
			wantInfected(t, run(bad), "lodash!m")
		})
	}
}

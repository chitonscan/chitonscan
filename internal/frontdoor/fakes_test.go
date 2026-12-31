package frontdoor

import (
	"context"
	"crypto/md5"  //nolint:gosec // as the store's hashes
	"crypto/sha1" //nolint:gosec // as the store's hashes
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/inspect"
	"github.com/chitonscan/chitonscan/internal/netguard"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
	"github.com/chitonscan/chitonscan/internal/storage"
	"github.com/chitonscan/chitonscan/internal/store"
)

// fake is every dependency of the server, keeping what it was told, so that a test can see what is left behind.
type fake struct {
	mu sync.Mutex

	principals map[string]identity.Principal // by bearer token, or by session cookie
	fail       map[string]error              // by method name

	jobs      map[string]*queue.Job
	passwords map[string][]string
	tasks     []queue.Task
	rows      map[string]*records.Scan
	objects   map[string][]byte
	waiters   map[string][]chan struct{}
	idem      map[string]string // owner and job id to scan id
	progress  map[string]queue.Progress

	// onEnqueue plays the worker: it runs when a prepare task is queued.
	onEnqueue func(f *fake, id string)
	// onPut runs when the store has read the whole body, before it answers.
	onPut func(f *fake, id string)
}

func newFake() *fake {
	return &fake{
		principals: map[string]identity.Principal{
			"alice":      {Kind: identity.KindPersonal, UserID: "u-alice", TokenID: "t-alice", Name: "ident-alice"},
			"bob":        {Kind: identity.KindPersonal, UserID: "u-bob", TokenID: "t-bob", Name: "ident-bob"},
			"team":       {Kind: identity.KindGroup, GroupID: "g-team", TokenID: "t-team", Name: "ident-team"},
			"session":    {Kind: identity.KindSession, UserID: "u-alice", Name: "alice"},
			"bobsession": {Kind: identity.KindSession, UserID: "u-bob", Name: "bob"},
			"change":     {Kind: identity.KindSession, UserID: "u-alice", Name: "alice", PasswordChange: true},
			"mfa":        {Kind: identity.KindSession, UserID: "u-alice", Name: "alice", MFAPending: true},
		},
		fail: map[string]error{}, jobs: map[string]*queue.Job{}, passwords: map[string][]string{},
		rows: map[string]*records.Scan{}, objects: map[string][]byte{}, waiters: map[string][]chan struct{}{},
		idem: map[string]string{}, progress: map[string]queue.Progress{},
	}
}

func (f *fake) failure(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fail[name]
}

func (f *fake) Authenticate(r *http.Request) (identity.Principal, error) {
	if err := f.failure("Authenticate"); err != nil {
		return identity.Principal{}, err
	}
	name := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if c, err := r.Cookie(identity.CookieName); name == "" && err == nil {
		name = c.Value
	}
	p, ok := f.principals[name]
	if !ok {
		return p, identity.ErrInvalidCredentials
	}
	return p, nil
}

func (f *fake) CanSubmit(_ context.Context, p identity.Principal, group string) (identity.Owner, error) {
	if err := f.failure("CanSubmit"); err != nil {
		return identity.Owner{}, err
	}
	if p.Kind == identity.KindGroup {
		return identity.Owner{Group: p.GroupID}, nil
	}
	if group != "" {
		return identity.Owner{ID: p.UserID, Group: "g-" + group}, nil
	}
	return identity.Owner{ID: p.UserID}, nil
}

// Offering is who storage is offered to: alice, in the group g-team with the group's token, and bob, in none.
func (f *fake) ViewableGroups(_ context.Context, p identity.Principal) ([]string, error) {
	if err := f.failure("ViewableGroups"); err != nil {
		return nil, err
	}
	switch {
	case p.Kind == identity.KindGroup:
		return []string{p.GroupID}, nil
	case p.UserID == "u-alice":
		return []string{"g-team"}, nil
	}
	return nil, nil
}

func (f *fake) LatestSignatureVersion(_ context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var best *records.Scan
	for _, r := range f.rows {
		if r.SignatureVersion != nil && r.CompletedAt != nil && (best == nil || r.CompletedAt.After(*best.CompletedAt)) {
			best = r
		}
	}
	if best == nil {
		return "", nil
	}
	return *best.SignatureVersion, nil
}

func (f *fake) AdmittedCount(_ context.Context) (int64, error) {
	if err := f.failure("AdmittedCount"); err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return int64(len(f.jobs)), nil
}

func (f *fake) Corrections(context.Context, string) (records.Corrected, error) {
	return records.Corrected{}, nil
}

// LatestBySHA256 is the newest completed row with the hash that the user owns or a group of the caller's has.
func (f *fake) LatestBySHA256(_ context.Context, sha, user string, groups []string) (*records.Scan, error) {
	if err := f.failure("LatestBySHA256"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var best *records.Scan
	for _, r := range f.rows {
		mine := user != "" && r.UserID != nil && *r.UserID == user ||
			r.GroupID != nil && slices.Contains(groups, *r.GroupID)
		if r.State != "completed" || r.SHA256 == nil || *r.SHA256 != sha || !mine {
			continue
		}
		if best == nil || r.CompletedAt.After(*best.CompletedAt) {
			best = r
		}
	}
	if best == nil {
		return nil, records.ErrNotFound
	}
	c := *best
	return &c, nil
}

func (f *fake) Offering(_ context.Context, p identity.Principal) (string, []string, error) {
	if err := f.failure("Offering"); err != nil {
		return "", nil, err
	}
	switch {
	case p.Kind == identity.KindGroup:
		return "", []string{p.GroupID}, nil
	case p.UserID == "u-alice":
		return "alice", []string{"g-team"}, nil
	}
	return "bob", nil, nil
}

// CanView lets a user see their own scans and those of the group g-team, which alice and the group's token are in.
func (f *fake) CanView(_ context.Context, p identity.Principal, s identity.ScanRef) error {
	if err := f.failure("CanView"); err != nil {
		return err
	}
	if s.UserID != "" && s.UserID == p.UserID || s.GroupID == "g-team" && (p.UserID == "u-alice" || p.GroupID == "g-team") {
		return nil
	}
	return identity.ErrPermissionInsufficient
}

func (f *fake) IsSubmitter(p identity.Principal, s identity.ScanRef) bool {
	if p.Kind == identity.KindGroup {
		return s.UserID == "" && s.GroupID == p.GroupID
	}
	return s.UserID != "" && s.UserID == p.UserID
}

func (f *fake) Reserve(ctx context.Context, r queue.Reservation) error {
	if err := ctx.Err(); err != nil { // as a client of Valkey or PostgreSQL would
		return err
	}
	if err := f.failure("Reserve"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.JobID != "" {
		key := r.Owner + "/" + r.JobID
		if id, ok := f.idem[key]; ok {
			if f.jobs[id].Phase == queue.PhaseReserved {
				return queue.ErrInProgress
			}
			return &queue.DuplicateError{ScanID: id}
		}
		f.idem[key] = r.ScanID
	}
	j := r.Record
	j.Phase, j.Owner = queue.PhaseReserved, r.Owner
	f.jobs[r.ScanID] = &j
	return nil
}

// CheckURL is netguard's, with two hosts it refuses.
func (f *fake) CheckURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Scheme != "https" || u.Hostname() == "":
		return nil, netguard.ErrBadAddress
	case u.Hostname() == "bad.example":
		return nil, netguard.ErrBadAddress
	case u.Hostname() == "blocked.example":
		return nil, netguard.ErrHostNotAllowed
	}
	return u, nil
}

func (f *fake) Release(ctx context.Context, id string) error {
	if err := f.failure("Release"); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	j := f.jobs[id]
	switch {
	case j == nil:
		return queue.ErrNotFound
	case j.Outcome != "":
		return queue.ErrAlreadyDecided
	case j.Phase != queue.PhaseReserved:
		return queue.ErrPhase
	}
	delete(f.jobs, id)
	delete(f.passwords, id)
	for k, v := range f.idem {
		if v == id {
			delete(f.idem, k)
		}
	}
	return nil
}

func (f *fake) SetPhase(ctx context.Context, id string, ch queue.PhaseChange) error {
	if err := ctx.Err(); err != nil { // as a client of Valkey or PostgreSQL would
		return err
	}
	if err := f.failure("SetPhase"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	j := f.jobs[id]
	switch {
	case j == nil:
		return queue.ErrNotFound
	case j.Outcome != "":
		return queue.ErrAlreadyDecided
	case j.Phase != ch.From:
		return queue.ErrPhase
	}
	j.Phase, j.Stage, j.Task = ch.To, ch.Set.Stage, ch.Set.Task
	if len(ch.Passwords) > 0 {
		f.passwords[id] = ch.Passwords
	}
	j.SHA256, j.SHA1, j.MD5, j.Size, j.Entropy = ch.SHA256, ch.SHA1, ch.MD5, ch.Size, ch.Entropy
	if ch.Set.ETag != "" {
		j.Target, j.ETag = ch.Set.Target, ch.Set.ETag
	}
	return nil
}

func (f *fake) Decide(_ context.Context, id, outcome, reason string) error {
	if err := f.failure("Decide"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	j := f.jobs[id]
	switch {
	case j == nil:
		return queue.ErrNotFound
	case j.Outcome != "":
		return queue.ErrAlreadyDecided
	}
	j.Outcome, j.Reason = outcome, reason
	return nil
}

func (f *fake) Enqueue(ctx context.Context, t queue.Task) error {
	if err := ctx.Err(); err != nil { // as a client of Valkey or PostgreSQL would
		return err
	}
	if err := f.failure("Enqueue"); err != nil {
		return err
	}
	f.mu.Lock()
	f.tasks = append(f.tasks, t)
	work := f.onEnqueue
	f.mu.Unlock()
	if work != nil && t.Kind == queue.KindPrepare {
		work(f, t.ScanID)
	}
	return nil
}

func (f *fake) StorePasswords(_ context.Context, id string, passwords []string) error {
	if err := f.failure("StorePasswords"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.passwords[id] = passwords
	return nil
}

func (f *fake) Progress(_ context.Context, ids []string) (map[string]queue.Progress, error) {
	if err := f.failure("Progress"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]queue.Progress{}
	for _, id := range ids {
		if p, ok := f.progress[id]; ok {
			out[id] = p
		}
	}
	return out, nil
}

func (f *fake) Job(_ context.Context, id string) (*queue.Job, error) {
	if err := f.failure("Job"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if j := f.jobs[id]; j != nil {
		c := *j
		return &c, nil
	}
	return nil, nil
}

type fakeWaiter struct{ c chan struct{} }

func (w fakeWaiter) Wait(ctx context.Context) error {
	select {
	case <-w.c:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w fakeWaiter) Close() error { return nil }

func (f *fake) Subscribe(_ context.Context, id string) (queue.Waiter, error) {
	if err := f.failure("Subscribe"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c := make(chan struct{}, 1)
	f.waiters[id] = append(f.waiters[id], c)
	return fakeWaiter{c}, nil
}

// complete finishes a scan as a worker would: its row, and then word to those already listening.
func (f *fake) complete(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	row := f.rows[id]
	outcome, mode, coverage, now := queue.OutcomeInfected, "whole", "full", time.Now()
	row.State, row.Outcome, row.Mode, row.Coverage, row.CompletedAt = stateCompleted, &outcome, &mode, &coverage, &now
	row.Findings = []records.Finding{{Signature: "Eicar-Signature", Kind: "malware", Severity: "critical"}}
	for _, c := range f.waiters[id] {
		c <- struct{}{}
	}
}

func (f *fake) Insert(ctx context.Context, s *records.Scan) error {
	if err := ctx.Err(); err != nil { // as a client of Valkey or PostgreSQL would
		return err
	}
	if err := f.failure("Insert"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c := *s
	f.rows[s.ID] = &c
	return nil
}

func (f *fake) Delete(_ context.Context, id string) error {
	if err := f.failure("Delete"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.rows, id)
	return nil
}

func (f *fake) update(method, id string, change func(*records.Scan)) error {
	if err := f.failure(method); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	row := f.rows[id]
	if row == nil {
		return records.ErrNotFound
	}
	change(row)
	return nil
}

func (f *fake) SetResume(_ context.Context, id, url string) error {
	return f.update("SetResume", id, func(s *records.Scan) { s.Resume = &url })
}

func (f *fake) Get(_ context.Context, id string) (*records.Scan, error) {
	if err := f.failure("Get"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	row := f.rows[id]
	if row == nil {
		return nil, records.ErrNotFound
	}
	c := *row
	c.Findings = slices.Clone(row.Findings)
	return &c, nil
}

func (f *fake) Put(ctx context.Context, key string, r io.Reader, max int64) (store.Hashes, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	switch {
	case err != nil:
		return store.Hashes{}, err
	case int64(len(b)) > max:
		return store.Hashes{}, store.ErrTooLarge
	case ctx.Err() != nil:
		return store.Hashes{}, ctx.Err()
	}
	if err := f.failure("Put"); err != nil {
		return store.Hashes{}, err
	}
	f.stored(strings.Split(key, "/")[1], key, b)
	return hashesOf(b), nil
}

// stored keeps a body that was read whole, and runs onPut.
func (f *fake) stored(id, key string, b []byte) {
	f.mu.Lock()
	f.objects[key] = b
	done := f.onPut
	f.mu.Unlock()
	if done != nil {
		done(f, id)
	}
}

func hashesOf(b []byte) store.Hashes {
	s256, s1, m := sha256.Sum256(b), sha1.Sum(b), md5.Sum(b) //nolint:gosec // as the store's hashes
	var meter inspect.Meter
	_, _ = meter.Write(b)
	return store.Hashes{SHA256: s256[:], SHA1: s1[:], MD5: m[:], Size: int64(len(b)), Entropy: meter.Highest()}
}

// places is storage as the tests have it: the real rules for who is offered what, and tag locations kept in the fake's
// objects, under "tag/".
type places struct {
	*storage.Locations
	f *fake
}

func (p places) Store(ctx context.Context, _ config.Location, name, id string, body io.Reader, max int64) (
	storage.At, store.Hashes, error) {
	none := func(err error) (storage.At, store.Hashes, error) { return storage.At{}, store.Hashes{}, err }
	b, err := io.ReadAll(io.LimitReader(body, max+1))
	switch {
	case err != nil:
		return none(err)
	case int64(len(b)) > max:
		return none(store.ErrTooLarge)
	case ctx.Err() != nil:
		return none(ctx.Err())
	}
	if err := p.f.failure("Store"); err != nil {
		return none(err)
	}
	if name == "" {
		name = id
	}
	p.f.stored(id, "tag/"+name, b)
	return storage.At{URL: "http://s3/tagged", Credentials: "keys", Name: name, ETag: "e1"}, hashesOf(b), nil
}

func (p places) Delete(_ context.Context, at storage.At) error {
	p.f.mu.Lock()
	defer p.f.mu.Unlock()
	delete(p.f.objects, "tag/"+at.Name)
	return nil
}

func (f *fake) SetStored(_ context.Context, id string, at json.RawMessage) error {
	if err := f.failure("SetStored"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows[id].StoredAt = at
	return nil
}

func (f *fake) DeleteScan(_ context.Context, id string, _ bool) error {
	if err := f.failure("DeleteScan"); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.objects, "artefacts/"+id+"/original")
	return nil
}

// left is what the fake still holds: reservations, rows, objects and passwords.
func (f *fake) left() [4]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return [4]int{len(f.jobs), len(f.rows), len(f.objects), len(f.passwords)}
}

// Cancel is queue.Client.Cancel over the fake's own parts.
func (f *fake) Cancel(ctx context.Context, id, reason string) error {
	if err := f.Decide(ctx, id, queue.OutcomeFailed, reason); err != nil {
		return err
	}
	job, err := f.Job(ctx, id)
	if err != nil {
		return err
	}
	if job != nil && job.Phase != queue.PhaseReserved {
		_ = f.Enqueue(ctx, queue.Task{Kind: queue.KindFinish, ScanID: id})
	}
	return nil
}

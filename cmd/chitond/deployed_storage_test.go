//go:build deployed

// Storage locations as deployed (M5's exit test, docs/lld/main.md). An upload is moved or tagged in place by its
// result; an API upload may name a location; encrypted archives wait for a password, and a wrong one ends the scan
// Rejected, which goes to the unsure destination; a cancelled upload is held until its user places it; a group's
// administrator may not change where a location is; and a scan that waits for a password ends Failed when its user
// loses the group. A move to a volume is made by the copy worker, and an administrator's corrections and deletes act on
// the files (deployed_corrections_test.go). It runs the sign-in project (startIdentityStack) with a
// bucket, locations and keys of its own, in a compose project of its own, so none of the deployed tests may run
// together.
//
//	go test -tags deployed -timeout 30m -run '^TestDeployedStorage$' ./cmd/chitond
package main_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

const (
	archivePassword = "password" // the password of the archives
	// storageSettings is the corpus's limits and a password wait of 30 minutes, well above removalDeadline, so that a
	// user's removal is the only way the scan of check 6 ends.
	storageSettings = corpusSettings + `  scan.password_wait: 30m
`
	// storageLocations is applied once the project is up, since the group's id is not known before.
	storageLocations = `storage_locations:
  drop:
    group: %[1]s
    flow: move
    clean: &clean {url: "http://seaweedfs:8333/places/drop", credentials: keys}
    pua: *clean
    unsure: {url: "http://seaweedfs:8333/places/review", credentials: keys}
    infected: {url: "http://seaweedfs:8333/places/quarantine", credentials: keys}
  tagged:
    group: %[1]s
    flow: tag
    store: {url: "http://seaweedfs:8333/places/tagged", credentials: keys}
  kept:
    group: %[1]s
    flow: move
    clean: &volume {path: /srv/kept}
    pua: *volume
    unsure: *volume
    infected: delete
`
	copyHealth = "https://127.0.0.1:9095"
)

// s3Client is a client of the compose stack's S3 service, as its one identity.
func s3Client() *s3.Client {
	return s3.New(s3.Options{BaseEndpoint: aws.String("http://127.0.0.1:8333"), Region: "us-east-1", UsePathStyle: true,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "chitonscan", SecretAccessKey: "chitonscan-test-secret"}, nil
		})})
}

// bucket makes a bucket.
func bucket(t *testing.T, name string) {
	t.Helper()
	c := s3Client()
	var err error
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
		if _, err = c.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String(name)}); err == nil {
			return
		}
	}
	t.Fatalf("creating the bucket %s: %v", name, err)
}

// object returns what an object holds, and whether it exists.
func object(t *testing.T, bucket, key string) ([]byte, bool) {
	t.Helper()
	out, err := s3Client().GetObject(t.Context(), &s3.GetObjectInput{Bucket: &bucket, Key: &key})
	if err != nil {
		return nil, false
	}
	defer func() { _ = out.Body.Close() }()
	b, _ := io.ReadAll(out.Body)
	return b, true
}

// keys lists what is under a prefix.
func keys(t *testing.T, bucket, prefix string) []string {
	t.Helper()
	out, err := s3Client().ListObjectsV2(t.Context(), &s3.ListObjectsV2Input{Bucket: &bucket, Prefix: &prefix})
	if err != nil {
		t.Fatalf("listing %s/%s: %v", bucket, prefix, err)
	}
	var names []string
	for _, o := range out.Contents {
		names = append(names, aws.ToString(o.Key))
	}
	return names
}

// tags returns the tags of an object.
func tags(t *testing.T, bucket, key string) map[string]string {
	t.Helper()
	out, err := s3Client().GetObjectTagging(t.Context(), &s3.GetObjectTaggingInput{Bucket: &bucket, Key: &key})
	if err != nil {
		t.Fatalf("tags of %s/%s: %v", bucket, key, err)
	}
	m := map[string]string{}
	for _, tag := range out.TagSet {
		m[aws.ToString(tag.Key)] = aws.ToString(tag.Value)
	}
	return m
}

// sevenZip runs the inspector image's 7-Zip (the binary is 7z) through compose, as the test's own user so that the
// archives are the test's, in dir.
func sevenZip(t *testing.T, s stack, dir string, args ...string) {
	t.Helper()
	all := append([]string{"run", "--rm", "-T", "--no-deps", "--user", strconvID(), "-v", dir + ":/w", "-w", "/w",
		"--entrypoint", "7z", "inspector"}, args...)
	if out, err := s.command(t.Context(), all...).CombinedOutput(); err != nil {
		t.Fatalf("7z %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func strconvID() string { return strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()) }

// shown is a scan as the UI API gives it.
type shown struct {
	Scan struct {
		ID        string `json:"id"`
		State     string `json:"state"`
		Outcome   string `json:"outcome"`
		Reason    string `json:"reason"`
		Placement string `json:"placement"`
	} `json:"scan"`
	PlacedTo        string        `json:"placedTo"`
	PlacementReason string        `json:"placementReason"`
	CanAct          bool          `json:"canAct"`
	Destinations    []destination `json:"destinations"`
}

type destination struct {
	Storage string `json:"storage"`
	To      string `json:"to"`
}

// show reads a scan as the user sees it.
func (m *gatewayClient) show(id string) shown {
	m.t.Helper()
	status, body := m.do(m.user, http.MethodGet, "/ui/api/scans/"+id, nil, nil)
	if status != http.StatusOK {
		m.t.Fatalf("scan %s: %d %s", id, status, body)
	}
	var d shown
	if err := json.Unmarshal(body, &d); err != nil {
		m.t.Fatal(err)
	}
	return d
}

// scanUntil waits until the scan, as the user sees it, is as ok says.
func (m *gatewayClient) scanUntil(output func() string, id, what string, d time.Duration, ok func(shown) bool) shown {
	m.t.Helper()
	var last shown
	until(m.t, d, what, func() string { return fmt.Sprintf("the scan was %+v\n%s", last, output()) },
		func() bool { last = m.show(id); return ok(last) })
	return last
}

// upload sends a file as the dashboard does, to a location, and returns the scan's id.
func (m *gatewayClient) upload(location, name string, content []byte) string {
	m.t.Helper()
	return m.submitted(m.user, "async=true&group="+directoryGroup+"&storage="+location+"&name="+name, content, nil)
}

// submitted posts an upload that is accepted, and returns the scan's id.
func (m *gatewayClient) submitted(c *http.Client, query string, content []byte, header map[string]string) string {
	m.t.Helper()
	all := map[string]string{"Content-Type": "application/octet-stream"}
	maps.Copy(all, header)
	status, body := m.do(c, http.MethodPost, "/v1/scans?"+query, content, all)
	var out struct {
		ScanID string `json:"scanId"`
	}
	if status != http.StatusAccepted || json.Unmarshal(body, &out) != nil || out.ScanID == "" {
		m.t.Fatalf("uploading %s: %d %s", query, status, body)
	}
	return out.ScanID
}

// password gives a scan its password, as its submitter's session.
func (m *gatewayClient) password(id, password string) (int, string) {
	m.t.Helper()
	body, _ := json.Marshal(map[string]string{"password": password})
	status, out := m.do(m.user, http.MethodPost, "/v1/scans/"+id+"/password", body,
		map[string]string{"Content-Type": "application/json"})
	var p struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(out, &p)
	return status, p.Code
}

// events reads the user's events stream until the test ends, and keeps what it gets.
type events struct {
	mu  sync.Mutex
	got []string // "type scanId"
}

func (e *events) has(typ, id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Contains(e.got, typ+" "+id)
}

func (m *gatewayClient) stream(cancel context.Context) *events {
	m.t.Helper()
	e := &events{}
	req, err := http.NewRequestWithContext(cancel, http.MethodGet, m.public("/ui/api/events"), nil)
	if err != nil {
		m.t.Fatal(err)
	}
	c := &http.Client{Transport: m.user.Transport, Jar: m.user.Jar} // no timeout: the stream stays open
	resp, err := c.Do(req)                                          //nolint:bodyclose // the reader below closes it, when the stream ends
	if err != nil {
		m.t.Fatalf("the events stream: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		m.t.Fatalf("the events stream: %s", resp.Status)
	}
	go func() {
		defer func() { _ = resp.Body.Close() }()
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			data, ok := strings.CutPrefix(sc.Text(), "data: ")
			if !ok {
				continue
			}
			var ev struct{ Type, ScanID string }
			if json.Unmarshal([]byte(data), &ev) == nil {
				e.mu.Lock()
				e.got = append(e.got, ev.Type+" "+ev.ScanID)
				e.mu.Unlock()
			}
		}
	}()
	return e
}

func TestDeployedStorage(t *testing.T) {
	credentials := t.TempDir()
	write(t, filepath.Join(credentials, "keys"), `{"accessKey":"chitonscan","secretKey":"chitonscan-test-secret"}`)
	for path, mode := range map[string]os.FileMode{credentials: 0o755, filepath.Join(credentials, "keys"): 0o644} {
		if err := os.Chmod(path, mode); err != nil { //nolint:gosec // the containers run as another user
			t.Fatal(err)
		}
	}
	const dir = "storage: {credentials_dir: /etc/chitond-storage}\n"
	st := startIdentityStack(t, idOptions{project: "chitonscan-deployed-storage", settings: storageSettings,
		// config apply checks storage locations against s3.url, so the migrate role's file names the working bucket too.
		files: map[string]string{"migrate.yaml": "database: {url_file: /etc/chitond/migrate.url}\n" +
			"encryption: {key_file: /etc/chitond/key}\n" +
			"s3: {url: \"http://seaweedfs:8333/work\", credentials_file: /etc/chitond/s3}\n"},
		append:   map[string]string{"ingress.yaml": dir, "worker.yaml": dir},
		compose:  []string{"../../deploy/compose/compose.storage.yaml"},
		env:      []string{"DEPLOYED_CREDENTIALS=" + credentials},
		services: []string{"copy"},
		beforeApp: func(t *testing.T) {
			bucket(t, "places")
		}})
	s, output := st.s, st.output
	checkRole(t, st.health, copyHealth, "copy", "chitonscan", time.Minute, output("copy"))
	const deadline = 3 * time.Minute

	// The locations, all the group's.
	var group string
	if err := st.web.QueryRow(t.Context(), "SELECT id FROM groups WHERE name = $1", directoryGroup).Scan(&group); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(st.dir, "locations.yaml"), fmt.Sprintf(storageLocations, group))
	if err := os.Chmod(filepath.Join(st.dir, "locations.yaml"), 0o644); err != nil { //nolint:gosec // as above
		t.Fatal(err)
	}
	applied := time.Now()
	s.run(t, "run", "--rm", "-T", "config-apply", "config", "apply", "/etc/chitond/locations.yaml")
	for name, base := range map[string]string{"ingress": ingressHealth, "worker": workerHealth, "web-a": webHealthA,
		"web-b": webHealthB, "copy": copyHealth} {
		within(t, time.Minute, name+" reloaded the locations", output(name), func() bool {
			return readStatus(t, st.health, base).Config.LoadedAt.After(applied)
		})
	}

	tester, other := st.newGatewayClient(t), st.newGatewayClient(t)
	within(t, 2*time.Minute, "Dex answers", output("deployed-dex"), func() bool {
		resp, err := tester.send(tester.plain, http.MethodGet, "http://dex:5556/dex/.well-known/openid-configuration", nil, "")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	tester.signIn("tester", "password")
	other.signIn("other", "password")
	body, _ := json.Marshal(map[string]any{"label": "deployed storage test", "expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	status, made := tester.do(tester.user, http.MethodPost, "/ui/api/tokens", body, map[string]string{"Content-Type": "application/json"})
	var created struct {
		Token string `json:"token"`
	}
	if status != http.StatusCreated || json.Unmarshal(made, &created) != nil || created.Token == "" {
		t.Fatalf("making a token: %d %s", status, made)
	}

	// The archives, made with the 7-Zip of the inspector image. A ZIP with an AES-256 encrypted entry, and a 7-Zip
	// archive whose headers are encrypted too, so that it cannot even be listed without the password.
	arch := t.TempDir()
	if err := os.Chmod(arch, 0o755); err != nil { //nolint:gosec // the 7-Zip container runs as the test's user
		t.Fatal(err)
	}
	for name, text := range map[string]string{"a.txt": "the first archive's secret\n", "b.txt": "the second archive's secret\n",
		"c.txt": "the third archive's secret\n", "d.txt": "the revoked archive's secret\n",
		"e.txt": "the cancelled archive's secret\n"} {
		if err := os.WriteFile(filepath.Join(arch, name), []byte(text), 0o644); err != nil { //nolint:gosec // test data
			t.Fatal(err)
		}
	}
	sevenZip(t, s, arch, "a", "-tzip", "-mem=AES256", "-p"+archivePassword, "first.zip", "a.txt")
	sevenZip(t, s, arch, "a", "-t7z", "-mhe=on", "-p"+archivePassword, "second.7z", "b.txt")
	sevenZip(t, s, arch, "a", "-tzip", "-mem=AES256", "-p"+archivePassword, "third.zip", "c.txt")
	sevenZip(t, s, arch, "a", "-tzip", "-mem=AES256", "-p"+archivePassword, "revoked.zip", "d.txt")
	sevenZip(t, s, arch, "a", "-tzip", "-mem=AES256", "-p"+archivePassword, "cancel.zip", "e.txt")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(arch, name)) //nolint:gosec // the test's own path
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// 6, begun first. `other` uploads an encrypted archive and, once it waits for its password, is removed from the
	// directory group. The provider shows it, and the recheck acts on it, within removalDeadline, while checks 1 to 5 run.
	revokedID := other.upload("drop", "revoked.zip", read("revoked.zip"))
	other.scanUntil(output("worker"), revokedID, "other's scan waits for its password", deadline,
		func(d shown) bool { return d.Scan.State == "awaiting_password" })
	removed := time.Now()
	tester.ldapmodify("dn: cn=" + directoryGroup + ",ou=groups,dc=example,dc=org\nchangetype: modify\ndelete: member\n" +
		"member: uid=other,ou=people,dc=example,dc=org\n")

	done := func(id, what string) shown {
		t.Helper()
		return tester.scanUntil(output("worker"), id, what, deadline, func(d shown) bool { return d.Scan.Placement == "done" })
	}
	empty := func(id string) {
		t.Helper()
		if left := keys(t, "work", "artefacts/"+id+"/"); len(left) != 0 {
			t.Errorf("the working bucket holds %v for scan %s", left, id)
		}
	}
	at := func(key string, want []byte) {
		t.Helper()
		if got, ok := object(t, "places", key); !ok || !bytes.Equal(got, want) {
			t.Errorf("places/%s: %q (%v)", key, got, ok)
		}
	}
	absent := func(key string) {
		t.Helper()
		if _, ok := object(t, "places", key); ok {
			t.Errorf("places/%s is there", key)
		}
	}

	// 1. Move follows the result, and a name that is taken gets the scan id.
	clean, second := []byte("a clean file for the clean destination\n"), []byte("another one of the same name\n")
	cleanID := tester.upload("drop", "clean-1.txt", clean)
	d := done(cleanID, "the clean upload is moved")
	if d.Scan.Outcome != "clean" || d.PlacedTo != "drop" {
		t.Errorf("the clean upload: outcome %q placed to %q", d.Scan.Outcome, d.PlacedTo)
	}
	at("drop/clean-1.txt", clean)
	againID := tester.upload("drop", "clean-1.txt", second)
	done(againID, "the second of the name is moved")
	at("drop/clean-1.txt", clean)
	at("drop/clean-1-"+againID+".txt", second)
	eicarID := tester.upload("drop", "eicar-1.txt", []byte(eicarText))
	if d = done(eicarID, "the infected upload is moved"); d.Scan.Outcome != "infected" {
		t.Errorf("the infected upload: outcome %q", d.Scan.Outcome)
	}
	at("quarantine/eicar-1.txt", []byte(eicarText))
	absent("drop/eicar-1.txt")
	for _, id := range []string{cleanID, againID, eicarID} {
		empty(id)
	}

	// 2. Tag in place: a clean file stays with its four tags, and EICAR is deleted.
	tagged := []byte("a clean file kept where it was written\n")
	taggedID := tester.upload("tagged", "kept.txt", tagged)
	done(taggedID, "the upload is tagged")
	at("tagged/kept.txt", tagged)
	if got := tags(t, "places", "tagged/kept.txt"); len(got) != 4 || got["chitonscan:outcome"] != "clean" ||
		got["chitonscan:scan"] != taggedID || got["chitonscan:sha256"] != digest(tagged) || got["chitonscan:signatures"] != "" {
		t.Errorf("tags %v", got)
	}
	eicarID = tester.upload("tagged", "eicar-2.txt", []byte(eicarText))
	if d = done(eicarID, "the infected upload is deleted"); d.Scan.Outcome != "infected" || d.PlacedTo != "" {
		t.Errorf("the infected upload: outcome %q placed to %q", d.Scan.Outcome, d.PlacedTo)
	}
	absent("tagged/eicar-2.txt")

	// 3. An API upload: one that names a location is placed, and one that names none is only scanned.
	bearer := map[string]string{"Authorization": "Bearer " + created.Token}
	api := []byte("a clean file sent with a token\n")
	apiID := tester.submitted(tester.plain, "async=true&group="+directoryGroup+"&storage=drop&name=api.txt", api, bearer)
	done(apiID, "the API upload is moved")
	at("drop/api.txt", api)
	plainID := tester.submitted(tester.plain, "async=true&group="+directoryGroup+"&name=plain.txt",
		[]byte("a clean file that names no location\n"), bearer)
	tester.scanUntil(output("worker"), plainID, "the upload with no location is scanned", deadline,
		func(d shown) bool { return d.Scan.State == "completed" && d.Scan.Placement == "none" })

	// 4. Encrypted archives wait for their password, and a wrong one ends the scan Rejected, to the unsure destination.
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	seen := tester.stream(ctx)
	ids := map[string]string{"first.zip": "", "second.7z": "", "third.zip": ""}
	for name := range ids {
		ids[name] = tester.upload("drop", name, read(name))
	}
	for name, id := range ids {
		tester.scanUntil(output("worker"), id, name+" waits for its password", deadline,
			func(d shown) bool { return d.Scan.State == "awaiting_password" })
		until(t, time.Minute, "password_required for "+name, output("web-a"), func() bool { return seen.has("password_required", id) })
	}
	for _, name := range []string{"first.zip", "second.7z"} {
		if status, code := tester.password(ids[name], archivePassword); status != http.StatusAccepted {
			t.Fatalf("the password for %s: %d %s", name, status, code)
		}
		if d = done(ids[name], name+" is scanned"); d.Scan.Outcome != "clean" {
			t.Errorf("%s: outcome %q", name, d.Scan.Outcome)
		}
		at("drop/"+name, read(name))
	}
	if status, code := tester.password(ids["third.zip"], "not-the-password"); status != http.StatusAccepted {
		t.Fatalf("the wrong password: %d %s", status, code)
	}
	d = done(ids["third.zip"], "the wrong password ends the scan")
	if d.Scan.Outcome != "rejected" || d.Scan.Reason != "encrypted_wrong_password" {
		t.Errorf("the wrong password: outcome %q reason %q", d.Scan.Outcome, d.Scan.Reason)
	}
	at("review/third.zip", read("third.zip"))
	absent("drop/third.zip")

	// 5. A cancelled upload is held, and its user places it.
	heldID := tester.upload("drop", "cancel.zip", read("cancel.zip"))
	tester.scanUntil(output("worker"), heldID, "the upload waits for its password", deadline,
		func(d shown) bool { return d.Scan.State == "awaiting_password" })
	if status, out := tester.do(tester.user, http.MethodPost, "/v1/scans/"+heldID+"/cancel", nil, nil); status != http.StatusAccepted {
		t.Fatalf("the cancel: %d %s", status, out)
	}
	d = tester.scanUntil(output("worker"), heldID, "the upload is held", deadline,
		func(d shown) bool { return d.Scan.Placement == "held" })
	offers := slices.Contains(d.Destinations, destination{Storage: "drop", To: "keep"}) &&
		slices.Contains(d.Destinations, destination{Storage: "kept", To: "keep"})
	if !d.CanAct || !offers || len(d.Destinations) != 2 {
		t.Errorf("the held upload: canAct %v, destinations %+v", d.CanAct, d.Destinations)
	}
	if len(keys(t, "work", "artefacts/"+heldID+"/original")) != 1 {
		t.Error("a held upload keeps its original in the working bucket")
	}
	place, _ := json.Marshal(map[string]string{"storage": "drop"})
	asJSON := map[string]string{"Content-Type": "application/json"}
	if status, out := tester.do(tester.user, http.MethodPost, "/ui/api/scans/"+heldID+"/place", place, asJSON); status != http.StatusAccepted {
		t.Fatalf("the placing: %d %s", status, out)
	}
	done(heldID, "the held upload is placed")
	at("review/cancel.zip", read("cancel.zip"))
	empty(heldID)
	status, out := tester.do(tester.user, http.MethodPost, "/ui/api/scans/"+heldID+"/place", place, asJSON)
	if status != http.StatusConflict || !strings.Contains(string(out), "not_held") {
		t.Errorf("a second placing: %d %s", status, out)
	}

	// A group's administrator may not change where a location is.
	if _, err := st.web.Exec(t.Context(), `UPDATE memberships SET permission = 'admin' WHERE group_id = $1
		AND user_id = (SELECT id FROM users WHERE username = 'tester@dex:5556')`, group); err != nil {
		t.Fatal(err)
	}
	moved, _ := json.Marshal(map[string]any{"config": map[string]any{"group": group, "flow": "tag",
		"store": map[string]any{"url": "http://seaweedfs:8333/places/elsewhere", "credentials": "keys"}}})
	status, out = tester.do(tester.user, http.MethodPut, "/ui/api/storage/tagged", moved, asJSON)
	if status != http.StatusForbidden || !strings.Contains(string(out), "permission_insufficient") {
		t.Errorf("a group administrator changing a URL: %d %s", status, out)
	}

	// 7. A move to a volume. The worker does not mount the volume, so only the copy worker can have written there.
	onVolume := func(name string, want []byte) {
		t.Helper()
		to := filepath.Join(t.TempDir(), "copied")
		s.run(t, "cp", "copy:/srv/kept/"+name, to)
		if got, err := os.ReadFile(to); err != nil || !bytes.Equal(got, want) { //nolint:gosec // the test's own path
			t.Errorf("%s on the volume: %q (%v)", name, got, err)
		}
	}
	for i, content := range [][]byte{[]byte("a clean file for the volume\n"), []byte("another of its name\n")} {
		id := tester.upload("kept", "vol-1.txt", content)
		if d = done(id, "the upload is on the volume"); d.PlacedTo != "kept" {
			t.Errorf("placed to %q, want kept", d.PlacedTo)
		}
		name := "vol-1.txt"
		if i > 0 {
			name = "vol-1-" + id + ".txt"
		}
		onVolume(name, content)
		empty(id)
	}

	// 8 to 11, while the removal of check 6 is still showing at the provider.
	correctionsOfUploads(t, st, tester, done)

	// 6. The scan of the user who was removed ends Failed, permission_revoked, and its password is refused.
	var last shown
	until(t, max(removalDeadline-time.Since(removed), time.Minute), "other's scan ends",
		func() string { return fmt.Sprintf("the scan was %+v\n%s", last, s.logs("web-a", "web-b", "worker")) }, func() bool {
			last = other.show(revokedID)
			return last.Scan.State == "completed" && last.Scan.Outcome == "failed" && last.Scan.Reason == "permission_revoked"
		})
	if status, code := other.password(revokedID, archivePassword); status != http.StatusConflict || code != "not_awaiting_password" {
		t.Errorf("a password for the revoked scan: %d %q, want 409 not_awaiting_password", status, code)
	}

	for _, role := range []string{"web-a", "web-b", "worker", "ingress", "copy"} {
		code := s.stop(t, role)
		checkStopped(t, role, code, s.logs(role))
	}
}

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

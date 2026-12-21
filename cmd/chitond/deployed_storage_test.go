//go:build deployed

// Storage locations as deployed. An interactive upload is delivered to a location by its result; a delivery that
// fails is held and its user moves it; encrypted archives wait for a password, and a wrong one ends the scan Rejected
// and sends it to the unsure location; a reference in a versioned bucket is scanned in place and tagged, and one on a
// volume is moved with its record; and a scan that waits for a password ends Failed when its user loses the group. It
// runs the sign-in project (startIdentityStack) with the buckets, the locations and the volume of its own, in a
// compose project of its own, so none of the deployed tests may run together.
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
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

const (
	archivePassword = "password" // the password of the archives
	// storageSettings is the corpus's limits, a password wait of 30 minutes, well above removalDeadline, so that a user's removal is the
	// only way the scan of check 5 ends, and the storage locations. All are offered to both directory users by username
	// (the label the service gives an OIDC user: the provider's name and its host), since the group's id is not known
	// before the project starts.
	storageSettings = corpusSettings + `  scan.password_wait: 30m
storage_locations:
  drop: &drop
    type: s3
    url: http://seaweedfs:8333/places/drop
    deliver: true
    users: ["tester@dex:5556", "other@dex:5556"]
    unsure: review
    infected: quarantine
    credentials: &creds {accessKey: chitonscan, secretKey: chitonscan-test-secret}
  review:
    type: s3
    url: http://seaweedfs:8333/places/review
    deliver: true
    credentials: *creds
  quarantine:
    type: s3
    url: http://seaweedfs:8333/places/quarantine
    deliver: true
    credentials: *creds
  refs:
    type: s3
    url: http://seaweedfs:8333/refs
    reference: true
    record: tag
    users: ["tester@dex:5556"]
    credentials: *creds
  vol:
    type: volume
    path: /srv/vol
    reference: true
    record: move
    users: ["tester@dex:5556"]
    outcome_paths: {clean: clean, pua: pua, infected: infected, unsure: unsure}
`
)

// s3Client is a client of the compose stack's S3 service, as its one identity.
func s3Client() *s3.Client {
	return s3.New(s3.Options{BaseEndpoint: aws.String("http://127.0.0.1:8333"), Region: "us-east-1", UsePathStyle: true,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "chitonscan", SecretAccessKey: "chitonscan-test-secret"}, nil
		})})
}

// bucket makes a bucket, with versioning when asked: versioning is a bucket's, so a location read in place has one of
// its own.
func bucket(t *testing.T, name string, versioned bool) {
	t.Helper()
	c := s3Client()
	var err error
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
		if _, err = c.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String(name)}); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("creating the bucket %s: %v", name, err)
	}
	if versioned {
		if _, err := c.PutBucketVersioning(t.Context(), &s3.PutBucketVersioningInput{Bucket: aws.String(name),
			VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled}}); err != nil {
			t.Fatalf("versioning the bucket %s: %v", name, err)
		}
	}
}

// put stores an object and returns its version, which is empty in a bucket that is not versioned.
func put(t *testing.T, bucket, key string, body []byte) string {
	t.Helper()
	out, err := s3Client().PutObject(t.Context(), &s3.PutObjectInput{Bucket: &bucket, Key: &key, Body: bytes.NewReader(body)})
	if err != nil {
		t.Fatalf("putting %s/%s: %v", bucket, key, err)
	}
	return aws.ToString(out.VersionId)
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

// tags returns the tags of an object version.
func tags(t *testing.T, bucket, key, version string) map[string]string {
	t.Helper()
	in := &s3.GetObjectTaggingInput{Bucket: &bucket, Key: &key}
	if version != "" {
		in.VersionId = &version
	}
	out, err := s3Client().GetObjectTagging(t.Context(), in)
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
	PlacedTo        string `json:"placedTo"`
	PlacementReason string `json:"placementReason"`
	CanAct          bool   `json:"canAct"`
	Destinations    []struct {
		Storage string `json:"storage"`
		To      string `json:"to"`
	} `json:"destinations"`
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

// upload sends a file as the dashboard does, delivered to a location, and returns the scan's id.
func (m *gatewayClient) upload(location, name string, content []byte) string {
	m.t.Helper()
	status, body := m.do(m.user, http.MethodPost, "/v1/scans?async=true&group="+directoryGroup+"&storage="+location+"&name="+name,
		content, map[string]string{"Content-Type": "application/octet-stream"})
	var out struct {
		ScanID string `json:"scanId"`
	}
	if status != http.StatusAccepted || json.Unmarshal(body, &out) != nil || out.ScanID == "" {
		m.t.Fatalf("uploading %s: %d %s", name, status, body)
	}
	return out.ScanID
}

// reference submits a reference to an artefact in a location, with the token.
func (m *gatewayClient) reference(token, location, path string) string {
	m.t.Helper()
	body, _ := json.Marshal(map[string]string{"group": directoryGroup, "storage": location, "path": path})
	status, out := m.do(m.plain, http.MethodPost, "/v1/scans", body,
		map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json"})
	var r struct {
		ScanID string `json:"scanId"`
	}
	if status != http.StatusAccepted || json.Unmarshal(out, &r) != nil || r.ScanID == "" {
		m.t.Fatalf("the reference to %s/%s: %d %s", location, path, status, out)
	}
	return r.ScanID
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

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestDeployedStorage(t *testing.T) {
	vol := t.TempDir()
	for _, d := range []string{"", "inbox", "clean", "pua", "infected", "unsure"} {
		if err := os.MkdirAll(filepath.Join(vol, d), 0o777); err != nil { //nolint:gosec // the containers run as another user
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(vol, d), 0o777); err != nil { //nolint:gosec // as above
			t.Fatal(err)
		}
	}
	st := startIdentityStack(t, idOptions{project: "chitonscan-deployed-storage", settings: storageSettings,
		// config apply checks storage locations against s3.url, so the migrate role's file names the working bucket too.
		files: map[string]string{"migrate.yaml": "database: {url_file: /etc/chitond/migrate.url}\n" +
			"encryption: {key_file: /etc/chitond/key}\n" +
			"s3: {url: \"http://seaweedfs:8333/work\", credentials_file: /etc/chitond/s3}\n"},
		compose: []string{"../../deploy/compose/compose.storage.yaml"}, env: []string{"DEPLOYED_VOL=" + vol},
		beforeApp: func(t *testing.T) {
			bucket(t, "places", false)
			bucket(t, "refs", true)
		}})
	s, output := st.s, st.output
	const deadline = 3 * time.Minute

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
		"c.txt": "the third archive's secret\n", "d.txt": "the revoked archive's secret\n"} {
		if err := os.WriteFile(filepath.Join(arch, name), []byte(text), 0o644); err != nil { //nolint:gosec // test data
			t.Fatal(err)
		}
	}
	sevenZip(t, s, arch, "a", "-tzip", "-mem=AES256", "-p"+archivePassword, "first.zip", "a.txt")
	sevenZip(t, s, arch, "a", "-t7z", "-mhe=on", "-p"+archivePassword, "second.7z", "b.txt")
	sevenZip(t, s, arch, "a", "-tzip", "-mem=AES256", "-p"+archivePassword, "third.zip", "c.txt")
	sevenZip(t, s, arch, "a", "-tzip", "-mem=AES256", "-p"+archivePassword, "revoked.zip", "d.txt")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(arch, name)) //nolint:gosec // the test's own path
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// 5, begun first. `other` uploads an encrypted archive and, once it waits for its password, is removed from the
	// directory group. The provider shows it, and the recheck acts on it, within removalDeadline, while checks 1 to 4 run.
	revokedID := other.upload("drop", "revoked.zip", read("revoked.zip"))
	other.scanUntil(output("worker"), revokedID, "other's scan waits for its password", deadline,
		func(d shown) bool { return d.Scan.State == "awaiting_password" })
	removed := time.Now()
	tester.ldapmodify("dn: cn=" + directoryGroup + ",ou=groups,dc=example,dc=org\nchangetype: modify\ndelete: member\n" +
		"member: uid=other,ou=people,dc=example,dc=org\n")

	// 1. Delivery follows the result.
	clean := []byte("a clean file for the clean location\n")
	cleanID := tester.upload("drop", "clean-1.txt", clean)
	d := tester.scanUntil(output("worker"), cleanID, "the clean upload is delivered", deadline,
		func(d shown) bool { return d.Scan.Placement == "done" })
	if got, ok := object(t, "places", "drop/clean-1.txt"); !ok || !bytes.Equal(got, clean) || d.Scan.Outcome != "clean" ||
		d.PlacedTo != "drop" {
		t.Errorf("the clean upload: outcome %q placed to %q, object %q (%v)", d.Scan.Outcome, d.PlacedTo, got, ok)
	}
	eicarID := tester.upload("drop", "eicar-1.txt", []byte(eicarText))
	d = tester.scanUntil(output("worker"), eicarID, "the infected upload is delivered", deadline,
		func(d shown) bool { return d.Scan.Placement == "done" })
	if got, ok := object(t, "places", "quarantine/eicar-1.txt"); !ok || string(got) != eicarText || d.Scan.Outcome != "infected" ||
		d.PlacedTo != "quarantine" {
		t.Errorf("the infected upload: outcome %q placed to %q, object %q (%v)", d.Scan.Outcome, d.PlacedTo, got, ok)
	}
	if _, ok := object(t, "places", "drop/eicar-1.txt"); ok {
		t.Error("the infected upload is in the clean location too")
	}
	for _, id := range []string{cleanID, eicarID} {
		if left := keys(t, "work", "artefacts/"+id+"/"); len(left) != 0 {
			t.Errorf("the working bucket holds %v for a delivered scan", left)
		}
	}

	// 2. A failed delivery is held, and its user moves it.
	put(t, "places", "drop/held.txt", []byte("something else is already here\n"))
	heldContent := []byte("a clean file that cannot be delivered under its name\n")
	heldID := tester.upload("drop", "held.txt", heldContent)
	d = tester.scanUntil(output("worker"), heldID, "the upload is held", deadline,
		func(d shown) bool { return d.Scan.Placement == "held" })
	if d.Scan.Outcome != "clean" || d.PlacementReason != "target_exists" || !d.CanAct {
		t.Errorf("the held upload: outcome %q, reason %q, canAct %v", d.Scan.Outcome, d.PlacementReason, d.CanAct)
	}
	if !slices.ContainsFunc(d.Destinations, func(x struct {
		Storage string `json:"storage"`
		To      string `json:"to"`
	}) bool {
		return x.Storage == "drop" && x.To == "drop"
	}) {
		t.Errorf("destinations %+v, want drop to land in drop", d.Destinations)
	}
	if len(keys(t, "work", "artefacts/"+heldID+"/original")) != 1 {
		t.Error("a held upload keeps its original in the working bucket")
	}
	place, _ := json.Marshal(map[string]string{"storage": "drop", "name": "moved.txt"})
	status, out := tester.do(tester.user, http.MethodPost, "/ui/api/scans/"+heldID+"/place", place,
		map[string]string{"Content-Type": "application/json"})
	if status != http.StatusAccepted {
		t.Fatalf("the move: %d %s", status, out)
	}
	d = tester.scanUntil(output("worker"), heldID, "the move is made", deadline,
		func(d shown) bool { return d.Scan.Placement == "done" })
	if got, ok := object(t, "places", "drop/moved.txt"); !ok || digest(got) != digest(heldContent) || d.PlacedTo != "drop" {
		t.Errorf("the moved upload: placed to %q, object %q (%v)", d.PlacedTo, got, ok)
	}
	if got, _ := object(t, "places", "drop/held.txt"); string(got) != "something else is already here\n" {
		t.Errorf("the object that was already there was changed: %q", got)
	}
	if left := keys(t, "work", "artefacts/"+heldID+"/"); len(left) != 0 {
		t.Errorf("the working bucket holds %v after the move", left)
	}
	status, out = tester.do(tester.user, http.MethodPost, "/ui/api/scans/"+heldID+"/place", place,
		map[string]string{"Content-Type": "application/json"})
	if status != http.StatusConflict || !strings.Contains(string(out), "not_held") {
		t.Errorf("a second move: %d %s", status, out)
	}

	// 3. Encrypted archives wait for their password, and a wrong one ends the scan Rejected, to the unsure location.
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
		d = tester.scanUntil(output("worker"), ids[name], name+" is scanned", deadline,
			func(d shown) bool { return d.Scan.Placement == "done" })
		if got, ok := object(t, "places", "drop/"+name); !ok || !bytes.Equal(got, read(name)) || d.Scan.Outcome != "clean" {
			t.Errorf("%s: outcome %q, object found %v", name, d.Scan.Outcome, ok)
		}
	}
	if status, code := tester.password(ids["third.zip"], "not-the-password"); status != http.StatusAccepted {
		t.Fatalf("the wrong password: %d %s", status, code)
	}
	d = tester.scanUntil(output("worker"), ids["third.zip"], "the wrong password ends the scan", deadline,
		func(d shown) bool { return d.Scan.Placement == "done" })
	if d.Scan.Outcome != "rejected" || d.Scan.Reason != "encrypted_wrong_password" || d.PlacedTo != "review" {
		t.Errorf("the wrong password: outcome %q reason %q placed to %q", d.Scan.Outcome, d.Scan.Reason, d.PlacedTo)
	}
	if got, ok := object(t, "places", "review/third.zip"); !ok || !bytes.Equal(got, read("third.zip")) {
		t.Errorf("the rejected archive is not in the unsure location (found %v)", ok)
	}
	if _, ok := object(t, "places", "drop/third.zip"); ok {
		t.Error("the rejected archive is in the clean location")
	}

	// 4. References: in a versioned bucket, scanned in place and tagged; on a volume, moved with the record.
	cleanVersion := put(t, "refs", "ref-clean.txt", []byte("a clean object in the versioned bucket\n"))
	eicarVersion := put(t, "refs", "ref-eicar.txt", []byte(eicarText))
	if cleanVersion == "" || eicarVersion == "" {
		t.Fatal("the bucket refs is not versioned")
	}
	for _, c := range []struct{ key, version, outcome string }{
		{"ref-clean.txt", cleanVersion, "clean"}, {"ref-eicar.txt", eicarVersion, "infected"}} {
		id := tester.reference(created.Token, "refs", c.key)
		d = tester.scanUntil(output("worker"), id, c.key+" is scanned", deadline, func(d shown) bool { return d.Scan.Placement == "done" })
		got := tags(t, "refs", c.key, c.version)
		if d.Scan.Outcome != c.outcome || got["chitonscan:outcome"] != c.outcome || got["chitonscan:scan"] != id {
			t.Errorf("%s: outcome %q, tags %v, want %s", c.key, d.Scan.Outcome, got, c.outcome)
		}
		if left := keys(t, "work", "artefacts/"+id+"/"); len(left) != 0 {
			t.Errorf("%s: the working bucket holds %v for a scan in place", c.key, left)
		}
	}
	for name, content := range map[string]string{"clean.txt": "a clean file on the volume\n", "eicar.txt": eicarText} {
		// The worker links the file, and the kernel allows a link to a file another user owns only to someone who may
		// write it, so it is made writable by anyone (a mode in WriteFile is cut by the umask).
		file := filepath.Join(vol, "inbox", name)
		if err := os.WriteFile(file, []byte(content), 0o666); err != nil { //nolint:gosec // the worker moves it
			t.Fatal(err)
		}
		if err := os.Chmod(file, 0o666); err != nil { //nolint:gosec // as above
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ name, dir, outcome string }{{"clean.txt", "clean", "clean"}, {"eicar.txt", "infected", "infected"}} {
		id := tester.reference(created.Token, "vol", "inbox/"+c.name)
		d = tester.scanUntil(output("worker"), id, c.name+" is scanned", deadline, func(d shown) bool { return d.Scan.Placement == "done" })
		moved, err := os.ReadFile(filepath.Join(vol, c.dir, c.name)) //nolint:gosec // the test's own path
		if err != nil || d.Scan.Outcome != c.outcome {
			t.Errorf("%s: outcome %q, moved file: %v", c.name, d.Scan.Outcome, err)
		}
		if _, err := os.Stat(filepath.Join(vol, "inbox", c.name)); err == nil {
			t.Errorf("%s is still where it was", c.name)
		}
		var record struct{ Outcome, Scan string }
		raw, err := os.ReadFile(filepath.Join(vol, c.dir, c.name+".chitonscan.json")) //nolint:gosec // the test's own path
		if err != nil || json.Unmarshal(raw, &record) != nil || record.Outcome != c.outcome || record.Scan != id {
			t.Errorf("%s: record %s (%v)", c.name, raw, err)
		}
		if c.name == "eicar.txt" && string(moved) != eicarText {
			t.Errorf("the moved file's content changed: %q", moved)
		}
	}

	// 5. The scan of the user who was removed ends Failed, permission_revoked, and its password is refused.
	var last shown
	until(t, max(removalDeadline-time.Since(removed), time.Minute), "other's scan ends",
		func() string { return fmt.Sprintf("the scan was %+v\n%s", last, s.logs("web-a", "web-b", "worker")) }, func() bool {
			last = other.show(revokedID)
			return last.Scan.State == "completed" && last.Scan.Outcome == "failed" && last.Scan.Reason == "permission_revoked"
		})
	if status, code := other.password(revokedID, archivePassword); status != http.StatusConflict || code != "not_awaiting_password" {
		t.Errorf("a password for the revoked scan: %d %q, want 409 not_awaiting_password", status, code)
	}
	if got := tester.groups(); len(got) != 1 || got[0] != directoryGroup+":submit" {
		t.Errorf("tester's groups after other's removal: %v", got)
	}

	for _, role := range []string{"web-a", "web-b", "worker", "ingress"} {
		code := s.stop(t, role)
		checkStopped(t, role, code, s.logs(role))
	}
}

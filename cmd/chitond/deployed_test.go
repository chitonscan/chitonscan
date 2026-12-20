//go:build deployed

// The service as it is deployed, from the compose stack's deployed profile, scanned with the real chitonscan: a direct
// scan of a malicious and a clean file, below and above the size that is answered at once; a worker killed during a
// scan, after which another finishes it; and the checks of the worker role as a container. It builds the images, starts
// its own project, chitonscan-deployed, and removes it afterwards. The integration stack uses the same ports, so it
// must not be running. The other deployed tests use projects of their own, and none of them may run together.
//
//	go test -tags deployed -timeout 30m -run '^TestDeployed$' ./cmd/chitond
package main_test

import (
	"archive/zip"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/crypt"
	"github.com/chitonscan/chitonscan/internal/db/dbtest"
	"github.com/chitonscan/chitonscan/internal/identity"
)

// The deployed profile's addresses on the host.
const (
	apiURL        = "https://127.0.0.1:8443"
	ingressHealth = "https://127.0.0.1:9091"
	workerHealth  = "https://127.0.0.1:9092"
)

// stack is the compose project.
type stack struct {
	dir     string   // DEPLOYED_DIR
	project string   // the compose project, chitonscan-deployed when empty
	files   []string // compose files merged with the profile's, by path from this package
	env     []string // more environment for compose
}

func (s stack) command(ctx context.Context, args ...string) *exec.Cmd {
	all := []string{"compose", "-p", cmp.Or(s.project, "chitonscan-deployed"), "-f", "../../deploy/compose/compose.yaml"}
	for _, f := range s.files {
		all = append(all, "-f", f)
	}
	all = append(append(all, "--profile", "deployed", "--profile", "deployed-commands"), args...)
	cmd := exec.CommandContext(ctx, "docker", all...) //nolint:gosec // the test's own arguments
	cmd.Env = append(append(os.Environ(), "DEPLOYED_DIR="+s.dir), s.env...)
	return cmd
}

// run runs a compose command that must succeed, and returns its standard output.
func (s stack) run(t *testing.T, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd := s.command(t.Context(), args...)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		t.Fatalf("docker compose %s: %v\n%s%s", strings.Join(args, " "), err, out.String(), errOut.String())
	}
	return out.String()
}

func (s stack) logs(services ...string) string {
	out, _ := s.command(context.Background(), append([]string{"logs", "--no-color"}, services...)...).CombinedOutput()
	return string(out)
}

// stop stops a service and returns its exit code.
func (s stack) stop(t *testing.T, service string) int {
	t.Helper()
	id := strings.TrimSpace(s.run(t, "ps", "-q", service))
	s.run(t, "stop", service)
	out, err := exec.CommandContext(t.Context(), "docker", "inspect", "-f", "{{.State.ExitCode}}", id).Output() //nolint:gosec // the id compose gave
	if err != nil {
		t.Fatalf("docker inspect: %v", err)
	}
	if strings.TrimSpace(string(out)) == "0" {
		return 0
	}
	return 1
}

// deployedFiles writes the files the containers read, and returns the encryption key's and the certificate's paths.
func deployedFiles(t *testing.T, dir string) (keyFile, certFile string, client *http.Client) {
	t.Helper()
	return deployedFilesWith(t, dir, corpusSettings, "net: {cluster_ranges: [10.42.0.0/16]}\n")
}

// deployedFilesWith is deployedFiles with the settings config apply is given, and the net section of the ingress and the
// worker.
func deployedFilesWith(t *testing.T, dir, settings, netYAML string) (keyFile, certFile string, client *http.Client) {
	t.Helper()
	certFile, _, roots := certificate(t, dir)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	keyFile = filepath.Join(dir, "key")
	files := map[string]string{ //nolint:gosec // the compose stack's test credentials
		"key":            "1:" + base64.StdEncoding.EncodeToString(key) + "\n",
		"valkey":         "valkey",
		"s3":             `{"accessKey":"chitonscan","secretKey":"chitonscan-test-secret"}`,
		"admin-password": "not used: the test resets it",
		"apply.yaml":     settings,
	}
	for _, role := range []string{"migrate", "ingress", "worker", "web"} {
		files[role+".url"] = "postgres://chitond_" + role + ":" + role + "@postgres:5432/chitonscan?sslmode=disable\n"
		yaml := "database: {url_file: /etc/chitond/" + role + ".url}\nencryption: {key_file: /etc/chitond/key}\n"
		if role != "migrate" {
			yaml += `valkey: {address: "valkey:6379", tls: false, password_file: /etc/chitond/valkey}
s3: {url: "http://seaweedfs:8333/work", credentials_file: /etc/chitond/s3}
tls: {cert_file: /etc/chitond/tls.crt, key_file: /etc/chitond/tls.key}
web: {public_url: "` + apiURL + `"}
` + netYAML + `admin: {password_file: /etc/chitond/admin-password}
`
		}
		files[role+".yaml"] = yaml
	}
	for name, content := range files {
		write(t, filepath.Join(dir, name), content)
	}
	// The containers run as another user. These are test credentials.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := os.Chmod(filepath.Join(dir, e.Name()), 0o644); err != nil { //nolint:gosec // as above
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // as above
		t.Fatal(err)
	}
	return keyFile, certFile, &http.Client{Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
}

// workingBucket creates the bucket s3.url names.
func workingBucket(t *testing.T) {
	t.Helper()
	c := s3.New(s3.Options{BaseEndpoint: aws.String("http://127.0.0.1:8333"), Region: "us-east-1", UsePathStyle: true,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "chitonscan", SecretAccessKey: "chitonscan-test-secret"}, nil
		})})
	var err error
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
		if _, err = c.CreateBucket(t.Context(), &s3.CreateBucketInput{Bucket: aws.String("work")}); err == nil {
			return
		}
	}
	t.Fatalf("creating the working bucket: %v", err)
}

// personalToken makes a token for the default administrator, as the web role will.
func personalToken(t *testing.T, keyFile string) string {
	t.Helper()
	pool := dbtest.Open(t, "chitond_web", "chitonscan")
	var id string
	if err := pool.QueryRow(t.Context(), "SELECT id FROM users WHERE username = 'admin'").Scan(&id); err != nil {
		t.Fatalf("the administrator: %v", err)
	}
	ids := identity.New(identity.Deps{Pool: pool, Crypt: crypt.New(keyFile), Role: config.RoleWeb,
		Config: func() *config.Snapshot { return &config.Snapshot{Settings: config.Defaults()} }})
	value, _, err := ids.CreatePersonalToken(t.Context(), id, "deployed test", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// scanner runs the real chitonscan.
type scanner struct {
	bin, token, certFile string
}

func (s scanner) command(t *testing.T, path string, out *bytes.Buffer, flags ...string) *exec.Cmd {
	cmd := exec.CommandContext(t.Context(), s.bin, append(flags, path)...) //nolint:gosec // the client just built
	// SSL_CERT_FILE: the system roots, as Go reads them, are the test's certificate alone.
	cmd.Env = append(os.Environ(), "CHITONSCAN_URL="+apiURL, "CHITONSCAN_TOKEN="+s.token, "SSL_CERT_FILE="+s.certFile)
	cmd.Stdout, cmd.Stderr = out, out
	return cmd
}

// check waits for a scan and compares its exit code.
func (s scanner) check(t *testing.T, name string, err error, out *bytes.Buffer, want int) {
	t.Helper()
	code := 0
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		code = exit.ExitCode()
	case err != nil:
		t.Fatalf("%s: %v", name, err)
	}
	if code != want {
		t.Errorf("%s: chitonscan exited %d, want %d:\n%s", name, code, want, out.String())
	}
}

// sevenZip adds content, as name, to the archive the last argument names, in the inspector's image.
func (s stack) sevenZip(t *testing.T, name string, content []byte, args ...string) []byte {
	t.Helper()
	switches, archive := args[:len(args)-1], args[len(args)-1]
	script := `cd /work && cat >"$0" && a=$1 && shift && /usr/lib/7zip/7z a -bd "$@" "$a" "$0" >/dev/null && cat "$a"`
	cmd := s.command(t.Context(), append([]string{"run", "--rm", "-T", "--no-deps", "--entrypoint", "sh", "inspector",
		"-c", script, name, archive}, switches...)...)
	var errOut bytes.Buffer
	cmd.Stdin, cmd.Stderr = bytes.NewReader(content), &errOut
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("making %s: %v\n%s", archive, err, errOut.String())
	}
	return out
}

// windowsNamed makes the ZIP's entry cafX.com one that DOS made, named in code page 437.
func windowsNamed(b []byte) []byte {
	b = bytes.ReplaceAll(b, []byte("cafX"), []byte("caf\x82"))
	b[bytes.LastIndex(b, []byte("PK\x01\x02"))+5] = 0 // the system of "version made by"
	return b
}

func TestDeployed(t *testing.T) {
	t.Setenv("CHITOND_TEST_POSTGRES", "127.0.0.1:5432")
	s := stack{dir: t.TempDir()}
	keyFile, certFile, client := deployedFiles(t, s.dir)

	s.run(t, "down", "-v", "--remove-orphans")
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(s.logs())
		}
		if out, err := s.command(context.Background(), "down", "-v", "--remove-orphans").CombinedOutput(); err != nil {
			t.Errorf("docker compose down: %v\n%s", err, out)
		}
	})
	s.run(t, "build", "migrate", "inspector")
	s.run(t, "up", "-d", "--wait", "postgres", "valkey", "seaweedfs")
	workingBucket(t)
	s.run(t, "up", "-d", "worker", "ingress")

	output := func(service string) func() string { return func() string { return s.logs(service) } }
	checkRole(t, client, ingressHealth, "ingress", "chitonscan", time.Minute, output("ingress"))
	checkRole(t, client, workerHealth, "worker", "chitonscan", 2*time.Minute, output("worker"))

	password := strings.TrimSpace(s.run(t, "run", "--rm", "-T", "admin-reset"))
	if len(password) != 20 {
		t.Errorf("chitond admin reset printed %d characters to standard output, want the password alone", len(password))
	}

	files := t.TempDir()
	bin := filepath.Join(files, "chitonscan")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "../chitonscan").CombinedOutput(); err != nil { //nolint:gosec // bin is the test's own temporary path
		t.Fatalf("go build: %v\n%s", err, out)
	}
	sc := scanner{bin: bin, token: personalToken(t, keyFile), certFile: certFile}

	// The standard test file, in two parts so that no scanner takes this source for it.
	eicar := []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-` + `ANTIVIRUS-TEST-FILE!$H+H*`)
	random := func(n int) []byte {
		b := make([]byte, n)
		_, _ = rand.Read(b)
		return b
	}
	// Above api.sync_max (1M) the infected file is an archive holding the test file beside 2 MiB of noise.
	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	for name, content := range map[string][]byte{"noise.bin": random(2 << 20), "eicar.com": eicar} {
		w, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err == nil {
			_, err = w.Write(content)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		content []byte
		want    int
	}{
		{"eicar.com", eicar, 1},
		{"clean.bin", random(4096), 0},
		{"infected.zip", archive.Bytes(), 1},
		{"large-clean.bin", random(2 << 20), 0},
	} {
		path := filepath.Join(files, c.name)
		write(t, path, string(c.content))
		var out bytes.Buffer
		sc.check(t, c.name, sc.command(t, path, &out).Run(), &out, c.want)
	}

	// The containers the inspector reads, made with its own 7-Zip.
	passwordFile := filepath.Join(files, "password")
	write(t, passwordFile, "sec ret\n")
	wrongFile := filepath.Join(files, "wrong")
	write(t, wrongFile, "not it\n")
	// Zstandard, which clamd does not open, inside 7-Zip: a frame of one raw block.
	n := len(eicar)
	header := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x20, byte(n), byte(n<<3 | 1), byte(n >> 5), 0} //nolint:gosec // 68 bytes
	zstandard := append(header, eicar...)
	nested := s.sevenZip(t, "setup.zst", zstandard, "out.7z")
	// As Windows makes one: a name in code page 437, which 7-Zip rewrites and the worker reads as it is.
	encrypted := windowsNamed(s.sevenZip(t, "cafX.com", eicar, "-tzip", "-mem=AES256", "-psec ret", "out.zip"))
	// The same frame in a XAR, and in a filesystem in a partition of a VMDK: see the inspector's samples.
	sample := func(name string) []byte {
		f, err := os.Open("../../internal/inspect/testdata/containers/" + name + ".gz") //nolint:gosec // the test's own files
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		z, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(z)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, c := range []struct {
		name    string
		content []byte
		want    int
		flags   []string
	}{
		{name: "nested.7z", content: nested, want: 1},
		{name: "hidden.xar", content: sample("hidden.xar"), want: 1},
		{name: "hidden.vmdk", content: sample("hidden.vmdk"), want: 1},
		// And in a partition appended to a hybrid installer image, which the disc's own trees do not name.
		{name: "hidden-mbr.iso", content: sample("hidden-mbr.iso"), want: 1},
		{name: "hidden-gpt.iso", content: sample("hidden-gpt.iso"), want: 1},
		{name: "hidden-offset.iso", content: sample("hidden-offset.iso"), want: 1},
		{name: "encrypted.zip", content: encrypted, want: 1, flags: []string{"--password-file", passwordFile}},
		{name: "wrong-password.zip", content: encrypted, want: 3, flags: []string{"--password-file", wrongFile}},
		{name: "no-password.zip", content: encrypted, want: 3},
	} {
		path := filepath.Join(files, c.name)
		write(t, path, string(c.content))
		var out bytes.Buffer
		sc.check(t, c.name, sc.command(t, path, &out, c.flags...).Run(), &out, c.want)
	}

	// The corpus, an interrupted walk and the blocklists. It restarts the worker.
	deployedCorpus(t, corpus{t: t, s: s, sc: sc, dir: files, pool: dbtest.Open(t, "chitond_web", "chitonscan"), client: client,
		logs: output}, eicar)

	// A scan survives the worker: clamd is paused to hold it mid-way, the worker is killed, another is started.
	s.run(t, "pause", "deployed-clamd")
	path := filepath.Join(files, "held.bin")
	write(t, path, string(random(4096)))
	var out bytes.Buffer
	held := sc.command(t, path, &out)
	if err := held.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- held.Wait() }()
	pool := dbtest.Open(t, "chitond_web", "chitonscan")
	running := func() bool {
		var n int
		if err := pool.QueryRow(t.Context(), "SELECT count(*) FROM scans WHERE state = 'running'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	within(t, time.Minute, "the held scan running", output("worker"), running)
	time.Sleep(3 * time.Second) // for the worker to reach clamd
	s.run(t, "kill", "worker")
	if !running() {
		t.Error("the scan was not mid-way when the worker was killed")
	}
	s.run(t, "unpause", "deployed-clamd")
	// A setting clamd's configuration was written from changes before the worker starts again: the new worker keeps
	// the value beside clamd's, and shows the stored one as waiting for a restart.
	dbtest.AdminExec(t, "chitonscan", `INSERT INTO settings (key, value) VALUES ('archive.depth', '9')
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`)
	s.run(t, "up", "-d", "--no-deps", "--force-recreate", "worker")
	within(t, 2*time.Minute, "the new worker ready", output("worker"), func() bool {
		code, _, err := get(t, client, workerHealth, "/readyz")
		return err == nil && code == http.StatusOK
	})
	if pending := readStatus(t, client, workerHealth).Config.Pending; !slices.Equal(pending, []string{"archive.depth"}) {
		t.Errorf("the restarted worker's pending settings are %v: it has not kept the values clamd was configured with", pending)
	}
	select {
	case err := <-done:
		sc.check(t, "held.bin", err, &out, 0)
	case <-time.After(8 * time.Minute):
		t.Fatalf("the held scan has no result; the worker:\n%s", s.logs("worker"))
	}

	for _, role := range []string{"worker", "ingress"} {
		code := s.stop(t, role)
		checkStopped(t, role, code, s.logs(role))
	}
}

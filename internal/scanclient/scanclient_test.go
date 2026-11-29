package scanclient

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const token = "cht_secret-token-never-printed-0123456789ab"

func init() { pollEvery = 10 * time.Millisecond }

// fakeAPI is a worker's direct scan API: it answers by what the file holds.
type fakeAPI struct {
	srv   *httptest.Server
	mu    sync.Mutex
	seen  []string // the names and lengths it was sent
	busy  int      // answer 503 this many times first
	calls atomic.Int32
	async map[string]string
}

func newAPI(t *testing.T) *fakeAPI {
	f := &fakeAPI{async: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/scan", func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorised", 401)
			return
		}
		f.mu.Lock()
		if f.busy > 0 {
			f.busy--
			f.mu.Unlock()
			w.Header().Set("Retry-After", "0")
			http.Error(w, "busy", 503)
			return
		}
		f.mu.Unlock()
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.seen = append(f.seen, r.URL.Query().Get("name")+":"+itoa(len(b))+":"+itoa(int(r.ContentLength))+":"+r.URL.Query().Get("archives")+r.URL.Query().Get("onlimit"))
		f.mu.Unlock()
		res := resultFor(string(b))
		if r.URL.Query().Get("async") == "1" {
			id := "id" + itoa(len(f.async))
			f.mu.Lock()
			f.async[id] = res
			f.mu.Unlock()
			w.Header().Set("Location", "/v1/results/"+id)
			w.WriteHeader(202)
			return
		}
		_, _ = io.WriteString(w, res)
	})
	var polls atomic.Int32
	mux.HandleFunc("GET /v1/results/{id}", func(w http.ResponseWriter, r *http.Request) {
		if polls.Add(1) < 3 {
			w.WriteHeader(202)
			_, _ = io.WriteString(w, `{"state":"running"}`)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		_, _ = io.WriteString(w, f.async[r.PathValue("id")])
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func result(outcome, findings, extra string) string {
	return `{"outcome":"` + outcome + `","findings":[` + findings + `],"sha256":"` + strings.Repeat("a", 64) + `","size":1,"mode":"whole","chunks":0,"scannerVersion":"ClamAV 1.5.5 / 28192"` + extra + `}`
}

// resultFor makes the verdict the file's content asks for.
func resultFor(content string) string {
	switch {
	case strings.Contains(content, "INFECTED"):
		return result("infected", `{"vulnId":"Win.Test.EICAR_HDB-1","severity":"critical","package":"a.tar!lib/x.bin","title":"Malware detected"}`, "")
	case strings.Contains(content, "REJECTED"):
		return result("rejected", `{"vulnId":"ChitonScan.EncryptedArchive","severity":"critical","package":"locked.zip!secret.txt","title":"Rejected: password-protected archive"}`, "")
	case strings.Contains(content, "LIMITFAIL"):
		return result("limit", `{"vulnId":"ChitonScan.ScanLimitExceeded","severity":"critical","package":"x","title":"Scan incomplete: MaxScanTime exceeded"}`, "")
	case strings.Contains(content, "LIMIT"):
		return result("limit", `{"vulnId":"ChitonScan.ScanLimitExceeded","severity":"medium","package":"x","title":"Scan incomplete: MaxScanTime exceeded"}`, "")
	case strings.Contains(content, "CHUNKED"):
		return strings.Replace(result("clean", "", ""), `"mode":"whole","chunks":0`, `"mode":"chunked","chunks":3`, 1)
	case strings.Contains(content, "STRICT"):
		return strings.Replace(result("clean", `{"vulnId":"ChitonScan.ContentNotOpened","severity":"critical","package":"x","title":"The zstd contents were not opened"}`, ""), `"mode":"whole","chunks":0`, `"mode":"chunked","chunks":3`, 1)
	case strings.Contains(content, "ZSTD"):
		return result("clean", `{"vulnId":"ChitonScan.ContentNotOpened","severity":"info","package":"x","title":"The zstd contents were not opened"}`, "")
	case strings.Contains(content, "FAILED"):
		return `{"outcome":"failed","findings":[],"error":"scan engine unavailable","sha256":"` + strings.Repeat("a", 64) + `","size":1,"mode":"whole","chunks":0,"scannerVersion":""}`
	}
	return result("clean", "", "")
}

type run struct {
	out, errOut string
	code        int
}

func do(t *testing.T, f *fakeAPI, stdin string, args ...string) run {
	t.Helper()
	var out, errOut bytes.Buffer
	env := map[string]string{"CHITONSCAN_SERVER": f.srv.URL, "CHITONSCAN_TOKEN": token}
	code := Run(args, func(k string) string { return env[k] }, strings.NewReader(stdin), &out, &errOut)
	if strings.Contains(out.String()+errOut.String(), token) {
		t.Fatalf("the token was printed:\n%s%s", out.String(), errOut.String())
	}
	return run{out.String(), errOut.String(), code}
}

func files(t *testing.T, content map[string]string) string {
	dir := t.TempDir()
	for name, c := range content {
		p := filepath.Join(dir, name)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCleanAndInfected(t *testing.T) {
	f := newAPI(t)
	dir := files(t, map[string]string{"ok.txt": "hello", "bad.tar": "INFECTED"})
	r := do(t, f, "", filepath.Join(dir, "ok.txt"))
	if r.code != 0 || !strings.Contains(r.out, "ok.txt: OK\n") || !strings.Contains(r.out, "Scanned files: 1") || !strings.Contains(r.out, "ClamAV 1.5.5 / 28192") {
		t.Fatalf("%+v", r)
	}
	r = do(t, f, "", filepath.Join(dir, "ok.txt"), filepath.Join(dir, "bad.tar"))
	if r.code != 1 || !strings.Contains(r.out, "bad.tar!lib/x.bin: Win.Test.EICAR_HDB-1 FOUND") || !strings.Contains(r.out, "Infected files: 1") {
		t.Fatalf("%+v", r)
	}
	// The file went up with its length, and its name only as a label.
	if got := strings.Join(f.seen, " "); !strings.Contains(got, "ok.txt:5:5:") || !strings.Contains(got, "bad.tar:8:8:") {
		t.Fatalf("sent: %v", f.seen)
	}
}

func TestExitCodes(t *testing.T) {
	f := newAPI(t)
	dir := files(t, map[string]string{"clean": "x", "found": "INFECTED", "rej": "REJECTED", "lim": "LIMIT", "limfail": "LIMITFAIL", "strict": "STRICT", "failed": "FAILED"})
	p := func(n string) string { return filepath.Join(dir, n) }
	for name, tc := range map[string]struct {
		args []string
		code int
		out  string
	}{
		"clean":                   {[]string{p("clean")}, 0, "clean: OK"},
		"infected":                {[]string{p("found")}, 1, "FOUND"},
		"rejected":                {[]string{p("rej")}, 1, "rej!secret.txt: password-protected archive REJECTED"},
		"a limit hit, by default": {[]string{p("lim")}, 0, "lim: Heuristics.Limits.Exceeded.MaxScanTime LIMIT"},
		"a limit hit that fails":  {[]string{"--on-limit", "fail", p("limfail")}, 1, "limfail: Heuristics.Limits.Exceeded.MaxScanTime LIMIT"},
		"not opened under fail":   {[]string{p("strict")}, 1, "strict: NOT OPENED (zstd)"},
		"an error beats a find":   {[]string{p("found"), p("failed")}, 2, "failed: scan engine unavailable ERROR"},
		"a file that is not":      {[]string{p("none")}, 2, "none: "},
	} {
		if r := do(t, f, "", tc.args...); r.code != tc.code || !strings.Contains(r.out, tc.out) {
			t.Errorf("%s: code %d, want %d\n%s", name, r.code, tc.code, r.out)
		}
	}
}

func TestContentNotOpenedLines(t *testing.T) {
	f := newAPI(t)
	dir := files(t, map[string]string{"w": "CHUNKED", "z": "ZSTD"})
	r := do(t, f, "", filepath.Join(dir, "w"), filepath.Join(dir, "z"))
	if r.code != 0 || !strings.Contains(r.out, "w: OK (chunked, 3 chunks)\n") || strings.Contains(r.out, "w: OK (chunked, 3 chunks;") || !strings.Contains(r.out, "z: OK (content not opened: zstd)") {
		t.Fatalf("%+v", r)
	}
}

func TestDirectoriesAndSpecialFiles(t *testing.T) {
	f := newAPI(t)
	dir := files(t, map[string]string{"top.txt": "a", "sub/deep.txt": "b", "sub/more/deeper.txt": "c"})
	_ = os.Symlink(filepath.Join(dir, "top.txt"), filepath.Join(dir, "link"))
	// Without -r only what is directly in the directory.
	r := do(t, f, "", dir)
	if r.code != 0 || !strings.Contains(r.out, "top.txt: OK") || strings.Contains(r.out, "deep") || strings.Contains(r.out, "link") || !strings.Contains(r.out, "Scanned files: 1") {
		t.Fatalf("%+v", r)
	}
	r = do(t, f, "", "-r", dir)
	if !strings.Contains(r.out, "deep.txt: OK") || !strings.Contains(r.out, "deeper.txt: OK") || !strings.Contains(r.out, "Scanned files: 3") || strings.Contains(r.out, "link: ") {
		t.Fatalf("%+v", r)
	}
}

func TestStandardInput(t *testing.T) {
	f := newAPI(t)
	r := do(t, f, "INFECTED", "-")
	if r.code != 1 || !strings.Contains(r.out, "stdin!lib/x.bin: Win.Test.EICAR_HDB-1 FOUND") {
		t.Fatalf("%+v", r)
	}
	if got := strings.Join(f.seen, " "); !strings.Contains(got, "stdin:8:8:") {
		t.Fatalf("sent: %v", f.seen)
	}
}

func TestBusyWorkerIsRetried(t *testing.T) {
	f := newAPI(t)
	f.busy = 2
	dir := files(t, map[string]string{"a": "hello"})
	r := do(t, f, "", filepath.Join(dir, "a"))
	if r.code != 0 || !strings.Contains(r.out, "a: OK") || f.calls.Load() != 3 {
		t.Fatalf("%+v, %d calls", r, f.calls.Load())
	}
	// A worker that stays busy is an error after ten tries.
	f2 := newAPI(t)
	f2.busy = 100
	if r := do(t, f2, "", filepath.Join(dir, "a")); r.code != 2 || f2.calls.Load() != 10 || !strings.Contains(r.out, "ERROR") {
		t.Fatalf("%+v, %d calls", r, f2.calls.Load())
	}
}

func TestAsync(t *testing.T) {
	f := newAPI(t)
	dir := files(t, map[string]string{"a": "INFECTED"})
	r := do(t, f, "", "--async", "--archives", "skip", "--on-limit", "fail", filepath.Join(dir, "a"))
	if r.code != 1 || !strings.Contains(r.out, "FOUND") {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(strings.Join(f.seen, " "), ":skipfail") {
		t.Fatalf("the options were not sent: %v", f.seen)
	}
}

func TestJSONAndQuietAndInfected(t *testing.T) {
	f := newAPI(t)
	dir := files(t, map[string]string{"a": "hello", "b": "INFECTED"})
	r := do(t, f, "", "--json", filepath.Join(dir, "a"), filepath.Join(dir, "b"))
	lines := strings.Split(strings.TrimSpace(r.out), "\n")
	if len(lines) != 3 || r.code != 1 {
		t.Fatalf("%+v", r)
	}
	var first struct {
		Path    string `json:"path"`
		Verdict string `json:"verdict"`
		Result  Result `json:"result"`
	}
	for _, l := range lines[:2] { // the files are scanned at once, so in either order
		if strings.HasSuffix(l, `"verdict":"ok"}`) {
			if err := json.Unmarshal([]byte(l), &first); err != nil || first.Verdict != "ok" || first.Result.Outcome != "clean" {
				t.Fatalf("%v %s", err, l)
			}
		}
	}
	if first.Verdict != "ok" {
		t.Fatalf("no clean line in %s", r.out)
	}
	var sum struct {
		Summary map[string]any `json:"summary"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &sum); err != nil || sum.Summary["scanned"] != float64(2) || sum.Summary["infected"] != float64(1) {
		t.Fatalf("%v %s", err, lines[2])
	}
	if r := do(t, f, "", "-i", filepath.Join(dir, "a"), filepath.Join(dir, "b")); strings.Contains(r.out, "a: OK") || !strings.Contains(r.out, "FOUND") {
		t.Fatalf("-i: %s", r.out)
	}
	if r := do(t, f, "", "-q", filepath.Join(dir, "a"), filepath.Join(dir, "b")); strings.Contains(r.out, "OK") || strings.Contains(r.out, "FOUND") || r.code != 1 {
		t.Fatalf("-q: %+v", r)
	}
}

func TestTokenHandling(t *testing.T) {
	f := newAPI(t)
	dir := files(t, map[string]string{"a": "hello", "token": token + "\n"})
	var out, errOut bytes.Buffer
	// From a file.
	code := Run([]string{"--token-file", filepath.Join(dir, "token"), "--server", f.srv.URL, filepath.Join(dir, "a")}, func(string) string { return "" }, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("token file: %d %s", code, errOut.String())
	}
	// Never on the command line.
	out.Reset()
	errOut.Reset()
	code = Run([]string{"--token", token, "--server", f.srv.URL, filepath.Join(dir, "a")}, func(string) string { return "" }, strings.NewReader(""), &out, &errOut)
	if code != 2 || strings.Contains(errOut.String(), token) {
		t.Fatalf("--token: %d\n%s", code, errOut.String())
	}
	// None at all, or a wrong one.
	if code := Run([]string{"--server", f.srv.URL, filepath.Join(dir, "a")}, func(string) string { return "" }, strings.NewReader(""), &out, &errOut); code != 2 {
		t.Fatalf("no token: %d", code)
	}
	env := map[string]string{"CHITONSCAN_SERVER": f.srv.URL, "CHITONSCAN_TOKEN": "cht_wrong"}
	out.Reset()
	if code := Run([]string{filepath.Join(dir, "a")}, func(k string) string { return env[k] }, strings.NewReader(""), &out, &errOut); code != 2 || !strings.Contains(out.String(), "401") {
		t.Fatalf("wrong token: %d %s", code, out.String())
	}
	if code := Run([]string{filepath.Join(dir, "a")}, func(string) string { return "" }, strings.NewReader(""), &out, &errOut); code != 2 {
		t.Fatalf("no server: %d", code)
	}
}

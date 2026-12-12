package main

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const token = "csp_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type outcome struct {
	code   int
	lines  []string // the files' lines, without the summary
	stdout string
	stderr string
	waits  []time.Duration
}

// chitonscan runs the command against the server, with the token in the environment. It checks that the token is in
// nothing printed.
func chitonscan(t *testing.T, server string, args ...string) outcome {
	t.Helper()
	env := map[string]string{"CHITONSCAN_URL": server, "CHITONSCAN_TOKEN": token}
	var stdout, stderr bytes.Buffer
	var o outcome
	o.code = run(t.Context(), args, func(k string) string { return env[k] }, &stdout, &stderr,
		func(d time.Duration) { o.waits = append(o.waits, d) })
	o.stdout, o.stderr = stdout.String(), stderr.String()
	files, _, _ := strings.Cut(o.stdout, "----------- SCAN SUMMARY -----------\n")
	if files != "" {
		o.lines = strings.Split(strings.TrimSuffix(files, "\n"), "\n")
	}
	if strings.Contains(o.stdout+o.stderr, token) {
		t.Errorf("the token is printed:\n%s%s", o.stdout, o.stderr)
	}
	return o
}

func file(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func check(t *testing.T, o outcome, code int, lines ...string) {
	t.Helper()
	if o.code != code {
		t.Errorf("exit code %d, want %d\n%s%s", o.code, code, o.stdout, o.stderr)
	}
	if !slices.Equal(o.lines, lines) {
		t.Errorf("lines %q, want %q", o.lines, lines)
	}
}

func TestOutcomes(t *testing.T) {
	malware, pua := finding(FindingKindMalware, "Eicar-Signature"), finding(FindingKindPua, "PUA.Test")
	policy := finding(FindingKindPolicy, "ChitonScan.Policy.LargeExecutable")
	for name, tc := range map[string]struct {
		reply reply
		args  []string
		code  int
		line  string
	}{
		"clean":                  {reply: clear(), code: 0, line: "OK"},
		"clean with a policy":    {reply: done(ScanResultOutcomeClean, "", policy), code: 0, line: "OK"},
		"infected":               {reply: done(ScanResultOutcomeInfected, "", pua, malware), code: 1, line: "Eicar-Signature FOUND"},
		"pua":                    {reply: done(ScanResultOutcomePua, "", policy, pua), code: 4, line: "PUA.Test FOUND"},
		"pua allowed":            {reply: done(ScanResultOutcomePua, "", pua), args: []string{"--pua-ok"}, code: 0, line: "PUA.Test FOUND"},
		"rejected":               {reply: done(ScanResultOutcomeRejected, ScanResultReasonBombLimit), code: 3, line: "bomb_limit REJECTED"},
		"failed":                 {reply: done(ScanResultOutcomeFailed, ScanResultReasonTimeout), code: 2, line: "timeout ERROR"},
		"refused":                {reply: problem(403, ProblemCodeGroupForbidden, ""), code: 2, line: "group_forbidden ERROR"},
		"not the service's body": {reply: gateway(502), code: 2, line: "the server answered 502 Bad Gateway ERROR"},
		"no result": {reply: reply{status: 200, body: []byte("{}"), outside: true}, code: 2,
			line: "the server answered 200 with no scan result ERROR"},
	} {
		t.Run(name, func(t *testing.T) {
			s := &stub{post: always(tc.reply)}
			path := file(t, "a.bin", "content")
			o := chitonscan(t, serve(t, s), append(tc.args, path)...)
			check(t, o, tc.code, path+": "+tc.line)
		})
	}
}

func TestSummaryAndExitCode(t *testing.T) {
	replies := map[string]reply{
		"clean": clear(),
		"bad":   done(ScanResultOutcomeInfected, "", finding(FindingKindMalware, "Eicar-Signature")),
		"pua":   done(ScanResultOutcomePua, "", finding(FindingKindPua, "PUA.Test")),
		"no":    done(ScanResultOutcomeRejected, ScanResultReasonUnopenable),
		"err":   done(ScanResultOutcomeFailed, ScanResultReasonLost),
	}
	for _, tc := range []struct {
		files []string
		code  int
	}{
		{[]string{"err", "bad", "no", "pua", "clean"}, 1},
		{[]string{"no", "err", "pua"}, 2},
		{[]string{"pua", "no", "clean"}, 3},
		{[]string{"clean", "pua"}, 4},
		{[]string{"clean", "clean"}, 0},
	} {
		s := &stub{post: func(n int) reply { return replies[tc.files[n]] }}
		var paths []string
		for _, name := range tc.files {
			paths = append(paths, file(t, name, name))
		}
		if o := chitonscan(t, serve(t, s), paths...); o.code != tc.code {
			t.Errorf("%v: exit code %d, want %d", tc.files, o.code, tc.code)
		}
	}

	s := &stub{post: inOrder(replies["clean"], replies["bad"], replies["no"])}
	missing := filepath.Join(t.TempDir(), "missing")
	o := chitonscan(t, serve(t, s), file(t, "a", "a"), file(t, "b", "b"), file(t, "c", "c"), missing)
	want := `----------- SCAN SUMMARY -----------
Files: 4
Clean: 1
Infected: 1
PUA: 0
Rejected: 1
Errors: 1
`
	if !strings.HasSuffix(o.stdout, want) {
		t.Errorf("the summary:\n%s", o.stdout)
	}
}

func TestUpload(t *testing.T) {
	password := file(t, "password", "secret\r\n")
	s := &stub{post: always(accepted()), get: always(clear())}
	server := serve(t, s)
	path := file(t, "a b.zip", "content")
	check(t, chitonscan(t, server, "--group", "payments", "--async", "--password-file", password, path), 0, path+": OK")

	got := s.uploads[0]
	if got.query.Get("group") != "payments" || got.query.Get("async") != "true" || got.query.Has("name") {
		t.Errorf("query %v", got.query)
	}
	if !slices.Equal(got.parts, []string{"archivePassword", "file"}) || got.password != "secret" {
		t.Errorf("parts %v, password %q", got.parts, got.password)
	}
	if got.name != "a b.zip" || got.content != "content" {
		t.Errorf("file %q holding %q", got.name, got.content)
	}
	if !slices.Equal(s.polls, []string{"/v1/scans/" + scanID}) {
		t.Errorf("polls %v", s.polls)
	}

	s = &stub{post: always(clear())}
	chitonscan(t, serve(t, s), path)
	if got := s.uploads[0]; len(got.query) != 0 || !slices.Equal(got.parts, []string{"file"}) {
		t.Errorf("query %v, parts %v", got.query, got.parts)
	}
}

func TestPolling(t *testing.T) {
	s := &stub{post: always(accepted()), get: inOrder(running(), running(), running(), running(), running(), clear())}
	path := file(t, "a", "a")
	o := chitonscan(t, serve(t, s), path)
	check(t, o, 0, path+": OK")
	want := []time.Duration{1, 2, 4, 8, 10, 10}
	for i := range want {
		want[i] *= time.Second
	}
	if !slices.Equal(o.waits, want) {
		t.Errorf("waited %v, want %v", o.waits, want)
	}
}

func TestRetryAfter(t *testing.T) {
	path := file(t, "a", "content")
	full := problem(503, ProblemCodeQueueFull, "30")

	s := &stub{post: inOrder(full, problem(429, ProblemCodeOwnerShare, "7"), clear())}
	o := chitonscan(t, serve(t, s), path)
	check(t, o, 0, path+": OK")
	if !slices.Equal(o.waits, []time.Duration{30 * time.Second, 7 * time.Second}) {
		t.Errorf("waited %v", o.waits)
	}
	if s.uploads[2].content != "content" {
		t.Errorf("sent again holding %q", s.uploads[2].content)
	}

	s = &stub{post: always(full)}
	check(t, chitonscan(t, serve(t, s), path), 2, path+": queue_full ERROR")
	if uploads, _ := s.counts(); uploads != 6 {
		t.Errorf("%d uploads, want 6", uploads)
	}

	down := problem(503, ProblemCodeDependencyUnavailable, "30")
	s = &stub{post: always(accepted()), get: inOrder(down, down, down, down, down, running(), down, clear())}
	check(t, chitonscan(t, serve(t, s), path), 0, path+": OK")

	s = &stub{post: always(accepted()), get: always(down)}
	check(t, chitonscan(t, serve(t, s), path), 2, path+": dependency_unavailable ERROR")
	if _, polls := s.counts(); polls != 6 {
		t.Errorf("%d polls, want 6", polls)
	}
}

func TestAFailedUploadIsNotSentAgain(t *testing.T) {
	path := file(t, "a", "a")
	for name, r := range map[string]reply{
		"a dropped connection": {drop: true},
		"a 500":                problem(500, ProblemCodeInternalError, ""),
		"a 408":                problem(408, ProblemCodeUploadTimeout, ""),
	} {
		t.Run(name, func(t *testing.T) {
			s := &stub{post: always(r)}
			o := chitonscan(t, serve(t, s), path)
			if o.code != 2 || len(o.lines) != 1 || !strings.HasSuffix(o.lines[0], " ERROR") {
				t.Errorf("exit code %d, lines %q", o.code, o.lines)
			}
			if uploads, _ := s.counts(); uploads != 1 {
				t.Errorf("%d uploads, want 1", uploads)
			}
		})
	}
}

func TestAFailedPollIsSentAgain(t *testing.T) {
	path := file(t, "a", "a")
	bad := gateway(502)
	s := &stub{post: always(accepted()), get: inOrder(reply{drop: true}, bad, bad, running(), bad, bad, bad, clear())}
	check(t, chitonscan(t, serve(t, s), path), 0, path+": OK")

	s = &stub{post: always(accepted()), get: always(bad)}
	check(t, chitonscan(t, serve(t, s), path), 2, path+": the server answered 502 Bad Gateway ERROR")
	if _, polls := s.counts(); polls != 6 {
		t.Errorf("%d polls, want 6", polls)
	}

	s = &stub{post: always(accepted()), get: always(problem(404, ProblemCodeNotFound, ""))}
	check(t, chitonscan(t, serve(t, s), path), 2, path+": not_found ERROR")
	if _, polls := s.counts(); polls != 1 {
		t.Errorf("%d polls, want 1", polls)
	}
}

// The upload's redirect is one Go would follow as a GET; a 307 or 308 it never follows with a streamed body.
func TestARedirectIsNotFollowed(t *testing.T) {
	path := file(t, "a", "a")
	for name, tc := range map[string]struct {
		status int
		poll   bool
		line   string
	}{
		"of an upload": {status: 303, line: "the server answered 303 See Other"},
		"of a poll":    {status: 302, poll: true, line: "the server answered 302 Found"},
	} {
		t.Run(name, func(t *testing.T) {
			other := &stub{post: always(clear()), get: always(clear())}
			redirect := reply{status: tc.status, location: serve(t, other) + "/v1/scans/" + scanID, outside: true}
			s := &stub{post: always(redirect)}
			if tc.poll {
				s = &stub{post: always(accepted()), get: always(redirect)}
			}
			check(t, chitonscan(t, serve(t, s), path), 2, path+": "+tc.line+" ERROR")
			if uploads, polls := other.counts(); uploads+polls != 0 {
				t.Error("the redirect was followed")
			}
		})
	}
}

func TestServerAddress(t *testing.T) {
	for server, accepted := range map[string]bool{
		"https://scan.example.org":        true,
		"https://scan.example.org/prefix": true,
		"http://localhost:8080":           true,
		"http://127.0.0.1:8080":           true,
		"http://[::1]:8080":               true,
		"http://scan.example.org":         false,
		"http://localhost.example.org":    false,
		"http://10.0.0.1":                 false,
		"ftp://scan.example.org":          false,
		"scan.example.org":                false,
		"https://user@scan.example.org":   false,
		"https://scan.example.org/?a=b":   false,
	} {
		if _, err := serverURL(server); (err == nil) != accepted {
			t.Errorf("%s: %v", server, err)
		}
	}
}

func TestAnUntrustedCertificateIsRefused(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a request reached the server")
	}))
	t.Cleanup(server.Close)
	o := chitonscan(t, server.URL, file(t, "a", "a"))
	if o.code != 2 || !strings.Contains(o.stdout, "certificate") {
		t.Errorf("exit code %d:\n%s", o.code, o.stdout)
	}
}

func TestNames(t *testing.T) {
	for given, sent := range map[string]string{
		"dir/a.zip":              "a.zip",
		"a\nb\tc":                "a_b_c",
		"a\xff\xfeb":             "a__b",
		"a\u0085b":               "a_b",
		"é":                      "é",
		strings.Repeat("é", 300): strings.Repeat("é", 255),
	} {
		if got := sentName(given); got != sent {
			t.Errorf("sentName(%q) = %q, want %q", given, got, sent)
		}
	}

	// A name cannot forge a line of output.
	s := &stub{post: always(done(ScanResultOutcomeInfected, "", finding(FindingKindMalware, "Eicar\nx: OK")))}
	path := file(t, "a: OK\nb", "a")
	o := chitonscan(t, serve(t, s), path)
	check(t, o, 1, filepath.Dir(path)+"/a: OK_b: Eicar_x: OK FOUND")
	if s.uploads[0].name != "a: OK_b" {
		t.Errorf("sent as %q", s.uploads[0].name)
	}
}

func TestOnlyRegularFiles(t *testing.T) {
	s := &stub{post: always(clear())}
	server := serve(t, s)
	dir, missing := t.TempDir(), filepath.Join(t.TempDir(), "missing")
	check(t, chitonscan(t, server, dir, missing, "-"), 2,
		dir+": not a regular file ERROR", missing+": no such file or directory ERROR", "-: no such file or directory ERROR")
	if uploads, _ := s.counts(); uploads != 0 {
		t.Errorf("%d uploads", uploads)
	}
}

func TestCommandLine(t *testing.T) {
	path := file(t, "a", "a")
	tokenFile := file(t, "token", token+"\n")
	for name, tc := range map[string]struct {
		env  map[string]string
		args []string
		code int
	}{
		"no server":    {env: map[string]string{"CHITONSCAN_TOKEN": token}, args: []string{path}, code: 2},
		"no token":     {env: map[string]string{"CHITONSCAN_URL": "https://scan.example.org"}, args: []string{path}, code: 2},
		"no file":      {args: []string{"--server", "https://scan.example.org", "--token-file", tokenFile}, code: 2},
		"a bad flag":   {args: []string{"--token", "x", path}, code: 2},
		"no such file": {args: []string{"--server", "https://scan.example.org", "--token-file", path + "x", path}, code: 2},
		"version":      {args: []string{"--version"}, code: 0},
		"help":         {args: []string{"-h"}, code: 0},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), tc.args, func(k string) string { return tc.env[k] }, &stdout, &stderr, nil)
			if code != tc.code {
				t.Errorf("exit code %d, want %d: %s", code, tc.code, stderr.String())
			}
			if code == 2 && (stderr.Len() == 0 || stdout.Len() != 0) {
				t.Errorf("stdout %q, stderr %q", stdout.String(), stderr.String())
			}
		})
	}

	// The flags come before what the environment gives, and the token file's newline is not part of the token.
	s := &stub{post: always(clear())}
	var stdout bytes.Buffer
	env := map[string]string{"CHITONSCAN_URL": "https://scan.example.org", "CHITONSCAN_TOKEN": "another"}
	code := run(t.Context(), []string{"--server", serve(t, s), "--token-file", tokenFile, path},
		func(k string) string { return env[k] }, &stdout, io.Discard, nil)
	if code != 0 {
		t.Errorf("exit code %d: %s", code, stdout.String())
	}
}

// A 2 GiB file is uploaded without being held: the whole run, both ends of it, allocates a small part of that.
func TestALargeFileIsStreamed(t *testing.T) {
	if testing.Short() {
		t.Skip("sends 2 GiB")
	}
	const size = 2 << 30
	path := file(t, "large", "")
	if err := os.Truncate(path, size); err != nil {
		t.Fatal(err)
	}
	var sent int64
	answer := scanResult(ScanResultOutcomeClean, "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			t.Error(err)
			return
		}
		part, err := multipart.NewReader(r.Body, params["boundary"]).NextRawPart()
		if err != nil {
			t.Error(err)
			return
		}
		sent, _ = io.Copy(io.Discard, part)
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write(answer)
	}))
	t.Cleanup(server.Close)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	o := chitonscan(t, server.URL, path)
	runtime.ReadMemStats(&after)
	check(t, o, 0, path+": OK")
	if sent != size {
		t.Errorf("%d bytes arrived, want %d", sent, size)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 64<<20 {
		t.Errorf("%d MiB allocated", allocated>>20)
	}
}

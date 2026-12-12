package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
)

const scanID = "019389a6-6e8f-7c3a-9a35-5f0d2c1b7e44"

var apiRouter = sync.OnceValues(func() (routers.Router, error) {
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi.yaml")
	if err != nil {
		return nil, err
	}
	return gorillamux.NewRouter(doc)
})

// reply is what the stub answers one request with.
type reply struct {
	status     int
	retryAfter string
	location   string
	body       []byte
	// outside the contract: what a gateway or a broken connection gives, which is not checked against it.
	outside bool
	drop    bool
}

// received is one upload the stub was given.
type received struct {
	query    url.Values
	parts    []string
	name     string
	password string
	content  string
}

// stub is a /v1 server that checks each request, and each answer it gives, against api/openapi.yaml. post and get say
// what to answer the nth upload and the nth poll, from 0.
type stub struct {
	t         *testing.T
	post, get func(n int) reply

	mu      sync.Mutex
	uploads []received
	polls   []string
}

func (s *stub) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return
	}
	router, err := apiRouter()
	if err != nil {
		s.t.Errorf("api/openapi.yaml: %v", err)
		return
	}
	route, params, err := router.FindRoute(req)
	if err != nil {
		s.t.Errorf("%s %s is not in api/openapi.yaml: %v", req.Method, req.URL.Path, err)
		return
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	input := &openapi3filter.RequestValidationInput{Request: req, Route: route, PathParams: params,
		Options: &openapi3filter.Options{AuthenticationFunc: openapi3filter.NoopAuthenticationFunc}}
	if err := openapi3filter.ValidateRequest(req.Context(), input); err != nil {
		s.t.Errorf("%s %s is not a request of api/openapi.yaml: %v", req.Method, req.URL.Path, err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer "+token {
		s.t.Errorf("%s %s: Authorization is %q", req.Method, req.URL.Path, got)
	}

	s.mu.Lock()
	var next func(int) reply
	var n int
	if req.Method == http.MethodPost {
		next, n = s.post, len(s.uploads)
		s.uploads = append(s.uploads, s.form(req, body))
	} else {
		next, n = s.get, len(s.polls)
		s.polls = append(s.polls, req.URL.Path)
	}
	s.mu.Unlock()
	if next == nil {
		s.t.Errorf("an unexpected %s %s", req.Method, req.URL.Path)
		return
	}

	a := next(n)
	if a.drop {
		panic(http.ErrAbortHandler)
	}
	header := http.Header{}
	if !a.outside {
		header.Set("Content-Type", "application/json")
		if a.status >= http.StatusBadRequest {
			header.Set("Content-Type", "application/problem+json")
		}
	}
	if a.retryAfter != "" {
		header.Set("Retry-After", a.retryAfter)
	}
	if a.location != "" {
		header.Set("Location", a.location)
	}
	if !a.outside {
		out := &openapi3filter.ResponseValidationInput{RequestValidationInput: input, Status: a.status, Header: header,
			Options: &openapi3filter.Options{IncludeResponseStatus: true}}
		out.SetBodyBytes(a.body)
		if err := openapi3filter.ValidateResponse(req.Context(), out); err != nil {
			s.t.Errorf("the stub's %d is not in api/openapi.yaml: %v\n%s", a.status, err, a.body)
		}
	}
	for k, v := range header {
		w.Header()[k] = v
	}
	w.WriteHeader(a.status)
	_, _ = w.Write(a.body)
}

// form reads an upload's parts.
func (s *stub) form(req *http.Request, body []byte) received {
	got := received{query: req.URL.Query()}
	_, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil {
		s.t.Errorf("the upload's content type: %v", err)
		return got
	}
	parts := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for {
		part, err := parts.NextRawPart()
		if errors.Is(err, io.EOF) {
			return got
		}
		if err != nil {
			s.t.Errorf("the upload: %v", err)
			return got
		}
		value, err := io.ReadAll(part)
		if err != nil {
			s.t.Errorf("the upload: %v", err)
		}
		got.parts = append(got.parts, part.FormName())
		switch part.FormName() {
		case "file":
			got.name, got.content = part.FileName(), string(value)
		case "archivePassword":
			got.password = string(value)
		}
	}
}

func (s *stub) counts() (uploads, polls int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.uploads), len(s.polls)
}

func serve(t *testing.T, s *stub) string {
	t.Helper()
	s.t = t
	server := httptest.NewServer(s)
	t.Cleanup(server.Close)
	return server.URL
}

// scanResult is a completed scan, or with no outcome one still running.
func scanResult(outcome ScanResultOutcome, reason ScanResultReason, findings ...Finding) []byte {
	now := time.Now().UTC()
	r := ScanResult{ScanId: scanID, State: Running, Findings: append([]Finding{}, findings...),
		CautionReasons: []string{}, Placement: ScanResultPlacementNone, ReceivedAt: now}
	if outcome != "" {
		r.State, r.Outcome, r.CompletedAt = Completed, &outcome, &now
	}
	if reason != "" {
		r.Reason = &reason
	}
	b, err := json.Marshal(r)
	if err != nil {
		panic(err)
	}
	return b
}

func finding(kind FindingKind, signature string) Finding {
	severity := Critical
	if kind != FindingKindMalware {
		severity = Medium
	}
	return Finding{Kind: kind, Signature: signature, Severity: severity, Location: []string{}}
}

func done(outcome ScanResultOutcome, reason ScanResultReason, findings ...Finding) reply {
	return reply{status: http.StatusOK, body: scanResult(outcome, reason, findings...)}
}

func clear() reply { return done(ScanResultOutcomeClean, "") }

func running() reply { return reply{status: http.StatusOK, body: scanResult("", "")} }

func accepted() reply {
	return reply{status: http.StatusAccepted, location: "/v1/scans/" + scanID, body: scanResult("", "")}
}

func problem(status int, code ProblemCode, retryAfter string) reply {
	b, err := json.Marshal(Problem{Type: "https://chitonscan.io/problems/test", Title: "Test", Status: status, Code: code})
	if err != nil {
		panic(err)
	}
	return reply{status: status, retryAfter: retryAfter, body: b}
}

func gateway(status int) reply {
	return reply{status: status, body: []byte("<html>bad gateway</html>"), outside: true}
}

func always(r reply) func(int) reply { return func(int) reply { return r } }

// inOrder gives each reply in turn.
func inOrder(replies ...reply) func(int) reply {
	return func(n int) reply { return replies[min(n, len(replies)-1)] }
}

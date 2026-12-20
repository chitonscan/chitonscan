package mdcompat

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"

	"github.com/chitonscan/chitonscan/internal/problem"
	"github.com/chitonscan/chitonscan/internal/queue"
	"github.com/chitonscan/chitonscan/internal/records"
)

// The contract: api/openapi-metadefender.yaml.

func contractRouter(t *testing.T) routers.Router {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi-metadefender.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(t.Context()); err != nil {
		t.Fatalf("api/openapi-metadefender.yaml: %v", err)
	}
	r, err := gorillamux.NewRouter(doc)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// call makes a request of the handler as it is mounted, under /metadefender, and checks the answer against the
// contract.
func call(t *testing.T, f *fake, method, path, body string, headers ...string) answer {
	t.Helper()
	h := http.StripPrefix("/metadefender", Handler(f, settings))
	r := httptest.NewRequestWithContext(t.Context(), method, "http://chiton.example/metadefender"+path,
		strings.NewReader(body))
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	a := answer{w.Code, w.Header(), w.Body.Bytes()}

	route, params, err := contractRouter(t).FindRoute(r)
	if err != nil {
		if a.status != 404 || !bytes.Contains(a.body, []byte(unsupported404)) {
			t.Errorf("%s %s is not in the contract and not answered as not provided: %d %s", method, path, a.status, a.body)
		}
		return a
	}
	in := &openapi3filter.ResponseValidationInput{
		RequestValidationInput: &openapi3filter.RequestValidationInput{Request: r, Route: route, PathParams: params,
			Options: &openapi3filter.Options{AuthenticationFunc: openapi3filter.NoopAuthenticationFunc}},
		Status: a.status, Header: a.header, Options: &openapi3filter.Options{IncludeResponseStatus: true},
	}
	in.SetBodyBytes(a.body)
	if err := openapi3filter.ValidateResponse(t.Context(), in); err != nil {
		t.Errorf("%s %s: %d is not in the contract: %v\n%s", method, path, a.status, err, a.body)
	}
	return a
}

func TestContract(t *testing.T) {
	done := time.Date(2026, 12, 2, 10, 41, 7, 0, time.UTC)
	running := &records.Scan{ID: scanUUID, State: "running", ReceivedAt: done}
	infected := completed("infected")
	infected.Findings = []records.Finding{{Signature: "Eicar", Kind: "malware", Location: []string{"a.zip", "e.com"}}}
	n := int64(2)

	call(t, &fake{}, "POST", "/file", "x", append(key, "filename", "a.txt")...)
	call(t, &fake{}, "POST", "/file", "x")
	call(t, &fake{}, "POST", "/file", "x", append(key, "Content-Type", "multipart/form-data; boundary=x")...)
	call(t, &fake{submit: func(Submission) error { return problem.New(problem.QueueFull) }}, "POST", "/file", "x", key...)
	call(t, &fake{submit: func(Submission) error { return problem.New(problem.TooLarge) }}, "POST", "/file", "x", key...)
	call(t, &fake{row: running, progress: queue.Progress{Done: 1, Total: 3}}, "GET", "/file/"+scanUUID, "", key...)
	call(t, &fake{row: infected}, "GET", "/file/"+scanUUID, "", key...)
	call(t, &fake{row: completed("clean")}, "GET", "/file/"+strings.ReplaceAll(scanUUID, "-", ""), "", key...)
	call(t, &fake{}, "GET", "/file/nope", "", key...)
	call(t, &fake{}, "POST", "/file/"+scanUUID+"/cancel", "", key...)
	call(t, &fake{err: problem.New(problem.AlreadyCompleted)}, "POST", "/file/"+scanUUID+"/cancel", "", key...)
	call(t, &fake{latest: infected}, "GET", "/hash/"+strings.Repeat("ab", 32), "", key...)
	call(t, &fake{}, "GET", "/hash/"+strings.Repeat("ab", 32), "", key...)
	call(t, &fake{}, "GET", "/hash/"+strings.Repeat("ab", 16), "", key...)
	call(t, &fake{}, "GET", "/version", "", key...)
	call(t, &fake{status: Status{Up: true, Admitted: &n, SignatureVersion: "27100"}}, "GET", "/status", "", key...)
	call(t, &fake{status: Status{Up: false}}, "GET", "/status", "", key...)
	call(t, &fake{status: Status{Up: true, SignatureVersion: "27100"}}, "GET", "/stat/engines", "", key...)
	call(t, &fake{}, "GET", "/stat/engines", "")
	call(t, &fake{}, "POST", "/login", "", key...)
}

// Every code that a completed scan can be shown with is one the contract lists.
func TestContractListsEveryCode(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromFile("../../api/openapi-metadefender.yaml")
	if err != nil {
		t.Fatal(err)
	}
	listed := map[float64]bool{}
	for _, v := range doc.Components.Schemas["ResultCode"].Value.Enum {
		listed[v.(float64)] = true
	}
	for k, r := range outcomes {
		if !listed[float64(r.Code)] {
			t.Errorf("%+v is %d, which the contract does not list", k, r.Code)
		}
	}
	for _, r := range []result{suspicious, inProgress} {
		if !listed[float64(r.Code)] {
			t.Errorf("%d is not listed", r.Code)
		}
	}
}

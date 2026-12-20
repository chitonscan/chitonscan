package problem

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, err error) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	w := httptest.NewRecorder()
	Write(w, err, 30*time.Second)
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("%v: %s", err, w.Body)
	}
	return w, body
}

func TestEveryCodeHasAStatusSlugAndTitle(t *testing.T) {
	if !slices.IsSorted(Codes()) || len(Codes()) != len(codes) {
		t.Fatal("Codes is not every code, sorted")
	}
	for _, code := range Codes() {
		c := codes[code]
		if c.status < 400 || c.status > 599 || c.slug == "" || c.title == "" {
			t.Errorf("%s: %+v", code, c)
		}
		w, body := write(t, New(code))
		if w.Code != c.status || body["code"] != code || body["status"] != float64(c.status) ||
			body["type"] != "https://chitonscan.io/problems/"+c.slug || body["title"] != c.title {
			t.Errorf("%s: %d %s", code, w.Code, w.Body)
		}
		if got := w.Header().Get("Content-Type"); got != "application/problem+json" {
			t.Errorf("%s: Content-Type %q", code, got)
		}
		if Status(code) != c.status {
			t.Errorf("Status(%s) = %d", code, Status(code))
		}
	}
	if Status("no_such_code") != 0 {
		t.Error("Status of a code that does not exist is not 0")
	}
}

func TestRetryAfterOnlyWhereItMayWorkLater(t *testing.T) {
	for _, code := range Codes() {
		w, body := write(t, New(code))
		want := codes[code].slug == "over-capacity" || codes[code].slug == "unavailable" || code == TooManyAttempts
		if got := w.Header().Get("Retry-After") == "30"; got != want || (body["retryAfter"] == float64(30)) != want {
			t.Errorf("%s: Retry-After %q, body %v; want %v", code, w.Header().Get("Retry-After"), body["retryAfter"], want)
		}
	}
}

func TestOnlyTheFieldsOfTheProblemAreSent(t *testing.T) {
	cause := errors.New("password=hunter2 refused by 10.0.0.7")
	_, body := write(t, Down(DepDatabase, cause))
	if body["detail"] != "database" || body["code"] != DependencyUnavailable {
		t.Errorf("%v", body)
	}
	for _, err := range []error{Wrap(Schema, cause), Down(DepValkey, cause), With(Mapped, "a, b"), cause} {
		w, _ := write(t, err)
		if strings.Contains(w.Body.String(), "hunter2") || strings.Contains(w.Body.String(), "10.0.0.7") {
			t.Errorf("the cause is in the body: %s", w.Body)
		}
	}
	if _, body := write(t, With(Mapped, "a, b")); body["detail"] != "a, b" {
		t.Errorf("detail: %v", body)
	}
}

func TestAnErrorThatIsNotAProblemIsInternal(t *testing.T) {
	w, body := write(t, errors.New("boom"))
	if w.Code != http.StatusInternalServerError || body["code"] != Internal || body["detail"] != nil {
		t.Errorf("%d %v", w.Code, body)
	}
	// A problem with a code that is not in the table is internal too, not a status of 0.
	w, body = write(t, &Error{Code: "made_up"})
	if w.Code != http.StatusInternalServerError || body["code"] != Internal {
		t.Errorf("%d %v", w.Code, body)
	}
}

func TestViolationsAreSentForInvalidConfigOnly(t *testing.T) {
	v := []Violation{{Rule: "session_idle", Message: "auth.session_idle is more than auth.session_ttl"}}
	_, body := write(t, Invalid(v))
	got, _ := body["violations"].([]any)
	if len(got) != 1 || got[0].(map[string]any)["rule"] != "session_idle" {
		t.Errorf("%v", body)
	}
	if _, body := write(t, &Error{Code: Schema, Violations: v}); body["violations"] != nil {
		t.Errorf("violations on another code: %v", body)
	}
}

// Classify is the one place that says what a refusal is: Write sends what it says, and a writer of another shape reads
// the same.
func TestClassifyIsWhatWriteSends(t *testing.T) {
	for _, code := range Codes() {
		c := Classify(With(code, "why"), 30*time.Second)
		w, body := write(t, With(code, "why"))
		if c.Code != code || c.Status != w.Code || c.Detail != "why" || c.Retry != (w.Header().Get("Retry-After") != "") ||
			(c.Retry && c.RetryAfter != 30) || body["code"] != code {
			t.Errorf("%s: %+v, wrote %d %q", code, c, w.Code, w.Header().Get("Retry-After"))
		}
	}
	if c := Classify(errors.New("secret"), 0); c.Code != Internal || c.Status != 500 || c.Detail != "" {
		t.Errorf("an error that is no problem: %+v", c)
	}
	if c := Classify(New("no_such_code"), 0); c.Code != Internal || c.Status != 500 {
		t.Errorf("a code that does not exist: %+v", c)
	}
}

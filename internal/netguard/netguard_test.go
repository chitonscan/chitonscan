package netguard

import (
	"net/http"
	"testing"
)

func redirect(t *testing.T, check func(*http.Request, []*http.Request) error, from, to string) (*http.Request, error) {
	t.Helper()
	first, _ := http.NewRequest(http.MethodGet, from, nil)
	next, _ := http.NewRequest(http.MethodGet, to, nil)
	next.Header.Set("Authorization", "Bearer TOKEN")
	return next, check(next, []*http.Request{first})
}

func TestRedirectToAHostOutsideTheAllowListIsRefused(t *testing.T) {
	check := CheckRedirectAllowed([]string{"repo.example.com", "*.cdn.example.com"})
	for to, ok := range map[string]bool{
		"https://repo.example.com/x":      true,
		"https://a.cdn.example.com/x":     true,
		"https://cdn.example.com/x":       false,
		"https://other.example.net/x":     false,
		"https://repo.example.com.evil/x": false,
	} {
		_, err := redirect(t, check, "https://repo.example.com/start", to)
		if (err == nil) != ok {
			t.Errorf("%s: err = %v, want allowed = %v", to, err, ok)
		}
	}
}

func TestNoAllowListFollowsAnyHost(t *testing.T) {
	if _, err := redirect(t, CheckRedirectAllowed(nil), "https://a.example.com/", "https://b.example.net/"); err != nil {
		t.Fatal(err)
	}
}

func TestRedirectToAnotherHostDropsTheToken(t *testing.T) {
	req, err := redirect(t, CheckRedirect, "https://a.example.com/", "https://b.example.com/")
	if err != nil || req.Header.Get("Authorization") != "" {
		t.Fatalf("err = %v, Authorization = %q", err, req.Header.Get("Authorization"))
	}
	req, err = redirect(t, CheckRedirect, "https://a.example.com/x", "https://a.example.com/y")
	if err != nil || req.Header.Get("Authorization") == "" {
		t.Fatalf("a same-host redirect lost the token: %v", err)
	}
}

func TestRedirectToAnotherSchemeIsRefused(t *testing.T) {
	if _, err := redirect(t, CheckRedirect, "https://a.example.com/", "http://a.example.com/"); err == nil {
		t.Fatal("scheme change allowed")
	}
}

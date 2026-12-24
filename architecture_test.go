package chitonscan_test

// The dependency rule, and which module may import which library, checked on every build. The foundation packages
// import no other module of the service; only cmd/chitond imports the roles (frontdoor, worker and web); the client
// imports nothing of the service, so it uses only the public API; and each third-party library is imported only by the
// packages listed for it, so that it can be replaced in one place.

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/chitonscan/chitonscan/internal/identity"
	"github.com/chitonscan/chitonscan/internal/queue"
)

const module = "github.com/chitonscan/chitonscan"

// leaves import no other module of the service.
var leaves = []string{"config", "crypt", "token", "obs", "kube", "problem"}

// onlyMain may be imported by cmd/chitond and nothing else.
var onlyMain = []string{"frontdoor", "worker", "web"}

// testOnly may be imported only by _test.go files.
const testOnly = "internal/db/dbtest"

// libraries may be imported only by the packages listed, so each can be replaced in one place.
var libraries = map[string][]string{
	"github.com/hibiken/asynq":            {"internal/queue"},
	"github.com/aws/aws-sdk-go-v2":        {"internal/store", "internal/storage"},
	"github.com/aws/smithy-go":            {"internal/store", "internal/storage"},
	"github.com/pressly/goose":            {"internal/db"},
	"github.com/jackc/pgx":                {"internal/db", "internal/records", "internal/identity", "internal/audit", "internal/web", "cmd/chitond"},
	"github.com/redis/go-redis":           {"internal/queue", "internal/cache", "internal/identity", "internal/web", "cmd/chitond"},
	"github.com/elastic/go-seccomp-bpf":   {"cmd/inspect-exec"},
	"github.com/gabriel-vasile/mimetype":  {"internal/inspect"},
	"github.com/ProtonMail/go-crypto":     {"internal/inspect"},
	"github.com/prometheus/client_golang": {"internal/obs"},
	"sigs.k8s.io/yaml":                    {"internal/config"},
	"golang.org/x/sync":                   {"cmd/chitond"},
	"golang.org/x/crypto":                 {"internal/identity"},
	"github.com/coreos/go-oidc":           {"internal/identity"},
	"golang.org/x/oauth2":                 {"internal/identity"},
	"golang.org/x/net/bpf":                {"cmd/inspect-exec"},
	"golang.org/x/sys/unix":               {"cmd/inspect-exec"},
	"github.com/google/uuid":              {"internal/frontdoor", "internal/web"},
	"github.com/klauspost/compress":       {"internal/pipeline"},
	"github.com/ulikunitz/xz":             {"internal/pipeline"},
	// The API contract is checked with it in tests, and nothing but tests imports it.
	"github.com/getkin/kin-openapi":         {},
	"github.com/santhosh-tekuri/jsonschema": {},
}

// imports maps each package directory (relative to the repository) to what its non-test files import.
func imports(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, root := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			dir := filepath.ToSlash(filepath.Dir(path))
			for _, spec := range f.Imports {
				p, _ := strconv.Unquote(spec.Path.Value)
				out[dir] = append(out[dir], p)
			}
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	return out
}

// moduleOf returns the service module a package directory belongs to: "config" for internal/config/…, "" otherwise.
func moduleOf(dir string) string {
	rest, ok := strings.CutPrefix(dir, "internal/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "/")
	return name
}

func TestDependencyRule(t *testing.T) {
	for dir, imps := range imports(t) {
		own := moduleOf(dir)
		for _, imp := range imps {
			target, ok := strings.CutPrefix(imp, module+"/")
			if !ok {
				continue
			}
			to := moduleOf(target)
			if slices.Contains(leaves, own) && to != "" && to != own {
				t.Errorf("%s imports %s: %s depends on no other module", dir, imp, own)
			}
			if slices.Contains(onlyMain, to) && to != own && dir != "cmd/chitond" {
				t.Errorf("%s imports %s: only cmd/chitond may", dir, imp)
			}
			if dir == "cmd/chitonscan" || strings.HasPrefix(dir, "cmd/chitonscan/") {
				t.Errorf("%s imports %s: the client uses only the public API", dir, imp)
			}
			if target == testOnly {
				t.Errorf("%s imports %s: only _test.go files may", dir, imp)
			}
		}
	}
}

// The client is built and tested on the public API alone, so its tests import no module either.
func TestClientTestsImportNoModule(t *testing.T) {
	files, err := filepath.Glob("cmd/chitonscan/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("cmd/chitonscan: %d files, %v", len(files), err)
	}
	for _, path := range files {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range f.Imports {
			if p, _ := strconv.Unquote(spec.Path.Value); strings.HasPrefix(p, module+"/") {
				t.Errorf("%s imports %s: the client uses only the public API", path, p)
			}
		}
	}
}

func TestLibrariesStayInTheirModules(t *testing.T) {
	for dir, imps := range imports(t) {
		for _, imp := range imps {
			for lib, allowed := range libraries {
				if imp != lib && !strings.HasPrefix(imp, lib+"/") {
					continue
				}
				if !slices.ContainsFunc(allowed, func(a string) bool { return dir == a || strings.HasPrefix(dir, a+"/") }) {
					t.Errorf("%s imports %s: only %v may", dir, imp, allowed)
				}
			}
		}
	}
}

// inspect-exec starts for every tool, so it takes nothing but the standard library and the modules of its filter: every
// other package it linked would be initialised on each start.
func TestLauncherImportsOnlyItsFilter(t *testing.T) {
	filter := []string{"github.com/elastic/go-seccomp-bpf", "golang.org/x/net/bpf", "golang.org/x/sys/unix"}
	imps := imports(t)["cmd/inspect-exec"]
	if len(imps) == 0 {
		t.Fatal("cmd/inspect-exec imports nothing: was it moved?")
	}
	for _, imp := range imps {
		// A path whose first element holds no dot is the standard library's.
		first, _, _ := strings.Cut(imp, "/")
		if strings.Contains(first, ".") && !slices.Contains(filter, imp) {
			t.Errorf("cmd/inspect-exec imports %s: only the standard library and %v", imp, filter)
		}
	}
}

// identity does not import queue, so it holds queue's reason for a revoked submitter as a constant of its own; the
// two must stay the same string, or a recheck would cancel with a reason the rest of the service does not know.
func TestRevokedReasonsAgree(t *testing.T) {
	if identity.ReasonPermissionRevoked != queue.ReasonPermissionRevoked {
		t.Errorf("identity says %q, queue says %q", identity.ReasonPermissionRevoked, queue.ReasonPermissionRevoked)
	}
}

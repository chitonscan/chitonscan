//go:build deployed

// Checks 8 to 11 of M5's exit test (docs/lld/main.md): an administrator corrects and deletes real uploads, and each
// file is where, and tagged as, fileActions said. They are part of TestDeployedStorage. Every file here is clean and its
// content is used by no other check, so no correction changes what another check finds.
package main_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fileAction struct {
	Action string `json:"action"`
	To     string `json:"to"`
}

// filed is what an administrator is told of a scan's file, and what became of it.
type filed struct {
	Scan struct {
		Placement string `json:"placement"`
	} `json:"scan"`
	PlacementReason string `json:"placementReason"`
	FileActions     *struct {
		Clean    fileAction `json:"clean"`
		PUA      fileAction `json:"pua"`
		Infected fileAction `json:"infected"`
		Unsure   fileAction `json:"unsure"`
		Delete   bool       `json:"delete"`
		Shared   bool       `json:"shared"`
	} `json:"fileActions"`
}

// corrector is the default administrator, signed in with a local password.
type corrector struct {
	*gatewayClient
	output func() string
}

func (st *idStack) newCorrector(t *testing.T) corrector {
	t.Helper()
	m := st.newGatewayClient(t)
	password := strings.TrimSpace(st.s.run(t, "run", "--rm", "-T", "admin-reset"))
	const changed = "the deployed test's own password"
	post := func(path string, body map[string]string, want int) {
		t.Helper()
		b, _ := json.Marshal(body)
		status, out := m.do(m.user, http.MethodPost, path, b, map[string]string{"Content-Type": "application/json"})
		if status != want {
			t.Fatalf("POST %s: %d %s", path, status, out)
		}
	}
	post("/auth/local", map[string]string{"username": "admin", "password": password}, http.StatusOK)
	post("/ui/api/me/password", map[string]string{"current": password, "new": changed}, http.StatusNoContent)
	post("/auth/local", map[string]string{"username": "admin", "password": changed}, http.StatusOK)
	return corrector{m, st.output("worker")}
}

func (c corrector) filed(id string) filed {
	c.t.Helper()
	status, body := c.do(c.user, http.MethodGet, "/ui/api/scans/"+id, nil, nil)
	var d filed
	if status != http.StatusOK || json.Unmarshal(body, &d) != nil || d.FileActions == nil {
		c.t.Fatalf("scan %s: %d %s", id, status, body)
	}
	return d
}

// post asks for a correction or a delete, waits until the file has been dealt with, and returns what the scan is then.
func (c corrector) post(id, what string, body []byte) filed {
	c.t.Helper()
	status, out := c.do(c.user, http.MethodPost, "/ui/api/scans/"+id+"/"+what, body,
		map[string]string{"Content-Type": "application/json"})
	if status != http.StatusAccepted {
		c.t.Fatalf("%s of %s: %d %s", what, id, status, out)
	}
	var shown struct {
		Scan struct {
			Placement string `json:"placement"`
		} `json:"scan"`
	}
	until(c.t, 3*time.Minute, what+" of "+id, c.output, func() bool {
		_, b := c.do(c.user, http.MethodGet, "/ui/api/scans/"+id, nil, nil)
		return json.Unmarshal(b, &shown) == nil && shown.Scan.Placement != "" && shown.Scan.Placement != "pending"
	})
	return c.filed(id)
}

// correct corrects the scan to result, having been told that action, to the place under places when it moves, is what
// will happen to the file.
func (c corrector) correct(id, result, action, to string) filed {
	c.t.Helper()
	a := c.filed(id).FileActions
	told := map[string]fileAction{"clean": a.Clean, "pua": a.PUA, "infected": a.Infected, "unsure": a.Unsure}[result]
	want := fileAction{Action: action}
	if to != "" {
		want.To = "http://seaweedfs:8333/places/" + to
	}
	if told != want {
		c.t.Fatalf("correcting %s to %s: fileActions said %+v, want %+v", id, result, told, want)
	}
	body, _ := json.Marshal(map[string]string{"result": result})
	d := c.post(id, "correct", body)
	if d.PlacementReason != "" {
		c.t.Errorf("correcting %s to %s: %s", id, result, d.PlacementReason)
	}
	return d
}

// deleted deletes the scan's upload, having been told that there is one and whether another scan uses it.
func (c corrector) deleted(id string, shared bool) filed {
	c.t.Helper()
	if a := c.filed(id).FileActions; !a.Delete || a.Shared != shared {
		c.t.Fatalf("before deleting %s: delete %t, shared %t, want shared %t", id, a.Delete, a.Shared, shared)
	}
	d := c.post(id, "delete", nil)
	if d.Scan.Placement != "deleted" {
		c.t.Errorf("deleting %s: placement %q %q", id, d.Scan.Placement, d.PlacementReason)
	}
	c.nothing(id, d)
	return d
}

// nothing is that no file action is offered for a scan with no file.
func (c corrector) nothing(id string, d filed) {
	c.t.Helper()
	a, none := d.FileActions, fileAction{Action: "none"}
	if a.Delete || a.Clean != none || a.PUA != none || a.Infected != none || a.Unsure != none {
		c.t.Errorf("scan %s has no file, and is offered %+v", id, *a)
	}
}

// correctionsOfUploads is checks 8 to 11. done waits until tester's upload has been placed.
func correctionsOfUploads(t *testing.T, st *idStack, tester *gatewayClient, done func(id, what string) shown) {
	t.Helper()
	admin := st.newCorrector(t)
	uploaded := func(location, name string, content []byte) string {
		t.Helper()
		id := tester.upload(location, name, content)
		done(id, name+" is placed")
		return id
	}
	// files is what each object under places is to hold; nil is that there is none.
	files := func(what string, want map[string][]byte) {
		t.Helper()
		for key, content := range want {
			got, ok := object(t, "places", key)
			if ok != (content != nil) || !bytes.Equal(got, content) {
				t.Errorf("%s: places/%s: %q (%v), want %q", what, key, got, ok, content)
			}
		}
	}

	// 8. Correcting a moved file.
	c8 := []byte("a clean file whose result is corrected\n")
	id := uploaded("drop", "c8.txt", c8)
	admin.correct(id, "infected", "move", "quarantine")
	files("corrected to infected", map[string][]byte{"quarantine/c8.txt": c8, "drop/c8.txt": nil})
	admin.correct(id, "pua", "move", "drop")
	files("corrected to pua", map[string][]byte{"drop/c8.txt": c8, "quarantine/c8.txt": nil})
	admin.correct(id, "clean", "keep", "")
	files("corrected to clean", map[string][]byte{"drop/c8.txt": c8})
	admin.deleted(id, false)
	files("deleted", map[string][]byte{"drop/c8.txt": nil})

	// 9. Correcting a tagged file.
	c9 := []byte("a clean file that is tagged and then corrected\n")
	id = uploaded("tagged", "c9.txt", c9)
	admin.correct(id, "pua", "retag", "")
	files("corrected to pua", map[string][]byte{"tagged/c9.txt": c9})
	if got := tags(t, "places", "tagged/c9.txt")["chitonscan:outcome"]; got != "pua" {
		t.Errorf("the outcome tag is %q, want pua", got)
	}
	d := admin.correct(id, "infected", "delete", "")
	files("corrected to infected", map[string][]byte{"tagged/c9.txt": nil})
	admin.nothing(id, d)

	// 10. A file on a volume, which only the copy worker mounts.
	onVolume := func() ([]byte, bool) {
		to := filepath.Join(t.TempDir(), "copied")
		if st.s.command(t.Context(), "cp", "copy:/srv/kept/c10.txt", to).Run() != nil {
			return nil, false
		}
		b, err := os.ReadFile(to) //nolint:gosec // the test's own path
		return b, err == nil
	}
	c10 := []byte("a clean file on the volume that is corrected\n")
	id = uploaded("kept", "c10.txt", c10)
	admin.correct(id, "unsure", "keep", "")
	if got, ok := onVolume(); !ok || !bytes.Equal(got, c10) {
		t.Errorf("corrected to unsure: on the volume %q (%v)", got, ok)
	}
	d = admin.correct(id, "infected", "delete", "")
	if got, ok := onVolume(); ok {
		t.Errorf("corrected to infected: still on the volume %q", got)
	}
	admin.nothing(id, d)

	// 11. A shared file: two uploads of the same content under one name use one object.
	shared := []byte("a clean file uploaded twice\n")
	first, second := uploaded("drop", "c11.txt", shared), uploaded("drop", "c11.txt", shared)
	files("uploaded twice", map[string][]byte{"drop/c11.txt": shared, "drop/c11-" + second + ".txt": nil})
	if d = admin.deleted(first, true); d.PlacementReason != "shared" {
		t.Errorf("the first delete: reason %q, want shared", d.PlacementReason)
	}
	files("one deleted", map[string][]byte{"drop/c11.txt": shared})
	admin.deleted(second, false)
	files("both deleted", map[string][]byte{"drop/c11.txt": nil})

	moved := []byte("another clean file uploaded twice\n")
	first, second = uploaded("drop", "c11b.txt", moved), uploaded("drop", "c11b.txt", moved)
	if a := admin.filed(first).FileActions; !a.Shared {
		t.Error("the second pair is not shared")
	}
	admin.correct(first, "infected", "move", "quarantine")
	files("one moved", map[string][]byte{"quarantine/c11b.txt": moved, "drop/c11b.txt": moved})
	admin.deleted(second, false)
	files("the other deleted", map[string][]byte{"drop/c11b.txt": nil, "quarantine/c11b.txt": moved})
}

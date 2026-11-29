package app

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// FR-26: two consumers on two lanes of weight 3 and 1, each with a backlog: a worker with one
// slot serves them roughly three to one while both have work.
func TestLanesAreServedByWeight(t *testing.T) {
	e := newEnv(t)
	const other = "another-consumer-secret-0123456789-xyz"
	consumers := e.file("consumers2", `[{"name":"entrepot","secret":"`+secret+`","lane":"default"},{"name":"bulk","secret":"`+other+`","lane":"slow"}]`)
	lanes := map[string]string{"CHITOND_LANES": "default:3,slow:1", "CHITOND_CONSUMERS_FILE": consumers, "CHITOND_SLOTS": "1", "CHITOND_HEAVY_SLOTS": "0"}
	ing := e.start("ingress", lanes)

	postAs := func(sec, id string) {
		t.Helper()
		body := e.job(id, "/clean")
		m := hmac.New(sha256.New, []byte(sec))
		m.Write(body)
		req, _ := http.NewRequest("POST", "http://"+ing.addr+"/v1/webhook", bytes.NewReader(body))
		req.Header.Set("X-Entrepot-Signature", "sha256="+hex.EncodeToString(m.Sum(nil)))
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 202 {
			t.Fatalf("post %s: %v %v", id, resp, err)
		}
	}
	// The backlog is in place before the worker starts.
	for i := 0; i < 20; i++ {
		postAs(secret, fmt.Sprintf("f%d", i))
		postAs(other, fmt.Sprintf("s%d", i))
	}
	e.start("worker", lanes)
	eventually(t, "every job", 60*time.Second, func() bool { return len(e.callbacks()) == 40 })

	// The first sixteen completions, while both lanes still have work, come three to one.
	fast := 0
	for _, c := range e.callbacks()[:16] {
		if strings.HasPrefix(c.path, "/cb/f") {
			fast++
		}
	}
	if fast < 10 || fast > 14 {
		t.Fatalf("%d of the first 16 completions were from the lane of weight 3, want about 12", fast)
	}
}

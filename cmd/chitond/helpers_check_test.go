//go:build integration || deployed

package main_test

import "testing"

// Only asynq's failures to move a task of a wiped scan are let by, and every other error is still one.
func TestUnexpectedErrors(t *testing.T) {
	move := func(id, component string) string {
		return `worker-1  | {"level":"ERROR","msg":"Could not move task id=` + id + `:prepare from \"a\" to \"b\"","component":"` +
			component + `"}`
	}
	other := `worker-1  | {"level":"ERROR","msg":"worker: something else","role":"worker"}`
	warn := `worker-1  | {"level":"WARN","msg":"Could not move task id=w1:prepare","component":"asynq"}`
	for name, c := range map[string]struct {
		output string
		wiped  []string
		want   int
	}{
		"nothing logged":                {"", nil, 0},
		"a warning":                     {warn, nil, 0},
		"a wiped scan's task":           {move("w1", "asynq"), []string{"w1", "w2"}, 0},
		"the same with no scan wiped":   {move("w1", "asynq"), nil, 1},
		"another scan's task":           {move("x1", "asynq"), []string{"w1", "w2"}, 1},
		"a prefix of a wiped scan's id": {move("w10", "asynq"), []string{"w1"}, 1},
		"not asynq's":                   {move("w1", "worker"), []string{"w1"}, 1},
		"another error beside them":     {move("w1", "asynq") + "\n" + other + "\n" + move("w2", "asynq"), []string{"w1", "w2"}, 1},
	} {
		if got := unexpectedErrors(c.output, c.wiped); len(got) != c.want {
			t.Errorf("%s: %d errors let through, want %d: %q", name, len(got), c.want, got)
		}
	}
}

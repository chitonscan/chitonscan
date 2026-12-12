package obs

import (
	"errors"
	"net"
	"testing"
)

// /status shows what the latest call to each dependency found.
func TestDependencyStates(t *testing.T) {
	Observe("test-up", nil)
	Observe("test-down", &net.OpError{Op: "dial", Err: errors.New("refused")})
	Observe("test-answered", errors.New("the dependency's own refusal"))
	got := dependencyStates()
	if up, ok := got["test-up"]; !ok || !up {
		t.Errorf("test-up: %v", got)
	}
	if up, ok := got["test-down"]; !ok || up {
		t.Errorf("test-down: %v", got)
	}
	if _, ok := got["test-answered"]; ok {
		t.Errorf("an error that says nothing about reaching it: %v", got)
	}
}

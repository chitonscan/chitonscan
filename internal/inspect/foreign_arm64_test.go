package inspect

// foreignCall has nothing to call: an arm64 runner cannot be relied on to run 32-bit code. The filter program's test
// covers other architectures.
func foreignCall(string) {}

var foreignCalls []string

// Command chitonscan is the ChitonScan client. It speaks only the public /v1 API.
//
// It is built in work package 1.10; until then it only reports its version.
package main

import (
	"fmt"
	"os"
	"runtime/debug"
)

func main() {
	fmt.Fprintf(os.Stderr, "chitonscan %s: not built yet\n", version())
	os.Exit(2)
}

// version is the module version Go stamps into the binary from git; "(devel)" when it was built without one.
func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		return bi.Main.Version
	}
	return "(devel)"
}

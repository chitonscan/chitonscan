// Command chitonscan is the ChitonScan client. It speaks only the public /v1 API.
//
// It is built in work package 1.10; until then it only reports its version.
package main

import (
	"fmt"
	"os"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

func main() {
	fmt.Fprintf(os.Stderr, "chitonscan %s: not built yet\n", version)
	os.Exit(2)
}

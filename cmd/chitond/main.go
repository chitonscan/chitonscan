// Command chitond is the ChitonScan service. Its role (ingress, worker or web) is chosen with CHITOND_ROLE.
//
// The roles and commands are wired in work package 1.11; until then it only reports its version.
package main

import (
	"fmt"
	"os"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

func main() {
	fmt.Fprintf(os.Stderr, "chitond %s: no roles are built yet\n", version)
	os.Exit(2)
}

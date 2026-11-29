// Command chitonscan is a command-line scanner modelled on clamscan. It does not embed a scan engine: it sends files to a
// worker over the direct scan API, as clamdscan does to clamd.
package main

import (
	"os"

	"github.com/chitonscan/chitonscan/internal/scanclient"
)

func main() {
	os.Exit(scanclient.Run(os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}

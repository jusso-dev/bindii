// Command bindii is the Bindii behavioural firewall daemon and CLI.
package main

import (
	"os"

	"github.com/jusso-dev/bindii/internal/cli"
)

// Set at link time with -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
var (
	version = "dev"
	commit  = ""
	date    = ""
)

func main() {
	os.Exit(cli.Execute(cli.BuildInfo{Version: version, Commit: commit, Date: date}, os.Args[1:], os.Stdout, os.Stderr))
}

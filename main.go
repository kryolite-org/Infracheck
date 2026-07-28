package main

import (
	"os"

	"github.com/infracheck/infracheck/cmd"
)

var (
	version   = "0.1.0"
	buildDate = "2026-07-27"
)

func main() {
	cli := cmd.New(version, buildDate)
	os.Exit(cli.Run(os.Args[1:]))
}

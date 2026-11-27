// Command linger-runner provides the deterministic execution and 03 state kernel
// for DevScheduler r5.
package main

import (
	"context"
	"os"

	"github.com/moretea-egg/linger-runner/internal/cli"
)

func main() {
	os.Exit(cli.Run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

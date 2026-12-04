// Command sshcm manages an OpenSSH client config.
package main

import (
	"os"

	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/cli"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/tui"
)

var version = "dev"

func main() {
	cli.Version = version
	cli.TUI = tui.Run
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

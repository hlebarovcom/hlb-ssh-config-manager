// Package sshexec runs ssh and osascript safely: absolute binary paths,
// argument arrays (never a shell), validated aliases and timeouts.
package sshexec

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/config"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/validate"
)

// Binaries are fixed paths so a PATH entry cannot substitute them.
var (
	SSH       = "/usr/bin/ssh"
	OSAScript = "/usr/bin/osascript"
)

// probeHost is a name that matches no real block, used to parse the file.
const probeHost = "sshcm-validate.invalid"

// Runner runs ssh against one config.
type Runner struct {
	Config string // path to the config
	Custom bool   // pass -F; false keeps ssh's default lookup incl. /etc/ssh
}

func (r Runner) base() []string {
	if r.Custom {
		return []string{"-F", r.Config}
	}
	return nil
}

func run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed binary, argv array, validated args
	cmd.Stdin = nil
	var out, errb bytes.Buffer
	cmd.Stdout = &limited{w: &out, n: 1 << 20}
	cmd.Stderr = &limited{w: &errb, n: 64 << 10}
	err := cmd.Run()
	return out.Bytes(), errb.Bytes(), err
}

type limited struct {
	w *bytes.Buffer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.n - l.w.Len(); room > 0 {
		l.w.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func noMatchExec(path string) error {
	data, err := os.ReadFile(path) // #nosec G304 -- the config being validated
	if err != nil {
		return err
	}
	f, err := config.Parse(data)
	if err != nil {
		return err
	}
	if f.HasMatchExec() {
		return errors.New("config contains Match exec; sshcm will not run ssh -G on it because that would execute the command")
	}
	return nil
}

// Validate checks that ssh accepts the config at path. It is used on the
// candidate file before it replaces the real one.
func Validate(path string) error {
	if err := noMatchExec(path); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, stderr, err := run(ctx, SSH, "-F", path, "-G", "--", probeHost)
	if err != nil {
		msg := strings.TrimSpace(strings.ReplaceAll(string(stderr), path, "config"))
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}

// Effective returns ssh's resolved settings for alias.
func (r Runner) Effective(alias string) (map[string][]string, error) {
	if err := validate.Alias(alias); err != nil {
		return nil, err
	}
	if err := noMatchExec(r.Config); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, stderr, err := run(ctx, SSH, append(r.base(), "-G", "--", alias)...)
	if err != nil {
		return nil, fmt.Errorf("ssh -G: %s", strings.TrimSpace(string(stderr)))
	}
	m := map[string][]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), " ")
		m[k] = append(m[k], v)
	}
	return m, nil
}

// ExecRisks lists effective settings for alias that would run code when
// connecting, so callers can ask before testing or connecting.
func ExecRisks(eff map[string][]string) []string {
	var out []string
	for _, k := range []string{"proxycommand", "knownhostscommand", "remotecommand", "pkcs11provider", "securitykeyprovider"} {
		for _, v := range eff[k] {
			// $SSH_SK_PROVIDER is ssh's built-in default.
			if v != "none" && v != "" && v != "internal" && v != "$SSH_SK_PROVIDER" {
				out = append(out, k+" "+v)
			}
		}
	}
	if len(eff["permitlocalcommand"]) > 0 && eff["permitlocalcommand"][0] == "yes" {
		for _, v := range eff["localcommand"] {
			out = append(out, "localcommand "+v)
		}
	}
	return out
}

// Test tries a non-interactive login and runs "true" on the server.
func (r Runner) Test(alias string) (string, error) {
	if err := validate.Alias(alias); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	args := append(r.base(), "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-T", "--", alias, "true")
	_, stderr, err := run(ctx, SSH, args...)
	msg := strings.TrimSpace(string(stderr))
	if err != nil {
		if ctx.Err() != nil {
			return msg, errors.New("timed out")
		}
		if msg == "" {
			msg = err.Error()
		}
		return msg, errors.New(lastLine(msg))
	}
	return msg, nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}

// ConnectCmd returns an interactive ssh command for alias.
func (r Runner) ConnectCmd(alias string) (*exec.Cmd, error) {
	if err := validate.Alias(alias); err != nil {
		return nil, err
	}
	cmd := exec.Command(SSH, append(r.base(), "--", alias)...) // #nosec G204 -- fixed binary, alias validated
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd, nil
}

// The alias and config path are passed as argv to the run handler and
// quoted with "quoted form of", never spliced into the script text.
const terminalScript = `on run argv
	set cmd to "/usr/bin/ssh "
	if (count of argv) > 1 then set cmd to cmd & "-F " & quoted form of (item 2 of argv) & " "
	set cmd to cmd & "-- " & quoted form of (item 1 of argv)
	tell application "Terminal"
		activate
		do script cmd
	end tell
end run`

const itermScript = `on run argv
	set cmd to "/usr/bin/ssh "
	if (count of argv) > 1 then set cmd to cmd & "-F " & quoted form of (item 2 of argv) & " "
	set cmd to cmd & "-- " & quoted form of (item 1 of argv)
	tell application "iTerm"
		activate
		set w to (create window with default profile)
		tell current session of w to write text cmd
	end tell
end run`

// TerminalArgs builds the osascript argv for app ("Terminal" or "iTerm").
func (r Runner) TerminalArgs(app, alias string) ([]string, error) {
	if err := validate.Alias(alias); err != nil {
		return nil, err
	}
	var script string
	switch strings.ToLower(app) {
	case "", "terminal":
		script = terminalScript
	case "iterm", "iterm2":
		script = itermScript
	default:
		return nil, fmt.Errorf("unknown terminal %q (use Terminal or iTerm)", app)
	}
	args := []string{"-e", script, alias}
	if r.Custom {
		if err := validate.Text(r.Config); err != nil {
			return nil, err
		}
		args = append(args, r.Config)
	}
	return args, nil
}

// OpenTerminal opens a new terminal window running ssh alias.
func (r Runner) OpenTerminal(app, alias string) error {
	args, err := r.TerminalArgs(app, alias)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, stderr, err := run(ctx, OSAScript, args...)
	if err != nil {
		return fmt.Errorf("osascript: %s", strings.TrimSpace(string(stderr)))
	}
	return nil
}

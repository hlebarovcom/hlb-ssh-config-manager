package sshexec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func haveSSH(t *testing.T) {
	if _, err := os.Stat(SSH); err != nil {
		t.Skip("no ssh")
	}
}

func TestValidate(t *testing.T) {
	haveSSH(t)
	if err := Validate(write(t, "Host a\n  HostName x\n#[sshcm:off] Host b\n#[sshcm:off]   Bogus 1\n")); err != nil {
		t.Errorf("valid config rejected: %v", err)
	}
	err := Validate(write(t, "Host a\n  Bogus 1\n"))
	if err == nil || !strings.Contains(err.Error(), "Bad configuration option") {
		t.Errorf("bad config accepted: %v", err)
	}
	marker := filepath.Join(t.TempDir(), "ran")
	err = Validate(write(t, "Match exec \"touch "+marker+"\"\n  User x\n"))
	if err == nil {
		t.Error("Match exec accepted")
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatal("Match exec command was executed")
	}
}

func TestEffectiveAndRisks(t *testing.T) {
	haveSSH(t)
	r := Runner{Config: write(t, "Host a\n  HostName h.example\n  User u\n  Port 2222\n  ProxyCommand nc %h %p\n"), Custom: true}
	eff, err := r.Effective("a")
	if err != nil {
		t.Fatal(err)
	}
	if eff["hostname"][0] != "h.example" || eff["user"][0] != "u" || eff["port"][0] != "2222" {
		t.Errorf("eff %v", eff)
	}
	if risks := ExecRisks(eff); len(risks) != 1 || !strings.HasPrefix(risks[0], "proxycommand") {
		t.Errorf("risks %v", risks)
	}
	if _, err := r.Effective("-oProxyCommand=x"); err == nil {
		t.Error("dash alias accepted")
	}
}

func TestTerminalArgs(t *testing.T) {
	r := Runner{Config: "/tmp/x y/config", Custom: true}
	args, err := r.TerminalArgs("Terminal", "web")
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 4 || args[2] != "web" || args[3] != "/tmp/x y/config" || strings.Contains(args[1], "web") {
		t.Errorf("args %q", args)
	}
	for _, bad := range []string{`a"; do shell script "x`, "a b", "-x"} {
		if _, err := r.TerminalArgs("Terminal", bad); err == nil {
			t.Errorf("alias %q accepted", bad)
		}
	}
	if _, err := r.TerminalArgs("xterm", "web"); err == nil {
		t.Error("unknown terminal accepted")
	}
}

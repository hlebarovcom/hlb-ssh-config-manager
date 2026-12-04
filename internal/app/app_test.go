package app

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/keys"
)

func open(t *testing.T, content string) (*App, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), ".ssh")
	os.Mkdir(dir, 0o700)
	p := filepath.Join(dir, "config")
	os.WriteFile(p, []byte(content), 0o600)
	a, err := Open(p, true)
	if err != nil {
		t.Fatal(err)
	}
	return a, p
}

func ptr[T any](v T) *T { return &v }

func TestAddEditToggleRemove(t *testing.T) {
	a, p := open(t, "Host *\n  User me\n")
	c, err := a.AddPlan(HostSpec{Alias: "web", Options: map[string]string{"HostName": "10.0.0.1", "Port": "2222", "User": "deploy"}, Tags: &[]string{"prod"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.Diff, "+Host web") {
		t.Errorf("diff:\n%s", c.Diff)
	}
	if _, err := a.Commit(c, false); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(p)
	want := "# @tags: prod\nHost web\n  HostName 10.0.0.1\n  User deploy\n  Port 2222\n\nHost *\n  User me\n"
	if string(got) != want {
		t.Errorf("got\n%s", got)
	}
	if len(c.Notes) != 0 {
		t.Errorf("unexpected notes %v", c.Notes)
	}

	c, err = a.EditPlan("web", HostSpec{Options: map[string]string{"Port": "", "IdentityFile": "~/.ssh/id"}, Rename: "web1", Desc: ptr("Web")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Commit(c, false); err != nil {
		t.Fatal(err)
	}
	h, _ := a.File.Host(0)
	if h.Name() != "web1" || h.Get("port") != "" || h.Get("identityfile") != "~/.ssh/id" || h.Desc != "Web" {
		t.Errorf("edit: %+v", h)
	}

	c, _ = a.EnablePlan("web1", nil)
	a.Commit(c, false)
	if h, _ := a.File.Host(0); h.Enabled {
		t.Error("toggle failed")
	}
	c, _ = a.RemovePlan("web1")
	a.Commit(c, false)
	got, _ = os.ReadFile(p)
	if string(got) != "Host *\n  User me\n" {
		t.Errorf("after remove %q", got)
	}
}

func TestRejects(t *testing.T) {
	a, _ := open(t, "Host web\n  HostName x\n")
	cases := []HostSpec{
		{Alias: "web", Options: map[string]string{"HostName": "y"}},
		{Alias: "-oProxyCommand=x", Options: map[string]string{"HostName": "y"}},
		{Alias: "n", Options: map[string]string{"HostName": "y\nProxyCommand evil"}},
		{Alias: "n", Options: map[string]string{"HostName": "y", "Include": "/tmp/x"}},
		{Alias: "n"},
		{Alias: "n", Options: map[string]string{"HostName": "y"}, Tags: &[]string{"a b"}},
	}
	for _, c := range cases {
		if _, err := a.AddPlan(c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

func TestDangerGate(t *testing.T) {
	a, p := open(t, "")
	c, err := a.AddPlan(HostSpec{Alias: "j", Options: map[string]string{"HostName": "h", "ProxyCommand": "nc %h %p"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.NewDangers) != 1 {
		t.Fatalf("dangers %+v", c.NewDangers)
	}
	if _, err := a.Commit(c, false); !errors.Is(err, ErrDangerous) {
		t.Fatalf("want ErrDangerous, got %v", err)
	}
	if b, _ := os.ReadFile(p); len(b) != 0 {
		t.Error("file written")
	}
	if _, err := a.Commit(c, true); err != nil {
		t.Fatal(err)
	}
	// Disabling and re-enabling a dangerous host needs confirmation again.
	c, _ = a.EnablePlan("j", ptr(false))
	if len(c.NewDangers) != 0 {
		t.Error("disabling should not be dangerous")
	}
	a.Commit(c, false)
	c, _ = a.EnablePlan("j", ptr(true))
	if len(c.NewDangers) != 1 {
		t.Error("enabling a block with ProxyCommand must be gated")
	}
}

func TestWeakeningNeedsConfirmation(t *testing.T) {
	a, _ := open(t, "")
	c, err := a.AddPlan(HostSpec{Alias: "w", Options: map[string]string{"HostName": "h", "StrictHostKeyChecking": "no"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.NewDangers) != 1 || c.NewDangers[0].Level != "warning" {
		t.Fatalf("dangers %+v", c.NewDangers)
	}
	if _, err := a.Commit(c, false); !errors.Is(err, ErrDangerous) {
		t.Errorf("want ErrDangerous, got %v", err)
	}
}

func TestMultiOrderIsStable(t *testing.T) {
	a, _ := open(t, "")
	spec := HostSpec{Alias: "m", Options: map[string]string{"HostName": "h"},
		Multi: map[string][]string{"IdentityFile": {"~/.ssh/a"}, "LocalForward": {"8080 localhost:80"}, "DynamicForward": {"1080"}}}
	first, _ := a.AddPlan(spec)
	for i := 0; i < 20; i++ {
		c, _ := a.AddPlan(spec)
		if c.After != first.After {
			t.Fatal("option order changed between runs")
		}
	}
}

func TestShadowNote(t *testing.T) {
	a, _ := open(t, "Host *\n  User root\n")
	// Insert an explicit block after Host * by hand to force shadowing.
	os.WriteFile(a.Store.Path, []byte("Host *\n  User root\n\nHost late\n  HostName h\n  User me\n"), 0o600)
	a.Reload()
	c, _ := a.EditPlan("late", HostSpec{Options: map[string]string{"Port": "22"}})
	if _, err := a.Commit(c, false); err != nil {
		t.Fatal(err)
	}
	if len(c.Notes) != 1 || !strings.Contains(c.Notes[0], "User") {
		t.Errorf("notes %v", c.Notes)
	}
}

func TestImport(t *testing.T) {
	a, _ := open(t, "Host gh\n  HostName github.com\n")
	kh := filepath.Join(a.SSHDir(), "known_hosts")
	os.WriteFile(kh, []byte("github.com ssh-ed25519 AAA\n[git.x.com]:2222 ssh-rsa AAA\n|1|h|h ssh-rsa A\n"), 0o600)
	res, err := a.ImportCandidates(kh)
	if err != nil || len(res.Hosts) != 1 || res.Hosts[0].Alias() != "git.x.com-2222" || res.Hashed != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	c, err := a.ImportPlan([]keys.KnownHost{res.Hosts[0]})
	if err != nil {
		t.Fatal(err)
	}
	a.Commit(c, false)
	id, err := a.File.Lookup("git.x.com-2222")
	if err != nil {
		t.Fatal(err)
	}
	h, _ := a.File.Host(id)
	if h.Enabled || h.Get("port") != "2222" {
		t.Errorf("%+v", h)
	}
}

func TestUndo(t *testing.T) {
	a, p := open(t, "Host a\n  HostName x\n")
	c, _ := a.RemovePlan("a")
	res, _ := a.Commit(c, false)
	c, err := a.RestorePlan(res.Backup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Commit(c, false); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "Host a\n  HostName x\n" {
		t.Errorf("%q", b)
	}
}

func TestDiff(t *testing.T) {
	d := Diff("a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n", "a\nb\nc\nd\nX\nf\ng\nh\ni\nj\nk\n")
	want := "--- current\n+++ new\n@@ -2,9 +2,10 @@\n b\n c\n d\n-e\n+X\n f\n g\n h\n i\n j\n+k\n"
	if d != want {
		t.Errorf("got\n%s", d)
	}
	if Diff("x", "x") != "" {
		t.Error("equal")
	}
}

func TestClean(t *testing.T) {
	if got := Clean("a\x1b[31mb\u202ec\td\n"); got != "a\\x1b[31mb\\u202ec\td\n" {
		t.Errorf("%q", got)
	}
}

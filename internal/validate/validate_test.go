package validate

import (
	"testing"

	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/config"
)

func TestAlias(t *testing.T) {
	for _, ok := range []string{"web", "web-1.prod", "a_b", "10.0.0.1"} {
		if Alias(ok) != nil {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "-oProxyCommand=x", ".x", "a b", "a*", "!a", "a\nb", "a;b", "a$(x)", "ä"} {
		if Alias(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestHostname(t *testing.T) {
	for _, ok := range []string{"example.com", "a.b-c.d.", "10.0.0.1", "::1", "[fe80::1]", "my_host.local"} {
		if Hostname(ok) != nil {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "-x", "a..b", "a b", "a/b", "x\ny", "%h"} {
		if Hostname(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPortUserJump(t *testing.T) {
	for _, bad := range []string{"0", "65536", "022", "1e3", "-1", " 22"} {
		if Port(bad) == nil {
			t.Errorf("port %q accepted", bad)
		}
	}
	if User("root") != nil || User("-l") == nil || User("a b") == nil {
		t.Error("user rules")
	}
	for _, ok := range []string{"bastion", "me@bastion:2222,10.0.0.1", "none", "[::1]:22", "ssh://u@h"} {
		if Jump(ok) != nil {
			t.Errorf("jump %q rejected: %v", ok, Jump(ok))
		}
	}
	for _, bad := range []string{"-oProxyCommand=x", "a b", "h:99999", "[::1", "u u@h"} {
		if Jump(bad) == nil {
			t.Errorf("jump %q accepted", bad)
		}
	}
}

func TestText(t *testing.T) {
	for _, bad := range []string{"a\nb", "a\rb", "a\tb", "\x00", "a\u2028", "a\u202eb", "a\u200bb", "\xff"} {
		if Text(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestOption(t *testing.T) {
	k, v, lv, err := Option("identityfile", "~/.ssh/my key")
	if err != nil || k != "IdentityFile" || v != `"~/.ssh/my key"` || lv != None {
		t.Errorf("got %s %s %s %v", k, v, lv, err)
	}
	if _, _, _, err := Option("Include", "/etc/x"); err == nil {
		t.Error("Include must not be writable")
	}
	if _, _, _, err := Option("Match", "all"); err == nil {
		t.Error("Match must not be writable")
	}
	if _, _, _, err := Option("IdentityFile", `~/a"b`); err == nil {
		t.Error("quote accepted")
	}
	_, v, lv, err = Option("ProxyCommand", `ssh -W %h:%p "bastion"`)
	if err != nil || lv != Critical || v != `ssh -W %h:%p "bastion"` {
		t.Errorf("proxycommand: %s %s %v", v, lv, err)
	}
	if _, _, lv, _ := Option("ProxyCommand", "none"); lv != None {
		t.Error("ProxyCommand none should be safe")
	}
	if _, _, lv, _ := Option("StrictHostKeyChecking", "no"); lv != Warning {
		t.Error("StrictHostKeyChecking no should warn")
	}
	_, v, _, err = Option("LocalForward", "8080 localhost:80")
	if err != nil || v != "8080 localhost:80" {
		t.Errorf("forward: %q %v", v, err)
	}
	if _, _, _, err := Option("LocalForward", "8080 localhost:80 x"); err == nil {
		t.Error("bad forward accepted")
	}
}

func TestAudit(t *testing.T) {
	f, _ := config.Parse([]byte(`ForwardAgent yes
Host a
  ProxyCommand nc %h %p
Host *
  StrictHostKeyChecking no
#[sshcm:off] Host b
#[sshcm:off]   LocalCommand evil
Match exec "x"
  User y
`))
	fs := Audit(f)
	want := map[string]string{"ForwardAgent": Critical, "ProxyCommand": Critical, "StrictHostKeyChecking": Warning, "LocalCommand": Critical, "Match": Critical}
	got := map[string]string{}
	for _, x := range fs {
		got[x.Key] = x.Level
		if x.Key == "LocalCommand" && x.Active {
			t.Error("disabled finding marked active")
		}
	}
	for k, lv := range want {
		if got[k] != lv {
			t.Errorf("%s: want %s got %q", k, lv, got[k])
		}
	}
	if Worst(fs) != Critical {
		t.Error("worst")
	}
}

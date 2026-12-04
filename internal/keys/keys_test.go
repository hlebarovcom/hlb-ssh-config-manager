package keys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIdentities(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".ssh")
	os.Mkdir(dir, 0o700)
	for _, n := range []string{"id_ed25519", "id_ed25519.pub", "orphan.pub", "work key", "work key.pub", "config"} {
		os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600)
	}
	os.Symlink(filepath.Join(dir, "id_ed25519"), filepath.Join(dir, "link"))
	os.WriteFile(filepath.Join(dir, "link.pub"), []byte("x"), 0o600)
	got, err := Identities(dir, home)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "|") != "~/.ssh/id_ed25519|~/.ssh/work key" {
		t.Errorf("got %q", got)
	}
}

func TestParseKnownHosts(t *testing.T) {
	in := `# comment
github.com,140.82.121.4 ssh-ed25519 AAAA
[git.example.com]:2222 ssh-rsa AAAA
[std.example.com]:22 ssh-rsa AAAA
|1|abc=|def= ssh-ed25519 AAAA
@cert-authority *.corp ssh-rsa AAAA
-oProxyCommand=evil ssh-rsa AAAA
bad;host ssh-rsa AAAA
github.com ssh-rsa AAAA
`
	res, err := ParseKnownHosts(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, h := range res.Hosts {
		names = append(names, h.Alias())
	}
	if strings.Join(names, ",") != "github.com,140.82.121.4,git.example.com-2222,std.example.com" {
		t.Errorf("got %v", names)
	}
	if res.Hashed != 1 || res.Invalid != 2 {
		t.Errorf("hashed %d invalid %d", res.Hashed, res.Invalid)
	}
}

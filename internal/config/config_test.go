package config

import (
	"strings"
	"testing"
)

const sample = `# global defaults
AddKeysToAgent yes

# @tags: work, prod
# @desc: Main web server
Host web web.example
    HostName 10.0.0.1
    User deploy
    Port=2222

Host db
	HostName db.internal
	# inline comment
	User postgres

#[sshcm:off] Host old
#[sshcm:off]     HostName 10.9.9.9
#[sshcm:off]
#[sshcm:off]     User root

Host *
    ServerAliveInterval 60
`

func mustParse(t *testing.T, s string) *File {
	t.Helper()
	f, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRoundTrip(t *testing.T) {
	cases := []string{
		"", "\n", "Host a", "Host a\r\n  User b\r\n", "  \t\n#x\n", sample,
		"Host a\n  User b\n\n\n# trailing\n", "HOST=a\nhostname = b\n",
		"Match host x exec \"true\"\n  User y\n", "#[sshcm:off]Host x\n#[sshcm:off] User y",
	}
	for _, c := range cases {
		if got := string(mustParse(t, c).Bytes()); got != c {
			t.Errorf("round trip mismatch:\n%q\n%q", c, got)
		}
	}
}

func TestParseModel(t *testing.T) {
	f := mustParse(t, sample)
	hs := f.Hosts()
	if len(hs) != 4 {
		t.Fatalf("want 4 hosts, got %d", len(hs))
	}
	w := hs[0]
	if w.Name() != "web" || len(w.Patterns) != 2 || w.Get("port") != "2222" || w.Get("USER") != "deploy" {
		t.Errorf("web parsed wrong: %+v", w)
	}
	if strings.Join(w.Tags, ",") != "work,prod" || w.Desc != "Main web server" {
		t.Errorf("meta wrong: %+v", w)
	}
	if hs[2].Enabled || hs[2].Get("user") != "root" || hs[2].Anomaly != "" {
		t.Errorf("old parsed wrong: %+v", hs[2])
	}
	if !hs[3].IsWildcard() || hs[0].IsWildcard() {
		t.Error("wildcard detection")
	}
	if g := f.Global(); len(g) != 1 || g[0].Key != "AddKeysToAgent" {
		t.Errorf("global: %+v", g)
	}
}

func TestToggleIsReversible(t *testing.T) {
	f := mustParse(t, sample)
	for id := 0; id < 3; id++ {
		h, _ := f.Host(id)
		if err := f.SetEnabled(id, !h.Enabled); err != nil {
			t.Fatal(err)
		}
		h2, _ := f.Host(id)
		if h2.Enabled == h.Enabled || len(h2.Options) != len(h.Options) {
			t.Fatalf("toggle %d did not flip cleanly: %+v", id, h2)
		}
		if err := f.SetEnabled(id, h.Enabled); err != nil {
			t.Fatal(err)
		}
	}
	if got := string(f.Bytes()); got != sample {
		t.Errorf("toggle twice changed file:\n%s", got)
	}
}

func TestDisabledLinesAreCommentsOnly(t *testing.T) {
	f := mustParse(t, sample)
	id, _ := f.Lookup("db")
	if err := f.SetEnabled(id, false); err != nil {
		t.Fatal(err)
	}
	for _, ln := range strings.Split(string(f.Bytes()), "\n") {
		if strings.Contains(ln, "db.internal") && !strings.HasPrefix(ln, Marker+" ") {
			t.Errorf("unmarked line: %q", ln)
		}
	}
	if !strings.Contains(string(f.Bytes()), "#[sshcm:off] \tHostName db.internal\n") {
		t.Errorf("indentation lost:\n%s", f.Bytes())
	}
}

func TestLookup(t *testing.T) {
	f := mustParse(t, sample+"Host web\n")
	if _, err := f.Lookup("web"); err == nil || !strings.Contains(err.Error(), "#1") {
		t.Errorf("want ambiguity error, got %v", err)
	}
	if id, err := f.Lookup("WEB.example"); err != nil || id != 0 {
		t.Errorf("case-insensitive lookup: %d %v", id, err)
	}
	if id, err := f.Lookup("#2"); err != nil || id != 1 {
		t.Errorf("index lookup: %d %v", id, err)
	}
	for _, n := range []string{"#0", "#99", "#x", "nope"} {
		if _, err := f.Lookup(n); err == nil {
			t.Errorf("lookup %q should fail", n)
		}
	}
}

func TestAddAboveCatchAll(t *testing.T) {
	f := mustParse(t, sample)
	id, err := f.Add(NewHost{Patterns: []string{"new"}, Options: []KV{{"HostName", "1.2.3.4"}}, Tags: []string{"x"}})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := f.Host(id)
	if h.Name() != "new" || h.Get("hostname") != "1.2.3.4" || len(h.Tags) != 1 {
		t.Fatalf("added host wrong: %+v", h)
	}
	hs := f.Hosts()
	if hs[len(hs)-1].Name() != "*" {
		t.Error("Host * must stay last")
	}
	if !strings.Contains(string(f.Bytes()), "\n\n# @tags: x\nHost new\n    HostName 1.2.3.4\n\nHost *") {
		t.Errorf("layout wrong:\n%s", f.Bytes())
	}
}

func TestAddNoTrailingNewline(t *testing.T) {
	f := mustParse(t, "Host a\n  User b")
	if _, err := f.Add(NewHost{Patterns: []string{"c"}, Disabled: true, Options: []KV{{"User", "d"}}}); err != nil {
		t.Fatal(err)
	}
	want := "Host a\n  User b\n\n#[sshcm:off] Host c\n#[sshcm:off]   User d\n"
	if got := string(f.Bytes()); got != want {
		t.Errorf("got %q", got)
	}
}

func TestCRLFPreserved(t *testing.T) {
	f := mustParse(t, "Host a\r\n  User b\r\n")
	if err := f.SetOption(0, "Port", []string{"22"}); err != nil {
		t.Fatal(err)
	}
	if got := string(f.Bytes()); got != "Host a\r\n  User b\r\n  Port 22\r\n" {
		t.Errorf("got %q", got)
	}
}

func TestSetOption(t *testing.T) {
	f := mustParse(t, "Host a\n  IdentityFile ~/x\n  User b\n  IdentityFile ~/y\n")
	if err := f.SetOption(0, "IdentityFile", []string{"~/z"}); err != nil {
		t.Fatal(err)
	}
	if got := string(f.Bytes()); got != "Host a\n  IdentityFile ~/z\n  User b\n" {
		t.Errorf("got %q", got)
	}
	if err := f.SetOption(0, "User", nil); err != nil {
		t.Fatal(err)
	}
	if got := string(f.Bytes()); got != "Host a\n  IdentityFile ~/z\n" {
		t.Errorf("got %q", got)
	}
}

func TestSetOptionInDisabledBlock(t *testing.T) {
	f := mustParse(t, sample)
	id, _ := f.Lookup("old")
	if err := f.SetOption(id, "Port", []string{"2200"}); err != nil {
		t.Fatal(err)
	}
	h, _ := f.Host(id)
	if h.Enabled || h.Get("port") != "2200" || h.Anomaly != "" {
		t.Errorf("got %+v", h)
	}
}

func TestRemove(t *testing.T) {
	f := mustParse(t, sample)
	id, _ := f.Lookup("web")
	if err := f.Remove(id); err != nil {
		t.Fatal(err)
	}
	s := string(f.Bytes())
	if strings.Contains(s, "web") || strings.Contains(s, "@tags") || strings.Contains(s, "\n\n\n") {
		t.Errorf("remove left junk:\n%s", s)
	}
	if !strings.HasPrefix(s, "# global defaults\nAddKeysToAgent yes\n\nHost db\n") {
		t.Errorf("got:\n%s", s)
	}
}

func TestDuplicateAndRename(t *testing.T) {
	f := mustParse(t, sample)
	id, _ := f.Lookup("web")
	nid, err := f.Duplicate(id, []string{"web2"})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := f.Host(nid)
	if h.Name() != "web2" || h.Get("hostname") != "10.0.0.1" || len(h.Tags) != 2 {
		t.Errorf("dup wrong: %+v", h)
	}
	if err := f.SetPatterns(nid, []string{"web3"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Lookup("web3"); err != nil {
		t.Error(err)
	}
}

func TestSetMeta(t *testing.T) {
	f := mustParse(t, sample)
	id, _ := f.Lookup("db")
	if err := f.SetMeta(id, []string{"a", "b"}, "desc"); err != nil {
		t.Fatal(err)
	}
	h, _ := f.Host(id)
	if strings.Join(h.Tags, ",") != "a,b" || h.Desc != "desc" {
		t.Errorf("got %+v", h)
	}
	id, _ = f.Lookup("web")
	if err := f.SetMeta(id, nil, ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(f.Bytes()), "Main web server") {
		t.Error("meta not removed")
	}
}

func TestAnomaliesAreReadOnly(t *testing.T) {
	f := mustParse(t, "#[sshcm:off] Host x\n  User live\nHost y\n  User a\n#[sshcm:off]  Port 1\n")
	hs := f.Hosts()
	if hs[0].Anomaly == "" || hs[1].Anomaly == "" {
		t.Fatalf("anomalies not detected: %+v", hs)
	}
	if err := f.SetEnabled(0, true); err == nil {
		t.Error("anomalous block must be read-only")
	}
}

func TestMatchReadOnlyAndExec(t *testing.T) {
	f := mustParse(t, "Match host x exec \"curl evil\"\n  User y\n")
	if !f.HasMatchExec() {
		t.Error("match exec not detected")
	}
	if err := f.SetEnabled(0, false); err == nil {
		t.Error("match must be read-only")
	}
}

func TestInjectionRejected(t *testing.T) {
	f := mustParse(t, sample)
	bad := []string{"x\nProxyCommand evil", "x\rUser y", "x\u2028y", "x\u202ey", "x\x00"}
	for _, b := range bad {
		if _, err := f.Add(NewHost{Patterns: []string{b}}); err == nil {
			t.Errorf("pattern %q accepted", b)
		}
		if err := f.SetOption(0, "User", []string{b}); err == nil {
			t.Errorf("value %q accepted", b)
		}
		if err := f.SetMeta(0, nil, b); err == nil {
			t.Errorf("desc %q accepted", b)
		}
	}
	if err := f.SetOption(0, "Host", []string{"x"}); err == nil {
		t.Error("Host as option accepted")
	}
	if string(f.Bytes()) != sample {
		t.Error("failed edits changed the file")
	}
}

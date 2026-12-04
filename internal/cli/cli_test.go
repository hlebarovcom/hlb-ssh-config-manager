package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setup(t *testing.T, content string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), ".ssh")
	os.Mkdir(dir, 0o700)
	p := filepath.Join(dir, "config")
	os.WriteFile(p, []byte(content), 0o600)
	return p
}

func run(t *testing.T, p string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Run(append([]string{"--config", p}, args...), strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

func TestJSONFlow(t *testing.T) {
	p := setup(t, "Host a\n  HostName x\n")
	code, out, _ := run(t, p, "--json", "add", "b", "--hostname", "y", "--dry-run")
	if code != 0 || !strings.Contains(out, `"dry_run": true`) {
		t.Fatalf("%d %s", code, out)
	}
	var dr struct{ Base string }
	json.Unmarshal([]byte(out), &dr)
	code, out, _ = run(t, p, "--json", "add", "b", "--hostname", "y", "--expect-hash", dr.Base)
	if code != 0 || !strings.Contains(out, `"changed": true`) {
		t.Fatalf("%d %s", code, out)
	}
	// The old hash is now stale.
	code, out, _ = run(t, p, "--json", "disable", "b", "--expect-hash", dr.Base)
	if code != ExitConflict {
		t.Errorf("want conflict, got %d %s", code, out)
	}
	code, out, _ = run(t, p, "--json", "list")
	var l struct{ Hosts []map[string]any }
	if code != 0 || json.Unmarshal([]byte(out), &l) != nil || len(l.Hosts) != 2 {
		t.Errorf("%d %s", code, out)
	}
}

func TestListSorted(t *testing.T) {
	p := setup(t, "Host b\n  HostName x\nHost a\n  HostName y\n")
	_, out, _ := run(t, p, "list")
	if strings.Index(out, " a ") > strings.Index(out, " b ") {
		t.Errorf("not sorted:\n%s", out)
	}
	_, out, _ = run(t, p, "list", "--file-order")
	if strings.Index(out, " a ") < strings.Index(out, " b ") {
		t.Errorf("file order lost:\n%s", out)
	}
}

func TestDangerExitCode(t *testing.T) {
	p := setup(t, "")
	code, out, _ := run(t, p, "--json", "add", "j", "--hostname", "h", "--opt", "LocalCommand=echo hi")
	if code != ExitDangerous || !strings.Contains(out, `"code":3`) {
		t.Errorf("%d %s", code, out)
	}
	if code, _, _ := run(t, p, "add", "j", "--hostname", "h", "--opt", "LocalCommand=echo hi", "--allow-dangerous"); code != 0 {
		t.Errorf("allowed add failed: %d", code)
	}
}

func TestRemoveNeedsYes(t *testing.T) {
	p := setup(t, "Host a\n  HostName x\n")
	if code, _, _ := run(t, p, "rm", "a"); code != ExitUsage {
		t.Errorf("rm without --yes: %d", code)
	}
	if code, _, _ := run(t, p, "rm", "a", "--yes"); code != 0 {
		t.Errorf("rm --yes: %d", code)
	}
	if b, _ := os.ReadFile(p); len(b) != 0 {
		t.Errorf("left %q", b)
	}
}

func TestTerminalEscapesAreNeutralised(t *testing.T) {
	p := setup(t, "Host a\n  HostName x\x1b]0;pwned\x07\n")
	_, out, _ := run(t, p, "list")
	if strings.ContainsRune(out, 0x1b) || !strings.Contains(out, `\x1b`) {
		t.Errorf("escape reached output: %q", out)
	}
}

func TestUsageErrors(t *testing.T) {
	p := setup(t, "")
	for _, args := range [][]string{{"nope"}, {"add"}, {"edit", "a", "--opt", "bad"}, {"dup", "a"}} {
		if code, _, _ := run(t, p, args...); code == 0 {
			t.Errorf("%v succeeded", args)
		}
	}
	if code, _, _ := run(t, p, "connect", "-oProxyCommand=x"); code == 0 {
		t.Error("dash alias accepted")
	}
}

package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/app"
)

func setup(t *testing.T, content string) (*Model, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), ".ssh")
	os.Mkdir(dir, 0o700)
	p := filepath.Join(dir, "config")
	os.WriteFile(p, []byte(content), 0o600)
	a, err := app.Open(p, true)
	if err != nil {
		t.Fatal(err)
	}
	return New(a), p
}

func key(s string) tea.KeyPressMsg {
	switch s {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "space":
		return tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case "ctrl+s":
		return tea.KeyPressMsg{Code: 's', Mod: tea.ModCtrl}
	case "ctrl+u":
		return tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl}
	}
	r := []rune(s)[0]
	return tea.KeyPressMsg{Code: r, Text: s}
}

func press(m *Model, keys ...string) {
	for _, k := range keys {
		m.Update(key(k))
	}
}

func typeText(m *Model, s string) {
	for _, r := range s {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
}

func read(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestToggleWithConfirm(t *testing.T) {
	m, p := setup(t, "Host a\n  HostName x\n")
	press(m, "space")
	if m.mode != mConfirm || !strings.Contains(m.render(), "+#[sshcm:off] Host a") {
		t.Fatalf("expected diff confirm, got:\n%s", m.render())
	}
	press(m, "n")
	if read(t, p) != "Host a\n  HostName x\n" {
		t.Fatal("cancel wrote the file")
	}
	press(m, "space", "y")
	if !strings.HasPrefix(read(t, p), "#[sshcm:off] Host a") {
		t.Fatalf("not disabled: %q", read(t, p))
	}
	if !strings.Contains(m.status, "saved") {
		t.Errorf("status %q", m.status)
	}
}

func TestAddViaForm(t *testing.T) {
	m, p := setup(t, "Host *\n  User me\n")
	press(m, "a")
	typeText(m, "web")
	press(m, "tab")
	typeText(m, "10.0.0.5")
	press(m, "tab")
	typeText(m, "deploy")
	press(m, "tab")
	typeText(m, "2222")
	press(m, "ctrl+s")
	if m.mode != mConfirm {
		t.Fatalf("form error: %s", m.form.err)
	}
	press(m, "enter")
	want := "Host web\n  HostName 10.0.0.5\n  User deploy\n  Port 2222\n\nHost *\n  User me\n"
	if got := read(t, p); got != want {
		t.Errorf("got\n%s", got)
	}
}

func TestFormRejectsBadInput(t *testing.T) {
	m, p := setup(t, "")
	press(m, "a")
	typeText(m, "-oProxyCommand=x")
	press(m, "tab")
	typeText(m, "h")
	press(m, "ctrl+s")
	if m.mode != mForm || !strings.Contains(m.form.err, "Alias") {
		t.Fatalf("expected alias error, mode %v err %q", m.mode, m.form.err)
	}
	if read(t, p) != "" {
		t.Error("file written")
	}
}

func TestPasteDropsNewlines(t *testing.T) {
	m, _ := setup(t, "")
	press(m, "a")
	m.Update(tea.PasteMsg{Content: "web\nProxyCommand evil"})
	if v := m.form.fields[0].in.Value(); strings.ContainsAny(v, "\n\r") {
		t.Errorf("newline reached input: %q", v)
	}
}

func TestDangerNeedsTypedYes(t *testing.T) {
	m, p := setup(t, "")
	press(m, "a")
	typeText(m, "j")
	press(m, "tab")
	typeText(m, "h")
	for i := 0; i < 7; i++ {
		press(m, "tab")
	}
	typeText(m, "LocalCommand=echo hi")
	press(m, "ctrl+s")
	if m.mode != mConfirm || !m.conf.needYes {
		t.Fatalf("expected typed confirmation, err %q", m.form.err)
	}
	press(m, "y", "enter")
	if read(t, p) != "" {
		t.Fatal("y alone must not confirm a dangerous change")
	}
	press(m, "ctrl+u")
	typeText(m, "yes")
	press(m, "enter")
	if !strings.Contains(read(t, p), "LocalCommand echo hi") {
		t.Errorf("got %q", read(t, p))
	}
}

func TestEditRenameAndDelete(t *testing.T) {
	m, p := setup(t, "Host a\n  HostName x\n  User u\n")
	press(m, "enter")
	for i := 0; i < 1; i++ {
		press(m, "backspace")
	}
	typeText(m, "b")
	press(m, "tab", "tab")
	for i := 0; i < 1; i++ {
		press(m, "backspace")
	}
	press(m, "ctrl+s", "enter")
	if got := read(t, p); got != "Host b\n  HostName x\n" {
		t.Fatalf("got %q (form err %v)", got, m.form)
	}
	press(m, "backspace", "y")
	if got := read(t, p); got != "" {
		t.Errorf("got %q", got)
	}
	press(m, "u", "y")
	if got := read(t, p); got != "Host b\n  HostName x\n" {
		t.Errorf("undo got %q", got)
	}
}

func TestEditCatchAllAndUnusualValues(t *testing.T) {
	m, p := setup(t, "Host *\n  User me\n\nHost odd\n  HostName %h.internal\n")
	press(m, "enter")
	for i := 0; i < 6; i++ {
		press(m, "tab")
	}
	typeText(m, "base")
	press(m, "ctrl+s")
	if m.mode != mConfirm {
		t.Fatalf("editing Host * failed: %q", m.form.err)
	}
	press(m, "enter")
	if !strings.HasPrefix(read(t, p), "# @tags: base\nHost *\n") {
		t.Errorf("got %q", read(t, p))
	}
	press(m, "down", "enter")
	for i := 0; i < 6; i++ {
		press(m, "tab")
	}
	typeText(m, "x")
	press(m, "ctrl+s")
	if m.mode != mConfirm {
		t.Fatalf("editing a host with an unusual HostName failed: %q", m.form.err)
	}
}

func TestSortedByNameAndToggle(t *testing.T) {
	m, _ := setup(t, "Host zeta\n  HostName z\n\nHost Alpha\n  HostName a\n\nHost mid\n  HostName m\n")
	names := func() string {
		var n []string
		for _, h := range m.hosts {
			n = append(n, h.Name())
		}
		return strings.Join(n, ",")
	}
	if names() != "Alpha,mid,zeta" {
		t.Errorf("default order %s", names())
	}
	press(m, "s")
	if names() != "zeta,Alpha,mid" {
		t.Errorf("file order %s", names())
	}
}

func TestEnableDisableKeys(t *testing.T) {
	m, p := setup(t, "Host a\n  HostName x\n")
	press(m, "e")
	if m.mode != mList || !strings.Contains(m.status, "already enabled") {
		t.Fatalf("e on enabled host: mode %v status %q", m.mode, m.status)
	}
	press(m, "d")
	if !strings.HasPrefix(read(t, p), "#[sshcm:off] Host a") {
		t.Fatalf("d did not disable: %q", read(t, p))
	}
	press(m, "d")
	if !strings.Contains(m.status, "already disabled") {
		t.Errorf("status %q", m.status)
	}
	press(m, "e")
	if read(t, p) != "Host a\n  HostName x\n" {
		t.Errorf("e did not enable: %q", read(t, p))
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyDelete})
	if m.mode != mConfirm || !strings.Contains(m.conf.title, "Delete") {
		t.Errorf("delete key: mode %v", m.mode)
	}
}

func TestEnableRiskyStillAsks(t *testing.T) {
	m, p := setup(t, "#[sshcm:off] Host a\n#[sshcm:off]   ProxyCommand nc %h %p\n")
	press(m, "e")
	if m.mode != mConfirm || !m.conf.needYes {
		t.Fatalf("risky enable applied without confirmation")
	}
	if !strings.HasPrefix(read(t, p), "#[sshcm:off]") {
		t.Error("file changed before confirmation")
	}
}

func TestSearchAndTags(t *testing.T) {
	m, _ := setup(t, "# @tags: prod\nHost web\n  HostName w.example\n\nHost db\n  HostName d.example\n")
	press(m, "/")
	typeText(m, "dex")
	press(m, "enter")
	if len(m.hosts) != 1 || m.hosts[0].Name() != "db" {
		t.Errorf("search: %+v", m.hosts)
	}
	press(m, "esc", "T")
	if m.tag != "prod" || len(m.hosts) != 1 || m.hosts[0].Name() != "web" {
		t.Errorf("tag filter: %q %+v", m.tag, m.hosts)
	}
}

func TestEscapesNotRendered(t *testing.T) {
	m, _ := setup(t, "Host a\n  HostName x\x1b[2Jy\n")
	if strings.Contains(m.render(), "\x1b[2J") {
		t.Error("escape sequence from file reached the screen")
	}
}

func TestImportAndDoctorViews(t *testing.T) {
	m, p := setup(t, "")
	os.WriteFile(filepath.Join(filepath.Dir(p), "known_hosts"), []byte("git.example.com ssh-ed25519 AAA\n"), 0o600)
	press(m, "i", "space", "enter", "y")
	if !strings.Contains(read(t, p), "#[sshcm:off] Host git.example.com") {
		t.Errorf("import: %q", read(t, p))
	}
	press(m, "D")
	if m.mode != mDoctor || !strings.Contains(m.render(), "permissions ok") {
		t.Errorf("doctor:\n%s", m.render())
	}
}

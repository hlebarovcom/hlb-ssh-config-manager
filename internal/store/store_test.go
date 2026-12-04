package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setup(t *testing.T, content string) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), ".ssh")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "config")
	if content != "" {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return New(p), p
}

func TestSaveAndBackup(t *testing.T) {
	s, p := setup(t, "Host a\n")
	snap, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.Save([]byte("Host b\n"), snap.Hash)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || res.Backup == "" {
		t.Fatalf("res %+v", res)
	}
	got, _ := os.ReadFile(p)
	if string(got) != "Host b\n" {
		t.Errorf("content %q", got)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %o", fi.Mode().Perm())
	}
	bfi, _ := os.Stat(s.backupDir())
	if bfi.Mode().Perm() != 0o700 {
		t.Errorf("backup dir mode %o", bfi.Mode().Perm())
	}
	data, err := s.ReadBackup(res.Backup)
	if err != nil || string(data) != "Host a\n" {
		t.Fatalf("backup %q %v", data, err)
	}
	snap, _ = s.Load()
	if _, err := s.Restore(res.Backup, snap.Hash); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(p)
	if string(got) != "Host a\n" {
		t.Errorf("restore %q", got)
	}
	bs, _ := s.Backups()
	if len(bs) != 2 {
		t.Errorf("want 2 backups, got %d", len(bs))
	}
}

func TestConflict(t *testing.T) {
	s, p := setup(t, "Host a\n")
	snap, _ := s.Load()
	os.WriteFile(p, []byte("Host edited\n"), 0o600)
	if _, err := s.Save([]byte("Host b\n"), snap.Hash); !errors.Is(err, ErrConflict) {
		t.Fatalf("want conflict, got %v", err)
	}
}

func TestValidatorBlocksWrite(t *testing.T) {
	s, p := setup(t, "Host a\n")
	var seen string
	s.Validate = func(path string) error {
		b, _ := os.ReadFile(path)
		seen = string(b)
		return errors.New("bad")
	}
	snap, _ := s.Load()
	if _, err := s.Save([]byte("Host b\n"), snap.Hash); err == nil {
		t.Fatal("expected error")
	}
	if seen != "Host b\n" {
		t.Errorf("validator saw %q", seen)
	}
	got, _ := os.ReadFile(p)
	if string(got) != "Host a\n" {
		t.Error("file changed")
	}
	ents, _ := os.ReadDir(filepath.Dir(p))
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Error("temp file left behind")
		}
	}
	if bs, _ := s.Backups(); len(bs) != 0 {
		t.Error("backup made for a rejected write")
	}
}

func TestCreateMissing(t *testing.T) {
	s, p := setup(t, "")
	snap, err := s.Load()
	if err != nil || snap.Exists || snap.Hash != AbsentHash {
		t.Fatalf("%+v %v", snap, err)
	}
	if _, err := s.Save([]byte("Host a\n"), AbsentHash); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %o", fi.Mode().Perm())
	}
}

func TestPermissionChecks(t *testing.T) {
	s, p := setup(t, "Host a\n")
	os.Chmod(p, 0o644)
	issues, _ := s.Check()
	if len(issues) != 1 || issues[0].Fatal || !issues[0].Fixable {
		t.Errorf("644: %+v", issues)
	}
	if _, err := s.Load(); err != nil {
		t.Errorf("644 must still load: %v", err)
	}
	os.Chmod(p, 0o666)
	if _, err := s.Load(); !errors.Is(err, ErrUnsafe) {
		t.Errorf("666 must be refused, got %v", err)
	}
	os.Chmod(p, 0o600)
	os.Chmod(filepath.Dir(p), 0o777)
	if _, err := s.Load(); !errors.Is(err, ErrUnsafe) {
		t.Errorf("777 dir must be refused, got %v", err)
	}
	if err := s.FixPerms(); err != nil {
		t.Fatal(err)
	}
	if issues, _ := s.Check(); len(issues) != 0 {
		t.Errorf("after fix: %+v", issues)
	}
}

func TestSymlinkTargetIsWritten(t *testing.T) {
	s, p := setup(t, "")
	dot := filepath.Join(filepath.Dir(filepath.Dir(p)), "dotfiles")
	os.Mkdir(dot, 0o700)
	real := filepath.Join(dot, "ssh_config")
	os.WriteFile(real, []byte("Host a\n"), 0o600)
	if err := os.Symlink(real, p); err != nil {
		t.Fatal(err)
	}
	snap, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save([]byte("Host b\n"), snap.Hash); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(p); fi.Mode()&os.ModeSymlink == 0 {
		t.Error("symlink was replaced")
	}
	if got, _ := os.ReadFile(real); string(got) != "Host b\n" {
		t.Errorf("target %q", got)
	}
	if _, err := os.Stat(filepath.Join(dot, "sshcm-backups")); err == nil {
		t.Error("backups must not go into the dotfiles dir")
	}
}

func TestBackupTampering(t *testing.T) {
	s, p := setup(t, "Host a\n")
	snap, _ := s.Load()
	res, _ := s.Save([]byte("Host b\n"), snap.Hash)
	bp := filepath.Join(s.backupDir(), res.Backup)
	os.WriteFile(bp, []byte("Host evil\n  ProxyCommand x\n"), 0o600)
	if _, err := s.ReadBackup(res.Backup); err == nil {
		t.Error("tampered backup accepted")
	}
	for _, n := range []string{"../config", "config-x.bak", "/etc/passwd"} {
		if _, err := s.ReadBackup(n); err == nil {
			t.Errorf("name %q accepted", n)
		}
	}
	_ = p
}

func TestPrune(t *testing.T) {
	s, _ := setup(t, "0")
	s.Keep = 3
	for i := 1; i <= 6; i++ {
		snap, _ := s.Load()
		if _, err := s.Save([]byte(strings.Repeat("x", i)), snap.Hash); err != nil {
			t.Fatal(err)
		}
	}
	bs, _ := s.Backups()
	if len(bs) != 3 {
		t.Errorf("want 3 backups, got %d", len(bs))
	}
	ents, _ := os.ReadDir(s.backupDir())
	if len(ents) != 6 {
		t.Errorf("want 6 files (3 + checksums), got %d", len(ents))
	}
}

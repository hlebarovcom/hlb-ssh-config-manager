package store

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

const stamp = "20060102T150405.000000000Z"

var reBackup = regexp.MustCompile(`^config-[0-9]{8}T[0-9]{6}\.[0-9]{9}Z\.bak$`)

// Backup is one stored backup.
type Backup struct {
	Name string    `json:"name"`
	Time time.Time `json:"time"`
	Size int64     `json:"size"`
}

func (s *Store) ensureBackupDir() error {
	d := s.backupDir()
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(d)
	if err != nil {
		return err
	}
	if !fi.IsDir() || !s.owned(fi) {
		return fmt.Errorf("%w: %s is not a directory owned by you", ErrUnsafe, d)
	}
	if fi.Mode().Perm() != 0o700 {
		return os.Chmod(d, 0o700) // #nosec G302 -- directory needs the execute bit
	}
	return nil
}

func writeExcl(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- path built by backup()
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (s *Store) backup(data []byte) (string, error) {
	if err := s.ensureBackupDir(); err != nil {
		return "", err
	}
	name := "config-" + time.Now().UTC().Format(stamp) + ".bak"
	p := filepath.Join(s.backupDir(), name)
	if err := writeExcl(p, data); err != nil {
		return "", err
	}
	if err := writeExcl(p+".sha256", []byte(hashOf(data)+"\n")); err != nil {
		_ = os.Remove(p)
		return "", err
	}
	return name, nil
}

// Backups lists backups, newest first.
func (s *Store) Backups() ([]Backup, error) {
	ents, err := os.ReadDir(s.backupDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Backup
	for _, e := range ents {
		if !reBackup.MatchString(e.Name()) {
			continue
		}
		t, err := time.Parse(stamp, strings.TrimSuffix(strings.TrimPrefix(e.Name(), "config-"), ".bak"))
		if err != nil {
			continue
		}
		var size int64
		if fi, err := e.Info(); err == nil {
			size = fi.Size()
		}
		out = append(out, Backup{Name: e.Name(), Time: t, Size: size})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

// ReadBackup returns a backup's content after checking its name, ownership,
// permissions and recorded hash.
func (s *Store) ReadBackup(name string) ([]byte, error) {
	if !reBackup.MatchString(name) {
		return nil, fmt.Errorf("invalid backup name %q", name)
	}
	p := filepath.Join(s.backupDir(), name)
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- name checked against reBackup
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || !s.owned(fi) || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: backup %s has wrong owner or permissions", ErrUnsafe, name)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return nil, err
	}
	sum, err := os.ReadFile(p + ".sha256") // #nosec G304 -- name checked against reBackup
	if err != nil {
		return nil, fmt.Errorf("backup %s has no checksum: %w", name, err)
	}
	if strings.TrimSpace(string(sum)) != hashOf(data) {
		return nil, fmt.Errorf("backup %s failed its integrity check", name)
	}
	return data, nil
}

// Restore makes a backup the live config. The current config is backed up
// first, so a restore can itself be undone.
func (s *Store) Restore(name, base string) (*Result, error) {
	data, err := s.ReadBackup(name)
	if err != nil {
		return nil, err
	}
	return s.Save(data, base)
}

func (s *Store) prune() {
	bs, err := s.Backups()
	if err != nil || s.Keep <= 0 {
		return
	}
	for _, b := range bs[min(len(bs), s.Keep):] {
		p := filepath.Join(s.backupDir(), b.Name)
		_ = os.Remove(p)
		_ = os.Remove(p + ".sha256")
	}
}

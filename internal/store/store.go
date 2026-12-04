// Package store reads and writes the config file safely: ownership and
// permission checks, an exclusive lock, compare-and-swap on content hash,
// validation before the swap, atomic rename and backups.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// MaxSize caps the config size the tool will read.
const MaxSize = 1 << 20

// AbsentHash is the base hash of a config that does not exist yet.
const AbsentHash = "absent"

var (
	// ErrConflict means the file changed since it was loaded.
	ErrConflict = errors.New("config changed on disk since it was loaded; reload and try again")
	// ErrUnsafe means a permission or ownership check failed.
	ErrUnsafe = errors.New("unsafe file permissions")
)

// Validator checks a candidate config written to path before it goes live.
type Validator func(path string) error

// Store manages one config file.
type Store struct {
	Path     string // as given, e.g. ~/.ssh/config
	Keep     int    // backups to keep
	Validate Validator
	uid      int
}

// New returns a store for path.
func New(path string) *Store {
	return &Store{Path: filepath.Clean(path), Keep: 30, uid: os.Getuid()}
}

// Snapshot is a loaded config.
type Snapshot struct {
	Data   []byte
	Hash   string
	Exists bool
}

// Issue is a permission finding. Fatal issues block reads and writes.
type Issue struct {
	Path    string `json:"path"`
	Message string `json:"message"`
	Fatal   bool   `json:"fatal"`
	Fixable bool   `json:"fixable"`
}

func (s *Store) dir() string       { return filepath.Dir(s.Path) }
func (s *Store) backupDir() string { return filepath.Join(s.dir(), "sshcm-backups") }
func (s *Store) lockPath() string  { return filepath.Join(s.dir(), ".sshcm.lock") }
func hashOf(b []byte) string       { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func (s *Store) owned(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == s.uid
}

// Target resolves symlinks. ok is false when the file does not exist.
func (s *Store) Target() (target string, ok bool, err error) {
	t, err := filepath.EvalSymlinks(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		if _, lerr := os.Lstat(s.Path); lerr == nil {
			return "", false, fmt.Errorf("%s is a dangling symlink", s.Path)
		}
		return s.Path, false, nil
	}
	return t, err == nil, err
}

// Check inspects ownership and permissions of the config, its target and
// their directories.
func (s *Store) Check() ([]Issue, error) {
	var out []Issue
	target, exists, err := s.Target()
	if err != nil {
		return nil, err
	}
	dirs := []string{s.dir()}
	if td := filepath.Dir(target); td != s.dir() {
		dirs = append(dirs, td)
	}
	for _, d := range dirs {
		fi, err := os.Stat(d)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		switch {
		case !fi.IsDir():
			out = append(out, Issue{Path: d, Message: "is not a directory", Fatal: true})
		case !s.owned(fi):
			out = append(out, Issue{Path: d, Message: "is owned by another user", Fatal: true})
		case fi.Mode().Perm()&0o022 != 0:
			out = append(out, Issue{Path: d, Message: fmt.Sprintf("is writable by group or others (%04o)", fi.Mode().Perm()), Fatal: true, Fixable: true})
		case d == s.dir() && fi.Mode().Perm()&0o077 != 0:
			out = append(out, Issue{Path: d, Message: fmt.Sprintf("should be 0700, is %04o", fi.Mode().Perm()), Fixable: true})
		}
	}
	if !exists {
		return out, nil
	}
	if fi, err := os.Lstat(s.Path); err == nil && fi.Mode()&fs.ModeSymlink != 0 && !s.owned(fi) {
		out = append(out, Issue{Path: s.Path, Message: "symlink is owned by another user", Fatal: true})
	}
	fi, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	switch {
	case !fi.Mode().IsRegular():
		out = append(out, Issue{Path: target, Message: "is not a regular file", Fatal: true})
	case !s.owned(fi):
		out = append(out, Issue{Path: target, Message: "is owned by another user", Fatal: true})
	case fi.Mode().Perm()&0o022 != 0:
		out = append(out, Issue{Path: target, Message: fmt.Sprintf("is writable by group or others (%04o)", fi.Mode().Perm()), Fatal: true, Fixable: true})
	case fi.Mode().Perm()&0o044 != 0:
		out = append(out, Issue{Path: target, Message: fmt.Sprintf("is readable by group or others (%04o); 0600 recommended", fi.Mode().Perm()), Fixable: true})
	}
	if fi.Size() > MaxSize {
		out = append(out, Issue{Path: target, Message: "is larger than 1 MiB", Fatal: true})
	}
	return out, nil
}

func (s *Store) mustBeSafe() error {
	issues, err := s.Check()
	if err != nil {
		return err
	}
	for _, i := range issues {
		if i.Fatal {
			return fmt.Errorf("%w: %s %s", ErrUnsafe, i.Path, i.Message)
		}
	}
	return nil
}

// FixPerms sets the config to 0600 and its directory to 0700.
func (s *Store) FixPerms() error {
	target, exists, err := s.Target()
	if err != nil {
		return err
	}
	for _, d := range []string{s.dir(), filepath.Dir(target)} {
		if fi, err := os.Stat(d); err == nil && s.owned(fi) {
			mode := fi.Mode().Perm() &^ 0o022
			if d == s.dir() {
				mode = 0o700
			}
			if err := os.Chmod(d, mode); err != nil {
				return err
			}
		}
	}
	if exists {
		fi, err := os.Stat(target)
		if err != nil {
			return err
		}
		if !s.owned(fi) {
			return fmt.Errorf("%w: %s is owned by another user", ErrUnsafe, target)
		}
		return os.Chmod(target, 0o600)
	}
	return nil
}

// Load reads the config after checking it is safe.
func (s *Store) Load() (*Snapshot, error) {
	if err := s.mustBeSafe(); err != nil {
		return nil, err
	}
	return s.read()
}

func (s *Store) read() (*Snapshot, error) {
	target, exists, err := s.Target()
	if err != nil {
		return nil, err
	}
	if !exists {
		return &Snapshot{Hash: AbsentHash}, nil
	}
	f, err := os.OpenFile(target, os.O_RDONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- the managed config, checked above
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || !s.owned(fi) {
		return nil, fmt.Errorf("%w: %s changed while opening", ErrUnsafe, target)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("%s is larger than 1 MiB", target)
	}
	return &Snapshot{Data: data, Hash: hashOf(data), Exists: true}, nil
}

func (s *Store) lock() (func(), error) {
	if err := os.MkdirAll(s.dir(), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(s.lockPath(), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, errors.New("another sshcm is writing the config; try again")
		}
		time.Sleep(50 * time.Millisecond)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// Result describes a completed save.
type Result struct {
	Changed bool   `json:"changed"`
	Backup  string `json:"backup,omitempty"`
	Hash    string `json:"hash"`
}

// Save replaces the config with data if its current hash still equals base.
func (s *Store) Save(data []byte, base string) (*Result, error) {
	if len(data) > MaxSize {
		return nil, errors.New("new config would be larger than 1 MiB")
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.mustBeSafe(); err != nil {
		return nil, err
	}
	cur, err := s.read()
	if err != nil {
		return nil, err
	}
	if cur.Hash != base {
		return nil, ErrConflict
	}
	if cur.Exists && string(cur.Data) == string(data) {
		return &Result{Hash: cur.Hash}, nil
	}
	target, _, err := s.Target()
	if err != nil {
		return nil, err
	}
	tdir := filepath.Dir(target)
	tmp, err := os.CreateTemp(tdir, ".sshcm-*.tmp")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if s.Validate != nil {
		if err := s.Validate(tmpName); err != nil {
			return nil, fmt.Errorf("ssh rejected the new config, nothing was changed: %w", err)
		}
	}
	res := &Result{Changed: true, Hash: hashOf(data)}
	if cur.Exists {
		if res.Backup, err = s.backup(cur.Data); err != nil {
			return nil, fmt.Errorf("backup failed, nothing was changed: %w", err)
		}
	}
	if err := os.Rename(tmpName, target); err != nil {
		return nil, err
	}
	committed = true
	if d, err := os.Open(tdir); err == nil { // #nosec G304 -- directory of the managed config
		_ = d.Sync()
		_ = d.Close()
	}
	s.prune()
	return res, nil
}

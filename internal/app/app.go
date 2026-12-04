// Package app is the shared logic behind the CLI, TUI and the JSON API used
// by the Mac app: load, validated edits, diff, danger gating and save.
package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/config"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/keys"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/sshexec"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/store"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/validate"
)

// ErrDangerous means a change adds risky directives and was not confirmed.
var ErrDangerous = errors.New("change adds risky settings; confirm with --allow-dangerous")

// App holds one loaded config.
type App struct {
	Store  *store.Store
	Runner sshexec.Runner
	Snap   *store.Snapshot
	File   *config.File
	Home   string
}

// DefaultPath returns ~/.ssh/config.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh", "config"), nil
}

// Open loads path. custom means the path is not ssh's default, so ssh gets -F.
func Open(path string, custom bool) (*App, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	home, _ := os.UserHomeDir()
	st := store.New(abs)
	st.Validate = sshexec.Validate
	a := &App{Store: st, Runner: sshexec.Runner{Config: abs, Custom: custom}, Home: home}
	return a, a.Reload()
}

// Reload re-reads the file.
func (a *App) Reload() error {
	snap, err := a.Store.Load()
	if err != nil {
		return err
	}
	f, err := config.Parse(snap.Data)
	if err != nil {
		return err
	}
	a.Snap, a.File = snap, f
	return nil
}

// Change is a planned edit.
type Change struct {
	Before     string             `json:"-"`
	After      string             `json:"-"`
	Diff       string             `json:"diff"`
	Base       string             `json:"base"`
	NewDangers []validate.Finding `json:"new_dangers"`
	Notes      []string           `json:"notes,omitempty"`
	Focus      string             `json:"focus,omitempty"` // alias to verify after save
	file       *config.File
}

// Plan applies mutate to a copy of the file and reports what would change.
func (a *App) Plan(mutate func(f *config.File) error) (*Change, error) {
	f, err := config.Parse(a.Snap.Data)
	if err != nil {
		return nil, err
	}
	if err := mutate(f); err != nil {
		return nil, err
	}
	before, after := string(a.Snap.Data), string(f.Bytes())
	c := &Change{Before: before, After: after, Base: a.Snap.Hash, file: f, NewDangers: []validate.Finding{}}
	c.Diff = Diff(before, after)
	old := map[string]bool{}
	for _, x := range validate.Audit(a.File) {
		if x.Active {
			old[x.Host+"\x00"+x.Key+"\x00"+x.Value+"\x00"+x.Message] = true
		}
	}
	for _, x := range validate.Audit(f) {
		// Both code-running (critical) and weakening (warning) settings need
		// explicit confirmation when a change adds them.
		if x.Active && x.Level != validate.None && !old[x.Host+"\x00"+x.Key+"\x00"+x.Value+"\x00"+x.Message] {
			c.NewDangers = append(c.NewDangers, x)
		}
	}
	return c, nil
}

// Commit saves a planned change. Changes that add critical findings need
// allowDangerous.
func (a *App) Commit(c *Change, allowDangerous bool) (*store.Result, error) {
	if len(c.NewDangers) > 0 && !allowDangerous {
		return nil, ErrDangerous
	}
	res, err := a.Store.Save([]byte(c.After), c.Base)
	if err != nil {
		return nil, err
	}
	if err := a.Reload(); err != nil {
		return res, err
	}
	if c.Focus != "" {
		c.Notes = append(c.Notes, a.Shadowed(c.Focus)...)
	}
	return res, nil
}

// Shadowed reports when ssh resolves alias to different values than its own
// block sets, because an earlier block wins.
func (a *App) Shadowed(alias string) []string {
	id, err := a.File.Lookup(alias)
	if err != nil {
		return nil
	}
	h, _ := a.File.Host(id)
	if !h.Enabled || validate.Alias(alias) != nil || a.File.HasMatchExec() {
		return nil
	}
	eff, err := a.Runner.Effective(alias)
	if err != nil {
		return []string{"could not verify with ssh -G: " + err.Error()}
	}
	var out []string
	for _, k := range []string{"HostName", "User", "Port"} {
		want := h.Get(k)
		got := eff[strings.ToLower(k)]
		if want != "" && len(got) > 0 && !strings.EqualFold(got[0], want) {
			out = append(out, fmt.Sprintf("%s is %q for %s because an earlier block sets it first", k, got[0], alias))
		}
	}
	return out
}

// HostSpec is the input for add and edit. Nil fields are left unchanged.
type HostSpec struct {
	Alias    string            `json:"alias"`
	Rename   string            `json:"rename,omitempty"`
	Options  map[string]string `json:"options,omitempty"` // "" value removes
	Multi    map[string][]string
	Tags     *[]string `json:"tags,omitempty"`
	Desc     *string   `json:"desc,omitempty"`
	Disabled bool      `json:"disabled,omitempty"`
}

func checkMeta(tags *[]string, desc *string) error {
	if tags != nil {
		for _, t := range *tags {
			if err := validate.Tag(t); err != nil {
				return err
			}
		}
	}
	if desc != nil {
		return validate.Desc(*desc)
	}
	return nil
}

func sortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	// Stable output: HostName, User, Port first, then alphabetical.
	order := map[string]int{"hostname": 0, "user": 1, "port": 2}
	rank := func(k string) string {
		if r, ok := order[strings.ToLower(k)]; ok {
			return strconv.Itoa(r) + k
		}
		return "9" + strings.ToLower(k)
	}
	for i := 1; i < len(ks); i++ {
		for j := i; j > 0 && rank(ks[j]) < rank(ks[j-1]); j-- {
			ks[j], ks[j-1] = ks[j-1], ks[j]
		}
	}
	return ks
}

// multiKeys returns map keys sorted, so a dry run and the real write
// always produce the same file.
func multiKeys(m map[string][]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func optionKVs(spec HostSpec) ([]config.KV, error) {
	var out []config.KV
	for _, k := range sortedKeys(spec.Options) {
		v := spec.Options[k]
		if v == "" {
			continue
		}
		canon, text, _, err := validate.Option(k, v)
		if err != nil {
			return nil, err
		}
		out = append(out, config.KV{Key: canon, Value: text})
	}
	for _, k := range multiKeys(spec.Multi) {
		for _, v := range spec.Multi[k] {
			canon, text, _, err := validate.Option(k, v)
			if err != nil {
				return nil, err
			}
			out = append(out, config.KV{Key: canon, Value: text})
		}
	}
	return out, nil
}

func unique(f *config.File, alias string) error {
	if _, err := f.Lookup(alias); err == nil || !errors.Is(err, config.ErrNotFound) {
		return fmt.Errorf("a host named %q already exists", alias)
	}
	return nil
}

// AddPlan plans a new host.
func (a *App) AddPlan(spec HostSpec) (*Change, error) {
	if err := validate.Alias(spec.Alias); err != nil {
		return nil, err
	}
	if err := checkMeta(spec.Tags, spec.Desc); err != nil {
		return nil, err
	}
	hasHost := false
	for k, v := range spec.Options {
		if strings.EqualFold(k, "HostName") && v != "" {
			hasHost = true
		}
	}
	if !hasHost {
		return nil, errors.New("HostName is required")
	}
	kvs, err := optionKVs(spec)
	if err != nil {
		return nil, err
	}
	c, err := a.Plan(func(f *config.File) error {
		if err := unique(f, spec.Alias); err != nil {
			return err
		}
		nh := config.NewHost{Patterns: []string{spec.Alias}, Options: kvs, Disabled: spec.Disabled}
		if spec.Tags != nil {
			nh.Tags = *spec.Tags
		}
		if spec.Desc != nil {
			nh.Desc = *spec.Desc
		}
		_, err := f.Add(nh)
		return err
	})
	if c != nil {
		c.Focus = spec.Alias
	}
	return c, err
}

// EditPlan plans changes to an existing host.
func (a *App) EditPlan(name string, spec HostSpec) (*Change, error) {
	if spec.Rename != "" {
		if err := validate.Alias(spec.Rename); err != nil {
			return nil, err
		}
	}
	if err := checkMeta(spec.Tags, spec.Desc); err != nil {
		return nil, err
	}
	type set struct {
		key  string
		vals []string
	}
	var sets []set
	for _, k := range sortedKeys(spec.Options) {
		v := spec.Options[k]
		s, ok := validate.Lookup(k)
		if !ok {
			return nil, fmt.Errorf("option %q is not supported by sshcm", k)
		}
		if v == "" {
			sets = append(sets, set{s.Name, nil})
			continue
		}
		canon, text, _, err := validate.Option(k, v)
		if err != nil {
			return nil, err
		}
		sets = append(sets, set{canon, []string{text}})
	}
	for _, k := range multiKeys(spec.Multi) {
		vs := spec.Multi[k]
		s, ok := validate.Lookup(k)
		if !ok {
			return nil, fmt.Errorf("option %q is not supported by sshcm", k)
		}
		st := set{key: s.Name}
		for _, v := range vs {
			canon, text, _, err := validate.Option(k, v)
			if err != nil {
				return nil, err
			}
			st.key = canon
			st.vals = append(st.vals, text)
		}
		sets = append(sets, st)
	}
	focus := name
	c, err := a.Plan(func(f *config.File) error {
		id, err := f.Lookup(name)
		if err != nil {
			return err
		}
		for _, s := range sets {
			if err := f.SetOption(id, s.key, s.vals); err != nil {
				return err
			}
		}
		if spec.Tags != nil || spec.Desc != nil {
			h, _ := f.Host(id)
			tags, desc := h.Tags, h.Desc
			if spec.Tags != nil {
				tags = *spec.Tags
			}
			if spec.Desc != nil {
				desc = *spec.Desc
			}
			if err := f.SetMeta(id, tags, desc); err != nil {
				return err
			}
		}
		if spec.Rename != "" {
			h, _ := f.Host(id)
			if !strings.EqualFold(h.Name(), spec.Rename) {
				if err := unique(f, spec.Rename); err != nil {
					return err
				}
				pats := append([]string{spec.Rename}, h.Patterns[1:]...)
				if err := f.SetPatterns(id, pats); err != nil {
					return err
				}
				focus = spec.Rename
			}
		}
		return nil
	})
	if c != nil {
		c.Focus = focus
	}
	return c, err
}

// EnablePlan plans enabling or disabling a host. on=nil toggles.
func (a *App) EnablePlan(name string, on *bool) (*Change, error) {
	c, err := a.Plan(func(f *config.File) error {
		id, err := f.Lookup(name)
		if err != nil {
			return err
		}
		h, _ := f.Host(id)
		want := !h.Enabled
		if on != nil {
			want = *on
		}
		return f.SetEnabled(id, want)
	})
	if c != nil {
		c.Focus = name
	}
	return c, err
}

// RemovePlan plans deleting a host.
func (a *App) RemovePlan(name string) (*Change, error) {
	return a.Plan(func(f *config.File) error {
		id, err := f.Lookup(name)
		if err != nil {
			return err
		}
		return f.Remove(id)
	})
}

// DuplicatePlan plans copying a host under a new alias.
func (a *App) DuplicatePlan(name, alias string) (*Change, error) {
	if err := validate.Alias(alias); err != nil {
		return nil, err
	}
	c, err := a.Plan(func(f *config.File) error {
		id, err := f.Lookup(name)
		if err != nil {
			return err
		}
		if err := unique(f, alias); err != nil {
			return err
		}
		_, err = f.Duplicate(id, []string{alias})
		return err
	})
	if c != nil {
		c.Focus = alias
	}
	return c, err
}

// ImportPlan plans adding known hosts as disabled entries.
func (a *App) ImportPlan(hosts []keys.KnownHost) (*Change, error) {
	tags := []string{"imported"}
	return a.Plan(func(f *config.File) error {
		for _, kh := range hosts {
			alias := kh.Alias()
			if err := validate.Alias(alias); err != nil {
				return err
			}
			if err := validate.Hostname(kh.Host); err != nil {
				return err
			}
			if err := unique(f, alias); err != nil {
				return err
			}
			opts := []config.KV{{Key: "HostName", Value: kh.Host}}
			if kh.Port != "" {
				if err := validate.Port(kh.Port); err != nil {
					return err
				}
				opts = append(opts, config.KV{Key: "Port", Value: kh.Port})
			}
			if _, err := f.Add(config.NewHost{Patterns: []string{alias}, Options: opts, Tags: tags, Disabled: true}); err != nil {
				return err
			}
		}
		return nil
	})
}

// ImportCandidates returns known hosts not yet in the config.
func (a *App) ImportCandidates(path string) (keys.KnownHostsResult, error) {
	fh, err := os.Open(path) // #nosec G304 -- known_hosts path chosen by the user, read only
	if err != nil {
		return keys.KnownHostsResult{}, err
	}
	defer fh.Close()
	res, err := keys.ParseKnownHosts(fh)
	if err != nil {
		return res, err
	}
	have := map[string]bool{}
	for _, h := range a.File.Hosts() {
		for _, p := range h.Patterns {
			have[strings.ToLower(p)] = true
		}
		have[strings.ToLower(h.Get("hostname"))] = true
	}
	out := res.Hosts[:0]
	for _, kh := range res.Hosts {
		if !have[strings.ToLower(kh.Alias())] && !have[strings.ToLower(kh.Host)] {
			out = append(out, kh)
		}
	}
	res.Hosts = out
	return res, nil
}

// SSHDir is the directory holding the config.
func (a *App) SSHDir() string { return filepath.Dir(a.Store.Path) }

// Identities lists key files next to the config.
func (a *App) Identities() ([]string, error) { return keys.Identities(a.SSHDir(), a.Home) }

// RestorePlan plans restoring a backup.
func (a *App) RestorePlan(name string) (*Change, error) {
	data, err := a.Store.ReadBackup(name)
	if err != nil {
		return nil, err
	}
	if _, err := config.Parse(data); err != nil {
		return nil, err
	}
	return a.Plan(func(f *config.File) error {
		nf, err := config.Parse(data)
		if err != nil {
			return err
		}
		*f = *nf
		return nil
	})
}

// Clean makes file-derived text safe to print to a terminal: control
// characters (including escape sequences) and invisible characters become
// visible escapes.
func Clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			fmt.Fprintf(&b, "\\x%02x", r)
		case r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Bidi_Control, r) || unicode.Is(unicode.Cf, r):
			fmt.Fprintf(&b, "\\u%04x", r)
		case r == unicode.ReplacementChar:
			b.WriteString("\\ufffd")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

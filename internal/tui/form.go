package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/app"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/config"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/validate"
)

type fieldKind int

const (
	fAlias fieldKind = iota
	fOption
	fIdentity
	fTags
	fDesc
	fExtra
)

type field struct {
	label string
	kind  fieldKind
	key   string // option name for fOption
	in    input
	orig  string
	check func(string) error
}

type formKind int

const (
	formAdd formKind = iota
	formEdit
	formDup
)

type form struct {
	kind   formKind
	title  string
	target string // name of the host being edited or duplicated
	fields []*field
	idx    int
	err    string
	ids    []string // identity file suggestions
	idPos  int
	m      *Model
}

func newField(label string, kind fieldKind, key, value string, check func(string) error) *field {
	in := newInput()
	in.Prompt = ""
	in.CharLimit = 1024
	in.SetValue(value)
	in.SetWidth(48)
	return &field{label: label, kind: kind, key: key, in: in, orig: value, check: check}
}

func optCheck(key string) func(string) error {
	return func(v string) error {
		if v == "" {
			return nil
		}
		_, _, _, err := validate.Option(key, v)
		return err
	}
}

func hostFields(h config.Host) []*field {
	return []*field{
		newField("HostName", fOption, "HostName", h.Get("hostname"), optCheck("HostName")),
		newField("User", fOption, "User", h.Get("user"), optCheck("User")),
		newField("Port", fOption, "Port", h.Get("port"), optCheck("Port")),
		newField("ProxyJump", fOption, "ProxyJump", h.Get("proxyjump"), optCheck("ProxyJump")),
		newField("IdentityFile", fIdentity, "IdentityFile", strings.Join(h.Values("identityfile"), ", "), nil),
		newField("Tags", fTags, "", strings.Join(h.Tags, ", "), nil),
		newField("Description", fDesc, "", h.Desc, validate.Desc),
		newField("More options", fExtra, "", "", nil),
	}
}

func newAddForm(m *Model) *form {
	f := &form{kind: formAdd, title: "Add host", m: m}
	f.fields = append([]*field{newField("Alias", fAlias, "", "", validate.Alias)}, hostFields(config.Host{})...)
	f.ids, _ = m.a.Identities()
	return f
}

func newEditForm(m *Model, h config.Host) *form {
	f := &form{kind: formEdit, title: "Edit " + app.Clean(h.Name()), target: m.name(h), m: m}
	f.fields = append([]*field{newField("Alias", fAlias, "", h.Name(), validate.Alias)}, hostFields(h)...)
	f.ids, _ = m.a.Identities()
	return f
}

func newDupForm(m *Model, h config.Host) *form {
	f := &form{kind: formDup, title: "Duplicate " + app.Clean(h.Name()), target: m.name(h), m: m}
	f.fields = []*field{newField("New alias", fAlias, "", h.Name()+"-copy", validate.Alias)}
	return f
}

func (f *form) focus() tea.Cmd {
	for i, fl := range f.fields {
		if i == f.idx {
			continue
		}
		fl.in.Blur()
	}
	return f.fields[f.idx].in.Focus()
}

func (f *form) update(msg tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	fl := f.fields[f.idx]
	fl.in, cmd = fl.in.Update(msg)
	return cmd
}

func (m *Model) updateForm(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	f := m.form
	switch k.String() {
	case "esc":
		m.mode = mList
		m.form = nil
		return m, nil
	case "tab", "down":
		f.idx = (f.idx + 1) % len(f.fields)
		return m, f.focus()
	case "shift+tab", "up":
		f.idx = (f.idx - 1 + len(f.fields)) % len(f.fields)
		return m, f.focus()
	case "ctrl+k":
		if fl := f.fields[f.idx]; fl.kind == fIdentity && len(f.ids) > 0 {
			fl.in.SetValue(f.ids[f.idPos%len(f.ids)])
			fl.in.CursorEnd()
			f.idPos++
		}
		return m, nil
	case "enter", "ctrl+s":
		if k.String() == "enter" && f.idx < len(f.fields)-1 {
			f.idx++
			return m, f.focus()
		}
		return m, f.submit()
	}
	return m, f.update(k)
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (f *form) submit() tea.Cmd {
	m := f.m
	f.err = ""
	for _, fl := range f.fields {
		v := strings.TrimSpace(fl.in.Value())
		// Only check what the user changed, so blocks with existing values
		// outside the strict rules (or "Host *") stay editable.
		if f.kind == formEdit && v == fl.orig {
			continue
		}
		if err := validate.Text(v); err != nil {
			f.err = fl.label + ": " + err.Error()
			return nil
		}
		if fl.check != nil && (v != "" || fl.kind == fAlias) {
			if err := fl.check(v); err != nil {
				f.err = fl.label + ": " + err.Error()
				return nil
			}
		}
	}
	if f.kind == formDup {
		alias := strings.TrimSpace(f.fields[0].in.Value())
		c, err := m.a.DuplicatePlan(f.target, alias)
		if err != nil {
			f.err = err.Error()
			return nil
		}
		m.mode = mList
		return m.ask("Duplicate as "+alias, c, nil)
	}
	spec := app.HostSpec{Options: map[string]string{}, Multi: map[string][]string{}}
	for _, fl := range f.fields {
		v := strings.TrimSpace(fl.in.Value())
		changed := v != fl.orig || f.kind == formAdd
		switch fl.kind {
		case fAlias:
			if f.kind == formAdd {
				spec.Alias = v
			} else if v != fl.orig {
				spec.Rename = v
			}
		case fOption:
			if changed && (v != "" || f.kind == formEdit) {
				spec.Options[fl.key] = v
			}
		case fIdentity:
			if changed && (v != "" || f.kind == formEdit) {
				spec.Multi["IdentityFile"] = splitList(v)
			}
		case fTags:
			if changed {
				t := splitList(v)
				for _, x := range t {
					if err := validate.Tag(x); err != nil {
						f.err = err.Error()
						return nil
					}
				}
				spec.Tags = &t
			}
		case fDesc:
			if changed {
				spec.Desc = &v
			}
		case fExtra:
			for _, kv := range strings.Split(v, ";") {
				kv = strings.TrimSpace(kv)
				if kv == "" {
					continue
				}
				key, val, ok := strings.Cut(kv, "=")
				key, val = strings.TrimSpace(key), strings.TrimSpace(val)
				s, known := validate.Lookup(key)
				if !ok || !known {
					f.err = fmt.Sprintf("More options: %q must be Key=Value with a supported key", kv)
					return nil
				}
				if s.Multi {
					spec.Multi[s.Name] = append(spec.Multi[s.Name], val)
				} else {
					spec.Options[s.Name] = val
				}
			}
		}
	}
	var c *app.Change
	var err error
	title := ""
	if f.kind == formAdd {
		c, err = m.a.AddPlan(spec)
		title = "Add " + spec.Alias
	} else {
		c, err = m.a.EditPlan(f.target, spec)
		title = "Save " + f.target
	}
	if err != nil {
		f.err = err.Error()
		return nil
	}
	m.mode = mList
	return m.ask(title, c, nil)
}

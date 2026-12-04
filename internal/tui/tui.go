// Package tui is the terminal UI for sshcm.
package tui

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/app"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/config"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/keys"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/sshexec"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/store"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/validate"
)

// Run starts the TUI.
func Run(a *app.App) error {
	_, err := tea.NewProgram(New(a)).Run()
	return err
}

type mode int

const (
	mList mode = iota
	mSearch
	mForm
	mConfirm
	mBackups
	mImport
	mDoctor
	mHelp
)

var (
	sTitle  = lipgloss.NewStyle().Bold(true)
	sDim    = lipgloss.NewStyle().Faint(true)
	sSel    = lipgloss.NewStyle().Reverse(true)
	sOff    = lipgloss.NewStyle().Faint(true).Strikethrough(true)
	sErr    = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	sWarn   = lipgloss.NewStyle().Foreground(lipgloss.Color("11"))
	sCrit   = lipgloss.NewStyle().Foreground(lipgloss.Color("9")).Bold(true)
	sOK     = lipgloss.NewStyle().Foreground(lipgloss.Color("10"))
	sAdd    = lipgloss.NewStyle().Foreground(lipgloss.Color("10"))
	sDel    = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
	sHeader = lipgloss.NewStyle().Bold(true).Underline(true)
)

// confirm is a pending decision: a file change, or a risky connect/test.
type confirm struct {
	title   string
	change  *app.Change
	risks   []string
	needYes bool
	typed   input
	scroll  int
	run     func(m *Model) tea.Cmd // for non-file actions
}

// Model is the Bubble Tea model.
type Model struct {
	a       *app.App
	mode    mode
	prev    mode
	all     []config.Host
	hosts   []config.Host
	cursor  int
	search  input
	query   string
	tag     string
	byFile  bool // show file order instead of alphabetical
	form    *form
	conf    *confirm
	status  string
	isErr   bool
	width   int
	height  int
	backups []store.Backup
	bcur    int
	imports []keys.KnownHost
	isel    map[int]bool
	icur    int
	doctor  []string
	busy    string
	focus   string
}

// New builds the model.
func New(a *app.App) *Model {
	s := newInput()
	s.Prompt = "/ "
	s.CharLimit = 100
	m := &Model{a: a, search: s, width: 100, height: 30}
	m.refresh()
	return m
}

func (m *Model) refresh() {
	m.all = m.a.File.Hosts()
	if !m.byFile {
		app.SortByName(m.all)
	}
	m.hosts = m.hosts[:0]
	for _, h := range m.all {
		if m.tag != "" && !hasTag(h, m.tag) {
			continue
		}
		if m.query != "" && !fuzzy(h, m.query) {
			continue
		}
		m.hosts = append(m.hosts, h)
	}
	if m.focus != "" {
		for i, h := range m.hosts {
			for _, p := range h.Patterns {
				if strings.EqualFold(p, m.focus) {
					m.cursor = i
				}
			}
		}
		m.focus = ""
	}
	m.cursor = max(0, min(m.cursor, len(m.hosts)-1))
}

func hasTag(h config.Host, t string) bool {
	for _, x := range h.Tags {
		if strings.EqualFold(x, t) {
			return true
		}
	}
	return false
}

// fuzzy matches q as a subsequence of the host's searchable text.
func fuzzy(h config.Host, q string) bool {
	hay := strings.ToLower(strings.Join(append(append([]string{h.Get("hostname"), h.Get("user"), h.Desc}, h.Patterns...), h.Tags...), " "))
	q = strings.ToLower(q)
	if strings.Contains(hay, q) {
		return true
	}
	i := 0
	for _, r := range hay {
		if i < len(q) && r == rune(q[i]) {
			i++
		}
	}
	return i == len(q)
}

func (m *Model) tags() []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range m.all {
		for _, t := range h.Tags {
			if !seen[strings.ToLower(t)] {
				seen[strings.ToLower(t)] = true
				out = append(out, t)
			}
		}
	}
	return out
}

func (m *Model) current() (config.Host, bool) {
	if m.cursor < 0 || m.cursor >= len(m.hosts) {
		return config.Host{}, false
	}
	return m.hosts[m.cursor], true
}

// name returns an unambiguous reference for a host.
func (m *Model) name(h config.Host) string {
	if id, err := m.a.File.Lookup(h.Name()); err == nil && id == h.ID {
		return h.Name()
	}
	return fmt.Sprintf("#%d", h.ID+1)
}

func (m *Model) setStatus(s string, isErr bool) {
	m.status, m.isErr = s, isErr
}

// Init implements tea.Model.
func (m *Model) Init() tea.Cmd { return nil }

type testDone struct {
	alias  string
	detail string
	err    error
}

type execDone struct{ err error }

type termDone struct {
	alias string
	err   error
}

// Update implements tea.Model.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	case testDone:
		m.busy = ""
		if msg.err != nil {
			m.setStatus(fmt.Sprintf("%s: %v", msg.alias, msg.err), true)
		} else {
			m.setStatus(msg.alias+": connection ok", false)
		}
		return m, nil
	case execDone:
		if msg.err != nil {
			m.setStatus("ssh: "+msg.err.Error(), true)
		}
		return m, nil
	case termDone:
		if msg.err != nil {
			m.setStatus(msg.err.Error(), true)
		} else {
			m.setStatus("opened "+msg.alias+" in a new window", false)
		}
		return m, nil
	case tea.KeyPressMsg:
		if msg.String() == "ctrl+c" {
			return m, tea.Quit
		}
		switch m.mode {
		case mList:
			return m.updateList(msg)
		case mSearch:
			return m.updateSearch(msg)
		case mForm:
			return m.updateForm(msg)
		case mConfirm:
			return m.updateConfirm(msg)
		case mBackups:
			return m.updateBackups(msg)
		case mImport:
			return m.updateImport(msg)
		case mDoctor, mHelp:
			if k := msg.String(); k == "esc" || k == "q" || k == "enter" || k == "?" {
				m.mode = mList
			}
			return m, nil
		}
	}
	if m.mode == mForm && m.form != nil {
		return m, m.form.update(msg)
	}
	return m, nil
}

func (m *Model) updateList(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	m.status = ""
	switch k.String() {
	case "q":
		return m, tea.Quit
	case "up", "k":
		m.cursor = max(0, m.cursor-1)
	case "down", "j":
		m.cursor = min(len(m.hosts)-1, m.cursor+1)
	case "home", "g":
		m.cursor = 0
	case "end", "G":
		m.cursor = max(0, len(m.hosts)-1)
	case "/":
		m.mode = mSearch
		m.search.SetValue(m.query)
		return m, m.search.Focus()
	case "esc":
		m.query, m.tag = "", ""
		m.refresh()
	case "s":
		if h, ok := m.current(); ok {
			m.focus = h.Name()
		}
		m.byFile = !m.byFile
		m.refresh()
		if m.byFile {
			m.setStatus("sorted by file order", false)
		} else {
			m.setStatus("sorted by name", false)
		}
	case "T":
		ts := m.tags()
		next := ""
		for i, t := range ts {
			if strings.EqualFold(t, m.tag) && i+1 < len(ts) {
				next = ts[i+1]
			}
		}
		if m.tag == "" && len(ts) > 0 {
			next = ts[0]
		}
		m.tag = next
		m.cursor = 0
		m.refresh()
	case "r":
		m.reload()
	case "?":
		m.mode = mHelp
	case "a":
		m.form = newAddForm(m)
		m.mode = mForm
		return m, m.form.focus()
	case "e", "d":
		if h, ok := m.current(); ok {
			on := k.String() == "e"
			if h.Enabled == on {
				state := "disabled"
				if on {
					state = "enabled"
				}
				m.setStatus(h.Name()+" is already "+state, false)
				return m, nil
			}
			verb := "Disable"
			if on {
				verb = "Enable"
			}
			c, err := m.a.EnablePlan(m.name(h), &on)
			if err != nil {
				m.setStatus(err.Error(), true)
				return m, nil
			}
			// Apply at once; every save is backed up and u undoes it. Enabling
			// a block with risky settings still goes through the typed yes.
			if len(c.NewDangers) > 0 {
				return m, m.ask(verb+" "+h.Name(), c, nil)
			}
			m.commit(c, false)
			if !m.isErr {
				m.setStatus(strings.ToLower(verb)+"d "+h.Name(), false)
			}
			return m, nil
		}
	case "enter":
		if h, ok := m.current(); ok {
			if h.ReadOnly() {
				m.setStatus("this block is read-only in sshcm", true)
				return m, nil
			}
			m.form = newEditForm(m, h)
			m.mode = mForm
			return m, m.form.focus()
		}
	case "y":
		if h, ok := m.current(); ok && !h.ReadOnly() {
			m.form = newDupForm(m, h)
			m.mode = mForm
			return m, m.form.focus()
		}
	case "space", " ":
		if h, ok := m.current(); ok {
			c, err := m.a.EnablePlan(m.name(h), nil)
			verb := "Disable"
			if !h.Enabled {
				verb = "Enable"
			}
			return m, m.ask(verb+" "+h.Name(), c, err)
		}
	case "delete", "backspace":
		if h, ok := m.current(); ok {
			c, err := m.a.RemovePlan(m.name(h))
			return m, m.ask("Delete "+h.Name(), c, err)
		}
	case "u":
		bs, err := m.a.Store.Backups()
		if err != nil || len(bs) == 0 {
			m.setStatus("no backups to restore", true)
			return m, nil
		}
		c, err := m.a.RestorePlan(bs[0].Name)
		return m, m.ask("Undo: restore "+bs[0].Name, c, err)
	case "b":
		bs, err := m.a.Store.Backups()
		if err != nil {
			m.setStatus(err.Error(), true)
			return m, nil
		}
		m.backups, m.bcur, m.mode = bs, 0, mBackups
	case "i":
		res, err := m.a.ImportCandidates(m.a.SSHDir() + "/known_hosts")
		if err != nil {
			m.setStatus("import: "+err.Error(), true)
			return m, nil
		}
		m.imports, m.isel, m.icur, m.mode = res.Hosts, map[int]bool{}, 0, mImport
		m.setStatus(fmt.Sprintf("%d candidates, %d hashed and %d invalid entries skipped", len(res.Hosts), res.Hashed, res.Invalid), false)
	case "D":
		m.doctor = m.runDoctor()
		m.mode = mDoctor
	case "c", "o", "t":
		if h, ok := m.current(); ok {
			return m, m.hostAction(k.String(), h)
		}
	}
	return m, nil
}

func (m *Model) reload() {
	if err := m.a.Reload(); err != nil {
		m.setStatus("reload: "+err.Error(), true)
		return
	}
	m.refresh()
	m.setStatus("reloaded", false)
}

func (m *Model) updateSearch(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch k.String() {
	case "esc":
		m.query = ""
		m.search.Blur()
		m.mode = mList
		m.refresh()
		return m, nil
	case "enter", "down", "up":
		m.search.Blur()
		m.mode = mList
		return m, nil
	}
	var cmd tea.Cmd
	m.search, cmd = m.search.Update(k)
	m.query = m.search.Value()
	m.cursor = 0
	m.refresh()
	return m, cmd
}

// ask opens the confirmation screen for a planned change.
func (m *Model) ask(title string, c *app.Change, err error) tea.Cmd {
	if err != nil {
		m.setStatus(err.Error(), true)
		return nil
	}
	if c.Diff == "" {
		m.setStatus("nothing to change", false)
		return nil
	}
	m.prev = m.mode
	m.conf = &confirm{title: title, change: c, needYes: len(c.NewDangers) > 0}
	m.mode = mConfirm
	return m.prepYes()
}

func (m *Model) prepYes() tea.Cmd {
	if !m.conf.needYes {
		return nil
	}
	ti := newInput()
	ti.Prompt = "Type yes to continue: "
	ti.CharLimit = 3
	m.conf.typed = ti
	return m.conf.typed.Focus()
}

func (m *Model) updateConfirm(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	c := m.conf
	switch k.String() {
	case "esc":
		m.mode = mList
		m.conf = nil
		m.setStatus("cancelled", false)
		return m, nil
	case "up":
		c.scroll = max(0, c.scroll-1)
		return m, nil
	case "down":
		c.scroll++
		return m, nil
	case "n":
		if !c.needYes {
			m.mode = mList
			m.conf = nil
			m.setStatus("cancelled", false)
			return m, nil
		}
	case "enter", "y":
		if c.needYes && (k.String() == "y" || strings.TrimSpace(c.typed.Value()) != "yes") {
			break
		}
		m.mode = mList
		m.conf = nil
		if c.run != nil {
			return m, c.run(m)
		}
		m.commit(c.change, c.needYes)
		return m, nil
	}
	if c.needYes {
		var cmd tea.Cmd
		c.typed, cmd = c.typed.Update(k)
		return m, cmd
	}
	return m, nil
}

func (m *Model) commit(c *app.Change, allow bool) {
	res, err := m.a.Commit(c, allow)
	if errors.Is(err, store.ErrConflict) {
		_ = m.a.Reload()
		m.refresh()
		m.setStatus("the file changed on disk; reloaded, nothing was written. Try again.", true)
		return
	}
	if err != nil {
		m.setStatus(err.Error(), true)
		return
	}
	m.focus = c.Focus
	m.refresh()
	msg := "saved"
	if res.Backup != "" {
		msg += " (backup " + res.Backup + ")"
	}
	if len(c.Notes) > 0 {
		m.setStatus(msg+"; note: "+strings.Join(c.Notes, "; "), true)
		return
	}
	m.setStatus(msg, false)
}

// hostAction handles connect (c), open in Terminal (o) and test (t),
// asking first when connecting would run a command.
func (m *Model) hostAction(key string, h config.Host) tea.Cmd {
	alias := h.Name()
	if err := validate.Alias(alias); err != nil || h.Kind != "host" {
		m.setStatus("this block has no alias you can connect to", true)
		return nil
	}
	if !h.Enabled {
		m.setStatus(alias+" is disabled; enable it first", true)
		return nil
	}
	if m.a.File.HasMatchExec() {
		m.setStatus("config contains Match exec; refusing to inspect it", true)
		return nil
	}
	eff, err := m.a.Runner.Effective(alias)
	if err != nil {
		m.setStatus(err.Error(), true)
		return nil
	}
	run := func(m *Model) tea.Cmd {
		r := m.a.Runner
		switch key {
		case "c":
			cmd, err := r.ConnectCmd(alias)
			if err != nil {
				m.setStatus(err.Error(), true)
				return nil
			}
			c := exec.Command(cmd.Path, cmd.Args[1:]...) // #nosec G204 -- built by ConnectCmd
			return tea.ExecProcess(c, func(err error) tea.Msg { return execDone{err} })
		case "o":
			return func() tea.Msg { return termDone{alias, r.OpenTerminal("Terminal", alias)} }
		default:
			m.busy = "testing " + alias + "..."
			return func() tea.Msg {
				d, err := r.Test(alias)
				return testDone{alias, d, err}
			}
		}
	}
	if risks := sshexec.ExecRisks(eff); len(risks) > 0 {
		m.prev = m.mode
		m.conf = &confirm{title: "Connecting to " + alias + " will run commands", risks: risks, needYes: true, run: run}
		m.mode = mConfirm
		return m.prepYes()
	}
	return run(m)
}

func (m *Model) updateBackups(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch k.String() {
	case "esc", "q":
		m.mode = mList
	case "up", "k":
		m.bcur = max(0, m.bcur-1)
	case "down", "j":
		m.bcur = min(len(m.backups)-1, m.bcur+1)
	case "enter":
		if m.bcur < len(m.backups) {
			b := m.backups[m.bcur]
			c, err := m.a.RestorePlan(b.Name)
			m.mode = mList
			return m, m.ask("Restore "+b.Name, c, err)
		}
	}
	return m, nil
}

func (m *Model) updateImport(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch k.String() {
	case "esc", "q":
		m.mode = mList
	case "up", "k":
		m.icur = max(0, m.icur-1)
	case "down", "j":
		m.icur = min(len(m.imports)-1, m.icur+1)
	case "space", " ":
		m.isel[m.icur] = !m.isel[m.icur]
	case "A":
		all := len(m.isel) < len(m.imports)
		for i := range m.imports {
			m.isel[i] = all
		}
	case "enter":
		var pick []keys.KnownHost
		for i, h := range m.imports {
			if m.isel[i] {
				pick = append(pick, h)
			}
		}
		if len(pick) == 0 {
			m.setStatus("select hosts with space first", true)
			return m, nil
		}
		c, err := m.a.ImportPlan(pick)
		m.mode = mList
		return m, m.ask(fmt.Sprintf("Import %d hosts (added disabled)", len(pick)), c, err)
	}
	return m, nil
}

func (m *Model) runDoctor() []string {
	var out []string
	issues, err := m.a.Store.Check()
	if err != nil {
		return []string{sErr.Render(err.Error())}
	}
	if len(issues) == 0 {
		out = append(out, sOK.Render("permissions ok"))
	}
	for _, i := range issues {
		st := sWarn
		if i.Fatal {
			st = sCrit
		}
		line := app.Clean(i.Path) + " " + i.Message
		if i.Fixable {
			line += " (fix: sshcm doctor --fix-perms)"
		}
		out = append(out, st.Render(line))
	}
	fs := validate.Audit(m.a.File)
	if len(fs) == 0 {
		out = append(out, sOK.Render("no risky settings"))
	}
	for _, f := range fs {
		st := sWarn
		if f.Level == validate.Critical {
			st = sCrit
		}
		state := ""
		if !f.Active {
			state = " (disabled)"
		}
		out = append(out, st.Render(fmt.Sprintf("%s line %d: %s%s", app.Clean(f.Host), f.Line, app.Clean(f.Message), state)))
	}
	if target, ok, _ := m.a.Store.Target(); ok {
		if err := sshexec.Validate(target); err != nil {
			out = append(out, sCrit.Render("ssh -G: "+app.Clean(err.Error())))
		} else {
			out = append(out, sOK.Render("ssh -G: ok"))
		}
	}
	return out
}

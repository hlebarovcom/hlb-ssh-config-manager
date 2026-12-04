package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/app"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/validate"
)

// View implements tea.Model.
func (m *Model) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	return v
}

func trunc(s string, w int) string {
	if w <= 1 {
		return ""
	}
	r := []rune(s)
	if len(r) <= w {
		return s + strings.Repeat(" ", w-len(r))
	}
	return string(r[:w-1]) + "…"
}

func (m *Model) render() string {
	var b strings.Builder
	switch m.mode {
	case mForm:
		b.WriteString(m.renderForm())
	case mConfirm:
		b.WriteString(m.renderConfirm())
	case mBackups:
		b.WriteString(m.renderBackups())
	case mImport:
		b.WriteString(m.renderImport())
	case mDoctor:
		b.WriteString(sTitle.Render("Doctor") + "\n\n" + strings.Join(m.doctor, "\n") + "\n\n" + sDim.Render("esc back"))
	case mHelp:
		b.WriteString(help)
	default:
		b.WriteString(m.renderList())
	}
	b.WriteString("\n")
	if m.busy != "" {
		b.WriteString(sDim.Render(m.busy))
	} else if m.status != "" {
		if m.isErr {
			b.WriteString(sErr.Render(app.Clean(m.status)))
		} else {
			b.WriteString(sOK.Render(app.Clean(m.status)))
		}
	}
	return b.String()
}

func (m *Model) renderList() string {
	var b strings.Builder
	title := "sshcm  " + app.Clean(m.a.Store.Path)
	if m.tag != "" {
		title += "  tag:" + app.Clean(m.tag)
	}
	if m.byFile {
		title += "  (file order)"
	}
	b.WriteString(sTitle.Render(title) + "\n")
	if m.mode == mSearch {
		b.WriteString(m.search.View() + "\n")
	} else if m.query != "" {
		b.WriteString(sDim.Render("/ "+app.Clean(m.query)) + "\n")
	} else {
		b.WriteString("\n")
	}
	w := max(60, m.width)
	nameW := max(12, w/4)
	hostW := max(12, w/4)
	userW, portW := 10, 6
	tagW := max(8, w-nameW-hostW-userW-portW-12)
	b.WriteString(sHeader.Render(fmt.Sprintf("  %-3s %s %s %s %s %s", "", trunc("NAME", nameW), trunc("HOSTNAME", hostW), trunc("USER", userW), trunc("PORT", portW), trunc("TAGS", tagW))) + "\n")
	rows := max(3, m.height-8)
	start := 0
	if m.cursor >= rows {
		start = m.cursor - rows + 1
	}
	if len(m.hosts) == 0 {
		b.WriteString(sDim.Render("  no hosts; press a to add one") + "\n")
	}
	for i := start; i < len(m.hosts) && i < start+rows; i++ {
		h := m.hosts[i]
		state := "[x]"
		if !h.Enabled {
			state = "[ ]"
		}
		name := strings.Join(h.Patterns, " ")
		if h.Kind == "match" {
			name = "Match " + name
		}
		flag := " "
		switch validate.Worst(validate.AuditHost(h)) {
		case validate.Critical:
			flag = sCrit.Render("!")
		case validate.Warning:
			flag = sWarn.Render("!")
		}
		line := fmt.Sprintf("%s %s %s %s %s %s", state, trunc(app.Clean(name), nameW), trunc(app.Clean(h.Get("hostname")), hostW),
			trunc(app.Clean(h.Get("user")), userW), trunc(app.Clean(h.Get("port")), portW), trunc(app.Clean(strings.Join(h.Tags, ",")), tagW))
		switch {
		case i == m.cursor:
			line = sSel.Render(line)
		case !h.Enabled:
			line = sOff.Render(line)
		}
		b.WriteString(flag + " " + line + "\n")
	}
	if h, ok := m.current(); ok {
		var info []string
		if h.Desc != "" {
			info = append(info, app.Clean(h.Desc))
		}
		for _, f := range validate.AuditHost(h) {
			st := sWarn
			if f.Level == validate.Critical {
				st = sCrit
			}
			info = append(info, st.Render(app.Clean(f.Message)))
		}
		if h.ReadOnly() {
			info = append(info, sDim.Render("read-only in sshcm"))
		}
		if len(info) > 0 {
			b.WriteString("\n" + strings.Join(info, "\n") + "\n")
		}
	}
	b.WriteString("\n" + sDim.Render("space toggle  e enable  d disable  enter edit  a add  del delete") + "\n" +
		sDim.Render("y duplicate  u undo  c connect  o terminal  t test") + "\n" +
		sDim.Render("/ search  T tag  s sort  ? help  q quit"))
	return b.String()
}

func (m *Model) renderForm() string {
	f := m.form
	var b strings.Builder
	b.WriteString(sTitle.Render(f.title) + "\n\n")
	for i, fl := range f.fields {
		label := fmt.Sprintf("%-14s", fl.label)
		if i == f.idx {
			label = sSel.Render(label)
		}
		b.WriteString(label + " " + fl.in.View() + "\n")
		if i == f.idx {
			switch fl.kind {
			case fIdentity:
				hint := "comma separated; ctrl+k cycles keys found in ~/.ssh"
				if len(f.ids) == 0 {
					hint = "comma separated paths, ~/... or absolute"
				}
				b.WriteString(sDim.Render("               "+hint) + "\n")
			case fExtra:
				b.WriteString(sDim.Render("               Key=Value; Key=Value  (see 'sshcm options')") + "\n")
			case fTags:
				b.WriteString(sDim.Render("               comma separated") + "\n")
			}
		}
	}
	if f.err != "" {
		b.WriteString("\n" + sErr.Render(app.Clean(f.err)) + "\n")
	}
	b.WriteString("\n" + sDim.Render("tab/enter next  shift+tab back  ctrl+s review changes  esc cancel"))
	return b.String()
}

func (m *Model) renderConfirm() string {
	c := m.conf
	var b strings.Builder
	b.WriteString(sTitle.Render(app.Clean(c.title)) + "\n\n")
	if c.change != nil {
		lines := strings.Split(strings.TrimRight(app.Clean(c.change.Diff), "\n"), "\n")
		rows := max(5, m.height-10)
		c.scroll = min(c.scroll, max(0, len(lines)-rows))
		for _, l := range lines[c.scroll:min(len(lines), c.scroll+rows)] {
			switch {
			case strings.HasPrefix(l, "+++") || strings.HasPrefix(l, "---") || strings.HasPrefix(l, "@@"):
				l = sDim.Render(l)
			case strings.HasPrefix(l, "+"):
				l = sAdd.Render(l)
			case strings.HasPrefix(l, "-"):
				l = sDel.Render(l)
			}
			b.WriteString(l + "\n")
		}
		for _, d := range c.change.NewDangers {
			b.WriteString(sCrit.Render(fmt.Sprintf("DANGER: %s line %d: %s", app.Clean(d.Host), d.Line, app.Clean(d.Message))) + "\n")
		}
	}
	for _, r := range c.risks {
		b.WriteString(sCrit.Render("will run: "+app.Clean(r)) + "\n")
	}
	b.WriteString("\n")
	if c.needYes {
		b.WriteString(c.typed.View() + "\n" + sDim.Render("enter confirm  esc cancel"))
	} else {
		b.WriteString(sDim.Render("y/enter apply  n/esc cancel  up/down scroll"))
	}
	return lipgloss.NewStyle().Render(b.String())
}

func (m *Model) renderBackups() string {
	var b strings.Builder
	b.WriteString(sTitle.Render("Backups") + "\n\n")
	if len(m.backups) == 0 {
		b.WriteString(sDim.Render("no backups yet") + "\n")
	}
	for i, bk := range m.backups {
		line := fmt.Sprintf("%s  %s  %d bytes", bk.Time.Local().Format("2006-01-02 15:04:05"), bk.Name, bk.Size)
		if i == m.bcur {
			line = sSel.Render(line)
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("\n" + sDim.Render("enter review and restore  esc back"))
	return b.String()
}

func (m *Model) renderImport() string {
	var b strings.Builder
	b.WriteString(sTitle.Render("Import from known_hosts") + "\n\n")
	if len(m.imports) == 0 {
		b.WriteString(sDim.Render("nothing new to import") + "\n")
	}
	rows := max(3, m.height-8)
	start := 0
	if m.icur >= rows {
		start = m.icur - rows + 1
	}
	for i := start; i < len(m.imports) && i < start+rows; i++ {
		mark := "[ ]"
		if m.isel[i] {
			mark = "[x]"
		}
		line := mark + " " + app.Clean(m.imports[i].Alias())
		if i == m.icur {
			line = sSel.Render(line)
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("\n" + sDim.Render("space select  A all/none  enter review  esc back  (imported hosts are added disabled)"))
	return b.String()
}

const help = `sshcm keys

  up/down, j/k   move            space    enable or disable
  /              search          e        enable host
  T              cycle tag       d        disable host
  s              name/file order enter    edit host
  esc            clear filters   a        add host
  r              reload file     y        duplicate host
                                 del      delete host
                                 u        undo last change
  c              connect here    b        backups
  o              open Terminal   i        import from known_hosts
  t              test login      D        doctor (permissions, risks)
  q              quit            ?        this help

Every change shows a diff first. Changes that add commands or weaken
security need you to type "yes". Every save keeps a backup.

esc back`

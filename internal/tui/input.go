package tui

import (
	"strings"
	"unicode"

	tea "charm.land/bubbletea/v2"
)

// input is a minimal single-line text field. It replaces bubbles/textinput
// to avoid its clipboard dependency, which shells out to pbpaste.
type input struct {
	Prompt    string
	CharLimit int
	value     []rune
	pos       int
	focused   bool
}

func newInput() input { return input{CharLimit: 1024} }

func (i *input) SetValue(s string) {
	i.value = []rune(s)
	i.pos = len(i.value)
}

func (i input) Value() string   { return string(i.value) }
func (i *input) Focus() tea.Cmd { i.focused = true; return nil }
func (i *input) Blur()          { i.focused = false }
func (i *input) CursorEnd()     { i.pos = len(i.value) }
func (i *input) SetWidth(int)   {}
func (i input) Focused() bool   { return i.focused }

func (i *input) insert(s string) {
	var rs []rune
	for _, r := range s {
		// Pasted newlines, tabs and other control characters are dropped,
		// so they can never reach the config.
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			continue
		}
		rs = append(rs, r)
	}
	if room := i.CharLimit - len(i.value); i.CharLimit > 0 && len(rs) > room {
		rs = rs[:max(0, room)]
	}
	nv := make([]rune, 0, len(i.value)+len(rs))
	nv = append(nv, i.value[:i.pos]...)
	nv = append(nv, rs...)
	nv = append(nv, i.value[i.pos:]...)
	i.value = nv
	i.pos += len(rs)
}

func (i input) Update(msg tea.Msg) (input, tea.Cmd) {
	if !i.focused {
		return i, nil
	}
	switch msg := msg.(type) {
	case tea.PasteMsg:
		i.insert(msg.Content)
	case tea.KeyPressMsg:
		switch msg.String() {
		case "backspace", "ctrl+h":
			if i.pos > 0 {
				i.value = append(i.value[:i.pos-1], i.value[i.pos:]...)
				i.pos--
			}
		case "delete", "ctrl+d":
			if i.pos < len(i.value) {
				i.value = append(i.value[:i.pos], i.value[i.pos+1:]...)
			}
		case "left", "ctrl+b":
			i.pos = max(0, i.pos-1)
		case "right", "ctrl+f":
			i.pos = min(len(i.value), i.pos+1)
		case "home", "ctrl+a":
			i.pos = 0
		case "end", "ctrl+e":
			i.pos = len(i.value)
		case "ctrl+u":
			i.value = append([]rune{}, i.value[i.pos:]...)
			i.pos = 0
		case "ctrl+w":
			j := i.pos
			for j > 0 && i.value[j-1] == ' ' {
				j--
			}
			for j > 0 && i.value[j-1] != ' ' {
				j--
			}
			i.value = append(i.value[:j], i.value[i.pos:]...)
			i.pos = j
		default:
			if msg.Text != "" && msg.Mod&^tea.ModShift == 0 {
				i.insert(msg.Text)
			}
		}
	}
	return i, nil
}

func (i input) View() string {
	if !i.focused {
		return i.Prompt + string(i.value)
	}
	var b strings.Builder
	b.WriteString(i.Prompt)
	b.WriteString(string(i.value[:i.pos]))
	cur := " "
	if i.pos < len(i.value) {
		cur = string(i.value[i.pos])
	}
	b.WriteString(sSel.Render(cur))
	if i.pos < len(i.value) {
		b.WriteString(string(i.value[i.pos+1:]))
	}
	return b.String()
}

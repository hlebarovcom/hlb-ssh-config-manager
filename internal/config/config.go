// Package config parses and edits OpenSSH client config files losslessly.
//
// Unchanged lines are always written back byte for byte. Edits only touch
// the lines of the block they target.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Marker prefixes every line of a disabled block.
const Marker = "#[sshcm:off]"

const (
	metaTags = "@tags:"
	metaDesc = "@desc:"
)

const ws = " \t\r"

type lineKind int

const (
	kBlank lineKind = iota
	kComment
	kDirective
)

type line struct {
	raw    string // as in the file, without terminator
	eol    string // "\n", "\r\n" or "" for a last line without newline
	marked bool   // starts with Marker
	text   string // logical text, marker stripped
	kind   lineKind
	keyRaw string
	key    string // lowercased keyword
	value  string // raw value text
}

type block struct {
	leadStart int // first lead comment line, or hostLine
	hostLine  int
	bodyEnd   int // inclusive
	disabled  bool
	kind      string // "host" or "match"
	patterns  []string
	tags      []string
	desc      string
	anomaly   string
}

// File is a parsed ssh config.
type File struct {
	lines  []line
	blocks []block
	eol    string
	indent string
}

// Option is a directive inside a block or the global preamble.
type Option struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Line  int    `json:"line"`
}

// Host is a read-only view of a Host or Match block.
type Host struct {
	ID       int      `json:"id"`
	Kind     string   `json:"kind"`
	Patterns []string `json:"patterns"`
	Enabled  bool     `json:"enabled"`
	Options  []Option `json:"options"`
	Tags     []string `json:"tags"`
	Desc     string   `json:"desc,omitempty"`
	Line     int      `json:"line"`
	Anomaly  string   `json:"anomaly,omitempty"`
}

// Name returns the first pattern, which is how a host is usually addressed.
func (h Host) Name() string {
	if len(h.Patterns) == 0 {
		return ""
	}
	return h.Patterns[0]
}

// Get returns the first value of key (case-insensitive), or "".
func (h Host) Get(key string) string {
	for _, o := range h.Options {
		if strings.EqualFold(o.Key, key) {
			return o.Value
		}
	}
	return ""
}

// Values returns all values of key.
func (h Host) Values(key string) []string {
	var out []string
	for _, o := range h.Options {
		if strings.EqualFold(o.Key, key) {
			out = append(out, o.Value)
		}
	}
	return out
}

// ReadOnly reports whether the tool refuses to modify this block.
func (h Host) ReadOnly() bool { return h.Kind != "host" || h.Anomaly != "" }

// IsWildcard reports whether every pattern is a wildcard or negation.
func (h Host) IsWildcard() bool {
	for _, p := range h.Patterns {
		if !strings.ContainsAny(p, "*?!") {
			return false
		}
	}
	return true
}

// ErrNotFound is returned when no block matches a lookup.
var ErrNotFound = errors.New("host not found")

// Parse parses data. It never fails on content ssh would accept, but it
// refuses NUL bytes.
func Parse(data []byte) (*File, error) {
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("config contains NUL bytes")
	}
	f := &File{}
	s := string(data)
	for len(s) > 0 {
		i := strings.IndexByte(s, '\n')
		var raw, eol string
		if i < 0 {
			raw, s = s, ""
		} else {
			raw, s = s[:i], s[i+1:]
			eol = "\n"
			if strings.HasSuffix(raw, "\r") {
				raw = raw[:len(raw)-1]
				eol = "\r\n"
			}
		}
		f.lines = append(f.lines, classify(raw, eol))
	}
	f.eol = "\n"
	for _, l := range f.lines {
		if l.eol != "" {
			f.eol = l.eol
			break
		}
	}
	f.index()
	return f, nil
}

func classify(raw, eol string) line {
	l := line{raw: raw, eol: eol, text: raw}
	if strings.HasPrefix(raw, Marker) {
		l.marked = true
		l.text = strings.TrimPrefix(raw[len(Marker):], " ")
	}
	// ssh treats \r as whitespace too.
	t := strings.TrimLeft(l.text, ws)
	switch {
	case t == "":
		l.kind = kBlank
	case strings.HasPrefix(t, "#"):
		l.kind = kComment
	default:
		l.kind = kDirective
		end := strings.IndexAny(t, ws+"=")
		if end < 0 {
			l.keyRaw = t
		} else {
			l.keyRaw = t[:end]
			rest := strings.TrimLeft(t[end:], ws)
			if strings.HasPrefix(rest, "=") {
				rest = strings.TrimLeft(rest[1:], ws)
			}
			l.value = strings.TrimRight(rest, ws)
		}
		l.key = strings.ToLower(l.keyRaw)
	}
	return l
}

func (f *File) index() {
	f.blocks = nil
	var starts []int
	for i, l := range f.lines {
		if l.kind == kDirective && (l.key == "host" || l.key == "match") {
			starts = append(starts, i)
		}
	}
	for n, h := range starts {
		lower := 0
		if n > 0 {
			lower = starts[n-1] + 1
		}
		lead := h
		for lead-1 >= lower && f.lines[lead-1].kind == kComment && !f.lines[lead-1].marked {
			lead--
		}
		b := block{leadStart: lead, hostLine: h, disabled: f.lines[h].marked, kind: f.lines[h].key}
		if b.kind == "host" {
			b.patterns = splitArgs(f.lines[h].value)
			if len(b.patterns) == 0 {
				b.anomaly = fmt.Sprintf("line %d has no host pattern", h+1)
			}
		} else {
			b.patterns = []string{f.lines[h].value}
		}
		for i := lead; i < h; i++ {
			c := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(f.lines[i].text), "#"))
			switch {
			case strings.HasPrefix(c, metaTags):
				for _, t := range strings.Split(c[len(metaTags):], ",") {
					if t = strings.TrimSpace(t); t != "" {
						b.tags = append(b.tags, t)
					}
				}
			case strings.HasPrefix(c, metaDesc):
				b.desc = strings.TrimSpace(c[len(metaDesc):])
			}
		}
		f.blocks = append(f.blocks, b)
	}
	// Body ends need the next block's lead start, so compute them afterwards.
	for n := range f.blocks {
		b := &f.blocks[n]
		limit := len(f.lines)
		if n+1 < len(f.blocks) {
			limit = f.blocks[n+1].leadStart
		}
		b.bodyEnd = b.hostLine
		for i := b.hostLine + 1; i < limit; i++ {
			l := f.lines[i]
			if b.disabled {
				if l.marked && strings.HasPrefix(l.text, Marker) {
					b.anomaly = fmt.Sprintf("line %d carries the disabled marker twice", i+1)
				}
				if l.marked {
					b.bodyEnd = i
				} else if l.kind == kDirective {
					b.anomaly = fmt.Sprintf("line %d is active inside a disabled block", i+1)
				}
			} else {
				if l.marked {
					b.anomaly = fmt.Sprintf("line %d is disabled inside an active block", i+1)
					b.bodyEnd = i
				} else if l.kind == kDirective {
					b.bodyEnd = i
				}
			}
		}
	}
	f.indent = detectIndent(f.lines)
}

func detectIndent(lines []line) string {
	counts := map[string]int{}
	for _, l := range lines {
		if l.kind != kDirective || l.key == "host" || l.key == "match" {
			continue
		}
		ws := l.text[:len(l.text)-len(strings.TrimLeft(l.text, " \t"))]
		if ws != "" {
			counts[ws]++
		}
	}
	best, bestN := "    ", 0
	for ws, n := range counts {
		if n > bestN || (n == bestN && ws < best) {
			best, bestN = ws, n
		}
	}
	return best
}

// splitArgs splits on whitespace, honouring double quotes like ssh does.
func splitArgs(s string) []string {
	var out []string
	var cur strings.Builder
	inQ, has := false, false
	for _, r := range s {
		switch {
		case r == '"':
			inQ = !inQ
			has = true
		case !inQ && (r == ' ' || r == '\t' || r == '\r'):
			if has {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
			has = true
		}
	}
	if has {
		out = append(out, cur.String())
	}
	return out
}

func unquote(v string) string {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' && !strings.Contains(v[1:len(v)-1], `"`) {
		return v[1 : len(v)-1]
	}
	return v
}

// Bytes renders the file.
func (f *File) Bytes() []byte {
	var b bytes.Buffer
	for _, l := range f.lines {
		b.WriteString(l.raw)
		b.WriteString(l.eol)
	}
	return b.Bytes()
}

// Hosts returns all blocks in file order.
func (f *File) Hosts() []Host {
	out := make([]Host, len(f.blocks))
	for i := range f.blocks {
		out[i] = f.host(i)
	}
	return out
}

// Host returns the block with the given id.
func (f *File) Host(id int) (Host, error) {
	if id < 0 || id >= len(f.blocks) {
		return Host{}, ErrNotFound
	}
	return f.host(id), nil
}

func (f *File) host(id int) Host {
	b := f.blocks[id]
	h := Host{
		ID: id, Kind: b.kind, Patterns: b.patterns, Enabled: !b.disabled,
		Tags: b.tags, Desc: b.desc, Line: b.hostLine + 1, Anomaly: b.anomaly,
	}
	if h.Tags == nil {
		h.Tags = []string{}
	}
	if h.Patterns == nil {
		h.Patterns = []string{}
	}
	h.Options = []Option{}
	for i := b.hostLine + 1; i <= b.bodyEnd; i++ {
		l := f.lines[i]
		if l.kind == kDirective && l.marked == b.disabled {
			h.Options = append(h.Options, Option{Key: l.keyRaw, Value: unquote(l.value), Line: i + 1})
		}
	}
	return h
}

// Global returns directives that appear before the first block.
func (f *File) Global() []Option {
	end := len(f.lines)
	if len(f.blocks) > 0 {
		end = f.blocks[0].leadStart
	}
	var out []Option
	for i := 0; i < end; i++ {
		l := f.lines[i]
		if l.kind == kDirective && !l.marked {
			out = append(out, Option{Key: l.keyRaw, Value: unquote(l.value), Line: i + 1})
		}
	}
	return out
}

// HasMatchExec reports whether an active Match block uses exec, which
// ssh -G would run.
func (f *File) HasMatchExec() bool {
	for _, b := range f.blocks {
		if b.kind == "match" && !b.disabled {
			for _, a := range splitArgs(f.lines[b.hostLine].value) {
				if strings.EqualFold(a, "exec") || strings.HasPrefix(strings.ToLower(a), "exec=") {
					return true
				}
			}
		}
	}
	return false
}

// Lookup resolves a name to a block id. "#N" selects by 1-based position;
// otherwise the name must equal one pattern of exactly one Host block.
func (f *File) Lookup(name string) (int, error) {
	if strings.HasPrefix(name, "#") {
		n, err := strconv.Atoi(name[1:])
		if err != nil || n < 1 || n > len(f.blocks) {
			return -1, fmt.Errorf("%w: %s", ErrNotFound, name)
		}
		return n - 1, nil
	}
	var found []int
	for i, b := range f.blocks {
		if b.kind != "host" {
			continue
		}
		for _, p := range b.patterns {
			if strings.EqualFold(p, name) {
				found = append(found, i)
				break
			}
		}
	}
	switch len(found) {
	case 0:
		return -1, fmt.Errorf("%w: %s", ErrNotFound, name)
	case 1:
		return found[0], nil
	}
	ids := make([]string, len(found))
	for i, id := range found {
		ids[i] = "#" + strconv.Itoa(id+1)
	}
	return -1, fmt.Errorf("%q matches several blocks (%s); use #N", name, strings.Join(ids, ", "))
}

package config

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// KV is a directive to write. Value is written verbatim after the key, so
// callers must pass values already validated and quoted.
type KV struct {
	Key   string
	Value string
}

// NewHost describes a block to add.
type NewHost struct {
	Patterns []string
	Options  []KV
	Tags     []string
	Desc     string
	Disabled bool
}

// ErrReadOnly is returned for blocks the tool will not modify.
var ErrReadOnly = errors.New("block is read-only")

// safe is a last line of defence against line injection. The validate
// package applies the real rules.
func safe(s string) error {
	for _, r := range s {
		if r == '\t' {
			continue
		}
		if r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' || r == '\u0085' || unicode.Is(unicode.Bidi_Control, r) {
			return fmt.Errorf("value contains a control character (%U)", r)
		}
	}
	return nil
}

func (f *File) mk(text string, marked bool) line {
	raw := text
	if marked {
		raw = Marker
		if text != "" {
			raw += " " + text
		}
	}
	return classify(raw, f.eol)
}

func (f *File) writable(id int) (*block, error) {
	if id < 0 || id >= len(f.blocks) {
		return nil, ErrNotFound
	}
	b := &f.blocks[id]
	if b.kind != "host" {
		return nil, fmt.Errorf("%w: Match blocks are not editable", ErrReadOnly)
	}
	if b.anomaly != "" {
		return nil, fmt.Errorf("%w: %s; fix it by hand first", ErrReadOnly, b.anomaly)
	}
	return b, nil
}

func (f *File) splice(at, del int, ins ...line) {
	out := make([]line, 0, len(f.lines)-del+len(ins))
	out = append(out, f.lines[:at]...)
	out = append(out, ins...)
	out = append(out, f.lines[at+del:]...)
	f.lines = out
}

func (f *File) reindex() {
	// Re-render and re-parse so the in-memory model always equals what a
	// fresh read of the written file would produce.
	nf, err := Parse(f.Bytes())
	if err != nil {
		panic(err) // content was validated by safe(); NUL cannot appear
	}
	*f = *nf
}

func indentOf(s string) string { return s[:len(s)-len(strings.TrimLeft(s, " \t"))] }

// SetEnabled marks or unmarks every body line of a block.
func (f *File) SetEnabled(id int, on bool) error {
	b, err := f.writable(id)
	if err != nil {
		return err
	}
	if b.disabled == !on {
		return nil
	}
	for i := b.hostLine; i <= b.bodyEnd; i++ {
		eol := f.lines[i].eol
		f.lines[i] = f.mk(f.lines[i].text, !on)
		f.lines[i].eol = eol
	}
	f.reindex()
	return nil
}

// Remove deletes a block with its lead comments.
func (f *File) Remove(id int) error {
	b, err := f.writable(id)
	if err != nil {
		return err
	}
	at := b.leadStart
	f.splice(at, b.bodyEnd-b.leadStart+1)
	// Avoid leaving a double blank line or a leading blank line behind.
	if at < len(f.lines) && f.lines[at].kind == kBlank && !f.lines[at].marked &&
		(at == 0 || (f.lines[at-1].kind == kBlank && !f.lines[at-1].marked)) {
		f.splice(at, 1)
	}
	f.reindex()
	return nil
}

func (f *File) blockLines(nh NewHost) ([]line, error) {
	if len(nh.Patterns) == 0 {
		return nil, errors.New("no host alias given")
	}
	var out []line
	for _, s := range append(append([]string{nh.Desc}, nh.Tags...), nh.Patterns...) {
		if err := safe(s); err != nil {
			return nil, err
		}
	}
	if len(nh.Tags) > 0 {
		out = append(out, f.mk("# "+metaTags+" "+strings.Join(nh.Tags, ", "), false))
	}
	if nh.Desc != "" {
		out = append(out, f.mk("# "+metaDesc+" "+nh.Desc, false))
	}
	out = append(out, f.mk("Host "+strings.Join(nh.Patterns, " "), nh.Disabled))
	for _, kv := range nh.Options {
		if err := checkKV(kv); err != nil {
			return nil, err
		}
		out = append(out, f.mk(f.indent+kv.Key+" "+kv.Value, nh.Disabled))
	}
	return out, nil
}

func checkKV(kv KV) error {
	if kv.Key == "" || strings.ContainsAny(kv.Key, " \t=#\"") {
		return fmt.Errorf("invalid option name %q", kv.Key)
	}
	if k := strings.ToLower(kv.Key); k == "host" || k == "match" {
		return fmt.Errorf("%s cannot be set as an option", kv.Key)
	}
	if err := safe(kv.Key); err != nil {
		return err
	}
	return safe(kv.Value)
}

func (f *File) blank() line { return classify("", f.eol) }

func (f *File) ensureTrailingEOL() {
	if n := len(f.lines); n > 0 && f.lines[n-1].eol == "" {
		f.lines[n-1].eol = f.eol
	}
}

// insertBlock places lines at position at, keeping one blank line on each
// side. It returns the index where nl starts.
func (f *File) insertBlock(at int, nl []line) int {
	f.ensureTrailingEOL()
	var ins []line
	if at > 0 && f.lines[at-1].kind != kBlank {
		ins = append(ins, f.blank())
	}
	start := at + len(ins)
	ins = append(ins, nl...)
	if at < len(f.lines) && f.lines[at].kind != kBlank {
		ins = append(ins, f.blank())
	}
	f.splice(at, 0, ins...)
	return start
}

// Add inserts a new block above the first active "Host *" block, or at the
// end, so catch-all defaults do not override it. It returns the new id.
func (f *File) Add(nh NewHost) (int, error) {
	nl, err := f.blockLines(nh)
	if err != nil {
		return -1, err
	}
	at := len(f.lines)
	for _, b := range f.blocks {
		if b.kind == "host" && !b.disabled && len(b.patterns) == 1 && b.patterns[0] == "*" {
			at = b.leadStart
			break
		}
	}
	start := f.insertBlock(at, nl)
	f.reindex()
	return f.blockAt(start + hostOffset(nl)), nil
}

func hostOffset(nl []line) int {
	for i, l := range nl {
		if l.kind == kDirective && l.key == "host" {
			return i
		}
	}
	return 0
}

func (f *File) blockAt(hostLine int) int {
	for i, b := range f.blocks {
		if b.hostLine == hostLine {
			return i
		}
	}
	return -1
}

// Duplicate copies a block under new patterns, directly after the original.
func (f *File) Duplicate(id int, patterns []string) (int, error) {
	b, err := f.writable(id)
	if err != nil {
		return -1, err
	}
	for _, p := range patterns {
		if err := safe(p); err != nil {
			return -1, err
		}
	}
	var nl []line
	for i := b.leadStart; i <= b.bodyEnd; i++ {
		l := f.lines[i]
		if i == b.hostLine {
			l = f.mk(indentOf(l.text)+l.keyRaw+" "+strings.Join(patterns, " "), l.marked)
		}
		l.eol = f.eol
		nl = append(nl, l)
	}
	off := b.hostLine - b.leadStart
	start := f.insertBlock(b.bodyEnd+1, nl)
	f.reindex()
	return f.blockAt(start + off), nil
}

// SetPatterns rewrites the Host line.
func (f *File) SetPatterns(id int, patterns []string) error {
	b, err := f.writable(id)
	if err != nil {
		return err
	}
	if len(patterns) == 0 {
		return errors.New("no host alias given")
	}
	for _, p := range patterns {
		if err := safe(p); err != nil {
			return err
		}
	}
	l := f.lines[b.hostLine]
	f.lines[b.hostLine] = f.mk(indentOf(l.text)+l.keyRaw+" "+strings.Join(patterns, " "), b.disabled)
	f.reindex()
	return nil
}

// SetOption replaces every occurrence of key with values, in place of the
// first occurrence. An empty values list removes the option.
func (f *File) SetOption(id int, key string, values []string) error {
	b, err := f.writable(id)
	if err != nil {
		return err
	}
	for _, v := range values {
		if err := checkKV(KV{key, v}); err != nil {
			return err
		}
	}
	lk := strings.ToLower(key)
	var hits []int
	indent := ""
	for i := b.hostLine + 1; i <= b.bodyEnd; i++ {
		l := f.lines[i]
		if l.kind == kDirective {
			if indent == "" {
				indent = indentOf(l.text)
			}
			if l.key == lk {
				hits = append(hits, i)
			}
		}
	}
	if indent == "" {
		indent = f.indent
	}
	at := b.bodyEnd + 1
	if len(hits) > 0 {
		at = hits[0]
		indent = indentOf(f.lines[at].text)
	}
	for n := len(hits) - 1; n >= 0; n-- {
		f.splice(hits[n], 1)
	}
	nl := make([]line, len(values))
	for n, v := range values {
		nl[n] = f.mk(indent+key+" "+v, b.disabled)
	}
	if at >= len(f.lines) {
		f.ensureTrailingEOL()
	}
	f.splice(at, 0, nl...)
	f.reindex()
	return nil
}

// SetMeta replaces the @tags and @desc lead comments.
func (f *File) SetMeta(id int, tags []string, desc string) error {
	b, err := f.writable(id)
	if err != nil {
		return err
	}
	for _, s := range append([]string{desc}, tags...) {
		if err := safe(s); err != nil {
			return err
		}
		if strings.Contains(s, ",") && s != desc {
			return fmt.Errorf("tag %q contains a comma", s)
		}
	}
	host := b.hostLine
	for i := host - 1; i >= b.leadStart; i-- {
		c := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(f.lines[i].text), "#"))
		if strings.HasPrefix(c, metaTags) || strings.HasPrefix(c, metaDesc) {
			f.splice(i, 1)
			host--
		}
	}
	var nl []line
	if len(tags) > 0 {
		nl = append(nl, f.mk("# "+metaTags+" "+strings.Join(tags, ", "), false))
	}
	if desc != "" {
		nl = append(nl, f.mk("# "+metaDesc+" "+desc, false))
	}
	f.splice(host, 0, nl...)
	f.reindex()
	return nil
}

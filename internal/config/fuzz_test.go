package config

import (
	"reflect"
	"strings"
	"testing"
)

func FuzzRoundTrip(f *testing.F) {
	f.Add(sample)
	f.Add("Host a\r\n#[sshcm:off] User b\n\tx=y")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := Parse([]byte(s))
		if err != nil {
			return
		}
		if string(p.Bytes()) != s {
			t.Fatalf("round trip mismatch for %q", s)
		}
		for id, h := range p.Hosts() {
			if h.ReadOnly() {
				continue
			}
			c, _ := Parse([]byte(s))
			if err := c.SetEnabled(id, !h.Enabled); err != nil {
				t.Fatal(err)
			}
			if err := c.SetEnabled(id, h.Enabled); err != nil {
				t.Fatal(err)
			}
			if string(c.Bytes()) != s && !reflect.DeepEqual(c.Hosts(), p.Hosts()) {
				// A hand-typed marker without a space is normalised; the
				// model must still be identical.
				t.Fatalf("toggle twice changed %q to %q", s, c.Bytes())
			}
		}
	})
}

// FuzzNoInjection checks that no value can create an extra directive or block.
func FuzzNoInjection(f *testing.F) {
	f.Add("value", "Host x\n")
	f.Add("a\nProxyCommand x", "")
	f.Fuzz(func(t *testing.T, v, base string) {
		p, err := Parse([]byte(base))
		if err != nil {
			return
		}
		before := len(p.Hosts())
		id, err := p.Add(NewHost{Patterns: []string{"fz"}, Options: []KV{{"User", v}}, Desc: v, Tags: []string{"t"}})
		if err != nil {
			return
		}
		if len(p.Hosts()) != before+1 {
			t.Fatalf("block count changed unexpectedly for %q", v)
		}
		h, _ := p.Host(id)
		if len(h.Options) != 1 || !strings.EqualFold(h.Options[0].Key, "User") {
			t.Fatalf("value %q injected options: %+v", v, h.Options)
		}
	})
}

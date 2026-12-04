package validate

import (
	"strings"

	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/config"
)

// Finding is one risky directive.
type Finding struct {
	Level   string `json:"level"`
	Host    string `json:"host"`
	Line    int    `json:"line"`
	Key     string `json:"key"`
	Value   string `json:"value"`
	Message string `json:"message"`
	Active  bool   `json:"active"`
}

// Assess rates one directive. wildcard is true when the block applies to
// many hosts.
func Assess(key, value string, wildcard bool) (level, msg string) {
	k := strings.ToLower(key)
	v := strings.ToLower(strings.TrimSpace(value))
	switch k {
	case "proxycommand", "localcommand", "remotecommand", "knownhostscommand":
		if v != "none" {
			return Critical, "runs a command: " + value
		}
	case "pkcs11provider", "securitykeyprovider":
		if v != "none" && v != "internal" {
			return Critical, "loads a shared library: " + value
		}
	case "permitlocalcommand":
		if v == "yes" {
			return Critical, "allows LocalCommand and ~C escapes to run commands"
		}
	case "include":
		return Warning, "loads other files that sshcm does not manage"
	case "forwardagent":
		if v != "no" {
			if wildcard {
				return Critical, "forwards your SSH agent to every matching host"
			}
			return Warning, "forwards your SSH agent; anyone with root on the server can use your keys"
		}
	case "stricthostkeychecking":
		if v == "no" || v == "off" {
			return Warning, "disables host key checking (man-in-the-middle risk)"
		}
	case "userknownhostsfile", "globalknownhostsfile":
		if v == "/dev/null" {
			return Warning, "discards known host keys (man-in-the-middle risk)"
		}
	case "forwardx11trusted":
		if v == "yes" {
			return Warning, "gives the server full access to your X display"
		}
	case "forwardx11":
		if v == "yes" {
			return Warning, "forwards your X display"
		}
	case "controlpath":
		if strings.HasPrefix(v, "/tmp/") || strings.HasPrefix(v, "/private/tmp/") {
			return Warning, "control socket in a shared directory"
		}
	}
	return None, ""
}

// AuditHost rates every directive of one block.
func AuditHost(h config.Host) []Finding {
	var out []Finding
	name := h.Name()
	if h.Kind == "match" {
		if lv, msg := assessMatch(h.Patterns[0]); lv != None {
			out = append(out, Finding{Level: lv, Host: "Match " + name, Line: h.Line, Key: "Match", Value: name, Message: msg, Active: h.Enabled})
		}
		name = "Match " + name
	}
	for _, o := range h.Options {
		if lv, msg := Assess(o.Key, o.Value, h.IsWildcard()); lv != None {
			out = append(out, Finding{Level: lv, Host: name, Line: o.Line, Key: o.Key, Value: o.Value, Message: msg, Active: h.Enabled})
		}
	}
	if h.Anomaly != "" {
		out = append(out, Finding{Level: Warning, Host: name, Line: h.Line, Message: h.Anomaly + "; sshcm will not edit this block", Active: h.Enabled})
	}
	return out
}

func assessMatch(criteria string) (string, string) {
	for _, f := range strings.Fields(strings.ToLower(criteria)) {
		if f == "exec" || strings.HasPrefix(f, "exec=") {
			return Critical, "Match exec runs a command whenever ssh reads the config"
		}
	}
	return None, ""
}

// Audit rates the whole file.
func Audit(f *config.File) []Finding {
	var out []Finding
	for _, o := range f.Global() {
		if lv, msg := Assess(o.Key, o.Value, true); lv != None {
			out = append(out, Finding{Level: lv, Host: "(global)", Line: o.Line, Key: o.Key, Value: o.Value, Message: msg, Active: true})
		}
	}
	for _, h := range f.Hosts() {
		out = append(out, AuditHost(h)...)
	}
	return out
}

// Worst returns the highest level among findings.
func Worst(fs []Finding) string {
	w := None
	for _, f := range fs {
		if f.Level == Critical {
			return Critical
		}
		if f.Level == Warning {
			w = Warning
		}
	}
	return w
}

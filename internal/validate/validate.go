// Package validate holds the rules for every value the tool writes, and the
// audit rules that flag risky directives in a config.
package validate

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxValueLen = 1024

var (
	reAlias    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	reLabel    = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$`)
	reUser     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@-]{0,63}$`)
	reTag      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
	reAuthList = regexp.MustCompile(`^[a-z0-9-]+(,[a-z0-9-]+)*$`)
	reBind     = regexp.MustCompile(`^(\[[0-9A-Fa-f:.]+\]:|[A-Za-z0-9._*-]+:)?[0-9]{1,5}$`)
)

// Text rejects control characters, invisible line breaks and bidi controls
// that could hide content, plus double quotes which ssh treats specially.
func Text(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("not valid UTF-8")
	}
	if len(s) > maxValueLen {
		return fmt.Errorf("longer than %d bytes", maxValueLen)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\u0085' || r == '\u2028' || r == '\u2029' ||
			unicode.Is(unicode.Bidi_Control, r) || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("contains a control or invisible character (%U)", r)
		}
	}
	return nil
}

func noQuote(s string) error {
	if err := Text(s); err != nil {
		return err
	}
	if strings.Contains(s, `"`) {
		return errors.New("double quotes are not allowed")
	}
	return nil
}

// Alias checks a new Host alias. It must be something you can type after
// "ssh": no wildcards, no leading dash.
func Alias(s string) error {
	if !reAlias.MatchString(s) {
		return fmt.Errorf("invalid alias %q: use letters, digits, '.', '_' or '-', starting with a letter or digit", s)
	}
	return nil
}

// Hostname accepts an IP address or a DNS name.
func Hostname(s string) error {
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return nil
	}
	h := strings.TrimSuffix(s, ".")
	if h == "" || len(h) > 253 {
		return fmt.Errorf("invalid hostname %q", s)
	}
	for _, l := range strings.Split(h, ".") {
		if !reLabel.MatchString(l) {
			return fmt.Errorf("invalid hostname %q", s)
		}
	}
	return nil
}

// User checks a login name.
func User(s string) error {
	if !reUser.MatchString(s) {
		return fmt.Errorf("invalid user %q", s)
	}
	return nil
}

// Port checks a TCP port.
func Port(s string) error {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != s {
		return fmt.Errorf("invalid port %q", s)
	}
	return nil
}

// Tag checks a tag.
func Tag(s string) error {
	if !reTag.MatchString(s) {
		return fmt.Errorf("invalid tag %q: use letters, digits, '.', '_' or '-'", s)
	}
	return nil
}

// Desc checks a description.
func Desc(s string) error {
	if err := Text(s); err != nil {
		return fmt.Errorf("description %w", err)
	}
	if len(s) > 200 {
		return errors.New("description longer than 200 bytes")
	}
	return nil
}

// Path checks a file path option. Paths must be absolute or start with ~/.
func Path(s string) error {
	if err := noQuote(s); err != nil {
		return err
	}
	if !strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "~/") {
		return fmt.Errorf("path %q must be absolute or start with ~/", s)
	}
	return nil
}

// Jump checks a ProxyJump list of [user@]host[:port] or "none".
func Jump(s string) error {
	if s == "none" {
		return nil
	}
	for _, hop := range strings.Split(s, ",") {
		h := strings.TrimPrefix(hop, "ssh://")
		if at := strings.LastIndex(h, "@"); at >= 0 {
			if err := User(h[:at]); err != nil {
				return err
			}
			h = h[at+1:]
		}
		if strings.HasPrefix(h, "[") {
			end := strings.Index(h, "]")
			if end < 0 {
				return fmt.Errorf("invalid jump host %q", hop)
			}
			if rest := h[end+1:]; rest != "" {
				if !strings.HasPrefix(rest, ":") || Port(rest[1:]) != nil {
					return fmt.Errorf("invalid jump host %q", hop)
				}
			}
			h = h[:end+1]
		} else if c := strings.LastIndex(h, ":"); c >= 0 {
			if err := Port(h[c+1:]); err != nil {
				return err
			}
			h = h[:c]
		}
		if Hostname(h) != nil && Alias(h) != nil {
			return fmt.Errorf("invalid jump host %q", hop)
		}
	}
	return nil
}

// Danger levels.
const (
	None     = ""
	Warning  = "warning"
	Critical = "critical"
)

// Spec describes an option the tool may write.
type Spec struct {
	Name  string
	Help  string
	Multi bool
	Raw   bool // written verbatim, never quoted (commands)
	Check func(string) error
	// Level reports the risk of a value.
	Level func(v string) string
}

func enum(vals ...string) func(string) error {
	return func(s string) error {
		for _, v := range vals {
			if strings.EqualFold(s, v) {
				return nil
			}
		}
		return fmt.Errorf("must be one of: %s", strings.Join(vals, ", "))
	}
}

func intRange(lo, hi int) func(string) error {
	return func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < lo || n > hi {
			return fmt.Errorf("must be a number from %d to %d", lo, hi)
		}
		return nil
	}
}

func forward(s string) error {
	parts := strings.Fields(s)
	if len(parts) != 2 || !reBind.MatchString(parts[0]) {
		return errors.New("must look like [bind:]port host:hostport")
	}
	c := strings.LastIndex(parts[1], ":")
	if c < 0 || Port(parts[1][c+1:]) != nil || Hostname(parts[1][:c]) != nil {
		return errors.New("must look like [bind:]port host:hostport")
	}
	return nil
}

func command(s string) error {
	if err := Text(s); err != nil {
		return err
	}
	if strings.TrimSpace(s) == "" {
		return errors.New("empty command")
	}
	return nil
}

func unlessNone(level string) func(string) string {
	return func(v string) string {
		if strings.EqualFold(v, "none") {
			return None
		}
		return level
	}
}

var yesNo = enum("yes", "no")

var specs = map[string]Spec{}

func add(s Spec) { specs[strings.ToLower(s.Name)] = s }

func init() {
	add(Spec{Name: "HostName", Help: "real host name or IP", Check: Hostname})
	add(Spec{Name: "User", Help: "login user", Check: User})
	add(Spec{Name: "Port", Help: "port", Check: Port})
	add(Spec{Name: "IdentityFile", Help: "private key path", Multi: true, Check: Path})
	add(Spec{Name: "IdentitiesOnly", Check: yesNo})
	add(Spec{Name: "ProxyJump", Help: "[user@]host[:port],...", Check: Jump})
	add(Spec{Name: "ForwardAgent", Check: yesNo, Level: func(v string) string {
		if strings.EqualFold(v, "yes") {
			return Warning
		}
		return None
	}})
	add(Spec{Name: "AddKeysToAgent", Check: enum("yes", "no", "ask", "confirm")})
	add(Spec{Name: "UseKeychain", Check: yesNo})
	add(Spec{Name: "ServerAliveInterval", Check: intRange(0, 86400)})
	add(Spec{Name: "ServerAliveCountMax", Check: intRange(0, 1000)})
	add(Spec{Name: "ConnectTimeout", Check: intRange(0, 3600)})
	add(Spec{Name: "Compression", Check: yesNo})
	add(Spec{Name: "LocalForward", Multi: true, Help: "[bind:]port host:hostport", Check: forward})
	add(Spec{Name: "RemoteForward", Multi: true, Help: "[bind:]port host:hostport", Check: forward})
	add(Spec{Name: "DynamicForward", Multi: true, Help: "[bind:]port", Check: func(s string) error {
		if !reBind.MatchString(s) {
			return errors.New("must look like [bind:]port")
		}
		return nil
	}})
	add(Spec{Name: "StrictHostKeyChecking", Check: enum("yes", "no", "ask", "accept-new", "off"), Level: func(v string) string {
		if strings.EqualFold(v, "no") || strings.EqualFold(v, "off") {
			return Warning
		}
		return None
	}})
	add(Spec{Name: "UserKnownHostsFile", Check: Path, Level: func(v string) string {
		if v == "/dev/null" {
			return Warning
		}
		return None
	}})
	add(Spec{Name: "LogLevel", Check: enum("QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3")})
	add(Spec{Name: "PreferredAuthentications", Check: func(s string) error {
		if !reAuthList.MatchString(s) {
			return errors.New("must be a comma separated list of methods")
		}
		return nil
	}})
	add(Spec{Name: "PubkeyAuthentication", Check: yesNo})
	add(Spec{Name: "PasswordAuthentication", Check: yesNo})
	add(Spec{Name: "RequestTTY", Check: enum("yes", "no", "force", "auto")})
	add(Spec{Name: "ControlMaster", Check: enum("yes", "no", "ask", "auto", "autoask")})
	add(Spec{Name: "ControlPath", Check: func(s string) error {
		if s == "none" {
			return nil
		}
		return Path(s)
	}, Level: func(v string) string {
		if strings.HasPrefix(v, "/tmp/") || strings.HasPrefix(v, "/private/tmp/") {
			return Warning
		}
		return None
	}})
	add(Spec{Name: "ControlPersist", Check: func(s string) error {
		if enum("yes", "no")(s) == nil {
			return nil
		}
		if regexp.MustCompile(`^[0-9]+[smhdw]?$`).MatchString(s) {
			return nil
		}
		return errors.New("must be yes, no or a time like 10m")
	}})
	add(Spec{Name: "HostKeyAlias", Check: func(s string) error {
		if Hostname(s) != nil && Alias(s) != nil {
			return fmt.Errorf("invalid alias %q", s)
		}
		return nil
	}})
	add(Spec{Name: "ForwardX11", Check: yesNo, Level: func(v string) string {
		if strings.EqualFold(v, "yes") {
			return Warning
		}
		return None
	}})
	// Options that run commands or load code. Writing them needs explicit
	// confirmation.
	for _, n := range []string{"ProxyCommand", "LocalCommand", "RemoteCommand", "KnownHostsCommand"} {
		add(Spec{Name: n, Raw: true, Check: command, Level: unlessNone(Critical), Help: "runs a command"})
	}
	for _, n := range []string{"PKCS11Provider", "SecurityKeyProvider"} {
		add(Spec{Name: n, Check: func(s string) error {
			if s == "none" || s == "internal" {
				return nil
			}
			return Path(s)
		}, Level: func(v string) string {
			if v == "none" || v == "internal" {
				return None
			}
			return Critical
		}, Help: "loads a shared library"})
	}
	add(Spec{Name: "PermitLocalCommand", Check: yesNo, Level: func(v string) string {
		if strings.EqualFold(v, "yes") {
			return Critical
		}
		return None
	}})
}

// Lookup returns the spec for a writable option, case-insensitive.
func Lookup(key string) (Spec, bool) {
	s, ok := specs[strings.ToLower(key)]
	return s, ok
}

// Options lists writable option names, sorted.
func Options() []string {
	out := make([]string, 0, len(specs))
	for _, s := range specs {
		out = append(out, s.Name)
	}
	sort.Strings(out)
	return out
}

// Option validates key=value for writing and returns the canonical key, the
// text to write after it, and the risk level.
func Option(key, value string) (canon, text, level string, err error) {
	s, ok := Lookup(key)
	if !ok {
		return "", "", "", fmt.Errorf("option %q is not supported by sshcm", key)
	}
	if err := Text(value); err != nil {
		return "", "", "", fmt.Errorf("%s: %w", s.Name, err)
	}
	if s.Check != nil {
		if err := s.Check(value); err != nil {
			return "", "", "", fmt.Errorf("%s: %w", s.Name, err)
		}
	}
	text = value
	if !s.Raw && strings.ContainsAny(value, " \t") && !isMultiArg(s.Name) {
		text = `"` + value + `"`
	}
	if s.Level != nil {
		level = s.Level(value)
	}
	return s.Name, text, level, nil
}

func isMultiArg(name string) bool {
	return name == "LocalForward" || name == "RemoteForward"
}

// Package cli implements the sshcm command line.
package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/app"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/config"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/keys"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/sshexec"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/store"
	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/validate"
)

// Exit codes.
const (
	ExitOK        = 0
	ExitErr       = 1
	ExitUsage     = 2
	ExitDangerous = 3
	ExitConflict  = 4
)

// Version is set at build time.
var Version = "dev"

// TUI is set by main to avoid an import cycle.
var TUI func(a *app.App) error

type env struct {
	in       io.Reader
	out, err io.Writer
	json     bool
	config   string
	custom   bool
	yes      bool
	dryRun   bool
	danger   bool
	expect   string
	tty      bool
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

type usageErr struct{ msg string }

// riskErr carries what connecting would run, for the JSON error.
type riskErr struct{ risks []string }

func (r riskErr) Error() string { return app.ErrDangerous.Error() }
func (r riskErr) Unwrap() error { return app.ErrDangerous }

func (u usageErr) Error() string { return u.msg }

func (e *env) globals(fs *flag.FlagSet) {
	fs.StringVar(&e.config, "config", e.config, "config file (default ~/.ssh/config, or $SSHCM_CONFIG)")
	fs.BoolVar(&e.json, "json", e.json, "JSON output")
}

func (e *env) writeFlags(fs *flag.FlagSet) {
	fs.BoolVar(&e.dryRun, "dry-run", false, "show the diff, change nothing")
	fs.BoolVar(&e.danger, "allow-dangerous", false, "allow settings that run commands or weaken security")
	fs.StringVar(&e.expect, "expect-hash", "", "only write if the config still has this hash")
}

// parse handles flags before and after positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usageErr{err.Error()}
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if rest[0] == "--" {
			return append(pos, rest[1:]...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// Run executes the CLI and returns the exit code.
func Run(args []string, in io.Reader, out, errw io.Writer) int {
	e := &env{in: in, out: out, err: errw, config: os.Getenv("SSHCM_CONFIG")}
	if f, ok := in.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			e.tty = true
		}
	}
	// Global flags may come before the command.
	gfs := flag.NewFlagSet("sshcm", flag.ContinueOnError)
	e.globals(gfs)
	gfs.SetOutput(io.Discard)
	if err := gfs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(out, usage)
			return ExitOK
		}
		return e.fail(usageErr{err.Error()})
	}
	args = gfs.Args()
	cmd := "tui"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	} else if !e.tty || e.json {
		fmt.Fprint(out, usage)
		return ExitOK
	}
	err := e.dispatch(cmd, args)
	if err != nil {
		return e.fail(err)
	}
	return ExitOK
}

func (e *env) fail(err error) int {
	code := ExitErr
	var ue usageErr
	switch {
	case errors.As(err, &ue):
		code = ExitUsage
	case errors.Is(err, app.ErrDangerous):
		code = ExitDangerous
	case errors.Is(err, store.ErrConflict):
		code = ExitConflict
	}
	if e.json {
		r := map[string]any{"error": err.Error(), "code": code}
		var re riskErr
		if errors.As(err, &re) {
			r["risks"] = re.risks
		}
		_ = json.NewEncoder(e.out).Encode(r)
	} else {
		fmt.Fprintln(e.err, "sshcm: "+app.Clean(err.Error()))
		if code == ExitUsage {
			fmt.Fprintln(e.err, "run 'sshcm help' for usage")
		}
	}
	return code
}

func (e *env) open() (*app.App, error) {
	p := e.config
	if p == "" {
		var err error
		if p, err = app.DefaultPath(); err != nil {
			return nil, err
		}
	} else {
		if strings.HasPrefix(p, "~/") {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, err
			}
			p = filepath.Join(home, p[2:])
		}
		def, _ := app.DefaultPath()
		abs, _ := filepath.Abs(p)
		e.custom = abs != def
	}
	if err := validate.Text(p); err != nil {
		return nil, fmt.Errorf("config path: %w", err)
	}
	return app.Open(p, e.custom)
}

func (e *env) emit(v any) error {
	enc := json.NewEncoder(e.out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (e *env) dispatch(cmd string, args []string) error {
	switch cmd {
	case "help", "-h", "--help":
		fmt.Fprint(e.out, usage)
		return nil
	case "version", "--version":
		fmt.Fprintln(e.out, "sshcm "+Version)
		return nil
	case "list", "ls":
		return e.list(args)
	case "show":
		return e.show(args)
	case "add":
		return e.add(args)
	case "edit":
		return e.edit(args)
	case "rm", "remove", "delete":
		return e.remove(args)
	case "enable", "disable", "toggle":
		return e.enable(cmd, args)
	case "dup", "duplicate":
		return e.dup(args)
	case "tag":
		return e.tag(args)
	case "doctor":
		return e.doctor(args)
	case "backups":
		return e.backups(args)
	case "undo", "restore":
		return e.undo(args)
	case "keys":
		return e.keys(args)
	case "import":
		return e.importKnown(args)
	case "connect":
		return e.connect(args)
	case "test":
		return e.test(args)
	case "options":
		return e.options(args)
	case "tui":
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		e.globals(fs)
		if _, err := parse(fs, args); err != nil {
			return err
		}
		if TUI == nil {
			return errors.New("TUI not available")
		}
		a, err := e.open()
		if err != nil {
			return err
		}
		return TUI(a)
	}
	return usageErr{fmt.Sprintf("unknown command %q", cmd)}
}

func oneArg(pos []string, what string) (string, error) {
	if len(pos) != 1 {
		return "", usageErr{"expected " + what}
	}
	return pos[0], nil
}

func risk(fs []validate.Finding) string {
	switch validate.Worst(fs) {
	case validate.Critical:
		return "!!"
	case validate.Warning:
		return "!"
	}
	return ""
}

type hostOut struct {
	config.Host
	Findings []validate.Finding `json:"findings"`
	Risk     string             `json:"risk"`
	ReadOnly bool               `json:"read_only"`
}

func describe(h config.Host) hostOut {
	fs := validate.AuditHost(h)
	if fs == nil {
		fs = []validate.Finding{}
	}
	return hostOut{Host: h, Findings: fs, Risk: validate.Worst(fs), ReadOnly: h.ReadOnly()}
}

func (e *env) list(args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	e.globals(fs)
	tag := fs.String("tag", "", "only hosts with this tag")
	q := fs.String("search", "", "only hosts whose name, hostname or description contains this")
	fileOrder := fs.Bool("file-order", false, "list hosts in file order instead of by name")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	a, err := e.open()
	if err != nil {
		return err
	}
	all := a.File.Hosts()
	if !*fileOrder {
		app.SortByName(all)
	}
	var hs []hostOut
	for _, h := range all {
		if *tag != "" && !hasTag(h, *tag) {
			continue
		}
		if *q != "" && !Matches(h, *q) {
			continue
		}
		hs = append(hs, describe(h))
	}
	if e.json {
		if hs == nil {
			hs = []hostOut{}
		}
		return e.emit(map[string]any{"path": a.Store.Path, "hash": a.Snap.Hash, "hosts": hs})
	}
	tw := tabwriter.NewWriter(e.out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "#\tON\tNAME\tHOSTNAME\tUSER\tPORT\tTAGS\tRISK")
	for _, h := range hs {
		on := "on"
		if !h.Enabled {
			on = "off"
		}
		name := strings.Join(h.Patterns, " ")
		if h.Kind == "match" {
			name = "Match " + name
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", h.ID+1, on, app.Clean(name), app.Clean(h.Get("hostname")),
			app.Clean(h.Get("user")), app.Clean(h.Get("port")), app.Clean(strings.Join(h.Tags, ",")), risk(h.Findings))
	}
	return tw.Flush()
}

func hasTag(h config.Host, t string) bool {
	for _, x := range h.Tags {
		if strings.EqualFold(x, t) {
			return true
		}
	}
	return false
}

// Matches is a case-insensitive search over name, hostname, user,
// description and tags.
func Matches(h config.Host, q string) bool {
	q = strings.ToLower(q)
	hay := strings.ToLower(strings.Join(append(append([]string{h.Get("hostname"), h.Get("user"), h.Desc}, h.Patterns...), h.Tags...), " "))
	return strings.Contains(hay, q)
}

func (e *env) show(args []string) error {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	e.globals(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := oneArg(pos, "a host name")
	if err != nil {
		return err
	}
	a, err := e.open()
	if err != nil {
		return err
	}
	id, err := a.File.Lookup(name)
	if err != nil {
		return err
	}
	h, _ := a.File.Host(id)
	d := describe(h)
	if e.json {
		return e.emit(d)
	}
	state := "enabled"
	if !h.Enabled {
		state = "disabled"
	}
	kind := "Host"
	if h.Kind == "match" {
		kind = "Match"
	}
	fmt.Fprintf(e.out, "%s %s  (#%d, line %d, %s)\n", kind, app.Clean(strings.Join(h.Patterns, " ")), h.ID+1, h.Line, state)
	if h.Desc != "" {
		fmt.Fprintf(e.out, "  description: %s\n", app.Clean(h.Desc))
	}
	if len(h.Tags) > 0 {
		fmt.Fprintf(e.out, "  tags: %s\n", app.Clean(strings.Join(h.Tags, ", ")))
	}
	for _, o := range h.Options {
		fmt.Fprintf(e.out, "  %s %s\n", app.Clean(o.Key), app.Clean(o.Value))
	}
	e.printFindings(d.Findings)
	if h.ReadOnly() {
		fmt.Fprintln(e.out, "  (read-only in sshcm)")
	}
	return nil
}

func (e *env) printFindings(fs []validate.Finding) {
	for _, f := range fs {
		state := ""
		if !f.Active {
			state = " (disabled)"
		}
		fmt.Fprintf(e.err, "  %s: %s line %d: %s%s\n", strings.ToUpper(f.Level), app.Clean(f.Host), f.Line, app.Clean(f.Message), state)
	}
}

type hostFlags struct {
	hostname, user, port, proxyjump, tags, desc, rename string
	identity, opts, unset                               multi
	disabled                                            bool
	setTags, setDesc                                    bool
}

func (hf *hostFlags) register(fs *flag.FlagSet, edit bool) {
	fs.StringVar(&hf.hostname, "hostname", "", "HostName")
	fs.StringVar(&hf.user, "user", "", "User")
	fs.StringVar(&hf.port, "port", "", "Port")
	fs.StringVar(&hf.proxyjump, "proxyjump", "", "ProxyJump")
	fs.Var(&hf.identity, "identity", "IdentityFile (repeatable)")
	fs.Var(&hf.opts, "opt", "Key=Value for any supported option (repeatable)")
	fs.StringVar(&hf.tags, "tags", "", "comma separated tags")
	fs.StringVar(&hf.desc, "desc", "", "description")
	if edit {
		fs.StringVar(&hf.rename, "rename", "", "new alias")
		fs.Var(&hf.unset, "unset", "option to remove (repeatable)")
	} else {
		fs.BoolVar(&hf.disabled, "disabled", false, "add the host disabled")
	}
}

func (hf *hostFlags) spec(fs *flag.FlagSet, alias string) (app.HostSpec, error) {
	fs.Visit(func(f *flag.Flag) {
		hf.setTags = hf.setTags || f.Name == "tags"
		hf.setDesc = hf.setDesc || f.Name == "desc"
	})
	spec := app.HostSpec{Alias: alias, Rename: hf.rename, Disabled: hf.disabled, Options: map[string]string{}, Multi: map[string][]string{}}
	set := func(k, v string) {
		if v != "" {
			spec.Options[k] = v
		}
	}
	set("HostName", hf.hostname)
	set("User", hf.user)
	set("Port", hf.port)
	set("ProxyJump", hf.proxyjump)
	if len(hf.identity) > 0 {
		spec.Multi["IdentityFile"] = hf.identity
	}
	for _, o := range hf.opts {
		k, v, ok := strings.Cut(o, "=")
		if !ok || k == "" || v == "" {
			return spec, usageErr{fmt.Sprintf("--opt %q must be Key=Value", o)}
		}
		s, known := validate.Lookup(k)
		if !known {
			return spec, fmt.Errorf("option %q is not supported by sshcm (see 'sshcm options')", k)
		}
		if s.Multi {
			spec.Multi[s.Name] = append(spec.Multi[s.Name], v)
		} else {
			spec.Options[s.Name] = v
		}
	}
	for _, k := range hf.unset {
		s, known := validate.Lookup(k)
		if !known {
			return spec, fmt.Errorf("option %q is not supported by sshcm", k)
		}
		if s.Multi {
			spec.Multi[s.Name] = nil
		} else {
			spec.Options[s.Name] = ""
		}
	}
	if hf.setTags {
		t := splitTags(hf.tags)
		spec.Tags = &t
	}
	if hf.setDesc {
		spec.Desc = &hf.desc
	}
	return spec, nil
}

func splitTags(s string) []string {
	out := []string{}
	for _, t := range strings.Split(s, ",") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// apply previews or commits a change and reports the outcome.
func (e *env) apply(a *app.App, c *app.Change, err error, what string) error {
	if err != nil {
		return err
	}
	if e.expect != "" && e.expect != c.Base {
		return store.ErrConflict
	}
	if c.Diff == "" {
		if e.json {
			return e.emit(map[string]any{"changed": false, "diff": "", "hash": c.Base})
		}
		fmt.Fprintln(e.out, "nothing to change")
		return nil
	}
	if e.dryRun {
		if e.json {
			return e.emit(map[string]any{"dry_run": true, "diff": c.Diff, "base": c.Base, "new_dangers": c.NewDangers})
		}
		fmt.Fprint(e.out, app.Clean(c.Diff))
		e.printFindings(c.NewDangers)
		return nil
	}
	if len(c.NewDangers) > 0 && !e.danger {
		if !e.json {
			fmt.Fprintln(e.err, "This change adds settings that can run commands or weaken security:")
			e.printFindings(c.NewDangers)
		}
		return app.ErrDangerous
	}
	res, err := a.Commit(c, e.danger)
	if err != nil {
		return err
	}
	if e.json {
		return e.emit(map[string]any{"changed": res.Changed, "backup": res.Backup, "hash": res.Hash, "diff": c.Diff, "notes": nonNil(c.Notes)})
	}
	fmt.Fprintln(e.out, what)
	if res.Backup != "" {
		fmt.Fprintf(e.out, "backup: %s\n", res.Backup)
	}
	for _, n := range c.Notes {
		fmt.Fprintln(e.err, "note: "+app.Clean(n))
	}
	return nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (e *env) add(args []string) error {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	e.globals(fs)
	e.writeFlags(fs)
	var hf hostFlags
	hf.register(fs, false)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	alias, err := oneArg(pos, "an alias")
	if err != nil {
		return err
	}
	spec, err := hf.spec(fs, alias)
	if err != nil {
		return err
	}
	a, err := e.open()
	if err != nil {
		return err
	}
	c, err := a.AddPlan(spec)
	return e.apply(a, c, err, "added "+alias)
}

func (e *env) edit(args []string) error {
	fs := flag.NewFlagSet("edit", flag.ContinueOnError)
	e.globals(fs)
	e.writeFlags(fs)
	var hf hostFlags
	hf.register(fs, true)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := oneArg(pos, "a host name")
	if err != nil {
		return err
	}
	spec, err := hf.spec(fs, name)
	if err != nil {
		return err
	}
	a, err := e.open()
	if err != nil {
		return err
	}
	c, err := a.EditPlan(name, spec)
	return e.apply(a, c, err, "updated "+name)
}

func (e *env) confirm(q string) (bool, error) {
	if e.yes {
		return true, nil
	}
	if !e.tty || e.json {
		return false, usageErr{"refusing without --yes in non-interactive mode"}
	}
	fmt.Fprintf(e.err, "%s [y/N] ", q)
	line, _ := bufio.NewReader(e.in).ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(line), "y") || strings.EqualFold(strings.TrimSpace(line), "yes"), nil
}

func (e *env) remove(args []string) error {
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	e.globals(fs)
	e.writeFlags(fs)
	fs.BoolVar(&e.yes, "yes", false, "do not ask")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := oneArg(pos, "a host name")
	if err != nil {
		return err
	}
	a, err := e.open()
	if err != nil {
		return err
	}
	c, err := a.RemovePlan(name)
	if err != nil {
		return err
	}
	if !e.dryRun {
		if !e.json && e.tty && !e.yes {
			fmt.Fprint(e.out, app.Clean(c.Diff))
		}
		ok, err := e.confirm("Delete " + app.Clean(name) + "?")
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("cancelled")
		}
	}
	return e.apply(a, c, nil, "removed "+name)
}

func (e *env) enable(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	e.globals(fs)
	e.writeFlags(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return usageErr{"expected one or more host names"}
	}
	a, err := e.open()
	if err != nil {
		return err
	}
	var on *bool
	switch cmd {
	case "enable":
		t := true
		on = &t
	case "disable":
		f := false
		on = &f
	}
	// Several names are applied as one change.
	c, err := a.Plan(func(f *config.File) error {
		for _, n := range pos {
			id, err := f.Lookup(n)
			if err != nil {
				return err
			}
			h, _ := f.Host(id)
			want := !h.Enabled
			if on != nil {
				want = *on
			}
			if err := f.SetEnabled(id, want); err != nil {
				return err
			}
		}
		return nil
	})
	if c != nil && len(pos) == 1 {
		c.Focus = pos[0]
	}
	return e.apply(a, c, err, cmd+"d "+strings.Join(pos, ", "))
}

func (e *env) dup(args []string) error {
	fs := flag.NewFlagSet("dup", flag.ContinueOnError)
	e.globals(fs)
	e.writeFlags(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return usageErr{"expected: dup NAME NEW_ALIAS"}
	}
	a, err := e.open()
	if err != nil {
		return err
	}
	c, err := a.DuplicatePlan(pos[0], pos[1])
	return e.apply(a, c, err, "duplicated "+pos[0]+" as "+pos[1])
}

func (e *env) tag(args []string) error {
	fs := flag.NewFlagSet("tag", flag.ContinueOnError)
	e.globals(fs)
	e.writeFlags(fs)
	var hf hostFlags
	fs.StringVar(&hf.tags, "tags", "", "comma separated tags")
	fs.StringVar(&hf.desc, "desc", "", "description")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := oneArg(pos, "a host name")
	if err != nil {
		return err
	}
	spec, err := hf.spec(fs, name)
	if err != nil {
		return err
	}
	if spec.Tags == nil && spec.Desc == nil {
		return usageErr{"give --tags and/or --desc"}
	}
	a, err := e.open()
	if err != nil {
		return err
	}
	c, err := a.EditPlan(name, app.HostSpec{Tags: spec.Tags, Desc: spec.Desc})
	return e.apply(a, c, err, "updated "+name)
}

func (e *env) doctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	e.globals(fs)
	fix := fs.Bool("fix-perms", false, "set the config to 0600 and its directory to 0700")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	if e.config == "" {
		p, err := app.DefaultPath()
		if err != nil {
			return err
		}
		e.config = p
	}
	st := store.New(e.config)
	if *fix {
		if err := st.FixPerms(); err != nil {
			return err
		}
	}
	issues, err := st.Check()
	if err != nil {
		return err
	}
	report := map[string]any{"path": e.config, "permissions": nonNilIssues(issues), "findings": []validate.Finding{}, "ssh": "ok"}
	fatal := false
	for _, i := range issues {
		fatal = fatal || i.Fatal
	}
	if !fatal {
		a, err := e.open()
		if err != nil {
			return err
		}
		if f := validate.Audit(a.File); f != nil {
			report["findings"] = f
		}
		target, exists, _ := a.Store.Target()
		if exists {
			if err := sshexec.Validate(target); err != nil {
				report["ssh"] = err.Error()
			}
		}
	}
	if e.json {
		return e.emit(report)
	}
	fmt.Fprintf(e.out, "config: %s\n", app.Clean(e.config))
	if len(issues) == 0 {
		fmt.Fprintln(e.out, "permissions: ok")
	}
	for _, i := range issues {
		lv := "WARNING"
		if i.Fatal {
			lv = "FATAL"
		}
		hint := ""
		if i.Fixable && !*fix {
			hint = " (fix with: sshcm doctor --fix-perms)"
		}
		fmt.Fprintf(e.out, "%s: %s %s%s\n", lv, app.Clean(i.Path), i.Message, hint)
	}
	fs2, _ := report["findings"].([]validate.Finding)
	if len(fs2) == 0 && !fatal {
		fmt.Fprintln(e.out, "risky settings: none")
	}
	for _, f := range fs2 {
		state := ""
		if !f.Active {
			state = " (disabled)"
		}
		fmt.Fprintf(e.out, "%s: %s line %d: %s%s\n", strings.ToUpper(f.Level), app.Clean(f.Host), f.Line, app.Clean(f.Message), state)
	}
	fmt.Fprintf(e.out, "ssh -G: %s\n", app.Clean(fmt.Sprint(report["ssh"])))
	return nil
}

func nonNilIssues(i []store.Issue) []store.Issue {
	if i == nil {
		return []store.Issue{}
	}
	return i
}

func (e *env) backups(args []string) error {
	fs := flag.NewFlagSet("backups", flag.ContinueOnError)
	e.globals(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	a, err := e.open()
	if err != nil {
		return err
	}
	bs, err := a.Store.Backups()
	if err != nil {
		return err
	}
	if e.json {
		if bs == nil {
			bs = []store.Backup{}
		}
		return e.emit(bs)
	}
	if len(bs) == 0 {
		fmt.Fprintln(e.out, "no backups")
	}
	for _, b := range bs {
		fmt.Fprintf(e.out, "%s  %s  %d bytes\n", b.Name, b.Time.Local().Format("2006-01-02 15:04:05"), b.Size)
	}
	return nil
}

func (e *env) undo(args []string) error {
	fs := flag.NewFlagSet("undo", flag.ContinueOnError)
	e.globals(fs)
	e.writeFlags(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	a, err := e.open()
	if err != nil {
		return err
	}
	name := ""
	if len(pos) > 1 {
		return usageErr{"expected at most one backup name"}
	}
	if len(pos) == 1 {
		name = pos[0]
	} else {
		bs, err := a.Store.Backups()
		if err != nil {
			return err
		}
		if len(bs) == 0 {
			return errors.New("no backups to restore")
		}
		name = bs[0].Name
	}
	c, err := a.RestorePlan(name)
	return e.apply(a, c, err, "restored "+name)
}

func (e *env) keys(args []string) error {
	fs := flag.NewFlagSet("keys", flag.ContinueOnError)
	e.globals(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	a, err := e.open()
	if err != nil {
		return err
	}
	ids, err := a.Identities()
	if err != nil {
		return err
	}
	if e.json {
		if ids == nil {
			ids = []string{}
		}
		return e.emit(ids)
	}
	for _, id := range ids {
		fmt.Fprintln(e.out, app.Clean(id))
	}
	return nil
}

func (e *env) importKnown(args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	e.globals(fs)
	e.writeFlags(fs)
	file := fs.String("file", "", "known_hosts file (default: known_hosts next to the config)")
	all := fs.Bool("all", false, "import every candidate")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	a, err := e.open()
	if err != nil {
		return err
	}
	if *file == "" {
		*file = filepath.Join(a.SSHDir(), "known_hosts")
	}
	res, err := a.ImportCandidates(*file)
	if err != nil {
		return err
	}
	if len(pos) == 0 && !*all {
		if e.json {
			return e.emit(res)
		}
		for _, h := range res.Hosts {
			fmt.Fprintln(e.out, app.Clean(h.Alias()))
		}
		fmt.Fprintf(e.out, "%d candidates, %d hashed entries skipped, %d invalid skipped\n", len(res.Hosts), res.Hashed, res.Invalid)
		fmt.Fprintln(e.out, "import with: sshcm import NAME... or --all (hosts are added disabled)")
		return nil
	}
	var pick []keys.KnownHost
	if *all {
		pick = res.Hosts
	} else {
		byAlias := map[string]keys.KnownHost{}
		for _, h := range res.Hosts {
			byAlias[strings.ToLower(h.Alias())] = h
		}
		for _, n := range pos {
			h, ok := byAlias[strings.ToLower(n)]
			if !ok {
				return fmt.Errorf("%q is not an import candidate", n)
			}
			pick = append(pick, h)
		}
	}
	if len(pick) == 0 {
		return errors.New("nothing to import")
	}
	sort.Slice(pick, func(i, j int) bool { return pick[i].Alias() < pick[j].Alias() })
	c, err := a.ImportPlan(pick)
	return e.apply(a, c, err, fmt.Sprintf("imported %d hosts (disabled)", len(pick)))
}

func (e *env) resolveConnect(a *app.App, name string) error {
	if err := validate.Alias(name); err != nil {
		return err
	}
	id, err := a.File.Lookup(name)
	if err != nil {
		return err
	}
	if h, _ := a.File.Host(id); !h.Enabled {
		return fmt.Errorf("%s is disabled; enable it first", name)
	}
	if a.File.HasMatchExec() {
		return errors.New("config contains Match exec; refusing to inspect it")
	}
	eff, err := a.Runner.Effective(name)
	if err != nil {
		return err
	}
	if risks := sshexec.ExecRisks(eff); len(risks) > 0 && !e.danger {
		if !e.json {
			fmt.Fprintln(e.err, "Connecting to "+app.Clean(name)+" will run:")
			for _, r := range risks {
				fmt.Fprintln(e.err, "  "+app.Clean(r))
			}
		}
		return riskErr{risks}
	}
	return nil
}

func (e *env) connect(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	e.globals(fs)
	fs.BoolVar(&e.danger, "allow-dangerous", false, "allow hosts whose settings run commands")
	term := fs.String("terminal", "", "open in a new Terminal or iTerm window instead")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := oneArg(pos, "a host name")
	if err != nil {
		return err
	}
	a, err := e.open()
	if err != nil {
		return err
	}
	if err := e.resolveConnect(a, name); err != nil {
		return err
	}
	if *term != "" {
		if err := a.Runner.OpenTerminal(*term, name); err != nil {
			return err
		}
		if e.json {
			return e.emit(map[string]any{"opened": name})
		}
		return nil
	}
	cmd, err := a.Runner.ConnectCmd(name)
	if err != nil {
		return err
	}
	return syscall.Exec(cmd.Path, cmd.Args, os.Environ()) // #nosec G204 -- built by ConnectCmd
}

func (e *env) test(args []string) error {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	e.globals(fs)
	fs.BoolVar(&e.danger, "allow-dangerous", false, "allow hosts whose settings run commands")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	name, err := oneArg(pos, "a host name")
	if err != nil {
		return err
	}
	a, err := e.open()
	if err != nil {
		return err
	}
	if err := e.resolveConnect(a, name); err != nil {
		return err
	}
	detail, err := a.Runner.Test(name)
	if e.json {
		r := map[string]any{"host": name, "ok": err == nil, "detail": detail}
		if err != nil {
			r["error"] = err.Error()
		}
		return e.emit(r)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	fmt.Fprintf(e.out, "%s: ok\n", app.Clean(name))
	return nil
}

func (e *env) options(args []string) error {
	fs := flag.NewFlagSet("options", flag.ContinueOnError)
	e.globals(fs)
	if _, err := parse(fs, args); err != nil {
		return err
	}
	type opt struct {
		Name  string `json:"name"`
		Help  string `json:"help,omitempty"`
		Multi bool   `json:"multi"`
	}
	var out []opt
	for _, n := range validate.Options() {
		s, _ := validate.Lookup(n)
		out = append(out, opt{s.Name, s.Help, s.Multi})
	}
	if e.json {
		return e.emit(out)
	}
	for _, o := range out {
		fmt.Fprintf(e.out, "%-26s %s\n", o.Name, o.Help)
	}
	return nil
}

const usage = `sshcm - manage ~/.ssh/config safely

Usage: sshcm [--config PATH] [--json] COMMAND [ARGS]

With no command, sshcm opens the terminal UI.

Hosts
  list [--tag T] [--search Q]       list hosts by name (--file-order for file order)
  show NAME                         show one host and its risk findings
  add ALIAS --hostname H [flags]    add a host (above any "Host *" block)
  edit NAME [flags]                 change a host
  rm NAME [--yes]                   delete a host
  enable|disable|toggle NAME...     switch hosts on or off without deleting
  dup NAME NEW_ALIAS                duplicate a host
  tag NAME [--tags a,b] [--desc D]  set tags and description

Host flags (add, edit)
  --hostname H --user U --port P --proxyjump J --identity FILE (repeatable)
  --opt Key=Value (repeatable, see 'sshcm options') --tags a,b --desc TEXT
  add: --disabled    edit: --rename NEW --unset Key (repeatable)

Write flags (every command that changes the file)
  --dry-run            print the diff and change nothing
  --allow-dangerous    allow settings that run commands or weaken security
  --expect-hash H      only write if the file still has hash H

Safety and tools
  doctor [--fix-perms]              check permissions, risky settings, ssh -G
  backups                           list backups
  undo [BACKUP]                     restore the latest (or given) backup
  keys                              list identity files (*.pub with a key)
  import [NAME...|--all] [--file F] import hosts from known_hosts (disabled)
  connect NAME [--terminal Terminal|iTerm]
  test NAME                         try a non-interactive login
  options                           list options sshcm can write
  version

Names can be any pattern of a Host line or #N for the Nth block.
Exit codes: 0 ok, 1 error, 2 usage, 3 needs --allow-dangerous, 4 file changed.
`

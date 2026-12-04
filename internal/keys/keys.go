// Package keys finds identity files and known hosts. It never opens private
// keys: it only looks at file names.
package keys

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/validate"
)

// Identities lists private keys in dir that have a matching .pub file. Paths
// under home are returned as ~/...
func Identities(dir, home string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".pub") {
			continue
		}
		priv := filepath.Join(dir, strings.TrimSuffix(name, ".pub"))
		fi, err := os.Lstat(priv)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		p := priv
		if home != "" {
			if rel, err := filepath.Rel(home, priv); err == nil && !strings.HasPrefix(rel, "..") {
				p = "~/" + filepath.ToSlash(rel)
			}
		}
		if validate.Path(p) == nil {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

// KnownHost is an import candidate.
type KnownHost struct {
	Host string `json:"host"`
	Port string `json:"port,omitempty"`
}

// Alias suggests an alias for the host.
func (k KnownHost) Alias() string {
	if k.Port != "" {
		return k.Host + "-" + k.Port
	}
	return k.Host
}

// KnownHostsResult holds parsed candidates and how many entries were skipped.
type KnownHostsResult struct {
	Hosts   []KnownHost `json:"hosts"`
	Hashed  int         `json:"hashed"`
	Invalid int         `json:"invalid"`
}

// ParseKnownHosts reads a known_hosts file. Hashed entries cannot be read
// and are counted. Everything is treated as untrusted: names must pass the
// strict hostname and alias rules.
func ParseKnownHosts(r io.Reader) (KnownHostsResult, error) {
	res := KnownHostsResult{Hosts: []KnownHost{}}
	seen := map[KnownHost]bool{}
	sc := bufio.NewScanner(io.LimitReader(r, 8<<20))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if strings.HasPrefix(f[0], "@") {
			if len(f) < 2 {
				continue
			}
			f = f[1:]
		}
		for _, h := range strings.Split(f[0], ",") {
			if strings.HasPrefix(h, "|") {
				res.Hashed++
				continue
			}
			if strings.ContainsAny(h, "*?!") {
				continue
			}
			kh := KnownHost{Host: h}
			if strings.HasPrefix(h, "[") {
				end := strings.Index(h, "]:")
				if end < 0 {
					res.Invalid++
					continue
				}
				kh.Host, kh.Port = h[1:end], h[end+2:]
				if kh.Port == "22" {
					kh.Port = ""
				} else if _, err := strconv.Atoi(kh.Port); err != nil || validate.Port(kh.Port) != nil {
					res.Invalid++
					continue
				}
			}
			if validate.Hostname(kh.Host) != nil || validate.Alias(kh.Alias()) != nil {
				res.Invalid++
				continue
			}
			if !seen[kh] {
				seen[kh] = true
				res.Hosts = append(res.Hosts, kh)
			}
		}
	}
	return res, sc.Err()
}

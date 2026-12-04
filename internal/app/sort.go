package app

import (
	"sort"
	"strings"

	"github.com/hlebarovcom/hlb-ssh-config-manager/internal/config"
)

// SortByName orders hosts alphabetically by name for display. The file
// itself keeps its order, which matters to ssh.
func SortByName(hs []config.Host) {
	sort.SliceStable(hs, func(i, j int) bool {
		a, b := strings.ToLower(hs[i].Name()), strings.ToLower(hs[j].Name())
		if a != b {
			return a < b
		}
		return hs[i].ID < hs[j].ID
	})
}

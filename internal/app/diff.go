package app

import (
	"fmt"
	"strings"
)

// Diff returns a unified diff of a and b with 3 lines of context.
func Diff(a, b string) string {
	if a == b {
		return ""
	}
	al, bl := splitLines(a), splitLines(b)
	// Trim the common prefix and suffix so the LCS only covers the change.
	pre := 0
	for pre < len(al) && pre < len(bl) && al[pre] == bl[pre] {
		pre++
	}
	suf := 0
	for suf < len(al)-pre && suf < len(bl)-pre && al[len(al)-1-suf] == bl[len(bl)-1-suf] {
		suf++
	}
	x, y := al[pre:len(al)-suf], bl[pre:len(bl)-suf]
	type op struct {
		kind byte
		text string
	}
	var ops []op
	for _, s := range al[:pre] {
		ops = append(ops, op{' ', s})
	}
	if len(x)*len(y) > 4_000_000 {
		for _, s := range x {
			ops = append(ops, op{'-', s})
		}
		for _, s := range y {
			ops = append(ops, op{'+', s})
		}
	} else {
		lcs := make([][]int32, len(x)+1)
		for i := range lcs {
			lcs[i] = make([]int32, len(y)+1)
		}
		for i := len(x) - 1; i >= 0; i-- {
			for j := len(y) - 1; j >= 0; j-- {
				if x[i] == y[j] {
					lcs[i][j] = lcs[i+1][j+1] + 1
				} else {
					lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
				}
			}
		}
		i, j := 0, 0
		for i < len(x) || j < len(y) {
			switch {
			case i < len(x) && j < len(y) && x[i] == y[j]:
				ops = append(ops, op{' ', x[i]})
				i++
				j++
			case i < len(x) && (j == len(y) || lcs[i+1][j] >= lcs[i][j+1]):
				ops = append(ops, op{'-', x[i]})
				i++
			default:
				ops = append(ops, op{'+', y[j]})
				j++
			}
		}
	}
	for _, s := range al[len(al)-suf:] {
		ops = append(ops, op{' ', s})
	}

	const ctx = 3
	var out strings.Builder
	out.WriteString("--- current\n+++ new\n")
	n := len(ops)
	for start := 0; start < n; {
		for start < n && ops[start].kind == ' ' {
			start++
		}
		if start == n {
			break
		}
		lo := max(0, start-ctx)
		end := start
		for end < n {
			if ops[end].kind != ' ' {
				end++
				continue
			}
			run := end
			for run < n && ops[run].kind == ' ' {
				run++
			}
			if run == n || run-end > 2*ctx {
				break
			}
			end = run
		}
		hi := min(n, end+ctx)
		aStart, bStart, aLen, bLen := 1, 1, 0, 0
		for _, o := range ops[:lo] {
			if o.kind != '+' {
				aStart++
			}
			if o.kind != '-' {
				bStart++
			}
		}
		for _, o := range ops[lo:hi] {
			if o.kind != '+' {
				aLen++
			}
			if o.kind != '-' {
				bLen++
			}
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", aStart, aLen, bStart, bLen)
		for _, o := range ops[lo:hi] {
			out.WriteByte(o.kind)
			out.WriteString(o.text)
			out.WriteByte('\n')
		}
		start = hi
	}
	return out.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

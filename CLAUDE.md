# CLAUDE.md

`sshcm` manages `~/.ssh/config`: CLI, Bubble Tea TUI and a SwiftUI menu bar app. Security is the top priority; read SECURITY.md before changing anything that reads, writes or executes.

## Commands

```sh
make check          # gofmt, vet, staticcheck, gosec, govulncheck, invisible char check, go test -race
make fuzz           # parser fuzzers (FUZZTIME=30s)
make build          # ./sshcm
make app            # macOS app, needs Xcode (script sets DEVELOPER_DIR if CLT is active)
cd macos && swift test
```

Linters live in `$(go env GOPATH)/bin`; versions are pinned in `.github/workflows/*.yml`.

## Layout

- `internal/config`: lossless parser and editor. Blocks, `#[sshcm:off]` marker, lead comments (`# @tags:`, `# @desc:`).
- `internal/validate`: value rules, option allowlist (`specs`), danger audit (`Assess`, `Audit`).
- `internal/store`: permission checks, lock file, hash compare-and-swap, temp file + `ssh -G` + rename, backups.
- `internal/sshexec`: the only place that runs processes (`/usr/bin/ssh`, `/usr/bin/osascript`).
- `internal/app`: shared plan/commit logic, diff, `Clean` for terminal output.
- `internal/cli`, `internal/tui`: front ends. `macos/`: app that calls the bundled CLI with `--json`.

## Rules

- Never read or write the real `~/.ssh/config` in tests or experiments. Use `t.TempDir()` and `--config` / `SSHCM_CONFIG`. Never print its contents.
- Unchanged lines must round-trip byte for byte. Any parser change needs round-trip and fuzz coverage.
- Every written value goes through `validate`. New options need a `Spec` with a `Check`, and a `Level` if they can run code or weaken security.
- Changes flow through `App.Plan` then `App.Commit`, so diffs, danger gating and conflict checks apply. Do not write files directly.
- Run processes only via `sshexec`: absolute paths, argv arrays, never a shell, aliases validated and placed after `--`.
- Pass any text derived from the config through `app.Clean` before printing it.
- Do not add dependencies without a clear reason; prefer the standard library. The TUI uses its own `input` instead of bubbles/textinput on purpose.
- Display order (sorted by name) is separate from file order; never reorder the file.
- Use `#N` (1-based block position) to address hosts unambiguously across CLI, TUI and app.

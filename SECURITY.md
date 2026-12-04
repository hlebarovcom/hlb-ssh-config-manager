# Security model

`~/.ssh/config` can make ssh run commands (`ProxyCommand`, `LocalCommand`, `KnownHostsCommand`, `RemoteCommand`, `Match exec`) and load libraries (`PKCS11Provider`, `SecurityKeyProvider`). It can also turn off protections such as host key checking. A bug in a tool that writes this file can turn into code execution or a man-in-the-middle. sshcm is built around that.

## Input

- Every value is checked against a strict rule before it is written: aliases, hostnames, users, ports, paths, ProxyJump lists, forwards and enums.
- Newlines, control characters, Unicode line separators, bidi and other invisible format characters are rejected everywhere. The parser layer checks again as a second line of defence, and fuzz tests confirm that no value can add a directive or a block.
- Aliases cannot start with `-`, so they can never be read as an ssh option.
- Only options on an allowlist can be written (`sshcm options`). `Include`, `Match` and `Host` cannot be set as options.
- Options the tool does not know are kept as they are, but never written by it.

## Risky settings

- Settings that run commands or load code are critical. Settings that weaken security (`StrictHostKeyChecking no`, `UserKnownHostsFile /dev/null`, `ForwardAgent`, X11 forwarding, control sockets in `/tmp`) are warnings.
- A change that adds an active critical or warning setting needs explicit confirmation: `--allow-dangerous` in the CLI, or typing `yes` in the TUI and the app. Re-enabling a disabled block that contains one counts as adding it.
- `connect` and `test` check ssh's resolved settings first, and ask before connecting to a host that would run a command.
- `doctor` lists every risky setting in the file.

## Files

- **Checks on open:** the config, its symlink target and their directories must be owned by you and not writable by group or others. Otherwise sshcm refuses to read or write. A config readable by others gets a warning, and `doctor --fix-perms` sets it to 0600.
- **Locking:** writes hold an exclusive lock on a separate lock file.
- **Conflicts:** a write only goes through if the file still has the hash it had when it was loaded.
- **Validation before the swap:**
  1. The new content goes to a 0600 temp file in the target's directory.
  2. `/usr/bin/ssh -F <temp> -G` checks it.
  3. Only then does the temp file replace the config with an atomic rename, followed by a directory fsync.
- **Symlinks:** the target file is written and the link is kept.
- **Match exec:** if the file contains `Match exec`, sshcm refuses to run `ssh -G`, because that would execute the command.
- **Backups:**
  - Every write first saves the previous file to `sshcm-backups/` next to the config (directory 0700, files 0600), with a SHA-256 checksum. The last 30 are kept.
  - Restoring checks the backup's name, owner, permissions and checksum.
  - Backups stay next to `~/.ssh/config` even when the config is a symlink into a dotfiles repository, so they cannot be committed by accident.
- **Size limit:** files over 1 MiB are refused.

## Processes

- ssh and osascript are run by absolute path (`/usr/bin/ssh`, `/usr/bin/osascript`), with argument arrays and never through a shell. Aliases come after `--`.
- The Terminal and iTerm scripts receive the alias as an argument and quote it with `quoted form of`. It is never pasted into the script text.
- The Mac app runs only the `sshcm` binary inside its own bundle, and checks that path before using it.

## Output

Text that comes from the file is escaped before it reaches the terminal, so a crafted config cannot inject terminal escape sequences.

## Privacy

- sshcm never opens private keys. The identity picker only lists the names of keys that have a matching `.pub` file.
- No network access of its own, no telemetry, no auto-update. The only network traffic is ssh itself, when you choose connect or test.

## Supply chain

- **Dependencies:** the standard library plus Bubble Tea and Lip Gloss, pinned in `go.sum`. The Bubbles text input was replaced with a small built-in field to avoid its clipboard dependency, which runs `pbpaste` from PATH.
- **CI:**
  - Runs gofmt, vet, staticcheck, gosec, govulncheck, the race detector, the fuzzers and a check for bidi or invisible characters in the source.
  - GitHub Actions are pinned to commit SHAs.
- **Builds:**
  - Reproducible (`-trimpath`, no cgo). `make release` writes SHA-256 checksums and a module list.
- **Mac app:**
  - Hardened runtime, not sandboxed, because the App Sandbox cannot reach `~/.ssh`.
  - Its only entitlement is Apple Events, used to open Terminal.
  - Release builds need a Developer ID signature and notarization (`scripts/notarize.sh`).

## Reporting

Report vulnerabilities through GitHub's private vulnerability reporting: [open a draft advisory](https://github.com/hlebarovcom/hlb-ssh-config-manager/security/advisories/new). Please do not open a public issue.

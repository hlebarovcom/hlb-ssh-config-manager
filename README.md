# hlb-ssh-config-manager

`sshcm` manages `~/.ssh/config`: add, edit, duplicate and delete hosts, and switch them on or off without deleting them. It ships as a CLI, a terminal UI and a macOS menu bar app.

## How "off" works

A disabled host stays where it is. Every line of its block gets a marker, so ssh reads it as a comment:

```
#[sshcm:off] Host staging
#[sshcm:off]     HostName 10.0.0.5
```

Lines the tool does not change are written back byte for byte. That covers comments, blank lines, indentation, CRLF line endings and options it does not know about.

## Install

```sh
make build              # ./sshcm
make app                # dist/SSH Config Manager.app (needs Xcode)
```

## CLI

```sh
sshcm                                   # terminal UI
sshcm list [--tag prod] [--search web] [--file-order]
sshcm show web
sshcm add web --hostname 10.0.0.1 --user deploy --port 2222 --tags prod --desc "Web"
sshcm edit web --port 22 --unset User --rename web1
sshcm disable web | enable web | toggle web
sshcm dup web web-staging
sshcm rm web --yes
sshcm undo                              # restore the latest backup (see note below)
sshcm backups
sshcm keys                              # identity files found in ~/.ssh
sshcm import                            # known_hosts candidates; import NAME... or --all
sshcm connect web [--terminal Terminal|iTerm]
sshcm test web
sshcm doctor [--fix-perms]
sshcm options                           # options sshcm can write
```

Every write command accepts `--dry-run` to print the diff, `--json` for machine output and `--expect-hash` to write only if the file is unchanged. Hosts can be named by any pattern on their `Host` line, or by `#N`, the block's position in the file.

Every save first backs up the current file, and so does `undo`. Running `undo` twice therefore brings back the change you just undid. To go further back, pick a specific file from `sshcm backups` and run `sshcm undo NAME`.

Exit codes: 0 ok, 1 error, 2 usage, 3 needs `--allow-dangerous`, 4 file changed on disk.

## Terminal UI

`space` toggle, `e` enable and `d` disable (applied at once; `u` undoes), `enter` edit, `a` add, `y` duplicate, `delete` delete, `u` undo, `b` backups, `i` import, `D` doctor, `c` connect, `o` open in Terminal, `t` test, `/` search, `T` cycle tag filter, `s` switch between name and file order, `?` help. Hosts are sorted by name by default; the file keeps its order, since ssh uses the first matching block. Every change shows a diff before it is saved.

## Mac app

A menu bar app with an on/off switch per host, search, add/edit, duplicate, delete, backups and "Connect in Terminal". It calls the `sshcm` binary bundled inside the app and always shows the diff before saving.

```sh
./scripts/build-app.sh                                  # ad hoc signed, local use
DEVELOPER_ID="Developer ID Application: ..." ./scripts/build-app.sh
NOTARY_PROFILE=sshcm-notary ./scripts/notarize.sh       # after notarytool store-credentials
```

## Security

See [SECURITY.md](SECURITY.md).

## Development

```sh
make check    # gofmt, vet, staticcheck, gosec, govulncheck, invisible character check, tests with -race
make fuzz     # parser round trip and injection fuzzers
cd macos && swift test
```

Tests never touch your real `~/.ssh/config`. Point the tool at another file with `--config` or `SSHCM_CONFIG`.

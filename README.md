# hlb-ssh-config-manager

`sshcm` manages `~/.ssh/config`: add, edit, duplicate and delete hosts, and switch them on or off without deleting them. It ships as a CLI, a terminal UI and a macOS menu bar app.

![sshcm terminal UI](docs/tui.png)

## How "off" works

A disabled host stays where it is. Every line of its block gets a marker, so ssh reads it as a comment:

```
#[sshcm:off] Host staging
#[sshcm:off]     HostName 10.0.0.5
```

Lines the tool does not change are written back byte for byte. That covers comments, blank lines, indentation, CRLF line endings and options it does not know about.

## Install

macOS, Apple Silicon or Intel. Downloads the latest release, checks its checksum and installs it to `~/.local/bin`:

```sh
ARCH=$(uname -m | sed s/x86_64/amd64/)
BASE=https://github.com/hlebarovcom/hlb-ssh-config-manager/releases/latest/download
cd "$(mktemp -d)"
curl -fsSL -O "$BASE/sshcm-darwin-$ARCH" -O "$BASE/SHA256SUMS"
shasum -a 256 -c SHA256SUMS --ignore-missing      # must print "OK"
mkdir -p ~/.local/bin && install -m 755 "sshcm-darwin-$ARCH" ~/.local/bin/sshcm
sshcm version
```

If `sshcm` is not found, add `~/.local/bin` to your PATH:

```sh
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc
```

To update, run the same steps again. Download with `curl` as shown, not the browser: browser downloads get the macOS "cannot be opened" warning because the binary is not notarized. Releases and checksums are on the [releases page](https://github.com/hlebarovcom/hlb-ssh-config-manager/releases).

Before the first save, check your setup with `sshcm doctor`. Saving sets the config to mode 600.

## Build from source

```sh
make build && mv sshcm ~/.local/bin/    # CLI and terminal UI
make app                                # dist/SSH Config Manager.app (needs Xcode)
```

## Releasing

Push a tag; the Release workflow runs all checks, builds both architectures and publishes the release with checksums.

```sh
git tag v0.2.0 && git push origin v0.2.0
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

See [SECURITY.md](SECURITY.md). Report vulnerabilities through [private vulnerability reporting](https://github.com/hlebarovcom/hlb-ssh-config-manager/security/advisories/new), not public issues.

## Development

```sh
make check    # gofmt, vet, staticcheck, gosec, govulncheck, invisible character check, tests with -race
make fuzz     # parser round trip and injection fuzzers
cd macos && swift test
```

Tests never touch your real `~/.ssh/config`. Point the tool at another file with `--config` or `SSHCM_CONFIG`.

#!/usr/bin/env bash
# Fails if source files contain bidi controls or invisible characters
# that could hide code (trojan source).
set -euo pipefail
cd "$(dirname "$0")/.."
hits=$(git ls-files '*.go' '*.swift' '*.sh' '*.yml' 'Makefile' | xargs perl -CSD -ne 'print "$ARGV:$.\n" if /[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2028}\x{2029}\x{2066}-\x{2069}\x{FEFF}]/; close ARGV if eof' || true)
if [[ -n "$hits" ]]; then
	echo "invisible or bidi characters found:" >&2
	echo "$hits" >&2
	exit 1
fi

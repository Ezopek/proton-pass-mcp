#!/usr/bin/env bash
# Smoke test of an unpacked Linux archive: scripts/smoke-archive.sh <archive-dir> <version>
# Starts the server, sends `initialize` and fails unless serverInfo.version equals <version>
# (the tag without "v").
set -euo pipefail
if [ $# -ne 2 ]; then
  echo "usage: $0 <archive-dir> <version>" >&2
  exit 2
fi
dir=$1
want=$2
"$dir/proton-pass-mcp" -help
reply=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}' \
  | timeout 10 "$dir/proton-pass-mcp" | head -n 1)
got=$(printf '%s' "$reply" | sed -n 's/.*"serverInfo":{[^}]*"version":"\([^"]*\)".*/\1/p')
if [ "$got" != "$want" ]; then
  echo "smoke-archive.sh: serverInfo.version is '$got', want '$want'" >&2
  exit 1
fi
echo "smoke-archive.sh: serverInfo.version $got"

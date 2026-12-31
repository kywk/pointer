#!/bin/sh
# Run in a clean copy, with fixtures for prepare and without them for generate.
set -eu
mode=${1:?prepare or generate}
out=${2:?new output directory}
case "$mode" in prepare|generate) ;; *) exit 2 ;; esac
mkdir "$out"
for stack in spring vue node go; do
  config=config.$stack.json
  if [ "$stack" = spring ]; then config=config.example.yaml; fi
  if [ "$mode" = prepare ]; then
    test -f "$stack/bom.cdx.json" || { echo "Missing fixture: $stack" >&2; exit 1; }
  else
    test ! -e "$stack/bom.cdx.json" || { echo "Use a fresh copy without fixtures" >&2; exit 1; }
  fi
  python3 -I -B pointer.py prepare "$config" "$out/$stack"
done

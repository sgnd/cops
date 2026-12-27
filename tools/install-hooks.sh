#!/bin/sh
# Install the Cops git hooks into this repository. Opt in: nothing runs these
# hooks until you install them, and you can remove them by deleting the files
# this script writes. Re-run it to update the hooks. It refuses to overwrite a
# hook you already have unless you pass --force.
#
#   sh tools/install-hooks.sh          # install, keeping any existing hook
#   sh tools/install-hooks.sh --force  # replace existing hooks
#
# The hooks call `cops blue check`, so cops must be on PATH when they run.
set -eu

force=no
if [ "${1:-}" = "--force" ]; then
  force=yes
fi

here="$(cd "$(dirname "$0")" && pwd)"
hooks="$(git rev-parse --git-path hooks)"
mkdir -p "$hooks"

for name in pre-commit pre-push; do
  src="$here/hooks/$name"
  dst="$hooks/$name"
  if [ ! -f "$src" ]; then
    echo "cops: missing hook source $src" >&2
    exit 1
  fi
  if [ -e "$dst" ] && [ "$force" = no ]; then
    echo "cops: $dst already exists; move it aside or pass --force to replace it" >&2
    exit 1
  fi
  cp "$src" "$dst"
  chmod +x "$dst"
  echo "cops: installed $dst"
done

echo "cops: hooks installed. Remove them by deleting the files above."

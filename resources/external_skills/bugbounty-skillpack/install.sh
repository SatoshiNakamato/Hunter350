#!/usr/bin/env bash
# Install skills from this pack into Hermes Agent and/or Claude Code.
# Usage: ./install.sh [--hermes] [--claude]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HERMES_DIR="${HOME}/.hermes/skills"
CLAUDE_DIR="${HOME}/.claude/skills"

TARGETS=()
for arg in "$@"; do
  case "$arg" in
    --hermes) TARGETS+=("$HERMES_DIR") ;;
    --claude) TARGETS+=("$CLAUDE_DIR") ;;
    *)
      echo "Usage: $0 [--hermes] [--claude]" >&2
      echo "  --hermes  install to ~/.hermes/skills/" >&2
      echo "  --claude  install to ~/.claude/skills/" >&2
      exit 1
      ;;
  esac
done

if [ ${#TARGETS[@]} -eq 0 ]; then
  echo "No target specified. Usage: $0 [--hermes] [--claude]" >&2
  exit 1
fi

count=0
for dest in "${TARGETS[@]}"; do
  echo "Installing skills to ${dest} ..."
  mkdir -p "$dest"
  for src in "$SCRIPT_DIR"/skills/*/; do
    [ -d "$src" ] || continue
    name="$(basename "$src")"
    mkdir -p "$dest/$name"
    cp -r "$src"SKILL.md "$dest/$name/" 2>/dev/null || true
    if [ -d "$src/references" ]; then
      mkdir -p "$dest/$name/references"
      cp -r "$src"references/. "$dest/$name/references/"
    fi
    echo "  installed: $name"
    count=$((count + 1))
  done
done

echo "Done. ${count} skill directories processed per target."
echo "Restart your agent session (or reload skills) so the new skills are picked up."

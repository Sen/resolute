#!/usr/bin/env bash
# Regenerate assets/app.css from assets/app.input.css and the templates with the Tailwind
# standalone CLI (no Node.js). The CLI is downloaded once into target/tools/.
# Run after changing any class in templates/, and commit assets/app.css.
set -euo pipefail

TAILWIND_VERSION="4.3.5"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) asset="tailwindcss-macos-arm64" ;;
  Darwin-x86_64) asset="tailwindcss-macos-x64" ;;
  Linux-x86_64) asset="tailwindcss-linux-x64" ;;
  Linux-aarch64) asset="tailwindcss-linux-arm64" ;;
  *) echo "build-css: no Tailwind CLI for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac

cli="$REPO/target/tools/tailwindcss-$TAILWIND_VERSION"
if [[ ! -x "$cli" ]]; then
  mkdir -p "$REPO/target/tools"
  curl -fsSL -o "$cli.part" \
    "https://github.com/tailwindlabs/tailwindcss/releases/download/v$TAILWIND_VERSION/$asset"
  chmod +x "$cli.part"
  mv "$cli.part" "$cli"
fi

cd "$REPO"
"$cli" -i assets/app.input.css -o assets/app.css --minify

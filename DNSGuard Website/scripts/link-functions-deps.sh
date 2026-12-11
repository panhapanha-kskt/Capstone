#!/usr/bin/env bash
# Keep the Cloud Functions packages on the Linux disk and link them into functions/.
#
# Under WSL, loading ~13,000 package files from the Windows drive (/mnt/c) takes
# 20-30 s, and the Functions emulator does that on the first call of every
# function, so registering or checking out hangs on "Please wait...". From the
# Linux disk the same load takes under a second.
#
# Re-run after changing functions/package.json:  npm run setup:functions
set -euo pipefail

functions_dir="$(cd "$(dirname "$0")/../functions" && pwd)"
target="${DNSGUARD_FUNCTIONS_DEPS:-$HOME/.cache/dnsguard-website/functions}"

mkdir -p "$target"
cp "$functions_dir/package.json" "$functions_dir/package-lock.json" "$target/"
(cd "$target" && npm ci --no-audit --no-fund --loglevel=error)

link="$functions_dir/node_modules"
if [ -d "$link" ] && [ ! -L "$link" ]; then
  # Rename first (instant), then delete the old copy in the background (slow on /mnt/c).
  old="$functions_dir/.node_modules-old-$$"
  mv "$link" "$old"
  (rm -rf "$old" >/dev/null 2>&1 &)
fi
ln -sfn "$target/node_modules" "$link"
echo "functions/node_modules -> $target/node_modules"

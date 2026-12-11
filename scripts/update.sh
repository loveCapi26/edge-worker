#!/bin/sh
# Brings a server repository (made by «Deploy to Cloudflare» from this template) up to the template.
#   sh update.sh <template dir> <repository dir>
# Takes the code (src, node, scripts, package files) and the template's wrangler.toml, but keeps the
# repository's own worker name: the name is the server's address, and the Durable Object's data
# lives under it (same name, same class, same migrations = same data). Secrets live in Cloudflare,
# not in the repository, so nothing here touches them. The workflow file itself is never changed.
set -eu
T=$1
R=$2
for d in src node scripts; do
  rm -rf "$R/$d"
  cp -R "$T/$d" "$R/$d"
done
cp "$T/package.json" "$R/package.json"
cp "$T/package-lock.json" "$R/package-lock.json"
name=$(grep -m1 '^name[[:space:]]*=' "$R/wrangler.toml" 2>/dev/null || true)
if [ -n "$name" ]; then
  awk -v n="$name" '!done && /^name[[:space:]]*=/ { print n; done = 1; next } { print }' "$T/wrangler.toml" > "$R/wrangler.toml.new"
else
  cp "$T/wrangler.toml" "$R/wrangler.toml.new"
fi
mv "$R/wrangler.toml.new" "$R/wrangler.toml"

#!/bin/sh
# Starts QRickLinks on Linux, Raspberry Pi and macOS. Options are passed on: ./start.sh --port 9000 --lan
cd "$(dirname "$0")" || exit 1
if ! command -v node >/dev/null 2>&1 || ! node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>22||a===22&&b>=18?0:1)'; then
  echo "QRickLinks needs Node.js 22.18 or newer. Get it from https://nodejs.org and run this again."
  exit 1
fi
if [ ! -d node_modules ] || [ package-lock.json -nt node_modules/.package-lock.json ]; then
  echo "Installing what QRickLinks needs. This only happens the first time and after updates."
  npm ci --omit=dev --no-audit --no-fund && touch node_modules/.package-lock.json || exit 1
fi
exec node server.ts "$@"

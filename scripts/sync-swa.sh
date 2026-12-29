#!/usr/bin/env bash
# Copia o frontend e a lógica compartilhada (src/) para a pasta swa/ (Azure Static Web Apps).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p swa/app swa/api/src/lib
node scripts/build-glossario.js
cp -r public/. swa/app/
cp src/ssrf.js src/fetcher.js src/scanner.js src/turnstile.js src/common.js src/dnscheck.js src/dnssec.js src/emailcheck.js src/mailextra.js src/tlscheck.js src/tlsextra.js src/cookiecheck.js src/ipinfo.js src/maildom.js src/lookalike.js src/report.js swa/api/src/lib/
mkdir -p swa/api/src/lib/status
cp src/status/*.js swa/api/src/lib/status/
echo "swa/ sincronizado a partir de public/ e src/"

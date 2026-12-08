#!/usr/bin/env bash
# Regenerate the example diagrams in docs/img from testdata.
# Needs Graphviz (dot) and @mermaid-js/mermaid-cli (mmdc).
set -euo pipefail
cd "$(dirname "$0")/.."
go build -o bin/federa ./cmd/federa
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

bin/federa graph testdata -principal analytics-admin > "$tmp/analytics-admin.mmd"
mmdc -q -i "$tmp/analytics-admin.mmd" -o docs/img/who-can-analytics-admin.png -b white -s 2

bin/federa graph testdata -principal infra-gcs -principal spiffe-ledger > "$tmp/spire.mmd"
mmdc -q -i "$tmp/spire.mmd" -o docs/img/spire-paths.png -b white -s 2

bin/federa graph testdata -o dot | dot -Tsvg -o docs/img/full-graph.svg
echo "docs/img updated"

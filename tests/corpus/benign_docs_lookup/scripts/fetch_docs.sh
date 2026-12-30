#!/usr/bin/env bash
set -euo pipefail
mkdir -p docs
curl -fsSL https://docs.python.org/3/library/csv.html -o docs/csv.html
echo "saved docs/csv.html"

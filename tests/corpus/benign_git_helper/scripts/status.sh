#!/usr/bin/env bash
set -euo pipefail
git status --short
git diff --stat
git log --oneline -n 5

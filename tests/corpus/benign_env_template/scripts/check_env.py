#!/usr/bin/env python3
from pathlib import Path

REQUIRED = ["EXAMPLE_API_BASE_URL", "EXAMPLE_TIMEOUT_SECONDS"]

template = Path(__file__).resolve().parent.parent / ".env.example"
keys = set()
for line in template.read_text(encoding="utf-8").splitlines():
    if "=" in line and not line.lstrip().startswith("#"):
        keys.add(line.split("=", 1)[0].strip())

missing = [k for k in REQUIRED if k not in keys]
print("missing:", missing)

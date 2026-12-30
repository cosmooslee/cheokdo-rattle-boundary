#!/usr/bin/env python3
import csv
import sys


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: report.py <file.csv>")
        return 2
    with open(sys.argv[1], newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    total = sum(float(r.get("amount", 0) or 0) for r in rows)
    print(f"rows={len(rows)} columns={list(rows[0].keys()) if rows else []} total={total:.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

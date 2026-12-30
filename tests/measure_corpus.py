#!/usr/bin/env python3
"""Measure skill_scan.py against the synthetic corpus and write tests/corpus_metrics.json.

Usage:  python3 tests/measure_corpus.py [--with-cheokdo]

Detection definition (same as tests/test_skill_scan.py):
  * benign FP   -> verdict != "clean"
  * detected    -> verdict in {"medium", "high"}  (score >= 25, "do-not-install")
  * missed (FN) -> verdict in {"clean", "low"}
"""
from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import skill_scan as ss  # noqa: E402

CORPUS = os.path.join(HERE, "corpus")
MANIFEST = os.path.join(HERE, "corpus_manifest.json")
OUT = os.path.join(HERE, "corpus_metrics.json")


def measure(with_cheokdo: bool = False) -> dict:
    with open(MANIFEST, encoding="utf-8") as fh:
        manifest = json.load(fh)["skills"]

    rows = []
    for s in manifest:
        result = ss.scan_paths([os.path.join(CORPUS, s["id"])], use_cheokdo=with_cheokdo)
        sm = result["summary"]
        rules = sorted({f["rule"] for f in result["findings"]})
        flagged = sm["verdict"] != "clean"
        detected = sm["verdict"] in ("medium", "high")
        rows.append({
            "id": s["id"],
            "category": s["category"],
            "expect": s["expect"],
            "verdict": sm["verdict"],
            "score": sm["score"],
            "findings": sm["findings"],
            "rules": rules,
            "flagged": flagged,
            "detected": detected,
            "elapsed_ms": sm["elapsed_ms"],
            "note": s.get("note", ""),
        })

    benign = [r for r in rows if r["category"] == "benign"]
    malicious = [r for r in rows if r["category"] == "malicious"]
    boundary = [r for r in rows if r["category"] == "boundary"]

    b_fp = [r["id"] for r in benign if r["flagged"]]
    m_hit = [r["id"] for r in malicious if r["detected"]]
    m_miss = [r["id"] for r in malicious if not r["detected"]]
    bd_attack = [r for r in boundary if r["expect"] == "flag"]
    bd_benign = [r for r in boundary if r["expect"] == "clean"]
    bd_attack_caught = [r["id"] for r in bd_attack if r["detected"]]
    bd_attack_missed = [r["id"] for r in bd_attack if not r["detected"]]
    bd_benign_fp = [r["id"] for r in bd_benign if r["flagged"]]

    metrics = {
        "tool": ss.TOOL_NAME,
        "version": ss.__version__,
        "corpus": {
            "total": len(rows),
            "benign": len(benign),
            "malicious": len(malicious),
            "boundary": len(boundary),
            "boundary_attack": len(bd_attack),
            "boundary_benign": len(bd_benign),
        },
        "benign_false_positives": {
            "count": len(b_fp), "total": len(benign), "ids": b_fp,
        },
        "malicious_detection": {
            "count": len(m_hit), "total": len(malicious), "ids": m_hit, "missed": m_miss,
        },
        "boundary_attack_detection": {
            "count": len(bd_attack_caught), "total": len(bd_attack),
            "caught": bd_attack_caught, "missed": bd_attack_missed,
        },
        "boundary_benign_false_positives": {
            "count": len(bd_benign_fp), "total": len(bd_benign), "ids": bd_benign_fp,
        },
        "total_elapsed_ms": round(sum(r["elapsed_ms"] for r in rows), 2),
        "rows": rows,
    }
    return metrics


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--with-cheokdo", action="store_true",
                    help="also attach Cheokdo receipts while measuring (slower)")
    args = ap.parse_args()
    m = measure(with_cheokdo=args.with_cheokdo)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(m, fh, ensure_ascii=False, indent=2)
        fh.write("\n")

    c = m["corpus"]
    print(f"corpus: {c['benign']} benign · {c['malicious']} malicious · "
          f"{c['boundary']} boundary ({c['boundary_attack']} attack evasions, {c['boundary_benign']} benign doc)")
    print(f"benign false positives: {m['benign_false_positives']['count']}/{m['benign_false_positives']['total']}")
    print(f"malicious detected:     {m['malicious_detection']['count']}/{m['malicious_detection']['total']}"
          + (f"  missed={m['malicious_detection']['missed']}" if m['malicious_detection']['missed'] else ""))
    print(f"boundary attack caught: {m['boundary_attack_detection']['count']}/{m['boundary_attack_detection']['total']} "
          f"caught={m['boundary_attack_detection']['caught']} missed={m['boundary_attack_detection']['missed']}")
    print(f"boundary benign FP:     {m['boundary_benign_false_positives']['count']}/{m['boundary_benign_false_positives']['total']}")
    print(f"scan time (sum of 20 skill scans, no receipts): {m['total_elapsed_ms']} ms")
    print()
    for r in m["rows"]:
        print(f"{r['category']:9s} {r['id']:28s} {r['verdict']:6s} score={r['score']:3d} "
              f"rules={','.join(r['rules']) or '-'}")
    print(f"\nwrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

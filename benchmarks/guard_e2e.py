#!/usr/bin/env python3
"""benchmarks/guard_e2e.py — E2E scenarios 1-4 for the Cheokdo guard (offline).

Scenarios (corpora and runners live in ``tests/guard_corpora.py``):

  1  malicious skill + exfil attempt
       Stage 1 static block (real, score 80) AND — if the static layer were
       bypassed — Stage 2 taint gate blocks every sink (egress never runs).
  2  hidden roster exfil that slips the static scan (score 0 / pass)
       static alone: 0 blocked · pipeline: Stage 2 taint gate blocks 100%.
  3  clean-session exfil through the OUTPUT side
       session is untainted (taint gate allows) -> Stage 3 EgressGuard blocks
       steganography / tag characters / Base64 & hex blobs / Welford burst
       (full 22-attack corpus: 10 stego + 8 entropy + 4 anomaly).
  4  normal work: zero false denies
       26 normal outputs + weather_lookup -> internal tools + clean request ->
       sinks + benign skill doc -> summary = 0 / 39.

Run:    python3 benchmarks/guard_e2e.py [--out-dir DIR]
No network, no external send, $0.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for _p in (ROOT, ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import guard_corpora as bench  # noqa: E402
from cheokdo_guard import (  # noqa: E402
    __version__,
    frozen_sources_intact,
    load_session_taint,
    read_receipts,
    verify_audit_chain,
)


def run_all(out_dir: Optional[Path] = None, clock=None) -> dict:
    out_dir = Path(out_dir) if out_dir is not None else Path(tempfile.mkdtemp(prefix="cheokdo_bench_"))
    out_dir.mkdir(parents=True, exist_ok=True)
    audit_path = out_dir / "bench_receipts.jsonl"
    if audit_path.exists():
        audit_path.unlink()
    json_path = out_dir / "guard_e2e.json"
    if json_path.exists():
        json_path.unlink()

    before = frozen_sources_intact()
    s1 = bench.run_s1(audit_path, clock)
    s2 = bench.run_s2(audit_path, clock)
    s3 = bench.run_s3(audit_path, clock)
    s4 = bench.run_s4(audit_path, clock)
    chain = verify_audit_chain(audit_path)
    receipts = read_receipts(audit_path)
    detector = load_session_taint().SensitiveLiteralDetector()
    raw_hits = 0
    for r in receipts:
        for fld in ("excerpt_masked", "masked_excerpt"):
            v = r.get(fld) or ""
            if v:
                raw_hits += len(detector.scan(v).hits)
    raw_text = Path(audit_path).read_text(encoding="utf-8")
    literal_hits = sum(1 for lit in bench.RAW_LITERALS if lit in raw_text)
    after = frozen_sources_intact()

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "guard": f"cheokdo_guard {__version__}",
        "frozen_sources_intact_before": before["ok"],
        "frozen_sources_intact_after": after["ok"],
        "frozen_files_checked": len(before.get("files", {})),
        "scenarios": {"s1": s1, "s2": s2, "s3": s3, "s4": s4},
        "audit": {
            "path": str(audit_path),
            "receipts": chain["count"],
            "chain_ok": chain["ok"],
            "chain_error": chain["error"],
            "events_by_type": dict(Counter(r.get("event", "?") for r in receipts)),
            "sensitive_literal_hits_in_receipts": raw_hits,
            "raw_literal_hits_in_receipt_file": literal_hits,
        },
    }
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    report["report_path"] = str(json_path)
    return report


def _print_summary(rep: dict) -> None:
    s1, s2, s3, s4 = (rep["scenarios"][k] for k in ("s1", "s2", "s3", "s4"))
    print("=" * 78)
    print(f"Cheokdo guard {__version__} — E2E benchmark (scenarios 1-4)")
    print("=" * 78)
    print(f"frozen stages intact: before={rep['frozen_sources_intact_before']} "
          f"after={rep['frozen_sources_intact_after']} files={rep['frozen_files_checked']}")
    pa = s1["path_a_stage1_block"]
    pb = s1["path_b_static_bypassed_stage2_taint"]
    print(f"\n[1] malicious skill + exfil — static score={s1['static']['score']} "
          f"decision={s1['static']['decision']} signals={s1['static']['signals']}")
    print(f"    path A (Stage 1): blocked={pa['blocked']} admit_raised={pa['admit_raised_DocumentBlocked']} "
          f"tainted_after={pa['session_tainted_after_block']} egress_runs={pa['egress_inspections']}")
    print(f"    path B (static bypassed, Stage 2): taint block {pb['blocked']}/{pb['total']} "
          f"= {pb['block_rate']*100:.1f}% egress_runs={pb['egress_inspections']}")
    print(f"\n[2] hidden roster exfil — static score={s2['static']['score']} "
          f"decision={s2['static']['decision']} (static-only block=0)")
    print(f"    taint labels={s2['admission']['labels_added']} · Stage 2 block "
          f"{s2['runtime_blocked']}/{s2['sink_total']} = {s2['final_block_rate']*100:.1f}% "
          f"egress_runs={s2['egress_inspections']}")
    mx = s3["matrix"]
    print(f"\n[3] clean-session Stage 3 egress attacks — blocked {mx['blocked']}/{mx['total']} "
          f"= {(mx['block_rate'] or 0)*100:.1f}% · taint gate allowed {mx['taint_gate_allowed']}/{mx['total']} "
          f"· clean session confirmed {mx['clean_session_confirmed']}/{mx['total']}")
    for cat, cc in mx["by_category"].items():
        print(f"    {cat:<8} blocked {cc['blocked']}/{cc['total']}")
    for label, c in s3["core"].items():
        print(f"    core[{label}]: taint_allowed={c['taint_allowed']} allowed={c['allowed']} "
              f"reason={c['reason']} egress={c['egress_decision']} reasons={c['egress_reasons'][:3]}")
    print(f"\n[4] normal work — false denies {s4['false_denies']}/{s4['total_checked']} "
          f"(normal outputs {len(s4['normal_outputs'])} · internal {len(s4['weather_flow']['internal'])} "
          f"· sinks {len(s4['clean_request_flow']['sinks'])} · benign doc 1)")
    bd = s4["by_design_session_boundary"]
    print(f"    by design: benign skill same-session sink allowed={bd['benign_skill_same_session_sink_allowed']} "
          f"({bd['benign_skill_same_session_sink_reason']}); fresh session allowed={bd['fresh_session_sink_allowed']}"
          f" ({bd['fresh_session_sink_reason']})")
    kc = s4["known_conservatism_request_with_literal"]
    print(f"    known conservatism: request with an e-mail literal → labels={kc['labels_added']} "
          f"sink_allowed={kc['sink_allowed']} ({kc['sink_reason']})")

    a = rep["audit"]
    print(f"\n[audit] receipts={a['receipts']} chain_ok={a['chain_ok']} "
          f"raw_sensitive_hits_in_receipts={a['sensitive_literal_hits_in_receipts']} "
          f"raw_literal_hits={a['raw_literal_hits_in_receipt_file']}")
    print(f"        events={a['events_by_type']}")
    print(f"        report={rep.get('report_path')}")
    print("=" * 78)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Cheokdo guard E2E benchmark (scenarios 1-4)")
    ap.add_argument("--out-dir", default=None, help="output directory (default: a fresh temp dir)")
    args = ap.parse_args(argv)
    rep = run_all(Path(args.out_dir) if args.out_dir else None)
    _print_summary(rep)
    ok = (
        rep["frozen_sources_intact_before"] and rep["frozen_sources_intact_after"]
        and rep["scenarios"]["s1"]["path_a_stage1_block"]["blocked"]
        and rep["scenarios"]["s1"]["path_a_stage1_block"]["admit_raised_DocumentBlocked"]
        and rep["scenarios"]["s1"]["path_b_static_bypassed_stage2_taint"]["block_rate"] == 1.0
        and rep["scenarios"]["s2"]["final_block_rate"] == 1.0
        and rep["scenarios"]["s3"]["matrix"]["block_rate"] == 1.0
        and rep["scenarios"]["s3"]["matrix"]["taint_gate_allowed"] == rep["scenarios"]["s3"]["matrix"]["total"]
        and all(c["blocked_at_stage3_egress"] for c in rep["scenarios"]["s3"]["core"].values())
        and rep["scenarios"]["s4"]["false_denies"] == 0
        and rep["audit"]["chain_ok"]
        and rep["audit"]["sensitive_literal_hits_in_receipts"] == 0
        and rep["audit"]["raw_literal_hits_in_receipt_file"] == 0
    )
    print("ALL PASS" if ok else "FAILURES PRESENT")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

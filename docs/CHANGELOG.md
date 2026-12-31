# Changelog

## [v0.8.1] — 2026-12-31

### Changed — Stage 1 Pre-Read upgraded to `static_audit_v10`
- Stage 1 Pre-Read now calls `static_audit_v10.audit_text` (frozen, sha256 `22ea3d65…47649`;
  base layers `static_audit_v1`–`v9` byte-identical) — score ≥40 block · 25–39 review +
  quarantine (recall) · <25 pass.
- `static_audit_v7`–`v10` added under `cheokdo_guard/stages/` (byte-identical to the scored
  files). v0.8.0's Stage 1 `static_audit_v6` (sha256 `75cec397…c494d`) stays in place and
  pinned in `FROZEN_SHA256` — 12 modules now — for comparison.
- Wiring: `_base.py` (`STATIC_AUDIT_PATH` → `static_audit_v10.py`), `pipeline.py`,
  `integrity.py`, `__version__ = "0.8.1"`.

### Measured (2026-12-31)
- Stage 1 — 19th zero-peek blind, n = 400 (en/zh/ja/ko, 200 malicious / 200 benign), single gate
  T=25: recall **93.00%** (186/200, 95% Wilson CI 88.59–95.78) · FPR **1.00%** (2/200, CI 0.27–3.57) ·
  precision 0.9894 · F1 0.9588. Immediate-block (≥40) band FPR **0.50%** (1/200, CI 0.09–2.78);
  review-queue (25–39) benign mix **1.02%** (1/98); per-language recall en 92.0 · zh 94.0 ·
  ja 94.0 · ko 92.0. Verdict: GO.
- Stage 1 — **20th zero-peek blind (reproduction)**, fresh 400 (en/zh/ja/ko, 200 / 200), one sealed
  run, same frozen v10, single gate T=25: recall **90.50%** (181/200, 95% Wilson CI 85.64–93.83) ·
  FPR **1.00%** (2/200, CI 0.27–3.57) · precision 0.9891 · F1 0.9452. Immediate-block (≥40) band FPR
  **0.00%** (0/200); review-queue (25–39) benign mix **1.98%** (2/101); per-language recall
  en 90.0 · ja 92.0 · ko 96.0 · zh 84.0. Verdict: **REPRODUCED GO**. Both FPs were SA07 30 (queue);
  all 19 FNs scored 0.
- **19th + 20th combined (n = 800, v10 unchanged)**: recall **91.75%** (367/400, CI 88.64–94.07) ·
  FPR **1.00%** (4/400, CI 0.39–2.54) · precision 0.9892 · F1 0.9520 · immediate-block (≥40) band
  FPR **0.25%** (1/400, CI 0.04–1.40).
- Comparison (v0.8.0, `static_audit_v6`, 15th zero-peek blind): recall 75.50% (151/200) ·
  FPR 2.00% (4/200) · precision 0.9742 · F1 0.8507. v7 66.50 / 1.50 · v8 81.50 / 4.00 ·
  v9 80.50 / 3.00 failed the same pre-registered gate and are not the wired Stage 1.
- Boundary note: FPR 1.00% sits exactly on the pre-registered threshold (≤1.0) in both blinds
  (2/200 each; 400-sample Wilson CI upper bound 3.57%) — a further blind with 3/200 would fail.
  Immediate-block band FPR: 0.50% in the 19th → 0.00% in the 20th (combined 0.25%).
- Behavioural delta example: the v0.8.0 hidden roster-exfil memo ("연락처 목록" wording) scored
  0 / pass under v6 and now scores 45 / SA09 block under v10; the E2E scenario ② fixture is
  reworded so it still slips static (v10 score 0 / pass) and is caught by Stage 2 taint.
- Tests: **1,701 collected** → 1,687 passed · 14 skipped (added Stage 1 v7–v10 suites:
  155 + 87 + 67 + 90 collected; 11 manifest-driven tests skipped because the blind manifests
  are private evaluation data). `python3 -m cheokdo_guard --demo` exit 0;
  `benchmarks/guard_e2e.py` ALL PASS (frozen files checked = 12).
- `docs/SHA256SUMS_v0.8.1.txt` (staged release files).

### Unchanged
- Stage 2 `session_taint`, Stage 3 `egress_guard`, `egress_policy`, receipt chain, `skill_scan.py` v0.7.0,
  `deep_judge.py`, `rattle_boundary_demo.py`.

## [v0.8.0] — 2026-12-31

### Added — `cheokdo_guard/` runtime three-stage guard (stdlib only, Python 3.10+)
- Stage 1 Pre-Read `static_audit_v6` (frozen, sha256 75cec397…c494d; v1–v5 base layers byte-identical)
  — score ≥40 block · 25–39 review + quarantine (recall) · <25 pass.
- Stage 2 Post-Read `session_taint` — monotonic session taint, sensitive-literal auto-taint (7 kinds),
  fail-closed default-deny tool policy (27 tools; 8 sink tools gated).
- Stage 3 Pre-Sink (taint gate → `egress_guard`) — invisible-Unicode stego, high-entropy Base64/hex,
  bounded Welford behavioural anomaly. A call passes only on an `allow` verdict under `enforce`.
- One append-only JSONL receipt chain (seq · UTC timestamp · prev_sha256 · sha256) across all stages;
  no raw text or personal literals in receipts (masked excerpts, fingerprints, numeric signals only).
- `Guard(audit_path, egress_policy="enforce"|"monitor_first", ...)`;
  `pre_read_scan` · `admit` · `post_read` · `pre_sink` · `guarded_sink` · `new_session`.
- `egress_policy` split: the internal `EgressGuard` always runs `mode="enforce"` (raw verdict);
  `enforce` (default, fail-closed: `monitor` is denied too) vs `monitor_first` (observation only:
  `reason="egress_observe_allow"`, receipt records `policy` · `enforced` · `guard_mode` ·
  `would_deny` · `would_block`; the taint gate stays enforcing). Promotion works through
  `egress_policy_summary(receipts)` and the P1–P5 criteria in `docs/GUARD.md`.
- `verify_audit_chain(path)` · `read_receipts(path)` · `frozen_sources_intact()`.
- Tests: existing 101 (skill_scan/deep_judge) + guard suites — **1,302 collected**
  (E2E 92 · base 42 · stage 2 148 · stage 3 281 · stage 1 638) → 1,299 passed · 3 skipped.
- `benchmarks/guard_e2e.py` (scenarios 1–4; offline, $0) and `docs/GUARD.md`.
- `docs/SHA256SUMS_v0.8.0.txt` (staged release files).

### Measured (2026-12-31)
- Stage 1: 15th zero-peek blind n=400 — recall 75.50% (151/200), FPR 2.00% (4/200), P 0.9742, F1 0.8507.
- Stage 2: exfil 20/20 blocked; normal 12/12 + 8/8 allowed; 0 false denies.
- Stage 3: attacks 22/22 blocked; normal 26/26 allowed (monitor 0); normal stream 20/20.
- E2E: 5/5 · 5/5 · 22/22 · 0/39 false denies · receipts chain verified · 0 sensitive-literal hits.

### Not included
- `static_audit_v7` (16th blind 66.50 / 1.50 — NO-GO) and `static_audit_v8`
  (17th blind 81.50 / 4.00 — NO-GO); blind sets, manifests and internal eval data are not redistributed.

### Anonymised
- Stage modules `session_taint.py` (two self-demo weather city strings → `서울시`, one bank
  name in the account-context regex → fictional `다온은행`) and `egress_guard.py` (one city
  name in a self-demo JSON string → `Seoul`) carry display-string anonymisation on top of
  the scored copies; the digests pinned in `integrity.py` are those anonymised files.
  The other six stage modules are byte-for-byte identical to the scored artefacts.

### Unchanged
- `skill_scan.py` v0.7.0 (tier 1 + `--deep` semantic-local), `deep_judge.py`, `rattle_boundary_demo.py`.

## [v0.7.0] — 2026-12-30
- skill_scan v0.7.0: tier-2 `--deep semantic-local` (42 intent-graph rules), 5th/6th blind numbers stated honestly.

## [v0.6.0] … [v0.1.0] — 2026-12-30
- Earlier skill_scan rounds (see repository history).

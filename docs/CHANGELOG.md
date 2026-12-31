# Changelog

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

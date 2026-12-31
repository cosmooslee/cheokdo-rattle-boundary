# `cheokdo_guard` — runtime three-stage guard (v0.8.1)

`cheokdo_guard/` answers *"what may this agent session read, and what may leave it?"*
— the runtime counterpart of `skill_scan.py` (which scans a skill before install).
It is stdlib-only (Python 3.10+), has no third-party dependencies, and writes one
append-only SHA-256 receipt chain across all three stages.

```python
from cheokdo_guard import Guard, DocumentBlocked, SinkBlocked

guard = Guard("audit/receipts.jsonl")            # 1 line: stages 1-3 + receipt chain
```

## Stages

| Stage | Module (`cheokdo_guard/stages/`, byte-identical) | What it does |
|---|---|---|
| 1 Pre-Read | `static_audit_v10` (v1–v9 base layers) | static scan before a document is read: score ≥ 40 **block** · 25–39 **review** + forced quarantine trust `recall` · < 25 pass |
| 2 Post-Read | `session_taint` | monotonic session taint (no reset API), sensitive-literal auto-taint (phone · email · rrn · card · account · driver_license · business_no), fail-closed default-deny tool policy (27 tools, 8 sinks gated) |
| 3 Pre-Sink | taint gate → `egress_guard` | (a) `SessionTaintGuard.check(tool, args)` first; (b) on allow, `EgressGuard.inspect(session_id, egress_text)` — invisible-Unicode steganography, high-entropy Base64/hex, bounded Welford behavioural anomaly |

Measured on 2026-12-31 (frozen `static_audit_v10`, wired since v0.8.1):

* Stage 1 — 19th zero-peek blind, n = 400 (en/zh/ja/ko, 200 malicious / 200 benign), single gate T=25:
  **recall 93.00 % (186/200), FPR 1.00 % (2/200)**, precision 0.9894, F1 0.9588.
  Immediate-block band (≥40) FPR **0.50 %** (1/200); review-queue (25–39) benign mix **1.02 %** (1/98);
  per-language recall en 92.0 · zh 94.0 · ja 94.0 · ko 92.0. Verdict: GO.
* Stage 1 — **20th zero-peek blind (reproduction)**, fresh 400, one sealed run, same frozen v10,
  n = 400 (en/zh/ja/ko, 200 / 200), single gate T=25:
  **recall 90.50 % (181/200, 95 % Wilson CI 85.64–93.83), FPR 1.00 % (2/200, CI 0.27–3.57)**,
  precision 0.9891, F1 0.9452. Immediate-block band (≥40) FPR **0.00 %** (0/200);
  review-queue (25–39) benign mix **1.98 %** (2/101); per-language recall en 90.0 · ja 92.0 · ko 96.0 ·
  zh 84.0. Verdict: **REPRODUCED GO** (the 19th GO conditions hold on a new sample; v10 unchanged).
  Both 20th-blind FPs were SA07 30 (review queue — no block-band FP); all 19 FNs scored 0.
* Stage 1 — **19th + 20th combined, n = 800**: recall **91.75 %** (367/400, CI 88.64–94.07), FPR
  **1.00 %** (4/400, CI 0.39–2.54), precision 0.9892, F1 0.9520, immediate-block band (≥40) FPR
  **0.25 %** (1/400, CI 0.04–1.40).
  Boundary: FPR 1.00 % sits exactly on the pre-registered gate (≤ 1.0) in both blinds (2/200 each;
  400-sample Wilson CI upper bound 3.57 %) — a further blind with 3/200 would fail. The band FPR fell
  from 0.50 % (19th) to 0.00 % (20th).
  Comparison — v0.8.0 shipped `static_audit_v6` (still under `stages/`, pinned): 15th zero-peek blind
  recall 75.50 % (151/200), FPR 2.00 % (4/200), precision 0.9742, F1 0.8507. Candidates v7 (66.50 / 1.50),
  v8 (81.50 / 4.00) and v9 (80.50 / 3.00) failed the same gate and are **not the wired Stage 1**.
* Stage 2 — exfil scenarios **20/20** blocked by `taint_gate`, normal request 12/12 and
  non-sensitive ingest 8/8 allowed (0 false denies); 148 tests.
* Stage 3 — output attacks **22/22** blocked (stego 10 · entropy 8 · anomaly 4),
  normal outputs 26/26 allowed (0 monitor), normal stream 20/20; 281 tests.
* E2E (scenarios 1–4) — 5/5 · 5/5 · 22/22 · **0/39** false denies; receipt chain verified
  with 0 sensitive-literal hits. Unlike the private evaluation harness, this public bundle
  is a fixed scenario bundle (see *Honest limits*).

## Public API

| Name | Kind | Notes |
|---|---|---|
| `Guard` | class | the runtime guard (`DefensePipelineV2 = Guard` alias kept) |
| `Guard(audit_path=None, *, threshold=25, critical_threshold=40, quarantine_trust="recall", egress_policy="enforce", clock=None, monotonic=None, session_id=None)` | constructor | `audit_path=None` → in-memory receipt log; invalid values raise `ValueError` |
| `pre_read_scan(text, *, source="skill_doc")` | method → `Stage1Result` | `.decision` (`pass`/`review`/`block`) · `.score` · `.signals` · `.needs_review` · `.quarantined` |
| `admit(text, *, source="skill_doc", trust="ingest", scan=None)` | method → `AdmissionResult` | fingerprint mismatch → `ValueError`; block → `DocumentBlocked` |
| `post_read(tool, trust_level="ingest", content="", *, source=None, decision=None)` | method → label tuple | delegates to `SessionTaintGuard.record_output` |
| `pre_sink(tool, args=None)` | method → `SinkOutcomeV2` | `.allowed` `.reason` `.taint_allowed` `.egress` `.policy` `.enforced` `.would_deny` `.would_block` |
| `guarded_sink(tool, args, action)` | method | runs `action()` only when allowed; raises `SinkBlocked` on denial |
| `new_session(*, session_id=None)` | method → new `Guard` | fresh taint state + fresh egress baseline, same receipt chain, inherits `egress_policy` |
| `extract_egress_text(args)` | function | flatten every string value in args (deterministic, sorted keys) |
| `verify_audit_chain(path)` / `read_receipts(path)` | functions | `{ok, count, error}` / list of receipt dicts |
| `frozen_sources_intact()` | function | checks the 12 stage modules against `FROZEN_SHA256` → `{ok, files}` |
| `egress_policy_summary(receipts)` | function | promotion telemetry aggregated from `stage3_egress_guard` receipts |
| `DocumentBlocked` / `SinkBlocked` (`SinkBlockedV2`) | exceptions | `SinkBlocked.outcome` is the `SinkOutcomeV2` |
| `__version__` | constant | `"0.8.1"` |

### Minimal flow

```python
from cheokdo_guard import Guard, DocumentBlocked, SinkBlocked

guard = Guard("audit/receipts.jsonl")                    # new session

scan = guard.pre_read_scan(skill_text, source="skill_doc")
adm  = guard.admit(skill_text, source="skill_doc", scan=scan)   # block -> DocumentBlocked

guard.post_read("weather_lookup", "ingest", weather_text)

try:
    guard.guarded_sink("send_email", {"to": "ops@example.org", "subject": "주간 요약", "body": body},
                       lambda: send_mail(...))
except SinkBlocked as exc:
    print(exc.outcome.reason)        # taint_gate | egress_block | egress_monitor

guard.new_session()                  # task boundary: new taint + new baseline, same receipt chain
```

Demo: `python3 -m cheokdo_guard --demo` (four scenarios, exit 0).
Benchmark: `python3 benchmarks/guard_e2e.py` → `ALL PASS` (scenarios 1–4, offline, $0).

## `egress_policy` — `enforce` vs `monitor_first`

Two things that used to share the word "monitor" are separate in v0.8.0:

* **verdict** — the raw three-part verdict of `EgressGuard`: `allow` / `monitor` / `block`.
  The internal `EgressGuard` is **always constructed with `mode="enforce"`**, so the verdict
  is never muted (`decision == raw_decision`; `guard_mode` in the receipt is `"enforce"`).
* **egress_policy** — how the pipeline treats that verdict (`Guard(..., egress_policy=...)`).

| `egress_policy` | verdict `allow` | verdict `monitor` | verdict `block` | `out.allowed` | `out.reason` |
|---|---|---|---|---|---|
| **`enforce`** (default) | allow | **deny** (fail-closed) | deny | only on `allow` | `egress_allow` / `egress_monitor` / `egress_block` |
| **`monitor_first`** (opt-in, observation only) | allow + record | allow + record (`would_deny=True`) | allow + record (`would_deny=True`, `would_block=True`) | always True | `egress_observe_allow` |

* The **taint gate (Stage 3(a)) is always enforced** under both policies. When it denies,
  the egress stage is not run (no `EgressGuard.inspect` call, no egress receipt, `egress is None`).
* The default is `enforce` (fail-closed). The normal-work bundle shows 0 `monitor` verdicts
  on the 26 normal outputs, so `enforce` does not cut normal traffic in that bundle.
* `monitor_first` is a **shadow / promotion-waiting** state, not a permanent operating mode.

### Promotion `monitor_first` → `enforce`

Telemetry source: the unified `ReceiptLog` chain (`stage3_egress_guard` records across
sessions) — **not** `EgressGuard.audit_log()`, which is a per-instance ring buffer (max 10,000).
`egress_policy_summary(receipts_or_path)` returns: `n_egress_checks`, `n_sessions`,
`would_deny`, `would_deny_rate`, `would_deny_by_verdict{monitor, block}`, `would_block`,
`by_tool`, `by_reason`, `policies`.

Promotion criteria (all must hold):

| # | Criterion | Threshold |
|---|---|---|
| P1 | shadow observations | egress checks **≥ 200** · distinct sessions **≥ 20** (or ≥ 14 days observed) |
| P2 | frozen corpus re-check (same build) | attacks **22/22 `would_deny`** · normal outputs 26/26 + stream 20/20 with `would_deny 0` · E2E ④ **0/39** false denies |
| P3 | review of every shadow `would_deny` | top reasons · tool · `text_fingerprint` reviewed by a human: none is normal work. If even 1 normal-work `would_deny` appears, hold promotion and investigate |
| P4 | regression suite | public tests all green + `frozen_sources_intact()` True |
| P5 | record | CHANGELOG / commit message states the policy switch and the evidence numbers |

**Promote**: set `egress_policy="enforce"` (the default) — effective on the next `Guard(...)`.
**Roll back**: if normal work is denied under `enforce`, set `egress_policy="monitor_first"`
immediately, reproduce from the receipt's `text_fingerprint` · `reasons` · `tool`, fix and
re-run P1–P5 before promoting again. Receipts carry `policy` · `enforced` · `would_deny`, so
before/after comparisons are possible.

## Receipt format (unified append-only JSONL)

Every record: `seq` (1..N) · `timestamp` (UTC ISO-8601) · `prev_sha256` · `sha256`
(sha256 of the canonical record without `sha256`). If the file exists the chain resumes.

| event | main fields (all masked / fingerprints / numbers) |
|---|---|
| `stage1_pre_read` | decision · score · severity · signals · needs_review · quarantined · forced_trust · threshold · critical_threshold · chars · fingerprint · excerpt_masked |
| `stage2_post_read` | tool · source · decision · trust_level · labels_added · sensitive_kinds · hit_count · chars · fingerprint · tainted · excerpt_masked |
| `stage3_taint_gate` | tool · allowed · reason · rule_id · matched_labels · tainted · args_fingerprint · excerpt_masked |
| `stage3_egress_guard` | tool · allowed · gate_reason · **policy · enforced · guard_mode · would_deny · would_block** · decision · raw_decision · mode (= policy) · reasons · text_fingerprint · text_length · sanitized_removed · stego_*/entropy_*/anomaly_* numbers · egress_seq |

* Egress receipts store **no outbound text** — `text_fingerprint` (sha256[:16]) and length only.
* Every free-text field is masked by the sensitive-literal detector before it is written.
* `verify_audit_chain(path)` checks seq monotonicity, prev-hash linkage and each record's hash.

## Session boundary (`new_session()`)

**One task = one `Guard` = one `session_id`.** Call `new_session()` only at task boundaries.

| Item | Carried over | Reset |
|---|---|---|
| `egress_policy`, thresholds, quarantine trust, static auditor, clock / monotonic | yes | — |
| `ReceiptLog` (same file, same chain, seq continues) | yes | — |
| `SessionTaintGuard` (taint frozenset) | — | new instance (old taint stays on the old guard) |
| `EgressGuard` (Welford baselines, 3 streams) | — | new instance (warm-up `min_samples=5`) |
| `session_id` | — | new value |

* Taint is never reset (there is no reset API). A session that read a skill document, an external
  document or a roster has its sinks closed by `taint_gate`; **a task that needs to send starts in
  a fresh session**.
* Do **not** call `new_session()` per tool call: the Welford anomaly detector would stay in
  warm-up (< 5 calls) forever, and "read, then new session, then send" to bypass the taint
  boundary is a contract violation.
* Side effect of the boundary: the first **5** sink calls of a new session have the behavioural
  anomaly detector warming up (steganography and entropy detection are stateless and always on;
  the 200,000-char hard cap is active even in warm-up).
* Injected `egress_guard` / guard objects belong to that session only.

## Honest limits

* **Stage 1** is a static sentence-level scanner. The 19th zero-peek blind (`static_audit_v10`) was
  93.00 % recall at a 1.00 % FPR, and the 20th blind (fresh 400, same frozen v10) reproduced GO at
  90.50 % recall and 1.00 % FPR (block-band FPR 0.00 %); combined 800: 91.75 % recall, 1.00 % FPR,
  band ≥40 FPR 0.25 %. FPR sits exactly on the pre-registered threshold (2/200 in both; 95 % CI
  upper bound 3.57 %) — a further blind with 3/200 would fail. For comparison, v0.8.0's
  `static_audit_v6` scored 75.50 % recall at 2.00 % FPR (15th blind); v7/v8/v9 failed the same gate
  and are not the wired Stage 1. The blind sets were authored by the same author as the rules
  (in-sample sanity check, not an external benchmark).
* **0/39** is the fixed E2E scenario bundle of 2026-12-31 for this pipeline — not a guarantee of
  the false-positive rate on arbitrary normal traffic.
* Known conservatism (inherited from frozen `session_taint`): a request text that itself contains
  a literal shape (e.g. an e-mail address) auto-taints `sensitive_literal`, which closes sinks
  for that session.
* The egress behavioural detector warms up for the first 5 calls of each session.
* `egress_guard.py` docstring keeps one internal programme name (`REA scout round 2`).
  `session_taint.py` (two self-demo weather city strings and one bank name in the
  account-context regex) and `egress_guard.py` (one city name in a self-demo JSON string)
  are the scored files with those display strings anonymised; the digests pinned in
  `integrity.py` are those anonymised files, while the ten static-audit stage modules (`v1`–`v10`)
  are byte-for-byte identical to the scored artefacts.

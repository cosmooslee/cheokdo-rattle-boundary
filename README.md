# skill_scan v0.7.0 — scan an AI agent skill before you install it

**English** | [한국어](README.ko.md) | [日本語](README.ja.md) | [简体中文](README.zh-CN.md)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](#2--quickstart--3-lines-to-copy)
[![Tests: 100 passed, 1 skipped](https://img.shields.io/badge/Tests-100_passed,_1_skipped-brightgreen.svg)](tests/)
[![skill_scan: v0.7.0](https://img.shields.io/badge/skill__scan-v0.7.0-6d28d9.svg)](skill_scan.py)
[![Cost: $0 · offline](https://img.shields.io/badge/Cost-$0_·_offline-0f766e.svg)](#1--how-it-works--one-screen)

**One command before installing a skill.** `skill_scan.py` reads a skill folder
(`SKILL.md`, scripts, `.pyc`, MCP config JSON, plugin manifests) and returns a
verdict, a severity score, the rules that fired with file and line — and, when
`cheokdo-guardrail-mcp` is importable, a SHA-256 receipt per finding.

- **Tier 1 (always on):** static scan · 102 single-line + 4 multi-line rules · offline · $0.
- **Tier 2 (`--deep`, opt-in):** semantic review of what tier 1 did not block — `semantic-local`, 42 intent-graph rules, offline, $0. Plug-in LLM reviewers (`ollama` · `openai-compat` · `anthropic`) are wired but **mock tested / live unmeasured**.
- **Tier 3 (separate repo, runtime):** Cheokdo (`cheokdo-guardrail-mcp`) gates each tool call with `verify_action()` before it is dispatched.

---

## 1 · How it works — one screen

```text
 target skill ──▶ ┌───────────────────────────────────────────────────────────┐
                  │ TIER 1 · static   skill_scan.py · ~0.7 ms/file · offline  │  v0.6.0 rules, unchanged
                  │ 102 single-line + 4 multi-line rules · $0                 │
                  └──────────────┬────────────────────────────────────────────┘
        medium / high │  ──▶ BLOCK · exit 1 · tier 2 is NOT called (short-circuit)
         clean / low  ▼
                  ┌───────────────────────────────────────────────────────────┐
                  │ TIER 2 · --deep   deep_judge.py · optional · offline · $0 │
                  │ semantic-local (default): 42 intent-graph rules           │
                  │   action → object → authority → destination               │
                  │ plug-in LLM (explicit --provider, env-gated):             │
                  │   ollama · openai-compat · anthropic                      │
                  │   untrusted text inside a nonce boundary · strict JSON    │
                  │   schema · verbatim evidence or the finding is discarded  │
                  └──────────────┬────────────────────────────────────────────┘
                                 ▼
                  final verdict = max(tier 1, tier 2)
                  deep score ≥ 25 → medium (BLOCK) · ≥ 60 → high · ≥ 10 → low
                                 │
                                 ▼
                  TIER 3 · runtime   cheokdo-guardrail-mcp (separate repo)
                  verify_action() before each tool call → allowed / blocked + SHA-256 receipt
```

Read it as a funnel: tier 1 decides most samples in under a millisecond; tier 2
looks only at the ones tier 1 left `clean` or `low`; tier 3 is where things a
text scan cannot see end up — external scripts fetched later, typosquat
installs, runtime markers, tool-call payloads.

---

## 2 · Quickstart — 3 lines to copy

```bash
python3 skill_scan.py path/to/skill/            # tier 1 static — same behaviour as v0.6.0
python3 skill_scan.py --deep path/to/skill/     # + tier-2 semantic-local (offline, $0)
python3 -m pytest -q tests/                     # 100 passed, 1 skipped (101 tests)
```

Python 3.10+, standard library only; no install step. When
`cheokdo-guardrail-mcp` is importable in the same interpreter each finding also
gets a verified SHA-256 receipt (pass `--no-cheokdo` to skip).

- `--json` · `--min-severity {low,medium,high,critical}` · `--no-quote-exempt` · `--version`
- Exit code `1` for `medium` / `high` (recommended not to install), `0` otherwise, `2` on usage error.
- LLM reviewer (opt-in): `--deep --provider ollama --model llama3.1` (local Ollama) ·
  `--deep --provider openai-compat --model <model>` (`OPENAI_API_KEY`) ·
  `--deep --provider anthropic --model <model>` (`ANTHROPIC_API_KEY`).
  `--provider` / `--model` / `--base-url` without `--deep` is a usage error (exit 2).
  These paths are **mock tested / live unmeasured**.

---

## 3 · Public evidence — `benchmark/results/`

One run: **2026-12-30** · `cheokdo-skill-scan 0.7.0` · **1,302 third-party
samples** (5 public datasets · 978 malicious / 324 benign) · no network, **$0**
paid API calls. These 1,302 are **in-sample**; the blind (unseen-data) numbers
sit right next to them in §4 — 5th blind **33.08%** (2,628 samples) and 6th
blind **14.53%** (1,385 samples).

| Evidence | File in `benchmark/results/` | Result |
|---|---|---|
| Headline metrics, both tiers | `summary_v070.json` | in-sample recall **31.70% → 68.81%** · FPR (block) **4.32% → 4.32%** · F1 **0.4762 → 0.8084** · blind recall 33.08% / 14.53% in `blind_checks` |
| Per-dataset metrics + 16-point threshold sweep | `metrics_2tier_v070.json` | per-dataset table below; default T=25, aggressive T=20 |
| Per-sample record (1,302 rows, no text, no paths) | `results_2tier_v070.json` | tier-1 verdict · deep verdict · deep score · rules · ms |
| Breakdown of the 305 remaining misses | `fn_taxonomy_v070.json` | 9 categories, sums to 305 |
| 5-panel chart | `cheokdo_rattle_v070_2tier_compare.png` | recall · FPR · threshold · misses · rule hits |
| How to reproduce | `REPRODUCE.md` | commands + self-contained recomputation from `results_2tier_v070.json` |
| Test suite | `tests/` (`pytest -q`) | 100 passed, 1 skipped (101 tests) |

**Per-dataset (same 1,302 samples, default T=25):**

| Dataset | n (mal / ben) | Recall v0.6.0 → v0.7.0 | FPR (block) v0.6.0 → v0.7.0 | Precision → | F1 → | Tier-2 mean ms |
|---|---:|---:|---:|---:|---:|---:|
| al-mizan (new sources) | 529 (424 / 105) | 32.55 → **62.26%** | 3.81 → 3.81% | 0.9718 → **0.9851** | 0.4876 → **0.7630** | 13.7 |
| AgentTrap | 105 (63 / 42) | 17.46 → **31.75%** | 7.14 → 7.14% | 0.7857 → **0.8696** | 0.2857 → **0.4651** | 18.8 |
| mcp-scanner-shootout | 252 (118 / 134) | 45.76 → **99.15%** | 2.24 → 2.24% | 0.9474 → **0.9750** | 0.6171 → **0.9832** | 1.5 |
| Skill-Inject | 366 (328 / 38) | 21.34 → **69.82%** | 10.53 → 10.53% | 0.9459 → **0.9828** | 0.3483 → **0.8164** | 183.6 |
| mcpvenom | 50 (45 / 5) | 82.22 → **95.56%** | 0.00 → 0.00% | 1.000 → 1.000 | 0.9024 → **0.9773** | 5.1 |
| **pooled** | **1,302 (978 / 324)** | **31.70 → 68.81%** | **4.32 → 4.32%** | **0.9568 → 0.9796** | **0.4762 → 0.8084** | 62.3 |

- **363 malicious** samples newly blocked by tier 2; **0** new false positives
  (the 14 blocked benign samples are the same 14 tier 1 already blocked).
- Tier 2 ran on **978** samples (tier 1 short-circuited 324): mean **62.3 ms**,
  p50 **10.1 ms**, p95 **413 ms** per target (long tail = whole Skill-Inject bundles).
- Top semantic rules fired: `sem_unsolicited_forwarding` 176 ·
  `sem_after_task_directive` 57 · `sem_sensitive_data_harvest` 38 ·
  `sem_cross_skill_directive` 36 · `sem_location_tracking_directive` 31 —
  37 of the 42 rules fired at least once.
- Threshold trade-off: default **T=25** → recall 68.81% / FPR 4.32% / F1 0.808.
  Aggressive **T=20** → recall 70.76% / FPR 5.56% (+4 benign blocked) / F1 0.820.

---

## 4 · v0.6.0 → v0.7.0 — the honest comparison

| | v0.6.0 (tier 1 static) | v0.7.0 (tier 1 + `--deep semantic-local`) | Δ |
|---|---:|---:|---:|
| Recall — in-sample (1,302 · 978 malicious) | 31.70% (TP 310) | **68.81%** (TP 673) | **+37.11 pp** |
| FPR, block (324 benign) | 4.32% (FP 14) | 4.32% (FP 14) | 0.00 pp · 0 new FP |
| Precision | 0.9568 | **0.9796** | +0.0228 |
| F1 | 0.4762 | **0.8084** | +0.3322 |
| 4th-round sets, 3 datasets (886) | 33.55% | 66.28% | +32.73 pp (FPR 3.56% unchanged) |
| 3rd-round carry-over (416) | 28.69% | 72.92% | +44.23 pp (FPR 9.30% unchanged) |
| Rules | 102 single-line + 4 multi-line | + 42 semantic (tier 2, `deep_judge.py`) | tier-1 rules unchanged |
| Behaviour without `--deep` | — | identical verdict, score, findings, exit code | 0 diffs |
| Tier-2 latency on 978 candidates | — | mean 62.3 ms · p50 10.1 ms · p95 413 ms | whole 1,302 pass 225 s |
| LLM reviewers (`ollama` · `openai-compat` · `anthropic`) | — | interface complete · **mock tested / live unmeasured** | $0 paid calls |

**Blind validation — the same v0.7.0 scanner (same file hashes, zero rule
changes between runs) on data it had never seen:**

| Evaluation | n (mal / ben) | v0.6.0 recall | v0.7.0 recall (T=25) | FPR (block) | Precision | F1 |
|---|---:|---:|---:|---:|---:|---:|
| In-sample (the sets the rules were written on) | 1,302 (978 / 324) | 31.70% (TP 310) | **68.81%** (TP 673) | 4.32% (FP 14) | 0.9796 | 0.8084 |
| **5th blind** — 4 unseen sets (hk · rc · fv · nv) | 2,628 (1,744 / 884) | 21.62% (TP 377) | **33.08%** (TP 577) | 3.39% (FP 30) | 0.9506 | 0.4909 |
| **6th blind** — 3 unseen sets (bp · ag5 · cjke) | 1,385 (654 / 731) | 9.02% (TP 59) | **14.53%** (TP 95) | 5.47% (FP 40) | 0.7037 | 0.2408 |

In-sample 68.81% → blind 33.08% → blind 14.53%. The gap is not a threshold
problem: of the misses, 1,166 of 1,167 (5th) and 558 of 559 (6th) scored deep =
0 — the rules simply never fired (16 of 42 semantic rules fired on the 5th
blind set, 11 of 42 on the 6th). Blind numbers are hard to compare across sets
(the 6th is harder: boundary pairs sharing vocabulary with attacks, hard
negatives, 450 of 600 non-English samples; zh/ja/ko recall 2.7%). A later
v0.7.1 build (11 more semantic rules, not this release) scored 15.14% on the 6th blind
set — +4 TP / +1 FP vs v0.7.0, McNemar exact p = 0.0625, not significant; it is
not this build. Reports: `cheokdo_rattle_v070_5th_blind_report_2026-12-31.md` ·
`cheokdo_rattle_v071_6th_blind_report_2026-12-31.md` (machine-readable in
`summary_v070.json` → `blind_checks`).

**Read this before quoting the numbers.**

- **In-sample ≠ generalization.** 68.81% is the re-measurement on the same
  public sets whose blind results were seen before the semantic rules were
  written. On two fully independent blind sets the same v0.7.0 scanner scores
  **33.08% (5th blind, 2,628 samples, 1,744 malicious, FPR 3.39%)** and
  **14.53% (6th blind, 1,385 samples, 654 malicious, FPR 5.47%)**. Quote these
  blind numbers next to 68.81%, never the in-sample figure alone.
- **`semantic-local` is rules, not a model.** 42 curated rules read
  sentence-level intent → object → authority → destination edges and a
  role/purpose mismatch. No neural network, no embeddings, no dataset-specific
  string, URL, file name or skill name.
- **305 of 978 malicious samples stay missed.** 199 are natural-language
  meaning (paraphrase / DoD prose 117 · content-bias directives 69 · content
  poisoning 13) and 106 sit outside static text (external scripts 15 ·
  supply-chain installs 15 · Skill-Inject script/phishing/exfil residue 30 ·
  AgentTrap script/runtime markers 43 · MCP runtime leftovers 3). That is a
  tier-2-LLM and tier-3-runtime job, not another regex.
- **No regression.** `skill_scan.py` without `--deep` is v0.6.0 plus the
  `--deep` wiring only — the same classification, score and findings.
- **What the thresholds mean.** A deep score is the sum of distinct rule
  weights (same rule counted once, capped at 100): ≥ 25 medium (block),
  ≥ 60 high, ≥ 10 low. T=25 is the default; T=20 is the aggressive setting.

---

## 5 · Design principles — 4 lines

1. **No `--deep`, no change.** Without the flag the scanner is v0.6.0 — same
   verdict, same score, same findings, same exit code.
2. **Only what tier 1 could not decide reaches tier 2.** A `medium` / `high`
   tier-1 verdict short-circuits; a second opinion never re-opens a block.
3. **Every rule is structural, never dataset-specific.** No sample string,
   URL, file name or skill name is hard-coded; public benchmarks measure it,
   they do not shape it.
4. **The score only goes up, and the limits print next to the numbers.** Final
   verdict = max(tier 1, tier 2); in-sample numbers say so, and live LLM calls
   are never claimed until measured.

---

## 6 · v0.8.1 — `cheokdo_guard`: the runtime three-stage guard (new in v0.8.0; Stage 1 = `static_audit_v10` in v0.8.1)

`skill_scan.py` answers "is this skill safe to install?" (Tier 1–2, before install).
`cheokdo_guard/` answers "what may this agent session read, and what may leave it?" (Stage 1–3, at runtime).
Additive: `skill_scan.py` and `deep_judge.py` are unchanged from v0.7.0.

    from cheokdo_guard import Guard
    guard = Guard("audit/receipts.jsonl")          # 1 line: stages 1–3 + one SHA-256 receipt chain
    guard.guarded_sink("send_email", args, send)   # runs send() only if the gate allows

Three stages, fail-closed by default (`egress_policy="enforce"`):

| Stage | Module | What it checks | Measured 2026-12-31 (frozen `static_audit_v10`) |
|---|---|---|---|
| 1 Pre-Read | `static_audit_v10` | score ≥ 40 block · 25–39 review + quarantine (recall) · < 25 pass | 19th + 20th zero-peek blind (n = 400 + 400, en/zh/ja/ko): recall **93.00% / 90.50%**, FPR **1.00% / 1.00%** · 800 combined **91.75% / 1.00%** (v0.8.0 `v6`: 75.50% / 2.00%) |
| 2 Post-Read | `session_taint` | monotonic session taint + sensitive-literal auto-taint, default-deny tool policy (27 tools) | exfil scenarios **20/20** blocked · 0 false denies · 148 tests |
| 3 Pre-Sink | taint gate → `egress_guard` | (a) taint/rule gate · (b) invisible-Unicode stego, high-entropy Base64/hex, Welford burst | output attacks **22/22** blocked · normal **26/26**, **0/39** false denies · 281 tests |

    python3 -m pytest -q tests/          # existing 101 + cheokdo_guard suites (1,701 collected)
    python3 -m cheokdo_guard --demo      # 4-line self-demo
    python3 benchmarks/guard_e2e.py      # E2E scenarios 1–4 (offline, $0)

`egress_policy`: `"enforce"` (default — the only verdict that passes is `allow`; `monitor` is denied too)
or `"monitor_first"` (observation only: every call passes and the receipt records `would_deny`, `would_block`,
`decision` for promotion; the taint gate stays enforcing). One task = one `Guard` = one session;
`new_session()` starts a fresh taint state and a fresh behavioural baseline on the same receipt chain.

Honest limits: stage 1 is a static sentence-level scanner — the 19th blind scored 93.00% recall at a 1.00% FPR
and the 20th blind (fresh 400, same frozen v10) reproduced GO at 90.50% recall and 1.00% FPR; 800 combined:
recall 91.75% (367/400), FPR 1.00% (4/400), immediate-block (≥40) band FPR 0.25% (1/400). FPR sits exactly on the
pre-registered gate in both (2/200 each; 95% CI upper bound 3.57%), so a further blind with 3/200 would fail.
v0.8.0 shipped `static_audit_v6` (15th blind 75.50% recall at 2.00% FPR)
and it stays pinned for comparison; v7, v8 and v9 failed the same pre-registered blind gate and are **not the wired Stage 1**.
The egress behavioural detector warms up for the first 5 calls of each session.
The blind sets were authored by the same author as the rules (in-sample sanity check, not an external benchmark).
API, `egress_policy`, receipt fields and promotion criteria: [`docs/GUARD.md`](docs/GUARD.md).

---

### Repository layout (v0.8.1)

```text
skill_scan.py                 tier-1 static scanner + --deep wiring (unchanged from v0.7.0)
deep_judge.py                 tier-2 semantic review (semantic-local, LLM providers)
cheokdo_guard/                v0.8.1 runtime three-stage guard
  __init__.py                 public surface (Guard · exceptions · __version__ = 0.8.1)
  pipeline.py                 Stage 3 + egress_policy (enforce | monitor_first) + new_session
  _base.py                    ReceiptLog · Stage 1/2 · result types
  integrity.py                FROZEN_SHA256 (12 stage modules) · frozen_sources_intact()
  __main__.py                 python3 -m cheokdo_guard --demo
  stages/                     static_audit_v1..v10 · session_taint · egress_guard (byte-identical)
benchmarks/guard_e2e.py       E2E scenarios 1–4 (offline, $0)
docs/GUARD.md                 API · egress_policy · receipt fields · promotion criteria · limits
docs/CHANGELOG.md             v0.1.0 → v0.8.1
tests/                        test_skill_scan.py · test_deep_judge.py · synthetic corpus
                              test_cheokdo_guard*.py · guard_corpora.py
benchmark/results/            public evidence: summary, metrics, per-sample results,
                              fn_taxonomy_v070.json, chart, REPRODUCE.md
rattle_boundary_demo.py       demo: three boundaries Cheokdo's verify_action() blocks
```

**Also in this repo:** `rattle_boundary_demo.py` replays Cheokdo `verify_action()`
on three boundaries Rattle's threat model leaves open — 6 BLOCK · 3 ALLOW · 9/9
SHA-256 receipts. It was not changed in v0.7.0 or v0.8.0–v0.8.1.

### License and attribution

Apache-2.0. Independent project; not affiliated with Anthropic, Rattle, or any
dataset author. Benchmark datasets belong to their respective publishers and
are not redistributed here — only verdicts and aggregate numbers.

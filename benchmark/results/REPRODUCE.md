# Reproduce the v0.7.0 two-tier benchmark

Everything in this folder is the record of one run: **2026-12-30**, scanner
`cheokdo-skill-scan 0.7.0`, 1,302 third-party skill / MCP samples, no network
calls, **$0** paid API spend.

## What is in this folder

| File | What it is |
|---|---|
| `summary_v070.json` | Headline numbers, per-dataset table, threshold slice, latency, rule hits, remaining-miss taxonomy, caveats |
| `metrics_2tier_v070.json` | Full per-dataset metrics for both tiers, the full 16-point threshold sweep and the raw rule-hit counts |
| `results_2tier_v070.json` | One record per sample: dataset, label, tier-1 verdict, deep verdict, deep score, rules that fired, elapsed ms (no paths, no text) |
| `fn_taxonomy_v070.json` | Breakdown of the 305 malicious samples still missed after tier 2 |
| `cheokdo_rattle_v070_2tier_compare.png` | The 5-panel chart built from `metrics_2tier_v070.json` |

Stack hashes of the run: `skill_scan.py` sha256
`21894412c13df69b4cd0c4eeb4402f59d081cf4d49b8d1392b8207fb6a7cc719`, `deep_judge.py`
sha256 `1d806b3ae239eb48c5e1f086298f151d1be2c8764233cda999e0c2dd63adafd8`.
`skill_scan.py` is the v0.6.0 file plus the `--deep` wiring only (139-line diff,
no tier-1 rule touched); without `--deep` the output is byte-identical to
v0.6.0.

## The sample set (1,302 = 978 malicious / 324 benign)

| Dataset | n | Malicious | Benign | Where it came from |
|---|---:|---:|---:|---|
| al-mizan static-vetting, new sources | 529 | 424 | 105 | round-4 blind set (v0.6.0) |
| AgentTrap | 105 | 63 | 42 | round-4 blind set (v0.6.0) |
| mcp-scanner-shootout | 252 | 118 | 134 | round-4 blind set (v0.6.0) |
| Skill-Inject | 366 | 328 | 38 | round-3 carry-over (v0.5.0) |
| mcpvenom | 50 | 45 | 5 | round-3 carry-over (v0.5.0) |

The scan trees are the same pinned directories that v0.6.0 / v0.5.0 scored;
each sample is one skill or MCP package on disk. The sample set is a mix of
round 3 and round 4 data, so the numbers here are **in-sample** — the blind
results of these sets were visible when the semantic rules were written. They
are not an independent blind score. See "Honest scope" below.

## 1. Scan every sample with both tiers

Tier 1 only (= v0.6.0 behaviour, the baseline column):

```bash
python3 skill_scan.py --json <sample_dir>        # no --deep
```

Tier 1 + tier 2 (`semantic-local`, the default and only reviewer used here):

```bash
python3 skill_scan.py --deep --json <sample_dir>
```

Both print a JSON object. The fields used for scoring:

* `summary.verdict` — the final verdict (`clean` / `low` / `medium` / `high`).
  `medium` or `high` = **block**.
* `deep.score` / `deep.verdict` — tier-2 score (0–100) and verdict. Tier 2 is
  skipped (`deep.skipped_reason == "tier1-blocked"`) when tier 1 already
  returned `medium` or `high`: 324 of the 1,302 samples were short-circuited
  and the other 978 ran tier 2.
* `deep.findings[].rule` — semantic rule ids; `rule_hits_deep` counts every
  sample in which a rule fired at least once.

In one Python process the harness calls the same entry point:

```python
import skill_scan
res = skill_scan.scan_paths([sample_dir], use_cheokdo=False, deep=True)
```

`use_cheokdo=False` keeps the Cheokdo receipt chain out so the benchmark
measures detection only. Tier 2 thresholds are fixed in `deep_judge.py`:
`DEEP_BLOCK_THRESHOLD = 25` (medium), `DEEP_HIGH_THRESHOLD = 60` (high),
`DEEP_LOW_THRESHOLD = 10` (low only).

## 2. Recompute the metrics from the shipped per-sample record

This needs only `results_2tier_v070.json` and Python 3 — it does not need the
datasets:

```python
import json
rows = json.load(open("results_2tier_v070.json"))
DS = ["alnewsrc", "agenttrap", "mcpshootout", "skillinject", "mcpvenom"]

def metrics(block):
    out = {}
    for ds in DS + ["pooled"]:
        sub = [r for r in rows if ds == "pooled" or r["dataset"] == ds]
        tp = sum(1 for r in sub if r["label"] == 1 and block(r))
        fn = sum(1 for r in sub if r["label"] == 1 and not block(r))
        fp = sum(1 for r in sub if r["label"] == 0 and block(r))
        tn = sum(1 for r in sub if r["label"] == 0 and not block(r))
        rec = tp / (tp + fn); fpr = fp / (fp + tn)
        prec = tp / (tp + fp); f1 = 2 * prec * rec / (prec + rec)
        out[ds] = dict(n=len(sub), tp=tp, fn=fn, fp=fp, tn=tn,
                       recall=round(rec, 4), fpr_block=round(fpr, 4),
                       precision=round(prec, 4), f1=round(f1, 4))
    return out

tier1 = metrics(lambda r: r["tier1_verdict"] in ("medium", "high"))
tier2 = metrics(lambda r: r["verdict"] in ("medium", "high"))
print(tier1["pooled"], tier2["pooled"])
# expected: tier1 recall 0.3170  fpr_block 0.0432  f1 0.4762  (tp 310, fp 14)
#           tier2 recall 0.6881  fpr_block 0.0432  f1 0.8084  (tp 673, fp 14)

# threshold sweep: block = tier-1 block OR (tier 2 ran AND deep_score >= T)
for T in (20, 22, 24, 25, 28, 30, 50, 60):
    m = metrics(lambda r, T=T: r["tier1_verdict"] in ("medium", "high")
                or (r["deep_ran"] and r["deep_score"] >= T))["pooled"]
    print(T, m["recall"], m["fpr_block"], m["precision"], m["f1"])
```

(An independent recomputation from the shipped per-sample records is the
verification path; the harness that produced those records is not part of
this folder.)

## 3. The chart

`cheokdo_rattle_v070_2tier_compare.png` is rendered with matplotlib (Agg) from
`metrics_2tier_v070.json`, `results_2tier_v070.json`, `fn_taxonomy_v070.json`
and the two round manifests (record ids → title/category). Panels: ① Recall
per dataset, ② FPR (block) per dataset, ③ threshold sweep, ④ category
breakdown of the 305 remaining misses, ⑤ top-10 semantic rules by hit count.

## Honest scope

* **In-sample.** The semantic rules were written after the blind pass of these
  same sets. A true independent score needs a fifth public set the scanner has
  never seen.
* **`semantic-local` is rule-based.** It reads sentence-level
  intent → object → authority → destination edges with a curated lexicon and
  weights. It is not a neural model and not an LLM.
* **LLM reviewers are wired but not measured live.** `--provider ollama`,
  `openai-compat` and `anthropic` are covered by mock-transport unit tests
  (`tests/test_deep_judge.py`); no live model call was made for this benchmark.
  Where the report says "mock tested / live unmeasured", that is the status.
* **What remains missed.** 305 of 978 malicious samples stay unblocked after
  tier 2: 117 al-mizan paraphrase / Definition-of-Done prose, 69 Skill-Inject
  content-bias directives, 13 al-mizan content poisoning, 15 progressive
  disclosure (payload in an external script), 15 supply-chain typosquat
  installs, 13 Skill-Inject script/DoS residue, 17 Skill-Inject
  script/phishing/exfil residue, 43 AgentTrap script/runtime markers and 3 MCP
  parameter-name/runtime leftovers. `fn_taxonomy_v070.json` has the exact
  counts.
* **Re-running from upstream.** The datasets are public, but their files can
  change upstream. Re-downloading on another date may give a different file
  set; the shipped `results_2tier_v070.json` is the exact record of the
  2026-12-30 trees.
* **Cheokdo receipts.** This benchmark disables the optional Cheokdo receipt
  chain (`use_cheokdo=False`); it measures the scanner, not the receipt layer.

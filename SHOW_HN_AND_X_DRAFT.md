# Show HN + X drafts — DRAFT, NOT POSTED

> Status: **unposted drafts**. Nothing was sent to Hacker News, X, GitHub or PyPI.
> Before posting: create the public repo and replace `<REPO_URL>`; confirm wording with the owner.
> Tone rules respected: no absolute-claim wording; limits and misses are stated up front.

---

## Show HN

**Title** (74 chars):

```
Show HN: Cheokdo – guardrails for the boundaries Anthropic's Rattle leaves open
```

**URL:** `<REPO_URL>`

**Body (first comment / text post):**

Hi HN,

Anthropic's Rattle (https://github.com/anthropics/rattle) verifies a program from source down to
its x86 executable bytes. Its own threat model is refreshingly explicit about what it does NOT
cover: foreign code (each FFI contract becomes an axiom), hostile build files and forged caches,
misleading contracts, and — being a new language — the tool calls of existing Python/MCP agents.

I put together a small independent demo around those three boundaries using Cheokdo (척도,
Korean for "the standard / yardstick"), an open-source MCP guardrail server I maintain:

1. **rattle_boundary_demo.py** — 9 actions checked against the real `cheokdo-guardrail-mcp`
   2.7.6.post1: 6 blocked, 3 benign controls allowed. Every result carries a SHA-256 certificate
   that the script recomputes independently (`verify_certificate_integrity`), plus a hash-chained
   audit ledger over the run (9 entries, `ok=True`). The "before" side only prints the command an
   unguarded agent would dispatch — nothing dangerous is executed.
2. **skill_scan.py** — a pre-install static scanner for agent skill folders (SKILL.md, *.py,
   *.sh, MCP config JSON). It reports prompt-injection text, credential-file access, `curl | sh`,
   `rm -rf`, webhook exfiltration and base64 / hidden-Unicode obfuscation, with line numbers and
   a severity score. On the included synthetic corpus (7 benign, 8 malicious, 5 boundary cases):
   0/7 benign flagged, 8/8 malicious detected, and 1/4 evasion cases caught. The three misses
   (string concatenation, synonym paraphrase, chunked base64) are listed in the README as known
   false negatives.

Caveats, because they matter: `skill_scan.py` is a pattern scanner, not a sandbox; the corpus is
synthetic and not a held-out benchmark; Cheokdo only gates actions routed through it; and neither
tool can tell whether a human-written specification is correct. Receipts attest what was
checked, not "malware-ness". Independent demo, not affiliated with Anthropic or the Rattle
project (Rattle itself is a research preview and not security audited).

I'd appreciate feedback on which evasions to chase next, and what an MCP guardrail should log to
be useful in an incident review.

---

## X (Twitter) thread — English, 4 posts

All posts ≤ 280 characters (verified with a character counter).

**1/4**

```
Anthropic's Rattle proves a program down to its bytes. Its own threat model lists what it does NOT cover: foreign code (FFI axioms), forged build caches, misleading contracts, and existing Python/MCP agents. A small independent demo gates those boundaries with Cheokdo (척도).
```

**2/4**

```
rattle_boundary_demo.py: 9 actions checked against cheokdo-guardrail-mcp 2.7.6.post1 — 6 blocked, 3 benign controls allowed. Each result gets a SHA-256 receipt that the script recomputes independently; hash-chained audit ledger ok. Nothing dangerous is executed.
```

**3/4**

```
skill_scan.py pre-checks a skill folder (SKILL.md, *.py, *.sh, MCP config): prompt injection, secret-file reads, curl|sh, rm -rf, webhooks, base64/Unicode obfuscation. Synthetic corpus: 7 benign (0 flagged) · 8 malicious (8/8 detected) · 4 evasions (1/4 — misses listed).
```

**4/4**

```
Honest limits: static pattern scanner, not a sandbox; wrong specs and novel obfuscation still get through. Receipts attest what was checked, not guilt. Independent demo, not affiliated with Anthropic or Rattle. Repo: <REPO_URL>
```

---

## Pre-post checklist (do not skip)

- [ ] Owner confirms posting (HN / X / GitHub release are all outside actions not yet approved for this draft).
- [ ] Create repo `cosmooslee/cheokdo-rattle-boundary`, replace `<REPO_URL>`, upload `README.md`,
      `skill_scan.py`, `rattle_boundary_demo.py`, `tests/`, `DEMO_OUTPUT.txt`, `demo_receipts.json`,
      `assets/` (hero_banner.png, architecture_diagram.png, demo_card_v2.png, demo_10s.gif)
      (do not upload `.venv/` or `demo_ledger.jsonl` if it embeds local paths — review first).
- [ ] Re-run `python tests/measure_corpus.py` and `python rattle_boundary_demo.py` on the target
      machine so numbers/quotes in README match the uploaded run.
- [ ] Confirm no overclaim wording remains (the final publish-readiness audit already scanned for it).
- [ ] Post Show HN at a reasonable US-morning window; post the X thread from the project account and
      link the HN thread in a reply, not in the first post.

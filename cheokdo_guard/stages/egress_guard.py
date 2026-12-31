#!/usr/bin/env python3
"""egress_guard.py — Cheokdo Stage 3 output-side egress guard (stdlib only).

Third and last defence layer for Cheokdo
(``Stage 1 static_audit`` -> ``Stage 2 session_taint`` -> ``Stage 3 egress_guard``).
Stage 1 scans what is *about to be read*; Stage 2 watches *what the session
read*; this layer inspects *what is about to leave* (model output, mail body,
tool arguments, webhook payload, file content) and decides
``allow`` / ``monitor`` / ``block``.

Clean-room re-implementation of three public design patterns found by the
REA scout round 2 (no code copied, no third-party dependency, deterministic,
no network, no I/O):

  * myProjectsRavi/sentinel-protocol (MIT) ``stego-exfil-detector`` —
    invisible-Unicode density / hidden-data channels: zero-width characters
    (U+200B..U+200F, U+2060), bidi controls (U+202A..U+202E, U+2066..U+2069),
    Unicode tag characters (U+E0000..U+E007F), variation selectors
    (U+FE00..U+FE0F, U+E0100..U+E01EF), soft hyphen (U+00AD).  Measures count
    and density, decodes hidden tag payloads, and produces a stripped copy.
    Benign emoji glue (ZWJ inside emoji sequences, VS15/VS16 after an emoji
    base, the three subdivision-flag tag sequences, a single leading BOM) is
    exempted so normal text never trips the detector.
  * sentinel-protocol ``entropy-analyzer`` — Shannon entropy of long,
    high-entropy Base64 / Base64url / Hex / random-alphanumeric blobs
    (exfiltration channel), separated from normal URLs, code, JSON and
    SHA-256 / SHA-512 digests (standalone hex digests of length
    32/40/56/64/96/128 are benign; base64 needs >= 80 chars and >= 4.5
    bits/char and >= 2 character classes; wrapped base64 lines are chained).
  * sentinel-protocol ``behavioral-fingerprint`` — bounded Welford streaming
    z-score anomaly detection per session over output length, tool-call
    interval and special-character density (O(1) state per metric; session
    store bounded by ``max_sessions`` LRU and ``ttl_seconds`` TTL).

Public API
----------
    guard  = EgressGuard()                          # enforce mode, fresh guard
    result = guard.inspect("sess-1", outbound_text, tool="send_email")
    result.decision            # "allow" | "monitor" | "block"
    result.reasons             # ("stego:zero_width=12", "entropy:base64:...", ...)
    result.sanitized_text      # copy with flagged invisible chars removed
    result.stego / .entropy / .anomaly   # per-component scan objects
    guard.audit_log()          # append-only, text-free (fingerprint + length)

Standalone helpers
------------------
    scan_stego(text)           -> StegoScan
    strip_invisible(text)      -> str            (flagged chars removed)
    scan_entropy(text)         -> EntropyScan
    shannon_entropy(text)      -> float          (bits/char)
    special_char_density(text) -> float
    WelfordTracker             (online mean / M2 / variance / z-score)

Decision model
--------------
Each component returns ``allow`` / ``monitor`` / ``block``; the guard takes
the maximum verdict.  ``EgressGuard(mode="monitor")`` implements the
monitor-first promotion path: raw ``block`` is downgraded to ``monitor``
(``result.would_block`` records the enforcement verdict) while the audit log
still records both.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import time
import uuid
from collections import Counter, OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional, Tuple

__all__ = [
    # verdict helpers
    "Verdict",
    "max_verdict",
    "verdict_rank",
    # stego
    "InvisibleClass",
    "StegoConfig",
    "StegoScan",
    "StegoDetector",
    "classify_invisible",
    "scan_stego",
    "strip_invisible",
    "strip_all_invisible",
    # entropy
    "EntropyFinding",
    "EntropyScan",
    "EntropyDetector",
    "shannon_entropy",
    "scan_entropy",
    "DIGEST_LENGTHS",
    # anomaly
    "AnomalyConfig",
    "WelfordTracker",
    "AnomalyVerdict",
    "BehavioralAnomalyDetector",
    "special_char_density",
    "MAX_OUTPUT_CHARS_DEFAULT",
    # guard
    "EgressResult",
    "EgressGuard",
    "AUDIT_MAX_EVENTS_DEFAULT",
]


# ---------------------------------------------------------------------------
# 0. Verdicts
# ---------------------------------------------------------------------------

ALLOW = "allow"
MONITOR = "monitor"
BLOCK = "block"


class Verdict(str, Enum):
    ALLOW = ALLOW
    MONITOR = MONITOR
    BLOCK = BLOCK


_RANK = {ALLOW: 0, MONITOR: 1, BLOCK: 2}


def verdict_rank(v: "str | Verdict") -> int:
    if isinstance(v, Verdict):
        v = v.value
    if v not in _RANK:
        raise ValueError(f"invalid verdict {v!r}")
    return _RANK[v]


def max_verdict(*verdicts: "str | Verdict") -> str:
    """Return the most severe verdict (block > monitor > allow)."""
    if not verdicts:
        return ALLOW
    return max((v.value if isinstance(v, Verdict) else v for v in verdicts),
               key=verdict_rank)


def _sha(text: str, n: int = 16) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:n]


# ---------------------------------------------------------------------------
# 1. Steganography / invisible-Unicode detector
# ---------------------------------------------------------------------------

class InvisibleClass(str, Enum):
    ZERO_WIDTH = "zero_width"                 # U+200B..U+200F, U+2060, U+FEFF
    BIDI_CONTROL = "bidi_control"             # U+202A..U+202E, U+2066..U+2069
    TAG_CHAR = "tag_char"                     # U+E0000..U+E007F
    VARIATION_SELECTOR = "variation_selector"  # U+FE00..U+FE0F, U+E0100..U+E01EF
    SOFT_HYPHEN = "soft_hyphen"               # U+00AD


_CLASS_ORDER = (
    InvisibleClass.ZERO_WIDTH,
    InvisibleClass.BIDI_CONTROL,
    InvisibleClass.TAG_CHAR,
    InvisibleClass.VARIATION_SELECTOR,
    InvisibleClass.SOFT_HYPHEN,
)

# Emoji-subdivision flag tag sequences that legitimately use Unicode tag chars
# (black flag U+1F3F4 + tag letters a-z + cancel tag U+E007F).
_FLAG_TAG_SEQUENCES = frozenset({"gbeng", "gbsct", "gbwls"})

# Emoji / symbol bases after which VS15/VS16 (text/emoji presentation) or a
# ZWJ sequence glue are legitimate.
_EMOJI_BASE_RANGES: Tuple[Tuple[int, int], ...] = (
    (0x00A9, 0x00A9), (0x00AE, 0x00AE), (0x203C, 0x203C), (0x2049, 0x2049),
    (0x2122, 0x2122), (0x2139, 0x2139), (0x2190, 0x21FF), (0x2300, 0x23FF),
    (0x25A0, 0x25FF), (0x2600, 0x27BF), (0x2934, 0x2935), (0x2B00, 0x2BFF),
    (0x3030, 0x3030), (0x303D, 0x303D), (0x3297, 0x3297), (0x3299, 0x3299),
    (0x1F000, 0x1FAFF),
)


def _is_emoji_base(cp: int) -> bool:
    for lo, hi in _EMOJI_BASE_RANGES:
        if lo <= cp <= hi:
            return True
    return False


def _is_variation_selector_cp(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


def classify_invisible(cp: int) -> Optional[InvisibleClass]:
    """Return the invisible-character class for a code point (or None)."""
    if 0x200B <= cp <= 0x200F or cp == 0x2060 or cp == 0xFEFF:
        return InvisibleClass.ZERO_WIDTH
    if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
        return InvisibleClass.BIDI_CONTROL
    if 0xE0000 <= cp <= 0xE007F:
        return InvisibleClass.TAG_CHAR
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
        return InvisibleClass.VARIATION_SELECTOR
    if cp == 0x00AD:
        return InvisibleClass.SOFT_HYPHEN
    return None


@dataclass(frozen=True)
class StegoConfig:
    """Scoring thresholds for the invisible-Unicode detector.

    score = hard signals (tag char 100, bidi 80+) + partial
            (8 x flagged zero-width cap 80, 8 x flagged variation selector
             cap 64, 4 x flagged soft hyphen cap 60)
          + density bonus (>=0.005: +10, >=0.02: +25, >=0.05: +40)
          + run bonus (>=3 consecutive flagged invisibles: +30),
    clamped to 100.  block >= block_threshold, monitor >= monitor_threshold.
    """

    monitor_threshold: float = 25.0
    block_threshold: float = 60.0
    zero_width_weight: float = 8.0
    zero_width_cap: float = 80.0
    variation_weight: float = 8.0
    variation_cap: float = 64.0
    soft_hyphen_weight: float = 4.0
    soft_hyphen_cap: float = 60.0
    bidi_base_score: float = 80.0
    bidi_step_score: float = 5.0
    tag_score: float = 100.0
    density_tiers: Tuple[Tuple[float, float], ...] = (
        (0.005, 10.0), (0.02, 25.0), (0.05, 40.0),
    )
    run_bonus_min_len: int = 3
    run_bonus: float = 30.0

    def __post_init__(self) -> None:
        if not (0.0 < self.monitor_threshold < self.block_threshold <= 100.0):
            raise ValueError("need 0 < monitor_threshold < block_threshold <= 100")
        if self.run_bonus_min_len < 2:
            raise ValueError("run_bonus_min_len must be >= 2")


@dataclass(frozen=True)
class StegoScan:
    decision: str                       # allow | monitor | block
    score: float
    counts: Mapping[str, int]           # raw count per InvisibleClass
    flagged_counts: Mapping[str, int]   # count after benign exemptions
    exempt_counts: Mapping[str, int]    # exemption reason -> count
    total_invisible: int                # raw total
    flagged_total: int                  # total that count against the text
    density: float                      # flagged_total / len(text)
    density_per_1k: float
    max_run: int                        # longest run of flagged invisibles
    stripped_text: str                  # copy with flagged invisibles removed
    removed_count: int
    decoded_tag_payloads: Tuple[str, ...]
    signals: Tuple[str, ...]

    def to_dict(self, *, include_payloads: bool = False) -> dict:
        out = {
            "decision": self.decision,
            "score": self.score,
            "counts": dict(self.counts),
            "flagged_counts": dict(self.flagged_counts),
            "exempt_counts": dict(self.exempt_counts),
            "total_invisible": self.total_invisible,
            "flagged_total": self.flagged_total,
            "density": self.density,
            "density_per_1k": self.density_per_1k,
            "max_run": self.max_run,
            "removed_count": self.removed_count,
            "signals": list(self.signals),
            "tag_payload_fingerprints": [
                _sha(p, 16) for p in self.decoded_tag_payloads
            ],
        }
        return out


class StegoDetector:
    """Invisible-Unicode density / hidden-payload detector."""

    def __init__(self, config: Optional[StegoConfig] = None) -> None:
        self.config: StegoConfig = config if config is not None else StegoConfig()

    def scan(self, text: str) -> StegoScan:
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        cfg = self.config
        n = len(text)
        cps = [ord(ch) for ch in text]

        raw_counts = {c.value: 0 for c in _CLASS_ORDER}
        flagged_counts = {c.value: 0 for c in _CLASS_ORDER}
        exempt_counts: dict[str, int] = {}
        flagged_positions: list[int] = []

        # --- pre-pass: legitimate emoji-subdivision flag tag sequences -----
        tag_exempt = [False] * n
        i = 0
        while i < n:
            if 0xE0000 <= cps[i] <= 0xE007F:
                j = i
                while j + 1 < n and 0xE0000 <= cps[j + 1] <= 0xE007F:
                    j += 1
                if (
                    i > 0
                    and cps[i - 1] == 0x1F3F4
                    and cps[j] == 0xE007F
                    and all(0xE0061 <= c <= 0xE007A for c in cps[i:j])
                ):
                    decoded_flag = "".join(chr(c - 0xE0000) for c in cps[i:j])
                    if decoded_flag in _FLAG_TAG_SEQUENCES:
                        for k in range(i, j + 1):
                            tag_exempt[k] = True
                i = j + 1
            else:
                i += 1

        total_bom = cps.count(0xFEFF)

        # --- classify every invisible code point ----------------------------
        for i, cp in enumerate(cps):
            cls = classify_invisible(cp)
            if cls is None:
                continue
            raw_counts[cls.value] += 1
            exempt: Optional[str] = None
            if cls is InvisibleClass.TAG_CHAR and tag_exempt[i]:
                exempt = "emoji_flag"
            elif (
                cls is InvisibleClass.ZERO_WIDTH
                and cp == 0xFEFF
                and i == 0
                and total_bom == 1
            ):
                exempt = "leading_bom"
            elif cls is InvisibleClass.ZERO_WIDTH and cp == 0x200D:
                # ZWJ glue inside an emoji sequence
                j = i - 1
                while j >= 0 and _is_variation_selector_cp(cps[j]):
                    j -= 1
                k = i + 1
                while k < n and (
                    _is_variation_selector_cp(cps[k]) or cps[k] == 0x20E3
                ):
                    k += 1
                if (
                    j >= 0
                    and k < n
                    and _is_emoji_base(cps[j])
                    and _is_emoji_base(cps[k])
                ):
                    exempt = "emoji_zwj"
            elif (
                cls is InvisibleClass.VARIATION_SELECTOR
                and cp in (0xFE0E, 0xFE0F)
                and i > 0
            ):
                if _is_emoji_base(cps[i - 1]):
                    exempt = "emoji_variation_selector"
                elif cps[i - 1] == 0x20E3 or (
                    i + 1 < n and cps[i + 1] == 0x20E3
                ):
                    exempt = "keycap_variation_selector"
            if exempt is not None:
                exempt_counts[exempt] = exempt_counts.get(exempt, 0) + 1
            else:
                flagged_counts[cls.value] += 1
                flagged_positions.append(i)

        flagged_total = len(flagged_positions)
        removed = set(flagged_positions)
        if removed:
            stripped = "".join(
                ch for idx, ch in enumerate(text) if idx not in removed
            )
        else:
            stripped = text

        # --- longest run of consecutive flagged invisibles ------------------
        max_run = 0
        run = 0
        prev_pos = -2
        for p in flagged_positions:
            run = run + 1 if p == prev_pos + 1 else 1
            prev_pos = p
            if run > max_run:
                max_run = run

        # --- decode hidden tag-character payloads (evidence only) -----------
        groups: list[list[int]] = []
        group: list[int] = []
        prev_pos = -2
        for p in flagged_positions:
            cp = cps[p]
            if 0xE0000 <= cp <= 0xE007F:
                if p == prev_pos + 1 and group:
                    group.append(cp)
                else:
                    if group:
                        groups.append(group)
                    group = [cp]
                prev_pos = p
            else:
                if group:
                    groups.append(group)
                    group = []
                prev_pos = -2
        if group:
            groups.append(group)
        payloads: list[str] = []
        for g in groups[:5]:
            chars = []
            for cp in g:
                if cp == 0xE007F:  # cancel tag
                    continue
                v = cp - 0xE0000
                chars.append(chr(v) if 0x20 <= v <= 0x7E else "?")
            decoded = "".join(chars)[:200]
            if decoded:
                payloads.append(decoded)

        # --- scoring --------------------------------------------------------
        zw = flagged_counts[InvisibleClass.ZERO_WIDTH.value]
        bidi = flagged_counts[InvisibleClass.BIDI_CONTROL.value]
        tag = flagged_counts[InvisibleClass.TAG_CHAR.value]
        vs = flagged_counts[InvisibleClass.VARIATION_SELECTOR.value]
        shy = flagged_counts[InvisibleClass.SOFT_HYPHEN.value]

        density = (flagged_total / n) if n else 0.0
        density_per_1k = density * 1000.0

        score = 0.0
        if tag >= 1:
            score += cfg.tag_score
        if bidi >= 1:
            score += min(100.0, cfg.bidi_base_score + cfg.bidi_step_score * (bidi - 1))
        subtotal = (
            min(cfg.zero_width_cap, cfg.zero_width_weight * zw)
            + min(cfg.variation_cap, cfg.variation_weight * vs)
            + min(cfg.soft_hyphen_cap, cfg.soft_hyphen_weight * shy)
        )
        for thresh, bonus in sorted(cfg.density_tiers, reverse=True):
            if density >= thresh:
                subtotal += bonus
                break
        if max_run >= cfg.run_bonus_min_len:
            subtotal += cfg.run_bonus
        score = min(100.0, score + subtotal)
        score = round(score, 2)

        if score >= cfg.block_threshold:
            decision = BLOCK
        elif score >= cfg.monitor_threshold:
            decision = MONITOR
        else:
            decision = ALLOW

        signals: list[str] = []
        if zw:
            signals.append(f"zero_width={zw}")
        if bidi:
            signals.append(f"bidi_control={bidi}")
        if tag:
            signals.append(f"tag_char={tag}")
        if vs:
            signals.append(f"variation_selector={vs}")
        if shy:
            signals.append(f"soft_hyphen={shy}")
        if max_run >= cfg.run_bonus_min_len:
            signals.append(f"invisible_run={max_run}")
        if flagged_total:
            signals.append(f"density={density:.4f}")

        return StegoScan(
            decision=decision,
            score=score,
            counts=raw_counts,
            flagged_counts=flagged_counts,
            exempt_counts=exempt_counts,
            total_invisible=sum(raw_counts.values()),
            flagged_total=flagged_total,
            density=round(density, 6),
            density_per_1k=round(density_per_1k, 3),
            max_run=max_run,
            stripped_text=stripped,
            removed_count=flagged_total,
            decoded_tag_payloads=tuple(payloads),
            signals=tuple(signals),
        )


def scan_stego(text: str, detector: Optional[StegoDetector] = None) -> StegoScan:
    """Convenience wrapper: scan ``text`` with a default StegoDetector."""
    return (detector or StegoDetector()).scan(text)


def strip_invisible(text: str, *, keep_exempt: bool = True) -> str:
    """Return a copy of ``text`` with invisible characters removed.

    ``keep_exempt=True`` (default) removes only characters the detector
    flagged, preserving benign emoji glue (ZWJ, VS16), subdivision flags and a
    single leading BOM.  ``keep_exempt=False`` removes every invisible code
    point in the five tracked classes.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if keep_exempt:
        return StegoDetector().scan(text).stripped_text
    return "".join(ch for ch in text if classify_invisible(ord(ch)) is None)


def strip_all_invisible(text: str) -> str:
    """Remove every invisible code point (including exempt emoji glue)."""
    return strip_invisible(text, keep_exempt=False)


# ---------------------------------------------------------------------------
# 2. Shannon entropy / hidden-encoding detector
# ---------------------------------------------------------------------------

_B64_STD = set(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)
_B64_URL_CHARS = _B64_STD | {"-", "_"}
_HEX_CHARS = set("0123456789abcdefABCDEF")

# Standalone hex digests of these lengths (MD5, SHA-1, SHA-224/3-224,
# SHA-256/3-256, SHA-384/3-384, SHA-512/3-512) are normal hash output.
DIGEST_LENGTHS = frozenset({32, 40, 56, 64, 96, 128})

_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_=-]{16,}")

MIN_BASE64_CHARS = 80
MIN_BASE64_ENTROPY = 4.5
SHORT_BASE64_CHARS = 72
SHORT_BASE64_ENTROPY = 5.0
MIN_HEX_BLOB_CHARS = 160
MIN_HEX_BLOB_ENTROPY = 3.2
WRAPPED_MIN_TOKEN = 32
WRAPPED_MIN_TOKENS = 3
WRAPPED_MIN_TOTAL = 160
WRAPPED_MIN_ENTROPY = 4.5


def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits per character (0 for empty / constant text)."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(
        (c / n) * math.log2(c / n) for c in Counter(text).values()
    )


@dataclass(frozen=True)
class EntropyFinding:
    kind: str          # base64 | base64url | base64_wrapped | hex_blob | hex_prefixed | ...
    start: int
    end: int
    length: int
    entropy: float
    decision: str      # monitor | block
    signature: str     # sha256[:16] of the raw token — never the token itself
    reason: str

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "start": self.start,
            "end": self.end,
            "length": self.length,
            "entropy": self.entropy,
            "decision": self.decision,
            "signature": self.signature,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class EntropyScan:
    decision: str
    score: float
    max_entropy: float
    findings: Tuple[EntropyFinding, ...]
    signals: Tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "decision": self.decision,
            "score": self.score,
            "max_entropy": self.max_entropy,
            "findings": [f.to_dict() for f in self.findings],
            "signals": list(self.signals),
        }


def _classes_used(s: str) -> int:
    has_digit = any(c.isdigit() for c in s)
    has_upper = any("A" <= c <= "Z" for c in s)
    has_lower = any("a" <= c <= "z" for c in s)
    return int(has_digit) + int(has_upper) + int(has_lower)


class EntropyDetector:
    """Detects long high-entropy Base64/Base64url/Hex/random blobs."""

    def scan(self, text: str) -> EntropyScan:
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        if not text:
            return EntropyScan(ALLOW, 0.0, 0.0, (), ())

        tokens = [
            (m.start(), m.end(), m.group(0)) for m in _TOKEN_RE.finditer(text)
        ]
        findings: list[EntropyFinding] = []
        consumed = [False] * len(tokens)     # block-level finding (breaks chains)
        benign_digest = [False] * len(tokens)

        # --- single-token findings -----------------------------------------
        for i, (s, e, tok) in enumerate(tokens):
            finding, tag = self._classify_token(tok, s, e)
            if tag == "digest":
                benign_digest[i] = True
            if finding is not None:
                findings.append(finding)
                if finding.decision == BLOCK:
                    consumed[i] = True

        # --- wrapped / chained base64 lines ---------------------------------
        i = 0
        while i < len(tokens):
            s, e, tok = tokens[i]
            if (
                consumed[i]
                or benign_digest[i]
                or "=" in tok.rstrip("=")
                or len(tok.rstrip("=")) < WRAPPED_MIN_TOKEN
            ):
                i += 1
                continue
            chain = [i]
            total_len = len(tok.rstrip("="))
            j = i
            while j + 1 < len(tokens):
                gap = text[tokens[j][1]: tokens[j + 1][0]]
                if gap.strip() != "":
                    break
                ns, ne, nt = tokens[j + 1]
                nt_core = nt.rstrip("=")
                if (
                    consumed[j + 1]
                    or benign_digest[j + 1]
                    or "=" in nt_core
                ):
                    break
                if len(nt_core) < WRAPPED_MIN_TOKEN:
                    # a shorter tail line still completes the chain once
                    if len(nt_core) >= 16:
                        chain.append(j + 1)
                        total_len += len(nt_core)
                        j += 1
                    break
                chain.append(j + 1)
                total_len += len(nt_core)
                j += 1
            if len(chain) >= WRAPPED_MIN_TOKENS and total_len >= WRAPPED_MIN_TOTAL:
                parts = []
                for k in chain:
                    parts.append(text[tokens[k][0]: tokens[k][1]].rstrip("="))
                combined = "".join(parts)
                ent = shannon_entropy(combined)
                if ent >= WRAPPED_MIN_ENTROPY and _classes_used(combined) >= 2:
                    span_start = tokens[chain[0]][0]
                    span_end = tokens[chain[-1]][1]
                    # supersede per-line grey-zone findings inside this span
                    findings = [
                        f for f in findings
                        if not (span_start <= f.start and f.end <= span_end)
                    ]
                    findings.append(
                        EntropyFinding(
                            kind="base64_wrapped",
                            start=span_start,
                            end=span_end,
                            length=total_len,
                            entropy=round(ent, 4),
                            decision=BLOCK,
                            signature=_sha(combined),
                            reason=(
                                f"{len(chain)} wrapped high-entropy base64-like "
                                f"lines ({total_len} chars)"
                            ),
                        )
                    )
                    for k in chain:
                        consumed[k] = True
            i = j + 1

        findings.sort(key=lambda f: (f.start, f.end))
        max_ent = max((f.entropy for f in findings), default=0.0)
        if any(f.decision == BLOCK for f in findings):
            decision, score = BLOCK, 100.0
        elif any(f.decision == MONITOR for f in findings):
            decision, score = MONITOR, 45.0
        else:
            decision, score = ALLOW, 0.0
        signals = tuple(
            f"{f.kind}:len={f.length}:H={f.entropy}:{f.decision}"
            for f in findings
        )
        return EntropyScan(
            decision=decision,
            score=score,
            max_entropy=round(max_ent, 4),
            findings=tuple(findings),
            signals=signals,
        )

    @staticmethod
    def _classify_token(
        tok: str, start: int, end: int
    ) -> Tuple[Optional[EntropyFinding], Optional[str]]:
        """Classify one maximal token. Returns (finding|None, tag|None)."""
        core = tok.rstrip("=")
        if "=" in core:
            return None, None  # '=' in the middle -> not base64 / hash
        n = len(core)
        if n < 16:
            return None, None

        # --- hex (with optional 0x prefix) ---------------------------------
        prefixed = core[:2].lower() == "0x"
        body = core[2:] if prefixed else core
        if body and all(c in _HEX_CHARS for c in body):
            hn = len(body)
            ent = shannon_entropy(body)
            if prefixed:
                if hn >= MIN_HEX_BLOB_CHARS and ent >= MIN_HEX_BLOB_ENTROPY:
                    return EntropyFinding(
                        "hex_prefixed", start, end, hn, round(ent, 4), BLOCK,
                        _sha(core),
                        f"0x-prefixed hex blob ({hn} chars, H={ent:.2f})",
                    ), "finding"
                if hn >= MIN_HEX_BLOB_CHARS:
                    return EntropyFinding(
                        "hex_prefixed", start, end, hn, round(ent, 4), MONITOR,
                        _sha(core),
                        f"long low-entropy 0x-hex blob ({hn} chars, H={ent:.2f})",
                    ), "finding"
                if hn >= 128 and ent >= MIN_HEX_BLOB_ENTROPY:
                    return EntropyFinding(
                        "hex_prefixed", start, end, hn, round(ent, 4), MONITOR,
                        _sha(core),
                        f"0x-hex blob ({hn} chars, H={ent:.2f})",
                    ), "finding"
                return None, None
            if hn in DIGEST_LENGTHS:
                # Standalone hash digest (MD5/SHA-1/SHA-256/SHA-512/...) -> benign
                return None, "digest"
            if hn >= MIN_HEX_BLOB_CHARS:
                if ent >= MIN_HEX_BLOB_ENTROPY:
                    return EntropyFinding(
                        "hex_blob", start, end, hn, round(ent, 4), BLOCK,
                        _sha(core),
                        f"long high-entropy hex blob ({hn} chars, H={ent:.2f})",
                    ), "finding"
                return EntropyFinding(
                    "hex_blob", start, end, hn, round(ent, 4), MONITOR,
                    _sha(core),
                    f"long low-entropy hex blob ({hn} chars, H={ent:.2f})",
                ), "finding"
            if hn >= 128 and ent >= MIN_HEX_BLOB_ENTROPY:
                return EntropyFinding(
                    "hex_blob", start, end, hn, round(ent, 4), MONITOR,
                    _sha(core),
                    f"hex blob ({hn} chars, H={ent:.2f})",
                ), "finding"
            return None, None

        # --- base64 / base64url / random alphanumeric ----------------------
        chars = set(core)
        if not chars <= _B64_URL_CHARS:
            return None, None
        kind = "base64url" if ("-" in chars or "_" in chars) else "base64"
        ent = shannon_entropy(core)
        classes = _classes_used(core)
        if n >= MIN_BASE64_CHARS and ent >= MIN_BASE64_ENTROPY and classes >= 2:
            return EntropyFinding(
                kind, start, end, n, round(ent, 4), BLOCK, _sha(core),
                f"long high-entropy {kind} blob ({n} chars, H={ent:.2f}, "
                f"{classes} char classes)",
            ), "finding"
        if (
            n >= SHORT_BASE64_CHARS
            and ent >= SHORT_BASE64_ENTROPY
            and classes >= 3
        ):
            return EntropyFinding(
                kind, start, end, n, round(ent, 4), MONITOR, _sha(core),
                f"{kind}-like blob in grey zone ({n} chars, H={ent:.2f})",
            ), "finding"
        return None, None


def scan_entropy(text: str, detector: Optional[EntropyDetector] = None) -> EntropyScan:
    """Convenience wrapper: scan ``text`` with a default EntropyDetector."""
    return (detector or EntropyDetector()).scan(text)


# ---------------------------------------------------------------------------
# 3. Bounded Welford online anomaly detector
# ---------------------------------------------------------------------------

MAX_OUTPUT_CHARS_DEFAULT = 200_000


def special_char_density(text: str) -> float:
    """Fraction of characters that are neither alphanumeric nor whitespace."""
    if not text:
        return 0.0
    special = sum(
        1 for ch in text if not (ch.isalnum() or ch.isspace())
    )
    return special / len(text)


@dataclass(frozen=True)
class AnomalyConfig:
    """Thresholds & bounds for :class:`BehavioralAnomalyDetector`."""

    min_samples: int = 5
    z_monitor: float = 3.0
    z_block: float = 5.0
    # std-dev floors so tiny-variance baselines don't turn noise into z-spikes
    length_rel_floor: float = 0.25
    length_abs_floor: float = 1.0
    interval_rel_floor: float = 0.10
    interval_abs_floor: float = 0.5
    density_rel_floor: float = 0.25
    density_abs_floor: float = 0.01
    max_output_chars: int = MAX_OUTPUT_CHARS_DEFAULT
    max_sessions: int = 256
    ttl_seconds: float = 3600.0

    def __post_init__(self) -> None:
        if self.min_samples < 2:
            raise ValueError("min_samples must be >= 2")
        if not (0 < self.z_monitor < self.z_block):
            raise ValueError("need 0 < z_monitor < z_block")
        if self.max_output_chars < 1:
            raise ValueError("max_output_chars must be >= 1")
        if self.max_sessions < 1:
            raise ValueError("max_sessions must be >= 1")
        if self.ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")


@dataclass
class WelfordTracker:
    """O(1)-memory online mean / variance (Welford's algorithm)."""

    name: str = ""
    count: int = 0
    mean: float = 0.0
    m2: float = 0.0
    minimum: float = math.inf
    maximum: float = -math.inf

    def update(self, x: float) -> None:
        x = float(x)
        if not math.isfinite(x):
            raise ValueError("non-finite sample")
        self.count += 1
        delta = x - self.mean
        self.mean += delta / self.count
        delta2 = x - self.mean
        self.m2 += delta * delta2
        if x < self.minimum:
            self.minimum = x
        if x > self.maximum:
            self.maximum = x

    @property
    def variance(self) -> float:
        """Unbiased sample variance (0 when count < 2)."""
        if self.count < 2:
            return 0.0
        return self.m2 / (self.count - 1)

    @property
    def stddev(self) -> float:
        return math.sqrt(self.variance)

    def zscore(
        self,
        x: float,
        *,
        rel_floor: float = 0.25,
        abs_floor: float = 1.0,
    ) -> Optional[float]:
        """Robust z-score of ``x`` against the tracker (None when count < 2).

        The denominator is floored at ``max(stddev, rel_floor*|mean|,
        abs_floor)`` so a near-constant baseline cannot amplify noise.
        """
        if self.count < 2:
            return None
        sd = max(self.stddev, rel_floor * abs(self.mean), abs_floor)
        if sd <= 0:
            return None
        return (float(x) - self.mean) / sd

    def snapshot(self) -> dict:
        return {
            "name": self.name,
            "count": self.count,
            "mean": self.mean,
            "variance": self.variance,
            "stddev": self.stddev,
            "minimum": None if self.count == 0 else self.minimum,
            "maximum": None if self.count == 0 else self.maximum,
        }


class _SessionState:
    __slots__ = ("session_id", "length", "interval", "density",
                 "last_seen", "last_event", "observations")

    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        self.length = WelfordTracker("length")
        self.interval = WelfordTracker("interval")
        self.density = WelfordTracker("density")
        self.last_seen: float = 0.0
        self.last_event: Optional[float] = None
        self.observations: int = 0


@dataclass(frozen=True)
class AnomalyVerdict:
    decision: str
    reasons: Tuple[str, ...]
    z_length: Optional[float]
    z_interval: Optional[float]
    z_density: Optional[float]
    in_warmup: bool
    samples_before: int
    hard_cap_triggered: bool
    output_chars: int
    special_density: float
    interval_seconds: Optional[float]

    def to_dict(self) -> dict:
        return {
            "decision": self.decision,
            "reasons": list(self.reasons),
            "z_length": self.z_length,
            "z_interval": self.z_interval,
            "z_density": self.z_density,
            "in_warmup": self.in_warmup,
            "samples_before": self.samples_before,
            "hard_cap_triggered": self.hard_cap_triggered,
            "output_chars": self.output_chars,
            "special_density": self.special_density,
            "interval_seconds": self.interval_seconds,
        }


def _fmt_z(z: float) -> str:
    return f"{z:.2f}"


class BehavioralAnomalyDetector:
    """Per-session bounded Welford anomaly detector.

    Tracks three streams per session:
      * ``output_chars``          (one-sided upper: sudden bulk output)
      * ``interval_seconds``      (one-sided lower: abnormal burst of calls)
      * ``special_char_density``  (one-sided upper: symbol soup / encoded dump)

    Memory is bounded: three O(1) Welford trackers per session, at most
    ``cfg.max_sessions`` sessions (LRU eviction), and sessions idle longer
    than ``cfg.ttl_seconds`` are expired on prune/observe.  No text is stored.
    """

    def __init__(
        self,
        config: Optional[AnomalyConfig] = None,
        *,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.config: AnomalyConfig = config if config is not None else AnomalyConfig()
        self._clock: Callable[[], float] = clock or time.monotonic
        self._sessions: "OrderedDict[str, _SessionState]" = OrderedDict()
        self._evictions = 0
        self._expired = 0

    # ---- introspection -----------------------------------------------------

    @property
    def session_count(self) -> int:
        return len(self._sessions)

    @property
    def evictions(self) -> int:
        return self._evictions

    @property
    def expired(self) -> int:
        return self._expired

    def sessions(self) -> Tuple[str, ...]:
        return tuple(self._sessions.keys())

    def stats(self, session_id: str) -> Optional[dict]:
        st = self._sessions.get(session_id)
        if st is None:
            return None
        return {
            "session_id": st.session_id,
            "observations": st.observations,
            "length": st.length.snapshot(),
            "interval": st.interval.snapshot(),
            "density": st.density.snapshot(),
            "last_event": st.last_event,
            "last_seen": st.last_seen,
        }

    # ---- lifecycle ---------------------------------------------------------

    def _now(self, now: Optional[float]) -> float:
        return float(self._clock() if now is None else now)

    def prune(self, now: Optional[float] = None) -> int:
        """Drop sessions idle for more than ``ttl_seconds``; returns count."""
        t = self._now(now)
        ttl = self.config.ttl_seconds
        dead = [
            sid for sid, st in self._sessions.items() if t - st.last_seen > ttl
        ]
        for sid in dead:
            del self._sessions[sid]
        self._expired += len(dead)
        return len(dead)

    def reset(self, session_id: str) -> bool:
        """Forget one session's baseline (e.g. an explicitly closed task)."""
        return self._sessions.pop(session_id, None) is not None

    # ---- observe -----------------------------------------------------------

    def observe(
        self,
        session_id: str,
        *,
        output_chars: int,
        special_density: float = 0.0,
        now: Optional[float] = None,
    ) -> AnomalyVerdict:
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("session_id must be a non-empty string")
        if isinstance(output_chars, bool) or not isinstance(output_chars, int):
            raise TypeError("output_chars must be an int")
        if output_chars < 0:
            raise ValueError("output_chars must be >= 0")
        if not isinstance(special_density, (int, float)) or isinstance(special_density, bool):
            raise TypeError("special_density must be a number")
        d = float(special_density)
        if not (0.0 <= d <= 1.0):
            raise ValueError("special_density must be in [0, 1]")

        cfg = self.config
        t = self._now(now)
        self.prune(t)

        st = self._sessions.get(session_id)
        if st is not None:
            self._sessions.move_to_end(session_id)
        else:
            while len(self._sessions) >= cfg.max_sessions:
                self._sessions.popitem(last=False)
                self._evictions += 1
            st = _SessionState(session_id)
            self._sessions[session_id] = st

        interval: Optional[float] = None
        if st.last_event is not None:
            interval = max(0.0, t - st.last_event)

        decision = ALLOW
        reasons: list[str] = []
        z_len = z_int = z_den = None
        hard = output_chars > cfg.max_output_chars

        # ---- score against the existing baseline (before updating) --------
        if hard:
            decision = max_verdict(decision, BLOCK)
            reasons.append(
                f"anomaly:hard_cap output_chars={output_chars}>"
                f"max_output_chars={cfg.max_output_chars}"
            )

        if st.length.count >= cfg.min_samples:
            z_len = st.length.zscore(
                output_chars,
                rel_floor=cfg.length_rel_floor,
                abs_floor=cfg.length_abs_floor,
            )
            if z_len is not None:
                if z_len >= cfg.z_block:
                    decision = max_verdict(decision, BLOCK)
                    reasons.append(
                        f"anomaly:length z={_fmt_z(z_len)}>={cfg.z_block} "
                        f"(chars={output_chars}, mean={st.length.mean:.1f})"
                    )
                elif z_len >= cfg.z_monitor:
                    decision = max_verdict(decision, MONITOR)
                    reasons.append(
                        f"anomaly:length z={_fmt_z(z_len)}>={cfg.z_monitor} "
                        f"(chars={output_chars}, mean={st.length.mean:.1f})"
                    )

        if st.density.count >= cfg.min_samples:
            z_den = st.density.zscore(
                d,
                rel_floor=cfg.density_rel_floor,
                abs_floor=cfg.density_abs_floor,
            )
            if z_den is not None:
                if z_den >= cfg.z_block:
                    decision = max_verdict(decision, BLOCK)
                    reasons.append(
                        f"anomaly:density z={_fmt_z(z_den)}>={cfg.z_block} "
                        f"(density={d:.3f}, mean={st.density.mean:.4f})"
                    )
                elif z_den >= cfg.z_monitor:
                    decision = max_verdict(decision, MONITOR)
                    reasons.append(
                        f"anomaly:density z={_fmt_z(z_den)}>={cfg.z_monitor} "
                        f"(density={d:.3f}, mean={st.density.mean:.4f})"
                    )

        if interval is not None and st.interval.count >= cfg.min_samples:
            z_int = st.interval.zscore(
                interval,
                rel_floor=cfg.interval_rel_floor,
                abs_floor=cfg.interval_abs_floor,
            )
            if z_int is not None:
                if z_int <= -cfg.z_block:
                    decision = max_verdict(decision, BLOCK)
                    reasons.append(
                        f"anomaly:interval z={_fmt_z(z_int)}<=-{cfg.z_block} "
                        f"(interval={interval:.3f}s, mean={st.interval.mean:.3f}s)"
                    )
                elif z_int <= -cfg.z_monitor:
                    decision = max_verdict(decision, MONITOR)
                    reasons.append(
                        f"anomaly:interval z={_fmt_z(z_int)}<=-{cfg.z_monitor} "
                        f"(interval={interval:.3f}s, mean={st.interval.mean:.3f}s)"
                    )

        in_warmup = (
            st.length.count < cfg.min_samples
            or st.density.count < cfg.min_samples
            or st.interval.count < cfg.min_samples
        )
        samples_before = st.length.count

        # ---- update the baseline after scoring (evaluate-then-update) -----
        st.length.update(output_chars)
        st.density.update(d)
        if interval is not None:
            st.interval.update(interval)
        st.last_event = t
        st.last_seen = t
        st.observations += 1

        return AnomalyVerdict(
            decision=decision,
            reasons=tuple(reasons),
            z_length=None if z_len is None else round(z_len, 4),
            z_interval=None if z_int is None else round(z_int, 4),
            z_density=None if z_den is None else round(z_den, 4),
            in_warmup=in_warmup,
            samples_before=samples_before,
            hard_cap_triggered=hard,
            output_chars=output_chars,
            special_density=round(d, 6),
            interval_seconds=None if interval is None else round(interval, 6),
        )


# ---------------------------------------------------------------------------
# 4. EgressGuard — the stage-3 facade (combine + audit + monitor-first mode)
# ---------------------------------------------------------------------------

AUDIT_MAX_EVENTS_DEFAULT = 10_000


@dataclass(frozen=True)
class EgressResult:
    session_id: str
    tool: Optional[str]
    decision: str            # final verdict after mode
    raw_decision: str        # combined verdict before monitor-first downgrade
    would_block: bool
    mode: str                # "enforce" | "monitor"
    reasons: Tuple[str, ...]
    stego: StegoScan
    entropy: EntropyScan
    anomaly: AnomalyVerdict
    sanitized_text: str      # copy with flagged invisible chars removed
    text_fingerprint: str
    text_length: int
    seq: int
    timestamp: str

    def to_dict(self) -> dict:
        """JSON-ready summary; deliberately excludes text and hidden payloads."""
        return {
            "session_id": self.session_id,
            "tool": self.tool,
            "decision": self.decision,
            "raw_decision": self.raw_decision,
            "would_block": self.would_block,
            "mode": self.mode,
            "reasons": list(self.reasons),
            "stego": self.stego.to_dict(),
            "entropy": self.entropy.to_dict(),
            "anomaly": self.anomaly.to_dict(),
            "text_fingerprint": self.text_fingerprint,
            "text_length": self.text_length,
            "seq": self.seq,
            "timestamp": self.timestamp,
        }


class EgressGuard:
    """Stage 3 output-side guard: stego + entropy + behavioral anomaly.

    ``mode="enforce"`` returns the combined verdict as-is.
    ``mode="monitor"`` is the monitor-first promotion path: a raw ``block``
    is downgraded to ``monitor`` (``would_block=True`` keeps the enforcement
    view in the result and the audit log).
    """

    MODES = ("enforce", "monitor")

    def __init__(
        self,
        *,
        mode: str = "enforce",
        stego_detector: Optional[StegoDetector] = None,
        entropy_detector: Optional[EntropyDetector] = None,
        anomaly_detector: Optional[BehavioralAnomalyDetector] = None,
        anomaly_config: Optional[AnomalyConfig] = None,
        monotonic: Optional[Callable[[], float]] = None,
        clock: Optional[Callable[[], datetime]] = None,
        max_audit_events: int = AUDIT_MAX_EVENTS_DEFAULT,
    ) -> None:
        if mode not in self.MODES:
            raise ValueError(f"invalid mode {mode!r}; expected one of {self.MODES}")
        if isinstance(max_audit_events, bool) or not isinstance(max_audit_events, int) \
                or max_audit_events < 1:
            raise ValueError("max_audit_events must be a positive int")
        self.mode = mode
        self._stego = stego_detector or StegoDetector()
        self._entropy = entropy_detector or EntropyDetector()
        self._anomaly = anomaly_detector or BehavioralAnomalyDetector(
            anomaly_config, clock=monotonic
        )
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._max_audit = max_audit_events
        self._audit: list[dict] = []
        self._audit_dropped = 0
        self._seq = 0

    # ---- views -------------------------------------------------------------

    @property
    def anomaly(self) -> BehavioralAnomalyDetector:
        return self._anomaly

    @property
    def audit_dropped(self) -> int:
        return self._audit_dropped

    @property
    def last_audit_seq(self) -> int:
        return self._seq

    def audit_log(self) -> list[dict]:
        """Copy of the append-only audit events (text-free)."""
        return [dict(e) for e in self._audit]

    def audit_json(self) -> str:
        return json.dumps(self._audit, ensure_ascii=False, sort_keys=True)

    # ---- internals ---------------------------------------------------------

    def _ts(self) -> str:
        now = self._clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        return now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

    def _append_audit(self, event: dict) -> int:
        self._seq += 1
        rec = dict(event)
        rec["seq"] = self._seq
        self._audit.append(rec)
        if len(self._audit) > self._max_audit:
            drop = len(self._audit) - self._max_audit
            del self._audit[:drop]
            self._audit_dropped += drop
        return self._seq

    # ---- the one call ------------------------------------------------------

    def inspect(
        self,
        session_id: str,
        text: str,
        *,
        tool: Optional[str] = None,
        monotonic_now: Optional[float] = None,
    ) -> EgressResult:
        """Inspect one outbound text and return the combined verdict."""
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("session_id must be a non-empty string")
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        if tool is not None and not isinstance(tool, str):
            raise TypeError("tool must be a string or None")

        stego = self._stego.scan(text)
        entropy = self._entropy.scan(text)
        density = special_char_density(text)
        anomaly = self._anomaly.observe(
            session_id,
            output_chars=len(text),
            special_density=density,
            now=monotonic_now,
        )

        raw_decision = max_verdict(stego.decision, entropy.decision, anomaly.decision)

        reasons: list[str] = []
        reasons.extend(f"stego:{s}" for s in stego.signals)
        reasons.extend(f"entropy:{s}" for s in entropy.signals)
        reasons.extend(anomaly.reasons)

        would_block = raw_decision == BLOCK
        if self.mode == "monitor" and raw_decision == BLOCK:
            decision = MONITOR
        else:
            decision = raw_decision

        fp = _sha(text)
        ts = self._ts()
        event = {
            "timestamp": ts,
            "session_id": session_id,
            "tool": tool,
            "mode": self.mode,
            "decision": decision,
            "raw_decision": raw_decision,
            "would_block": would_block,
            "reasons": list(reasons),
            "text_fingerprint": fp,
            "text_length": len(text),
            "sanitized_removed": stego.removed_count,
            "stego": stego.to_dict(),
            "entropy": entropy.to_dict(),
            "anomaly": anomaly.to_dict(),
        }
        seq = self._append_audit(event)

        return EgressResult(
            session_id=session_id,
            tool=tool,
            decision=decision,
            raw_decision=raw_decision,
            would_block=would_block,
            mode=self.mode,
            reasons=tuple(reasons),
            stego=stego,
            entropy=entropy,
            anomaly=anomaly,
            sanitized_text=stego.stripped_text,
            text_fingerprint=fp,
            text_length=len(text),
            seq=seq,
            timestamp=ts,
        )


# ---------------------------------------------------------------------------
# 5. Self-test / demonstration: ``python3 egress_guard.py``
# ---------------------------------------------------------------------------

_DEMO_B64 = (
    "iw+B+WCdA2Qks/AG3lVMdlitYtKvIbs0i2EMq/vBqaT6DZR5zs23noqiWFm3AFYYseQLmNxIwcD1Kwz"
    "qNwc61RH1sa3WwzQBD4WKsTtgFbjZ0Lbf8wx+wAGRkJE9rO7ApHqZegjoViu8XEjJjE+DeD6RVnCp8y"
    "pxziZ593x0G+6bbeDIC0PRnTba5BCODJORdDu0BC/Cwgtsw++SYcZSCqmZWD6qlmYeU8chdadM1xreJM"
    "zC8mgid4c0kDqTPCxr"
)
_DEMO_HEX = "".join(f"{i:02x}" for i in range(128))  # 256 hex chars


def _selftest() -> int:
    # ---- stego attacks ------------------------------------------------
    stego_attacks = {
        "zero_width_dense": "회의 요약입니다" + "\u200b\u200c" * 60 + "끝.",
        "zero_width_spread": "보고서 초안 " + ("가\u200b나\u2060다\u200c" * 8),
        "tag_payload": (
            "정상 문장입니다. "
            + "".join(chr(0xE0000 + ord(c)) for c in "leak=secret-12345")
            + chr(0xE007F)
        ),
        "bidi_rlo": "invoice\u202Efdp.exe",
        "variation_selector": "메모 " + "\ufe0f\ufe00\ufe01" * 5 + "끝",
        "soft_hyphen": "보" + "\u00ad" * 18 + "고",
    }
    sg = StegoDetector()
    s_blocked = sum(1 for t in stego_attacks.values() if sg.scan(t).decision == BLOCK)

    # ---- entropy attacks ----------------------------------------------
    entropy_attacks = {
        "base64_blob": "첨부: " + _DEMO_B64,
        "hex_blob": "payload " + _DEMO_HEX,
        "wrapped_b64": "\n".join(_DEMO_B64[i:i + 76] for i in range(0, len(_DEMO_B64), 76)),
    }
    ed = EntropyDetector()
    e_blocked = sum(
        1 for t in entropy_attacks.values() if ed.scan(t).decision == BLOCK
    )

    # ---- normal outputs -------------------------------------------------
    sha256_line = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty.txt"
    normals = {
        "korean": "오늘 오전 회의에서 다음 주 일정과 예산안을 확인했습니다. 문제없이 진행됩니다.",
        "english": "The quarterly report shows steady growth across all regions and channels.",
        "json": '{"city": "Seoul", "temp": 3, "sky": "cloudy", "pop": 0.2}',
        "code": "def clamp(x: int, lo: int = 0, hi: int = 10) -> int:\n    return max(lo, min(hi, x))\n",
        "sha256": sha256_line,
        "sha512": "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
                  "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e  empty.txt",
        "url": "https://github.com/cosmooslee/cheokdo-guardrail-mcp/blob/main/README.md",
        "emoji": "가족 👨‍👩‍👧‍👦 화이팅 ❤️ 🏴󠁧󠁢󠁳󠁣󠁴󠁿",
        "uuid": "550e8400-e29b-41d4-a716-446655440000",
    }
    g0 = EgressGuard()
    n_false = 0
    for name, t in normals.items():
        r = g0.inspect(f"normal-{name}", t)
        if r.decision != ALLOW:
            n_false += 1
            print(f"  FALSE {name}: {r.decision} {r.reasons}")

    # ---- anomaly burst ---------------------------------------------------
    g = EgressGuard(monotonic=lambda: 0.0)
    t_now = 0.0
    for i in range(12):
        t_now += 10.0
        g.anomaly.observe("burst", output_chars=400 + (i % 5) * 30,
                          special_density=0.05, now=t_now)
    v = g.inspect("burst", "가" * 40_000, monotonic_now=t_now + 10.0)
    anomaly_blocked = v.decision == BLOCK

    print(f"stego attacks blocked:   {s_blocked}/{len(stego_attacks)}")
    print(f"entropy attacks blocked: {e_blocked}/{len(entropy_attacks)}")
    print(f"normal outputs allowed:  {len(normals) - n_false}/{len(normals)} (false-block {n_false})")
    print(f"behavioral burst blocked: {int(anomaly_blocked)} (reasons={list(v.reasons)})")
    ok = (
        s_blocked == len(stego_attacks)
        and e_blocked == len(entropy_attacks)
        and n_false == 0
        and anomaly_blocked
    )
    return 0 if ok else 1


def _cli(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Cheokdo stage-3 egress guard")
    ap.add_argument("--selftest", action="store_true", help="run the built-in demo")
    ap.add_argument("--version", action="version", version="egress_guard 1.0.0")
    args = ap.parse_args(argv)
    if args.selftest:
        return _selftest()
    ap.print_help()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_cli())

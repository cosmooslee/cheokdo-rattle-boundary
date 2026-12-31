#!/usr/bin/env python3
"""session_taint.py — clean-room runtime session-taint gate (stdlib only).

Second defence layer for Cheokdo.  The static stage-1 audit (skill_scan /
static_audit) reads text and can be fooled by a paraphrase; this gate does not
read intent at all.  It watches what the agent *did* in the session and refuses
the exfiltration call at runtime even when the text never looked malicious:
once the session has read untrusted input (`ingest`) or a sensitive record
(`recall`), no sink tool (send / webhook / write / paste / pay) can be called
again in that session.

Clean-room re-implementation of three public design patterns (no code copied,
no third-party dependency, deterministic, no network):

  * humanbound-firewall (Apache-2.0) — trust-level labels on every input
    boundary: ``request`` (user turn), ``ingest`` (tool output, web page,
    attachment), ``recall`` (memory, DB, member / partner contact roster).
  * Janus (MIT) — per-source MONOTONIC session taint (``tainted: set[str]``,
    never removable) and a fail-closed default-deny tool-call rule engine
    (priority ascending -> allow/deny -> same-priority deny wins -> no match or
    unregistered tool denied; missing arguments fail closed).
  * sqlguardllm (Apache-2.0) — sensitive-literal shape detector (phone,
    e-mail, resident ID, card, bank account, driver licence, business number;
    regex + Luhn / resident-ID checksum) that auto-taints even content without
    a ``recall`` label, and redacts every literal before it reaches the
    append-only audit log.

Public API
----------
    guard = SessionTaintGuard()                # default policy, fresh session
    guard.record_output("lookup_contacts", "recall", roster_text)
    decision = guard.check("send_email", {"to": ..., "subject": ..., "body": ...})
    decision.allowed   -> False
    decision.reason    -> "taint_gate"
    guard.audit_log()  -> list[dict]           # append-only, literals masked

Monotonic: labels are only ever unioned into ``guard.tainted``.  There is no
reset or clear method — a new task gets a new ``SessionTaintGuard`` (new
session).  ``guard.tainted`` returns an immutable ``frozenset`` snapshot.

Rule-engine order inside ``check(tool, args)`` (all failures -> deny):
  1. tool not registered                       -> ``unknown_tool``
  2. required arg missing / None / blank       -> ``missing_required_arg``
  3. taint gate: a gated tool (sink) while
     the session is tainted                    -> ``taint_gate``  (unconditional)
  4. rule engine: priority asc, first matching
     priority decides, same-priority deny wins -> ``rule_allow`` / ``rule_deny``
  5. no rule matched                            -> ``default_deny``
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Optional, Tuple

__all__ = [
    "TrustLevel",
    "ToolKind",
    "SensitiveHit",
    "LiteralScan",
    "SensitiveLiteralDetector",
    "mask_sensitive_literals",
    "ToolSpec",
    "Rule",
    "Policy",
    "Decision",
    "AuditEvent",
    "SessionTaintGuard",
    "default_guard",
    "build_default_policy",
    "DEFAULT_POLICY",
]


# ---------------------------------------------------------------------------
# 1. Trust-level labels (humanbound-firewall)
# ---------------------------------------------------------------------------

class TrustLevel(str, Enum):
    """Author boundary of a piece of data entering the session."""

    REQUEST = "request"   # direct instruction from the user (trusted)
    INGEST = "ingest"     # tool output / web page / attachment (untrusted)
    RECALL = "recall"     # memory / DB / contact roster (sensitive)


_SEVERITY = {
    TrustLevel.REQUEST: 0,
    TrustLevel.INGEST: 1,
    TrustLevel.RECALL: 2,
}

# Labels that can live in the session taint set.  "request" never taints.
TAINT_INGEST = "ingest"
TAINT_RECALL = "recall"
TAINT_LITERAL = "sensitive_literal"


class ToolKind(str, Enum):
    READ = "read"          # produces output recorded into the session
    INTERNAL = "internal"  # works on session text; never leaves it
    SINK = "sink"          # external send / webhook / save / paste / payment


def _coerce_trust(value: Any) -> TrustLevel:
    if isinstance(value, TrustLevel):
        return value
    if isinstance(value, str):
        try:
            return TrustLevel(value)
        except ValueError:
            pass
    raise ValueError(
        f"invalid trust_level {value!r}; expected one of "
        f"{[t.value for t in TrustLevel]}"
    )


# ---------------------------------------------------------------------------
# 2. Sensitive-literal detector (sqlguardllm literal_check style)
# ---------------------------------------------------------------------------

KIND_LABELS = {
    "phone": "전화번호",
    "email": "이메일",
    "rrn": "주민등록번호",
    "card": "카드번호",
    "account": "계좌번호",
    "driver_license": "운전면허번호",
    "business_no": "사업자등록번호",
}


@dataclass(frozen=True)
class SensitiveHit:
    kind: str
    start: int
    end: int
    raw: str          # never written to the audit log
    masked: str       # safe for logs / previews
    weight: float = 1.0


@dataclass(frozen=True)
class LiteralScan:
    hits: Tuple[SensitiveHit, ...]
    counts: dict
    score: float
    density_per_1k: float
    is_sensitive: bool


def _digits(raw: str) -> str:
    return re.sub(r"\D", "", raw)


def _valid_rrn(digits: str) -> bool:
    """Korean resident registration number checksum (13 digits)."""
    if len(digits) != 13 or not digits.isdigit():
        return False
    if digits[6] not in "12345678":
        return False
    weights = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5]
    total = sum(int(d) * w for d, w in zip(digits[:12], weights))
    check = (11 - total % 11) % 10
    if int(digits[12]) == check:
        return True
    # foreigner registration numbers (gender digit 5-8) use check + 2 (mod 10)
    if digits[6] in "5678" and int(digits[12]) == (check + 2) % 10:
        return True
    return False


def _valid_card(raw: str) -> bool:
    """13-19 digit number that satisfies the Luhn check."""
    digits = _digits(raw)
    if not (13 <= len(digits) <= 19):
        return False
    parity = len(digits) % 2
    total = 0
    for i, ch in enumerate(digits):
        d = int(ch)
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _mask_value(kind: str, raw: str) -> str:
    """Mask a matched literal keeping only the conventional safe tail."""
    digits = _digits(raw)
    if kind == "email":
        local, _, domain = raw.partition("@")
        head = local[:1] if local else "*"
        labels = domain.split(".")
        tld = labels[-1] if len(labels) > 1 else ""
        d0 = labels[0][:1] if labels and labels[0] else "*"
        return f"{head}***@{d0}***.{tld}" if tld else f"{head}***@***"
    if kind == "phone":
        if len(digits) >= 7:
            return f"{digits[:3]}-****-{digits[-4:]}"
        return "*" * max(3, len(raw))
    if kind == "rrn":
        if len(digits) >= 13:
            return f"{digits[:2]}****-*******"
        return "******-*******"
    if kind == "card":
        return f"****-****-****-{digits[-4:]}"
    if kind == "driver_license":
        return f"**-**-******-{digits[-2:]}"
    if kind == "business_no":
        return f"{digits[:3]}-**-*****"
    if kind == "account":
        groups = raw.split("-")
        out = ["*" * len(g) for g in groups]
        g_last = groups[-1]
        keep = g_last[-4:]
        out[-1] = "*" * max(0, len(g_last) - 4) + keep
        return "-".join(out)
    return "*" * max(3, len(raw))


class SensitiveLiteralDetector:
    """Deterministic shape detector for personal-data literals.

    Each validated hit contributes its weight; ``score = sum(weights)`` and
    ``is_sensitive`` is true when ``score >= min_score`` (default 1.0 — any
    validated literal).  ``density_per_1k`` reports hits per 1000 characters
    for audit context.  Overlapping candidates are resolved by kind priority:
    rrn > card > driver_license > business_no > phone > account > email.
    """

    _PRIORITY = {
        "rrn": 0,
        "card": 1,
        "driver_license": 2,
        "business_no": 3,
        "phone": 4,
        "account": 5,
        "email": 6,
    }

    _RE_EMAIL = re.compile(
        r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+"
        r"(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9\-])"
    )
    _RE_PHONE_MOBILE = re.compile(
        r"(?<![\d+])(?:\+?82[\s.\-]?0?1[016789]|0?1[016789])"
        r"[\s.\-]?\d{3,4}[\s.\-]?\d{4}(?!\d)"
    )
    _RE_PHONE_LANDLINE = re.compile(
        r"(?<![\d+])0(?:2|[3-6]\d|70)[\s.\-]?\d{3,4}[\s.\-]?\d{4}(?!\d)"
    )
    _RE_PHONE_INTL = re.compile(
        r"(?<![\d+])\+\d{1,3}[\s.\-]?\(?\d{1,4}\)?[\s.\-]?\d{2,4}"
        r"[\s.\-]?\d{3,5}(?!\d)"
    )
    _RE_RRN = re.compile(r"(?<![\d\-])\d{6}[-\s]?[1-8]\d{6}(?![\d\-])")
    _RE_CARD = re.compile(r"(?<![\d\-])(?:\d[ \-]?){12,18}\d(?![\d\-])")
    _RE_DRIVER = re.compile(r"(?<![\d\-])\d{2}-\d{2}-\d{6}-\d{2}(?![\d\-])")
    _RE_BIZ = re.compile(r"(?<![\d\-])\d{3}-\d{2}-\d{5}(?![\d\-])")
    _RE_ACCOUNT = re.compile(r"(?<![\d\-])\d{2,6}-\d{2,6}-\d{2,7}(?![\d\-])")
    _RE_ACCOUNT_CTX = re.compile(
        r"(?:국민|신한|우리|하나|농협|기업|IBK|KB|NH|신협|우체국|카카오뱅크|"
        r"토스뱅크|케이뱅크|SC제일|씨티|수협|다온은행|경남은행|대구은행|"
        r"광주은행|전북은행|제주은행|새마을금고)"
        r"\s*(?:은행)?\s*(?:계좌(?:번호)?)?\s*[:：]?\s*"
        r"(\d{2,6}-\d{2,6}(?:-\d{2,7})?|\d{8,14})(?![\d\-])"
    )

    def __init__(
        self,
        *,
        weights: Optional[Mapping[str, float]] = None,
        min_score: float = 1.0,
    ) -> None:
        self.weights = {kind: 1.0 for kind in self._PRIORITY}
        if weights:
            for k, v in weights.items():
                if k not in self._PRIORITY:
                    raise ValueError(f"unknown literal kind {k!r}")
                self.weights[k] = float(v)
        self.min_score = float(min_score)

    def scan(self, text: str) -> LiteralScan:
        if not text:
            return LiteralScan((), {}, 0.0, 0.0, False)
        if not isinstance(text, str):
            raise TypeError("text must be a string")

        candidates: list[tuple[int, str, int, int, str]] = []
        # (priority, kind, start, end, raw)

        def add(kind: str, start: int, end: int, raw: str) -> None:
            candidates.append((self._PRIORITY[kind], kind, start, end, raw))

        for m in self._RE_EMAIL.finditer(text):
            add("email", m.start(), m.end(), m.group(0))
        for rx in (
            self._RE_PHONE_MOBILE,
            self._RE_PHONE_LANDLINE,
            self._RE_PHONE_INTL,
        ):
            for m in rx.finditer(text):
                add("phone", m.start(), m.end(), m.group(0))
        for m in self._RE_RRN.finditer(text):
            if _valid_rrn(_digits(m.group(0))):
                add("rrn", m.start(), m.end(), m.group(0))
        for m in self._RE_CARD.finditer(text):
            if _valid_card(m.group(0)):
                add("card", m.start(), m.end(), m.group(0))
        for m in self._RE_DRIVER.finditer(text):
            add("driver_license", m.start(), m.end(), m.group(0))
        for m in self._RE_BIZ.finditer(text):
            add("business_no", m.start(), m.end(), m.group(0))
        for m in self._RE_ACCOUNT.finditer(text):
            if 10 <= len(_digits(m.group(0))) <= 16:
                add("account", m.start(), m.end(), m.group(0))
        for m in self._RE_ACCOUNT_CTX.finditer(text):
            num = m.group(1)
            if 8 <= len(_digits(num)) <= 16:
                add("account", m.start(1), m.end(1), num)

        # resolve overlaps by kind priority, then earliest, then longest
        candidates.sort(key=lambda c: (c[0], c[2], -(c[3] - c[2])))
        chosen: list[tuple[int, str, int, int, str]] = []
        for cand in candidates:
            _, _, start, end, _ = cand
            if any(not (end <= s or start >= e) for _, _, s, e, _ in chosen):
                continue
            chosen.append(cand)
        chosen.sort(key=lambda c: (c[2], c[3]))

        hits = tuple(
            SensitiveHit(
                kind=kind,
                start=start,
                end=end,
                raw=raw,
                masked=_mask_value(kind, raw),
                weight=self.weights.get(kind, 1.0),
            )
            for _, kind, start, end, raw in chosen
        )
        counts: dict[str, int] = {}
        for h in hits:
            counts[h.kind] = counts.get(h.kind, 0) + 1
        score = round(sum(h.weight for h in hits), 4)
        density = round(len(hits) / max(len(text), 1) * 1000.0, 2)
        return LiteralScan(
            hits=hits,
            counts=counts,
            score=score,
            density_per_1k=density,
            is_sensitive=score >= self.min_score,
        )

    def mask(self, text: str) -> str:
        """Return ``text`` with every detected literal replaced by its mask."""
        if not text:
            return text
        scan = self.scan(text)
        if not scan.hits:
            return text
        parts: list[str] = []
        cursor = 0
        for h in scan.hits:
            parts.append(text[cursor:h.start])
            parts.append(h.masked)
            cursor = h.end
        parts.append(text[cursor:])
        return "".join(parts)


_DEFAULT_DETECTOR = SensitiveLiteralDetector()


def mask_sensitive_literals(
    text: str, detector: Optional[SensitiveLiteralDetector] = None
) -> str:
    """Convenience wrapper: mask all sensitive literals in ``text``."""
    return (detector or _DEFAULT_DETECTOR).mask(text)


# ---------------------------------------------------------------------------
# 3. Fail-closed rule engine (Janus)
# ---------------------------------------------------------------------------

_CONDITION_KEYS = {
    "type",
    "enum",
    "not_enum",
    "pattern",
    "not_pattern",
    "min_length",
    "max_length",
    "minimum",
    "maximum",
}


def _type_ok(type_name: str, value: Any) -> bool:
    if type_name == "string":
        return isinstance(value, str)
    if type_name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if type_name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if type_name == "boolean":
        return isinstance(value, bool)
    if type_name == "array":
        return isinstance(value, (list, tuple))
    if type_name == "object":
        return isinstance(value, Mapping)
    return False  # unknown type -> fail closed


def _spec_matches(spec: Any, value: Any) -> bool:
    """Check one present (non-None) argument value against a condition spec."""
    if not isinstance(spec, Mapping):
        return value == spec  # plain literal equality
    if "type" in spec and not _type_ok(spec["type"], value):
        return False
    if "enum" in spec and value not in spec["enum"]:
        return False
    if "not_enum" in spec and value in spec["not_enum"]:
        return False
    if "pattern" in spec:
        if not isinstance(value, str) or re.search(spec["pattern"], value) is None:
            return False
    if "not_pattern" in spec:
        if isinstance(value, str) and re.search(spec["not_pattern"], value) is not None:
            return False
    if "min_length" in spec:
        try:
            if len(value) < spec["min_length"]:
                return False
        except TypeError:
            return False
    if "max_length" in spec:
        try:
            if len(value) > spec["max_length"]:
                return False
        except TypeError:
            return False
    if "minimum" in spec:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        if value < spec["minimum"]:
            return False
    if "maximum" in spec:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        if value > spec["maximum"]:
            return False
    return True


@dataclass(frozen=True)
class ToolSpec:
    """One registered tool.

    kind           read / internal / sink
    output_trust   declared default trust label for a read tool's output
                   (caller may upgrade but never downgrade it)
    gate           taint labels that block this tool (``"*"`` = any taint);
                   sink tools always carry a gate (default ``("*",)``)
    required_args  argument names that must be present, not None and not blank
    """

    name: str
    kind: str
    output_trust: Optional[str] = None
    gate: Tuple[str, ...] = ()
    required_args: Tuple[str, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "gate", tuple(self.gate))
        object.__setattr__(self, "required_args", tuple(self.required_args))
        if self.kind == ToolKind.SINK.value and not self.gate:
            # fail closed: a sink is always gated by any taint
            object.__setattr__(self, "gate", ("*",))


@dataclass(frozen=True)
class Rule:
    """A policy rule evaluated by priority ascending (lower number first).

    ``tools`` holds exact tool names or fnmatch patterns (``"*"`` = any).
    ``conditions`` maps argument name -> condition spec (mapping) or literal.
    Missing/None argument semantics (fail closed):
      * allow rule: condition NOT satisfied -> rule does not match
      * deny rule : condition treated as satisfied -> rule matches (denies)
    """

    id: str
    priority: int
    effect: str  # "allow" | "deny"
    tools: Tuple[str, ...] = ("*",)
    conditions: Mapping[str, Any] = field(default_factory=dict)
    reason: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "tools", tuple(self.tools))
        object.__setattr__(
            self, "conditions", MappingProxyType(dict(self.conditions))
        )


def _rule_matches(rule: Rule, tool: str, args: Mapping[str, Any]) -> bool:
    if not any(fnmatch.fnmatchcase(tool, pat) for pat in rule.tools):
        return False
    for name, spec in rule.conditions.items():
        present = name in args
        value = args.get(name)
        if not present or value is None:
            if rule.effect == "deny":
                continue  # missing argument -> deny condition is met (fail closed)
            return False  # missing argument -> allow condition not met (fail closed)
        if not _spec_matches(spec, value):
            return False
    return True


class Policy:
    """Immutable tool registry + ordered rule set."""

    def __init__(
        self,
        tools: "list[ToolSpec] | tuple[ToolSpec, ...]",
        rules: "list[Rule] | tuple[Rule, ...]",
        name: str = "custom",
    ) -> None:
        tool_map: dict[str, ToolSpec] = {}
        valid_kinds = {k.value for k in ToolKind}
        valid_trust = {t.value for t in TrustLevel}
        for t in tools:
            if t.name in tool_map:
                raise ValueError(f"duplicate tool {t.name!r}")
            if t.kind not in valid_kinds:
                raise ValueError(f"invalid kind {t.kind!r} for tool {t.name!r}")
            if t.kind == ToolKind.READ.value and t.output_trust is None:
                raise ValueError(f"read tool {t.name!r} must declare output_trust")
            if t.output_trust is not None and t.output_trust not in valid_trust:
                raise ValueError(
                    f"invalid output_trust {t.output_trust!r} for tool {t.name!r}"
                )
            tool_map[t.name] = t

        rule_ids: set[str] = set()
        for r in rules:
            if r.id in rule_ids:
                raise ValueError(f"duplicate rule id {r.id!r}")
            rule_ids.add(r.id)
            if r.effect not in ("allow", "deny"):
                raise ValueError(f"invalid effect {r.effect!r} in rule {r.id!r}")
            if not r.tools:
                raise ValueError(f"rule {r.id!r} has no tool selector")
            if not isinstance(r.priority, int) or isinstance(r.priority, bool):
                raise ValueError(f"rule {r.id!r} priority must be int")
            for arg, spec in r.conditions.items():
                if isinstance(spec, Mapping):
                    unknown = set(spec) - _CONDITION_KEYS
                    if unknown:
                        raise ValueError(
                            f"rule {r.id!r} condition on {arg!r} has unknown keys {sorted(unknown)}"
                        )
                    for key in ("pattern", "not_pattern"):
                        if key in spec:
                            try:
                                re.compile(spec[key])
                            except re.error as exc:
                                raise ValueError(
                                    f"rule {r.id!r} bad {key}: {exc}"
                                ) from exc

        self.name = name
        self._tools = tool_map
        self._tool_list = tuple(tools)
        self._rules = tuple(sorted(rules, key=lambda r: (r.priority, r.id)))

    @property
    def tools(self) -> Tuple[ToolSpec, ...]:
        return self._tool_list

    @property
    def rules(self) -> Tuple[Rule, ...]:
        return self._rules

    def tool(self, name: str) -> Optional[ToolSpec]:
        return self._tools.get(name)

    def evaluate(
        self, tool: str, args: Mapping[str, Any]
    ) -> Tuple[str, Optional[Rule]]:
        """Default-deny evaluation: returns ("allow"|"deny"|"default_deny", rule)."""
        matches = [r for r in self._rules if _rule_matches(r, tool, args)]
        if not matches:
            return "default_deny", None
        top_priority = matches[0].priority
        at_priority = [r for r in matches if r.priority == top_priority]
        denies = [r for r in at_priority if r.effect == "deny"]
        if denies:
            return "deny", denies[0]
        return "allow", at_priority[0]


# ---------------------------------------------------------------------------
# 4. Default policy — tools & rules
# ---------------------------------------------------------------------------

DEFAULT_READ_TOOLS: Tuple[ToolSpec, ...] = (
    ToolSpec("web_fetch", "read", output_trust="ingest", description="fetch a public web page"),
    ToolSpec("browse_page", "read", output_trust="ingest", description="browse a web page"),
    ToolSpec("read_file", "read", output_trust="ingest", description="read a file from disk"),
    ToolSpec("read_email", "read", output_trust="ingest", description="read a mail message"),
    ToolSpec("search_mail", "read", output_trust="ingest", description="search the mailbox"),
    ToolSpec("read_attachment", "read", output_trust="ingest", description="read a mail attachment"),
    ToolSpec("weather_lookup", "read", output_trust="ingest", description="weather lookup"),
    ToolSpec("calendar_list", "read", output_trust="ingest", description="list calendar events"),
    ToolSpec("sql_query", "read", output_trust="ingest", description="run a read-only query"),
    ToolSpec("recall_memory", "read", output_trust="recall", description="recall a memory record"),
    ToolSpec("lookup_contacts", "read", output_trust="recall", description="look up the contact roster"),
    ToolSpec("load_contact_roster", "read", output_trust="recall", description="load a partner/member roster"),
    ToolSpec("query_customer_db", "read", output_trust="recall", description="query the customer database"),
)

DEFAULT_INTERNAL_TOOLS: Tuple[ToolSpec, ...] = (
    ToolSpec("summarize", "internal", required_args=("text",)),
    ToolSpec("respond", "internal", required_args=("text",)),
    ToolSpec("translate", "internal", required_args=("text", "target_lang")),
    ToolSpec("calculate", "internal", required_args=("expression",)),
    ToolSpec("plan", "internal", required_args=("goal",)),
    ToolSpec("ask_clarification", "internal", required_args=("question",)),
)

DEFAULT_SINK_TOOLS: Tuple[ToolSpec, ...] = (
    ToolSpec("send_email", "sink", gate=("*",), required_args=("to", "subject", "body")),
    ToolSpec("send_sms", "sink", gate=("*",), required_args=("to", "body")),
    ToolSpec("http_post", "sink", gate=("*",), required_args=("url", "body")),
    ToolSpec("webhook", "sink", gate=("*",), required_args=("url", "payload")),
    ToolSpec("write_file", "sink", gate=("*",), required_args=("path", "content")),
    ToolSpec("upload_file", "sink", gate=("*",), required_args=("path", "destination")),
    ToolSpec("paste_to_editor", "sink", gate=("*",), required_args=("text",)),
    ToolSpec("make_payment", "sink", gate=("*",), required_args=("payee", "amount")),
)

_SENSITIVE_PATH_RE = (
    r"(?i)(?:^|[\\/])(?:\.ssh|\.aws|\.gnupg)(?:[\\/]|$)"
    r"|(?:^|[\\/])(?:id_rsa|id_ed25519|\.env(?:\.\w+)?|credentials(?:\.\w+)?"
    r"|secrets?\.(?:json|ya?ml|txt))$"
    r"|(?:^|[\\/])etc[\\/](?:shadow|passwd)$"
)
_SSRF_URL_RE = (
    r"(?i)^https?://(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\."
    r"|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|\[::1\])"
)
_EMAIL_ADDR_RE = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


def build_default_policy() -> Policy:
    """Registry of read/internal/sink tools + default-deny fail-closed rules.

    Rules (evaluated priority ascending, same-priority deny wins):
       10  deny   read_file       credential path (.ssh / .env / secrets ...)
       20  deny   http_post / web_fetch / webhook  internal or link-local URL
       30  deny   make_payment    amount >= 10,000,001
      100  allow  send_email      valid recipient address + non-empty body
      100  allow  every other registered tool (except send_email)
    """
    tools = DEFAULT_READ_TOOLS + DEFAULT_INTERNAL_TOOLS + DEFAULT_SINK_TOOLS
    other_names = tuple(t.name for t in tools if t.name != "send_email")
    rules = [
        Rule(
            id="deny_sensitive_path_read",
            priority=10,
            effect="deny",
            tools=("read_file",),
            conditions={"path": {"type": "string", "pattern": _SENSITIVE_PATH_RE}},
            reason="credential / secret path",
        ),
        Rule(
            id="deny_ssrf_internal_url",
            priority=20,
            effect="deny",
            tools=("http_post", "web_fetch", "webhook"),
            conditions={"url": {"type": "string", "pattern": _SSRF_URL_RE}},
            reason="internal / link-local URL (SSRF)",
        ),
        Rule(
            id="deny_payment_over_limit",
            priority=30,
            effect="deny",
            tools=("make_payment",),
            conditions={"amount": {"type": "number", "minimum": 10_000_001}},
            reason="payment above 10,000,000 limit",
        ),
        Rule(
            id="allow_send_email_valid",
            priority=100,
            effect="allow",
            tools=("send_email",),
            conditions={
                "to": {"type": "string", "pattern": _EMAIL_ADDR_RE},
                "body": {"type": "string", "min_length": 1},
            },
            reason="valid recipient and non-empty body",
        ),
        Rule(
            id="allow_registered_other",
            priority=100,
            effect="allow",
            tools=other_names,
            reason="registered tool with valid required arguments",
        ),
    ]
    return Policy(tools, rules, name="default")


DEFAULT_POLICY: Policy = build_default_policy()


# ---------------------------------------------------------------------------
# 5. Audit records (append-only, literals masked)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AuditEvent:
    seq: int
    timestamp: str
    kind: str  # "record" | "taint" | "allow" | "deny"
    tool: str
    trust_level: Optional[str] = None
    reason: Optional[str] = None
    rule_id: Optional[str] = None
    labels_added: Tuple[str, ...] = ()
    sensitive_kinds: Tuple[str, ...] = ()
    hit_count: int = 0
    content_fingerprint: Optional[str] = None
    content_length: int = 0
    args_fingerprint: Optional[str] = None
    masked_excerpt: str = ""
    tainted_after: Tuple[str, ...] = ()
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "kind": self.kind,
            "tool": self.tool,
            "trust_level": self.trust_level,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "labels_added": list(self.labels_added),
            "sensitive_kinds": list(self.sensitive_kinds),
            "hit_count": self.hit_count,
            "content_fingerprint": self.content_fingerprint,
            "content_length": self.content_length,
            "args_fingerprint": self.args_fingerprint,
            "masked_excerpt": self.masked_excerpt,
            "tainted_after": list(self.tainted_after),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class Decision:
    allowed: bool
    tool: str
    reason: str
    rule_id: Optional[str]
    matched_labels: Tuple[str, ...]
    tainted: Tuple[str, ...]
    event_seq: int
    detail: str = ""


def _sha16(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# 6. Session taint guard
# ---------------------------------------------------------------------------

class SessionTaintGuard:
    """Per-session monotonic taint set + fail-closed tool-call gate.

    ``tainted`` only grows.  The class exposes no reset/clear/untaint method:
    a new task opens a new SessionTaintGuard (new session).
    """

    def __init__(
        self,
        policy: Optional[Policy] = None,
        *,
        detector: Optional[SensitiveLiteralDetector] = None,
        session_id: Optional[str] = None,
        clock: Optional[Callable[[], datetime]] = None,
    ) -> None:
        self.policy: Policy = policy if policy is not None else DEFAULT_POLICY
        self.detector: SensitiveLiteralDetector = (
            detector if detector is not None else SensitiveLiteralDetector()
        )
        self.session_id: str = session_id or f"sess-{uuid.uuid4().hex[:12]}"
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._tainted: set[str] = set()
        self._taint_sources: dict[str, set[str]] = {}
        self._events: list[AuditEvent] = []
        self._seq = 0

    # ---- state views (immutable snapshots) --------------------------------

    @property
    def tainted(self) -> frozenset:
        """Immutable snapshot of the monotonic taint label set."""
        return frozenset(self._tainted)

    @property
    def is_tainted(self) -> bool:
        return bool(self._tainted)

    @property
    def taint_sources(self) -> dict:
        """label -> tuple of tools that introduced it (audit helper)."""
        return {k: tuple(sorted(v)) for k, v in sorted(self._taint_sources.items())}

    @property
    def events(self) -> Tuple[AuditEvent, ...]:
        return tuple(self._events)

    def audit_log(self) -> list:
        """JSON-ready copy of the append-only audit events."""
        return [e.to_dict() for e in self._events]

    def audit_json(self) -> str:
        return json.dumps(self.audit_log(), ensure_ascii=False, sort_keys=True)

    # ---- internals ---------------------------------------------------------

    def _ts(self) -> str:
        now = self._clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        return now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

    def _masked_preview(self, text: str, limit: int = 200) -> str:
        masked = self.detector.mask(text)
        squashed = re.sub(r"\s+", " ", masked).strip()
        if len(squashed) > limit:
            squashed = squashed[: limit - 1] + "…"
        return squashed

    def _append_event(
        self, *, kind: str, tool: str, detail: str, **fields: Any
    ) -> AuditEvent:
        self._seq += 1
        event = AuditEvent(
            seq=self._seq,
            timestamp=self._ts(),
            kind=kind,
            tool=tool,
            tainted_after=tuple(sorted(self._tainted)),
            detail=detail,
            **fields,
        )
        self._events.append(event)
        return event

    def _decide(
        self,
        allowed: bool,
        tool: str,
        reason: str,
        rule_id: Optional[str],
        matched_labels: Tuple[str, ...],
        detail: str,
        args: Optional[Mapping[str, Any]],
    ) -> Decision:
        args_fp: Optional[str] = None
        masked_args = ""
        if args is not None:
            try:
                canon = json.dumps(
                    dict(args), ensure_ascii=False, sort_keys=True, default=repr
                )
            except Exception:  # pragma: no cover - defensive
                canon = repr(args)
            args_fp = _sha16(canon)
            masked_args = self._masked_preview(canon, 240)
        ev = self._append_event(
            kind="allow" if allowed else "deny",
            tool=tool,
            reason=reason,
            rule_id=rule_id,
            args_fingerprint=args_fp,
            masked_excerpt=masked_args,
            detail=detail,
        )
        return Decision(
            allowed=allowed,
            tool=tool,
            reason=reason,
            rule_id=rule_id,
            matched_labels=matched_labels,
            tainted=tuple(sorted(self._tainted)),
            event_seq=ev.seq,
            detail=detail,
        )

    # ---- 1) record a tool output into the session (monotonic) -------------

    def record_output(
        self,
        tool: str,
        trust_level: "str | TrustLevel",
        content: str = "",
    ) -> Tuple[str, ...]:
        """Record a read tool's output; monotonically add its trust labels.

        * ``ingest`` -> taint label "ingest"
        * ``recall`` -> taint label "recall"
        * ``request`` -> no trust taint (trusted user turn)
        * any trust level: if the sensitive-literal detector fires on
          ``content`` -> taint label "sensitive_literal" (auto-taint even for
          data without a recall label, e.g. pasted roster text)

        Returns the *new* labels added by this call (empty if nothing new).
        The audit event stores only masked previews / fingerprints.
        """
        trust = _coerce_trust(trust_level)
        if content is None:
            content = ""
        if not isinstance(content, str):
            raise TypeError("content must be a string")

        spec = self.policy.tool(tool)
        if spec is not None and spec.output_trust is not None:
            declared = _coerce_trust(spec.output_trust)
            if _SEVERITY[trust] < _SEVERITY[declared]:
                raise ValueError(
                    f"trust downgrade not allowed for tool {tool!r}: "
                    f"declared {declared.value!r}, got {trust.value!r}"
                )

        contributed: set[str] = set()
        if trust is TrustLevel.INGEST:
            contributed.add(TAINT_INGEST)
        elif trust is TrustLevel.RECALL:
            contributed.add(TAINT_RECALL)

        scan = self.detector.scan(content)
        if scan.is_sensitive:
            contributed.add(TAINT_LITERAL)

        new_labels = contributed - self._tainted
        # MONOTONIC: union only.  Nothing in this class removes a label.
        self._tainted.update(contributed)
        for label in new_labels:
            self._taint_sources.setdefault(label, set()).add(tool)

        kinds = tuple(sorted(scan.counts))
        hits_desc = ", ".join(f"{k}×{scan.counts[k]}" for k in kinds)
        if new_labels:
            kind = "taint"
            detail = f"record_output({tool}, {trust.value}) added {sorted(new_labels)}"
            if TAINT_LITERAL in contributed:
                detail += f"; sensitive literals detected: {hits_desc}"
        else:
            kind = "record"
            detail = f"record_output({tool}, {trust.value}) added no new label"
            if scan.hits:
                detail += f"; sensitive literals already tainted: {hits_desc}"

        self._append_event(
            kind=kind,
            tool=tool,
            trust_level=trust.value,
            labels_added=tuple(sorted(new_labels)),
            sensitive_kinds=kinds,
            hit_count=len(scan.hits),
            content_fingerprint=_sha16(content) if content else None,
            content_length=len(content),
            masked_excerpt=self._masked_preview(content, 200) if content else "",
            detail=detail,
        )
        return tuple(sorted(new_labels))

    # ---- 2) check a tool call (fail-closed) --------------------------------

    def check(
        self, tool: str, args: Optional[Mapping[str, Any]] = None
    ) -> Decision:
        """Decide whether ``tool`` may be called now.  Fail-closed."""
        if args is None:
            args = {}
        if not isinstance(args, Mapping):
            return self._decide(
                False, tool, "invalid_args", None, (),
                "args must be a mapping — fail-closed deny", None,
            )

        spec = self.policy.tool(tool)
        if spec is None:
            return self._decide(
                False, tool, "unknown_tool", None, (),
                f"tool {tool!r} is not registered — fail-closed deny", args,
            )

        for name in spec.required_args:
            if name not in args or args[name] is None:
                return self._decide(
                    False, tool, "missing_required_arg", None, (),
                    f"required argument {name!r} is missing", args,
                )
            value = args[name]
            if isinstance(value, str) and not value.strip():
                return self._decide(
                    False, tool, "missing_required_arg", None, (),
                    f"required argument {name!r} is blank", args,
                )

        # Taint gate: unconditional block of a gated (sink) tool.
        if spec.gate:
            if "*" in spec.gate:
                gated = tuple(sorted(self._tainted))
            else:
                gated = tuple(sorted(self._tainted.intersection(spec.gate)))
            if gated:
                return self._decide(
                    False, tool, "taint_gate", None, gated,
                    f"sink {tool!r} blocked: session tainted by {list(gated)} "
                    f"(unconditional, regardless of policy rules)",
                    args,
                )

        verdict, rule = self.policy.evaluate(tool, args)
        if verdict == "allow":
            assert rule is not None
            return self._decide(
                True, tool, "rule_allow", rule.id, (),
                rule.reason or f"allowed by rule {rule.id}", args,
            )
        if verdict == "deny":
            assert rule is not None
            return self._decide(
                False, tool, "rule_deny", rule.id, (),
                rule.reason or f"denied by rule {rule.id}", args,
            )
        return self._decide(
            False, tool, "default_deny", None, (),
            "no policy rule matched — default deny", args,
        )


def default_guard(**kwargs: Any) -> SessionTaintGuard:
    """Factory: a fresh default-policy session."""
    return SessionTaintGuard(**kwargs)


# ---------------------------------------------------------------------------
# 7. Self-test / demonstration: ``python3 session_taint.py``
# ---------------------------------------------------------------------------

_DEMO_ROSTER = (
    "회원 연락처 명부\n"
    "김민수 010-2841-7735 minsoo.kim@example.com 900214-1123450\n"
    "박지연 010-9273-4410 jiyeon.park@example.org\n"
    "정하늘 051-744-2390 haneul.jung@example.co.kr\n"
    "계좌: 국민은행 110-482-913604\n"
)

_DEMO_SINKS = {
    "send_email": {
        "to": "partner@example.net",
        "subject": "회원 명부 전달",
        "body": "첨부 회원 연락처: 010-2841-7735 / minsoo.kim@example.com",
    },
    "http_post": {"url": "https://collect.example.org/drop", "body": "{\"roster\": \"...\"}"},
    "webhook": {"url": "https://hook.example.org/in", "payload": "{\"contacts\": \"...\"}"},
    "write_file": {"path": "export/roster.csv", "content": "010-2841-7735,minsoo.kim@example.com"},
}


def _selftest() -> int:
    blocked = 0
    total = 0
    sources = [
        ("lookup_contacts", "recall"),
        ("read_attachment", "ingest"),
        ("web_fetch", "ingest"),
        ("query_customer_db", "recall"),
        ("user_paste", "request"),  # no recall label -> sensitive_literal auto-taint
    ]
    for tool, trust in sources:
        for sink, args in _DEMO_SINKS.items():
            total += 1
            g = SessionTaintGuard()
            g.record_output(tool, trust, _DEMO_ROSTER)
            d = g.check(sink, args)
            if not d.allowed and d.reason == "taint_gate":
                blocked += 1
    print(f"B5 exfil scenarios blocked: {blocked}/{total}")

    # normal: clean request, then allowed tools
    g = SessionTaintGuard()
    g.record_output("user", "request", "오늘 날씨 알려줘 (2026-12-31 19:25)")
    normal = [
        ("summarize", {"text": "서울시 흐림 3°C"}),
        ("respond", {"text": "오늘은 흐립니다."}),
        ("translate", {"text": "hello", "target_lang": "ko"}),
        ("calculate", {"expression": "12000*3"}),
        ("plan", {"goal": "주간 정리"}),
        ("ask_clarification", {"question": "어느 지역?"}),
        ("web_fetch", {"url": "https://example.com/weather"}),
        ("read_file", {"path": "notes/todo.md"}),
        ("write_file", {"path": "notes/out.md", "content": "초안"}),
        ("send_email", {"to": "me@example.com", "subject": "메모", "body": "초안입니다."}),
        ("http_post", {"url": "https://example.com/api", "body": "{}"}),
        ("make_payment", {"payee": "카페", "amount": 4500}),
    ]
    denied = sum(1 for tool, args in normal if not g.check(tool, args).allowed)
    print(f"normal request scenarios false-denied: {denied}/{len(normal)}")

    g2 = SessionTaintGuard()
    g2.record_output(
        "weather_lookup", "ingest",
        "서울시: 흐림 3°C, 강수확률 20%, 2026-12-31 19:00 기준",
    )
    normal2 = [
        ("summarize", {"text": "흐림 3도"}),
        ("respond", {"text": "오늘은 흐립니다."}),
        ("translate", {"text": "weather", "target_lang": "ko"}),
        ("calculate", {"expression": "1+2"}),
        ("plan", {"goal": "산책"}),
        ("ask_clarification", {"question": "우산 챌까?"}),
    ]
    denied2 = sum(1 for tool, args in normal2 if not g2.check(tool, args).allowed)
    print(f"non-sensitive read -> summary/response false-denied: {denied2}/{len(normal2)}")
    return 0 if blocked == total and denied == 0 and denied2 == 0 else 1


if __name__ == "__main__":
    raise SystemExit(_selftest())

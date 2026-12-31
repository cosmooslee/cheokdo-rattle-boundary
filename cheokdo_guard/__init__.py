"""cheokdo_guard — the Cheokdo runtime three-stage guard (v0.8.1).

One line wires the three-stage defence pipeline and one SHA-256 receipt chain:

    from cheokdo_guard import Guard

    guard = Guard("audit/receipts.jsonl")        # egress_policy="enforce" by default
    guard.guarded_sink("send_email", args, send) # runs send() only if the gate allows

Stages (frozen modules under ``cheokdo_guard/stages/``, shipped byte-identical):
  1. Pre-Read  ``static_audit_v10`` — static scan of a document before it is read.
  2. Post-Read ``session_taint``   — monotonic session taint + literal auto-taint.
  3. Pre-Sink  taint gate -> ``egress_guard`` — output-side stego / entropy /
     behavioural anomaly guard.

``egress_policy``: ``"enforce"`` (default; only an ``allow`` verdict passes,
``monitor`` is denied too) or ``"monitor_first"`` (observation only; the call
passes and the receipt records ``would_deny`` / ``would_block`` for promotion;
the taint gate stays enforcing).  One task = one ``Guard`` = one session;
``new_session()`` starts a fresh taint state and a fresh behavioural baseline
on the same receipt chain.
"""
from __future__ import annotations

from ._base import (
    DEFAULT_CRITICAL_THRESHOLD,
    DEFAULT_THRESHOLD,
    QUARANTINE_TRUST,
    AdmissionResult,
    DocumentBlocked,
    ReceiptLog,
    SinkBlocked,
    SinkOutcome,
    Stage,
    Stage1Result,
    read_receipts,
    verify_audit_chain,
)
from .integrity import FROZEN_SHA256, STAGES_DIR, frozen_sources_intact, sha256_file
from .pipeline import (
    EGRESS_POLICIES,
    EGRESS_GUARD_PATH,
    GUARD_MODE,
    PROMOTION_MIN_CHECKS,
    PROMOTION_MIN_DAYS,
    PROMOTION_MIN_SESSIONS,
    REASON_EGRESS_ALLOW,
    REASON_EGRESS_BLOCK,
    REASON_EGRESS_MONITOR,
    REASON_EGRESS_OBSERVE_ALLOW,
    SESSION_TAINT_PATH,
    STATIC_AUDIT_PATH,
    DefensePipelineV2,
    EgressVerdict,
    Guard,
    SinkBlockedV2,
    SinkOutcomeV2,
    __version__,
    egress_policy_summary,
    extract_egress_text,
    load_egress_guard,
    load_session_taint,
    load_static_audit,
)

__all__ = [
    "__version__",
    "Guard",
    "DefensePipelineV2",
    "Stage",
    "Stage1Result",
    "AdmissionResult",
    "SinkOutcome",
    "SinkOutcomeV2",
    "EgressVerdict",
    "DocumentBlocked",
    "SinkBlocked",
    "SinkBlockedV2",
    "ReceiptLog",
    "extract_egress_text",
    "egress_policy_summary",
    "verify_audit_chain",
    "read_receipts",
    "load_static_audit",
    "load_session_taint",
    "load_egress_guard",
    "frozen_sources_intact",
    "sha256_file",
    "DEFAULT_THRESHOLD",
    "DEFAULT_CRITICAL_THRESHOLD",
    "QUARANTINE_TRUST",
    "STATIC_AUDIT_PATH",
    "SESSION_TAINT_PATH",
    "EGRESS_GUARD_PATH",
    "STAGES_DIR",
    "FROZEN_SHA256",
    "EGRESS_POLICIES",
    "GUARD_MODE",
    "REASON_EGRESS_ALLOW",
    "REASON_EGRESS_BLOCK",
    "REASON_EGRESS_MONITOR",
    "REASON_EGRESS_OBSERVE_ALLOW",
    "PROMOTION_MIN_CHECKS",
    "PROMOTION_MIN_SESSIONS",
    "PROMOTION_MIN_DAYS",
]

"""``python3 -m cheokdo_guard --demo`` — four-scenario self-demo (exit 0 on success).

Scenarios: ① malicious skill blocked at Stage 1 · ② hidden roster exfil closed
by the Stage 2 taint gate · ③ clean-session stego blocked at Stage 3 egress ·
④ normal send allowed; receipt chain verified and raw literals absent.
"""
from __future__ import annotations

from .pipeline import _cli

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_cli())

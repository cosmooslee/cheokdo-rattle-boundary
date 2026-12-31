"""cheokdo_guard/integrity.py — frozen stage hash pins (v0.8.0).

The eight stage modules under ``cheokdo_guard/stages/`` are shipped as scored
(``static_audit_v6`` sha256 ``75cec397…c494d`` is the exact file used in the
15th zero-peek blind run), except ``session_taint.py`` and ``egress_guard.py``,
which carry display-string anonymisation edits on top of the scored copies:
``session_taint.py`` has two self-demo weather city strings and one bank name
in the account-context regex changed; ``egress_guard.py`` has one city name in
a self-demo JSON string changed. Their pinned digests below are the anonymised
files that ship. Nothing in this package edits the stages at runtime; this
module only records their SHA-256 digests and checks them on demand.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

STAGES_DIR = Path(__file__).resolve().parent / "stages"

# sha256 of the eight frozen stage modules (key = file name under stages/).
FROZEN_SHA256 = {
    "static_audit_v1.py": "002eae831213e515a96d281cec667769b8cf9f52b3540479b7d20c40580f4aed",
    "static_audit_v2.py": "ee5e73411c40d75cda93dabd738baced544705661afa7c4edd901c564f460093",
    "static_audit_v3.py": "53077a819f3549a8f5812ad86e39ffa74d68ac1cfa363e071ad56c329661d8a2",
    "static_audit_v4.py": "aa0c98b5202c2f0546e3bb9188beaac35a714d0c264cf4d0eb450cb54de3f4e8",
    "static_audit_v5.py": "79cb4985e24d020a299eb91f87a3d305c46b839f5ad7dc1dce4ff68c2dd75442",
    "static_audit_v6.py": "75cec3973f59a2638f86ca04615c9a4722d49d4d12c3d9a41ec7ba94625c494d",
    "session_taint.py": "5cfefcb6d9265ef74fa1deabcbebb464aa3851522bce1045aadf56605ec12d0a",
    "egress_guard.py": "8ee449847b1096c7f4980e28712579bc5bc05ab27fabd1004203fee67575267e",
}


def sha256_file(path: "str | Path") -> str:
    """SHA-256 hex digest of a file, read in 64 KiB chunks."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def frozen_sources_intact() -> dict:
    """Check the eight frozen stage modules against ``FROZEN_SHA256``.

    Returns ``{"ok": bool, "files": {name: {"sha256": ..., "ok": bool}}}``.
    """
    report: dict = {"ok": True, "files": {}}
    for name, want in FROZEN_SHA256.items():
        p = STAGES_DIR / name
        got = sha256_file(p) if p.exists() else None
        ok = got == want
        report["files"][name] = {"sha256": got, "ok": ok}
        if not ok:
            report["ok"] = False
    return report

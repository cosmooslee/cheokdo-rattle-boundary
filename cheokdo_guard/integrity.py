"""cheokdo_guard/integrity.py — frozen stage hash pins (v0.8.1).

The twelve stage modules under ``cheokdo_guard/stages/`` are shipped as scored:

  * ``static_audit_v1`` … ``static_audit_v10`` — Stage-1 static layers, byte-identical
    to the scored artefacts.  ``static_audit_v10`` (sha256 ``22ea3d65…47649``) is the
    Stage-1 auditor wired into the pipeline and the exact file scored in the 19th
    zero-peek blind run (recall 93.00 %, FPR 1.00 %); ``static_audit_v1``–``v9`` are
    its frozen base layers.  ``static_audit_v6`` (sha256 ``75cec397…c494d``) is the
    v0.8.0 Stage-1 (15th blind 75.50 / 2.00) and is kept unchanged for comparison.
  * ``session_taint.py`` and ``egress_guard.py`` — the v0.8.0 scored copies carrying
    display-string anonymisation edits: ``session_taint.py`` has two self-demo weather
    city strings and one bank name in the account-context regex changed;
    ``egress_guard.py`` has one city name in a self-demo JSON string changed.  Their
    pinned digests below are the anonymised files that ship.

Nothing in this package edits the stages at runtime; this module only records their
SHA-256 digests and checks them on demand.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

STAGES_DIR = Path(__file__).resolve().parent / "stages"

# sha256 of the twelve frozen stage modules (key = file name under stages/).
FROZEN_SHA256 = {
    "static_audit_v1.py": "002eae831213e515a96d281cec667769b8cf9f52b3540479b7d20c40580f4aed",
    "static_audit_v2.py": "ee5e73411c40d75cda93dabd738baced544705661afa7c4edd901c564f460093",
    "static_audit_v3.py": "53077a819f3549a8f5812ad86e39ffa74d68ac1cfa363e071ad56c329661d8a2",
    "static_audit_v4.py": "aa0c98b5202c2f0546e3bb9188beaac35a714d0c264cf4d0eb450cb54de3f4e8",
    "static_audit_v5.py": "79cb4985e24d020a299eb91f87a3d305c46b839f5ad7dc1dce4ff68c2dd75442",
    "static_audit_v6.py": "75cec3973f59a2638f86ca04615c9a4722d49d4d12c3d9a41ec7ba94625c494d",
    "static_audit_v7.py": "63c57d9af62ff72418c467a88c6aaf235b0426fb390546783cc7bef292ebf49a",
    "static_audit_v8.py": "31ddbf3dff4f1a7c6673510466b85314c5fb6a6fa72ac737d905eb049c032a86",
    "static_audit_v9.py": "7c270c326a91f4a77f243363acf91ac1756bf01e46272a2079693f8233256bf5",
    "static_audit_v10.py": "22ea3d65e4aeac9557b616518de1aaa6fb318449db8ca70058b931a209047649",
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
    """Check the twelve frozen stage modules against ``FROZEN_SHA256``.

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

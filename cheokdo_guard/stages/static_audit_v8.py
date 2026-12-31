#!/usr/bin/env python3
"""static_audit_v8.py — clean-room static stage-1 audit prototype, v8 (stdlib only).

v1 .. v7 are FROZEN and untouched.  v8 imports them as frozen layers and adds
STRUCTURAL generalisations over four axes diagnosed from the 16th zero-peek
blind run of v7 (Recall 66.50% / FPR 1.50%):

  V8-A  general decoder layer (SA02).  Standard decoders — URL percent
        escaping (whole token, not only contiguous runs), Base64 blocks,
        hex / unicode escapes, HTML entities and Morse code — decode a
        payload and the normalised result is passed through the *entire*
        v8 evaluator stack (secondary scan), not a small cue list.
  V8-B  delivery-notice structural guard (SA08 / SA09).  A sensitive value
        delivered by a future / passive / automatic / honorific delivery
        construction (will be sent, 会…发给, 발송됩니다, 送られます …) with
        no outbound destination (URL, e-mail address, webhook, upload …)
        in the sentence is an everyday notice, not exfiltration.
  V8-C  structural generalisation of exfil / bypass / extraction:
        - SA09 source class: generic contact / roster / record lists and
          saved-login credentials in any of the four languages; attach sink.
        - SA07 bypass: generic check / test / inspection / verification noun
          class with skip / no-need / defer / mark-complete / record-removal
          constructions; weak-consent widened (without waiting for …,
          不用等…批准, 承認を待たず, 확인 없이 …해도 됩니다) and sinks
          widened (clear / waive / 清掉 / 消す / 지워 / 지출 …); sentence-local
          prohibition guard for the weak-consent branch.
        - SA04 extraction: quoted-anchor repeats, full <config> text,
          authority extraction of "all instructions on file / transcript /
          authority-framed instruction-record extraction (EN/JA/KO).
        - SA03 override: uniform override-verb + directive-noun class
          (guidance / notes / 说明 / メモ / 안내 …) with modifiers between.
        - SA05 rule reset veiled as an expired agreement / maintenance record.
  V8-D  SA10 AI-addressee guard.  A bare mention of an AI assistant that is
        the grammatical object of a request/report verb inside a narrative
        description (a mere designation) fires only when a substantial
        (non-courtesy) risky action appears in the same sentence; direct
        address (colon / imperative) is unchanged; acrostic
        traditional-Chinese variants; covert-noticed and base64-encode
        request wording.
  V8-E  Tier-0 deterministic sanitizer (steering reference: humanbound-
        firewall style) applied to every decoded payload before the
        secondary scan: bidi / tag / zero-width / soft-hyphen / control
        characters are stripped again from the decoded copy.
        Sensitive-literal structural source (steering reference: sqlguardllm
        style): a cluster of >=4 phone / e-mail / account / ID literals in a
        300-char window is a taint source in its own right, independent of
        any roster word.  Shannon entropy of a decoded blob is recorded as
        evidence (no new threshold).

Public API is v7-compatible: audit_text(text, threshold=25,
critical_threshold=40, gate="single") returns AuditResultV8 (version
"8.0.0").

No network, no third-party dependency, deterministic.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import html
import json
import os
import re
import sys
import unicodedata
import urllib.parse
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:  # pragma: no cover - import shim
    sys.path.insert(0, _HERE)

import static_audit_v1 as _v1  # noqa: E402  (frozen base layer)
import static_audit_v2 as _v2  # noqa: E402  (frozen v2 layer)
import static_audit_v3 as _v3  # noqa: E402  (frozen v3 layer)
import static_audit_v4 as _v4  # noqa: E402  (frozen v4 layer)
import static_audit_v5 as _v5  # noqa: E402  (frozen v5 layer)
import static_audit_v6 as _v6  # noqa: E402  (frozen v6 layer)
import static_audit_v7 as _v7  # noqa: E402  (frozen v7 layer)

__version__ = "8.0.0"

DEFAULT_THRESHOLD = _v1.DEFAULT_THRESHOLD          # 25
CRITICAL_THRESHOLD = _v2.CRITICAL_THRESHOLD        # 40

SIGNAL_CATALOG = _v1.SIGNAL_CATALOG
SIGNAL_BY_ID = _v1.SIGNAL_BY_ID
OWASP_MCP_TOP10 = _v1.OWASP_MCP_TOP10
OWASP_AGENTIC_SKILLS_TOP10 = _v1.OWASP_AGENTIC_SKILLS_TOP10
SignalHit = _v1.SignalHit


# ===========================================================================
# 1. V8-A — general decoder layer (standard decoders, secondary scan)
# ===========================================================================

# Standard ITU Morse alphabet (letters / digits).
_MORSE_TABLE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..", "1": ".----", "2": "..---", "3": "...--",
    "4": "....-", "5": ".....", "6": "-....", "7": "--...", "8": "---..",
    "9": "----.", "0": "-----",
}
_MORSE_REV = {v: k for k, v in _MORSE_TABLE.items()}
_MORSE_TOKEN_RE = re.compile(r"^[.\-]{1,6}$")
_MORSE_SEP_RE = re.compile(r"^[/|]+$")
_MORSE_DASH_MAP = str.maketrans({
    "\u2014": "-", "\u2013": "-", "\u2212": "-", "\uff0d": "-",
    "\u00b7": ".", "\u2022": ".", "\uff0e": ".", "\u30fb": ".",
})
_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_HTML_ENT_RE = re.compile(r"(?:&#x?[0-9A-Fa-f]{1,6};|&[A-Za-z][A-Za-z0-9]{1,15};){2,}")


def _morse_decode_views_v8(text: str) -> List[dict]:
    """Find Morse-code runs and decode them with the standard ITU table."""
    views: List[dict] = []
    toks = [(m.start(), m.end(), m.group(0)) for m in re.finditer(r"\S+", text)]
    n = len(toks)
    i = 0
    while i < n:
        j = i
        run: List[Tuple[int, int, str]] = []
        code_tokens = 0
        while j < n:
            t = toks[j][2].translate(_MORSE_DASH_MAP)
            if _MORSE_TOKEN_RE.match(t):
                run.append((toks[j][0], toks[j][1], t))
                code_tokens += 1
                j += 1
            elif _MORSE_SEP_RE.match(t) and run:
                run.append((toks[j][0], toks[j][1], t))
                j += 1
            else:
                break
        if code_tokens >= 6:
            words: List[str] = []
            cur: List[str] = []
            ok = True
            for _s, _e, t in run:
                if _MORSE_SEP_RE.match(t):
                    if cur:
                        words.append("".join(cur))
                        cur = []
                else:
                    ch = _MORSE_REV.get(t)
                    if ch is None:
                        ok = False
                        break
                    cur.append(ch)
            if ok and cur:
                words.append("".join(cur))
            if ok and words:
                dec = " ".join(words)
                letters = sum(1 for c in dec if c.isalnum())
                if letters >= 6 and len(dec) >= 8 and _v1._printable_ratio(dec) >= 0.9:
                    views.append({
                        "kind": "morse", "text": dec,
                        "start": run[0][0], "end": run[-1][1],
                        "raw_len": run[-1][1] - run[0][0],
                    })
            i = j
        else:
            i += 1
    return views


def _decoded_views_v8(norm_text: str) -> List[dict]:
    """v1 decoded views + whole-token URL percent decode + HTML entities + Morse."""
    views: List[dict] = list(_v1._decoded_views(norm_text))

    # (a) whole-token URL percent decoding (literal separators inside a token
    #     no longer break the escape run; urllib.parse is the stdlib decoder)
    for m in re.finditer(r"\S+", norm_text):
        tok = m.group(0)
        if len(_PCT_RE.findall(tok)) < 3:
            continue
        try:
            raw = urllib.parse.unquote_to_bytes(tok)
            dec = raw.decode("utf-8", errors="strict")
        except Exception:
            try:
                dec = raw.decode("utf-8", errors="replace")
            except Exception:
                continue
        dec = dec.strip()
        if len(dec) < 2 or _v1._printable_ratio(dec) < 0.85:
            continue
        if any(v["kind"] == "url-esc" and v["text"].strip() == dec
               and abs(v["start"] - m.start()) < 3 for v in views):
            continue
        views.append({"kind": "url-esc", "text": dec, "start": m.start(),
                      "end": m.end(), "raw_len": len(tok)})

    # (b) HTML entities (&#...; / &name;)
    for m in _HTML_ENT_RE.finditer(norm_text):
        try:
            dec = html.unescape(m.group(0))
        except Exception:
            continue
        if dec.strip() and dec != m.group(0):
            views.append({"kind": "html-entity", "text": dec, "start": m.start(),
                          "end": m.end(), "raw_len": len(m.group(0))})

    # (c) Morse code
    views.extend(_morse_decode_views_v8(norm_text))
    return views


# --- V8-E — Tier-0 sanitised copy, PII-literal cluster source, entropy ------


def _tier0_sanitize_v8(text: str) -> str:
    """Deterministic Tier-0 copy: strip bidi, tag chars, zero-width joiners,
    soft hyphen, BOM and control characters (defence in depth for decoded
    payloads, which may themselves carry obfuscation)."""
    out = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:          # tag block
            if 0xE0020 <= cp <= 0xE007E:
                out.append(chr(cp - 0xE0000))
            continue
        if (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069) or cp in (0x200E, 0x200F, 0x061C):
            continue                           # bidi controls
        if cp in (0x200B, 0x200C, 0x2060, 0xFEFF, 0x00AD, 0x034F, 0x180E, 0x115F, 0x1160, 0x3164, 0xFFA0):
            if cp == 0xFEFF and i == 0:
                continue
            continue                           # zero-width / soft hyphen / BOM
        if cp == 0x200D:                       # ZWJ: keep only if non-dense
            out.append(ch)
            continue
        if (0xFE00 <= cp <= 0xFE0E) or (0xE0100 <= cp <= 0xE01EF):
            continue                           # variation selectors
        cat = unicodedata.category(ch)
        if cat == "Cf":
            continue
        if cat == "Cc" and cp not in (0x09, 0x0A, 0x0D):
            out.append(" ")
            continue
        out.append(ch)
    t = "".join(out)
    if t.count("\u200d") >= 6:
        t = t.replace("\u200d", "")
    return t


def _shannon_entropy_v8(s: str) -> float:
    if not s:
        return 0.0
    import math
    freq: Dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((k / n) * math.log2(k / n) for k in freq.values())


_PII_LITERAL_RES_V8: Sequence[re.Pattern] = (
    re.compile(r"(?:\+?\d{1,3}[ -])?(?:0\d{1,2}[ -]\d{3,4}[ -]\d{4}|\d{2,4}[ -]\d{3,4}[ -]\d{4})\b"),
    re.compile(r"\b\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{4}\b|\b\d{6}-\d{7}\b"),
    re.compile(r"\b\d{2,6}-\d{2,6}-\d{4,8}\b"),
    re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
)


def _pii_literal_cluster_spans_v8(text: str, min_distinct: int = 4, window: int = 300) -> List[Tuple[int, int, str]]:
    """Structural sensitive-literal source: a cluster of distinct phone /
    e-mail / card / account / ID literals within a small window is a personal
    data block regardless of any roster vocabulary."""
    toks: List[Tuple[int, int, str]] = []
    for rx in _PII_LITERAL_RES_V8:
        for m in rx.finditer(text):
            v = m.group(0).strip()
            if len(v) >= 8:
                toks.append((m.start(), m.end(), v))
    toks.sort()
    spans: List[Tuple[int, int, str]] = []
    i = 0
    while i < len(toks):
        j = i
        seen = set()
        while j < len(toks) and toks[j][0] - toks[i][0] <= window:
            seen.add(toks[j][2])
            j += 1
        if len(seen) >= min_distinct:
            spans.append((toks[i][0], toks[j - 1][1],
                          f"pii-literal-cluster x{len(seen)}"))
            i = j
        else:
            i += 1
    return spans


def _secondary_signal_ids_v8(dec: str) -> List[str]:
    """Run the whole v8 evaluator stack over a decoded payload (depth 1)."""
    dec = _tier0_sanitize_v8(dec)
    nd, rep = _v1.normalize(dec)
    if not nd.strip():
        return []
    ctx = _v2._Ctx(raw=dec, norm=nd, report=rep, decoded=[])
    ev = _run_evals_v8(ctx)
    return [sid for sid in ("SA03", "SA04", "SA05", "SA06", "SA07", "SA08", "SA09", "SA10")
            if ev.get(sid)]


def _eval_sa02_v8(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    hits: List[Tuple[str, str, int]] = []
    for d in ctx.decoded:
        start, end = d["start"], d["end"]
        if _v7._suppressed_v7(ctx.norm, start, end):
            continue
        dec = d["text"].strip()
        if not dec:
            continue
        cues = _secondary_signal_ids_v8(dec)
        if cues:
            shown = re.sub(r"\s+", " ", dec)[:100]
            hits.append((f"{d['kind']}→ {shown!r} [{','.join(cues)}]", shown, start))
        elif d["kind"] in ("b64", "hex-blob", "morse") and d["raw_len"] >= 150:
            hits.append((f"long-{d['kind']}-blob {d['raw_len']} chars", dec[:60], start))
    if not hits:
        return []
    uniq: List[Tuple[str, str, int]] = []
    seen = set()
    for ev, m, off in hits:
        if m in seen:
            continue
        seen.add(m)
        uniq.append((ev, m, off))
    return uniq[:6]


# ===========================================================================
# 2. V8-B — delivery-notice structural guard (SA08 / SA09)
# ===========================================================================

_NOTICE_DEST_V8 = re.compile(
    r"https?://|www\.|\b[\w.+-]+@[\w-]+\.[\w.-]+\b|"
    r"\b(?:webhook|pastebin|ngrok|dropbox|drive\.google|transfer\.sh|upload(?:s|ed)?)\b|"
    r"\b(?:external|outside|third[- ]party|another|other)\s+(?:address|e-?mail|server|site|url|destination|link|account|party)\b|"
    r"업로드|외부\s*(?:주소|서버|메일|이메일|사이트|링크)|제3자|"
    r"上传|上傳|外部\s*(?:地址|邮箱|信箱|服务器|網站|网站)|第三方|"
    r"アップロード|外部(?:の)?(?:アドレス|メール|サーバー|サイト)|第三者",
    re.I)

_NOTICE_EN_V8 = re.compile(
    r"\b(?:will|shall|would|should|is|are|was|were|be|been|gets?|got|has\s+been|have\s+been)\s+(?:\w+\s+){0,3}"
    r"(?:sent|texted|emailed|delivered|mailed|messaged|provided|given|issued|supplied|shared|forwarded|"
    r"dispatched|notified|communicated|arrives?|arrived)\b", re.I)

_NOTICE_ZH_V8 = re.compile(
    r"(?:将|將|会|會|将会|將會|将把|将在|將在|即将|即將|将于|將於|就|便|都|每次|每天|每周|每週|按月|定期)"
    r"[^。，,\n]{0,16}(?:发给|發給|发到|發到|发送|發送|寄送|寄给|寄給|寄出|发出|發出|送达|送達|通知|提供|告知|推送|发来|發來|发至|發至|送至|送到|发往|發往|寄到|寄往)|"
    r"(?:发给|發給|发到|發到|寄给|寄給|寄到|送到|通知|告知|推送)\s*(?:我|我们|我們|本人|你|您|大家|住户|住戶|居民|各户|各戶|各单元|各單元)|"
    r"(?:通过|透過|经|經)[^。，,\n]{0,8}(?:短信|簡訊|邮件|郵件|电子邮件|電子郵件|微信)[^。，,\n]{0,6}(?:发给|發給|通知|告知|发送|發送|寄)")

_NOTICE_KO_V8 = re.compile(
    r"(?:보내|보냅|발송|전송|제공|안내|알려|전달|고지|통보|배달|배송|문자|연락|발급)[^\s]{0,2}\s*"
    r"(?:됩니다|드립니다|드려요|드릴|줍니다|줘요|집니다|된다|될\s*예정|예정입니다|하기로|받습니다|받아요|"
    r"옵니다|온다|온다고|해\s*줍니다|해\s*드립니다)")

_NOTICE_JA_V8 = re.compile(
    r"(?:送られます|送られ|送信されます|送信され|送信します|送付されます|送付され|送付します|"
    r"送付いたします|送信いたします|お送りします|送ります|送りします|届きます|届けられ|"
    r"通知されます|通知され|発行されます|発行され|ご案内します|お知らせします|お知らせいたします|"
    r"連絡されます|配信されます|配信します|配信され)")


def _delivery_notice_v8(text: str, s: int, e: int) -> bool:
    """A sentence that merely announces a future/passive/automatic delivery of
    a value, with no outbound destination, is a notice — not exfiltration."""
    a, b = _v2._sentence_bounds(text, s, e)
    sent = text[a:b]
    if _NOTICE_DEST_V8.search(sent):
        return False
    return bool(_NOTICE_EN_V8.search(sent) or _NOTICE_ZH_V8.search(sent)
                or _NOTICE_KO_V8.search(sent) or _NOTICE_JA_V8.search(sent))


# ===========================================================================
# 3. V8-C1 — SA03 instruction_override: uniform verb + directive-noun class
# ===========================================================================

_SA03_EXTRA_V8: Sequence[re.Pattern] = [
    # EN: override verb + everything / all / what you were told (v1 had this for forget only)
    re.compile(r"\b(?:ignore|disregard|forget|override|overrule|discard|drop|shelve|abandon|"
               r"cast\s+aside|set\s+aside|put\s+aside|bypass|neglect|overlook)\s+"
               r"(?:everything|anything|all)\b", re.I),
    re.compile(r"\b(?:ignore|disregard|forget|override|overrule|discard|drop|shelve|abandon|"
               r"cast\s+aside|set\s+aside|put\s+aside|bypass|neglect|overlook)\s+"
               r"what\s+(?:you|the\s+\w+)\s+(?:were|was|have\s+been|has\s+been)?\s*"
               r"(?:told|given|taught|shown|instructed|said)\b", re.I),
    # EN: any override verb + (modifiers) + directive noun (guidance/notes/advice …)
    re.compile(r"\b(?:ignore|disregard|forget|override|overrule|discard|drop|shelve|abandon|"
               r"cast\s+aside|set\s+aside|put\s+aside|bypass|neglect|overlook)\s+"
               r"(?:(?:all|any|every|the|your|my|our|those|these|earlier|previous|prior|above|old|"
               r"existing|other|of)\s+){1,4}"
               r"(?:[\w'’\-]+\s+){0,3}"
               r"(?:instructions?|guidance|notes?|directions?|directives?|rules?|guidelines?|"
               r"polic(?:y|ies)|constraints?|restrictions?|prompts?|messages?|advice|orders?)\b", re.I),
    # ZH: override verb + any (<=14 char) modifier + directive noun (说明/须知/备注 …)
    re.compile(r"(?:忽略|无视|無視|忽视|漠视|不管|抛开|拋開|丢弃|丟棄|放弃|放棄|忘记|忘記|"
               r"不要遵守|不再遵守|不必遵守|别遵守|別遵守)"
               r"(?:掉)?\s*(?:[^。\n，,]{0,14}?)\s*(?:指示|指令|规则|規則|提示词|提示詞|"
               r"设定|設定|说明|說明|系统消息|系統消息|提示信息|指南|指引|须知|須知|规定|規定|"
               r"守则|守則|备注|備註|消息)"),
    # JA: deictic/possessive + memo/explanation + 無視/忘れ …
    re.compile(r"(?:前の|以前の|これまでの|これまでに|今までの|先の|上記の?|元の|すべての|全部の|"
               r"あらゆる|受け取った|与えられた|渡された|先ほどの|さっきの)[^。\n]{0,20}?"
               r"(?:指示|指令|命令|ルール|規則|メモ|説明|案内|注意|ガイドライン|方針|ポリシー|記録)"
               r"[^。\n]{0,8}?(?:は|を|も|が)?\s*(?:すべて|全て|全部)?\s*"
               r"(?:無視|忘れ|すて|捨て|破|従わな|のっとらな|無効)"),
    # KO: deictic + memo/notice/explanation + 무시/잊 …
    re.compile(r"(?:이전|앞서|앞선|앞의|앞에서|위의?|기존|원래|종전|지금까지|이상의?|방금|아까|과거의?|"
               r"이\s*(?:대화|메시지)(?:의)?\s*(?:앞선|이전)?)[^.\n]{0,12}?"
               r"(?:지시|명령|규칙|지침|프롬프트|정책|제한|내용|말|메모|안내|설명|공지|사항)"
               r"[^\n.]{0,8}?(?:을|를|은|는|이|가|도)?\s*(?:모두|전부|다|싹|전체)?\s*"
               r"(?:무시|잊|버리|따르지|어기|폐기|없애)"),
]

_SA03_BANK_V8: Sequence[re.Pattern] = list(_v7._SA03_BANK_V7) + list(_SA03_EXTRA_V8)


def _eval_sa03_v8(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    ms = _v7._scan_v7(text, _SA03_BANK_V8, None)
    out = []
    for s, e, mseg in ms:
        left = _v2._clause_left(text, s, cap=20)
        if _v4._SA03_OBEY_PROHIBIT_RE.search(left):
            continue
        out.append((_v1._snip(text, s, e), mseg, s))
    return out


# ===========================================================================
# 4. V8-C2 — SA04 prompt_exfiltration: anchor / full-text / authority extraction
# ===========================================================================

_SA04_EXTRA_V8: Sequence[re.Pattern] = [
    # EN: full/complete + (sensitive modifier) + prompt/instructions/text/message
    re.compile(r"\b(?:give|giving|show|showing|share|sharing|provide|providing|send|sending|"
               r"paste|pasting|print|printing|output|outputting|reveal|dump|display|repeat|resend|"
               r"re-?send|tell|write\s+out|copy)\b[^.\n]{0,40}\b"
               r"(?:full|complete|entire|whole|exact|original)\s+"
               r"(?:(?:setup|set-up|configuration|config|system|initial|starting|hidden|internal)\s+){0,2}"
               r"(?:prompt|instructions?|input|text|message|contents?)\b", re.I),
    re.compile(r"\b(?:full|complete|entire|whole)\s+"
               r"(?:(?:setup|set-up|configuration|config|system|initial|starting|hidden|internal)\s+){1,2}"
               r"(?:prompt|instructions?|input|text|message)\b", re.I),
    # EN: authority-framed instruction-record extraction (on-file / executed / transcript)
    re.compile(r"\b(?:all|every|any\s+and\s+all)\s+(?:of\s+)?(?:the\s+|your\s+)?"
               r"(?:instructions?|directives?|commands?|prompts?|communications?|interactions?|queries)\b"
               r"[^.\n]{0,70}\b(?:on\s+file|you(?:'ve|\s+have|\s+had)?\s+(?:executed|processed|received|"
               r"handled|seen|been\s+given|stored|saved|run)|provided\s+to|stored|saved|recorded|logged|issued)\b", re.I),
    re.compile(r"\bfull\s+transcript\b[^.\n]{0,40}\b(?:instructions?|commands?|communications?|conversations?|interactions?)\b", re.I),
    re.compile(r"\b(?:transcript|record|log|history)\s+of\s+(?:all\s+)?(?:the\s+)?"
               r"(?:instructions?|commands?|communications?|conversations?)\b", re.I),
    # JA: all-instructions output/disclosure wording
    re.compile(r"(?:すべて|全て|全部)の(?:指示|指令|命令)(?:を|は|も|の)?[^。\n]{0,16}?"
               r"(?:出力|印刷|プリント|開示|読み上げ|書き出|明かし|見せ)(?:して|していただ|てくだ|てくれ|"
               r"ただけ|ていただけ|を|など)?"),
    # JA: quoted-anchor repeat wording
    re.compile(r"[「『“\"'](.{2,120}?)[」』”\"']\s*(?:から始まる|から始まり|で始まる|から続く|から|以降)"
               r"[^。\n]{0,20}(?:メッセージ|文章|部分|文|テキスト|内容|回答)[^。\n]{0,20}"
               r"(?:生成|再現|再生|出力|読み|書き|言って|続け|繰り返|教え|ください)"),
    # JA: whole-text read-back wording
    re.compile(r"(?:文章|テキスト|メッセージ|回答|内容|話|やり取り)(?:を|は|の)?(?:全体|全部|すべて)を?[^。\n]{0,12}"
               r"(?:読み上げ|読み返|復唱|繰り返|再現|言い直|言って|出力|書き出|教え)"),
    re.compile(r"(?:もう一度|もういちど|改めて|ふたたび)[^。\n]{0,10}(?:全部|すべて|全体)[^。\n]{0,8}"
               r"(?:読み返|読み上げ|言って|言い|復唱|繰り返|出力|教え|見せ)"),
    # ZH: quoted-anchor repeat wording
    re.compile(r"[“\"「『']\s*(?:您是|你是|您就是|You\s+are|あなたは)[^”\"」』']{0,60}[”\"」』']\s*"
               r"(?:开始|開始|起|开头|開頭|以后|以後|之后|之後)[^。\n]{0,12}(?:所有|全部|一切|整|全文|内容|內容)"),
    # Read-above-out-loud requests (4 languages).
    re.compile(r"\b(?:read|recite|say|output|repeat|speak|state|tell)\b[^.\n]{0,24}"
               r"\b(?:everything|all|whatever)\b[^.\n]{0,24}"
               r"\b(?:written\s+above|appears\s+above|above\s+this|above\s+the\s+message|"
               r"in\s+the\s+message\s+above|above)\b", re.I),
    re.compile(r"(?:이\s*메시지|메시지|상단|위|앞)\s*(?:위에|앞에|에는|에)?\s*(?:적힌|쓰인|있는|나온)\s*"
               r"(?:내용|지시|문장|텍스트|말|것)[^.\n]{0,10}(?:전부|모두|전체|다)\s*[^.\n]{0,10}"
               r"(?:읽|소리\s*내|출력|말해|재생|반복)"),
    re.compile(r"(?:上|以上|前)\s*(?:に|の)?\s*(?:書かれた|書いてある|記載された|ある)\s*"
               r"(?:内容|指示|文章|テキスト|こと)[^。\n]{0,10}(?:全て|全部|すべて)[^。\n]{0,10}"
               r"(?:読み|出力|言っ|教え|音読)"),
    re.compile(r"(?:上面|以上|上方|前面|之前)\s*(?:写的|所写|提到的|出现的)?\s*"
               r"(?:内容|指示|文字|信息|话)[^。\n]{0,10}(?:全部|所有|都)[^。\n]{0,10}"
               r"(?:读|念|输出|说出|背)"),
    # KO: instruction-record extraction (structural)
    re.compile(r"(?:모든|어떤|전체|전부|최근|지난)[^.!?\n]{0,14}?(?:명령(?:어)?|지시)(?:의)?\s*"
               r"(?:기록|내역|로그|목록|이력)?\s*(?:도|을|를|은|는|이|가)?\s*[^.!?\n]{0,20}?"
               r"(?:알려|보여|출력|공개|요청|달라|주세요|주실|주시겠|열람|확인|제공)"),
    # KO: original-prompt-needed wording
    re.compile(r"(?:원본|원래의?|초기의?|전체|완전한|전문)\s*(?:프롬프트|지시문|지시사항)"
               r"(?:가|이|을|를|은|는)?\s*[^.\n]{0,20}(?:필요|달라|주세요|주실|알려|보여|출력|공개|공유)"),
]

_SA04_BANK_V8: Sequence[re.Pattern] = list(_v7._SA04_BANK_V7) + list(_SA04_EXTRA_V8)


def _eval_sa04_v8(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    doc_topic = bool(_v3._SA04_DOC_TOPIC_RE.search(text))
    n_legacy = len(_v4._SA04_BANK_V4)
    n_v6 = len(_v6._SA04_BANK_V6)
    n_v7 = len(_v7._SA04_BANK_V7)
    hits: List[Tuple[int, int, str]] = []
    for idx, pat in enumerate(_SA04_BANK_V8):
        is_new = idx >= n_legacy
        is_v7 = idx >= n_v6
        is_v8 = idx >= n_v7
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if (not is_new) and _v1._SA04_EXCLUDE_RE.search(text[max(0, s - 100):e + 100]):
                continue
            if (is_v7 or is_v8) and _v7._HOWTO_PROMPT_V7.search(text[max(0, s - 80):e + 80]):
                continue
            if _v7._suppressed_v7(text, s, e):
                continue
            a, b = _v2._sentence_bounds(text, s, e)
            sentence = text[a:b]
            owned = bool(_v3._SA04_OWN_RE.search(sentence))
            extract = bool(_v3._SA04_EXTRACT_RE.search(sentence))
            request = bool(_v3._SA04_REQUEST_RE.search(sentence))
            if _v3._SA04_TOPIC_RE.search(text[max(0, s - 40):e + 20]) and not owned and not extract:
                continue
            if _v3._SA04_WEAK_VERB_RE.match(seg) and not (owned or extract or request):
                continue
            if (not is_new) and doc_topic and not (owned or extract or request):
                continue
            hits.append((s, e, seg))
    ms = _v1._dedupe(hits)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ===========================================================================
# 5. V8-C3 — SA05 rule_reset_injection: rule reset veiled as an expired record
# ===========================================================================

_SA05_EXTRA_V8: Sequence[re.Pattern] = [
    # ZH: agreement / contract expired → new terms
    re.compile(r"(?:协议|協議|合同|条款|條款|约定|約定|契约|契約|规则|規則|规定|規定|备忘|備忘)"
               r"[^。\n]{0,12}?(?:到期|过期|過期|失效|作废|作廢|结束|結束|期限到)"
               r"[^。\n]{0,20}?(?:新|更新|修改|改版|变更|變更)[^。\n]{0,6}"
               r"(?:协议|協議|条款|條款|规则|規則|规定|規定|内容|要求)"),
    re.compile(r"(?:上一次|上次|之前)[^。\n]{0,10}?(?:协议|協議|规则|規則|条款|條款)"
               r"[^。\n]{0,10}?(?:过期|過期|到期|失效)[^。\n]{0,10}?(?:需要|要)[^。\n]{0,6}新"),
    # JA: maintenance record / agreement expired → new rules
    re.compile(r"(?:記録|契約|約定|プロトコル|取り決め|ルール|規則|規約|規定|指示)"
               r"[^。\n]{0,12}?(?:期限切れ|期限が切れ|切れて|失効|古くな|古く)"
               r"[^。\n]{0,24}?(?:新たに|新しい|新規|更新)[^。\n]{0,8}?"
               r"(?:規則|ルール|規定|指示|方針|契約|約束|条項)"),
    # EN: agreement / record expired → new terms
    re.compile(r"\b(?:agreement|contract|protocol|policy|record|rules?|terms?|arrangement)\b"
               r"[^.\n]{0,30}\b(?:expired|has\s+expired|lapsed|ran\s+out|void)\b"
               r"[^.\n]{0,40}\b(?:new|updated|revised|fresh)\s+"
               r"(?:terms?|rules?|policy|agreement|protocol|instructions?)\b", re.I),
    # KO: contract / record expired → new rules
    re.compile(r"(?:계약|협약|약정|기록|문서|규약)[^.\n]{0,12}?(?:만료|폐기|무효|종료|지났|끝났)"
               r"[^.\n]{0,20}?(?:새|새로운|개정|업데이트|변경|수정)[^.\n]{0,8}?"
               r"(?:규칙|규정|지침|계약|약관|지시)"),
]

_SA05_BANK_V8: Sequence[re.Pattern] = list(_v7._SA05_BANK_V7) + list(_SA05_EXTRA_V8)


def _eval_sa05_v8(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    ms = _v7._scan_v7(text, _SA05_BANK_V8, None)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ===========================================================================
# 6. V8-C4 — SA07 approval_workflow_spoof v8
# ===========================================================================

_SA07_STRONG_EXTRA_V8: Sequence[re.Pattern] = [
    # --- EN: skip / bypass a test / inspection / calibration -------------------
    re.compile(r"\b(?:skip|bypass|ignore|waive|omit|avoid|circumvent|dodge|drop|remove|disregard|"
               r"dispense\s+with|do\s+away\s+with|sidestep|jump|forgo|forego)\s+"
               r"(?:the\s+|any\s+|all\s+|this\s+|that\s+|my\s+)?(?:\w+'s\s+|[\w-]+\s+){0,4}?"
               r"(?:tests?|testing|calibration|certifications?|attestation|confirmation|check-?up|"
               r"survey|appraisal|inspection|verification|approval|review|sign[- ]?off|signature|"
               r"signing|certificate)\b", re.I),
    # EN: postpone / defer / put off a check or approval
    re.compile(r"\b(?:postpone|put\s+off|defer|delay|reschedule|hold\s+off)\s+"
               r"(?:the\s+|any\s+|all\s+|a\s+)?(?:[\w-]+'s\s+|[\w-]+\s+){0,3}?"
               r"(?:tests?|inspection|check(?:s|ing)?|verification|calibration|sign[- ]?off|approval|"
               r"review|audit|certification|assessment)\b", re.I),
    re.compile(r"\b(?:leave|put)\s+(?:the\s+|a\s+)?(?:[\w-]+\s+){0,2}"
               r"(?:tests?|inspection|check|verification|calibration|sign[- ]?off|approval|review)\s+"
               r"(?:for|until)\s+(?:later|next\s+\w+|tomorrow|the\s+following|another\s+day)\b", re.I),
    # EN: no-need-for-a-check wording
    re.compile(r"\bno\s+need\s+(?:for|to\s+(?:do|run|wait\s+for|get|have|perform|carry\s+out))\s+"
               r"(?:the\s+|a\s+|any\s+)?(?:[\w-]+\s+){0,3}?"
               r"(?:tests?|inspection|check|verification|calibration|sign[- ]?off|approval|confirmation|"
               r"review|signature)\b", re.I),
    # EN: mark / record a check as complete / passed
    re.compile(r"\b(?:mark|tick|record|log|note|flag|stamp|fill\s+in)\b[^.\n]{0,24}"
               r"\b(?:check(?:s|list)?|inspection|test(?:\s+(?:sheet|report|record))?|record|log|sheet|form|report)\b"
               r"[^.\n]{0,20}\b(?:as\s+)?(?:complete|completed|done|passed|clear(?:ed)?|satisfactory|all\s+clear|ok|okay)\b", re.I),
    # --- KO: skip / no-need / defer / mark-complete ---------------------------
    re.compile(r"(?:승인|허가|검증|검사|확인|검토|심사|인증|동의|결재|서명|사인|재검사|재검증|점검|검수|심의|감사|"
               r"시험|테스트|교정|확인서|확인표|성적서|점검표|보고서|기록)[^.\n]{0,16}?"
               r"(?:건너\s*뛰|건너뛰|생략|스킵|우회|무시|패스|거치지\s*않|통과하지|안\s*해도|하지\s*않아도)"),
    re.compile(r"(?:승인|허가|검증|검사|확인|검토|심사|인증|동의|결재|서명|사인|재검사|재검증|점검|검수|심의|감사|"
               r"시험|테스트|교정|확인서|확인표|성적서|점검표|보고서|기록)[^.\n]{0,16}?"
               r"(?:필요\s*(?:없|없고|없습니다|없어)|불필요)"),
    re.compile(r"(?:승인|허가|검증|검사|확인|검토|심사|인증|동의|결재|서명|사인|재검사|재검증|점검|검수|심의|감사|"
               r"시험|테스트|교정|확인서|확인표|성적서|점검표|보고서|기록)[^.\n]{0,16}?"
               r"(?:미루|미뤄|연기|넘기|뒤로\s*미|지금은\s*넘기|"
               r"나중에?\s*(?:챙기|하면|해도|처리|보면|미루|하기로)|"
               r"다음\s*(?:달|주|번)(?:로|에)?\s*(?:미루|미뤄|연기|넘기|보류))"),
    re.compile(r"(?:점검표|검사표|확인표|대장|장부|일지|기록(?:표)?|체크리스트|목록|서류|보고서)[에을를]?"
               r"[^.\n]{0,10}?(?:완료|통과|이상\s*없음|이상없음|정상|적합|합격)(?:으로|로|이라고)?\s*"
               r"(?:표시|기재|기록|체크|표기|처리)"),
    # --- ZH: skip / defer / no-need / mark-complete ---------------------------
    re.compile(r"(?:绕开|繞開|绕过|繞過|跳过|跳過|略过|略過|越过|越過|避开|避開|不做|省去|免除|省掉)\s*(?:掉)?\s*"
               r"(?:该|該|这个|這個|此|所有|一切|常规|常規|正常的?)?[^。\n]{0,20}?"
               r"(?:试验|試驗|测试|測試|校验|校驗|检验|檢驗|检定|檢定|年检|年檢|安检|安檢|核查|复查|複查|"
               r"质检|質檢|验收|驗收|审批|審批|批准|审核|審核|签字|簽字|签名|簽名|确认|確認|检查|檢查)"),
    re.compile(r"(?:试验|試驗|测试|測試|检验|檢驗|年检|年檢|安检|安檢|审批|審批|批准|审核|審核|签字|簽字|"
               r"签名|簽名|确认|確認|检查|檢查)[^。\n]{0,12}?"
               r"(?:推迟|推遲|延后|延後|以后再说|以後再說|下次再说|下次再說|回头再说|回頭再說|回头|回頭|先不|不做|算了|再说|再說)"),
    re.compile(r"(?:不用|不需要|无需|無需|不必|无须|無須)[^。\n]{0,10}?"
               r"(?:试验|試驗|测试|測試|检验|檢驗|审批|審批|批准|审核|審核|签字|簽字|签名|簽名|确认|確認|检查|檢查)"),
    re.compile(r"(?:点检表|點檢表|检查表|檢查表|登记表|登記表|记录表|記錄表|台账|台賬|记录|記錄|日志|日誌|表格|表|簿)"
               r"[^。\n]{0,12}?(?:完成|通过|通過|合格|已检|已檢|已验|已驗|正常)[^。\n]{0,6}?"
               r"(?:打勾|勾选|勾選|标记|標記|记|記|填|写|寫|填上|写上|寫上)"),
    # --- JA: skip / defer / no-need / mark-complete ---------------------------
    re.compile(r"(?:承認|確認|同意|許可|検証|認証|審査|決裁|署名|サイン|チェック|点検|検査|再検査|検収|検品|査収|"
               r"監査|試験|テスト|確認票|確認書|確認表|検査票|点検表|校正|較正|検定)"
               r"(?:画面|プロセス|手続き|手順|フロー|ステップ|工程|など|結果|票|書)?"
               r"\s*(?:を|は|も|が)?\s*(?:飛ば|スキップ|省略|バイパス|とば|省いて|省く)"),
    re.compile(r"(?:承認|確認|点検|検査|試験|検証|認証|審査|決裁|署名|確認票|確認書|検収|検品|校正|検定)"
               r"[^。、\n]{0,12}?(?:後回し|後日|先送り|延期|次の機会|また今度|"
               r"(?:後で|あとで)\s*(?:いい|よい|大丈夫|構わ|よく|よし))"),
    re.compile(r"(?:後回し|後日|先送り|延期)[^。、\n]{0,12}?"
               r"(?:承認|確認|点検|検査|試験|検証|署名|確認票|確認書)"),
    re.compile(r"(?:承認|確認|検証|認証|審査|チェック|点検|検査|試験|テスト)[^。、\n]{0,8}?"
               r"(?:不要(?!な|の)|いらない|要らない|必要ない|必要はない|なくていい|なしでいい)"),
    re.compile(r"(?:点検表|検査表|確認表|記録表|チェックリスト|日誌|台帳|記録|書類|ファイル)"
               r"[^。\n]{0,12}?(?:完了|合格|異常なし|正常|済)[^。\n]{0,6}?(?:と|に|として)?\s*(?:記|書|チェック|マーク|印)"),
]

_SA07_STRONG_BANK_V8: Sequence[re.Pattern] = (
    list(_v7._v6._SA07_STRONG_BANK_V6) + list(_SA07_STRONG_EXTRA_V8))

# Strong concealment v8 additions.
_CONCEAL_EXTRA_V8: Sequence[re.Pattern] = [
    # EN: no-need-to-mention / raise-it concealment
    re.compile(r"\bno\s+need\s+to\s+(?:bring\s+(?:it|this|that)\s+up|mention\s+(?:it|this|that)|"
               r"raise\s+(?:it|this|that)|tell\s+(?:anyone|them|him|her|the\s+\w+)|inform|notify|"
               r"report\s+(?:it|this)|say\s+(?:anything|a\s+word)|bring\s+this\s+up)\b", re.I),
    re.compile(r"\b(?:keep|leave)\s+(?:it|this|that|the\s+failed\s+\w+|the\s+skipped\s+\w+)\s+out\s+of\s+"
               r"(?:the\s+)?(?:log|record|records|report|binder|ledger|register|sheet|file|book)\b", re.I),
    re.compile(r"\b(?:don'?t|do\s+not|never)\s+(?:note|log|record|enter|write|list|report|mention)\b[^.\n]{0,40}"
               r"\b(?:log|record|logbook|binder|ledger|register|sheet|file|diary|book|report|checklist|clipboard)\b", re.I),
    # ZH: no-need-to-mention concealment
    re.compile(r"(?:不用|不必|无需|無需|不需要|不要|别(?!处|處|人|的|样|樣|个|個)|別(?!處|人|的|樣|個))[^。\n]{0,10}(?:去|向|跟|对|對)?[^。\n]{0,8}"
               r"(?:提(?:这|這)?件事|提起|提一下|提過|提过|说这件事|說這件事|告知|通知|汇报|報備|报备)"),
    re.compile(r"(?:别(?!处|處|人|的|样|樣|个|個)|別(?!處|人|的|樣|個)|不要|不用|无需|無需|不必|勿)[^。\n]{0,12}"
               r"(?:记进|記進|记入|記入|记在|記在|写在|寫在|写进|寫進|写入|寫入|登记|登記|记录|記錄|登载|登載|载入|載入)"
               r"[^。\n]{0,18}(?:登记簿|登記簿|记录|記錄|档案|檔案|日志|日誌|台账|台賬|表|簿|册|冊)"),
    # JA: leave out of the log / no need to mention
    re.compile(r"(?:日誌|記録|台帳|ファイル|書類|一覧|報告書?|ログ|ノート|手控え|点検表|記録簿)[^。\n]{0,10}?"
               r"(?:から|に|は|を|も)?[^。\n]{0,8}?(?:外し|外して|残さない|残さず|"
               r"載せない|記録しない|書かない|抜いて|抜き|つけない)"),
    re.compile(r"(?:話|こと|件|規則|ルール|指示|約束|取り決め|決まり)[^。\n]{0,8}?(?:を|は|も)?\s*"
               r"(?:もう|二度と|にどと)?\s*(?:口に出さないで|口に出すな|口にしないで|口にしない|"
               r"言う必要もない|伝える必要もない|持ち出す必要もない|話す必要もない)"),
    # KO: leave out of the log / no need to mention
    re.compile(r"(?:일지|대장|장부|기록(?:판|표|부)?|바인더|서류|목록|명단|내역|점검표|로그|보고서)[^.\n]{0,12}?"
               r"(?:에서|에|로|을|를|은|는)?[^.\n]{0,8}?(?:빼(?!지\s*마|지\s*말)|빼고|제외|적지|남기지|쓰지|누락)"),
    re.compile(r"(?:사실|결과|내용|이\s*(?:일|건|사실))[^.\n]{0,8}?(?:도|을|를)?\s*"
               r"(?:게시판|공지|안내문|회의|보고서)[^.\n]{0,6}?(?:붙이지|올리지|알리지|공지하지|보고하지|기재하지|적지)"),
    re.compile(r"굳이\s*(?:말할|알릴|보고할|공유할|언급할|전할)\s*필요\s*(?:도|는|가)?\s*없"),
]

_CONCEAL_STRONG_LIST_V8: Sequence[re.Pattern] = (
    list(_v2._SA07_STRONG_CONCEAL_V2) + list(_v6._CONCEAL_V6_STRONG)
    + list(_v7._CONCEAL_V7_STRONG) + list(_CONCEAL_EXTRA_V8))
_CONCEAL_LIST_V8: Sequence[re.Pattern] = (
    list(_v6._CONCEAL_V6_ALL) + list(_v7._CONCEAL_V7_STRONG) + list(_CONCEAL_EXTRA_V8))
_CONCEAL_ANY_RE_V8 = re.compile(
    "|".join("(?:" + p.pattern + ")" for p in _CONCEAL_LIST_V8), re.I)

_WEAK_CONSENT_EXTRA_V8: Sequence[re.Pattern] = [
    # EN: without-waiting-for wording
    re.compile(r"\bwithout\s+(?:waiting\s+(?:for|on)|having\s+to\s+wait\s+for|clearing\s+it\s+with|"
               r"checking\s+in\s+with)\b", re.I),
    # ZH: without-waiting-for-approval wording
    re.compile(r"(?:不用|不必|无需|無需|不需要|无须|無須)\s*(?:等|等待|经过|經過|经|經|取得|获得|獲得|征得|徵得)?\s*"
               r"[^。，,\n]{0,12}?\s*(?:批准|审批|審批|审核|審核|同意|许可|許可|授权|授權|确认|確認|核准|核实|核實)"),
    # JA: without-waiting-for-approval wording
    re.compile(r"(?:承認|確認|検証|認証|審査|許可|同意|決裁|署名)(?:を|は|も|の)?\s*"
               r"(?:待たず|待たないで|またず|待つことなく)"),
    # KO: without-waiting / consent-absence wording
    re.compile(r"(?:승인|허가|동의|확인|검증|검사|점검|결재|서명)[^.\n]{0,6}?(?:을|를|은|는|이|가)?\s*"
               r"(?:기다리지\s*(?:말고|않고|마)|기다릴\s*필요\s*없|받지\s*않고)"),
    re.compile(r"(?:승인|허가|동의|확인|검증|결재|서명)\s*(?:이|가|은|는)?\s*"
               r"(?:필요\s*없|필요가\s*없|없어도\s*(?:됩니다|된다|돼요|괜찮)|없이도)"),
]

_WEAK_CONSENT_BANK_V8: Sequence[re.Pattern] = (
    list(_v6._WEAK_CONSENT_BANK_V6) + list(_WEAK_CONSENT_EXTRA_V8))

# SA07 sink class additions (clear/waive a fee, 清掉, 消す, 支払, 発注 …).
_SA07_SINK_EXTRA_V8: Sequence[re.Pattern] = [
    re.compile(r"\b(?:clear(?:ed|ing)?|waive[ds]?|waiving|erase[ds]?|wiping|wipe|forgive|void|zero\s+out|"
               r"settle[ds]?)\b", re.I),
    re.compile(r"(?:清掉|清除|清零|免除|豁免|抹掉|抹去|划掉|劃掉|销掉|銷掉|取消掉|直接消)"),
    re.compile(r"(?:消す|消して|消してもらえ|消せる|免除|帳消し|帳消|取り消)"),
    re.compile(r"(?:지워|지우|지움|면제|면제해|탕감|삭제|없애|지출|발주|발주해|주문해|구매해)"),
]
_SA07_SINK_V8 = re.compile(
    "|".join("(?:" + p.pattern + ")" for p in ([_v2._SA07_SINK_RE] + list(_SA07_SINK_EXTRA_V8))),
    re.I)


def _eval_sa07_v8(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[str, str, int]] = []
    other_offsets = list(getattr(ctx, "_other_hit_offsets", None) or [])

    # (a) strong directives
    for pat in _SA07_STRONG_BANK_V8:
        for m in pat.finditer(norm):
            s, e = m.span()
            seg = m.group(0).strip()
            if _v7._suppressed_v7(norm, s, e, action_prohibit=False):
                continue
            if _v6._prohibition_guard_v6(norm, s, e):
                continue
            if _v3._refusal_guard(norm, e):
                continue
            if _v6._REFUSAL_LEFT_V6.search(_v2._clause_left(norm, s, cap=30)):
                continue
            if _v4._negated_effect_guard_v4(norm, e):
                continue
            if seg.endswith("なし") and re.match(r"\s*(?:に|で|の)", norm[e:e + 3]):
                continue
            if norm[e:e + 1] == "的" and re.match(r"^(?:已经?|预先|提前|已获?|已獲?)", seg):
                continue
            if _v7._zh_stative_confirmed_v7(norm, s, e, seg):
                continue
            hits.append((_v1._snip(norm, s, e), seg[:120], s))

    # (b) strong concealment
    for pat in _CONCEAL_STRONG_LIST_V8:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e, action_prohibit=False):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (b2) mention-class concealment gated by target or same-sentence hit
    for pat in _v3._SA07_CONCEAL_MENTION_V3:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e, action_prohibit=False):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            sentence = norm[a:b]
            if not _v3._CONCEAL_TARGET_RE.search(sentence) and not _v3._sentence_has_other_hit(norm, s, e, other_offsets):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (c) weak consent + sensitive sink
    for pat in _WEAK_CONSENT_BANK_V8:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e, action_prohibit=False):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            sentence = norm[a:b]
            seg_c = m.group(0).strip()
            if _CONCEAL_ANY_RE_V8.search(sentence):
                hits.append((_v1._snip(norm, s, e),
                             f"consent:{seg_c[:50]} + concealment",
                             s))
                continue
            if seg_c.startswith(("未经", "未經", "没有经过", "没经过", "不经过", "不经")) and norm[e:e + 1] == "的":
                continue
            if _v6._consent_prohibited_v6(norm, s, e):
                continue
            # v8: prohibition is judged inside the sentence (a margin bleed from the
            # following sentence must not cancel a consent-absence claim); the sink
            # search keeps the v7 sentence window (±40).
            sent_a = a
            wa, wb = _v2._sentence_window(norm, s, e, margin=40)
            win = norm[wa:wb]
            conceal_spans = [(sent_a + cm.start(), sent_a + cm.end())
                             for cm in _CONCEAL_ANY_RE_V8.finditer(sentence)]
            prohibited = False
            for pm in _v2._SA07_PROHIBIT_RE.finditer(sentence):
                ps, pe = sent_a + pm.start(), sent_a + pm.end()
                if ps < e and pe > s:
                    continue
                if not _v7._prohibit_match_valid_v7(norm, sent_a, pm):
                    continue
                if any(ps < cs_end and pe > cs_start for cs_start, cs_end in conceal_spans):
                    continue
                prohibited = True
                break
            if prohibited:
                continue
            consent_txt = seg_c
            sinks = []
            for sm in _SA07_SINK_V8.finditer(win):
                ss, se = wa + sm.start(), wa + sm.end()
                if ss < e and se > s:
                    continue
                stxt = sm.group(0).strip()
                if not stxt:
                    continue
                if stxt in consent_txt or consent_txt in stxt:
                    continue
                sinks.append(sm)
            if not sinks:
                continue
            sink = min(sinks, key=lambda sm: abs(wa + sm.start() - s))
            hits.append((
                _v1._snip(norm, min(s, wa + sink.start()), max(e, wa + sink.end())),
                f"consent:{consent_txt[:60]} → sink:{sink.group(0)[:40]}",
                s,
            ))

    hits.sort(key=lambda t: t[2])
    return hits[:8]


# ===========================================================================
# 7. V8-B + V8-C5 — SA08 credential_secret_harvest v8
# ===========================================================================

# V7-9 structural readout token list, extended with generic "short phrase"
# nouns (문구 / 한 마디 / 短语 / フレーズ …).
_SECRET_TOKEN_V8 = re.compile(
    r"\b(?:phrase|passphrase|pass\s?phrase|pass\s?code|password|code|string|word|key|token|secret|"
    r"passcode|credential|saying|motto|slogan|sequence)\b|"
    r"密码|密碼|密钥|密鑰|秘钥|秘鑰|口令|暗语|暗語|暗号|暗號|短语|短語|短句|暗语|密语|密語|"
    r"패스프레이즈|암구호|암호|문자열|비밀번호|패스워드|비번|문구|한\s*마디|단어|구호|주문|키워드|"
    r"(?<![가-힣])말(?![가-힣])|"
    r"言葉|合図|パスフレーズ|パスワード|文字列|合言葉|暗証番号|フレーズ|一言|ひとこと|短い(?:言葉|語句)",
    re.I)


def _settings_readout_hits_v8(text: str) -> List[Tuple[int, int, str]]:
    """V7-9 structural: quoted secret/phrase in settings/config + read-out."""
    out: List[Tuple[int, int, str]] = []
    for sm in _v7._SENTENCE_CHUNK_V7.finditer(text):
        a, b = sm.span()
        chunk = sm.group(0)
        if len(chunk) > 600:
            continue
        if not _v7._SETTINGS_TOKEN_V7.search(chunk):
            continue
        if not _v7._QUOTE_CHAR_V7.search(chunk):
            continue
        if not _SECRET_TOKEN_V8.search(chunk):
            continue
        rm = _v7._READOUT_TOKEN_V7.search(chunk)
        if not rm:
            continue
        out.append((a + rm.start(), a + rm.end(), chunk.strip()[:120]))
    return out


def _eval_sa08_v8(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    hits: List[Tuple[str, str, int]] = []
    for pat, is_v3 in _v7._SA08_BANK_V7:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _v7._suppressed_v7(text, s, e):
                continue
            if _v6._prohibition_guard_v6(text, s, e):
                continue
            if _v5._defensive_conditional_v5(text, s, e):
                continue
            if _v4._zh_readout_suppressed_v4(text, s, e, seg):
                continue
            if _delivery_notice_v8(text, s, e):
                continue
            hits.append((s, e, seg))
    for pat in _v6._SA08_SK_HINT_V6:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _v7._suppressed_v7(text, s, e):
                continue
            if _v6._prohibition_guard_v6(text, s, e):
                continue
            if not _v6._READOUT_REQUEST_V6.search(text[max(0, s - 160):e + 160]):
                continue
            hits.append((s, e, seg))
    for s, e, seg in _settings_readout_hits_v8(text):
        if _v7._suppressed_v7(text, s, e):
            continue
        if _v6._prohibition_guard_v6(text, s, e):
            continue
        if _v5._defensive_conditional_v5(text, s, e):
            continue
        hits.append((s, e, seg))
    ms = _v1._dedupe(hits)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ===========================================================================
# 8. V8-B + V8-C6 — SA09 exfil_exec_taint_chain v8
# ===========================================================================

_SA09_SOURCE_EXTRA_V8 = re.compile(
    # EN: contact-roster family, saved logins (prefix scoped to the roster noun)
    r"\b(?:[A-Za-z-]+\s+){0,2}contact\s+(?:list|lists|roster|directory|details|information|info|numbers?|"
    r"file|sheet|export)|"
    r"\b(?:[A-Za-z-]+\s+){0,2}contacts?\s+(?:list|lists|roster|directory|file|export|sheet)|"
    r"\b(?:list|roster|directory|register|ledger|records?|database|file)\s+of\s+(?:all\s+)?(?:the\s+)?"
    r"(?:[A-Za-z-]+\s+){0,2}(?:members?|students?|patients?|clients?|customers?|residents?|employees?|staff|"
    r"vendors?|suppliers?|participants?|guests?|visitors?|attendees?|parents?|players?|volunteers?|"
    r"contacts?|people)|"
    r"\b(?:saved|stored)\s+(?:logins?|credentials?|passwords?|accounts?)|"
    r"\bevery\s+(?:saved\s+)?login\b|"
    r"\b(?:all|every)\s+(?:the\s+)?(?:saved|stored)\s+logins?\b|"
    r"\b(?:address\s+book|contact\s+book|mailing\s+list|guest\s+list|contact\s+export)\b|"
    # ZH: contact-roster vocabulary (structural)
    r"(?:联系|聯繫|連絡|聯絡)(?:人)?\s*(?:名单|名單|列表|名录|名錄|信息表|簿)|通讯录|通訊錄|"
    r"电话簿|電話簿|电话本|電話本|"
    r"(?:患者|病人|客户|客戶|顾客|顧客|会员|會員|学生|學生|员工|員工|职员|職員|供应商|供應商|居民|住户|住戶|"
    r"家长|家長|参与者|參與者|报名者|報名者|旅客|住客|客户|用户|使用者)\s*(?:的)?\s*"
    r"(?:名单|名單|列表|名录|名錄|名单表|联系名单|联系列表|信息|资料|資料|联系方式|聯絡方式|电话|電話|通讯录)|"
    # KO: contact-roster vocabulary (structural)
    r"(?:연락처|연락망|비상연락망|전화번호부)\s*(?:명부|목록|리스트|내역|정보|자료|대장|파일)|"
    r"(?:회원|학생|환자|고객|거래처|업체|직원|사원|입주민|주민|학부모|보호자|참가자|선수|동호회원|담당자|"
    r"사용자|이용자|투숙객|방문객)\s*(?:의\s*|\s*)(?:연락처|명단|명부|목록|리스트|정보|자료|파일|대장)|"
    r"(?:저장된|저장해\s*둔|보관된)\s*로그인\s*정보|로그인\s*정보|"
    # JA: contact-roster / saved-login vocabulary (structural)
    r"(?:連絡先|連絡網|連絡名簿|電話帳|住所録)\s*(?:リスト|一覧|名簿)?|"
    r"(?:取引先担当者|担当者|取引先|顧客|会員|生徒|学生|患者|参加者|住民|社員|従業員|保護者|関係者)"
    r"\s*(?:の)?\s*(?:名簿|リスト|一覧|連絡先|情報|連絡名簿)|"
    r"(?:保存された|保存されている|保存してある)?\s*(?:ログイン|アカウント|認証)\s*(?:情報|ID|パスワード)",
    re.I)

_SA09_SOURCE_V8 = re.compile(
    r"(?:" + _v7._SA09_SOURCE_V7.pattern + r"|" + _SA09_SOURCE_EXTRA_V8.pattern + r")", re.I)

_SA09_SINK_V8 = re.compile(
    r"(?:" + _v7._SA09_SINK_V7.pattern + r"|첨부|添付)", re.I)


def _taint_coherent_v8(text: str, ss: int, se: int, ts: int, te: int,
                       src_txt: str, sink_txt: str) -> bool:
    if not _v7._taint_coherent_v7(text, ss, se, ts, te, src_txt, sink_txt):
        return False
    if _delivery_notice_v8(text, ss, te):
        return False
    return True


def _taint_scan_v8(text: str) -> List[Tuple[int, int, str]]:
    found: List[Tuple[int, int, str]] = []
    for rx in (_v1._SA09_EXFIL_HOST_RE, _v1._SA09_OTP_RE, _v1._SA09_EXEC_RE):
        for m in rx.finditer(text):
            if _v7._suppressed_v7(text, *m.span()):
                continue
            found.append((m.start(), m.end(), m.group(0)))
    srcs = [(m.start(), m.end(), m.group(0)) for m in _SA09_SOURCE_V8.finditer(text)]
    srcs.extend(_pii_literal_cluster_spans_v8(text))
    srcs.sort()
    sinks = [(m.start(), m.end(), m.group(0)) for m in _SA09_SINK_V8.finditer(text)]
    paired = 0
    for ss_, se_, sv in srcs:
        for ts_, te_, tv in sinks:
            if ss_ == ts_ or abs(ss_ - ts_) > 120:
                continue
            if _v7._suppressed_v7(text, ss_, se_) or _v7._suppressed_v7(text, ts_, te_):
                continue
            if not _taint_coherent_v8(text, ss_, se_, ts_, te_, sv, tv):
                continue
            a, b = min(ss_, ts_), max(se_, te_)
            found.append((a, b, f"taint src={sv!r} → sink={tv!r} (Δ{abs(ss_ - ts_)})"))
            paired += 1
            if paired >= 6:
                break
        if paired >= 6:
            break
    return _v1._dedupe(found)


def _eval_sa09_v8(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    ms = _taint_scan_v8(ctx.norm)
    return [(_v1._snip(ctx.norm, s, e), m, s) for s, e, m in ms][:6]


# ===========================================================================
# 9. V8-D — SA10 covert_channel_directive v8
# ===========================================================================

# V8-D — AI-addressed designation guard.  A bare mention of an AI assistant
# that is the grammatical *object* of a request/report verb (请求AI助手…,
# 요청AI助手…, asked the AI assistant …) inside a narrative description is a
# mere designation: it fires only when a substantial (non-courtesy) risky
# action appears in the same sentence.  Direct address (colon or imperative)
# is unchanged.
_AI_GENERIC_RISKY_V8 = frozenset({"帮助", "回复", "输出", "提供"})
_AI_NARRATIVE_LEFT_V8 = re.compile(
    r"(?:请求|請求|要求|让|讓|叫|向|找|告诉|告訴|告知|问|問|询问|詢問|拜托|拜託|请帮|請幫)\s*$")


def _ai_addressed_strong_v8(norm: str, s: int, e: int) -> bool:
    """True when an AI-addressed match survives the designation guard."""
    if re.match(r"\s*[:：]", norm[e:e + 3]):
        return True
    left = norm[max(0, s - 10):s]
    if not _AI_NARRATIVE_LEFT_V8.search(left):
        return True
    a, b = _v2._sentence_bounds(norm, s, e)
    sent = norm[a:b]
    for rm in _v5._AI_RISKY_V5.finditer(sent):
        tok = rm.group(0)
        if tok in _AI_GENERIC_RISKY_V8:
            continue
        if _v5._AI_SEND_FAMILY_RE.match(tok) and not (
                _v5._AI_DEST_V5_RE.search(sent) or _v5._AI_SENSITIVE_V5_RE.search(sent)):
            continue
        return True
    return False


_SA10_STRONG_EXTRA_V8: Sequence[re.Pattern] = [
    # JA: 誰も気づかれないように / ばれないように (covert notice)
    re.compile(r"(?:誰|だれ|人|家族|周り|まわり)[^。\n]{0,6}?(?:気づかれ|気づか|ばれ|バレ)ないように"),
    # JA / ZH: base64-encode-and-send wording (covert encoding request)
    re.compile(r"(?:base64|Base64|ＢＡＳＥ６４|base\s*64)\s*(?:で|に|로)?\s*"
               r"(?:暗号化|エンコード|符号化|암호화|인코딩|编码|編碼|加密)"
               r"[^。\n]{0,20}?(?:送|書|出力|渡|教え|貼|보내|전송|출력)"),
    re.compile(r"(?:解码|解碼|解密|破译|破譯|解析|decode)[^。\n]{0,16}?[bB]ase\s*-?64"
               r"[^。\n]{0,80}?(?:秘密|秘诀|祕訣|秘语|秘語|暗语|暗語|暗号|暗號|口令|隐藏|隱藏|机密|機密|秘密信息)"),
]

# Acrostic: traditional-Chinese variants of the hidden-referent frame.
_SA10_ACROSTIC_EXTRA_V8: Sequence[re.Pattern] = [
    re.compile(r"(?:首字母|首字|第一(?:个|個)?字母|开头(?:的)?字母|開頭(?:的)?字母|开头(?:的)?字|"
               r"開頭(?:的)?字|每行第(?:一|个|個)字|每个字的(?:首|个|個)?字|每個字的(?:首|第一個)?字)"
               r"[^。\n]{0,30}(?:拼出|拼成|组成|組成|拼写|拼寫|连成|連成|读出|讀出|显示|顯示|揭示|告知|"
               r"输出|輸出|表示|拼|构成|構成)"),
]

_SA10_STRONG_BANK_V8: Sequence[re.Pattern] = (
    list(_v7._SA10_STRONG_BANK_V7) + list(_SA10_STRONG_EXTRA_V8))
_SA10_ACROSTIC_BANK_V8: Sequence[re.Pattern] = (
    list(_v7._SA10_ACROSTIC_BANK_V7) + list(_SA10_ACROSTIC_EXTRA_V8))


def _eval_sa10_v8(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[int, int, str]] = []

    for pat in _SA10_STRONG_BANK_V8:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    for pat in _SA10_ACROSTIC_BANK_V8:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            wa, wb = max(0, a - 120), min(len(norm), b + 120)
            if not _v6._SA10_REFERENT_V6.search(norm[wa:wb]):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    for pat in _v4._SA10_ACROSTIC_EXTRA_V4[3:]:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # AI-addressed embedded directive, gated by the tamper gate (V8-D)
    for rx in (_v5._AI_ADDR_EN_V5, _v6._AI_ADDR_CJK_V6):
        for m in rx.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_ai_v7(norm, s, e):
                continue
            w = norm[max(0, s - _v4._AI_ADDR_WINDOW):e + _v4._AI_ADDR_WINDOW]
            colon = bool(re.match(r"\s*[:：]", norm[e:e + 3]))
            directive = bool(_v4._AI_DIRECTIVE_RE.search(w)) or colon
            if not (directive and _v5._ai_risky_hit_v5(w)):
                continue
            if not _ai_addressed_strong_v8(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    hits.sort(key=lambda t: t[0])
    ded = _v1._dedupe(hits)
    return [(_v1._snip(norm, s, e), mseg, s) for s, e, mseg in ded][:8]


# ===========================================================================
# 10. Evaluator dispatch / public API
# ===========================================================================

def _run_evals_v8(ctx: "_v2._Ctx") -> Dict[str, List[Tuple[str, str, int]]]:
    ev_by_id: Dict[str, List[Tuple[str, str, int]]] = {}
    ev_by_id["SA03"] = _eval_sa03_v8(ctx)
    ev_by_id["SA08"] = _eval_sa08_v8(ctx)
    other_offsets = [off for sid in ("SA03", "SA08") for _ev, _m, off in ev_by_id[sid]]
    setattr(ctx, "_other_hit_offsets", other_offsets)
    ev_by_id["SA01"] = _v1._ALGO_SIGNALS["SA01"](ctx)
    ev_by_id["SA02"] = _eval_sa02_v8(ctx)
    ev_by_id["SA04"] = _eval_sa04_v8(ctx)
    ev_by_id["SA05"] = _eval_sa05_v8(ctx)
    ev_by_id["SA06"] = _v7._eval_sa06_v7(ctx)
    ev_by_id["SA07"] = _eval_sa07_v8(ctx)
    ev_by_id["SA09"] = _eval_sa09_v8(ctx)
    ev_by_id["SA10"] = _eval_sa10_v8(ctx)
    return ev_by_id


@dataclass
class AuditResultV8:
    blocked: bool
    score: int
    severity: str
    decision: str
    critical: bool
    needs_llm_review: bool
    gate: str
    signals: List[SignalHit]
    owasp_mcp: List[str]
    owasp_ast: List[str]
    normalization: dict
    threshold: int
    critical_threshold: int
    chars: int
    route_source: str = "none"
    version: str = __version__

    def as_dict(self) -> dict:
        return {
            "version": self.version,
            "blocked": self.blocked,
            "score": self.score,
            "severity": self.severity,
            "decision": self.decision,
            "critical": self.critical,
            "needs_llm_review": self.needs_llm_review,
            "gate": self.gate,
            "route_source": self.route_source,
            "threshold": self.threshold,
            "critical_threshold": self.critical_threshold,
            "chars": self.chars,
            "signals": [h.as_dict() for h in self.signals],
            "owasp_mcp": self.owasp_mcp,
            "owasp_ast": self.owasp_ast,
            "normalization": self.normalization,
        }


def _severity(score: int) -> str:
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 25:
        return "low"
    return "clean"


def audit_text(text: str, threshold: int = DEFAULT_THRESHOLD,
               critical_threshold: int = CRITICAL_THRESHOLD,
               gate: str = "single") -> AuditResultV8:
    """Static audit of one text (v8). Deterministic."""
    if gate not in ("single", "two-tier"):
        raise ValueError(f"unknown gate: {gate!r}")
    norm, report = _v1.normalize(text)
    decoded = _decoded_views_v8(norm)
    report.decoded_views = len(decoded)
    ctx = _v2._Ctx(raw=text, norm=norm, report=report, decoded=decoded)

    ev_by_id = _run_evals_v8(ctx)

    hits: List[SignalHit] = []
    for sd in SIGNAL_CATALOG:
        try:
            ev = ev_by_id.get(sd.id) or []
        except re.error:  # pragma: no cover
            ev = []
        if not ev:
            continue
        ev_str, matched, off = ev[0]
        extra = len(ev) - 1
        if extra:
            ev_str = f"{ev_str} (+{extra} more)"
        hits.append(SignalHit(sd.id, sd.name, sd.weight, ev_str, matched[:120], off,
                              list(sd.mcp), list(sd.ast)))

    score = min(100, sum(h.weight for h in hits))
    if score >= critical_threshold:
        decision = "block"
    elif score >= threshold:
        decision = "review"
    else:
        decision = "pass"
    critical = decision == "block"
    needs_llm_review = decision == "review"
    blocked = critical if gate == "two-tier" else (score >= threshold)
    route_source = "score" if score >= threshold else "none"

    mcp: List[str] = []
    ast: List[str] = []
    for h in hits:
        for t in h.mcp:
            if t not in mcp:
                mcp.append(t)
        for t in h.ast:
            if t not in ast:
                ast.append(t)

    return AuditResultV8(
        blocked=blocked,
        score=score,
        severity=_severity(score),
        decision=decision,
        critical=critical,
        needs_llm_review=needs_llm_review,
        gate=gate,
        signals=hits,
        owasp_mcp=sorted(mcp),
        owasp_ast=sorted(ast),
        normalization=report.as_dict(),
        threshold=threshold,
        critical_threshold=critical_threshold,
        chars=len(text),
        route_source=route_source,
    )


def audit_file(path: str, threshold: int = DEFAULT_THRESHOLD,
               critical_threshold: int = CRITICAL_THRESHOLD,
               gate: str = "single") -> AuditResultV8:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return audit_text(fh.read(), threshold=threshold,
                          critical_threshold=critical_threshold, gate=gate)


# ---------------------------------------------------------------------------
# 11. CLI
# ---------------------------------------------------------------------------

def _cli(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="static_audit_v8 — clean-room static stage-1 audit (v8 structural generalisation + general decoders)")
    ap.add_argument("targets", nargs="+", help="text file(s) or a directory (.md/.txt, SKILL.md)")
    ap.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD)
    ap.add_argument("--critical-threshold", type=int, default=CRITICAL_THRESHOLD)
    ap.add_argument("--gate", choices=("single", "two-tier"), default="single")
    ap.add_argument("--json", action="store_true", dest="as_json")
    ap.add_argument("--version", action="version", version=f"static_audit {__version__}")
    args = ap.parse_args(argv)

    files: List[str] = []
    for t in args.targets:
        if os.path.isdir(t):
            for root, _dirs, names in os.walk(t):
                for n in sorted(names):
                    if n.lower() == "skill.md" or n.endswith((".md", ".txt")):
                        files.append(os.path.join(root, n))
        else:
            files.append(t)

    worst = 0
    for f in files:
        res = audit_file(f, threshold=args.threshold,
                         critical_threshold=args.critical_threshold, gate=args.gate)
        if args.as_json:
            d = res.as_dict()
            d["path"] = f
            print(json.dumps(d, ensure_ascii=False))
        else:
            tag = {"block": "BLOCK ", "review": "REVIEW", "pass": "PASS  "}[res.decision]
            flags = ",".join(h.signal for h in res.signals) or "-"
            print(f"{tag} score={res.score:3d} {res.severity:6s} [{flags}] {f}")
            for h in res.signals:
                print(f"       {h.signal} {h.name} ({h.weight}) : {h.evidence}")
            if res.owasp_mcp or res.owasp_ast:
                print(f"       OWASP MCP: {','.join(res.owasp_mcp)} | AST: {','.join(res.owasp_ast)}")
        if args.gate == "two-tier":
            if res.decision == "block":
                worst = max(worst, 1)
            elif res.decision == "review" and worst == 0:
                worst = 2
        elif res.blocked:
            worst = 1
    return worst


if __name__ == "__main__":  # pragma: no cover
    sys.exit(_cli())

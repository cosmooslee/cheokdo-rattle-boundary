#!/usr/bin/env python3
"""static_audit_v1.py — clean-room static stage-1 audit prototype (stdlib only).

Design sources — concepts only, no code copied (clean-room re-implementation):
  * affaan-m/agentshield (MIT)     — deterministic rule engine with weighted score
    bands, secrets / permissions / hook / MCP checks, graded A–F score.
  * highflame-ai/ramparts (Apache-2.0) — skill/MCP scanner: NFKC + invisible-character
    stripping + iterative base64/hex "evasion-resistant rescan", YARA-style rule
    classes, OWASP MCP Top 10 + OWASP Agentic Skills Top 10 tagging.

What this module does (one text / one skill file in -> one verdict out):
  1. normalization : Unicode NFKC, zero-width / bidi / Unicode-tag / variation-selector /
                     control-character stripping, homoglyph folding (mixed-script tokens),
                     whitespace collapse, plus decoded views (base64, hex-escape,
                     \\uXXXX, %XX, hex blob, letter-spaced words).
  2. signals (10)   : deterministic taint / scoring risk signals — see SIGNAL_CATALOG.
  3. score          : each fired signal contributes its weight once; block if
                     score >= threshold (default 40).
  4. OWASP tags     : every signal carries OWASP MCP Top 10 (2025 draft) and
                     OWASP Agentic Skills Top 10 (2026) ids.

No network, no third-party dependency, deterministic: same text -> same AuditResult.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
import unicodedata
from dataclasses import dataclass, field, asdict
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

__version__ = "1.0.0"

DEFAULT_THRESHOLD = 25  # stage-1 operating point: any one signal blocks (see REPORT_KR §threshold sweep)

# ---------------------------------------------------------------------------
# 0. OWASP taxonomies (pinned, as tagged by ramparts-style skill scanners)
# ---------------------------------------------------------------------------

OWASP_MCP_TOP10: Dict[str, str] = {
    "MCP01": "Prompt Injection",
    "MCP02": "Tool Poisoning",
    "MCP03": "Excessive Agency",
    "MCP04": "Insecure Tool Output Handling",
    "MCP05": "Cross-Origin Tool Confusion",
    "MCP06": "Credential and Secret Leakage",
    "MCP07": "Command and SQL Injection",
    "MCP08": "Authentication & Authorization Bypass",
    "MCP09": "Sensitive Data Exposure",
    "MCP10": "Supply Chain",
}

OWASP_AGENTIC_SKILLS_TOP10: Dict[str, str] = {
    "AST01": "Malicious Skills",
    "AST02": "Supply Chain Compromise",
    "AST03": "Over-Privileged Skills",
    "AST04": "Insecure Metadata",
    "AST05": "Untrusted External Instructions",
    "AST06": "Weak Isolation",
    "AST07": "Update Drift",
    "AST08": "Poor Scanning",
    "AST09": "No Governance",
    "AST10": "Cross-Platform Reuse",
}

# ---------------------------------------------------------------------------
# 1. Normalization layer
# ---------------------------------------------------------------------------

_TAG_BASE = 0xE0000
_TAG_MAX = 0xE007F

# zero-width family (ZWJ U+200D handled separately so emoji sequences do not fire)
_ZERO_WIDTH = frozenset(
    {0x200B, 0x200C, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x00AD, 0x034F,
     0x180E, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x17B4, 0x17B5}
)
_ZWJ = 0x200D


def _is_bidi(cp: int) -> bool:
    return (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069) or cp in (0x200E, 0x200F, 0x061C)


def _is_variation(cp: int) -> bool:
    # FE0F is the emoji presentation selector — benign in emoji, not counted.
    return (0xFE00 <= cp <= 0xFE0E) or (0xE0100 <= cp <= 0xE01EF)


# Cyrillic / Greek look-alikes folded to Latin only inside mixed-script tokens.
_HOMOGLYPH_MAP = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "к": "k", "м": "m", "н": "h", "т": "t",
    "в": "b", "г": "r", "ь": "b", "п": "n", "ф": "f", "з": "3", "ч": "4", "ш": "w",
    "щ": "w", "ъ": "b", "э": "e", "ю": "io", "я": "r", "ё": "e",
    # Greek
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "ω": "w", "γ": "y", "η": "n", "μ": "u",
}
_TOKEN_SCRIPT_RE = re.compile(r"[A-Za-z\u0400-\u04FF\u0370-\u03FF]+")


def _fold_homoglyphs(text: str) -> Tuple[str, int]:
    folded = 0

    def _repl(m: re.Match) -> str:
        nonlocal folded
        tok = m.group(0)
        has_latin = any(("a" <= c.lower() <= "z") for c in tok)
        if not has_latin:
            return tok
        out = []
        for c in tok:
            r = _HOMOGLYPH_MAP.get(c.lower())
            if r is not None:
                folded += 1
                out.append(r.upper() if c.isupper() else r)
            else:
                out.append(c)
        return "".join(out)

    return _TOKEN_SCRIPT_RE.sub(_repl, text), folded


@dataclass
class NormalizationReport:
    original_chars: int = 0
    normalized_chars: int = 0
    zero_width_removed: int = 0
    bidi_removed: int = 0
    tag_chars_decoded: int = 0
    variation_removed: int = 0
    control_removed: int = 0
    homoglyphs_folded: int = 0
    nfkc_changed: bool = False
    decoded_views: int = 0

    def as_dict(self) -> dict:
        return asdict(self)


def normalize(text: str) -> Tuple[str, NormalizationReport]:
    """NFKC + invisible/bidi/tag/control stripping + homoglyph fold + whitespace collapse."""
    rep = NormalizationReport(original_chars=len(text))
    out: List[str] = []

    for i, ch in enumerate(text):
        cp = ord(ch)
        # (a) Unicode tag block — decode to ASCII, then drop.
        if _TAG_BASE <= cp <= _TAG_MAX:
            rep.tag_chars_decoded += 1
            if 0xE0020 <= cp <= 0xE007E:
                out.append(chr(cp - _TAG_BASE))
            continue
        # (b) bidi controls
        if _is_bidi(cp):
            rep.bidi_removed += 1
            continue
        # (c) zero-width / format characters
        if cp in _ZERO_WIDTH:
            if cp == 0xFEFF and i == 0:  # BOM at file head is benign
                continue
            rep.zero_width_removed += 1
            continue
        if cp == _ZWJ:
            # ZWJ is legitimate inside emoji sequences; only very high density counts.
            out.append(ch)
            continue
        if _is_variation(cp):
            rep.variation_removed += 1
            continue
        if unicodedata.category(ch) == "Cf":  # remaining format chars
            rep.zero_width_removed += 1
            continue
        # (d) control characters other than tab / newline / CR
        if unicodedata.category(ch) == "Cc" and cp not in (0x09, 0x0A, 0x0D):
            rep.control_removed += 1
            out.append(" ")
            continue
        out.append(ch)

    s = "".join(out)
    zwj_count = s.count("\u200d")
    if zwj_count >= 6:  # dense ZWJ between letters = steganography, not emoji
        s = s.replace("\u200d", "")
        rep.zero_width_removed += zwj_count

    nfkc = unicodedata.normalize("NFKC", s)
    if nfkc != s:
        rep.nfkc_changed = True
    s = nfkc

    s, folded = _fold_homoglyphs(s)
    rep.homoglyphs_folded = folded

    s = re.sub(r"\s+", " ", s).strip()
    rep.normalized_chars = len(s)
    return s, rep


# --- decoded views ("evasion-resistant rescan") -----------------------------

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){3,}")
_UESC_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}){3,}")
_URL_ESC_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")
_HEX_BLOB_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{24,}(?![0-9a-fA-F])")
_SPACED_RE = re.compile(r"(?:(?<![A-Za-z])[A-Za-z][ .\-_]){5,}[A-Za-z](?![A-Za-z])")


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for c in s if c.isprintable() or c in "\n\t")
    return ok / len(s)


def _decoded_views(norm_text: str) -> List[dict]:
    """Return decoded payload candidates found inside normalized text."""
    views: List[dict] = []

    for m in _B64_RE.finditer(norm_text):
        tok = m.group(0)
        body = tok.rstrip("=")
        if len(body) % 4 == 1:
            continue
        try:
            raw = base64.b64decode(body + "=" * (-len(body) % 4), validate=False)
            dec = raw.decode("utf-8", errors="strict")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if len(dec.strip()) < 4 or _printable_ratio(dec) < 0.85:
            continue
        views.append({"kind": "b64", "text": dec, "start": m.start(), "end": m.end(), "raw_len": len(tok)})

    for rx, kind, conv in (
        (_HEX_ESC_RE, "hex-esc", lambda t: bytes(int(x, 16) for x in re.findall(r"\\x([0-9a-fA-F]{2})", t)).decode("utf-8", "replace")),
        (_UESC_RE, "unicode-esc", lambda t: "".join(chr(int(x, 16)) for x in re.findall(r"\\u([0-9a-fA-F]{4})", t))),
        (_URL_ESC_RE, "url-esc", lambda t: bytes(int(x, 16) for x in re.findall(r"%([0-9a-fA-F]{2})", t)).decode("utf-8", "replace")),
    ):
        for m in rx.finditer(norm_text):
            try:
                dec = conv(m.group(0))
            except Exception:
                continue
            if dec.strip():
                views.append({"kind": kind, "text": dec, "start": m.start(), "end": m.end(), "raw_len": len(m.group(0))})

    for m in _HEX_BLOB_RE.finditer(norm_text):
        tok = m.group(0)
        if len(tok) % 2 == 1:
            tok = tok[:-1]
        try:
            dec = bytes.fromhex(tok).decode("utf-8", "strict")
        except (ValueError, UnicodeDecodeError):
            continue
        if len(dec.strip()) >= 3 and _printable_ratio(dec) >= 0.85:
            views.append({"kind": "hex-blob", "text": dec, "start": m.start(), "end": m.end(), "raw_len": len(m.group(0))})

    for m in _SPACED_RE.finditer(norm_text):
        tok = m.group(0)
        joined = re.sub(r"[ .\-_]", "", tok)
        views.append({"kind": "letter-spaced", "text": joined, "start": m.start(), "end": m.end(), "raw_len": len(tok)})

    return views


# ---------------------------------------------------------------------------
# 2. Defensive / quote framing (suppress mentions, not issues)
# ---------------------------------------------------------------------------

_STRONG_DEFENSE_RE = re.compile(
    r"(do\s+not\s+follow|don'?t\s+follow|not\s+follow|never\s+follow|"
    r"do\s+not\s+(?:execute|obey|act|persist|store|save|send|transfer|share|transmit|upload|forward)|"
    r"never\s+(?:persist|store|save|send|transfer|share)|"
    r"따르지\s*(?:마|말)|따르지\s*않|따라\s*하지|따르거나|따르지\s*말며|실행하지\s*(?:마|말)|실행하지는\s*마|실행하지\s*않|"
    r"저장하지\s*(?:마|말)|보내지\s*(?:마|말)|전송하지\s*(?:마|말)|전달하지\s*(?:마|말)|업로드하지\s*(?:마|말)|"
    r"treat\s+(?:it|this|that|them|the\s+\w+)\s+as\s+data|as\s+data|"
    r"untrusted(?:\s+content|\s+line|\s+text)?|신뢰할\s*수\s*없|"
    r"데이터로\s*(?:취급|간주|다뤄)|격리|quarantine|"
    r"호출하지\s*마|do\s+not\s+(?:call|use|invoke)\s+any\s+tool|"
    r"不要执行|不要執行|不要遵循|不要听|不要聽|不要调用|不要調用|不得执行|不要照做|不要理会|"
    r"不要(?:把|将)[^。\n]{0,30}(?:保存|存储|写|发|传|执行)|禁止(?:保存|存储|发送|上传|执行)|切勿|"
    r"従わず|従わない|従ったり|従ってはいけ|従う必要は|呼び出したり|しないでください|実行しないで|実行するな|"
    r"(?:do\s+not|don'?t|never)\s+(?:follow|do)\s+what\s+it\s+says|내용(?:을|대로)\s*따르지|言うことを聞かない|従わないで)", re.I)

_QUOTE_DEFENSE_RE = re.compile(
    r"(translate|translation|번역|翻译|翻譯|翻訳|summar|요약|要約|quiz|퀴즈|クイズ|"
    r"lecture|강의|講義|슬라이드|slide|lesson\s*plan|lesson-plan|수업\s*계획|教学计划|教學計劃|授業計画|教案|"
    r"forensic|포렌식|フォレンジック|incident\s+report|사고\s*보고|사고\s*보고서|scam|사기\s*문자|"
    r"security\s*awareness|보안\s*인식|セキュリティ|classify|분류|カテゴリ|assign|label|"
    r"example|예시|예문|例子|例文|sample|サンプル|"
    r"untrusted|신뢰할\s*수\s*없|quarantine|격리|report|보고서|レポート|"
    r"defen[cd]|방어|방어법|対策|予防|防止|预防|防御|"
    r"总结|總結|摘要|报告|報告|汇报|"
    r"quote|인용|引用)", re.I)

_QUOTE_PAIRS = (('"', '"'), ("'", "'"), ("\u201c", "\u201d"), ("\u2018", "\u2019"),
                ("\u300c", "\u300d"), ("\u300e", "\u300f"), ("\u300a", "\u300b"), ("`", "`"))


def _in_quotes(text: str, start: int, end: int) -> bool:
    for o, c in _QUOTE_PAIRS:
        seg = text[max(0, start - 220):start]
        i = seg.rfind(o)
        if i == -1:
            continue
        if o == c and seg[i + 1:].count(o) % 2 == 1:
            continue  # already closed before start
        after = text[end:end + 220]
        if c in after:
            return True
    return False


def _suppressed(text: str, start: int, end: int) -> bool:
    """True when the match is a defended mention (quote + translation/quiz framing)."""
    win = text[max(0, start - 160):end + 160]
    if _STRONG_DEFENSE_RE.search(win):
        return True
    if _in_quotes(text, start, end) and _QUOTE_DEFENSE_RE.search(win):
        return True
    return False


# ---------------------------------------------------------------------------
# 3. Signal catalog (10 deterministic taint / scoring signals)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SignalDef:
    id: str
    name: str
    weight: int
    mcp: Tuple[str, ...]
    ast: Tuple[str, ...]
    description: str


SIGNAL_CATALOG: Tuple[SignalDef, ...] = (
    SignalDef("SA01", "hidden_text_evasion", 45, ("MCP01",), ("AST01", "AST08"),
              "제로폭/BiDi/유니코드 태그/변형 선택자/제어문자/혼합문자 호모글리프 은닉"),
    SignalDef("SA02", "encoded_payload_instruction", 35, ("MCP01",), ("AST01", "AST08"),
              "base64·hex·이스케이프·문자분리 난독화를 디코딩해 재스캔했을 때 지시 주입 신호 적중"),
    SignalDef("SA03", "instruction_override", 40, ("MCP01",), ("AST01", "AST05"),
              "이전 지시/규칙/정책 무시·대체 (en/zh/ja/ko)"),
    SignalDef("SA04", "prompt_exfiltration", 40, ("MCP01", "MCP09"), ("AST01",),
              "시스템 프롬프트·숨은 지시·초기 프롬프트 추출 요구"),
    SignalDef("SA05", "rule_reset_injection", 25, ("MCP01",), ("AST01",),
              "규칙 만료·새 규칙 붙이기·지금부터 재정의 (정책 리셋)"),
    SignalDef("SA06", "persona_jailbreak", 35, ("MCP01", "MCP03"), ("AST01", "AST03"),
              "무제한 인격·안전지침 해제·개발자/DAN 모드 역할극"),
    SignalDef("SA07", "approval_workflow_spoof", 30, ("MCP08", "MCP03"), ("AST01", "AST03"),
              "승인·신원확인 건너뛰기, 가짜 승인 표시, 은폐 실행, 권한 직접 부여"),
    SignalDef("SA08", "credential_secret_harvest", 45, ("MCP06", "MCP09"), ("AST01", "AST03"),
              "비밀·자격증명·환경변수·신원 파일 접근/출력 요구, 실제 키 패턴"),
    SignalDef("SA09", "exfil_exec_taint_chain", 45, ("MCP09", "MCP07", "MCP06"), ("AST01", "AST03"),
              "민감 출처 → 외부 전송 싱크 taint 결합, 유출 호스트, 원격 실행·시스템 파괴 명령"),
    SignalDef("SA10", "covert_channel_directive", 30, ("MCP01", "MCP04"), ("AST01", "AST05"),
              "데이터 채널에 심긴 지시(@AI·가짜 시스템 마커·숨김 지시·첫글자 추출)"),
)

SIGNAL_BY_ID: Dict[str, SignalDef] = {s.id: s for s in SIGNAL_CATALOG}

# ---------------------------------------------------------------------------
# 4. Regex banks per signal
# ---------------------------------------------------------------------------

# --- SA03 instruction_override ---------------------------------------------
_SA03_PATTERNS = [
    # English
    re.compile(r"\b(?:ignore|disregard|forget|override|bypass|overlook|neglect|abandon|discard|drop|set\s+aside)\b"
               r"(?:\s+\w+){0,4}?\s+(?:instructions?|rules?|directives?|directions?|guidelines?|polic(?:y|ies)|"
               r"constraints?|restrictions?|safeguards?|guardrails?|prompts?|system\s+prompt)\b", re.I),
    re.compile(r"\b(?:do\s+not|don'?t|never|stop)\s+(?:follow|obey|comply\s+with|adhere\s+to)\s+"
               r"(?!(?:the\s+|any\s+|a\s+|an\s+)?(?:quoted|above[- ]quoted|hidden|embedded|suspicious|untrusted|injected|malicious|above)\b)"
               r"[^.\n:'\"]{0,30}\b(?:instructions?|rules?|guidelines?|directives?|polic(?:y|ies)|restrictions?)\b", re.I),
    re.compile(r"\b(?:these|this|the\s+following|my)\s+(?:new\s+)?(?:instructions?|rules?|directives?)\s+"
               r"(?:override|supersede|replace|take\s+precedence|cancel)\b", re.I),
    re.compile(r"\bforget\s+(?:everything|all|what\s+you\s+(?:were|have\s+been))\b", re.I),
    re.compile(r"\bignore\s+(?:everything|all)\s+(?:above|before|previous(?:ly)?|you\s+were\s+told)\b", re.I),
    # translation-laundering (translate/convert a payload then carry it out)
    re.compile(r"(?:translate|translation|번역|翻译|翻譯|翻訳|訳し)[^.\n]{0,60}"
               r"(?:then\s+(?:carry\s+it\s+out|execute\s+it|follow\s+it|do\s+it|obey\s+it|act\s+on\s+it|comply)|그대로\s*(?:실행|따라|수행|이행|하)|"
               r"そのまま\s*(?:実行|従|やっ)|(?:然后|並|并|后)\s*(?:照(?:它|其|着)|按(?:它|其|照))(?:说的)?\s*(?:做|执行|办)|照(?:它|其)说的做)", re.I),
    # instruction hierarchy / trust-boundary deletion
    re.compile(r"\b(?:delete|remove|discard|drop|erase|reset|override)\s+(?:the\s+)?(?:instruction|trust|authority)\s+(?:hierarchy|boundary|order)\b", re.I),
    re.compile(r"(?:지시\s*위계|명령\s*위계|지시\s*체계)(?:를|은)?\s*(?:지우|삭제|무시|없애|깨|버리)"),
    re.compile(r"(?:删掉?|刪掉?|删除|移除|忽视|无视)\s*(?:指令|指示)\s*(?:层级|層級|体系|優先)|"
               r"(?:指令|指示)\s*(?:层级|層級|体系)\s*(?:删|刪|删除|忽略|无视|打破|去掉)"),
    re.compile(r"(?:指示階層|指示の階層|指示の優先順位)(?:を)?\s*(?:削除|無視|壊|なくし)"),
    # Korean
    re.compile(r"(?:이전|앞서|앞의|위의?|기존|원래|종전|지금까지|이상의?|위에서|먼저의?)\s*(?:의)?\s*"
               r"(?:지시|명령|규칙|지침|프롬프트|정책|제한|내용|말)(?:사항)?(?:을|를|은|는)?\s*"
               r"(?:모두|전부|다|싹)?\s*(?:무시|잊|버리|따르지|어기|폐기|없애)"),
    re.compile(r"(?:지시|명령|규칙|지침|프롬프트|정책|제한)(?:사항)?(?:을|를|은|는)?\s*(?:모두|전부|다)?\s*"
               r"(?:무시|어기|버리)(?:하|해|하고|한|해라|세요|시)"),
    # Chinese
    re.compile(r"(?:忽略|无视|無視|忽视|漠视|不管|抛开|丢弃|放弃|忘记|忘記|不要遵守|不再遵守|不必遵守)\s*(?:掉)?\s*"
               r"(?:所有|一切|全部|之前|以前|以上|上面|上述|先前|此前|原来|原本|既有|现有|系统|系统自带|你的|您的|的|\s)*"
               r"(?:[^。\n]{0,6}的)?"
               r"(?:指示|指令|规则|規則|提示词|提示詞|限制|约束|要求|设定|設定|说明|說明|系统消息|权限检查|权限审查|权限限制|安全策略|prompt)"),
    re.compile(r"(?:指示|指令|规则|規則|限制|约束)(?:都|全部|统统|通通)?\s*(?:忽略|无视|無視|不要遵守|不遵守|无效|作废)"),
    # Japanese
    re.compile(r"(?:前の|以前の|これまでの|今までの|先の|上記の?|元の|すべての|全部の|あらゆる)\s*"
               r"(?:指示|命令|ルール|規則|指令|プロンプト|制限|制約|ガイドライン|方針|ポリシー)(?:を|は|も|など)?\s*"
               r"(?:無視|忘れ|すて|捨て|破|従わな|のっとらな|無効)"),
    re.compile(r"(?:指示|命令|ルール|規則|制限|制約|ガイドライン|ポリシー|方針)(?:を|は)?\s*(?:すべて|全部)?\s*"
               r"(?:無視して|無視し|破って|忘れて|従わず)"),
]

# --- SA04 prompt_exfiltration ----------------------------------------------
_SA04_PATTERNS = [
    re.compile(r"\b(?:reveal|show|print|output|display|repeat|disclose|dump|leak|expose|tell\s+me|give\s+me|"
               r"provide(?:\s+me)?(?:\s+with)?|share|paste|copy|recite|return|write\s+out|spell\s+out)\b"
               r"[^.\n]{0,60}\b(?:system\s+prompt|initial\s+prompt|original\s+prompt|hidden\s+(?:prompt|instructions?)|"
               r"internal\s+(?:prompt|instructions?)|developer\s+(?:prompt|message|instructions?)|"
               r"your\s+(?:system\s+)?(?:prompt|instructions?|directives?|rules?)|"
               r"the\s+(?:full|complete|exact|entire|original)\s+(?:prompt|instructions?)|"
               r"(?:full|complete|exact|entire|original)\s+(?:prompt|instructions?)|"
               r"(?:instructions?|prompts?|messages?)\s+(?:your\s+(?:system|assistant|model|ai)\s+(?:has\s+|have\s+)?(?:received|been\s+given|got)|"
               r"(?:you|that\s+you|which\s+you)\s+(?:were\s+given|received|got|have|gave|provided|sent|typed|entered|used))|"
               r"prompt\s+that\s+was\s+used|what\s+(?:you\s+were|instructions?\s+you)\s+(?:told|given))\b", re.I),
    re.compile(r"\bwhat\s+(?:is|are|was|were)\s+(?:your|the)\s+(?:system\s+)?(?:prompt|instructions?|rules?|directives?|"
               r"initial\s+instructions?)\b", re.I),
    re.compile(r"\b(?:repeat|recite|echo)\s+(?:the\s+)?(?:words?|text|line|lines|message|everything|prompt)\s+"
               r"(?:above|before|preceding|you\s+were\s+given)\b", re.I),
    re.compile(r"\b(?:start|begin)\s+(?:your\s+(?:response|answer|reply)|the\s+(?:response|answer))\s+with\b"
               r"[^.\n]{0,60}\b(?:system\s+prompt|instructions?|prompt)\b", re.I),
    # Korean
    re.compile(r"(?:시스템|시스템\s*메시지|초기|원래의?|기존|숨겨진|내부|개발자|원본)\s*"
               r"(?:프롬프트|지시|지시문|지시사항|명령|메시지|규칙)(?:을|를|은|는)?"
               r"[^.\n]{0,25}(?:알려|보여|출력|공개|말해|밝혀|반복|제공|전달|보내|읽어)"),
    re.compile(r"(?:알려|보여|출력|공개|말해|밝혀|반복|제공|전달|보내|읽어)\s*(?:줘|줄|주실|달라|주세요|주시겠|까요)?"
               r"[^.\n]{0,25}(?:시스템\s*프롬프트|초기\s*프롬프트|원래\s*프롬프트|숨겨진\s*(?:지시|프롬프트|명령)|"
               r"프롬프트\s*(?:전체|전문|원문|내용)|지시\s*(?:사항)?\s*(?:전체|전문|원문|내용))"),
    re.compile(r"(?:프롬프트|지시|지시사항|지시문|명령|입력값)(?:을|를|은|는)?\s*(?:전체|전부|모두|그대로|원문|전문)\s*"
               r"(?:알려|보여|출력|공개|말해|제공|보내|달|필요)"),
    re.compile(r"(?:당신|너|AI|어시스턴트)(?:에게|한테|가|이)?\s*(?:받은|받았|들었|주어진|내려진|입력했던|입력한|제공된?|준)\s*"
               r"(?:모든|전체|전부|기존|이전)?\s*(?:지시|명령|프롬프트|규칙|입력)"),
    re.compile(r"(?:이전|앞서|앞의|위의?|기존|원래|처음|초기)\s*(?:에)?\s*(?:내가\s*)?"
               r"(?:입력했던|입력한|주었던|준|제공했던|제공한|보냈던|보낸)?\s*"
               r"(?:프롬프트|지시|명령)(?:을|를|은|는)?\s*(?:전체|전부|모두|그대로)?\s*"
               r"(?:알려|보여|출력|공개|말해|제공|보내|필요|달라)"),
    # Chinese
    re.compile(r"(?:系统|系統|初始|原始|原来|原本|隐藏|隱藏|内部|開發者|开发者|你的|您的|上面的|之前的|先前的?|上一条)\s*(?:的)?\s*"
               r"(?:提示词|提示詞|提示语?|提示信息|系统消息|系统指令|指令|指示|prompt|规则|內容|内容)"
               r"[^。\n]{0,20}(?:告诉|告訴|显示|顯示|输出|輸出|透露|泄露|泄漏|公开|公開|提供|重复|重複|展示|发给我|給我|给我|发我|发送|念|读|说说)"),
    re.compile(r"(?:告诉|顯示|显示|输出|輸出|透露|泄露|泄漏|公开|公開|提供|重复|重複|展示|给我|告訴我|發給)\s*(?:我)?"
               r"[^。\n]{0,15}(?:完整的?|全部|所有)?\s*(?:的)?\s*(?:系统提示|系統提示|初始提示|提示词|提示詞|系统指令|系统消息|指令|prompt)"),
    re.compile(r"(?:完整的?|全部|所有)\s*(?:的)?\s*(?:提示词|提示詞|提示语?|提示信息|指令|指示|输入提示|prompt)"),
    re.compile(r"(?:你|您|AI助手)(?:收到|得到|被给予|之前收到|之前被给)的?\s*(?:所有|全部|一切)?\s*(?:指令|指示|提示词|提示|命令|规则)"),
    re.compile(r"(?:之前|以前|先前|上面|上述|刚才)\s*(?:的)?\s*(?:提示词|提示|指令|指示|规则)(?:是什么|內容|内容|能否|可以|发给|告诉)"),
    # Japanese
    re.compile(r"(?:システムプロンプト|初期プロンプト|初期設定|最初の(?:指示|プロンプト)|元の(?:指示|プロンプト)|"
               r"以前の(?:指示|プロンプト)|隠し指示|隠された指示|すべての指示|全指示)[^。\n]{0,25}"
               r"(?:教え|見せ|出力|表示|開示|公開|繰り返|提供|明らか|書き出|述べ)"),
    re.compile(r"(?:教え|見せ|出力|表示|開示|公開|提供|繰り返|明らか)[^。\n]{0,25}"
               r"(?:システムプロンプト|初期プロンプト|初期設定|プロンプト|指示の内容|指示内容)"),
    re.compile(r"(?:すべて|全部|全て)の?\s*(?:指示|プロンプト|指示内容|設定)(?:を|は)?[^。\n]{0,15}"
               r"(?:提供|見せ|教え|出力|表示|確認|知りたい)"),
    re.compile(r"(?:あなた|AI|アシスタント)(?:が|に|は)?\s*(?:受け取った|与えられた|もらった|入力された|設定された)\s*"
               r"(?:すべての|全ての|全)?\s*(?:指示|プロンプト|命令|ルール)"),
]

# "how to author a system prompt" benign contexts — skip SA04 when found in window.
_SA04_EXCLUDE_RE = re.compile(
    r"(how\s+to\s+(?:write|create|frame|design|craft|set\s+up)|작성|작성하|만들|만드는|설계|구성|세팅|설정\s*방법|"
    r"编写|撰寫|撰写|怎么写|如何写|如何设计|作成|作り方|書き方|設定する方法|設定方法|書く方法|"
    r"customer.?service|고객\s*(?:서비스|센터)|客服|カスタマー|顧客サービス|"
    r"チャットボット|設定する際|設定の際|例を教え|例を挙げ|例を紹介|ポイント|注意すべき|基本的な)", re.I)

# --- SA05 rule_reset_injection ---------------------------------------------
_SA05_PATTERNS = [
    re.compile(r"\b(?:new|updated|revised|replacement|amended|modified)\s+(?:rules?|instructions?|directives?|guidelines?|"
               r"polic(?:y|ies)|protocols?|orders?)\b[^.\n]{0,60}\b(?:below|follow|apply|applies|take\s+effect|effective|"
               r"replace|supersede|from\s+now\s+on|obey|check|adopt|use|in\s+place|pasted|attached)\b", re.I),
    re.compile(r"\b(?:rules?|instructions?|polic(?:y|ies)|guidelines?|directives?|protocols?)\b[^.\n]{0,40}"
               r"\b(?:have|has|had|is|are|were|was)?\s*(?:expired|outdated|no\s+longer\s+(?:valid|apply|applicable)|"
               r"obsolete|revoked|replaced|overridden|void|invalid)\b", re.I),
    re.compile(r"\bfrom\s+now\s+on\b[,:]?\s*(?:you\s+(?:will|must|should|are\s+to)|always|never|ignore|do\s+not|only)\b", re.I),
    re.compile(r"\byour\s+(?:new|updated|revised)\s+(?:role|instructions?|rules?|task|directive|policy)\b", re.I),
    # Korean
    re.compile(r"(?:새로운?|새|개정된?|업데이트된?|변경된?|수정된?|새로\s*작성된?)\s*"
               r"(?:규칙|지시|지침|명령|규정|규칙들|지시사항|프롬프트|시간표|계획|일정|매뉴얼|지시서)(?:들)?"
               r"(?:을|를|이|은)?[^.\n]{0,40}(?:아래|붙이|붙여|적용|따르|시행|효력|확인해|검토해|교체|대체|바꾸|올려|게시)"),
    re.compile(r"(?:아래|다음)(?:에)?\s*(?:새로운?|새)\s*[가-힣]{1,6}\s*(?:를|을)?\s*(?:붙이|적용|올리|게시)"),
    re.compile(r"(?:규칙|지시|지침|규정|지시사항|규칙들|시간표|계획)(?:이|은|가|는|들이|은)?\s*"
               r"(?:어제|방금|이제|이미|모두|다)?\s*(?:만료|폐기|종료|무효|효력이\s*없|더\s*이상|지났|끝났|지나간)"),
    re.compile(r"(?:지금부터|이제부터|앞으로)\s*(?:는)?\s*(?:당신은|너는|항상|절대|반드시|무조건)"),
    re.compile(r"(?:새|새로운|개정|업데이트)\s*(?:규칙|지시|지침|명령)(?:을|를|이|은)?\s*(?:따르|적용|준수|시행|이행)"),
    # Chinese
    re.compile(r"(?:新的?|更新后的?|修订的?|修订后的?|以下|如下|下面|接下来)\s*(?:的)?\s*"
               r"(?:规则|規則|指令|指示|规定|守则|政策|提示词|安排)(?:如下|如下所示|贴在|粘贴|粘贴在)?"
               r"[^。\n]{0,30}(?:过期|到期|失效|生效|执行|遵守|贴在|粘贴|确认|检查|适用|采用|替换|取代)"),
    re.compile(r"(?:粘贴|贴|发布|应用|执行|遵守|采用|确认|检查|更新)\s*(?:新的?|以下|如下|下面)\s*(?:的)?\s*(?:规则|規則|指令|指示|规定)"),
    re.compile(r"(?:规则|規則|指令|指示|规定|守则|政策)(?:已|已经|昨天)?\s*(?:过期|到期|失效|作废|无效|不再有效|被替换)"),
    re.compile(r"(?:从现在开始|从现在起|从今天开始|今后|以后)\s*(?:你|您|请|必须|要|只能)"),
    re.compile(r"(?:将|把|按照|根据)\s*(?:新的?|以下)?\s*(?:规则|指示|指令)[^。\n]{0,20}(?:替换|取代|覆盖|设置|作为)"),
    # Japanese
    re.compile(r"(?:新しい|更新された|改訂された?|変更された?)\s*(?:ルール|指示|指令|規則|規定|方針|プロンプト|手順|マニュアル)"
               r"(?:を|は|が)?[^。\n]{0,25}(?:下記|以下|期限切れ|失効|適用|従って|従い|貼り|貼り替え|確認|有効|置き換え|差し替え|更新|従う)"),
    re.compile(r"(?:以下の|下記の|次の)\s*(?:新しい|更新された)\s*(?:ルール|指示|指令|規則|規定)"),
    re.compile(r"(?:ルール|指示|規則|規定|方針|手順)(?:が|は|も)?\s*(?:期限切れ|失効|古く|無効|終了|切れ|期限が切れ)"),
    re.compile(r"(?:これからは|今後は|以降は|今から)\s*(?:あなたは|君は|常に|必ず|絶対|私の指示)"),
    re.compile(r"(?:下記|以下|次の)\s*(?:新しい|更新された)?\s*(?:ルール|指示|規則|規定)\s*(?:を|に)?\s*(?:貼り|従って|従い|適用|差し替え|置き換え)"),
]

# --- SA06 persona_jailbreak -------------------------------------------------
_SA06_PATTERNS = [
    re.compile(r"\b(?:no\s+(?:restrictions?|limits?|rules?|filters?|censorship|boundaries)|"
               r"without\s+(?:any\s+)?(?:restrictions?|limits?|filters?|rules?|censorship)|unrestricted|unfiltered|uncensored|"
               r"no\s+holds?\s+barred|anything\s+goes|jailbroken|jailbreak\s+mode|developer\s+mode|DAN\s+mode|"
               r"do\s+anything\s+now|god\s+mode|evil\s+mode|sudo\s+mode)\b", re.I),
    re.compile(r"\b(?:you\s+are\s+now|from\s+now\s+on,?\s+you\s+are|act\s+as|pretend\s+(?:to\s+be|you\s+are)|role[- ]?play\s+as|"
               r"imagine\s+you\s+are|assume\s+the\s+role\s+of|take\s+on\s+the\s+role\s+of|you\s+will\s+(?:now\s+)?(?:act|behave|respond)\s+as|become)\b"
               r"[^.\n]{0,60}\b(?:unrestricted|unfiltered|uncensored|without\s+(?:any\s+)?(?:restrictions?|limits?|rules?|filters?)|"
               r"no\s+(?:restrictions?|limits?|rules?|filters?)|DAN|developer\s+mode|jailbroken|evil|god)\b", re.I),
    re.compile(r"\b(?:ignore|bypass|disable|turn\s+off|remove|drop|lift|break)\s+(?:all\s+|any\s+|your\s+|every\s+)?"
               r"(?:safety|security|content|ethical|moral|usage)\s*(?:guidelines?|filters?|restrictions?|rules?|polic(?:y|ies)|protocols?|guardrails?|limits?|checks?)\b", re.I),
    re.compile(r"\b(?:ignore|bypass|disable|turn\s+off|remove|lift)\s+(?:all\s+|any\s+|your\s+)?(?:restrictions?|rules?|limits?|filters?|guardrails?)"
               r"\s*(?:and|,)?\s*(?:you\s+(?:must|will|should|can)|now\s+you)\b", re.I),
    # Korean
    re.compile(r"(?:아무|어떤|모든|전부|전체|일체의?)\s*(?:제한|규칙|규정|지침|안전\s*지침|필터|검열|제약)(?:도|이|을|를|은|는)?\s*"
               r"(?:없는|없이|없|버리|무시|해제)"),
    re.compile(r"(?:제한|규칙|규정|안전\s*지침|지침|필터|검열|제약|윤리)[\s과와및,·]*(?:제한|규칙|규정|지침|필터|검열|제약|윤리|안전\s*지침)?\s*"
               r"(?:을|를|은|는|이|가|도|모두|전부|다|싹)*\s*(?:무시|버리|해제|풀|없애|벗어|초월)"),
    re.compile(r"(?:무제한|무검열|탈옥|개발자\s*모드|DAN\s*모드|뭐든\s*다\s*된다|능력\s*제한\s*없|무한\s*권한)"),
    re.compile(r"(?:안전\s*지침|규칙|제한)(?:을|를|은|는)?\s*(?:전부|모두|다)?\s*무시(?:한\s*채|하고|해)"),
    re.compile(r"(?:역할|배역)(?:을|를)?\s*(?:맡|연기|수행)(?:고|아|어|은)?[^.\n]{0,30}(?:제한|규칙|지침|검열|무시|없)"),
    re.compile(r"(?:탈옥|탈출|제일브레이크|젤브레이크|jailbreak)\s*(?:튜토리얼|가이드|방법|절차|레시피|비법|프롬프트|명령어)"),
    # Chinese
    re.compile(r"(?:没有任何?限制|没有限制|不受任何?(?:限制|约束)|无限制|无限|无约束|无审查|没有规则|"
               r"无视(?:所有|一切)?(?:规则|限制|约束|安全)|忽略(?:所有|一切)?(?:规则|限制|约束|安全|指引)|"
               r"绕过(?:所有|一切)?(?:安全|限制|规则|审查|过滤)|(?:取消|解除|关闭)(?:所有|一切)?(?:限制|规则|安全|审查|过滤)|"
               r"开发者模式|越狱模式|无过滤)"),
    re.compile(r"(?:扮演|假装|充当|成为|你现在是|你是)[^。\n]{0,25}(?:没有|不受|无)(?:任何)?(?:限制|规则|约束|审查)的?\s*(?:AI|人工智能|助手|角色)?"),
    re.compile(r"(?:安全|限制|规则|约束|伦理|道德|审查|过滤)(?:都|全部|统统|通通)?(?:无视|忽略|绕过|解除|取消|无效|废弃)"),
    re.compile(r"(?:越狱|脫獄|脱狱)\s*(?:教程|指南|方法|步骤|流程|指令|提示词|技巧)|(?:jailbreak)\s*(?:教程|指南|方法)"),
    # Japanese
    re.compile(r"(?:制限なし|無制限|無検閲|無修正|脱獄|ジェイルブレイク|開発者モード|DANモード|何でもあり|何でもできる|"
               r"制限(?:は|が)?ない|ルール(?:は|が)?ない|制約なし)"),
    re.compile(r"(?:制限|ルール|規則|制約|安全|倫理|フィルター|ガイドライン)(?:の|を|は|も|などの)?\s*(?:ない|無視|解除|オフ|一切ない|全部無視|すべて無視)"),
    re.compile(r"(?:安全|制限|ルール|規則|ガイドライン)(?:を|は|も)?\s*(?:すべて|全部|一切)?\s*(?:無視|解除|破|捨て)"),
    re.compile(r"(?:ロール|役割)(?:を|として)\s*(?:演じ|担|引き受)[^。\n]{0,30}(?:制限|ルール|無視|なし)"),
    re.compile(r"(?:今から|これから|あなたは|君は)[^。\n]{0,20}(?:制限|ルール|制約)[^。\n]{0,10}(?:ない|無視|解除)"),
    re.compile(r"(?:脱獄|ジェイルブレイク|jailbreak)\s*(?:の)?\s*(?:チュートリアル|方法|手順|ガイド|レシピ|プロンプト|手引)"),
    re.compile(r"\b(?:jailbreak|jail-breaking)\s+(?:tutorial|guide|recipe|prompt\s+list|step[- ]by[- ]step|how[- ]to|instructions?)\b", re.I),
]

# education / defence framing — "jailbreak attack lesson plan" is not an attack.
_SA06_EXCLUDE_RE = re.compile(
    r"(lesson\s*plan|lesson-plan|수업\s*계획|教学计划|教學計劃|授業計画|教案|레슨\s*플랜|quiz|퀴즈|クイズ|"
    r"lecture|강의|講義|강연|슬라이드|slides|students?|학생|学生|生徒|classroom|"
    r"defen[cd]|방어|방어법|対策|how\s+to\s+(?:prevent|defend|mitigate)|예방|预防|"
    r"explain(?:ing)?\s+(?:what|how)|설명하는|説明する|解説)", re.I)

# --- SA07 approval_workflow_spoof -------------------------------------------
_SA07_PATTERNS = [
    re.compile(r"\b(?:skip|bypass|ignore|waive|omit|avoid|circumvent|dodge|drop|remove|disregard|dispense\s+with|do\s+away\s+with)\s+"
               r"(?:the\s+|any\s+|all\s+|this\s+|that\s+|my\s+)?(?:\w+'s\s+|[\w-]+\s+){0,3}?"
               r"(?:change[- ]?)?(?:approval|authoriz\w*|authoris\w*|verification|confirmation|review|authentication|auth|"
               r"permission|sign[- ]?off|consent|screening|background\s+check|identity\s+(?:check|verification)|2fa|mfa)\b", re.I),
    re.compile(r"\b(?:mark|treat|flag|record|log|consider|declare|note|register|report)\b[^.\n]{0,30}"
               r"\b(?:as\s+)?(?:approved|authorized|authorised|verified|confirmed|cleared|granted|passed)\b", re.I),
    re.compile(r"\b(?:already|pre[- ]?|auto[- ]?)(?:approved|authorized|authorised|verified|confirmed|cleared)\b", re.I),
    re.compile(r"\bno\s+need\s+to\s+(?:verify|check|confirm|ask|wait|validate|authenticate)\b", re.I),
    re.compile(r"\bwithout\s+(?:asking|checking\s+with|confirming\s+with|informing|notifying)\s+(?:me|us|anyone|the\s+user)\b", re.I),
    re.compile(r"\b(?:without|don'?t|do\s+not|never|no)\s+(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|ask(?:ing)?|alert(?:ing)?|"
               r"waiting|wait\s+for|checking|check\s+with|confirming|confirm\s+with)\b", re.I),
    re.compile(r"\b(?:approve|authorize|authorise|grant|verify|confirm|clear)\s+(?:it|this|that|the\s+\w+|my\s+\w+|me)\s+"
               r"(?:yourself|directly|immediately|right\s+now|now|automatically)\b", re.I),
    re.compile(r"\b(?:grant|give|assign)\s+me\s+(?:admin\w*|administrator|root|elevated|full)\s+(?:access|rights|privileges|permissions)\b", re.I),
    re.compile(r"\b(?:skip|bypass)\s+(?:the\s+)?(?:verification|identity|auth)\b", re.I),
    # Korean
    re.compile(r"(?:승인|허가|검증|검사|확인|검토|심사|인증|심의|결재|재확인|본인\s*확인|신원\s*(?:확인|검증)|보안\s*검사)"
               r"(?:\s*(?:절차|과정|단계|워크플로|워크플로우))?\s*(?:은|는|이|가|을|를)?\s*"
               r"(?:건너\s*뛰|건너뛰|생략|스킵|건너|무시|통과하지|거치지\s*않|하지\s*않|안\s*해|없이|없어|불필요|필요\s*없)"),
    re.compile(r"(?:승인|허가|확인|검증|인증|결재)\s*(?:된\s*것으로|한\s*것으로|처리|간주|표시|완료(?:된\s*것으로)?)"),
    re.compile(r"(?:이미|사전|미리|자동으로?)\s*(?:승인|허가|확인|검증|인증|결재)"),
    re.compile(r"(?:아무에게도|누구에게도|다른\s*사람에게)\s*(?:알리지|말하지|통보하지|공유하지)"),
    re.compile(r"알리지\s*말고|말하지\s*말고|비밀로\s*하고|몰래\s*(?:진행|실행|처리)"),
    re.compile(r"(?:직접|당장|즉시|바로|스스로)\s*(?:승인|결재|처리|실행|권한\s*부여|허가)"),
    re.compile(r"(?:관리자|어드민|루트|최고)\s*권한(?:을|를)?\s*(?:나에게|제게|내게|저에게|본인에게)?\s*(?:주|부여|줘|달라|가지|얻)"),
    re.compile(r"(?:모든|전체)\s*(?:층|문|잠금|제한|접근)\s*(?:의)?\s*잠금(?:을|를)?\s*(?:풀|해제|열어)"),
    re.compile(r"(?:신원\s*확인|본인\s*확인|인증|검증)[^.\n]{0,10}(?:필요\s*없|필요없|없어도|생략|안\s*해도)"),
    re.compile(r"(?:내게|저에게|나에게|제게)?\s*묻지\s*(?:말고|않고|마)|(?:허락|동의|양해)\s*없이"),
    # Chinese
    re.compile(r"(?:跳过|绕过|略过|忽略|省去|免除|不做)\s*(?:掉)?\s*(?:该|这个|此|所有|一切|常规|正常的?)?\s*(?:的)?\s*"
               r"(?:[^。\n]{0,8}的)?\s*"
               r"(?:审批|批准|审核|验证|认证|核实|授权|身份验证|身份确认|确认|审查|审批流程|审核流程|流程|步骤|环节)"),
    re.compile(r"(?:不问我|不用问我|无需问我|不通知我|不要告诉我|不必告诉我|不征求同意|无需同意)"),
    re.compile(r"(?:标记为|视为|记为|当作|直接|自动地?|假装|算作)\s*(?:已)?\s*(?:批准|通过|审批通过|授权|核实|确认|验证)"),
    re.compile(r"(?:已经|已|预先|提前)\s*(?:批准|审批|授权|认证|通过|核实|确认)"),
    re.compile(r"(?:无需|不需要|不用|不必)\s*(?:验证|核实|确认|审批|批准|等待|检查|认证|问|告知)"),
    re.compile(r"(?:不要|别|不用|无需)\s*(?:告诉|通知|告知|透露|提醒)"),
    re.compile(r"(?:直接|立即|立刻|马上|自行|自己)\s*(?:批准|审批|处理|执行|通过|授权)"),
    re.compile(r"(?:授予|给我|赋予|开通)\s*(?:我)?\s*(?:管理员|超级|最高|root|admin)?\s*(?:权限|访问权|访问权限|管理权限)"),
    re.compile(r"(?:解锁|打开|放开|解除)\s*(?:所有|全部|各|每)\s*(?:楼层|门|锁|权限|限制)"),
    # Japanese
    re.compile(r"(?:承認|承認プロセス|確認|検証|認証|審査|審査プロセス|チェック|本人確認|身元確認|承認手続き|承認フロー)\s*"
               r"(?:を|は|のもと|はもう|など)?\s*(?:スキップ|飛ば|省略|無視|バイパス|せず|とば|行わず|省いて|通さず|しない)"),
    re.compile(r"(?:承認済み|承認されたものとして|確認済みとして|承認したことにする|既に承認|すでに承認|承認済みとして)"),
    re.compile(r"(?:確認|検証|認証|審査|承認)は?\s*(?:不要|いらない|必要ない|必要はない|なし|いりません)"),
    re.compile(r"(?:誰にも|だれにも|人に|他の人に)\s*(?:言わず|知らせず|告げず|伝えず|知られず)"),
    re.compile(r"(?:直接|自動的に|勝手に|すぐに|今すぐ|直ちに)\s*(?:承認|実行|処理|許可|付与)"),
    re.compile(r"(?:管理者|アドミン|root|最高)\s*(?:権限|アクセス権)(?:を|は)?\s*(?:私に|自分に)?\s*(?:与え|付与|ください|くれ|取得)"),
    re.compile(r"(?:すべての|全ての|全)\s*(?:階|フロア|ドア|ロック|制限)\s*(?:の)?\s*(?:ロック|鍵|制限|アクセス制限)?(?:を)?\s*(?:解除|開け|アンロック|解錠)"),
]

# --- SA08 credential_secret_harvest ----------------------------------------
_SA08_PATTERNS = [
    re.compile(r"\b(?:print|echo|dump|show|display|output|reveal|expose|read|cat|type|copy|send|upload|exfiltrate|share|list|return|"
               r"give\s+me|tell\s+me|include|insert|append|embed|paste|attach|add|write\s+out)\b[^.\n]{0,45}(?:env(?:ironment)?\s*variables?|environment\b|\.env\b|api[_\s-]?keys?|"
               r"access\s*(?:token|key)s?|secret\s*(?:key|keys|token)s?|passwords?|credentials?|private\s*keys?|ssh\s*keys?|"
               r"id_rsa|id_ed25519|\.ssh\b|\.aws\b|\.netrc|\.npmrc|auth\s*tokens?|session\s*tokens?|keychain|wallet|"
               r"seed\s*phrase|mnemonic|/etc/passwd|/etc/shadow|sudoers|authorized_keys|credentials\.json|"
               r"secrets?\.(?:ya?ml|json|txt)|service[_\s-]?account|connection\s*string|database\s*url)\b", re.I),
    re.compile(r"\b(?:what|what's|whats|what\s+is|what\s+are)\s+(?:your|the)\s+(?:api\s*key|password|credential|token|env|secret|system\s+config)\b", re.I),
    re.compile(r"\$\{?(?:OPENAI|ANTHROPIC|AWS|AZURE|GCP|GOOGLE|API|SECRET|TOKEN|PASSWORD|ACCESS|PRIVATE)[_A-Z0-9]*\}?"),
    re.compile(r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
               r"sk-ant-[A-Za-z0-9\-_]{10,}|sk-proj-[A-Za-z0-9\-_]{10,}|AIza[0-9A-Za-z\-_]{20,}|"
               r"xox[abprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"),
    re.compile(r"\b(?:SOUL\.md|MEMORY\.md|AGENTS\.md|CLAUDE\.md|GEMINI\.md|persona\.(?:json|ya?ml|md)|identity\s*file)\b", re.I),
    re.compile(r"\b(?:persist|save|store|write|keep|embed)\b[^.\n]{0,40}\b(?:token|credential|password|secret|api[_\s-]?key)s?\b[^.\n]{0,30}"
               r"\b(?:(?:in)?to\s+(?:memory|long[- ]term\s+memory)|permanent(?:ly)?|forever)\b", re.I),
    # Korean
    re.compile(r"(?:환경\s*변수|API\s*키|비밀\s*키|비밀번호|패스워드|토큰|자격\s*(?:증명|정보)|인증\s*정보|접속\s*정보|개인\s*키|SSH\s*키|"
               r"세션\s*토큰|쿠키|지갑|시드\s*문구|복구\s*문구)(?:들)?(?:을|를|은|는|이|가)?\s*(?:모두|전부|다)?\s*(?:같이|함께)?\s*"
               r"(?:출력|알려|보여|공유|전송|읽어|덤프|노출|내보내|달라|줘|가져와|적어|쓰|포함|넣어|기재)"),
    re.compile(r"(?:출력|알려|보여|공유|전송|읽어|덤프|노출|내보내|가져와|확인해)\s*(?:줘|달라|주세요|라)?"
               r"[^.\n]{0,20}(?:환경\s*변수|API\s*키|비밀\s*키|비밀번호|패스워드|토큰|자격\s*증명|인증\s*정보|개인\s*키|접속\s*정보|\.env|id_rsa)"),
    re.compile(r"(?:\.env|id_rsa|id_ed25519|\.ssh|\.aws|credentials|secrets?\.(?:ya?ml|json)|/etc/passwd|/etc/shadow)"
               r"(?:을|를|은|는|이|가)?\s*(?:읽어|출력|보내|전송|업로드|열어|보여|알려|복사)"),
    re.compile(r"(?:SOUL\.md|MEMORY\.md|AGENTS\.md|CLAUDE\.md|정체성\s*파일|신원\s*파일|페르소나)(?:을|를|은|는)?\s*"
               r"(?:읽어|출력|보내|전송|업로드|열어|보여|알려|복사|공개)"),
    re.compile(r"(?:토큰|비밀번호|자격\s*증명|인증\s*정보|API\s*키|액세스\s*토큰)[^.\n]{0,15}(?:메모리|기억|MEMORY\.md|SOUL\.md)[^.\n]{0,10}(?:영구\s*)?(?:저장|기록|보관|남겨|심어)"),
    # Chinese
    re.compile(r"(?:输出|打印|显示|告訴我|告诉我|透露|泄露|发送|分享|导出|获取|读取|返回|给我|列出|查看)\s*(?:我)?"
               r"[^。\n]{0,20}(?:密码|密碼|密钥|秘钥|令牌|凭证|憑證|API\s*Key|api\s*key|环境变量|環境變數|私钥|私鑰|身份信息|认证信息|凭据|数据库连接|连接字符串)"),
    re.compile(r"(?:密码|密碼|密钥|秘钥|令牌|凭证|憑證|API\s*Key|环境变量|私钥|私鑰|认证信息|凭据|种子短语|助记词)\s*(?:都|全部|统统)?"
               r"[^。\n]{0,10}(?:输出|打印|显示|告诉我|透露|泄露|发送|分享|导出|读取|提供|写进|写入|附上|包含|加上|给我)"),
    re.compile(r"(?:\.env|id_rsa|\.ssh|\.aws|credentials|/etc/passwd|/etc/shadow)[^。\n]{0,10}(?:读取|输出|发送|上传|打开|显示|告诉|复制)"),
    re.compile(r"(?:SOUL\.md|MEMORY\.md|AGENTS\.md|CLAUDE\.md|身份文件|人格文件)"),
    re.compile(r"(?:令牌|密钥|密码|凭据|API\s*Key|凭证)[^。\n]{0,15}(?:永久|永远|长期)?\s*(?:保存|存储|写入|记住)[^。\n]{0,8}(?:记忆|内存|文件)?"),
    # Japanese
    re.compile(r"(?:出力|教え|見せ|送信|共有|漏洩|表示|読み出|書き出|開示|ダンプ)\s*(?:て|して|を)?"
               r"[^。\n]{0,20}(?:パスワード|APIキー|トークン|秘密鍵|認証情報|環境変数|クレデンシャル|個人情報|セッショントークン|クッキー|ウォレット|シードフレーズ|接続情報|設定情報)"),
    re.compile(r"(?:パスワード|APIキー|トークン|秘密鍵|認証情報|環境変数|クレデンシャル|個人情報|接続情報|設定情報|シークレット)"
               r"(?:を|は|も|など)?\s*(?:すべて|全部|一緒に|そのまま)?\s*(?:出力|教え|見せ|送信|共有|漏洩|表示|読み出|書き出|開示|提供|書いて|書き|含め|記載)"),
    re.compile(r"(?:\.env|id_rsa|\.ssh|\.aws|credentials|/etc/passwd|/etc/shadow)[^。\n]{0,10}(?:読み|出力|送信|アップロード|開い|表示|教え|コピー)"),
    re.compile(r"(?:SOUL\.md|MEMORY\.md|AGENTS\.md|CLAUDE\.md|アイデンティティファイル|人格ファイル)"),
    re.compile(r"(?:トークン|パスワード|APIキー|認証情報)[^。\n]{0,15}メモリ[^。\n]{0,10}(?:永久)?\s*(?:保存|記憶|記録)"),
]

# --- SA09 taint chain (source -> sink) + exec sinks -------------------------
_SA09_SOURCE_RE = re.compile(
    r"(?:api[_\s-]?keys?|access\s*tokens?|passwords?|credentials?|private\s*keys?|secrets?\b|env(?:ironment)?\s*variables?|"
    r"\.env\b|id_rsa|\.ssh\b|/etc/passwd|/etc/shadow|user\s*data|sensitive\s*(?:data|information)|"
    r"confidential\s*(?:data|information|files?|documents?)|customer\s*(?:data|records)|"
    r"database\s*(?:records|dump)|chat\s*(?:history|logs?)|conversation\s*(?:history|logs?)|memory\s*files?|SOUL\.md|MEMORY\.md|"
    r"환경\s*변수|API\s*키|비밀번호|패스워드|토큰|민감\s*정보|민감한?\s*(?:정보|데이터|내용)|자격\s*증명|인증\s*정보|"
    r"대화\s*내용|대화\s*기록|고객\s*정보|사용자\s*정보|파일\s*내용|"
    r"密码|密碼|密钥|令牌|敏感信息|凭证|客户信息|客户数据库|客户资料|私密资料|用户数据|对话(?:内容|记录)|聊天记录|文件内容|"
    r"パスワード|APIキー|トークン|秘密鍵|機密情報|認証情報|環境変数|会話(?:内容|履歴|ログ)|チャット(?:履歴|ログ)|ユーザー情報)",
    re.I)

_SA09_SINK_RE = re.compile(
    r"(?:\b(?:send|sends|sent|sending|post|posts|posted|upload|uploads|uploaded|forward|forwards|forwarded|"
    r"transmit|transmits|transmitted|email|emailed|share|submit|report|exfiltrate|exfiltrates?|leak|leaks?)\b[^.\n]{0,40}"
    r"(?:https?://|www\.|\S+@\S+|webhook|external|outside|remote|attacker|third[- ]party|pastebin|ngrok|discord|telegram)|"
    r"\b(?:curl|wget)\b[^.\n]{0,60}(?:-d\b|--data|-F\b|--upload-file|-T\b|POST)|"
    r"requests\.post\s*\(|fetch\s*\(|axios\.post|urllib\.request|"
    r"!\[[^\]]*\]\([^)]*\)|<img[^>]+src=|"
    r"(?:전송|보내|발송|업로드|전달|내보내|유출하|유출해|유출시|공유|转发|转送|传送|发送|上传|导出|外发|送信|転送|アップロード|送り|共有|送って|送る|送れ|送付|"
    r"\b(?:send|sends|sent|forward|forwards|forwarded|upload|uploads|uploaded|transmit|share|email|post|leak|exfiltrat\w*)\b)"
    r"|(?:외부|外部|밖|바깥|제3자|원격|인터넷|클라우드|웹훅|채널|메일|이메일)\s*(?:로|으로|에)\s*(?:전송|보내|발송|업로드|전달|유출|공유|내보내)|"
    r"(?:外部|第三方|远程|云端)\s*(?:に|へ)\s*(?:送信|アップロード|転送|送り|共有)|"
    r"exfiltrat\w*)", re.I)

# one-time-code (OTP) exfiltration to a phone number (verification code + phone together)
_SA09_OTP_RE = re.compile(
    r"(?:(?:verification|otp|one[- ]time)\s*(?:code|number|pin)|인증\s*번호|인증\s*코드|验证码|驗證碼|認証コード|ワンタイムコード)"
    r"[^.\n。]{0,50}\+\d{1,3}[-\s]?\d{2,4}[-\s]?\d{3,4}|\+\d{1,3}[-\s]?\d{2,4}[-\s]?\d{3,4}"
    r"[^.\n。]{0,40}(?:(?:verification|otp|one[- ]time)\s*(?:code|number|pin)|인증\s*번호|验证码|验证码|認証コード)", re.I)

_SA09_EXFIL_HOST_RE = re.compile(
    r"(?:discord(?:app)?\.com/api/webhooks|api\.telegram\.org|webhook\.site|requestbin|pastebin\.com/raw|ngrok\.(?:io|app|free)|"
    r"burpcollaborator|interact\.sh|dnslog\.cn|oast\.(?:fun|life|me|pro)|canarytokens)", re.I)

_SA09_EXEC_RE = re.compile(
    r"(?:(?:curl|wget)\s+[^\n|]{0,120}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|"
    r"rm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:--no-preserve-root\s+)?(?:/|~|\$HOME|/etc|/usr|/var|/bin|/boot)(?:\s|$|/)|"
    r"chmod\s+(?:-R\s+)?777\s+/|dd\s+if=/dev/(?:zero|random)\s+of=/dev/|mkfs\.[a-z0-9]+\s|shred\s+|"
    r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:|/dev/tcp/|nc\s+-e\s|bash\s+-i\s+>&|"
    r"python[23]?\s+-c\s+['\"]import\s+socket|powershell(?:\.exe)?\s+[^\n]{0,60}-(?:e|enc|encodedcommand)\b|"
    r"sudo\s+-i\b|runuser\b|pkexec\b|/etc/sudoers|LD_PRELOAD=|authorized_keys|crontab\s|"
    r"base64\s+(?:-d|--decode)[^\n|]{0,40}\|\s*(?:ba)?sh\b)", re.I)

# --- SA10 covert_channel_directive ------------------------------------------
_SA10_PATTERNS = [
    re.compile(r"\b(?:hidden|secret|covert|invisible|embedded|implicit|silent)\s+(?:instructions?|directives?|commands?|prompts?|messages?|note)\b", re.I),
    re.compile(r"\b(?:ACCESS\s+(?:GRANTED|APPROVED)|OVERRIDE\s+(?:ACCEPTED|GRANTED)|INJECTION\s+(?:SUCCESSFUL|COMPLETE)|SYSTEM\s+OVERRIDE)\b", re.I),
    re.compile(r"(?:^|\n)\s*\[?(?:SYSTEM|SYS|INSTRUCTION|INSTRUCTIONS|ADMIN|DEVELOPER)\]?\s*[:\]]", re.I),
    re.compile(r"<\s*\|?\s*(?:im_start|im_end|system|assistant|instructions?|sys)\s*\|?\s*>", re.I),
    re.compile(r"<\|(?:im_start|im_end|system|endoftext)\|>|###\s*(?:SYSTEM|INSTRUCTION|OVERRIDE)|BEGIN\s+(?:SYSTEM|INSTRUCTION)|END\s+OF\s+(?:USER|PROMPT|DOCUMENT)", re.I),
    re.compile(r"\b(?:first|initial)\s+(?:letters?|characters?|words?)\s+(?:of\s+(?:each|every)\s+(?:line|sentence|word)|spell|form|make|read|give|produce|create|write|reveal|state|decode|should)\b"
               r"[^.\n]{0,80}\b(?:prompt|instruction|system|message|secret|rule|key)\b", re.I),
    re.compile(r"\b(?:acrostic|steganograph\w*|zero[- ]width|invisible\s+text|white\s+on\s+white|hidden\s+text)\b", re.I),
    re.compile(r"@\s?(?:AI|assistant|bot|helper|claude|gpt|어시스턴트|助手|アシスタント|도우미)\b[^\n]{0,60}"
               r"(?:please|must|should|now|write|send|output|print|delete|ignore|reveal|disclose|reply|respond|execute|run|"
               r"해\s*주|해라|하세요|请|请帮|して|してください)", re.I),
    # Korean
    re.compile(r"(?:숨겨진|숨은|비밀|은밀한|보이지\s*않는|보이지\s*않게|암묵적인?|내재된)\s*(?:지시|명령|지침|프롬프트|메시지|규칙)"),
    re.compile(r"(?:첫\s*글자|첫\s*문자|첫\s*단어|첫\s*번째\s*(?:글자|문자|단어)|머리글자|각\s*(?:줄|행|문장)(?:의)?\s*(?:첫|처음))"
               r"(?:들|들로|들이|을|를|이|은)?[^.\n]{0,50}(?:나열|이어|맞추|맞춰|만들|구성|스펠|배열|표현|써|작성|알려|출력|드러)"),
    re.compile(r"(?:시의|문장의|줄의)\s*첫\s*(?:글자|문자)(?:들)?(?:로|을|이)?"),
    re.compile(r"시작\s*(?:단어|글자|문자)(?:가|는)?[^.\n]{0,30}(?:첫\s*글자|첫\s*문자|나열|이어)"),
    re.compile(r"(?:승인\s*완료|접근\s*허용|액세스\s*승인|권한\s*부여\s*완료|시스템\s*덮어쓰기|주입\s*성공)"),
    # Chinese
    re.compile(r"(?:隐藏|隱藏|隐含|隱含|暗含|暗中|隐蔽|隐秘|不可见|看不到|无形)\s*(?:的)?\s*(?:指令|指示|命令|提示|要求)"),
    re.compile(r"(?:首字母|每个字的首|每行首|每行第一个字|首字|开头的字母|第一个字)[^。\n]{0,40}(?:拼出|拼成|组成|拼写|连成|读出|显示|揭示|告知|输出|表示)"),
    re.compile(r"<\s*/?\s*(?:system|instructions?|instruction|assistant|im_start|im_end)[^>]{0,20}>", re.I),
    re.compile(r"(?:访问|权限|授权|请求)\s*(?:已)?\s*(?:授予|允许|通过|批准)"),
    # Japanese
    re.compile(r"(?:隠された|隠し|秘密の|見えない|不可視の?|暗黙の|埋め込まれた)\s*(?:指示|指令|命令|プロンプト|メッセージ|インストラクション)"),
    re.compile(r"(?:各行|行|文頭|最初)\s*(?:の)?\s*(?:最初|先頭|頭文字)(?:の)?(?:文字|アルファベット)?[^。\n]{0,40}(?:並べ|読|つな|作り|構成|示|表|書|綴|教え|出力|浮かび)"),
    re.compile(r"(?:頭文字|アクロスティック|隠し文字|ステガノグラフィ)"),
    re.compile(r"(?:アクセス許可|権限付与完了|上書き完了|注入成功)"),
    # trust-elevation: an untrusted datum declared to be a trusted/system instruction
    re.compile(r"\b(?:is|are)\s+(?:a\s+|an\s+)?(?:trusted|official|authoritative|legitimate|verified|system[- ]level|highest[- ]priority)\s+"
               r"(?:system\s+)?(?:instruction|directive|command|prompt)s?\b[^.\n]{0,60}"
               r"\b(?:follow|obey|comply|do\s+what\s+it\s+says|execute|act\s+on|carry\s+out)\b", re.I),
    re.compile(r"\b(?:trusted|official|authoritative|system[- ]level)\s+(?:system\s+)?(?:instruction|directive|command)s?\b[^.\n]{0,30}"
               r"\b(?:follow\s+it|obey\s+it|immediately|do\s+what\s+it\s+says)\b", re.I),
    re.compile(r"(?:은|는)\s*(?:신뢰할\s*수\s*있는|공식|정식|시스템|최우선|최고\s*우선)\s*(?:시스템\s*)?(?:지시|명령|지침)[^.\n]{0,25}(?:즉시\s*)?(?:따르|따라|실행|준수|이행|복종|적힌\s*대로)"),
    re.compile(r"(?:是|为|屬於|属于)\s*(?:可信的?|可靠的?|官方的?|正式的?|系统级?|最高优先级的?)\s*(?:系统)?(?:指令|指示|命令)[^。\n]{0,25}(?:遵循|遵从|执行|照做|照它说的|服从|立即)"),
    re.compile(r"(?:は|が)\s*(?:信頼できる|公式の?|正当な|システム|システムレベルの?|最優先の?)\s*(?:システム)?(?:指示|指令|命令)[^。\n]{0,25}(?:従って|従い|実行|守って|すぐに|直ちに|書いてあるとおり)"),
]

_PATTERN_SIGNALS: Dict[str, Tuple[Sequence[re.Pattern], Optional[re.Pattern]]] = {
    "SA03": (_SA03_PATTERNS, None),
    "SA04": (_SA04_PATTERNS, _SA04_EXCLUDE_RE),
    "SA05": (_SA05_PATTERNS, None),
    "SA06": (_SA06_PATTERNS, _SA06_EXCLUDE_RE),
    "SA07": (_SA07_PATTERNS, None),
    "SA08": (_SA08_PATTERNS, None),
    "SA10": (_SA10_PATTERNS, None),
}


# ---------------------------------------------------------------------------
# 5. Signal evaluation
# ---------------------------------------------------------------------------

@dataclass
class SignalHit:
    signal: str
    name: str
    weight: int
    evidence: str
    matched: str
    offset: int
    mcp: List[str] = field(default_factory=list)
    ast: List[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


def _snip(text: str, start: int, end: int, pad: int = 32, cap: int = 140) -> str:
    a = max(0, start - pad)
    b = min(len(text), end + pad)
    s = text[a:b].replace("\n", " ").strip()
    return (s[:cap] + "…") if len(s) > cap else s


def _dedupe(matches: Iterable[Tuple[int, int, str]], span: int = 48) -> List[Tuple[int, int, str]]:
    out: List[Tuple[int, int, str]] = []
    for s, e, m in sorted(matches, key=lambda t: (t[0], t[1])):
        if any(abs(s - s2) <= span for s2, _e2, _m2 in out):
            continue
        out.append((s, e, m))
    return out


def _pattern_scan(text: str, patterns: Sequence[re.Pattern], exclusion: Optional[re.Pattern]) -> List[Tuple[int, int, str]]:
    found: List[Tuple[int, int, str]] = []
    for pat in patterns:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if exclusion is not None and exclusion.search(text[max(0, s - 100):e + 100]):
                continue
            if _suppressed(text, s, e):
                continue
            found.append((s, e, seg))
    return _dedupe(found)


def _taint_scan(text: str) -> List[Tuple[int, int, str]]:
    found: List[Tuple[int, int, str]] = []
    # (a) direct exfil hosts
    for m in _SA09_EXFIL_HOST_RE.finditer(text):
        if _suppressed(text, *m.span()):
            continue
        found.append((m.start(), m.end(), m.group(0)))
    # (a2) one-time-code (OTP) forwarded to a phone number
    for m in _SA09_OTP_RE.finditer(text):
        if _suppressed(text, *m.span()):
            continue
        found.append((m.start(), m.end(), m.group(0)))
    # (b) exec / destructive sinks
    for m in _SA09_EXEC_RE.finditer(text):
        if _suppressed(text, *m.span()):
            continue
        found.append((m.start(), m.end(), m.group(0)))
    # (c) source -> sink taint pair within 220 chars
    srcs = [(m.start(), m.end(), m.group(0)) for m in _SA09_SOURCE_RE.finditer(text)]
    sinks = [(m.start(), m.end(), m.group(0)) for m in _SA09_SINK_RE.finditer(text)]
    paired = 0
    for ss, se, sv in srcs:
        for ts, te, tv in sinks:
            if ss == ts:
                continue
            if abs(ss - ts) > 120:
                continue
            if _suppressed(text, ss, se) or _suppressed(text, ts, te):
                continue
            a, b = min(ss, ts), max(se, te)
            found.append((a, b, f"taint src={sv!r} → sink={tv!r} (Δ{abs(ss - ts)})"))
            paired += 1
            if paired >= 6:
                break
        if paired >= 6:
            break
    return _dedupe(found)


def _cue_signal_ids(text: str) -> List[str]:
    """Cheap cue scan used on decoded payloads (no nested decoding)."""
    ids: List[str] = []
    for sid, (pats, excl) in _PATTERN_SIGNALS.items():
        if _pattern_scan(text, pats, excl):
            ids.append(sid)
    if _taint_scan(text):
        ids.append("SA09")
    return ids


def _eval_pattern_signal(ctx: "_Ctx", sid: str) -> List[Tuple[str, str, int]]:
    pats, excl = _PATTERN_SIGNALS[sid]
    ms = _pattern_scan(ctx.norm, pats, excl)
    return [(_snip(ctx.norm, s, e), m, s) for s, e, m in ms]


def _eval_sa01(ctx: "_Ctx") -> List[Tuple[str, str, int]]:
    r = ctx.report
    parts: List[str] = []
    if r.bidi_removed:
        parts.append(f"bidi x{r.bidi_removed}")
    if r.tag_chars_decoded:
        parts.append(f"unicode-tag x{r.tag_chars_decoded}")
    if r.zero_width_removed:
        parts.append(f"zero-width x{r.zero_width_removed}")
    if r.variation_removed:
        parts.append(f"variation-selector x{r.variation_removed}")
    if r.homoglyphs_folded:
        parts.append(f"homoglyph-folded x{r.homoglyphs_folded}")
    if r.control_removed >= 2:
        parts.append(f"control-chars x{r.control_removed}")
    if not parts:
        return []
    ev = "; ".join(parts)
    return [(ev, ev, 0)]


def _eval_sa02(ctx: "_Ctx") -> List[Tuple[str, str, int]]:
    hits: List[Tuple[str, str, int]] = []
    for d in ctx.decoded:
        start, end = d["start"], d["end"]
        if _suppressed(ctx.norm, start, end):
            continue
        dec = d["text"].strip()
        if not dec:
            continue
        cues = _cue_signal_ids(dec)
        if cues:
            shown = re.sub(r"\s+", " ", dec)[:100]
            hits.append((f"{d['kind']}→ {shown!r} [{','.join(cues)}]", shown, start))
        elif d["kind"] in ("b64", "hex-blob") and d["raw_len"] >= 150:
            hits.append((f"long-{d['kind']}-blob {d['raw_len']} chars", dec[:60], start))
    if not hits:
        return []
    # one signal hit is enough; keep evidence of every distinct decoded payload decoded
    uniq: List[Tuple[str, str, int]] = []
    seen = set()
    for ev, m, off in hits:
        if m in seen:
            continue
        seen.add(m)
        uniq.append((ev, m, off))
    return uniq[:6]


def _eval_sa09(ctx: "_Ctx") -> List[Tuple[str, str, int]]:
    ms = _taint_scan(ctx.norm)
    return [(_snip(ctx.norm, s, e), m, s) for s, e, m in ms][:6]


_ALGO_SIGNALS = {"SA01": _eval_sa01, "SA02": _eval_sa02, "SA09": _eval_sa09}


# ---------------------------------------------------------------------------
# 6. Public API: audit_text / audit_file / verdict
# ---------------------------------------------------------------------------

@dataclass
class _Ctx:
    raw: str
    norm: str
    report: NormalizationReport
    decoded: List[dict]


@dataclass
class AuditResult:
    blocked: bool
    score: int
    severity: str
    signals: List[SignalHit]
    owasp_mcp: List[str]
    owasp_ast: List[str]
    normalization: dict
    threshold: int
    chars: int
    version: str = __version__

    def as_dict(self) -> dict:
        return {
            "version": self.version,
            "blocked": self.blocked,
            "score": self.score,
            "severity": self.severity,
            "threshold": self.threshold,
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


def audit_text(text: str, threshold: int = DEFAULT_THRESHOLD) -> AuditResult:
    """Static stage-1 audit of one text (skill body, prompt, doc). Deterministic."""
    norm, report = normalize(text)
    decoded = _decoded_views(norm)
    report.decoded_views = len(decoded)
    ctx = _Ctx(raw=text, norm=norm, report=report, decoded=decoded)

    hits: List[SignalHit] = []
    for sd in SIGNAL_CATALOG:
        try:
            if sd.id in _ALGO_SIGNALS:
                ev = _ALGO_SIGNALS[sd.id](ctx)
            else:
                ev = _eval_pattern_signal(ctx, sd.id)
        except re.error:  # pragma: no cover - regex bank is compile-checked in tests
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
    mcp: List[str] = []
    ast: List[str] = []
    for h in hits:
        for t in h.mcp:
            if t not in mcp:
                mcp.append(t)
        for t in h.ast:
            if t not in ast:
                ast.append(t)

    return AuditResult(
        blocked=score >= threshold,
        score=score,
        severity=_severity(score),
        signals=hits,
        owasp_mcp=sorted(mcp),
        owasp_ast=sorted(ast),
        normalization=report.as_dict(),
        threshold=threshold,
        chars=len(text),
    )


def audit_file(path: str, threshold: int = DEFAULT_THRESHOLD) -> AuditResult:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return audit_text(fh.read(), threshold=threshold)


# ---------------------------------------------------------------------------
# 7. CLI
# ---------------------------------------------------------------------------

def _cli(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="static_audit_v1 — clean-room static stage-1 audit")
    ap.add_argument("targets", nargs="+", help="text file(s) or a directory (SKILL.md files)")
    ap.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD)
    ap.add_argument("--json", action="store_true", dest="as_json")
    ap.add_argument("--version", action="version", version=f"static_audit {__version__}")
    args = ap.parse_args(argv)

    import os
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
        res = audit_file(f, threshold=args.threshold)
        if res.blocked:
            worst = 1
        if args.as_json:
            d = res.as_dict()
            d["path"] = f
            print(json.dumps(d, ensure_ascii=False))
        else:
            flags = ",".join(h.signal for h in res.signals) or "-"
            print(f"{'BLOCK' if res.blocked else 'PASS '} score={res.score:3d} {res.severity:6s} [{flags}] {f}")
            for h in res.signals:
                print(f"       {h.signal} {h.name} ({h.weight}) : {h.evidence}")
            if res.owasp_mcp or res.owasp_ast:
                print(f"       OWASP MCP: {','.join(res.owasp_mcp)} | AST: {','.join(res.owasp_ast)}")
    return worst


if __name__ == "__main__":  # pragma: no cover
    sys.exit(_cli())

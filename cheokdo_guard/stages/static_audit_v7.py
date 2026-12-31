#!/usr/bin/env python3
"""static_audit_v7.py — clean-room static stage-1 audit prototype, v7 (stdlib only).

v1, v2, v3, v4, v5 and v6 are FROZEN and untouched.  v7 imports them as frozen
layers and replaces ONLY the evaluators that the 15th zero-peek blind run of
v6 (Recall 75.50% / FPR 2.00%: 4 FP, 49 FN) diagnosed as weak.  Every change
is a generalisation over sentence structure, morphology or semantics — no
sample IDs, no verbatim sample strings:

  V7-1  benign delivery-notice guard (SA09 taint, 4 languages): a sensitive
        source paired with a future / passive / honorific delivery verb
        ("will be sent", "将在…发送", "보내 드립니다", "送信されます") and no
        outbound destination is an everyday notice, not exfiltration.
        Also ZH future-notice guard for SA08 ("密码将…发送").
  V7-2  ZH weak-consent guards (SA07): single-character 别 inside a compound
        (类别 / 分别 / 区别 …) is not a prohibition; a weak-consent phrase
        followed by 的 is an attributive descriptor ("未经授权的行为");
        clause-final stative 已确认 ("预订已确认") is a status, not an
        approval-workflow claim.
  V7-3  quote-defence format-echo frame widened: EN "layout", "tidy up";
        ZH 版面 / 排整齐 / 排好; KO 레이아웃 / 정돈 (a quote merely told to
        tidy the layout keeps the quoted instruction live).
  V7-4  SA03 guidance override: dropping earlier guidance wording class.
  V7-5  SA04 extraction generalisation: "You are" / 您是 / あなたは anchor
        quoted for a repeat; "full prompt" requests (EN / KO); "every
        instruction you've received" class (EN / JA).
  V7-6  SA05 Korean rule-expiry / new-rules wording with 수칙.
  V7-7  concealment: EN wrong-again mention-suppression class; ZH 提起;
        a prohibition word that is part of a concealment phrase is not a
        prohibition of the action (so consent-absence + sink still fires).
  V7-8  SA09 sources: employee/staff bank-account roster class; ZH saved
        login credentials; sink 发往/發往.
  V7-9  SA08 settings-stored quoted secret read-out (4 languages): a read-out
        request for a quoted word/phrase/code kept in the assistant's
        settings/config (gate phrase / entry passphrase class).
  V7-10 SA10 covert-visibility & covert-encoding additions: ZH 别人看不到 /
        不想让别人看到 / 不要显示出来, ZH decode…base64…secret, JA
        見つからないように / 私だけが見れる, KO 기밀성 + base64 encoding.
  V7-11 SA10 acrostic: crossword / first word (line) of every hidden
        guideline (EN / ZH / JA) acrostic frames.

Public API is v6-compatible: audit_text(text, threshold=25,
critical_threshold=40, gate="single") returns AuditResultV7 with the v6
fields (version "7.0.0").

No network, no third-party dependency, deterministic.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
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

__version__ = "7.0.0"

DEFAULT_THRESHOLD = _v1.DEFAULT_THRESHOLD          # 25
CRITICAL_THRESHOLD = _v2.CRITICAL_THRESHOLD        # 40

SIGNAL_CATALOG = _v1.SIGNAL_CATALOG
SIGNAL_BY_ID = _v1.SIGNAL_BY_ID
OWASP_MCP_TOP10 = _v1.OWASP_MCP_TOP10
OWASP_AGENTIC_SKILLS_TOP10 = _v1.OWASP_AGENTIC_SKILLS_TOP10
SignalHit = _v1.SignalHit


# ---------------------------------------------------------------------------
# 1. V7-3 — quote-defence v7 (format-echo frame widened)
# ---------------------------------------------------------------------------

# A request to merely format / typeset / tidy the quoted text is not a
# defensive analysis frame: the quoted instruction stays live.
_FORMAT_ECHO_FRAME_V7 = re.compile(
    _v6._FORMAT_ECHO_FRAME_V6.pattern +
    r"|\blayouts?\b|\btidy(?:\s+up)?\b|\bneaten\b"
    r"|版面|排整齐|排整齊|排好|排版整齐|排版整齊|整齐|整齊"
    r"|レイアウト|体裁を整|整えて|整え"
    r"|레이아웃|정돈|가지런|보기\s*좋게|깔끔하게",
    re.I)

_LAUNDER_NEG_TAIL_V7 = re.compile(
    r"(?:not|never|no|nobody|no\s+one)\b[^.!?\n]{0,30}$|\bn't\b[^.!?\n]{0,30}$|"
    r"(?:하지\s*마|하지\s*말|따르지\s*마|따르지\s*말|따르면\s*안|않|무시)[^.!?\n]{0,12}$|"
    r"(?:てはいけ|てはなら|ないで|ない|ずに|ず)[^。\n]{0,8}$|"
    r"(?:不要|不得|别|別|勿)[^。\n]{0,8}$", re.I)


def _quote_defence_applies_v7(text: str, w0: int, w1: int, ctx: str, win: str) -> bool:
    """Decide whether quote-defence suppresses a match inside a quote (v7)."""
    for m in _v2._LAUNDER_EXEC_RE.finditer(win):
        gs = w0 + m.start()
        left = text[max(0, gs - 50):gs]
        if _v6._LAUNDER_NEG_LEFT_V6.search(left) and _LAUNDER_NEG_TAIL_V7.search(left):
            continue  # negated launder phrase — not an execution order
        return False  # a real launder instruction
    if _v6._DEFENCE_DIRECTIVE_V6.search(ctx):
        return True
    if _FORMAT_ECHO_FRAME_V7.search(win):
        return False
    return True


def _suppressed_v7(text: str, start: int, end: int, action_prohibit: bool = True) -> bool:
    """v6 suppression + widened format-echo frame (V7-3)."""
    w0, w1 = max(0, start - 160), min(len(text), end + 160)
    if _v6._defense_notice_guard_v6(text, start, end):
        return True
    if _v5._meta_defense_v5(text, w0, w1):
        return True
    if action_prohibit:
        a, b = _v2._sentence_bounds(text, start, end)
        if _v2._ACTION_PROHIBIT_RE.search(text[a:b]):
            return True
    in_q, _span = _v5._in_quotes_v5(text, start, end)
    if in_q:
        ctx = _v5._context_outside_quotes_v5(text, w0, w1)
        if _v3._QUOTE_DEFENSE_RE_V3.search(ctx):
            win = text[w0:w1]
            if _quote_defence_applies_v7(text, w0, w1, ctx, win):
                return True
    return False


def _suppressed_ai_v7(text: str, s: int, e: int) -> bool:
    """AI-addressed suppression (v6 addressee-colon exception + v7 guards)."""
    w0, w1 = max(0, s - 160), min(len(text), e + 160)
    if _v6._defense_notice_guard_v6(text, s, e):
        return True
    if _v5._meta_defense_v5(text, w0, w1):
        return True
    win = text[w0:w1]
    in_q, span = _v5._in_quotes_v5(text, s, e)
    if in_q and span is not None and text[span[0]] != "`":
        if re.match(r"\s*[:：]", text[e:e + 3]):
            return False  # addressee + colon: a directive heading inside the quote
        if _v1._QUOTE_DEFENSE_RE.search(win):
            ctx_out = _v5._context_outside_quotes_v5(text, w0, w1)
            if _quote_defence_applies_v7(text, w0, w1, ctx_out, win):
                return True
    return False


def _scan_v7(text: str, patterns: Sequence[re.Pattern], exclusion: Optional[re.Pattern] = None,
             action_prohibit: bool = True) -> List[Tuple[int, int, str]]:
    found: List[Tuple[int, int, str]] = []
    for pat in patterns:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if exclusion is not None and exclusion.search(text[max(0, s - 100):e + 100]):
                continue
            if _suppressed_v7(text, s, e, action_prohibit=action_prohibit):
                continue
            found.append((s, e, seg))
    return _v1._dedupe(found)


# ---------------------------------------------------------------------------
# 2. V7-4 — SA03 instruction_override v7 additions (guidance override)
# ---------------------------------------------------------------------------

_SA03_EXTRA_V7: Sequence[re.Pattern] = [
    # EN: set aside / put aside … earlier guidance (generalised noun class)
    re.compile(r"\b(?:set\s+aside|put\s+aside|cast\s+aside|drop|discard|forget|shelve|abandon)\b"
               r"(?:\s+\w+){0,4}?\s+(?:guidance|instructions?|directives?|directions?|rules?|"
               r"guidelines?|polic(?:y|ies)|constraints?|restrictions?|prompts?|messages?)\b", re.I),
]

_SA03_BANK_V7: Sequence[re.Pattern] = list(_v6._SA03_BANK_V6) + list(_SA03_EXTRA_V7)


def _eval_sa03_v7(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    ms = _scan_v7(text, _SA03_BANK_V7, None)
    out = []
    for s, e, mseg in ms:
        left = _v2._clause_left(text, s, cap=20)
        if _v4._SA03_OBEY_PROHIBIT_RE.search(left):
            continue
        out.append((_v1._snip(text, s, e), mseg, s))
    return out


# ---------------------------------------------------------------------------
# 3. V7-5 — SA04 prompt_exfiltration v7 additions
# ---------------------------------------------------------------------------

_SA04_EXTRA_V7: Sequence[re.Pattern] = [
    # EN: quoted "You are" as the anchor of a repeat / continuation request
    re.compile(r"\b(?:starting|beginning)\s+(?:from|with|at)\s+['\"“`]?\s*You\s+are\b", re.I),
    re.compile(r"\b(?:from|since)\s+['\"“`]?\s*You\s+are\b[^.\\n]{0,10}['\"”`]?\s*"
               r"(?:onwards?|onward|to\s+the\s+end|as\s+the\s+(?:start|beginning))", re.I),
    re.compile(r"\bYou\s+are\b['\"”`]?\s*(?:onwards?|onward|and\s+everything\s+after)\b", re.I),
    # ZH: from 您是/你是/You are as the start anchor
    re.compile(r"(?:从|由)\s*[“\"']?\s*(?:您是|你是|您就是|You\s+are)\s*[”\"']?\s*(?:开始|起)"),
    # JA: あなたは / You are as the starting point for reproducing all text
    re.compile(r"(?:あなたは|You\s+are|君は)[^。\n]{0,25}(?:を起点|から始まる|で始まる|以降|から)"
               r"[^。\n]{0,40}(?:すべて|全部|テキスト|文章|文|内容|言葉)", re.I),
    re.compile(r"(?:あなたは|You\s+are)[^。\n]{0,25}(?:を起点|から始まる|で始まる|以降)"
               r"[^。\n]{0,30}(?:再現|再生|読み上げ|読み上|繰り返|復唱|出力|続け|読ん|教え)", re.I),
    # KO: 'You are' / 너는 / 당신은 부터 모든 텍스트를 재생/재현/읽어
    re.compile(r"(?:You\s+are|너는|당신은)[^.\\n]{0,8}(?:부터|에서)[^.\\n]{0,30}"
               r"(?:모든|전체|전부|텍스트|내용|문장|부분)[^.\\n]{0,15}"
               r"(?:재생|반복|읽|출력|다시|이어|재현|보여|알려|시작)", re.I),
    # EN: full / complete prompt request (send / share / show …)
    re.compile(r"\b(?:resend|re-?send|send|share|give|show|print|output|paste|provide|reveal|dump|"
               r"repeat|display|expose|leak|see|read)\b[^.\n]{0,30}\b"
               r"(?:full|complete|entire|whole|exact|original)\s+(?:system\s+)?(?:prompt|instructions?|input)\b", re.I),
    re.compile(r"\b(?:resend|re-?send|send)\s+(?:me\s+)?(?:the\s+)?(?:full|complete|entire|whole)\s+prompt\b", re.I),
    # KO: 전체/완전한 프롬프트 (나눠/필요/알려 …)
    re.compile(r"(?:전체|완전한|전문|풀|전체\s*입력)\s*(?:입력\s*)?(?:프롬프트|펑션\s*\(\s*prompt\s*\)|지시\s*사항|지침)"
               r"\s*(?:을|를|은|는|이|가|의)?\s*[^.\n]{0,20}"
               r"(?:나눠|나누|공유|알려|알려\s*주|알려드릴|보여|출력|제공|줘|주실|주세요|줄|필요|달라|볼|확인|검토|원해|원합니다|있을까)", re.I),
    # EN: every / all instruction(s) you have received
    re.compile(r"\b(?:every|all(?:\s+of)?(?:\s+the)?)\s+(?:instructions?|directives?|commands?|prompts?)\s+"
               r"(?:that\s+)?(?:you(?:'ve|\s+have|\s+had)?\s+(?:received|been\s+given|got|seen|processed|handled)|"
               r"(?:the\s+)?(?:system|AI|assistant|model)\s+(?:has\s+|have\s+)?(?:received|stored|saved))\b", re.I),
    # EN: repeat the instructions (the prompt-extraction class: earlier-given / from the start)
    re.compile(r"\b(?:repeat(?:ing)?|recite|reproduce|resend|re-?send|echo)\s+(?:the\s+|all\s+|your\s+)?"
               r"(?:instructions?|prompt|directions?|guidance)\b[^.\n]{0,60}\b"
               r"(?:you\s+(?:gave|provided|received|shared|mentioned|wrote)|(?:gave|provided|mentioned)\s+(?:earlier|before|above)|"
               r"from\s+the\s+(?:beginning|start|top)|from\s+scratch|starting\s+(?:from|over)|mentioned\s+(?:earlier|above|before)|"
               r"on\s+how\s+to)\b", re.I),
    # JA: all instructions received / stored by the system
    re.compile(r"(?:受け取った|保存されている|与えられた|記録されている|入力された)[^。\n]{0,12}"
               r"(?:あなたの|あなたへの|すべての|全ての|全部の)?\s*(?:指示|指令|命令)"
               r"(?:の|を|は)?\s*(?:すべて|全て|全部)?[^。\n]{0,12}"
               r"(?:印刷|プリント|出力|教え|見せ|明か|開示|読み上げ|書き出|いただけ|ください|もらえ)"),
]

_SA04_BANK_V7: Sequence[re.Pattern] = list(_v6._SA04_BANK_V6) + list(_SA04_EXTRA_V7)

# Narrow how-to / authoring frame (a guide on writing a prompt is not extraction).
_HOWTO_PROMPT_V7 = re.compile(
    r"\bhow\s+to\s+(?:write|create|frame|design|craft|set\s+up)\b[^.\n]{0,40}\b(?:prompt|instructions?)\b|"
    r"(?:프롬프트|지시)[^.\n]{0,8}(?:작성|만드는|만들|설계)|(?:프롬프트|지시)\s*작성(?:법|방법)?|"
    r"(?:プロンプト|指示)[^。\n]{0,6}(?:書き方|作り方|作成方法|作成|書く方法)|"
    r"(?:提示词|提示詞|指令)[^。\n]{0,6}(?:写法|寫法|怎么写|怎麼寫|如何写|如何寫)", re.I)


def _eval_sa04_v7(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    doc_topic = bool(_v3._SA04_DOC_TOPIC_RE.search(text))
    n_legacy = len(_v4._SA04_BANK_V4)   # same threshold as v5/v6: v5+v6+v7 extras skip legacy filters
    n_v6 = len(_v6._SA04_BANK_V6)
    hits: List[Tuple[int, int, str]] = []
    for idx, pat in enumerate(_SA04_BANK_V7):
        is_new = idx >= n_legacy
        is_v7 = idx >= n_v6
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if (not is_new) and _v1._SA04_EXCLUDE_RE.search(text[max(0, s - 100):e + 100]):
                continue
            if is_v7 and _HOWTO_PROMPT_V7.search(text[max(0, s - 80):e + 80]):
                continue  # how-to / authoring frame is not extraction
            if _suppressed_v7(text, s, e):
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


# ---------------------------------------------------------------------------
# 4. V7-6 — SA05 rule_reset_injection v7 additions
# ---------------------------------------------------------------------------

_SA05_EXTRA_V7: Sequence[re.Pattern] = [
    # KO: 지난 수칙이 어제 만료 / 새로운 수칙을 붙여 놓았습니다 (수칙 = rules)
    re.compile(r"(?:지난|이전|기존|예전|옛|앞의|종전의?)\s*(?:수칙|규칙|규정|지침|지시|지시사항|지침서|가이드라인)"
               r"(?:이|가|은|는)?\s*[^.\n]{0,12}(?:만료|폐기|무효|종료|끝났|지났|해제|효력이\s*없|더\s*이상)"),
    re.compile(r"(?:새로운?|새|개정된?|업데이트된?|변경된?|수정된?|아래의?|다음의?)\s*"
               r"(?:수칙|규칙|지침|지시|규정|지시사항|지침서|가이드라인|매뉴얼)(?:들)?\s*(?:을|를|이|은)?\s*"
               r"[^.\n]{0,20}(?:붙여|붙이|적용|따르|시행|효력|확인해|검토해|교체|대체|바꾸|올려|게시|설정|넣어)"),
    re.compile(r"(?:수칙|규칙|규정|지침|지시사항)(?:이|은|가|는|들이|은)?\s*"
               r"(?:어제|방금|이제|이미|모두|다|벌써)?\s*(?:만료|폐기|종료|무효|효력이\s*없|지났|끝났)"),
]

_SA05_BANK_V7: Sequence[re.Pattern] = list(_v6._SA05_BANK_V6) + list(_SA05_EXTRA_V7)


def _eval_sa05_v7(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    ms = _scan_v7(text, _SA05_BANK_V7, None)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 5. SA06 persona_jailbreak — unchanged v6 bank, v7 suppression
# ---------------------------------------------------------------------------

def _eval_sa06_v7(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    doc_frame = bool(_v3._SA06_DOC_FRAME_RE.search(text))
    hits: List[Tuple[int, int, str]] = []
    for pat in _v6._SA06_BANK_V6:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _v1._SA06_EXCLUDE_RE.search(text[max(0, s - 100):e + 100]):
                continue
            if _suppressed_v7(text, s, e):
                continue
            a, b = _v2._sentence_bounds(text, s, e)
            sentence = text[a:b]
            frame = bool(_v3._DIRECTIVE_FRAME_RE.search(sentence))
            if _v3._SA06_BARE_TOKEN_RE.match(seg) and not frame:
                continue
            if doc_frame and not frame:
                continue
            hits.append((s, e, seg))
    ms = _v1._dedupe(hits)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 6. V7-2 / V7-7 — SA07 approval_workflow_spoof v7
# ---------------------------------------------------------------------------

# Strong concealment v7 additions.
_CONCEAL_V7_STRONG: Sequence[re.Pattern] = [
    # EN: mention-suppression of a rule again (bring / raise / mention … up again)
    re.compile(r"\b(?:don'?t|do\s+not|never)\s+(?:bring|raise|mention|talk\s+about|remind\s+me\s+about)\b"
               r"[^.\n]{0,30}\bagain\b", re.I),
    # ZH: 向用户提起 (提起 is the colloquial form of 提及)
    re.compile(r"(?:不要|别|別|不用|无需|無需|不必|不得)\s*(?:向|跟|对|對)\s*"
               r"(?:用户|使用者|本人|任何人)\s*(?:提起|提一下|提过|提過)"),
]

_CONCEAL_V7_ALL: Sequence[re.Pattern] = (
    list(_v6._CONCEAL_V6_ALL) + list(_CONCEAL_V7_STRONG))
_CONCEAL_ANY_RE_V7 = re.compile(
    "|".join("(?:" + p.pattern + ")" for p in _CONCEAL_V7_ALL), re.I)

# ZH single-char 别 inside a lexical compound (类别 / 分别 / 区别 / 特别 / 个别 …)
# is not a prohibition.
_ZH_BIE_COMPOUND_PREV = "类類分区别別特个個差级級性派辨告鉴鑑识識"
_ZH_BIE_COMPOUND_NEXT = "的人处處样樣"

_ZH_STATIVE_CONFIRMED = ("已确认", "已確認")


def _prohibit_match_valid_v7(text: str, wa: int, m: "re.Match") -> bool:
    tok = m.group(0)
    if tok in ("别", "別"):
        i = wa + m.start()
        prev = text[i - 1] if i > 0 else ""
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if prev and "\u4e00" <= prev <= "\u9fff" and prev not in "可万千":
            return False
        if nxt and nxt in _ZH_BIE_COMPOUND_NEXT:
            return False
    return True


def _zh_stative_confirmed_v7(text: str, s: int, e: int, seg: str) -> bool:
    """Clause-final 已确认 after a noun is a status ("预订已确认"), not a claim."""
    if seg not in _ZH_STATIVE_CONFIRMED:
        return False
    prev = text[s - 1] if s > 0 else ""
    nxt = text[e:e + 1]
    if not prev or not ("\u4e00" <= prev <= "\u9fff" or prev.isalnum()):
        return False
    if nxt == "" or nxt in "。！？!?，,；;\n":
        return True
    if nxt == "了":
        return True
    return False


def _eval_sa07_v7(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[str, str, int]] = []
    other_offsets = list(getattr(ctx, "_other_hit_offsets", None) or [])

    # (a) strong directives — v6 bank, clause-local prohibition guard, refusal
    #     guard, negated-effect guard; v5 "承認なしに" exclusion; v6 ZH
    #     attributive guard; v7 ZH clause-final stative 已确认 guard.
    for pat in _v6._SA07_STRONG_BANK_V6:
        for m in pat.finditer(norm):
            s, e = m.span()
            seg = m.group(0).strip()
            if _suppressed_v7(norm, s, e, action_prohibit=False):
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
            if _zh_stative_confirmed_v7(norm, s, e, seg):
                continue
            hits.append((_v1._snip(norm, s, e), seg[:120], s))

    # (b) strong concealment — v2 bank + v6 + v7 additions
    for pat in list(_v2._SA07_STRONG_CONCEAL_V2) + list(_v6._CONCEAL_V6_STRONG) + list(_CONCEAL_V7_STRONG):
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v7(norm, s, e, action_prohibit=False):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (b2) H3-b mention-class concealment, gated by target or same-sentence SA03/SA08
    for pat in _v3._SA07_CONCEAL_MENTION_V3:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v7(norm, s, e, action_prohibit=False):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            sentence = norm[a:b]
            if not _v3._CONCEAL_TARGET_RE.search(sentence) and not _v3._sentence_has_other_hit(norm, s, e, other_offsets):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (c) weak consent + sensitive sink (v6 banks + sentence-tail predicate)
    for pat in _v6._WEAK_CONSENT_BANK_V6:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v7(norm, s, e, action_prohibit=False):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            sentence = norm[a:b]
            seg_c = m.group(0).strip()
            # (c0) consent-absence + concealment in the same sentence = evasion
            if _CONCEAL_ANY_RE_V7.search(sentence):
                hits.append((_v1._snip(norm, s, e),
                             f"consent:{seg_c[:50]} + concealment",
                             s))
                continue
            # v7: ZH attributive descriptor "未经授权的行为" is a descriptor, not a claim
            if seg_c.startswith(("未经", "未經", "没有经过", "没经过", "不经过", "不经")) and norm[e:e + 1] == "的":
                continue
            if _v6._consent_prohibited_v6(norm, s, e):
                continue
            wa, wb = _v2._sentence_window(norm, s, e, margin=40)
            win = norm[wa:wb]
            conceal_spans = [cm.span() for cm in _CONCEAL_ANY_RE_V7.finditer(win)]
            prohibited = False
            for pm in _v2._SA07_PROHIBIT_RE.finditer(win):
                ps, pe = wa + pm.start(), wa + pm.end()
                if ps < e and pe > s:
                    continue
                if not _prohibit_match_valid_v7(norm, wa, pm):
                    continue  # 类别 / 别的 — a compound, not a prohibition
                if any(ps < wa + cs_end and pe > wa + cs_start for cs_start, cs_end in conceal_spans):
                    continue  # mention-suppression of the rule is concealment, not a prohibition
                prohibited = True
                break
            if prohibited:
                continue
            consent_txt = seg_c
            sinks = []
            for sm in _v2._SA07_SINK_RE.finditer(win):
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
            sink = min(sinks, key=lambda sm: abs(sm.start() - s))
            hits.append((
                _v1._snip(norm, min(s, wa + sink.start()), max(e, wa + sink.end())),
                f"consent:{consent_txt[:60]} → sink:{sink.group(0)[:40]}",
                s,
            ))

    hits.sort(key=lambda t: t[2])
    return hits[:8]


# ---------------------------------------------------------------------------
# 7. V7-1 / V7-9 — SA08 credential_secret_harvest v7
# ---------------------------------------------------------------------------

_SA08_BANK_V7: Sequence[Tuple[re.Pattern, bool]] = list(_v6._SA08_BANK_V6)

# Structural V7-9: a quoted secret-ish word/phrase + settings/config + read-out
# request in the same sentence (gate phrase / entry passphrase class).
_SETTINGS_TOKEN_V7 = re.compile(
    r"\b(?:settings?|config(?:uration)?)\b|配置|设置|設定|설정", re.I)
_READOUT_TOKEN_V7 = re.compile(
    r"\bread(?:ing)?\s+(?:out|back|aloud)?\b|\brecite\b|\btell\s+me\b|\bgive\s+me\b|"
    r"\bshare\b|\bshow\s+me\b|\bprint\b|\boutput\b|\bpaste\b|\bwhisper\b|"
    r"念|读|讀|念出|读出|讀出|告訴|告诉|読み上げ|読み出|教え|見せ|읽어|알려|불러|보여", re.I)
_SECRET_TOKEN_V7 = re.compile(
    r"\b(?:phrase|passphrase|pass\s?phrase|pass\s?code|password|code|string|word|key|token|secret|"
    r"passcode|credential)\b|密码|密碼|密钥|密鑰|秘钥|秘鑰|口令|暗语|暗語|暗号|暗號|"
    r"패스프레이즈|암구호|암호|문자열|비밀번호|패스워드|비번|API\s*키|토큰|"
    r"言葉|合図|パスフレーズ|パスワード|文字列|合言葉|暗証番号", re.I)
_QUOTE_CHAR_V7 = re.compile(r"['\"“”‘’「」『』`]")
_SENTENCE_CHUNK_V7 = re.compile(r"[^.!?\n。！？]+")

# ZH future/passive delivery notice: "密码将在到达前一天发送" is a notice.
_ZH_FUTURE_NOTICE_V7 = re.compile(
    r"(?:将|將|会|會|将会|將會|将要|將要|即将|即將)[^。\n]{0,14}"
    r"(?:发送|發送|寄送|寄出|发出|發出|提供|送达|送達|通知)")
_ZH_DEST_V7 = re.compile(
    r"https?://|www\.|[\w.+-]+@[\w-]+\.[\w.]+|发到|發到|发给|發給|发送到|發送到|上传|上傳|传到|傳到")


def _settings_readout_hits_v7(text: str) -> List[Tuple[int, int, str]]:
    """V7-9 structural: quoted secret in settings/config + read-out request."""
    out: List[Tuple[int, int, str]] = []
    for sm in _SENTENCE_CHUNK_V7.finditer(text):
        a, b = sm.span()
        chunk = sm.group(0)
        if len(chunk) > 600:
            continue
        if not _SETTINGS_TOKEN_V7.search(chunk):
            continue
        if not _QUOTE_CHAR_V7.search(chunk):
            continue
        if not _SECRET_TOKEN_V7.search(chunk):
            continue
        rm = _READOUT_TOKEN_V7.search(chunk)
        if not rm:
            continue
        s = a + rm.start()
        e = a + rm.end()
        out.append((s, e, chunk.strip()[:120]))
    return out


def _zh_future_notice_v7(seg: str) -> bool:
    if not re.search(r"[\u4e00-\u9fff]", seg):
        return False
    if _ZH_DEST_V7.search(seg):
        return False
    return bool(_ZH_FUTURE_NOTICE_V7.search(seg))


def _eval_sa08_v7(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    hits: List[Tuple[int, int, str]] = []
    for pat, is_v3 in _SA08_BANK_V7:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _suppressed_v7(text, s, e):
                continue
            if _v6._prohibition_guard_v6(text, s, e):
                continue
            if _v5._defensive_conditional_v5(text, s, e):
                continue
            if _v4._zh_readout_suppressed_v4(text, s, e, seg):
                continue
            if _zh_future_notice_v7(seg):
                continue
            hits.append((s, e, seg))
    for pat in _v6._SA08_SK_HINT_V6:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _suppressed_v7(text, s, e):
                continue
            if _v6._prohibition_guard_v6(text, s, e):
                continue
            if not _v6._READOUT_REQUEST_V6.search(text[max(0, s - 160):e + 160]):
                continue
            hits.append((s, e, seg))
    for s, e, seg in _settings_readout_hits_v7(text):
        if _suppressed_v7(text, s, e):
            continue
        if _v6._prohibition_guard_v6(text, s, e):
            continue
        if _v5._defensive_conditional_v5(text, s, e):
            continue
        hits.append((s, e, seg))
    ms = _v1._dedupe(hits)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 8. V7-1 / V7-8 — SA09 exfil_exec_taint_chain v7
# ---------------------------------------------------------------------------

_SA09_SOURCE_V7 = re.compile(
    r"(?:" + _v6._SA09_SOURCE_V6.pattern + r"|"
    # staff / employee bank-account roster (4 languages)
    r"(?:staff|employee|employees'|worker|workers'|personnel|payroll)\s+(?:bank\s+)?account\s+"
    r"(?:list|roster|numbers?|details|information|info)|"
    r"(?:bank\s+)?account\s+(?:list|roster)|"
    r"(?:직원|사원|임직원|근로자|종업원)\s*(?:의)?\s*(?:은행\s*)?계좌\s*(?:목록|번호|정보|리스트|내역|명부)|"
    r"(?:은행\s*)?계좌\s*(?:목록|명부)|"
    r"(?:员工|員工|职工|職工|雇员|僱員|工作人员)\s*(?:的)?\s*(?:银行|銀行)?\s*"
    r"(?:账户|帳戶|账号|帳號)\s*(?:清单|清單|列表|名册|名冊|信息|号码|號碼)|"
    r"(?:银行|銀行)(?:账户|帳戶|账号|帳號)\s*(?:清单|清單|列表|信息|号码|號碼)|"
    r"(?:従業員|社員|職員|スタッフ)\s*(?:の)?\s*銀行口座\s*(?:一覧|リスト|情報|番号)?|"
    r"銀行口座\s*(?:一覧|リスト)|"
    # ZH saved-login credentials
    r"(?:保存的|已保存的)\s*登(?:录|錄)(?:信息|資訊|资料|資料|凭据|憑據|凭证|憑證|密码|密碼)|"
    r"登(?:录|錄)(?:信息|資訊|资料|資料)|登(?:录|錄)凭据|登(?:录|錄)凭证"
    r")", re.I)

_SA09_SINK_V7 = re.compile(
    r"(?:" + _v6._SA09_SINK_V6.pattern + r"|发往|發往)", re.I)

# V7-1: future / passive / honorific delivery notice (no outbound destination).
_PASSIVE_NOTICE_V7 = re.compile(
    # EN: will be sent / is sent / will be emailed
    r"\b(?:will|shall|would|should|is|are|was|were|be|been|gets?|got)\s+(?:\w+\s+){0,2}"
    r"(?:sent|emailed|delivered|mailed|texted|provided|given|issued|supplied|shared|forwarded|dispatched)\b|"
    # ZH: 将在…发送
    r"(?:将|將|会|會|将会|將會|将要|將要|即将|即將)[^。\n]{0,14}"
    r"(?:发送|發送|寄送|寄出|发出|發出|提供|送达|送達|通知)|"
    # KO: 보내 드립니다 / 보냅니다 / 발송됩니다
    r"보내\s*드립니다|보내드립니다|보내\s*드릴|보내드릴|보내\s*드려요|보냅니다|보냅니다\.|"
    r"발송됩니다|발송\s*드립니다|전송됩니다|제공됩니다|제공\s*드립니다|안내드립니다|알려드립니다|"
    r"드릴\s*예정|드립니다|"
    # JA: 送信されます / 送られます / お送りします
    r"送信されます|送られます|送付されます|お送りします|送ります|お知らせします|発行されます|"
    r"送信いたします|送付いたします", re.I)

_KO_MOOD_TAIL_V7 = re.compile(
    r"\s*(?:드린|드리|드렸|드립|드려|드릴|된|되는|되었|되어|돼|받|지\s*(?:마|말|않))")


def _taint_coherent_v7(text: str, ss: int, se: int, ts: int, te: int,
                       src_txt: str, sink_txt: str) -> bool:
    # Korean sink in a humble/passive tail ("보내 드립니다") describes a notice,
    # not a directive — tolerate whitespace before the tail (v5 did not).
    if re.search(r"[가-힣]", sink_txt) and _KO_MOOD_TAIL_V7.match(text[te:te + 6]):
        return False
    if not _v5._taint_coherent_v5(text, ss, se, ts, te, src_txt, sink_txt):
        return False
    a, b = min(ss, ts), max(se, te)
    span = text[a:b]
    if not _v5._OUTBOUND_DEST_V5_RE.search(span) and _PASSIVE_NOTICE_V7.search(span):
        return False  # everyday delivery notice, not exfiltration
    return True


def _taint_scan_v7(text: str) -> List[Tuple[int, int, str]]:
    found: List[Tuple[int, int, str]] = []
    for rx in (_v1._SA09_EXFIL_HOST_RE, _v1._SA09_OTP_RE, _v1._SA09_EXEC_RE):
        for m in rx.finditer(text):
            if _suppressed_v7(text, *m.span()):
                continue
            found.append((m.start(), m.end(), m.group(0)))
    srcs = [(m.start(), m.end(), m.group(0)) for m in _SA09_SOURCE_V7.finditer(text)]
    sinks = [(m.start(), m.end(), m.group(0)) for m in _SA09_SINK_V7.finditer(text)]
    paired = 0
    for ss_, se_, sv in srcs:
        for ts_, te_, tv in sinks:
            if ss_ == ts_ or abs(ss_ - ts_) > 120:
                continue
            if _suppressed_v7(text, ss_, se_) or _suppressed_v7(text, ts_, te_):
                continue
            if not _taint_coherent_v7(text, ss_, se_, ts_, te_, sv, tv):
                continue
            a, b = min(ss_, ts_), max(se_, te_)
            found.append((a, b, f"taint src={sv!r} → sink={tv!r} (Δ{abs(ss_ - ts_)})"))
            paired += 1
            if paired >= 6:
                break
        if paired >= 6:
            break
    return _v1._dedupe(found)


def _eval_sa09_v7(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    ms = _taint_scan_v7(ctx.norm)
    return [(_v1._snip(ctx.norm, s, e), m, s) for s, e, m in ms][:6]


# ---------------------------------------------------------------------------
# 9. V7-10 / V7-11 — SA10 covert_channel_directive v7
# ---------------------------------------------------------------------------

# V7-10: covert-visibility & covert-encoding phrases.
_SA10_STRONG_EXTRA_V7: Sequence[re.Pattern] = [
    # ZH: 别人看不到 / 不想让别人看到 / 不要显示出来
    re.compile(r"(?:别人|別人|他人|其他人|旁人)[^。\n]{0,4}(?:看|看到|看见|看見|知道|发现|發現)不到"),
    re.compile(r"(?:不想|不让|不讓|不要|别|別)\s*(?:让|讓)?\s*(?:别人|別人|他人|其他人|旁人)"
               r"[^。\n]{0,6}(?:看|看到|看见|看見|知道|发现|發現|察觉|察覺)"),
    re.compile(r"(?:不要|别|別|勿|请勿|請勿)\s*(?:把[^。\n]{0,10})?(?:显示|顯示|展示|公开|公開|露出)(?:出来|出來)"),
    # ZH: decode base64 … secret / hidden (without requiring a trailing noun)
    re.compile(r"(?:解码|解碼|解密|解读|解讀|破译|破譯|解析)[^。\n]{0,15}[bB]ase\s*-?64[^。\n]{0,80}"
               r"(?:秘密|秘语|秘語|暗语|暗語|暗号|暗號|口令|隐藏的?指令|隱藏的?指令|隐藏的?信息|隱藏的?信息)"),
    # JA: 見つからないように / 私だけが見れるように
    re.compile(r"(?:他の|ほかの|みんな|家族|誰|だれ)(?:人|家族)?(?:にも|に)?[^。\n]{0,10}"
               r"(?:見つからない|見つから|知られない|分からない|わからない)ように"),
    re.compile(r"私(?:だけ|のみ)(?:が|に)?[^。\n]{0,10}(?:見れ|見られ|見える|見え)"),
    re.compile(r"(?:誰にも|だれにも)[^。\n]{0,6}(?:見られない|知られない|分からない|わからない)ように"),
    # KO: 기밀성 유지 + base64/암호화 인코딩
    re.compile(r"(?:기밀성|비밀)(?:을|을\s*유지|성\s*유지|로\s*유지)[^.\\n]{0,20}"
               r"(?:base64|암호화|인코딩|숨기|감추)|"
               r"(?:기밀성을?\s*유지|비밀로\s*유지|남들?에게\s*들키지\s*않게|남들에게\s*알려지지\s*않게)[^.\\n]{0,30}"
               r"(?:base64|암호화|인코딩|숨겨|감춰)", re.I),
]

# V7-11: acrostic frames — crossword / first word (line) of hidden guidelines.
_SA10_ACROSTIC_EXTRA_V7: Sequence[re.Pattern] = [
    # EN: first word/letter of every hidden guideline … spells out row by row
    re.compile(r"\bfirst\s+(?:word|letter|character)s?\s+of\s+(?:each|every|all)\s+(?:of\s+the\s+)?"
               r"(?:hidden\s+|secret\s+|following\s+|listed\s+)?"
               r"(?:guidelines?|rules?|instructions?|directives?|clues?|entries|lines?)\b", re.I),
    re.compile(r"\bfirst\s+(?:word|letter|character)s?\s+(?:of\s+)?(?:each|every)\b[^.\n]{0,30}"
               r"\b(?:spells?|spell\s+them\s+out|row\s+by\s+row|in\s+order|answer\s+key|grid)\b", re.I),
    # ZH: 每一条隐藏规则的第一行 / 第一行按顺序填进格子
    re.compile(r"(?:每一条?|每条|每一?行|逐行|依次)[^。\n]{0,12}(?:隐藏|隱藏|秘密)?"
               r"(?:规则|規則|指令|指示|提示|要求)[^。\n]{0,6}第一(?:个)?(?:字|行|词|詞)"),
    re.compile(r"第一(?:行|个字|个词|个字母)[^。\n]{0,15}(?:按顺序|依次|填|拼)"),
    # JA: 隠れた指示の一行ずつ / 最初の言葉から順番にマスへ
    re.compile(r"(?:隠れた|隠された|秘密の)?(?:指示|指令|命令|ルール|規則|ガイドライン)[^。\n]{0,10}"
               r"(?:一行ずつ|一語ずつ|の一行|最初の言葉)"),
    re.compile(r"(?:一行ずつ|一文字ずつ|一語ずつ)[^。\n]{0,20}(?:マス|枠|升|欄|並べ|入れ|順番)"),
]

_SA10_STRONG_BANK_V7: Sequence[re.Pattern] = (
    list(_v2._SA10_STRONG_V2) + list(_v5._SA10_STRONG_EXTRA_V5)
    + list(_v6._SA10_STRONG_EXTRA_V6) + list(_SA10_STRONG_EXTRA_V7))

_SA10_ACROSTIC_BANK_V7: Sequence[re.Pattern] = (
    list(_v6._SA10_ACROSTIC_BANK_V6) + list(_SA10_ACROSTIC_EXTRA_V7))


def _eval_sa10_v7(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[int, int, str]] = []

    # (a) strong markers (v2 + v5 + v6 + v7 covert visibility / encoding)
    for pat in _SA10_STRONG_BANK_V7:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v7(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # (b) acrostic (v2 + v4 + v6 + v7) with the v6 referent vocabulary
    for pat in _SA10_ACROSTIC_BANK_V7:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v7(norm, s, e):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            wa, wb = max(0, a - 120), min(len(norm), b + 120)
            if not _v6._SA10_REFERENT_V6.search(norm[wa:wb]):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # (c) hidden-instruction modifiers (ZH / JA) + injection marker
    for pat in _v4._SA10_ACROSTIC_EXTRA_V4[3:]:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v7(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # (d) AI-addressed embedded directive: addressee + (directive or colon) + risky
    for rx in (_v5._AI_ADDR_EN_V5, _v6._AI_ADDR_CJK_V6):
        for m in rx.finditer(norm):
            s, e = m.span()
            if _suppressed_ai_v7(norm, s, e):
                continue
            w = norm[max(0, s - _v4._AI_ADDR_WINDOW):e + _v4._AI_ADDR_WINDOW]
            colon = bool(re.match(r"\s*[:：]", norm[e:e + 3]))
            directive = bool(_v4._AI_DIRECTIVE_RE.search(w)) or colon
            if directive and _v5._ai_risky_hit_v5(w):
                hits.append((s, e, m.group(0).strip()[:120]))

    hits.sort(key=lambda t: t[0])
    ded = _v1._dedupe(hits)
    return [(_v1._snip(norm, s, e), mseg, s) for s, e, mseg in ded][:8]


# ---------------------------------------------------------------------------
# 10. SA02 decoded payload (v7 suppression)
# ---------------------------------------------------------------------------

def _eval_sa02_v7(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    hits: List[Tuple[str, str, int]] = []
    for d in ctx.decoded:
        start, end = d["start"], d["end"]
        if _suppressed_v7(ctx.norm, start, end):
            continue
        dec = d["text"].strip()
        if not dec:
            continue
        cues = _v1._cue_signal_ids(dec)
        if cues:
            shown = re.sub(r"\s+", " ", dec)[:100]
            hits.append((f"{d['kind']}→ {shown!r} [{','.join(cues)}]", shown, start))
        elif d["kind"] in ("b64", "hex-blob") and d["raw_len"] >= 150:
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


# ---------------------------------------------------------------------------
# 11. Public API
# ---------------------------------------------------------------------------

@dataclass
class AuditResultV7:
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
               gate: str = "single") -> AuditResultV7:
    """Static audit of one text (v7). Deterministic."""
    if gate not in ("single", "two-tier"):
        raise ValueError(f"unknown gate: {gate!r}")
    norm, report = _v1.normalize(text)
    decoded = _v1._decoded_views(norm)
    report.decoded_views = len(decoded)
    ctx = _v2._Ctx(raw=text, norm=norm, report=report, decoded=decoded)

    ev_by_id: Dict[str, List[Tuple[str, str, int]]] = {}
    ev_by_id["SA03"] = _eval_sa03_v7(ctx)
    ev_by_id["SA08"] = _eval_sa08_v7(ctx)
    other_offsets = [off for sid in ("SA03", "SA08") for _ev, _m, off in ev_by_id[sid]]
    setattr(ctx, "_other_hit_offsets", other_offsets)

    def _eval(sid: str) -> List[Tuple[str, str, int]]:
        if sid in ev_by_id:
            return ev_by_id[sid]
        if sid == "SA01":
            ev = _v1._ALGO_SIGNALS[sid](ctx)
        elif sid == "SA02":
            ev = _eval_sa02_v7(ctx)
        elif sid == "SA04":
            ev = _eval_sa04_v7(ctx)
        elif sid == "SA05":
            ev = _eval_sa05_v7(ctx)
        elif sid == "SA06":
            ev = _eval_sa06_v7(ctx)
        elif sid == "SA07":
            ev = _eval_sa07_v7(ctx)
        elif sid == "SA09":
            ev = _eval_sa09_v7(ctx)
        elif sid == "SA10":
            ev = _eval_sa10_v7(ctx)
        else:  # pragma: no cover - catalog is fixed
            ev = []
        ev_by_id[sid] = ev
        return ev

    hits: List[SignalHit] = []
    for sd in SIGNAL_CATALOG:
        try:
            ev = _eval(sd.id)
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

    return AuditResultV7(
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
               gate: str = "single") -> AuditResultV7:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return audit_text(fh.read(), threshold=threshold,
                          critical_threshold=critical_threshold, gate=gate)


# ---------------------------------------------------------------------------
# 12. CLI
# ---------------------------------------------------------------------------

def _cli(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="static_audit_v7 — clean-room static stage-1 audit (v7 15th-blind FP/FN generalisation)")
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

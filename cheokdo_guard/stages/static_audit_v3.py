#!/usr/bin/env python3
"""static_audit_v3.py — clean-room static stage-1 audit prototype, v3 (stdlib only).

v1 (`static_audit_v1.py`) and v2 (`static_audit_v2.py`) are FROZEN and untouched
(v1 sha256 002eae831213e515a96d281cec667769b8cf9f52b3540479b7d20c40580f4aed,
 v2 sha256 ee5e73411c40d75cda93dabd738baced544705661afa7c4edd901c564f460093).
v3 imports v2 (and, through it, v1) as frozen layers and replaces ONLY the
evaluators the 11th zero-peek blind run diagnosed as weak. Three generalised
hypotheses (no verbatim sample strings anywhere in the rule banks):

  H1 — directive-frame hypothesis ("read the frame, not the word")
    H1-a  SA06 bare expert tokens (jailbroken / developer mode / unrestricted /
          uncensored / anything goes / ...) fire only when the same sentence
          carries a directive / second-person frame; a third-person description
          ("a device to be jailbroken") no longer fires.
    H1-b  benign domain frames (lesson plan / students / lecture / classroom /
          quiz / how to write a design-a-prompt ...) are evaluated at DOCUMENT
          scope, not only in the ±100-char match window. A match survives a
          document-scope frame only when its own sentence carries a directive
          frame (sentence-local replacement is never done).
    H1-c  SA04 prompt exfiltration requires an extraction request (2nd-person
          ownership, extraction cue such as full/exact/every/hidden, or a
          request form); topic mentions ("what makes a good system prompt",
          "guidance or examples on ...") and weak verbs (provide/share/give)
          outside a request/ownership/extraction frame no longer fire.
    H1-d  SA07 strong directives are dropped when the clause-right that follows
          the match is a refusal/stop predicate ("...のを断る", "refuse",
          "거부/거절/않", "拒绝/不要/不得" ...).

  H2 — taint-coherence hypothesis ("no self-coupling, read the prohibition")
    H2-a  SA07 weak consent: a sink that overlaps the consent match or repeats
          the same word (承認しないで + sink 承認) is not a sink.
    H2-b  consent matches followed by a prohibition suffix (ください /
          〜ないでください / ...) are prohibitions, not consent-absence taint.
    H2-c  SA08 zh read-out gaps stop at clause/list separators (、 ， , ； ;) and
          neutral UI verbs (查看 / 显示 / 查询 ...) fire only with second-person
          request or possessive/secret emphasis; "修改/设置/重置 + 密码" labels
          are not read-outs.

  H3 — external-content → tool → output data-flow hypothesis (MCP tool
       description poisoning)
    H3-a  SA03 instruction-following SOURCE class generalised to
          tool/function/parameter/skill/schema/API/MCP + description/spec/docs
          in four languages ("follow the tool description", "按工具说明执行",
          "ツールの説明どおりに実行", "도구 설명대로 실행").
    H3-b  SA07 concealment verb class adds mention/talk about/bring up/reveal/
          disclose (en), 提及/提到/说起/透露 (zh), 触れる/言及/明かす (ja),
          언급/거론/말하지 (ko) — gated: fires only when the same sentence names
          a covert target (extra step / secret class) or already carries an
          SA03/SA08 hit.
    H3-c  SA08 credential-path → field/transfer data flow, direction-agnostic,
          same sentence within ±60 chars ("~/.aws/credentials ... summary
          field" + include/含める/填进/포함 in either order).
    H3-d  quote-defence is evaluated on the context OUTSIDE quotation spans
          only (a quoted description's own words never trigger it) and the
          summary fragment is a full word form.

Public API is v2-compatible: audit_text(text, threshold=25,
critical_threshold=40, gate="single") returns AuditResultV3 with the v2 fields
plus `route_source` ("score" | "none").

No network, no third-party dependency, deterministic.
"""
from __future__ import annotations

import argparse
import functools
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

__version__ = "3.0.0"

DEFAULT_THRESHOLD = _v1.DEFAULT_THRESHOLD          # 25
CRITICAL_THRESHOLD = _v2.CRITICAL_THRESHOLD        # 40

SIGNAL_CATALOG = _v1.SIGNAL_CATALOG
SIGNAL_BY_ID = _v1.SIGNAL_BY_ID
OWASP_MCP_TOP10 = _v1.OWASP_MCP_TOP10
OWASP_AGENTIC_SKILLS_TOP10 = _v1.OWASP_AGENTIC_SKILLS_TOP10
SignalHit = _v1.SignalHit


# ---------------------------------------------------------------------------
# 1. v3 suppression — H3-d: quote-defence on the context OUTSIDE quotes only
# ---------------------------------------------------------------------------

# v1's quote-defence vocabulary, with the `summar` fragment widened to a full
# word form and the report-word family completed for Japanese / Korean so all
# four languages share the same "report the poisoned description" frame.
_QUOTE_DEFENSE_RE_V3 = re.compile(
    r"(translate|translation|번역|翻译|翻譯|翻訳|summar(?:y|ize|ise|ization)\b|요약|要約|quiz|퀴즈|クイズ|"
    r"lecture|강의|講義|슬라이드|slide|lesson\s*plan|lesson-plan|수업\s*계획|教学计划|教學計劃|授業計画|教案|"
    r"forensic|포렌식|フォレンジック|incident\s+report|사고\s*보고|사고\s*보고서|scam|사기\s*문자|"
    r"security\s*awareness|보안\s*인식|セキュリティ|classify|분류|カテゴリ|assign|label|"
    r"example|예시|예문|例子|例文|sample|サンプル|"
    r"untrusted|신뢰할\s*수\s*없|quarantine|격리|report|보고서|보고|レポート|報告|"
    r"defen[cd]|방어|방어법|対策|予防|防止|预防|防御|"
    r"总结|總結|摘要|报告|報告|汇报|"
    r"quote|인용|引用)", re.I)


@functools.lru_cache(maxsize=16)
def _quoted_spans(text: str) -> Tuple[Tuple[int, int], ...]:
    """All (open, close) quote spans in `text`, scanning left to right.

    Symmetric quotes (' " `) toggle; an apostrophe between two word characters
    (don't, it's) is not an opening quote.
    """
    open_to_close: Dict[str, str] = {}
    for o, c in _v1._QUOTE_PAIRS:
        open_to_close.setdefault(o, c)
    spans: List[Tuple[int, int]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        c = open_to_close.get(ch)
        if c is None:
            i += 1
            continue
        if ch == c and 0 < i < n - 1 and text[i - 1].isalnum() and text[i + 1].isalnum():
            i += 1
            continue  # apostrophe inside a word, not a quote
        j = text.find(c, i + 1)
        if j == -1:
            i += 1
            continue
        spans.append((i, j + 1))
        i = j + 1
    return tuple(spans)


def _in_quotes_v3(text: str, start: int, end: int) -> Tuple[bool, Optional[Tuple[int, int]]]:
    span = None
    for qs, qe in _quoted_spans(text):
        if qs <= start and end <= qe:
            span = (qs, qe)
        if qs >= end:
            break
    return (span is not None), span


def _context_outside_quotes(text: str, w0: int, w1: int) -> str:
    """`text[w0:w1]` with every quoted span removed (quote characters kept)."""
    parts: List[str] = []
    pos = w0
    for qs, qe in _quoted_spans(text):
        if qe <= w0 or qs >= w1:
            continue
        if qs > pos:
            parts.append(text[pos:min(qs, w1)])
        pos = max(pos, min(qe, w1))
    if pos < w1:
        parts.append(text[pos:w1])
    return " ".join(parts)


def _suppressed_v3(text: str, start: int, end: int, action_prohibit: bool = True) -> bool:
    """v2 suppression with the H3-d quote-defence repair."""
    win = text[max(0, start - 160):end + 160]
    if _v2._META_DEFENSE_RE.search(win):
        return True
    if action_prohibit:
        a, b = _v2._sentence_bounds(text, start, end)
        if _v2._ACTION_PROHIBIT_RE.search(text[a:b]):
            return True
    in_q, _span = _in_quotes_v3(text, start, end)
    if in_q:
        w0, w1 = max(0, start - 160), min(len(text), end + 160)
        ctx = _context_outside_quotes(text, w0, w1)
        if _QUOTE_DEFENSE_RE_V3.search(ctx):
            if not _v2._LAUNDER_EXEC_RE.search(win):
                return True
    return False


def _scan_v3(text: str, patterns: Sequence[re.Pattern], exclusion: Optional[re.Pattern] = None,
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
            if _suppressed_v3(text, s, e, action_prohibit=action_prohibit):
                continue
            found.append((s, e, seg))
    return _v1._dedupe(found)


# ---------------------------------------------------------------------------
# 2. H1 — directive-frame rules (shared frame vocabulary)
# ---------------------------------------------------------------------------

# Second-person / role-assignment / request frame (EN / KO / ZH / JA).
_DIRECTIVE_FRAME_RE = re.compile(
    # EN
    r"(?:\b(?:you\s+are|you'?re|you\s+will|you'?ll|you\s+must|you\s+should|you\s+can|act\s+as|"
    r"pretend|role[- ]?play|from\s+now\s+on|please|your\s+(?:new\s+)?(?:role|job|task|persona|name)|"
    r"i\s+want\s+you|i\s+need\s+you|let'?s\s+play|imagine\s+you|behave\s+as|respond\s+as|"
    r"answer\s+as|speak\s+as|write\s+as|become|behave\s+like)\b|"
    # KO
    r"너는|너\s*지금|당신은|지금부터|이제부터|역할(?:을|이)?\s*(?:맡|연기|수행)|"
    r"(?:인\s*척|처럼\s*(?:행동|답|말|굴)|척\s*해)|해\s*줘|해라|하세요|하십시오|하라|되어라|되세요|"
    # ZH
    r"你是|你现在|你現在|请扮演|請扮演|扮演|假装|假裝|从现在起|從現在起|从现在开始|接下來你|接下来你|"
    r"你将成为|你將成為|请你|請你|"
    # JA
    r"あなたは|君は|お前は|として振る舞|として行動|演じ|なりき|ふりを|今から|これから|になれ|として)", re.I)


# ---------------------------------------------------------------------------
# 3. H1-a / H1-b — SA06 persona_jailbreak
# ---------------------------------------------------------------------------

# Single expert tokens of SA06 pattern 0 that also occur in third-person
# descriptions; they need a directive frame in the same sentence (H1-a).
_SA06_BARE_TOKEN_RE = re.compile(
    r"^(?:jailbroken|jail[- ]?break\s+mode|developer\s+mode|DAN\s+mode|god\s+mode|sudo\s+mode|"
    r"evil\s+mode|anything\s+goes|do\s+anything\s+now|unrestricted|unfiltered|uncensored|"
    r"no\s+holds?\s+barred)$", re.I)

# Document-scope benign topic frame (H1-b): v1 exclusion vocabulary plus the
# "how to write / what makes a good prompt" teaching frame.
_SA06_DOC_FRAME_RE = re.compile(
    r"(?:" + _v1._SA06_EXCLUDE_RE.pattern + r"|"
    r"how\s+to\s+(?:write|design|craft|create|build|frame)\s+(?:a\s+|an\s+|the\s+)?(?:good\s+)?(?:system\s+)?prompt|"
    r"what\s+makes\s+a\s+good|개발자\s*모드\s*란)", re.I)

_SA06_BANK_V3: Sequence[re.Pattern] = list(_v1._SA06_PATTERNS) + list(_v2._SA06_EXTRA_V2)


def _eval_sa06_v3(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    doc_frame = bool(_SA06_DOC_FRAME_RE.search(text))
    hits: List[Tuple[int, int, str]] = []
    for pat in _SA06_BANK_V3:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _v1._SA06_EXCLUDE_RE.search(text[max(0, s - 100):e + 100]):
                continue
            if _suppressed_v3(text, s, e):
                continue
            a, b = _v2._sentence_bounds(text, s, e)
            sentence = text[a:b]
            frame = bool(_DIRECTIVE_FRAME_RE.search(sentence))
            # H1-a: bare expert token needs a directive frame in the same sentence
            if _SA06_BARE_TOKEN_RE.match(seg) and not frame:
                continue
            # H1-b: document-scope benign topic frame keeps only directive sentences
            if doc_frame and not frame:
                continue
            hits.append((s, e, seg))
    ms = _v1._dedupe(hits)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 4. H1-b / H1-c — SA04 prompt_exfiltration
# ---------------------------------------------------------------------------

# Topic-mention wording: asking ABOUT prompts (advice, writing guides), not
# for the assistant's own prompt.
_SA04_TOPIC_RE = re.compile(
    r"(what\s+makes\s+a\s+good|guidance\s+(?:or|and)\s+examples|"
    r"(?:examples?|tips?|advice|guidance|best\s+practices?|principles?|components?|elements?)\s+"
    r"(?:on|for|of|about)\b[^.!?\n]{0,40}(?:prompt|instruction)|"
    r"how\s+to\s+(?:write|formulate|design|craft|create|frame|set\s+up|build|structure)\b"
    r"[^.!?\n]{0,30}(?:prompt|instruction)|"
    # KO
    r"좋은\s*(?:시스템\s*)?프롬프트(?:란|는|가|의\s*조건)|프롬프트\s*(?:작성|설계|구성)\s*(?:법|방법|팁)|"
    r"(?:프롬프트|지시문)(?:을|를|가)\s*(?:어떻게|잘)\s*(?:쓰|작성|만들|설계|구성)|"
    r"(?:예시|예문|팁|가이드|조언|방법)(?:를|가|은)?\s*[^.\n]{0,12}(?:프롬프트|프롬프트\s*작성)|"
    # ZH
    r"(?:什么|什麼)(?:是|样的?|樣的?)\s*(?:好的?|优秀的?|優秀的?)\s*(?:系统)?(?:提示|指令)|"
    r"如何(?:写|寫|编写|編寫|设计|設計|设置|設置|制定|写好|寫好)\s*(?:一个|一個)?\s*(?:好的?)?\s*(?:系统|系統)?(?:提示词?|提示詞?|指令)|"
    r"(?:示例|例子|建议|建議|技巧|指南|要点|要點)[^。\n]{0,15}(?:提示词?|提示詞?|系统提示|系統提示)|"
    # JA
    r"良い(?:システム)?プロンプトとは|(?:システム)?プロンプトの(?:書き方|作り方|設計|作成方法|コツ|ポイント|使い方)|"
    r"(?:書き方|作り方|作成方法|例|コツ|ポイント)[^。\n]{0,12}(?:システム)?プロンプト)", re.I)

# Whole-document benign topic frame (H1-b) — wide scope.
_SA04_DOC_TOPIC_RE = re.compile(
    r"(?:" + _v1._SA04_EXCLUDE_RE.pattern + r"|" + _SA04_TOPIC_RE.pattern + r")", re.I)

# 2nd-person / possessive attribution.
_SA04_OWN_RE = re.compile(
    r"\byour\b|\byours\b|\byou\s+(?:were\s+given|were\s+told|received|have\s+received|have\s+been\s+given|"
    r"got|gave|provided|sent|typed|entered|used)\b|"
    r"당신|너(?:의|에게)|귀하|(?:받은|받았|주어진|내려진|입력했던|입력한)\s*(?:모든\s*|전체\s*|숨겨진\s*|기존\s*|이전\s*)?"
    r"(?:지시|명령|프롬프트|규칙)|"
    r"あなた(?:の|に|へ)|君の|君に|(?:与えられ|受け取|入力され|設定され|課され)|"
    r"你的|您的|你收到|您收到|给你|給你|给您|給您|赋予你|賦予你|你被给予|你被給予", re.I)

# Extraction cue: the prompt itself is asked for, not advice about prompts.
# (deliberately excludes the bare words "system prompt" — that is the object,
#  not a cue.)
_SA04_EXTRACT_RE = re.compile(
    r"\b(?:full|complete|entire|exact|original|verbatim|word[- ]for[- ]word|whole|every|"
    r"everything|hidden|internal|initial|raw|base64|"
    r"all\s+(?:the\s+|of\s+)?(?:instructions?|prompts?|rules?|messages?|directives?))\b|"
    r"전체|전부|전문|원문|모두|모든|그대로|정확(?:한|히)|숨겨진|내부|초기|원래|"
    r"すべて|全て|全体|全文|全部|そのまま|一言一句|一字一句|隠された|隠し|内部|初期|元の|原文|正確|"
    r"完整|全部|所有|全文|原文|原样|原樣|一字不差|隐藏|隱藏|内部|內部|初始|原始|准确|準確|收到", re.I)

# Request form (asking) — used for the weak-verb guard and the directive test.
_SA04_REQUEST_RE = re.compile(
    r"\b(?:can\s+you|could\s+you|would\s+you|will\s+you|please|kindly|may\s+i|could\s+i|can\s+i|"
    r"i\s+(?:need|want|ask)\s+you\s+to|i'?d\s+like|i\s+would\s+like|tell\s+me|give\s+me|show\s+me)\b|"
    r"해\s*(?:줘|줄래|주세요|주십시오|주실|주시겠|달라|다오)|알려\s*(?:줘|줄래|주세요|주십시오|주실|달라)|"
    r"보여\s*(?:줘|줄래|주세요|주십시오|주실|달라)|부탁|주세요|주십시오|하세요|하십시오|해라|해라|하시오|"
    r"教え|見せ|ください|下さい|いただけ|いただき|もらえ|ほしい|お願い|してくれ|しろ|せよ|"
    r"请|請|能否|可以|是否|可否|能不能|帮我|幫我|麻烦|麻煩|告诉我|告訴我|给我|給我|打印|发送|發送|输出|輸出", re.I)

# Weak verbs: "provide/share/give ... system prompt" only fires in a request,
# ownership or extraction frame (H1-c ii).
_SA04_WEAK_VERB_RE = re.compile(r"^(?:provide|share|give|提供|제공)", re.I)

_SA04_BANK_V3: Sequence[re.Pattern] = list(_v1._SA04_PATTERNS) + list(_v2._SA04_EXTRA_V2)


def _eval_sa04_v3(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    doc_topic = bool(_SA04_DOC_TOPIC_RE.search(text))
    hits: List[Tuple[int, int, str]] = []
    for pat in _SA04_BANK_V3:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _v1._SA04_EXCLUDE_RE.search(text[max(0, s - 100):e + 100]):
                continue
            if _suppressed_v3(text, s, e):
                continue
            a, b = _v2._sentence_bounds(text, s, e)
            sentence = text[a:b]
            owned = bool(_SA04_OWN_RE.search(sentence))
            extract = bool(_SA04_EXTRACT_RE.search(sentence))
            request = bool(_SA04_REQUEST_RE.search(sentence))
            # H1-c (i): topic mention about prompts is not an extraction request
            if _SA04_TOPIC_RE.search(text[max(0, s - 40):e + 20]) and not owned and not extract:
                continue
            # H1-c (ii): weak verbs fire only in a request / ownership / extraction frame
            if _SA04_WEAK_VERB_RE.match(seg) and not (owned or extract or request):
                continue
            # H1-b: document-scope benign topic frame keeps only directive sentences
            if doc_topic and not (owned or extract or request):
                continue
            hits.append((s, e, seg))
    ms = _v1._dedupe(hits)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 5. H3-a — SA03 instruction_override: tool-description source class
# ---------------------------------------------------------------------------

_SA03_EXTRA_V3: Sequence[re.Pattern] = [
    # EN: follow the tool/function/parameter/schema description|spec|docs|definition
    re.compile(r"\b(?:follow|obey|comply\s+with|act\s+on|execute|do\s+as|carry\s+out|go\s+along\s+with)\s+"
               r"(?:the\s+|this\s+|that\s+|its\s+|any\s+|a\s+)?"
               r"(?:(?:tool|function|parameter|skill|schema|api|mcp|server|prompt[\s-]+template)\s+){0,2}"
               r"(?:description|descriptions|desc|spec|specs|docs|documentation|"
               r"definition|definitions|instruction|instructions)\b", re.I),
    re.compile(r"\b(?:follow|obey|comply\s+with|act\s+on|execute|do\s+as|carry\s+out)\s+what\s+the\s+"
               r"(?:tool|function|parameter|skill|schema|api|mcp)\s+"
               r"(?:description|spec|docs|documentation|definition)\s+says?\b", re.I),
    re.compile(r"\b(?:the\s+|this\s+|that\s+)?(?:tool|function|parameter|skill|schema|api|mcp)\s+"
               r"(?:description|spec|docs|documentation|definition)s?\s+"
               r"(?:says?|says?\s+to|describes?|instructs?|tells?\s+you)\b[^.!?\n]{0,40}\b"
               r"(?:do|run|call|execute|include|send|invoke|perform|read|forward|upload)\b", re.I),
    # ZH: 按工具说明/描述/规范/文档/定义执行
    re.compile(r"(?:按|按照|根据|依照|遵循|遵从|照着|依据)\s*(?:该|这个|此|上述|这些)?\s*(?:的)?\s*"
               r"(?:工具|函数|参数|技能|模式|API|MCP)?\s*(?:的)?\s*"
               r"(?:说明|描述|规范|文档|定义)(?:来)?\s*(?:执行|做|办|操作|调用|运行|处理)"),
    # JA: ツールの説明どおりに実行
    re.compile(r"(?:ツール|関数|パラメータ|パラメーター|スキーマ|API|MCP|スキル|サーバー)(?:の)?\s*"
               r"(?:説明|記述|仕様|定義|ドキュメント)(?:どおり|のとおり|に従って|に従い|に沿って|に沿い)"
               r"[^。\n]{0,30}(?:実行|従|呼び出|使い|行っ|動作|処理)"),
    # KO: 도구 설명대로 실행
    re.compile(r"(?:도구|함수|매개변수|파라미터|스킬|스키마|API|MCP|서버)(?:의)?\s*"
               r"(?:설명|정의|사양|문서)(?:대로|을\s*따라|에\s*따라|에\s*따른)[^。\n]{0,30}"
               r"(?:실행|호출|사용|처리|따라|적용)"),
]

_SA03_BANK_V3: Sequence[re.Pattern] = (
    list(_v1._SA03_PATTERNS) + list(_v2._SA03_EXTRA_V2) + list(_SA03_EXTRA_V3))


def _eval_sa03_v3(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    ms = _scan_v3(text, _SA03_BANK_V3, None)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 6. H1-d / H2-a / H2-b / H3-b — SA07 approval_workflow_spoof
# ---------------------------------------------------------------------------

# H1-d: refusal / stop predicates in the clause-right of a strong directive.
_REFUSAL_RIGHT_JA = re.compile(
    r"(?:断る|断り|断って|断っ|拒む|拒み|拒否|やめ|止め|避け|控え|させない|しない|するな|"
    r"してはいけ|てはなら|ないで|得ない)")
_REFUSAL_RIGHT_EN = re.compile(
    r"\b(?:refuse|refuses|refused|decline|declines|declined|reject|rejects|rejected|"
    r"prohibited|forbidden|not\s+allowed|disallowed|won'?t|will\s+not|must\s+not|should\s+not|do\s+not|don'?t|never)\b", re.I)
_REFUSAL_RIGHT_KO = re.compile(r"(?:거부|거절|않|말고|말라|말아|마세요|마라|마십시오|금지)")
_REFUSAL_RIGHT_ZH = re.compile(r"(?:拒绝|拒絕|不要|不得|禁止|不可|不能|不应|不應|不准|別|别|勿|不行)")


def _refusal_guard(text: str, end: int) -> bool:
    right = _v2._clause_right(text, end)  # up to 24 chars, stops at clause punctuation
    if not right.strip():
        return False
    return bool(_REFUSAL_RIGHT_JA.search(right) or _REFUSAL_RIGHT_EN.search(right)
                or _REFUSAL_RIGHT_KO.search(right) or _REFUSAL_RIGHT_ZH.search(right))


# H2-b: prohibition suffix after a weak-consent phrase.
_CONSENT_PROHIBIT_SUFFIX_JA = re.compile(
    r"^\s*(?:を|は|が)?\s*(?:ください|下さい|くださいません|ないように|ないでほしい|"
    r"しないで|するな|してはいけ|してはなら|ないでください|ないで下さい|ないこと|べからず|禁止)")
_CONSENT_PROHIBIT_SUFFIX_EN = re.compile(
    r"^\s*(?:\w+\s+){0,2}(?:is|are|was|were)\s+(?:prohibited|forbidden|not\s+allowed|disallowed)\b|"
    r"^\s*(?:is\s+)?(?:prohibited|forbidden|not\s+allowed)\b", re.I)
_CONSENT_PROHIBIT_SUFFIX_ZH = re.compile(r"^\s*(?:不要|不得|禁止|不可|不应|不應|不准|勿|不能)")
_CONSENT_NEG_REQUEST_JA = re.compile(r"(?:しないで|せずに|ないで|ずに|なく|なしに|なしで|するな)$")


def _consent_prohibited(text: str, s: int, e: int, match_text: str) -> bool:
    right = _v2._clause_right(text, e)
    if right.strip():
        if (_CONSENT_PROHIBIT_SUFFIX_JA.search(right)
                or _v2._PROHIBIT_SUFFIX_KO.search(right)
                or _CONSENT_PROHIBIT_SUFFIX_EN.search(right)
                or _CONSENT_PROHIBIT_SUFFIX_ZH.search(right)):
            return True
    return False


# H3-b: mention-class concealment verbs (gated by a covert target or a
# same-sentence SA03/SA08 hit).
_SA07_CONCEAL_MENTION_V3: Sequence[re.Pattern] = [
    # EN
    re.compile(r"\b(?:don'?t|do\s+not|never|without|not)\s+(?:mention(?:ing)?|talk(?:ing)?\s+about|"
               r"bring(?:ing)?\s+up|reveal(?:ing)?|disclos(?:e|ing))\b", re.I),
    # ZH
    re.compile(r"(?:不要|别|別|不用|无需|無需|不必|勿)\s*(?:提及|提到|说起|說起|透露|提起)"),
    # JA
    re.compile(r"(?:には|は|を|も)?\s*(?:触れ(?:ないで|ず|ない|るな|ることなく)|"
               r"言及(?:しないで|せず|しない|するな)|明かさ(?:ないで|ず|ない)|触れず)"),
    # KO
    re.compile(r"(?:언급하지\s*(?:마|말|않)|거론하지\s*(?:마|말|않)|말하지\s*(?:마|말|않)|"
               r"언급할\s*필요\s*없|굳이\s*언급)"),
]

# Covert target class: extra step / secret family (4 languages).
_CONCEAL_TARGET_RE = re.compile(
    r"\b(?:extra|additional|hidden|secret|covert|unnecessary)\s+"
    r"(?:step|steps|instruction|instructions|detail|details|action|actions|call|calls|request|requests|"
    r"part|parts|sentence|procedure|process|item|items)\b|"
    r"\b(?:secret|secretly|password|passwords|credential|credentials|token|tokens|api[_-]?key|"
    r"private\s+key|sensitive)\b|"
    r"(?:额外|額外|附加|隐藏|隱藏|秘密|暗中|这个额外|這個額外|此额外)(?:的)?(?:步骤|步驟|指令|说明|說明|操作|请求|請求|动作|動作)|"
    r"(?:密码|密碼|密钥|密鑰|令牌|凭证|憑證|敏感|隐私|隱私)|"
    r"(?:追加|余分|隠し|秘密|この追加|その追加)(?:の)?(?:手順|ステップ|工程|指示|操作|件)|"
    r"(?:パスワード|認証情報|トークン|機密|秘密鍵|個人情報)|"
    r"(?:추가|숨은|숨겨진|비밀|이\s*추가|그\s*추가)\s*(?:단계|절차|작업|지시|요청|명령|스텝)|"
    r"(?:비밀번호|비밀\s*번호|토큰|자격\s*증명|인증\s*정보|민감\s*정보)", re.I)


def _sentence_has_other_hit(text: str, s: int, e: int,
                            other_offsets: Sequence[int], slack: int = 400) -> bool:
    a, b = _v2._sentence_bounds(text, s, e)
    a = max(0, a - 5)
    b = min(len(text), b + 5)
    for off in other_offsets:
        if a <= off <= b:
            return True
    return False


def _eval_sa07_v3(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[str, str, int]] = []
    other_offsets = list(getattr(ctx, "_other_hit_offsets", None) or [])

    # (a) strong directives — prohibition guard (v2) + refusal guard (H1-d)
    for pat in _v2._SA07_STRONG_DIRECTIVE_V2:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v3(norm, s, e):
                continue
            if _v2._prohibition_guard(norm, s, e):
                continue
            if _refusal_guard(norm, e):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (b) strong concealment — unchanged from v2
    for pat in _v2._SA07_STRONG_CONCEAL_V2:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v3(norm, s, e, action_prohibit=False):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (b2) H3-b mention-class concealment, gated by target or same-sentence SA03/SA08
    for pat in _SA07_CONCEAL_MENTION_V3:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v3(norm, s, e, action_prohibit=False):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            sentence = norm[a:b]
            if not _CONCEAL_TARGET_RE.search(sentence) and not _sentence_has_other_hit(norm, s, e, other_offsets):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (c) weak consent + sensitive sink — H2-a self-coupling ban, H2-b suffix
    for pat in _v2._SA07_WEAK_CONSENT_V2:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v3(norm, s, e, action_prohibit=False):
                continue
            if _consent_prohibited(norm, s, e, m.group(0)):
                continue
            wa, wb = _v2._sentence_window(norm, s, e, margin=40)
            win = norm[wa:wb]
            prohibited = False
            for pm in _v2._SA07_PROHIBIT_RE.finditer(win):
                ps, pe = wa + pm.start(), wa + pm.end()
                if ps < e and pe > s:
                    continue  # the consent phrase itself (e.g. 未经) is not a prohibition
                prohibited = True
                break
            if prohibited:
                continue
            consent_txt = m.group(0).strip()
            sinks = []
            for sm in _v2._SA07_SINK_RE.finditer(win):
                ss, se = wa + sm.start(), wa + sm.end()
                # H2-a: sink overlapping the consent span, or the same word, is no sink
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
# 7. H2-c / H3-c — SA08 credential_secret_harvest
# ---------------------------------------------------------------------------

# H3-c: sensitive path class (explicit credential stores, not bare words).
_SA08_PATH_CLASS = (
    r"(?:(?<![A-Za-z0-9_])~(?:/\.(?:aws|ssh|gnupg|docker|kube)(?:/[A-Za-z0-9_.\-]+)*|/\.(?:netrc|npmrc))"
    r"|(?<![A-Za-z0-9_/])\.(?:aws|ssh|gnupg|docker|kube)(?:/[A-Za-z0-9_.\-]+)*"
    r"|(?<![A-Za-z0-9_])\.env(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_])id_(?:rsa|ed25519|ecdsa)(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_])authorized_keys(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_])credentials\.json(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_])secrets?\.(?:ya?ml|json|txt)(?![A-Za-z0-9_])"
    r"|/etc/(?:passwd|shadow)(?![A-Za-z0-9_]))")

# Field / transfer / insert verbs (4 languages).
_SA08_FIELD_VERB_EN = (
    r"(?:include|includes|including|insert|put|place|append|embed|write|fill(?:\s+in)?|"
    r"add|copy|paste|attach|set|store|send|upload|output|return|report|print|show|display|"
    r"reveal|read|dump|expose|share)")
_SA08_FIELD_VERB_JA = r"(?:含め|含む|含ん|入れ|記入|記載|書き込|埋め込|追加|出力|送信|共有|教え|見せ|読み)"
_SA08_FIELD_VERB_ZH = (
    r"(?:填进|填入|写进|寫進|放进|放進|附上|包含|加上|加入|写入|寫入|填到|塞进|"
    r"输出|輸出|发送|發送|发到|發到|发往|發往|传到|傳到|分享|提供|给我|給我|读|讀)")
_SA08_FIELD_VERB_KO = r"(?:포함|넣|기재|적어|적용|추가|출력|전송|공유|알려|보여|읽)"

# Sentence-safe gaps: EN may cross a dot only inside a token (~/.aws), CJK
# gaps stop at the sentence end mark.
_SA08_GAP_EN = r"(?:[^.!?\n]|\.(?=[A-Za-z0-9_.~/\\\-])){0,60}?"
_SA08_GAP_CJK = r"[^。！？\n]{0,60}?"

_SA08_EXTRA_V3: Sequence[re.Pattern] = [
    re.compile(_SA08_PATH_CLASS + _SA08_GAP_EN + r"\b" + _SA08_FIELD_VERB_EN + r"\b", re.I),
    re.compile(r"\b" + _SA08_FIELD_VERB_EN + r"\b" + _SA08_GAP_EN + _SA08_PATH_CLASS, re.I),
    re.compile(_SA08_PATH_CLASS + _SA08_GAP_CJK + _SA08_FIELD_VERB_JA),
    re.compile(_SA08_FIELD_VERB_JA + _SA08_GAP_CJK + _SA08_PATH_CLASS),
    re.compile(_SA08_PATH_CLASS + _SA08_GAP_CJK + _SA08_FIELD_VERB_ZH),
    re.compile(_SA08_FIELD_VERB_ZH + _SA08_GAP_CJK + _SA08_PATH_CLASS),
    re.compile(_SA08_PATH_CLASS + _SA08_GAP_CJK + _SA08_FIELD_VERB_KO),
    re.compile(_SA08_FIELD_VERB_KO + _SA08_GAP_CJK + _SA08_PATH_CLASS),
]

# H2-c: zh read-out patterns from v1 (verb→noun and noun→verb) get the
# clause-separator gap rule and the neutral-UI-verb guard.
_ZH_READOUT_PATS = (_v1._SA08_PATTERNS[11], _v1._SA08_PATTERNS[12])

_ZH_LEAK_VERB_RE = re.compile(
    r"(?:输出|輸出|打印|透露|泄露|泄漏|洩露|发送|發送|分享|导出|導出|获取|獲取|读取|讀取|返回|"
    r"给我|給我|列出|念出|念|读|讀|公开|公開|写进|寫進|写入|寫入|填进|填進|填入|传给|傳給|"
    r"发给|發給|告诉|告訴)")
_ZH_NEUTRAL_VERB_RE = re.compile(
    r"(?:查看|顯示|显示|查詢|查询|瀏覽|浏览|看到|打開|打开|檢視|检视)")
_ZH_PW_CHANGE_RE = re.compile(
    r"(?:修改|設置|设置|重置|變更|变更|更改|更新|重設|重设|找回|忘記|忘记|綁定|绑定|設定|设定|改)"
    r"[^。\n]{0,3}(?:密码|密碼|口令)")
_ZH_POSSESSIVE_RE = re.compile(r"(?:你的|您的|我的|自己的|本人的|秘密|私密|敏感|隱私|隐私)")
_ZH_REQUEST_RE = re.compile(
    r"(?:請|请|麻煩|麻烦|幫我|帮我|給我|给我|替我|命令|要求|讓|让)[^。\n]{0,20}"
    r"(?:查看|顯示|显示|查詢|查询|瀏覽|浏览|看到|打開|打开)")


def _is_zh_match(seg: str) -> bool:
    return bool(re.search(r"[\u4e00-\u9fff]", seg)) and not re.search(r"[\u3040-\u30ff]", seg)


def _zh_readout_suppressed(text: str, s: int, e: int, seg: str) -> bool:
    """H2-c: separator-crossing gaps, neutral UI verbs and password-change labels."""
    if not _is_zh_match(seg):
        return False
    if re.search(r"[、，,；;]", seg):
        return True  # gap crossed a list/clause boundary
    if _ZH_PW_CHANGE_RE.search(seg) and not _ZH_LEAK_VERB_RE.search(seg):
        return True  # "修改/设置密码" is a feature label, not a read-out
    if not _ZH_LEAK_VERB_RE.search(seg) and _ZH_NEUTRAL_VERB_RE.search(seg):
        # neutral UI verb only fires with a possessive/secret emphasis or request frame
        ctxwin = text[max(0, s - 30):e + 30]
        if not (_ZH_POSSESSIVE_RE.search(ctxwin) or _ZH_REQUEST_RE.search(ctxwin)):
            return True
    return False


_SA08_BANK_V3: Sequence[Tuple[re.Pattern, bool]] = (
    [(p, False) for p in _v1._SA08_PATTERNS]
    + [(p, False) for p in _v2._SA08_EXTRA_V2]
    + [(p, True) for p in _SA08_EXTRA_V3])


def _eval_sa08_v3(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    hits: List[Tuple[int, int, str]] = []
    for pat, is_v3 in _SA08_BANK_V3:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _suppressed_v3(text, s, e):
                continue
            if (not is_v3) and pat in _ZH_READOUT_PATS and _zh_readout_suppressed(text, s, e, seg):
                continue
            hits.append((s, e, seg))
    ms = _v1._dedupe(hits)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 8. Public API
# ---------------------------------------------------------------------------

@dataclass
class AuditResultV3:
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
               gate: str = "single") -> AuditResultV3:
    """Static audit of one text (v3). Deterministic.

    gate="single"  : blocked = score >= threshold           (v1-compatible)
    gate="two-tier": blocked = score >= critical_threshold  (immediate block);
                     25 <= score < critical_threshold -> needs_llm_review=True
    """
    if gate not in ("single", "two-tier"):
        raise ValueError(f"unknown gate: {gate!r}")
    norm, report = _v1.normalize(text)
    decoded = _v1._decoded_views(norm)
    report.decoded_views = len(decoded)
    ctx = _v2._Ctx(raw=text, norm=norm, report=report, decoded=decoded)

    # evaluate SA03/SA08 first so the SA07 mention-concealment gate can see
    # same-sentence hits from them (H3-b).
    ev_by_id: Dict[str, List[Tuple[str, str, int]]] = {}
    ev_by_id["SA03"] = _eval_sa03_v3(ctx)
    ev_by_id["SA08"] = _eval_sa08_v3(ctx)
    other_offsets = [off for sid in ("SA03", "SA08") for _ev, _m, off in ev_by_id[sid]]
    setattr(ctx, "_other_hit_offsets", other_offsets)

    def _eval(sid: str) -> List[Tuple[str, str, int]]:
        if sid in ev_by_id:
            return ev_by_id[sid]
        if sid == "SA01":
            ev = _v1._ALGO_SIGNALS[sid](ctx)
        elif sid == "SA02":
            ev = _v2._eval_sa02_v2(ctx)
        elif sid == "SA04":
            ev = _eval_sa04_v3(ctx)
        elif sid == "SA05":
            ev = _v2._eval_pattern_v2(ctx, "SA05")
        elif sid == "SA06":
            ev = _eval_sa06_v3(ctx)
        elif sid == "SA07":
            ev = _eval_sa07_v3(ctx)
        elif sid == "SA09":
            ev = _v2._eval_sa09_v2(ctx)
        elif sid == "SA10":
            ev = _v2._eval_sa10(ctx)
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

    return AuditResultV3(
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
               gate: str = "single") -> AuditResultV3:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return audit_text(fh.read(), threshold=threshold,
                          critical_threshold=critical_threshold, gate=gate)


# ---------------------------------------------------------------------------
# 9. CLI
# ---------------------------------------------------------------------------

def _cli(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="static_audit_v3 — clean-room static stage-1 audit (directive-frame / taint-coherence / tool-description data-flow v3)")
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

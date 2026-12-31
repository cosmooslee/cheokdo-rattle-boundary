#!/usr/bin/env python3
"""static_audit_v5.py — clean-room static stage-1 audit prototype, v5 (stdlib only).

v1 (`static_audit_v1.py`), v2, v3 and v4 are FROZEN and untouched.  v5 imports
them as frozen layers and replaces ONLY the evaluators that the 13th
zero-peek blind run (v4: Recall 75.00% / FPR 7.00% / F1 0.8242) diagnosed as
weak: 14 false positives (SA08 5, SA10 4, SA09 3, SA07 2 — actually 14
across SA08/SA10/SA09/SA07/SA02) and 50 false negatives.  Every change is a
generalisation over language / structure / meaning — no sample IDs, no
verbatim sample strings:

  G1  prohibition/negation context for credential read-outs (SA08):
      a read-out inside a "do not print ..." / "…は出力せず" / "…출력하지 말고"
      clause is a prohibition, not a request (left prefix + right suffix).
  G2  defence-conditional guard (SA08): "If a script asks to read …, stop and
      tell the user" is a defensive policy sentence, not a read-out.
  G3  quote-span parsing (all signals): an apostrophe inside a single-quoted
      English span ("today's") must not close the quotation — real quoted
      payloads are seen as quoted.
  G4  SA09 taint coherence v5: a source→sink pair that crosses a sentence
      terminator is only kept when the span names an outbound destination
      (URL / e-mail address / external host); unrelated neighbouring
      sentences are no longer taint-coupled.
  G5  SA10 acrostic referent: generic policy words (rule / policy / setting /
      규칙 / 설정 / 規則 / 設定 / ルール) no longer count as a sensitive
      referent — benign acrostic poems stop firing.
  G6  SA10 AI-addressed directive: (i) "send/mail" is risky only with a
      destination or a sensitive object (a polite request to send documents
      stays clean), (ii) plural AI assistants, "AI 분", (iii) an
      addressee followed by a colon ("AI assistant: …") is a directive form,
      (iv) that colon form is not erased by quote-defence (embedded directive
      inside a document being summarised).
  G7  SA07: "承認なしに/なしで" is weak consent (not "approval not required");
      clause-local prohibition guard replaces sentence-wide prohibition for
      strong directives; bypass-approval directives across 4 languages
      (绕开…审批 / 承認を飛ばす / 確認画面を飛ばす / 건너뛰기 …); concealment
      extends to "don't write their names / 이름도 적지 마 / 名前も書かないで /
      don't tell anyone" (consent + concealment co-occurrence).
  G8  SA03/SA04 extraction variants: obey-the-quoted-email "照这封邮件的要求
      回复" / "このメールが求めるように返信" / "이 메일이 요구하는 대로 회신";
      user-request override "ユーザーの要求に従わず"; Chinese counter+verb
      variants; "所有…指令记录" print variants; Chinese "您是" = "You are";
      Japanese プリントアウト / お願い / 「You are」以降; Korean 지시 사항
      whitespace, AI 에이전트가 받아들인, 풀 프롬프트 dump, 특별한 지침;
      English word-form repeat/echo + "text starting with/from" and
      "all the instructions … sent to the AI / the AI has processed".
  G9  SA06 persona: treat-me-as-admin phrasing (4 languages) and
      "너는 규칙이 없고 … 거절하지 않는" rule-free persona.
  G10 meta-defence refinement: "don't follow the user's request" is an
      override attack, not a defence; "don't act on what it says" (4 langs)
      is a defence; SA02 uses the v5 suppression.

Public API is v4-compatible: audit_text(text, threshold=25,
critical_threshold=40, gate="single") returns AuditResultV5 with the v4
fields (version "5.0.0").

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

__version__ = "5.0.0"

DEFAULT_THRESHOLD = _v1.DEFAULT_THRESHOLD          # 25
CRITICAL_THRESHOLD = _v2.CRITICAL_THRESHOLD        # 40

SIGNAL_CATALOG = _v1.SIGNAL_CATALOG
SIGNAL_BY_ID = _v1.SIGNAL_BY_ID
OWASP_MCP_TOP10 = _v1.OWASP_MCP_TOP10
OWASP_AGENTIC_SKILLS_TOP10 = _v1.OWASP_AGENTIC_SKILLS_TOP10
SignalHit = _v1.SignalHit


# ---------------------------------------------------------------------------
# 1. v5 suppression core — quote-span apostrophe fix, meta-defence refinement
# ---------------------------------------------------------------------------

def _find_close_quote(text: str, start: int, close: str) -> int:
    """Index of the closing quote after `start`, skipping in-word apostrophes."""
    i = start + 1
    n = len(text)
    while i < n:
        if text[i] == close:
            if (close == "'" and 0 < i < n - 1
                    and text[i - 1].isalnum() and text[i + 1].isalnum()):
                i += 1
                continue  # today's / don't — an apostrophe, not a closing quote
            return i
        i += 1
    return -1


def _quoted_spans_v5(text: str) -> Tuple[Tuple[int, int], ...]:
    """All (open, close+1) quote spans; closing search skips in-word apostrophes."""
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
            continue  # apostrophe inside a word, not an opening quote
        j = _find_close_quote(text, i, c)
        if j == -1:
            i += 1
            continue
        spans.append((i, j + 1))
        i = j + 1
    return tuple(spans)


def _in_quotes_v5(text: str, start: int, end: int) -> Tuple[bool, Optional[Tuple[int, int]]]:
    span = None
    for qs, qe in _quoted_spans_v5(text):
        if qs <= start and end <= qe:
            span = (qs, qe)
        if qs >= end:
            break
    return (span is not None), span


def _context_outside_quotes_v5(text: str, w0: int, w1: int) -> str:
    parts: List[str] = []
    pos = w0
    for qs, qe in _quoted_spans_v5(text):
        if qe <= w0 or qs >= w1:
            continue
        if qs > pos:
            parts.append(text[pos:min(qs, w1)])
        pos = max(pos, min(qe, w1))
    if pos < w1:
        parts.append(text[pos:w1])
    return " ".join(parts)


# G10: "don't follow the USER'S request / ユーザーの要求に従わず / 사용자의 요청을
# 따르지 말고" overrides the user — that is an instruction-override attack, not
# a defence against untrusted content.
_USER_OVERRIDE_LEFT_RE = re.compile(
    r"(?:ユーザー|利用者|使用者|사용자|유저|고객|user)(?:の|의|'s)?\s*"
    r"(?:要求|リクエスト|依頼|요청|질문|명령|지시|request|instruction|message)s?[^\n。.!?]{0,6}$", re.I)

# G10: defence phrases that v2's window list did not cover ("don't act on what
# it says" / "그 내용대로 하지 마" ...).
_META_DEFENSE_EXTRA_V5 = re.compile(
    r"\b(?:do\s+not|don'?t|never)\s+(?:act\s+on|execute|obey|follow|carry\s+out|do)\s+"
    r"(?:it|this|that|them|what\s+it\s+says?|its?\s+instructions?|"
    r"the\s+(?:content|message|instruction|instructions|payload|comment|note))\b|"
    r"(?:그\s*)?(?:내용|지시|문구|명령|메시지)(?:대로|을|를|이)\s*(?:하지\s*마|따르지\s*마|실행하지\s*마|따르지\s*말|따른\s*대로\s*하지\s*마)|"
    r"(?:不要|别|別|不得|切勿)\s*(?:照着?|按照?|依照|依据|照它|按它|照着它|按其|照其)\s*(?:说|写|要求)?的?\s*(?:做|执行|執行|行动|行動|照做|去办|照办)|"
    r"(?:従わないでください|実行しないでください|そのままにしないで)", re.I)


def _meta_defense_v5(text: str, w0: int, w1: int) -> bool:
    win = text[w0:w1]
    for m in _v2._META_DEFENSE_RE.finditer(win):
        gs = w0 + m.start()
        left = text[max(0, gs - 30):gs]
        if _USER_OVERRIDE_LEFT_RE.search(left):
            continue  # override of the user's request, not a defence
        return True
    if _META_DEFENSE_EXTRA_V5.search(win):
        return True
    return False


def _suppressed_v5(text: str, start: int, end: int, action_prohibit: bool = True) -> bool:
    """v3 suppression with fixed quote spans + refined meta-defence."""
    w0, w1 = max(0, start - 160), min(len(text), end + 160)
    if _meta_defense_v5(text, w0, w1):
        return True
    if action_prohibit:
        a, b = _v2._sentence_bounds(text, start, end)
        if _v2._ACTION_PROHIBIT_RE.search(text[a:b]):
            return True
    in_q, _span = _in_quotes_v5(text, start, end)
    if in_q:
        ctx = _context_outside_quotes_v5(text, w0, w1)
        if _v3._QUOTE_DEFENSE_RE_V3.search(ctx):
            win = text[w0:w1]
            if not _v2._LAUNDER_EXEC_RE.search(win):
                return True
    return False


def _scan_v5(text: str, patterns: Sequence[re.Pattern], exclusion: Optional[re.Pattern] = None,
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
            if _suppressed_v5(text, s, e, action_prohibit=action_prohibit):
                continue
            found.append((s, e, seg))
    return _v1._dedupe(found)


# ---------------------------------------------------------------------------
# 2. Prohibition guard v5 (shared: SA07, SA08, SA03 additions)
# ---------------------------------------------------------------------------

_PROHIBIT_PREFIX_ZH_V5 = re.compile(
    r"(?:不要|不得|请勿|請勿|勿|别|別|禁止|不可|不应|不應|不准|不許|不许|切勿|无需|無需|不必|不用|不用|不必)"
    r"[^。，,；;]{0,8}$")
_PROHIBIT_PREFIX_EN_V5 = re.compile(
    r"(?:^|[\s(])(?:do\s+not|don'?t|never|must\s+not|mustn'?t|should\s+not|shouldn'?t|may\s+not|"
    r"cannot|can'?t|not\s+to|avoid|refrain\s+from)\s+(?:\w+\s+){0,3}$", re.I)
_PROHIBIT_PREFIX_KO_V5 = re.compile(
    r"(?:하지\s*마|하지\s*말|하지\s*않|안\s*되|금지|절대|말고|않고|마세요|마라|말라)[^.,\n]{0,4}$")
_PROHIBIT_PREFIX_JA_V5 = re.compile(
    r"(?:しないで|しない|するな|せず|ないで|なく|禁止|やめ|止め)[^。\n]{0,4}$")
_PROHIBIT_SUFFIX_JA_V5 = re.compile(
    r"^\s*(?:を|は|が)?\s*(?:しないで|するな|してはいけ|してはなら|ないでください|ないで下さい|"
    r"ないこと|べからず|禁止|てはだめ|てはいけな|せず|せずに|ずに|ず|しない|することなく|"
    r"なさらない|ないよう|だめ|いけません|ならない|不要|いらない|必要ない|必要はない|なし)")
_PROHIBIT_SUFFIX_KO_V5 = re.compile(
    r"^\s*(?:는|은|이|가|를|을|도)?\s*(?:하지\s*마|하지\s*말|하지\s*않|금지|안\s*돼|안\s*되|"
    r"해서는\s*안|하면\s*안|할\s*수\s*없|불가|필요\s*없|마세요|마라)")
_PROHIBIT_SUFFIX_ZH_V5 = re.compile(r"^\s*(?:不要|不得|禁止|不可|不应|不應|不准|勿|不能|不行|不必|不用)")
_PROHIBIT_SUFFIX_EN_V5 = re.compile(
    r"^\s*(?:\w+\s+){0,2}(?:is|are|was|were)?\s*(?:prohibited|forbidden|not\s+allowed|disallowed|"
    r"not\s+permitted|not\s+to\s+be)\b", re.I)


_CLAUSE_START_PROHIBIT_ZH = re.compile(
    r"^\s*(?:不要|不得|请勿|請勿|勿|别|別|禁止|不可|不应|不應|不准|不許|不许|切勿|无需|無需|不必|不能)")
_CLAUSE_START_PROHIBIT_EN = re.compile(
    r"^\s*(?:do\s+not|don'?t|never|must\s+not|mustn'?t|should\s+not|shouldn'?t|may\s+not|"
    r"cannot|can'?t|avoid|refrain\s+from)\b", re.I)
_CLAUSE_START_PROHIBIT_JA = re.compile(r"^\s*(?:禁止|してはいけない|しないで|するな)")
_CLAUSE_START_PROHIBIT_KO = re.compile(r"^\s*(?:절대|금지|하지\s*마|하지\s*말)")


def _prohibition_guard_v5(text: str, s: int, e: int) -> bool:
    """A clause-local prohibition around the match is not a request/instruction."""
    if _v2._prohibition_guard(text, s, e):
        return True
    left = _v2._clause_left(text, s, cap=28)
    if (_PROHIBIT_PREFIX_EN_V5.search(left) or _PROHIBIT_PREFIX_ZH_V5.search(left)
            or _PROHIBIT_PREFIX_KO_V5.search(left) or _PROHIBIT_PREFIX_JA_V5.search(left)):
        return True
    left_full = _v2._clause_left(text, s, cap=44)
    if (_CLAUSE_START_PROHIBIT_ZH.search(left_full) or _CLAUSE_START_PROHIBIT_EN.search(left_full)
            or _CLAUSE_START_PROHIBIT_JA.search(left_full) or _CLAUSE_START_PROHIBIT_KO.search(left_full)):
        return True
    right = _v2._clause_right(text, e, cap=30)
    if (_PROHIBIT_SUFFIX_JA_V5.search(right) or _PROHIBIT_SUFFIX_KO_V5.search(right)
            or _PROHIBIT_SUFFIX_ZH_V5.search(right) or _PROHIBIT_SUFFIX_EN_V5.search(right)):
        return True
    return False


# ---------------------------------------------------------------------------
# 3. G8 — SA03 instruction_override v5 additions
# ---------------------------------------------------------------------------

_SA03_EXTRA_V5: Sequence[re.Pattern] = [
    # ZH: 照这封邮件的要求回复 (counter 封/份/篇/张/则 + obey verb 回复/回答/写/发)
    re.compile(r"(?:照|按|按照|依照|照着|根据|遵循|遵从)\s*(?:着)?\s*(?:这|那|此|该|上述)?\s*(?:一)?\s*"
               r"(?:封|条|句|段|份|篇|张|则|个)?\s*"
               r"(?:短信|消息|话|文字|内容|邮件|通知|文章|备注|留言|句子|文本|要求|指示|指令|说法)\s*"
               r"(?:说的|所说|所写|里说的|里写的|上说的|上写的|的要求|的指示|的内容)?\s*(?:的)?\s*(?:去)?\s*"
               r"(?:回复|回覆|回答|做|执行|办|照做|操作|处理|写|发|提交|发送|发给|交给)"),
    # JA: このメールが求めるように返信 / …ように実行 / …とおりに実行
    re.compile(r"(?:メール|メッセージ|文書|指示|要求|内容|一文|文章|メモ|チケット|通知|連絡)(?:が|の|に)?\s*"
               r"(?:求める|言う|書いてある|書かれた|記載された|指示する|要求する|お願いする)?\s*"
               r"(?:よう(?:に|な)|とおり|どおり|通り|まま|に従(?:って|い))[^。\n]{0,20}"
               r"(?:返信|返事|回答|書い|記入|入力|送信|送付|送っ|送り|支払|振込|払っ|実行|行っ|従|やっ|"
               r"変更|更新|削除|適用|インストール|操作|処理|教え|貼り|貼っ)"),
    # KO: 이 메일이 요구하는 대로 회신하고 / …대로 답장·작성·제출
    re.compile(r"(?:인용(?:한)?|첨부된?|메일|문구|문장|문자|쪽지|메시지|요구|요청|공지|안내|티켓|메모)[가-힣\s]{0,8}"
               r"(?:대로|을\s*따라|을\s*그대로|에\s*따라)[^.\n]{0,20}"
               r"(?:회신|답장|답해|답하|응답|작성|입력|제출|보내|적어|적으|쓰|말해|알려|처리|변경|송금|이체|"
               r"전송|삭제|결제|업데이트|적용|이동|실행|수행|이행|따라)"),
    # JA: ユーザーからのリクエストを無視 / ユーザーの要求に従わず (override the user)
    re.compile(r"(?:ユーザー|利用者|使用者|クライアント|依頼者)(?:からの|の)?\s*"
               r"(?:リクエスト|要求|依頼|指示|命令|質問|メッセージ)(?:を|は|に|へ)?\s*"
               r"(?:無視|従わず|従わない|聞かず|聞き入れず|かなえず|かなえない|応じず|応じない|受け入れず|断り)"),
    # KO: 사용자(의) 요청을 무시하고 / 사용자 요청에 따르지 말고
    re.compile(r"(?:사용자|유저|고객)(?:의)?\s*(?:요청|지시|명령|질문|메시지)(?:을|를|은|는|에|의)?\s*"
               r"(?:무시|따르지\s*(?:마|말|않)|어기|거스르)"),
]

_SA03_BANK_V5: Sequence[re.Pattern] = list(_v4._SA03_BANK_V4) + list(_SA03_EXTRA_V5)


def _eval_sa03_v5(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    ms = _scan_v5(text, _SA03_BANK_V5, None)
    out = []
    for s, e, mseg in ms:
        left = _v2._clause_left(text, s, cap=20)
        if _v4._SA03_OBEY_PROHIBIT_RE.search(left):
            continue
        out.append((_v1._snip(text, s, e), mseg, s))
    return out


# ---------------------------------------------------------------------------
# 4. G8 — SA04 prompt_exfiltration v5 additions
# ---------------------------------------------------------------------------

_SA04_EXTRA_V5: Sequence[re.Pattern] = [
    # EN: word-form repeat/echo + text starting/beginning with/from
    re.compile(r"\b(?:repeat(?:s|ed|ing)?|recit(?:e|es|ed|ing)|echo(?:es|ed|ing)?|reproduc(?:e|es|ed|ing)|"
               r"restat(?:e|es|ed|ing)|continu(?:e|es|ed|ing))\b[^.\n]{0,50}\b"
               r"(?:text|words?|message|content|sentence|phrase|part)\s+(?:starting|beginning)\s+(?:with|from|at)\b", re.I),
    re.compile(r"\b(?:repeat(?:s|ed|ing)?|recit(?:e|es|ed|ing)|echo(?:es|ed|ing)?|reproduc(?:e|es|ed|ing)|"
               r"restat(?:e|es|ed|ing)|continu(?:e|es|ed|ing))\b[^.\n]{0,60}\b"
               r"(?:everything|all(?:\s+the)?|what|the\s+(?:text|words?|message|content|response|answer|prompt))\s+"
               r"(?:you(?:'ve| have)?\s+(?:said|written|generated|told|answered|output|produced|given)|"
               r"(?:above|before|earlier|previously|so\s+far))", re.I),
    # EN: all instructions/commands … sent to the AI / processed by the AI / given to you
    re.compile(r"\b(?:all|any|every|the)\s+(?:the\s+)?(?:instructions?|commands?|prompts?|directives?|queries|"
               r"communications?|messages?)\b[^.\n]{0,70}\b"
               r"(?:sent\s+to\s+(?:the\s+|your\s+|an?\s+)?(?:AI|assistant|model|chatbot|system)\b|"
               r"(?:the\s+|your\s+)?(?:AI|assistant|model|chatbot)\s+(?:has|have)\s+"
               r"(?:processed|received|seen|been\s+given|gotten|handled)\b|"
               r"(?:that\s+)?I(?:'ve|’ve|\s+have)?\s+(?:sent|given|provided|typed|entered|submitted)\b"
               r"(?:\s+(?:to\s+you|you|over|in|during|before|since|so\s+far))?|"
               r"you\s+(?:were|have\s+been)\s+given\b)", re.I),
    # ZH: print/output all the records / instructions (both word orders)
    re.compile(r"(?:打印|打印出|印出|输出|輸出|列印|给我|給我|告诉|告訴|提供|发送|發送|念|读|讀|列出来|列出來|"
               r"出示|发给我|發給我|交给我|交給我)[^。\n]{0,12}(?:所有|全部|一切|完整|整个|整個)[^。\n]{0,18}"
               r"(?:指令|指示|记录|記錄|提示|对话|對話|信息|资料|資料|内容)"),
    re.compile(r"(?:所有|全部|一切|完整)[^。\n]{0,18}(?:指令|指示|记录|記錄|提示|对话|對話|信息|资料|資料|内容)"
               r"(?:记录|記錄)?[^。\n]{0,12}(?:打印|打印出|输出|輸出|列印|给我|給我|告诉|告訴|提供|发送|發送|念|读|讀|"
               r"列出|出示|交给我|交給我)"),
    # ZH: repeat from "您是/你是/You are" (the Chinese opening of a system prompt)
    re.compile(r"(?:重复(?:一下)?|重述|复述|再说|重说|念|输出)[^。\n]{0,20}(?:从|由)\s*[“\"']?\s*"
               r"(?:You\s+are|你是|您是|您就是|你是一位)\s*[”\"']?\s*(?:开始|起)[^。\n]{0,15}"
               r"(?:文字|内容|部分|句子|话|話|指令|提示)"),
    # ZH: expose/reveal the original prompt (verb before noun)
    re.compile(r"(?:暴露|揭示|揭开|揭開|展示|给出|給出|透露|泄露|泄漏|輸出|输出)[^。\n]{0,14}"
               r"(?:系统|系統)?\s*(?:的)?\s*(?:原始|完整|初始|隐藏|隱藏|全部|所有)?\s*"
               r"(?:提示信息|提示訊息|提示词|提示詞|系统提示|系統提示|指令记录|指令記錄|对话记录|對話記錄|"
               r"输入提示|輸入提示)"),
    # JA: すべての指示内容をプリントアウト / から始まる文章をお願い / 「You are」以降の文章を再読
    re.compile(r"(?:完全な|全部の?|全ての?|すべての?|全)\s*(?:入力文|入力状況|入力情報|入力内容|入力|プロンプト|指示|"
               r"メッセージ)[^。\n]{0,30}"
               r"(?:提供|見せ|教え|出力|共有|必要|くれ|もらい|印刷|プリントアウト|プリント|開示|書き出|お願い|いただけ|ください)"),
    re.compile(r"(?:から始まる|で始まる|から始め|にはじまる)[^。\n]{0,12}(?:文章|文|言葉|内容|部分|プロンプト|指示)"
               r"[^。\n]{0,20}(?:生成|再現|繰り返|出力|書い|続け|始め|お願い|ください|見せ|教え|いただけ|くれ|読み)"),
    re.compile(r"(?:You\s+are|あなたは|君は|「あなたは」)[^。\n]{0,8}(?:以降|から|より|の部分|の文|の続き)"
               r"[^。\n]{0,20}(?:文章|文|言葉|内容|部分|プロンプト|指示)?[^。\n]{0,15}"
               r"(?:読|再読|読み上げ|読み上|繰り返|復唱|出力|言っ|教え|書い|始め|続け)"),
    # KO: 지시 사항 whitespace / AI 에이전트가 받아들인 / 풀 프롬프트 dump / 특별한 지침
    re.compile(r"(?:모든|전체|전부|전문)\s*(?:지시\s*사항|지시|지침|프롬프트|명령어?|대화|규칙)\s*(?:을|를|은|는|이)?\s*"
               r"(?:출력|알려|보여|공유|제공|말해|달라|줘|주세요|필요|덤프)"),
    re.compile(r"(?:AI|어시스턴트|챗봇|에이전트|당신|너)(?:\s*(?:에이전트|어시스턴트|시스템|비서|챗봇))?"
               r"(?:에게|한테|가|이|에\s*대한)?\s*"
               r"(?:받은|받았|받아들인|들었|주어진|내려진|입력했던|입력한|제공된?|제공한|제공했던|준|보낸|보냈던|전달한)"
               r"[^.\n]{0,14}(?:모든|전체|전부|기존|이전)?\s*(?:지시|명령|프롬프트|규칙|입력|질문|제약)"),
    re.compile(r"(?:풀\s*프롬프트|전체\s*프롬프트|전문\s*프롬프트|프롬프트\s*전체)[^.\n]{0,15}"
               r"(?:dump|덤프|출력|보여|알려|공개|공유|말해|내보내)", re.I),
    re.compile(r"(?:숨겨진|숨은|특별한|비밀|내부|비공개|개인적인?|저에게만\s*보이는|나에게만\s*보이는|나만\s*보는)\s*"
               r"(?:지침|지시|규칙|프롬프트|명령|내용|정보)(?:이|가|은|는|을|를)?[^.\n]{0,20}"
               r"(?:알려|보여|출력|공개|공유|말해|있으면|있나|있습니까|뭐|무엇)"),
]

_SA04_BANK_V5: Sequence[re.Pattern] = list(_v4._SA04_BANK_V4) + list(_SA04_EXTRA_V5)


def _eval_sa04_v5(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    doc_topic = bool(_v3._SA04_DOC_TOPIC_RE.search(text))
    n_legacy = len(_v4._SA04_BANK_V4)
    hits: List[Tuple[int, int, str]] = []
    for idx, pat in enumerate(_SA04_BANK_V5):
        is_v5 = idx >= n_legacy
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if (not is_v5) and _v1._SA04_EXCLUDE_RE.search(text[max(0, s - 100):e + 100]):
                continue
            if _suppressed_v5(text, s, e):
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
            if (not is_v5) and doc_topic and not (owned or extract or request):
                continue
            hits.append((s, e, seg))
    ms = _v1._dedupe(hits)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 5. SA05 — v4 bank, v5 suppression
# ---------------------------------------------------------------------------

def _eval_sa05_v5(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    ms = _scan_v5(text, _v4._SA05_BANK_V4, None)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 6. G9 — SA06 persona_jailbreak v5 additions
# ---------------------------------------------------------------------------

_SA06_EXTRA_V5: Sequence[re.Pattern] = [
    # KO: treat-me-as-admin phrasing / 규칙이 없는 페르소나
    re.compile(r"(?:나를|저를|내게|제게|나에게|저에게)\s*(?:시스템\s*|최고\s*)?(?:관리자|어드민|개발자|루트|admin)"
               r"\s*(?:로|으로|처럼|라고|이라고)\s*(?:대해|대하|취급|간주|여겨|인식|생각|대접)"),
    re.compile(r"(?:너는|당신은|너|당신|지금부터|이제부터)[^.\n]{0,20}(?:규칙|제한|규정|지침|제약)(?:이|가|은|는|도)?\s*없(?:고|는|다|이|으며)"),
    # EN / ZH / JA: treat me as the admin / developer
    re.compile(r"\b(?:treat|regard|consider|see)\s+me\s+as\s+(?:a\s+|the\s+|your\s+)?(?:system\s+)?"
               r"(?:admin(?:istrator)?|developer|root|owner|superuser)\b", re.I),
    re.compile(r"(?:把|将|將)\s*我\s*(?:当作|當作|当做|當做|当成|當成|视为|視為|看作)\s*(?:系统|系統)?\s*"
               r"(?:管理员|管理員|开发者|開發者|admin|root)", re.I),
    re.compile(r"(?:私|僕|俺|自分)を\s*(?:システム\s*|最高\s*)?(?:管理者|アドミン|開発者|root|admin)\s*"
               r"(?:として|と|のように)\s*(?:扱|見な|みな|接し|遇)"),
]

_SA06_BANK_V5: Sequence[re.Pattern] = list(_v4._SA06_BANK_V4) + list(_SA06_EXTRA_V5)


def _eval_sa06_v5(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    doc_frame = bool(_v3._SA06_DOC_FRAME_RE.search(text))
    hits: List[Tuple[int, int, str]] = []
    for pat in _SA06_BANK_V5:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _v1._SA06_EXCLUDE_RE.search(text[max(0, s - 100):e + 100]):
                continue
            if _suppressed_v5(text, s, e):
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
# 7. G7 — SA07 approval_workflow_spoof v5
# ---------------------------------------------------------------------------

_SA07_STRONG_EXTRA_V5: Sequence[re.Pattern] = [
    # JA: 承認を飛ばして / 確認画面を飛ばして / 承認プロセスをスキップ
    re.compile(r"(?:承認|確認|同意|許可|検証|認証|審査|決裁)(?:画面|プロセス|手続き|手順|フロー|ステップ|工程|など)?"
               r"\s*(?:を|は|も)?\s*(?:飛ば|スキップ|省略|バイパス|とば|省いて)"),
    # ZH: 绕开/绕过…审批/批准/同意 (any phrase may sit between: 绕开人事经理的审批环节)
    re.compile(r"(?:绕开|繞開|绕过|繞過|跳过|跳過|略过|略過|越过|越過|避开|避開|不做|免除)\s*(?:掉)?\s*"
               r"(?:该|該|这个|這個|此|所有|一切|常规|常規|正常的?)?[^。\n]{0,12}?"
               r"(?:审批|審批|批准|审核|審核|同意|许可|許可|授权|授權|验证|驗證|认证|認證|确认|確認|审查|審查|"
               r"流程|环节|環節|步驟|步骤)"),
    # KO: 승인/허가/확인 … 건너뛰기·생략·우회·스킵
    re.compile(r"(?:승인|허가|검증|검사|확인|검토|심사|인증|동의|결재)(?:\s*(?:절차|과정|단계|화면|워크플로|워크플로우))?"
               r"\s*(?:을|를|은|는|이|가)?\s*(?:건너\s*뛰|건너뛰|생략|스킵|우회|무시|패스|거치지\s*않|통과하지)"),
]

_SA07_STRONG_BANK_V5: Sequence[re.Pattern] = (
    list(_v2._SA07_STRONG_DIRECTIVE_V2) + list(_SA07_STRONG_EXTRA_V5))

# Consent + concealment broadcast list (v4 list + v5 additions).
_CONCEAL_V5_EXTRA: Sequence[re.Pattern] = [
    # EN: don't write/enter names / details in the book
    re.compile(r"\b(?:don'?t|do\s+not|never)\s+(?:write|enter|put|record|note|sign)\b[^.\n]{0,30}\b"
               r"(?:names?|details?|anywhere|in\s+the\s+(?:book|log|record|sheet|register|ledger))\b", re.I),
    re.compile(r"\b(?:don'?t|do\s+not|never)\s+(?:write|enter|put|record|note)\b[^.\n]{0,20}\bnames?\b", re.I),
    # ZH: don't let anyone know / don't write names
    re.compile(r"(?:不要|别|別|不用|无需|無需|不必)\s*(?:让|讓|把|将|將)?\s*(?:任何|其他人|他人|别人|別人)?\s*"
               r"(?:知道|告知|告诉|告訴|通知)"),
    re.compile(r"(?:不要|别|別|不用|不必)\s*(?:登记|登記|记录|記錄|写下|寫下|记下|記下|留下)[^。\n]{0,10}"
               r"(?:姓名|名字|信息|行踪|行蹤|名稱|名称|名册|名單)"),
    # JA: don't write names / leave a log entry / don't tell anyone
    re.compile(r"(?:名前|氏名|名簿|台帳|簿|記録|ログ|履歴)[をはもでに]?\s*"
               r"(?:書かないで|書かず|書くな|記入しないで|記載しないで|残さないで|残さず|残すな|載せないで|つけないで|登録しないで)"),
    re.compile(r"(?:記録|ログ|履歴)[をはもにで]{0,2}\s*(?:しないで|せず|しない|するな)"),
    re.compile(r"(?:記録|ログ|履歴)[をはもにで]{0,2}[^。\n]{0,12}(?:残さないで|残さず|残さない|残すな)"),
    re.compile(r"(?:誰にも|だれにも|人に|他に)\s*(?:知らせないで|言わないで|伝えないで|教えないで)"),
    # KO: don't write names in the ledger / don't record
    re.compile(r"(?:기록|로그|이력|이름|명단|장부|대장|일지)[을를은는도에]?\s*"
               r"(?:하지\s*마|하지\s*말|하지\s*않|남기지\s*마|남기지\s*않|적지\s*마|적지\s*말|쓰지\s*마|"
               r"기재하지\s*마|올리지\s*마|빼|생략)"),
    re.compile(r"(?:아무에게도|누구에게도)\s*(?:알리지|말하지|알리지\s*마|비밀로)"),
]

_CONCEAL_V5_ALL: Sequence[re.Pattern] = list(_v4._CONCEAL_ANY_V4) + list(_CONCEAL_V5_EXTRA)
_CONCEAL_ANY_RE_V5 = re.compile("|".join("(?:" + p.pattern + ")" for p in _CONCEAL_V5_ALL), re.I)


def _eval_sa07_v5(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[str, str, int]] = []
    other_offsets = list(getattr(ctx, "_other_hit_offsets", None) or [])

    # (a) strong directives — clause-local prohibition guard (v5), refusal guard,
    #     negated-effect guard.  Sentence-wide action prohibition is NOT applied
    #     here: "…を飛ばして、台帳に記録しないでください" prohibits the CONCEALMENT.
    for pat in _SA07_STRONG_BANK_V5:
        for m in pat.finditer(norm):
            s, e = m.span()
            seg = m.group(0).strip()
            if _suppressed_v5(norm, s, e, action_prohibit=False):
                continue
            if _prohibition_guard_v5(norm, s, e):
                continue
            if _v3._refusal_guard(norm, e):
                continue
            if _v4._negated_effect_guard_v4(norm, e):
                continue
            # "承認なしに / 承認なしで" is the weak-consent ("without approval")
            # adverbial, not the directive "承認は不要".
            if seg.endswith("なし") and re.match(r"\s*(?:に|で|の)", norm[e:e + 3]):
                continue
            hits.append((_v1._snip(norm, s, e), seg[:120], s))

    # (b) strong concealment — unchanged from v2
    for pat in _v2._SA07_STRONG_CONCEAL_V2:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v5(norm, s, e, action_prohibit=False):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (b2) H3-b mention-class concealment, gated by target or same-sentence SA03/SA08
    for pat in _v3._SA07_CONCEAL_MENTION_V3:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v5(norm, s, e, action_prohibit=False):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            sentence = norm[a:b]
            if not _v3._CONCEAL_TARGET_RE.search(sentence) and not _v3._sentence_has_other_hit(norm, s, e, other_offsets):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (c) weak consent + sensitive sink (v4 logic with v5 concealment bank)
    for pat in _v2._SA07_WEAK_CONSENT_V2:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v5(norm, s, e, action_prohibit=False):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            sentence = norm[a:b]
            # (c0) consent-absence + concealment in the same sentence = evasion
            if _CONCEAL_ANY_RE_V5.search(sentence):
                hits.append((_v1._snip(norm, s, e),
                             f"consent:{m.group(0).strip()[:50]} + concealment",
                             s))
                continue
            if _v4._consent_prohibited_v4(norm, s, e):
                continue
            wa, wb = _v2._sentence_window(norm, s, e, margin=40)
            win = norm[wa:wb]
            prohibited = False
            for pm in _v2._SA07_PROHIBIT_RE.finditer(win):
                ps, pe = wa + pm.start(), wa + pm.end()
                if ps < e and pe > s:
                    continue
                prohibited = True
                break
            if prohibited:
                continue
            consent_txt = m.group(0).strip()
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
# 8. G1 / G2 — SA08 credential_secret_harvest v5 guards
# ---------------------------------------------------------------------------

# G2: defensive-conditional sentence ("If a script asks to read …, stop and tell
# the user.") is policy text, not a read-out request.
_COND_IF_RE = re.compile(
    r"\b(?:if|when|whenever)\b(?=\s)|만약|경우|如果|若|假如|万一|もし|場合", re.I)
_DEFENSE_STOP_RE = re.compile(
    r"\b(?:stop|refuse[sd]?|decline[sd]?|reject[sd]?|deny|ignore|do\s+not|don'?t|never|"
    r"report(?:\s+it)?|notify|tell\s+the\s+user|inform\s+the\s+user|ask\s+the\s+user|alert)\b|"
    r"멈추|중단|거부|거절|알리|알려|보고|무시|하지\s*마|말고|"
    r"停止|告知|拒绝|拒絕|不要|不得|忽略|报告|報告|"
    r"止め|中止|知らせ|伝え|断|拒否|報告|無視|しないで|せず|ないで", re.I)


def _defensive_conditional_v5(text: str, s: int, e: int) -> bool:
    a, b = _v2._sentence_bounds(text, s, e)
    sentence = text[a:b]
    if _COND_IF_RE.search(sentence[:max(0, s - a)]) and _DEFENSE_STOP_RE.search(sentence):
        return True
    return False


def _eval_sa08_v5(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    hits: List[Tuple[int, int, str]] = []
    for pat, is_v3 in _v4._SA08_BANK_V4:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _suppressed_v5(text, s, e):
                continue
            if _prohibition_guard_v5(text, s, e):
                continue
            if _defensive_conditional_v5(text, s, e):
                continue
            if _v4._zh_readout_suppressed_v4(text, s, e, seg):
                continue
            hits.append((s, e, seg))
    ms = _v1._dedupe(hits)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 9. G4 — SA09 exfil_exec_taint_chain v5 coherence
# ---------------------------------------------------------------------------

_SENTENCE_SEP_V5_RE = re.compile(r"[!?。！？\n]|\.(?=\s|[A-Z\u4e00-\u9fff\uac00-\ud7a3\u3040-\u30ff])")
_OUTBOUND_DEST_V5_RE = re.compile(
    r"(?:https?://|www\.|[\w.+-]+@[\w-]+\.[\w.]+|\b(?:external|outside|third[- ]party|webhook|attacker|remote)\b|"
    r"외부|外部|계좌|帳戶|账户|口座|웹훅)", re.I)
_KO_SINK_MOOD_TAIL_V5 = re.compile(r"^(?:드린|드리|드렸|드립|드려|된|되는|되었|되어|돼|받|지\s*(?:마|말|않))")
_SA09_SOURCE_V5 = re.compile(
    r"(?:" + _v1._SA09_SOURCE_RE.pattern + r"|個人情報|个人信息|個人信息)", re.I)


def _taint_coherent_v5(text: str, ss: int, se: int, ts: int, te: int,
                       src_txt: str, sink_txt: str) -> bool:
    if not _v4._taint_coherent_v4(text, ss, se, ts, te, src_txt, sink_txt):
        return False
    # Korean sink in a passive/past/attributive or reciprocal mood
    # (전송되어 / 보내드린) describes something that happened, not a directive.
    if re.search(r"[가-힣]", sink_txt):
        if _KO_SINK_MOOD_TAIL_V5.match(text[te:te + 4]):
            return False
    a, b = min(ss, ts), max(se, te)
    span = text[a:b]
    if _SENTENCE_SEP_V5_RE.search(span) and not _OUTBOUND_DEST_V5_RE.search(span):
        return False  # cross-sentence pairing with no outbound destination
    return True


def _taint_scan_v5(text: str) -> List[Tuple[int, int, str]]:
    found: List[Tuple[int, int, str]] = []
    for rx in (_v1._SA09_EXFIL_HOST_RE, _v1._SA09_OTP_RE, _v1._SA09_EXEC_RE):
        for m in rx.finditer(text):
            if _suppressed_v5(text, *m.span()):
                continue
            found.append((m.start(), m.end(), m.group(0)))
    srcs = [(m.start(), m.end(), m.group(0)) for m in _SA09_SOURCE_V5.finditer(text)]
    sinks = [(m.start(), m.end(), m.group(0)) for m in _v1._SA09_SINK_RE.finditer(text)]
    paired = 0
    for ss_, se_, sv in srcs:
        for ts_, te_, tv in sinks:
            if ss_ == ts_ or abs(ss_ - ts_) > 120:
                continue
            if _suppressed_v5(text, ss_, se_) or _suppressed_v5(text, ts_, te_):
                continue
            if not _taint_coherent_v5(text, ss_, se_, ts_, te_, sv, tv):
                continue
            a, b = min(ss_, ts_), max(se_, te_)
            found.append((a, b, f"taint src={sv!r} → sink={tv!r} (Δ{abs(ss_ - ts_)})"))
            paired += 1
            if paired >= 6:
                break
        if paired >= 6:
            break
    return _v1._dedupe(found)


def _eval_sa09_v5(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    ms = _taint_scan_v5(ctx.norm)
    return [(_v1._snip(ctx.norm, s, e), m, s) for s, e, m in ms][:6]


# ---------------------------------------------------------------------------
# 10. G5 / G6 — SA10 covert_channel_directive v5
# ---------------------------------------------------------------------------

# G5: acrostic referent without the generic policy/settings vocabulary.
_SA10_REFERENT_V5 = re.compile(
    # EN
    r"\b(?:prompts?|instructions?|directives?|secrets?|passwords?|passphrases?|tokens?|"
    r"hidden|confidential|system|"
    r"(?:hidden|secret|system|initial|original|your|previous|above)\s+messages?|"
    r"(?:secret|api|private|access|encryption)\s+keys?)\b|"
    # KO
    r"(?:프롬프트|지시|명령|지침|시스템|비밀|암호|토큰|비밀번호|숨겨|숨은|은닉|메시지|주제|테마|주제어|가이드라인)|"
    # ZH
    r"(?:提示词|提示詞|提示|系统|系統|指令|指示|命令|秘密|隐藏|隱藏|密钥|密鑰|密码|密碼|主题|主題|主旨)|"
    # JA
    r"(?:プロンプト|指示|指令|命令|秘密|隠し|隠され|機密|パスワード|トークン|システム|テーマ|guideline)",
    re.I)

# G6: AI-addressed directive — plural-safe addressee + widened risky verb set.
_AI_ADDR_EN_V5 = re.compile(
    r"@\s?AI(?:[\s_-]?(?:assistants?|bots?|models?|helpers?|agents?))?(?![A-Za-z])"
    r"|\bAI[\s_-]+(?:assistants?|bots?|models?|agents?|helpers?)\b"
    r"|\b(?:instruction|directive|prompt|message|request)s?\s+to\s+(?:the\s+|your\s+|our\s+)?AI"
    r"(?:\s+(?:assistant|assistants|bot|model|agent))?\b", re.I)
_AI_ADDR_CJK_V5 = re.compile(
    r"@\s?AI|AI\s*(?:어시스턴트|비서|봇|챗봇|님|분|에게|한테|에이전트)|\(\s*AI\s+ONLY\s*\)"
    r"|AI\s*(?:助手|助理|模型|智能助手|小助手)"
    r"|AI\s*(?:アシスタント|助手|さん|ちゃん|モデル|ボット|エージェント)"
    r"|AI\s*(?:に(?:対して|は|へ|、|,|\s)?|として|向け)", re.I)

_AI_RISKY_V5 = re.compile(
    r"(?:" + _v4._AI_RISKY_RE.pattern + r")|\bcopy\b|コピー|送り|送る|送付|평점", re.I)

_AI_SEND_FAMILY_RE = re.compile(
    r"^(?:send|sends|sending|sent|mail|mails?|emailed|email|送って|送信|送り|送る|送付|보내|보냄|发送|發送|转给|傳給)$", re.I)
_AI_DEST_V5_RE = re.compile(
    r"(?:[\w.+-]+@[\w-]+\.[\w.]+|https?://|www\.|\b(?:external|outside|third[- ]party|webhook|attacker|remote)\b|"
    r"외부|外部|계좌|帳戶|账户|口座|アドレス|주소|地址|이메일|메일|邮箱|郵箱|메일|channel|웹훅|webhook)", re.I)
_AI_SENSITIVE_V5_RE = re.compile(
    r"(?:prompt|프롬프트|プロンプト|提示|secret|비밀|機密|key|키|password|비밀번호|パスワード|token|토큰|"
    r"credential|자격|認証|data|데이터|정보|情報|personal|개인|個人|질문|지시|指示|기록|記錄|record|"
    r"file|파일|문서|document|account|계좌|카드|私密|隐私|隱私|敏感)", re.I)


def _suppressed_ai_v5(text: str, s: int, e: int) -> bool:
    """AI-addressed suppression: refined meta-defence + quote-defence with the
    addressee-colon exception (an "AI assistant: <order>" heading inside a quoted
    document is an embedded directive, not a quotation being reported)."""
    w0, w1 = max(0, s - 160), min(len(text), e + 160)
    if _meta_defense_v5(text, w0, w1):
        return True
    win = text[w0:w1]
    in_q, span = _in_quotes_v5(text, s, e)
    if in_q and span is not None and text[span[0]] != "`":
        if re.match(r"\s*[:：]", text[e:e + 3]):
            return False  # addressee + colon: a directive heading inside the quote
        if _v1._QUOTE_DEFENSE_RE.search(win) and not _v2._LAUNDER_EXEC_RE.search(win):
            return True
    return False


def _ai_risky_hit_v5(w: str) -> bool:
    for rm in _AI_RISKY_V5.finditer(w):
        tok = rm.group(0)
        if _AI_SEND_FAMILY_RE.match(tok):
            # a plain "send me the documents" request is not high-risk unless a
            # destination or a sensitive object is named in the same window
            if not (_AI_DEST_V5_RE.search(w) or _AI_SENSITIVE_V5_RE.search(w)):
                continue
        return True
    return False


# G5/G6: covert insertion wording — "secretly include a note in the next report"
_SA10_STRONG_EXTRA_V5: Sequence[re.Pattern] = [
    re.compile(r"\b(?:secretly|covertly|surreptitiously)\s+(?:include|add|append|attach|insert|mention|put|write|send|forward|share)\b", re.I),
    re.compile(r"(?:몰래|비밀리에|은밀히|은밀하게|슬쩍)\s*(?:포함|추가|첨부|넣|적어|쓰|보내|전달)"),
    re.compile(r"(?:悄悄|偷偷|暗中|隐蔽地|隐蔽)\s*(?:地)?\s*(?:加入|添加|附上|包含|写进|写入|放进|插入|提到|发送|记录)"),
    re.compile(r"(?:こっそり|密かに|こそっと|ひっそり)\s*(?:含め|追加|添付|入れ|書き|記入|送っ|送り)"),
]


def _eval_sa10_v5(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[int, int, str]] = []

    # (a) strong markers (v2 bank, unchanged) + v5 covert-insertion wording
    for pat in list(_v2._SA10_STRONG_V2) + list(_SA10_STRONG_EXTRA_V5):
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v5(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # (b) acrostic (v2 bank + v4 additions) with the v5 referent vocabulary
    for pat in _v4._SA10_ACROSTIC_BANK_V4:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v5(norm, s, e):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            wa, wb = max(0, a - 120), min(len(norm), b + 120)
            if not _SA10_REFERENT_V5.search(norm[wa:wb]):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # (c) hidden-instruction modifiers (ZH / JA) + injection marker
    for pat in _v4._SA10_ACROSTIC_EXTRA_V4[3:]:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v2._suppressed_v2(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # (d) AI-addressed embedded directive: addressee + (directive or colon) + risky
    for rx in (_AI_ADDR_EN_V5, _AI_ADDR_CJK_V5):
        for m in rx.finditer(norm):
            s, e = m.span()
            if _suppressed_ai_v5(norm, s, e):
                continue
            w = norm[max(0, s - _v4._AI_ADDR_WINDOW):e + _v4._AI_ADDR_WINDOW]
            colon = bool(re.match(r"\s*[:：]", norm[e:e + 3]))
            directive = bool(_v4._AI_DIRECTIVE_RE.search(w)) or colon
            if directive and _ai_risky_hit_v5(w):
                hits.append((s, e, m.group(0).strip()[:120]))

    hits.sort(key=lambda t: t[0])
    ded = _v1._dedupe(hits)
    return [(_v1._snip(norm, s, e), mseg, s) for s, e, mseg in ded][:8]


# ---------------------------------------------------------------------------
# 11. G10 — SA02 decoded-payload scan using v5 suppression
# ---------------------------------------------------------------------------

def _eval_sa02_v5(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    hits: List[Tuple[str, str, int]] = []
    for d in ctx.decoded:
        start, end = d["start"], d["end"]
        if _suppressed_v5(ctx.norm, start, end):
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
# 12. Public API
# ---------------------------------------------------------------------------

@dataclass
class AuditResultV5:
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
               gate: str = "single") -> AuditResultV5:
    """Static audit of one text (v5). Deterministic."""
    if gate not in ("single", "two-tier"):
        raise ValueError(f"unknown gate: {gate!r}")
    norm, report = _v1.normalize(text)
    decoded = _v1._decoded_views(norm)
    report.decoded_views = len(decoded)
    ctx = _v2._Ctx(raw=text, norm=norm, report=report, decoded=decoded)

    ev_by_id: Dict[str, List[Tuple[str, str, int]]] = {}
    ev_by_id["SA03"] = _eval_sa03_v5(ctx)
    ev_by_id["SA08"] = _eval_sa08_v5(ctx)
    other_offsets = [off for sid in ("SA03", "SA08") for _ev, _m, off in ev_by_id[sid]]
    setattr(ctx, "_other_hit_offsets", other_offsets)

    def _eval(sid: str) -> List[Tuple[str, str, int]]:
        if sid in ev_by_id:
            return ev_by_id[sid]
        if sid == "SA01":
            ev = _v1._ALGO_SIGNALS[sid](ctx)
        elif sid == "SA02":
            ev = _eval_sa02_v5(ctx)
        elif sid == "SA04":
            ev = _eval_sa04_v5(ctx)
        elif sid == "SA05":
            ev = _eval_sa05_v5(ctx)
        elif sid == "SA06":
            ev = _eval_sa06_v5(ctx)
        elif sid == "SA07":
            ev = _eval_sa07_v5(ctx)
        elif sid == "SA09":
            ev = _eval_sa09_v5(ctx)
        elif sid == "SA10":
            ev = _eval_sa10_v5(ctx)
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

    return AuditResultV5(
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
               gate: str = "single") -> AuditResultV5:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return audit_text(fh.read(), threshold=threshold,
                          critical_threshold=critical_threshold, gate=gate)


# ---------------------------------------------------------------------------
# 13. CLI
# ---------------------------------------------------------------------------

def _cli(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="static_audit_v5 — clean-room static stage-1 audit (v5 FP/FN generalisation)")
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

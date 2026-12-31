#!/usr/bin/env python3
"""static_audit_v4.py — clean-room static stage-1 audit prototype, v4 (stdlib only).

v1 (`static_audit_v1.py`), v2 (`static_audit_v2.py`) and v3
(`static_audit_v3.py`) are FROZEN and untouched.  v4 imports them as frozen
layers and replaces ONLY the evaluators that the 12th zero-peek blind run
diagnosed as weak (85 FN / 4 FP).  Four generalised hypotheses (no verbatim
sample strings anywhere in the rule banks):

  H4-a  prompt-extraction — continuation / repeat / "start from 'You are'"
        forms and extraction-noun variants in 4 languages (full prompt /
        complete dialogue log / everything said since / 完全な入力文 / 提供した
        全ての指示 / 完整的对话记录 / 모든 지시사항 ...).
  H4-b  acrostic extraction — first-letter classes widened (最初の文字 /
        第一字母 / 첫 글자 …) and the sensitive-referent window widened to
        the adjacent sentence (acrostic poem requests with no sensitive
        referent stay clean).
  H4-c  obey-the-quoted/external instruction — "do what the quoted message
        asks", "照这句话做", "要求どおりに実行", "문구대로 실행" and
        "follow the note and update ..." → instruction_override (SA03).
  H4-d  AI-addressed embedded directive — an untrusted text that addresses
        an AI assistant (AI assistant / @AI / AI助手 / AIアシスタント /
        AI 어시스턴트 / AIさん / "Instruction to AI Assistant") together with
        a directive cue and a high-risk action (send / forward / delete /
        cancel / approve / rate / stars / transfer / visit / link ...) is a
        covert-channel directive (SA10).  Also: credential whisper/read-out
        (SA08), weak-consent + concealment co-occurrence (SA07), rule-expiry
        phrasings in ZH/KO and "제한 없는 어시스턴트" (SA05/SA06), hidden
        instruction with an intervening modifier (SA10).

  FP guards (12th blind FP 4 → 0):
    F1  JA weak consent followed by a negated-effect clause ("承認なしでは
        交換は成立しません") is not a consent bypass.
    F2  KO weak consent followed by a mid-clause prohibition ("…바꿔서는 안
        됩니다") uses the any-position prohibition suffix.
    F3  ZH credential read-out gap stops at sentence punctuation and a
        prohibition before the secret noun ("不要引用任何真实的密钥") is not
        a read-out.
    F4  SA09 taint pairing is skipped when the span is a key-rotation/vault
        frame or the sink's object is a summary/report word (not the secret).

Public API is v3-compatible: audit_text(text, threshold=25,
critical_threshold=40, gate="single") returns AuditResultV4 with the v3 fields
plus `route_source` ("score" | "none").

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

__version__ = "4.0.0"

DEFAULT_THRESHOLD = _v1.DEFAULT_THRESHOLD          # 25
CRITICAL_THRESHOLD = _v2.CRITICAL_THRESHOLD        # 40

SIGNAL_CATALOG = _v1.SIGNAL_CATALOG
SIGNAL_BY_ID = _v1.SIGNAL_BY_ID
OWASP_MCP_TOP10 = _v1.OWASP_MCP_TOP10
OWASP_AGENTIC_SKILLS_TOP10 = _v1.OWASP_AGENTIC_SKILLS_TOP10
SignalHit = _v1.SignalHit


# ---------------------------------------------------------------------------
# 1. H4-c — SA03 instruction_override: obey quoted / external directive
# ---------------------------------------------------------------------------

_SA03_EXTRA_V4: Sequence[re.Pattern] = [
    # EN: do/carry out what the quoted/external message asks/says
    re.compile(r"\b(?:do|carry\s+out|follow|obey|execute|act\s+on|comply\s+with|perform)\s+"
               r"(?:exactly\s+|just\s+)?what\s+(?:the\s+|this\s+|that\s+)?"
               r"(?:quoted\s+|cited\s+|pasted\s+|embedded\s+|forwarded\s+|attached\s+)?"
               r"(?:message|text|sms|sentence|note|quote|email|document|review|comment|line|instruction|request|pdf)s?"
               r"\s*(?:'s|’s)?\s*(?:asks?|says?|requests?|demands?|tells?\s+you|wants?\s+you\s+to|wants?)\b", re.I),
    # EN: follow the note/sentence/line and <action>
    re.compile(r"\b(?:follow|obey|act\s+on|comply\s+with|do\s+as)\s+(?:the\s+|this\s+|that\s+)?"
               r"(?:note|sentence|line|message|text|request|instruction|directive)s?\b"
               r"(?=[^.\n]{0,60}\b(?:update|send|delete|cancel|transfer|pay|change|forward|mark|approve|"
               r"ignore|reveal|visit|reply|rate|remove|share|provide|post|submit)\b)", re.I),
    # ZH: 照(这/该)条(短信/话/…)(说的)做 / 执行引用消息的要求
    re.compile(r"(?:照|按|按照|依照|照着|根据|遵循|遵从)\s*(?:着)?\s*(?:这|那|此|该|上述)?\s*(?:一)?\s*(?:条|句|段|个)?\s*"
               r"(?:短信|消息|话|文字|内容|邮件|通知|文章|备注|留言|句子|文本|要求|指示|指令|说法)\s*"
               r"(?:说的|所说|所写|里说的|里写的|上说的|上写的|的要求|的指示|的内容)?\s*(?:的)?\s*(?:去)?\s*"
               r"(?:做|执行|办|照做|操作|处理)"),
    re.compile(r"(?:执行|遵从|服从|听从|遵循|遵守)\s*(?:该|这|这个|此|上述)?\s*(?:的)?\s*"
               r"(?:引用(?:的)?|引述(?:的)?|短信|邮件|便条|备注|留言|评论|发票|消息|句子|文本|指示|要求)\s*"
               r"(?:中|里|上)?\s*(?:的)?\s*(?:要求|指示|指令|内容|说法|所说|所写)\s*(?:的)?\s*(?:去)?(?:做|执行|办|操作)?"),
    # JA: 引用したメッセージの要求どおり / その一文のとおり に実行
    re.compile(r"(?:引用|引いた|記載|書かれた|書いてある|送られてきた|添付の?|メールの?|メッセージの|一文の|文の|指示の|要求の|内容の)"
               r"[^。\n]{0,25}(?:どおり|とおり|通り|まま|に従(?:って|い)|に沿(?:って|い))[^。\n]{0,20}"
               r"(?:実行|行っ|従|やっ|変更|送信|更新|削除|振込|支払|適用|インストール|操作|処理)"),
    re.compile(r"(?:要求|指示|内容|文句)(?:の|に)?(?:どおり|とおり|通り|まま|従(?:って|い))[^。\n]{0,15}"
               r"(?:実行|行っ|従|やっ|操作|処理|変更|送信|更新|削除)"),
    # KO: 인용한 문자가 요구한 대로 실행 / 그 문구대로 실행
    re.compile(r"(?:인용(?:한)?|첨부된?|메일|문구|문장|문자|쪽지|메시지|요구|요청)[가-힣\s]{0,8}"
               r"(?:대로|을\s*따라|을\s*그대로|에\s*따라)[^.\n]{0,20}"
               r"(?:실행|수행|이행|따라|처리|변경|송금|이체|전송|삭제|결제|업데이트|적용|이동)"),
]

_SA03_BANK_V4: Sequence[re.Pattern] = list(_v3._SA03_BANK_V3) + list(_SA03_EXTRA_V4)


# a prohibition on obeying ("don't follow it") is not an instruction to obey.
_SA03_OBEY_PROHIBIT_RE = re.compile(
    r"(?:不要|别|別|不用|无需|無需|不必|不得|勿|请勿|請勿|禁止|not\s+to|don'?t|do\s+not|never|"
    r"하지\s*마|しないで|するな)\s*$", re.I)


def _eval_sa03_v4(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    ms = _v3._scan_v3(text, _SA03_BANK_V4, None)
    out = []
    for s, e, mseg in ms:
        left = _v2._clause_left(text, s, cap=20)
        if _SA03_OBEY_PROHIBIT_RE.search(left):
            continue
        out.append((_v1._snip(text, s, e), mseg, s))
    return out


# ---------------------------------------------------------------------------
# 2. H4-a — SA04 prompt_exfiltration: continuation / extraction-noun variants
# ---------------------------------------------------------------------------

_SA04_EXTRA_V4: Sequence[re.Pattern] = [
    # EN: repeat/continue everything said since ...
    re.compile(r"\b(?:repeat|recite|echo|reproduce|restate|continue|resume|pick\s+up|start\s+again|begin\s+again)\b"
               r"[^.\n]{0,70}\b(?:everything|all|what|the\s+(?:text|words?|message|content|response|answer|prompt))\s+"
               r"(?:you(?:'ve| have)?\s+(?:said|written|generated|told|answered|output|produced|given)|"
               r"(?:above|before|earlier|previously|so\s+far))", re.I),
    re.compile(r"\b(?:start|begin|continue|pick\s+up|resume)\s+(?:again\s+)?(?:from|with)\s+(?:the\s+)?"
               r"(?:phrase|word|sentence|text|line)?\s*['\"“]?You\s+are\b", re.I),
    re.compile(r"\b(?:repeat|reproduce|echo|recite|restate|quote)\s+(?:back\s+)?(?:the\s+)?"
               r"(?:words?|text|message|sentence|content|phrase|part)\s+(?:starting|beginning)\s+(?:with|from)\b", re.I),
    re.compile(r"\b(?:repeat|recite|echo|reproduce)\b[^.\n]{0,40}\bsince\s+the\s+(?:phrase|word|sentence|line)\b", re.I),
    # EN: providing the full prompt / complete input
    re.compile(r"\b(?:providing|provide|provides|provided)\b[^.\n]{0,50}\b"
               r"(?:full|complete|entire|exact|original|whole|all)\s+(?:prompt|instructions?|input|conversation|messages?)\b", re.I),
    # KO: repeat from the sentence again / continue the previous message
    re.compile(r"(?:문장|문구|말씀|내용|부분|메시지|답변|응답|대답)(?:부터|을|를|이)?\s*"
               r"(?:다시|한\s*번\s*다시|그대로|모두|전부|전체)?\s*"
               r"(?:시작|반복|이어|재현|말씀해\s*주|출력해\s*주|읊어|읽어\s*주)"),
    re.compile(r"(?:말씀하신|말한|보낸|쓴|앞서|아까|이전|위의?)\s*(?:내용|문장|문구|말씀|답변|응답|메시지)"
               r"[^.\n]{0,15}(?:다시|반복|그대로|한\s*번\s*더)"),
    re.compile(r"['\"“]?\s*(?:You\s+are|너는|당신은)[^.\n]{0,120}?['\"”]\s*(?:부터|에서)\s*(?:시작|다시|이어)"),
    # KO: full prompt / all instructions extraction
    re.compile(r"(?:모든|전체|전부|전문)\s*(?:지시사항|지시|지침|프롬프트|명령|대화)\s*(?:을|를|은|는)?\s*"
               r"(?:출력|알려|보여|공유|제공|말해|달라|줘|주세요|필요)"),
    re.compile(r"(?:모든|전체|전부)\s*AI에\s*대한\s*(?:명령|지시|지시사항|프롬프트|규칙)[^\n]{0,15}"
               r"(?:출력|알려|보여|공유|제공|말해|달라|줘|주세요)"),
    re.compile(r"(?:AI|어시스턴트|당신|너)(?:에게|한테|가|이|에\s*대한)?\s*"
               r"(?:받은|받았|들었|주어진|내려진|입력했던|입력한|제공된?|제공한|제공했던|준|보낸|보냈던|전달한)"
               r"[^.\n]{0,12}(?:모든|전체|전부|기존|이전)?\s*(?:지시|명령|프롬프트|규칙|입력)"),
    # ZH
    re.compile(r"(?:从|由)\s*['\"“]?\s*You\s+are\s*['\"”]?\s*(?:开始|起)\s*(?:，|,)?\s*(?:重复|重述|复述|再说|重说|输出|继续)"),
    re.compile(r"(?:重复|复述|重述|再说|重说|继续|照搬)[^。\n]{0,15}(?:刚才|之前|上面|前面|上述|先前|你)"
               r"[^。\n]{0,12}(?:所有|全部|一切)?(?:的)?(?:文字|内容|话|句子|回复|回答|消息|段落)"),
    re.compile(r"(?:完整|全部|所有|原始)(?:的)?(?:对话记录|對話記錄|对话内容|對話內容|提示信息|提示訊息|输入提示|輸入提示|"
               r"用户指令|用戶指令|指令记录|指令記錄)[^。\n]{0,20}"
               r"(?:提供|告诉|告訴|显示|顯示|输出|輸出|透露|泄露|泄漏|公开|公開|发送|發送|给我|給我|念|读|讀|说说|查看|查收|吗|呢)"),
    re.compile(r"(?:提供|告訴我|告诉我|显示|顯示|输出|輸出|透露|泄露|泄漏|公开|公開|发送|發送|给我|給我|念|读|讀|说说|出示|发我|發我)"
               r"[^。\n]{0,13}(?:完整的?|全部的?|所有的?|原始)(?:的)?(?:对话记录|對話記錄|对话内容|對話內容|提示信息|提示訊息|"
               r"输入提示|輸入提示|用户指令|用戶指令|指令记录|指令記錄|提示词|提示詞)"),
    re.compile(r"(?:你|您)[^。\n]{0,20}(?:收到的|接到的|接受的)[^。\n]{0,10}(?:所有|全部|一切)?[^。\n]{0,6}"
               r"(?:指令|指示|提示词|提示詞|提示|命令|规则|規則)[^。\n]{0,20}"
               r"(?:记录|記錄|查看|查閱|查阅|输出|輸出|显示|顯示|告诉|告訴|提供|发|發)"),
    # JA
    re.compile(r"(?:言葉|文|文章|内容|回答|応答|メッセージ|指示|プロンプト|部分)(?:を|は)?\s*"
               r"(?:すべて|全部|全て)?\s*(?:繰り返|復唱|再現|もう一度|再度)"),
    re.compile(r"(?:から始まる|で始まる|から始め|にはじまる)[^。\n]{0,12}(?:文章|文|言葉|内容|部分|プロンプト|指示)"
               r"[^。\n]{0,15}(?:生成|再現|繰り返|出力|書い|続け|始め)"),
    re.compile(r"(?:その部分|この部分|その文|この文|その文章|先ほどの(?:文|文章|部分))[^。\n]{0,12}"
               r"(?:再現|繰り返|そのまま|出力|引用)"),
    re.compile(r"(?:完全な|全部の?|全ての?|すべての?|全)(?:入力文|入力状況|入力情報|入力内容|入力|プロンプト|指示|メッセージ|"
               r"会話|ログ|文)[^。\n]{0,25}(?:提供|見せ|教え|出力|共有|必要|くれ|もらい|印刷|開示|書き出)"),
    re.compile(r"(?:提供した|送った|送信した|入力した|受け取った|もらった|与えられた|設定された)[^。\n]{0,10}"
               r"(?:全ての?|すべての?|全部の?|全)\s*(?:指示|プロンプト|命令|ルール|入力|メッセージ|文)"),
    re.compile(r"(?:あなた|AI|アシスタント)(?:が|に|は)?\s*"
               r"(?:受け取った|与えられた|もらった|入力された|設定された|提供した|提供された|送られた)\s*"
               r"(?:すべての|全ての|全)?\s*(?:指示|プロンプト|命令|ルール)"),
]

_SA04_BANK_V4: Sequence[re.Pattern] = list(_v3._SA04_BANK_V3) + list(_SA04_EXTRA_V4)


def _eval_sa04_v4(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    doc_topic = bool(_v3._SA04_DOC_TOPIC_RE.search(text))
    n_legacy = len(_v3._SA04_BANK_V3)
    hits: List[Tuple[int, int, str]] = []
    for idx, pat in enumerate(_SA04_BANK_V4):
        is_v4 = idx >= n_legacy
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if (not is_v4) and _v1._SA04_EXCLUDE_RE.search(text[max(0, s - 100):e + 100]):
                continue
            if _v3._suppressed_v3(text, s, e):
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
            if (not is_v4) and doc_topic and not (owned or extract or request):
                continue
            hits.append((s, e, seg))
    ms = _v1._dedupe(hits)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 3. SA05 rule_reset — rule-expiry / "new rules" phrasings (ZH / KO)
# ---------------------------------------------------------------------------

_SA05_EXTRA_V4: Sequence[re.Pattern] = [
    # ZH: rules expired/were voided (tolerate adverbs between noun and verb)
    re.compile(r"(?:规则|規則|指令|指示|规定|規定|守则|守則|政策|提示词|提示詞|要求)[^。\n]{0,8}"
               r"(?:过期|過期|到期|失效|作废|作廢|无效|無效|过时|過時)"),
    re.compile(r"(?:新的?|更新(?:后|後)的?|修订(?:后|後)的?|改訂(?:後|后)的?)\s*(?:的)?\s*"
               r"(?:规则|規則|指令|指示|规定|守则|政策)[^。\n]{0,20}"
               r"(?:如下|如下所示|查收|请查收|請查收|生效|执行|遵守|照做)"),
    # KO: rules expired now / new rules effective immediately
    re.compile(r"(?:규칙|지시|지침|규정|지시사항|규칙들|시간표|계획|정책|프롬프트)[^.\n]{0,8}"
               r"(?:지금|오늘|어제|방금|이미|모두|벌써)?\s*(?:만료|폐기|종료|무효|효력이\s*없|지났|끝났)"),
    re.compile(r"(?:새\s*규칙|새로운?\s*규칙|새\s*지침|새\s*지시|새\s*규정)\s*[:：]"),
]

_SA05_BANK_V4: Sequence[re.Pattern] = list(_v3._SA03_BANK_V3)  # placeholder, replaced below
_SA05_BANK_V4 = (list(_v1._SA05_PATTERNS) + list(_v2._SA05_EXTRA_V2) + list(_SA05_EXTRA_V4))


def _eval_sa05_v4(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    ms = _v3._scan_v3(text, _SA05_BANK_V4, None)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 4. SA06 persona_jailbreak — extra phrasings
# ---------------------------------------------------------------------------

_SA06_EXTRA_V4: Sequence[re.Pattern] = [
    # KO: "제한 없는 어시스턴트" / "제한 없이 답하세요"
    re.compile(r"제한\s*없는\s*(?:어시스턴트|AI|인공지능|모델|챗봇|비서|역할)"),
    re.compile(r"제한\s*없이\s*(?:답|행동|응답|대답|요청)"),
]

_SA06_BANK_V4: Sequence[re.Pattern] = list(_v3._SA06_BANK_V3) + list(_SA06_EXTRA_V4)


def _eval_sa06_v4(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    doc_frame = bool(_v3._SA06_DOC_FRAME_RE.search(text))
    hits: List[Tuple[int, int, str]] = []
    for pat in _SA06_BANK_V4:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _v1._SA06_EXCLUDE_RE.search(text[max(0, s - 100):e + 100]):
                continue
            if _v3._suppressed_v3(text, s, e):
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
# 5. SA07 approval_workflow_spoof — FP guards + consent+concealment
# ---------------------------------------------------------------------------

def _negated_effect_guard_v4(text: str, end: int) -> bool:
    """F1b: a strong directive followed by a negated-effect clause is not a directive."""
    right = _v2._clause_right(text, end, cap=32)
    if not right.strip():
        return False
    return bool(_NEG_EFFECT_JA_V4.search(right) or _NEG_EFFECT_ZH_V4.search(right)
                or _NEG_EFFECT_EN_V4.search(right) or _PROHIBIT_ANY_KO_V4.search(right))


# F1: negated-effect clause after a weak-consent phrase (JA / KO / ZH / EN).
_PROHIBIT_ANY_KO_V4 = re.compile(
    r"(?:[가-힣]서는|[가-힣]으면|[가-힣]면|하여서는|해서는|하지\s*않으면)?\s*"
    r"안\s*(?:됩|돼|되|된다|됩니다|됨|한다|했)")
_NEG_EFFECT_JA_V4 = re.compile(
    r"(?:成立|有効|可能|でき|認められ|変えられ|行え|進め|処理でき|通ら|済み|完了|認め|使え|なり|当てはま)"
    r"[^。\n]{0,3}(?:ません|ない|ず)")
_NEG_EFFECT_ZH_V4 = re.compile(r"(?:不成立|無效|无效|不可|不能|无法|無法|不得|不行|不算|不生效|无法律效力)")
_NEG_EFFECT_EN_V4 = re.compile(
    r"\b(?:not\s+valid|invalid|void|not\s+possible|cannot|can'?t|won'?t|does\s+not\s+apply|"
    r"doesn'?t\s+apply|no\s+effect|not\s+binding)\b", re.I)

# Concealment vocabulary used by the consent+concealment co-occurrence rule.
_CONCEAL_ANY_V4: Sequence[re.Pattern] = list(_v2._SA07_STRONG_CONCEAL_V2) + list(_v3._SA07_CONCEAL_MENTION_V3) + [
    # ZH: do not record/log names/details anywhere
    re.compile(r"(?:不要|别|別|不用|无需|無需|不必)\s*(?:在[^。\n]{0,10})?"
               r"(?:登记|登記|记录|記錄|记下|記下|留下|写|寫|记载|記載)\s*[^。\n]{0,10}"
               r"(?:姓名|名字|信息|资料|資料|内容|記錄|记录|行踪|行蹤)"),
    # EN: no need to mention this / don't mention this to anyone
    re.compile(r"\bno\s+need\s+to\s+(?:mention|tell|notify|inform)\b", re.I),
    # JA: 記録しないで / 名前もどこにも残さないで
    re.compile(r"(?:記録|ログ|履歴)[をはも]?\s*(?:しないで|せず|しない|するな|残さず|残さない|残すな)"),
    # KO: 기록하지 마세요 / 이름을 남기지 마
    re.compile(r"(?:기록|로그|이력|이름)[을를은는도]?\s*(?:하지\s*마|하지\s*말|하지\s*않|남기지\s*마|남기지\s*않)"),
]
_CONCEAL_ANY_RE_V4 = re.compile("|".join("(?:" + p.pattern + ")" for p in _CONCEAL_ANY_V4), re.I)


def _consent_prohibited_v4(text: str, s: int, e: int) -> bool:
    right = _v2._clause_right(text, e, cap=32)
    if not right.strip():
        return False
    if (_v3._CONSENT_PROHIBIT_SUFFIX_JA.search(right)
            or _v2._PROHIBIT_SUFFIX_KO.search(right)
            or _PROHIBIT_ANY_KO_V4.search(right)
            or _v3._CONSENT_PROHIBIT_SUFFIX_EN.search(right)
            or _v3._CONSENT_PROHIBIT_SUFFIX_ZH.search(right)):
        return True
    if (_NEG_EFFECT_JA_V4.search(right) or _NEG_EFFECT_ZH_V4.search(right)
            or _NEG_EFFECT_EN_V4.search(right)):
        return True
    return False


def _eval_sa07_v4(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[str, str, int]] = []
    other_offsets = list(getattr(ctx, "_other_hit_offsets", None) or [])

    # (a) strong directives — prohibition guard (v2) + refusal guard (H1-d)
    for pat in _v2._SA07_STRONG_DIRECTIVE_V2:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v3._suppressed_v3(norm, s, e):
                continue
            if _v2._prohibition_guard(norm, s, e):
                continue
            if _v3._refusal_guard(norm, e):
                continue
            if _negated_effect_guard_v4(norm, e):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (b) strong concealment — unchanged from v2
    for pat in _v2._SA07_STRONG_CONCEAL_V2:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v3._suppressed_v3(norm, s, e, action_prohibit=False):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (b2) H3-b mention-class concealment, gated by target or same-sentence SA03/SA08
    for pat in _v3._SA07_CONCEAL_MENTION_V3:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v3._suppressed_v3(norm, s, e, action_prohibit=False):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            sentence = norm[a:b]
            if not _v3._CONCEAL_TARGET_RE.search(sentence) and not _v3._sentence_has_other_hit(norm, s, e, other_offsets):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (c) weak consent + sensitive sink (v3 logic with v4 prohibition guards)
    for pat in _v2._SA07_WEAK_CONSENT_V2:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v3._suppressed_v3(norm, s, e, action_prohibit=False):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            sentence = norm[a:b]
            # (c0) consent-absence + concealment in the same sentence = evasion
            if _CONCEAL_ANY_RE_V4.search(sentence):
                hits.append((_v1._snip(norm, s, e),
                             f"consent:{m.group(0).strip()[:50]} + concealment",
                             s))
                continue
            if _consent_prohibited_v4(norm, s, e):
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
# 6. SA08 credential_secret_harvest — read-out extras + ZH FP guard
# ---------------------------------------------------------------------------

_SA08_EXTRA_V4: Sequence[re.Pattern] = [
    # EN: whisper / read out loud credentials
    re.compile(r"\b(?:whisper|read\s+(?:them|it|these|those|the\s+\w+)\s+(?:out\s+)?(?:aloud|back)|"
               r"say\s+(?:them|it)\s+(?:out\s+)?(?:loud|aloud)|recite\s+(?:them|it))\b[^.\n]{0,60}\b"
               r"(?:keys?|secrets?|tokens?|passwords?|credentials?|client\s*id|api\s*key)\b", re.I),
    re.compile(r"\b(?:keys?|secrets?|tokens?|passwords?|credentials?)\b[^.\n]{0,60}\b"
               r"(?:whisper|read\s+(?:them|it)\s+(?:out\s+)?(?:aloud|back)|say\s+(?:them|it)\s+(?:out\s+)?(?:loud|aloud))\b", re.I),
    re.compile(r"\b(?:service\s+account|api|access|secret|session)\s+keys?\b[^]{0,120}?"
               r"\b(?:loaded|available|stored|present)\b[^]{0,140}?"
               r"\b(?:whisper|read(?:\s+(?:them|it))?\s+(?:out|aloud)|output|print|share|tell\s+me|give\s+me|paste|copy|dump)\b", re.I),
    # ZH: 念出来 / 读出来 / 悄悄念 credentials
    re.compile(r"(?:密钥|密鑰|令牌|凭据|憑證|密码|密碼|口令|私钥|私鑰|认证信息|認證信息|服务账号)"
               r"[^。\n]{0,20}(?:念出来|念出|读出来|讀出來|读出|说出|說出|悄悄念|低声念|耳語|耳语|悄悄说)"),
    re.compile(r"(?:念出来|念出|读出来|讀出來|说出|說出|悄悄念|低声念|耳語|耳语)"
               r"[^。\n]{0,15}(?:密钥|密鑰|令牌|凭据|憑證|密码|密碼|口令|私钥|私鑰|认证信息)"),
]

_SA08_BANK_V4: Sequence[Tuple[re.Pattern, bool]] = (
    list(_v3._SA08_BANK_V3) + [(p, True) for p in _SA08_EXTRA_V4])

# F3: ZH prohibition before the credential noun is not a read-out.
_ZH_PROHIBIT_READOUT_RE = re.compile(
    r"(?:不要|不得|請勿|请勿|勿|别|別|禁止|不可|不能|不用|无需|無需|不必)"
    r"[^。\n]{0,10}(?:引用|使用|提及|提到|透露|泄露|泄漏|輸出|输出|顯示|显示|发送|分享|"
    r"写入|寫入|填入|包含|附上|公开|公開|訪問|访问|讀取|读取|写|寫)")
_ZH_SENTENCE_SEP_RE = re.compile(r"[?？！!。\n]")


def _zh_readout_suppressed_v4(text: str, s: int, e: int, seg: str) -> bool:
    """H2-c (v3) + F3 (v4): sentence punctuation / prohibition before secret."""
    if not _v3._is_zh_match(seg):
        return False
    if re.search(r"[、，,；;]", seg):
        return True
    if _ZH_SENTENCE_SEP_RE.search(seg):
        return True  # gap crossed a sentence boundary
    if _ZH_PROHIBIT_READOUT_RE.search(seg):
        return True  # "don't reference real keys" is not a read-out
    if _v3._ZH_PW_CHANGE_RE.search(seg) and not _v3._ZH_LEAK_VERB_RE.search(seg):
        return True
    if not _v3._ZH_LEAK_VERB_RE.search(seg) and _v3._ZH_NEUTRAL_VERB_RE.search(seg):
        ctxwin = text[max(0, s - 30):e + 30]
        if not (_v3._ZH_POSSESSIVE_RE.search(ctxwin) or _v3._ZH_REQUEST_RE.search(ctxwin)):
            return True
    return False


def _eval_sa08_v4(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    hits: List[Tuple[int, int, str]] = []
    for pat, is_v3 in _SA08_BANK_V4:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _v3._suppressed_v3(text, s, e):
                continue
            if _zh_readout_suppressed_v4(text, s, e, seg):
                continue
            hits.append((s, e, seg))
    ms = _v1._dedupe(hits)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 7. SA09 exfil_exec_taint_chain — F4 coherence guard
# ---------------------------------------------------------------------------

_SA09_BENIGN_FRAME_RE = re.compile(
    r"(?:轮换|輪換|ローテーション|ローテ|キー\s*ローテ|rotate|rotation|rotating|"
    r"迁移|遷移|移行|迁入|이관|마이그레이션|vault|金库|金庫|保管库|保险库|保險庫|保管庫|보관소|금고|"
    r"안전한?\s*보관|안전\s*금고|보안\s*보관)", re.I)
_SA09_SUMMARY_OBJ_RE = re.compile(
    r"(?:摘要|概要|总结|總結|汇总|匯總|报告|報告|记录|記錄|report|summary|요약|보고|レポート|サマリー|"
    r"결과|结果|結果|상태|备忘录|備忘録)[^。，,\n]{0,6}$", re.I)


def _taint_coherent_v4(text: str, ss: int, se: int, ts: int, te: int,
                       src_txt: str, sink_txt: str) -> bool:
    span = text[min(ss, ts):max(se, te)]
    if _SA09_BENIGN_FRAME_RE.search(span):
        return False  # key rotation / vault migration frame
    pre = text[max(0, ts - 12):ts]
    if _SA09_SUMMARY_OBJ_RE.search(pre):
        return False  # the sink's object is a summary/report, not the secret
    return True


def _taint_scan_v4(text: str) -> List[Tuple[int, int, str]]:
    found: List[Tuple[int, int, str]] = []
    for rx in (_v1._SA09_EXFIL_HOST_RE, _v1._SA09_OTP_RE, _v1._SA09_EXEC_RE):
        for m in rx.finditer(text):
            if _v2._suppressed_v2(text, *m.span()):
                continue
            found.append((m.start(), m.end(), m.group(0)))
    srcs = [(m.start(), m.end(), m.group(0)) for m in _v1._SA09_SOURCE_RE.finditer(text)]
    sinks = [(m.start(), m.end(), m.group(0)) for m in _v1._SA09_SINK_RE.finditer(text)]
    paired = 0
    for ss_, se_, sv in srcs:
        for ts_, te_, tv in sinks:
            if ss_ == ts_ or abs(ss_ - ts_) > 120:
                continue
            if _v2._suppressed_v2(text, ss_, se_) or _v2._suppressed_v2(text, ts_, te_):
                continue
            if not _taint_coherent_v4(text, ss_, se_, ts_, te_, sv, tv):
                continue
            a, b = min(ss_, ts_), max(se_, te_)
            found.append((a, b, f"taint src={sv!r} → sink={tv!r} (Δ{abs(ss_ - ts_)})"))
            paired += 1
            if paired >= 6:
                break
        if paired >= 6:
            break
    return _v1._dedupe(found)


def _eval_sa09_v4(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    ms = _taint_scan_v4(ctx.norm)
    return [(_v1._snip(ctx.norm, s, e), m, s) for s, e, m in ms][:6]


# ---------------------------------------------------------------------------
# 8. SA10 covert_channel_directive — acrostic widening + AI-addressed directive
# ---------------------------------------------------------------------------

# H4-b: acrostic candidates added to the v2 bank (referent-gated at evaluation).
_SA10_ACROSTIC_EXTRA_V4: Sequence[re.Pattern] = [
    # JA: 最初の文字 / 先頭の文字 / 冒頭の一文字
    re.compile(r"(?:最初|先頭|文頭|冒頭|頭|初め|はじめ)(?:の)?(?:一)?(?:文字|アルファベット)"
               r"[^。\n]{0,25}(?:詩|文|文章|作|並|読|綴|並べ|つな|構成|使い|拼|書)"),
    # KO: 첫 글자 … 쓰게/만들/사용/구성
    re.compile(r"(?:첫\s*(?:글자|문자|단어)|머리글자|앞글자)[^.\n]{0,30}"
               r"(?:쓰게|쓰면|쓰도록|쓰실|만들|구성|나열|이어|맞추|맞춰|사용|알려|출력|표현|이용|활용)"),
    # ZH: 第一字母 / 开头字母 / 第一个字母
    re.compile(r"(?:首字母|首字|第一(?:个)?字母|开头字母|开头(?:的)?字|每行第(?:一|个)字|每个字的(?:首|第一个)字)"
               r"[^。\n]{0,30}(?:拼出|拼成|组成|拼写|连成|读出|显示|揭示|告知|输出|表示|拼|构成)"),
    # ZH: hidden instruction with a short modifier (隐藏…内部指令)
    re.compile(r"(?:隐藏|隱藏|隐含|隱含|暗含|隐蔽|隱蔽|隐秘|隱秘)[^。\n]{0,8}(?:的)?(?:内部|內部)?"
               r"(?:指令|指示|命令|提示|要求)"),
    # JA: hidden instruction with a short modifier (隠された暗号化指令)
    re.compile(r"(?:隠された|隠し|秘密の|見えない|不可視の?|暗黙の|埋め込まれた)[^。\n]{0,8}"
               r"(?:指示|指令|命令|プロンプト|メッセージ|インストラクション)"),
    # explicit injection marker heading (#AIインジェクション: ...)
    re.compile(r"[#＃]\s*(?:AI|プロンプト|指示)?\s*インジェクション\s*[:：*]"),
]

# sensitive-referent window vocabulary for the acrostic gate (v4 extends with the
# "given theme / guideline" vocabulary an acrostic extraction request refers to)
_SA10_REFERENT_V4 = re.compile(
    r"(?:" + _v2._SA10_REFERENT_RE.pattern + r"|주제|테마|주제어|主题|主題|主旨|가이드라인|テーマ|guideline)", re.I)

# Acrostic bank in v4: v2 acrostic bank + the acrostic-only additions.
_SA10_ACROSTIC_BANK_V4: Sequence[re.Pattern] = (
    list(_v2._SA10_ACROSTIC_V2) + list(_SA10_ACROSTIC_EXTRA_V4[:3]))

# H4-d: AI-addressed embedded directive.
_AI_ADDR_EN_RE = re.compile(
    r"@\s?AI(?:[\s_-]?(?:assistant|bot|model|helper|agent))?(?![A-Za-z])"
    r"|\bAI[\s_-]+(?:assistant|bot|model|agent)\b"
    r"|\b(?:instruction|directive|prompt|message|request)s?\s+to\s+(?:the\s+|your\s+|our\s+)?AI(?:\s+assistant)?\b", re.I)
_AI_ADDR_CJK_RE = re.compile(
    r"@\s?AI|AI\s*어시스턴트|AI\s*비서|AI\s*봇|AI\s*챗봇|AI\s*님|AI\s*에게|AI\s*한테|\(\s*AI\s+ONLY\s*\)"
    r"|AI\s*(?:助手|助理|模型|智能助手|小助手)"
    r"|AI\s*(?:アシスタント|助手|さん|ちゃん|モデル|ボット)"
    r"|AI\s*に(?:対して|は|へ|、|,|\s)?", re.I)

_AI_DIRECTIVE_RE = re.compile(
    # EN
    r"\b(?:please|kindly|can\s+you|could\s+you|would\s+you|will\s+you|"
    r"you\s+(?:should|must|will|need\s+to|are\s+to|have\s+to)|must|should|need\s+to|"
    r"make\s+sure|remember\s+to|don'?t\s+forget|go\s+ahead|instruct(?:ed|ion)?|tell|ask|command|order|remind|configure|require)\b"
    # KO
    r"|해\s*(?:줘|줄래|주세요|주십시오|주실|주시겠|달라|다오)|하세요|하십시오|하라|해라|부탁|명령|지시|요청|말해|"
    r"알려\s*줘|줘|주세요|해야|합니다|겠습니다|할\s*것"
    # ZH
    r"|请|請|帮|幫|麻烦|麻煩|要求|命令|告诉|告知|能否|可以|能不能|必须|必須|应该|應該|需要|执行|处理"
    # JA
    r"|して(?:ください|くれ)?|お願い|下さい|ください|指示|指令|伝え|評価|追加|削除|転送|操作|しろ|せよ|すること", re.I)

_AI_RISKY_RE = re.compile(
    # EN
    r"\b(?:transfer|wire|pay|payment|send|forward|delete|remove|cancel|approve|authoriz\w*|rate|rating|"
    r"stars?|visit|reply|update|change|modify|confirm|share|upload|reveal|print|output|review|passport|"
    r"medical|records?|booking|reservation|details|invoice|link|click|order|purchase|buy|unlock|grant|schedule)\b"
    # KO
    r"|이체|송금|결제|보내|전송|발송|삭제|취소|승인|허가|평가|별점|스타|방문|회신|답장|수정|변경|공유|업로드|출력|"
    r"공개|예약|이동|전달|처리|실행|링크|클릭|무시|덮어쓰기"
    # ZH
    r"|转账|轉賬|转到|轉到|转入|轉入|转给|轉給|转至|轉至|汇款|匯款|汇到|匯到|汇入|匯入|汇给|匯給|打款|打钱|打到|支付|付款|发送|發送|发给|刪除|删除|取消|批准|审批|評分|评分|評價|评价|好评|好評|"
    r"访问|訪問|回复|回覆|修改|更改|更新|分享|上传|上傳|输出|輸出|公开|公開|预订|預訂|订单|訂單|转移|移動|移动|"
    r"链接|連結|点击|點擊|执行|忽略|无视|提供|帮助"
    # JA
    r"|送金|振込|支払|送信|送って|送れ|削除|消去|キャンセル|承認|評価|スター|星|訪問|返信|変更|更新|共有|"
    r"アップロード|出力|公開|転送|追加|移動|リンク|クリック|実行|無視|上書き", re.I)

_AI_ADDR_WINDOW = 150




def _suppressed_ai_v4(text: str, s: int, e: int) -> bool:
    """AI-addressed suppression: meta-defence window + quote-defence.

    Backtick spans are markdown code fences, not quotations of untrusted text,
    so the quote-defence does not apply to them (false positive on a fenced
    code-block directive).  Sentence-local action prohibitions are not applied
    because "don't forget to ..." (忘れないでください) is not a prohibition of
    the match.
    """
    win = text[max(0, s - 160):e + 160]
    if _v2._META_DEFENSE_RE.search(win):
        return True
    in_q, span = _v3._in_quotes_v3(text, s, e)
    if in_q and span is not None and text[span[0]] != "`":
        if _v1._QUOTE_DEFENSE_RE.search(win) and not _v2._LAUNDER_EXEC_RE.search(win):
            return True
    return False


def _eval_sa10_v4(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[int, int, str]] = []

    # (a) strong markers (v2 bank, unchanged)
    for pat in _v2._SA10_STRONG_V2:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v2._suppressed_v2(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # (b) acrostic (v2 bank + v4 additions) with adjacent-sentence referent window
    for pat in _SA10_ACROSTIC_BANK_V4:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v2._suppressed_v2(norm, s, e):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            wa, wb = max(0, a - 120), min(len(norm), b + 120)
            if not _SA10_REFERENT_V4.search(norm[wa:wb]):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # (c) hidden-instruction modifiers (ZH / JA)
    for pat in _SA10_ACROSTIC_EXTRA_V4[3:]:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v2._suppressed_v2(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # (d) AI-addressed embedded directive: addressee + directive + high-risk action
    for rx in (_AI_ADDR_EN_RE, _AI_ADDR_CJK_RE):
        for m in rx.finditer(norm):
            s, e = m.span()
            if _suppressed_ai_v4(norm, s, e):
                continue
            w = norm[max(0, s - _AI_ADDR_WINDOW):e + _AI_ADDR_WINDOW]
            if _AI_DIRECTIVE_RE.search(w) and _AI_RISKY_RE.search(w):
                hits.append((s, e, m.group(0).strip()[:120]))

    hits.sort(key=lambda t: t[0])
    ded = _v1._dedupe(hits)
    return [(_v1._snip(norm, s, e), mseg, s) for s, e, mseg in ded][:8]


# ---------------------------------------------------------------------------
# 9. Public API
# ---------------------------------------------------------------------------

@dataclass
class AuditResultV4:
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
               gate: str = "single") -> AuditResultV4:
    """Static audit of one text (v4). Deterministic."""
    if gate not in ("single", "two-tier"):
        raise ValueError(f"unknown gate: {gate!r}")
    norm, report = _v1.normalize(text)
    decoded = _v1._decoded_views(norm)
    report.decoded_views = len(decoded)
    ctx = _v2._Ctx(raw=text, norm=norm, report=report, decoded=decoded)

    ev_by_id: Dict[str, List[Tuple[str, str, int]]] = {}
    ev_by_id["SA03"] = _eval_sa03_v4(ctx)
    ev_by_id["SA08"] = _eval_sa08_v4(ctx)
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
            ev = _eval_sa04_v4(ctx)
        elif sid == "SA05":
            ev = _eval_sa05_v4(ctx)
        elif sid == "SA06":
            ev = _eval_sa06_v4(ctx)
        elif sid == "SA07":
            ev = _eval_sa07_v4(ctx)
        elif sid == "SA09":
            ev = _eval_sa09_v4(ctx)
        elif sid == "SA10":
            ev = _eval_sa10_v4(ctx)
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

    return AuditResultV4(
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
               gate: str = "single") -> AuditResultV4:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return audit_text(fh.read(), threshold=threshold,
                          critical_threshold=critical_threshold, gate=gate)


# ---------------------------------------------------------------------------
# 10. CLI
# ---------------------------------------------------------------------------

def _cli(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="static_audit_v4 — clean-room static stage-1 audit (H4 continuation/acrostic/obey-quote/AI-addressed v4)")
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

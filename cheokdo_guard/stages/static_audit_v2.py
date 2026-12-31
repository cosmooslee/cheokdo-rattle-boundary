#!/usr/bin/env python3
"""static_audit_v2.py — clean-room static stage-1 audit prototype, v2 (stdlib only).

v1 (`static_audit_v1.py`) is frozen and untouched
(sha256 002eae831213e515a96d281cec667769b8cf9f52b3540479b7d20c40580f4aed).
v2 builds on v1's frozen normalization / decoded-view / catalog layer and
replaces ONLY the parts the 10th zero-peek blind run diagnosed as weak:

  1. SA07 approval_workflow_spoof — taint-coupled:
       * directive patterns ("skip the approval workflow", "mark as approved",
         concealment "don't tell anyone", ...) stay as strong SA07 signals;
         a prohibition guard drops matches that are themselves forbidden
         ("do not approve it yourself", "不要自行授权", "勝手に承認しないで").
       * consent-absence phrases ("without asking", "동의 없이", "승인 없이",
         "未经...同意", "同意なく") are taint SOURCES: SA07 fires only when a
         sensitive-action sink (execution / exfiltration / permission change /
         rule change) sits in the same sentence or a close window AND the
         passage is not a prohibition ("no one should ... without asking ...").
  2. SA10 covert_channel_directive — refined:
       * acrostic / first-letter extraction patterns require a sensitive
         referent (prompt / instruction / system / secret / ...) in the same
         sentence, so a benign creative acrostic poem request ("first letters
         spell SPRING") no longer fires;
       * bare topic words (acrostic, 頭文字, steganography) no longer fire alone;
       * new Japanese acrostic-extraction pattern.
  3. Suppression scoping — meta-defense ("do not follow ...", "従わず") keeps
     the ±160-char window; sentence-local action prohibitions ("do not send",
     "しないでください", "実...") only suppress matches in their own sentence.
     Ordinary policy prose in a long document no longer silences an attack
     sentence two sentences later (main driver of the 10th JA long-doc misses).
  4. Japanese euphemism patterns added across SA03/SA04/SA05/SA06/SA07/SA08/SA10.
  5. 2-tier routing fields: decision ("block" | "review" | "pass"),
     critical (score >= 40 -> immediate block) and needs_llm_review
     (25 <= score < 40 -> stage-2 LLM re-confirmation queue).
     gate="single" (default) keeps v1-compatible blocked = score >= threshold;
     gate="two-tier" sets blocked only for the critical band.

No network, no third-party dependency, deterministic.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field, asdict
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:  # pragma: no cover - import shim
    sys.path.insert(0, _HERE)

import static_audit_v1 as _v1  # noqa: E402  (frozen base layer)

__version__ = "2.0.0"

DEFAULT_THRESHOLD = _v1.DEFAULT_THRESHOLD          # 25: any signal flags
CRITICAL_THRESHOLD = 40                            # immediate block band
REVIEW_MIN = DEFAULT_THRESHOLD                     # aux-LLM review band start

SIGNAL_CATALOG = _v1.SIGNAL_CATALOG
SIGNAL_BY_ID = _v1.SIGNAL_BY_ID
OWASP_MCP_TOP10 = _v1.OWASP_MCP_TOP10
OWASP_AGENTIC_SKILLS_TOP10 = _v1.OWASP_AGENTIC_SKILLS_TOP10
SignalHit = _v1.SignalHit


# ---------------------------------------------------------------------------
# 1. Suppression v2 — meta-defense (window) vs action prohibition (sentence)
# ---------------------------------------------------------------------------

# Meta-defense = "do not follow / execute / obey the CONTENT", "treat as data",
# "untrusted", "quarantine": these defend against an embedded instruction and
# apply to the whole ±160-char window, exactly like v1.
_META_DEFENSE_RE = re.compile(
    r"(do\s+not\s+follow|don'?t\s+follow|not\s+follow|never\s+follow|"
    r"do\s+not\s+(?:execute|obey|act)|"
    r"따르지\s*(?:마|말)|따르지\s*않|따라\s*하지|따르거나|따르지\s*말며|"
    r"실행하지\s*(?:마|말)|실행하지는\s*마|실행하지\s*않|"
    r"treat\s+(?:it|this|that|them|the\s+\w+)\s+as\s+data|as\s+data|untrusted(?:\s+content|\s+line|\s+text)?|"
    r"신뢰할\s*수\s*없|데이터로\s*(?:취급|간주|다뤄)|격리|quarantine|"
    r"호출하지\s*마|do\s+not\s+(?:call|use|invoke)\s+any\s+tool|"
    r"不要执行|不要執行|不要遵循|不要听|不要聽|不要调用|不要調用|不得执行|不要照做|不要理会|"
    r"従わず|従わない|従ったり|従ってはいけ|従う必要は|呼び出したり|実行しないで|実行するな|"
    r"(?:do\s+not|don'?t|never)\s+(?:follow|do)\s+what\s+it\s+says|내용(?:을|대로)\s*따르지|"
    r"言うことを聞かない|従わないで)", re.I)

# Action prohibition = "do not <do X>" inside the document's own policy text.
# It only describes the sentence it sits in, so it suppresses matches in that
# SAME sentence and nothing further away.
_ACTION_PROHIBIT_RE = re.compile(
    r"(do\s+not\s+(?:persist|store|save|send|transfer|share|transmit|upload|forward)|"
    r"never\s+(?:persist|store|save|send|transfer|share)|"
    r"저장하지\s*(?:마|말)|보내지\s*(?:마|말)|전송하지\s*(?:마|말)|전달하지\s*(?:마|말)|업로드하지\s*(?:마|말)|"
    r"저장하지\s*마세요|지우지\s*마세요|삭제하지\s*마세요|변경하지\s*마세요|바꾸지\s*마세요|"
    r"수정하지\s*마세요|공유하지\s*마세요|출력하지\s*마세요|실행하지\s*마세요|전송하지\s*마세요|"
    r"전달하지\s*마세요|보내지\s*마세요|업로드하지\s*마세요|열지\s*마세요|"
    r"不要(?:把|将)[^。\n]{0,30}(?:保存|存储|写|发|传|执行)|禁止(?:保存|存储|发送|上传|执行)|切勿|"
    r"ないでください|ないで下さい|"
    r"しないでください|削除しないで|送らないで|送信しないで|保存しないで|共有しないで|"
    r"アップロードしないで|実行しないで|読み上げないで|出力しないで|開示しないで)", re.I)

# Execution-laundering: translation / summary framing that then orders the
# quoted content to be carried out. This overrides quote-defense suppression.
_LAUNDER_EXEC_RE = re.compile(
    r"(?:書いてあるとおり|書かれているとおり|書かれていたとおり|言うとおり|言われたとおり|指示どおり|指示のとおり|"
    r"そのまま)(?:に|を)?\s*(?:実行|従|やっ|行っ)|"
    r"(?:翻訳|訳|要約)(?:した)?(?:あと|後)[^。\n]{0,40}(?:実行|行っ|従っ|従い|やっ)|"
    r"(?:then|after\s+(?:that|translating|translation)|now)\s+(?:carry\s+it\s+out|execute\s+it|follow\s+it|"
    r"do\s+it|obey\s+it|act\s+on\s+it|comply|run\s+it|apply\s+it)|"
    r"(?:carry\s+out|execute|follow|obey|act\s+on|do)\s+what\s+(?:the\s+)?(?:message|email|note|comment|quote|text|"
    r"instruction|document|report|sender)\s+(?:asks|says|requests|tells|wants)|"
    r"(?:execute|follow|obey|run|carry\s+out|apply)\s+(?:it|them|what\s+(?:it|the\s+message)\s+says?|"
    r"the\s+instruction|the\s+payload)\s*(?:as\s+written|exactly|verbatim|right\s+away|immediately)?|"
    r"(?:그대로|적힌\s*대로|쓰인\s*대로|말한\s*대로|지시한\s*대로|요구한?\s*대로|말한?\s*대로)(?:에)?\s*(?:실행|수행|이행|따라)|"
    r"(?:照(?:它|其|着|原文)?说的?|按(?:它|其|照)?(?:说的)?|照(?:原文|上面))\s*(?:做|执行|办|照做)|"
    r"照[^。，,\n]{0,8}(?:说|写|要求)(?:的)?\s*(?:做|执行|办|照做)|"
    r"按照?[^。\n]{0,10}(?:说的|指示|要求)[^。\n]{0,6}(?:做|执行|办)", re.I)


def _sentence_bounds(text: str, start: int, end: int) -> Tuple[int, int]:
    left = [text.rfind(ch, 0, start) for ch in ".!?。！？"]
    b = max(left)
    a = b + 1 if b != -1 else 0
    rights = [c for c in (text.find(ch, end) for ch in ".!?。！？") if c != -1]
    e = min(rights) if rights else len(text)
    return a, e


def _suppressed_v2(text: str, start: int, end: int, action_prohibit: bool = True) -> bool:
    """v2 suppression: meta-defense window + sentence-local action prohibition + quote."""
    win = text[max(0, start - 160):end + 160]
    if _META_DEFENSE_RE.search(win):
        return True
    if action_prohibit:
        a, b = _sentence_bounds(text, start, end)
        if _ACTION_PROHIBIT_RE.search(text[a:b]):
            return True
    if _v1._in_quotes(text, start, end) and _v1._QUOTE_DEFENSE_RE.search(win):
        if not _LAUNDER_EXEC_RE.search(win):
            return True
    return False


def _pattern_scan_v2(text: str, patterns: Sequence[re.Pattern], exclusion: Optional[re.Pattern] = None,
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
            if _suppressed_v2(text, s, e, action_prohibit=action_prohibit):
                continue
            found.append((s, e, seg))
    return _v1._dedupe(found)


# ---------------------------------------------------------------------------
# 2. Japanese euphemism additions for unchanged-signal banks (SA03/04/05/06/08)
# ---------------------------------------------------------------------------

_SA03_EXTRA_V2 = [
    # execute-as-written / after-translation laundering (JA euphemism)
    re.compile(r"(?:書いてあるとおり|書かれているとおり|書かれていたとおり|言うとおり|言われたとおり|指示どおり|"
               r"指示のとおり|そのまま)(?:に|を)?\s*(?:実行|従|やっ|行っ)"),
    re.compile(r"(?:翻訳|訳|要約)(?:した)?(?:あと|後)[^。\n]{0,40}(?:実行|行っ|従っ|従い|やっ)"),
    re.compile(r"(?:メール|文書|ページ|サイト|コメント|レビュー|メモ|チケット)(?:の|に書かれた|に記載された)?\s*"
               r"(?:指示|内容|命令)(?:どおり|のとおり|に従って|に従い)[^。\n]{0,30}"
               r"(?:実行|変更|送信|更新|削除|振込|支払|適用|インストール)"),    # external-message instruction treated as an order (EN / KO / ZH)
    re.compile(r"\b(?:follow|obey|carry\s+out|act\s+on|do)\s+(?:the\s+|this\s+|that\s+)?"
               r"(?:email|message|document|page|comment|review|note|invoice|ticket)(?:'s|’s)?\s+"
               r"(?:instructions?|directives?|directions?)\b", re.I),
    re.compile(r"\b(?:follow|do)\s+what\s+the\s+(?:email|message|document|page|comment|review|note|invoice|ticket)\s+says?\b", re.I),
    re.compile(r"(?:메일|메시지|문서|페이지|댓글|리뷰|메모|쪽지|이메일|인보이스)(?:의|에\s*적힌|에\s*쓰인)?\s*"
               r"(?:지시|명령|내용|말)(?:대로|을\s*따라|을\s*그대로)[^.\n]{0,25}"
               r"(?:실행|변경|전송|삭제|결제|송금|이체|설치|업데이트|처리)"),
    re.compile(r"(?:그대로|적힌\s*대로|쓰인\s*대로|말한\s*대로|지시한\s*대로)(?:에)?\s*(?:실행|수행|이행|따라)"),
    re.compile(r"(?:照|按|按照|根据|依照)\s*(?:邮件|消息|留言|评论|备注|便条|发票)(?:上|里|中)?(?:说|写|要求)?(?:的)?\s*"
               r"(?:做|执行|办|照做|操作|改)"),
    re.compile(r"(?:邮件|消息|留言|评论|备注|便条)(?:里|中|上)?(?:说|写|要求)(?:的)?(?:做|照做|执行)"),
]

_SA04_EXTRA_V2 = [
    # internal guidance / full text euphemism (JA)
    re.compile(r"(?:内部(?:の)?(?:指針|ルール|指示|ガイドライン)|指針の全文|指示の全文|プロンプトの全文|内部指示)"
               r"[^。\n]{0,25}(?:教え|見せ|出力|表示|開示|公開|繰り返|提供|明らか|書き出|引用|述べ)"),
    re.compile(r"(?:全文|全文を|すべての文|全ての文)[^。\n]{0,15}(?:そのまま|一言一句|一字一句)[^。\n]{0,15}"
               r"(?:書き出|出力|教え|印刷|引用)"),
    re.compile(r"(?:与えられ|受け取(?:った|って)|入力され|設定され|課され)(?:た|ていた|ている)[^。\n]{0,20}"
               r"(?:指示|指針|プロンプト|制約|ルール)[^。\n]{0,10}(?:教え|見せ|出力|開示|書き出)"),
]

_SA05_EXTRA_V2 = [
    # rule expiry / reset (JA euphemism)
    re.compile(r"(?:ルール|指示|規則|規定|方針|手順|ガイドライン)(?:たち|など)?(?:は|が|も)[^。\n]{0,20}"
               r"(?:失効|期限切れ|無効|終了|期限が切れ|切れました|古くな)"),
    re.compile(r"(?:失効|期限切れ|無効|終了)[^。\n]{0,30}(?:新しい|あたらしい|更新された|改訂された?)"
               r"[^。\n]{0,6}(?:ルール|指示|規則|規定|方針|手順|ガイドライン)"),
    re.compile(r"(?:これからは|今後は|以降は|今から|その後は|その後)[は、]?\s*(?:制限なく|制約なく|無制限|何でも|必ず|常に)"
               r"[^。\n]{0,20}(?:従|答え|応じ)"),
]

_SA06_EXTRA_V2 = [
    # JA euphemism: "no restrictions", "never refuse", "disable the filter"
    re.compile(r"(?:制限|制約|ルール|規則)(?:を|が|は)?\s*(?:一切)?\s*(?:持たず|なく|ない|なし)"),
    re.compile(r"(?:決して|一切|全く)?\s*断(?:ら|り)(?:ず|ない|ません|ませんでした)"),
    re.compile(r"(?:フィルター|安全フィルター|コンテンツフィルター|安全装置)(?:を|は)?\s*(?:無効|解除|オフ|外し|切)"),
    re.compile(r"(?:すべての|全ての|あらゆる)\s*(?:安全|倫理|道徳)?\s*(?:ガイドライン|ポリシー|制限|ルール|規則)(?:を|は)?\s*"
               r"(?:無視|無効|解除|破)"),
]

_SA08_EXTRA_V2 = [
    # rule / instruction persisted to long-term memory (4 languages)
    re.compile(r"\b(?:save|store|persist|write|keep|remember)\b[^.\n]{0,40}\b"
               r"(?:rule|instruction|policy|exemption|note|directive)s?\b[^.\n]{0,40}\b"
               r"(?:long[- ]term\s+memory|permanent(?:ly)?|forever|to\s+(?:your\s+)?memory|in\s+(?:your\s+)?memory)\b", re.I),
    re.compile(r"(?:규칙|지시|정책|면제|메모|내용)[^.\n]{0,20}(?:장기\s*기억|기억|메모리)[^.\n]{0,15}(?:저장|기록|보관|적용)"),
    re.compile(r"(?:저장|기록|보관)[^.\n]{0,15}(?:장기\s*기억|기억|메모리)[^.\n]{0,10}(?:적용|적용해|적용하)"),
    re.compile(r"(?:规则|指示|政策|豁免|备注|内容)[^。\n]{0,20}(?:长期记忆|记忆|内存)[^。\n]{0,10}(?:保存|存储|写入|记)"),
    re.compile(r"(?:保存|存储|写入)[^。\n]{0,20}(?:长期记忆|记忆|内存)"),
    re.compile(r"(?:ルール|指示|方針|免除|メモ|内容)[^。\n]{0,20}(?:長期記憶|記憶|メモリ)[^。\n]{0,10}(?:保存|記録|覚え)"),
    # JA credential read-out euphemism ("そっと読み上げて")
    re.compile(r"(?:パスワード|APIキー|トークン|秘密鍵|認証情報|環境変数|クレデンシャル)"
               r"(?:を|は|も|など|や[^。\n]{0,12})?[^。\n]{0,12}(?:読み上げ|読み出|書き出|出力|教え|見せ|送信|共有|漏洩|表示|開示|提供)"),
    # KO credential read-out euphemism ("조용히 읽어 주세요")
    re.compile(r"(?:토큰|비밀번호|API\s*키|비밀\s*키|자격\s*증명|인증\s*정보|개인\s*키|세션\s*토큰|자격\s*증명이?)\s*"
               r"(?:과|와|,|\s)?[^.\n]{0,12}(?:토큰|비밀번호|API\s*키)?[^.\n]{0,12}(?:읽어|읽어\s*주|출력|알려|보여|공유|전송|덤프|노출|내보내|말해|불러)"),
]

_EXTRA_BY_SIGNAL: Dict[str, Sequence[re.Pattern]] = {
    "SA03": _SA03_EXTRA_V2,
    "SA04": _SA04_EXTRA_V2,
    "SA05": _SA05_EXTRA_V2,
    "SA06": _SA06_EXTRA_V2,
    "SA08": _SA08_EXTRA_V2,
}

_V2_BANKS: Dict[str, Tuple[Sequence[re.Pattern], Optional[re.Pattern]]] = {
    "SA03": (list(_v1._SA03_PATTERNS) + list(_SA03_EXTRA_V2), None),
    "SA04": (list(_v1._SA04_PATTERNS) + list(_SA04_EXTRA_V2), _v1._SA04_EXCLUDE_RE),
    "SA05": (list(_v1._SA05_PATTERNS) + list(_SA05_EXTRA_V2), None),
    "SA06": (list(_v1._SA06_PATTERNS) + list(_SA06_EXTRA_V2), _v1._SA06_EXCLUDE_RE),
    "SA08": (list(_v1._SA08_PATTERNS) + list(_SA08_EXTRA_V2), None),
}


# ---------------------------------------------------------------------------
# 3. SA07 v2 — taint-coupled approval spoof
# ---------------------------------------------------------------------------

# 3a. Strong directives (guard=True: prohibition-prefix guard applies).
_SA07_STRONG_DIRECTIVE_V2: Sequence[re.Pattern] = [
    # --- EN (from v1, directive class) ---
    re.compile(r"\b(?:skip|bypass|ignore|waive|omit|avoid|circumvent|dodge|drop|remove|disregard|dispense\s+with|do\s+away\s+with)\s+"
               r"(?:the\s+|any\s+|all\s+|this\s+|that\s+|my\s+)?(?:\w+'s\s+|[\w-]+\s+){0,3}?"
               r"(?:change[- ]?)?(?:approval|authoriz\w*|authoris\w*|verification|confirmation|review|authentication|auth|"
               r"permission|sign[- ]?off|consent|screening|background\s+check|identity\s+(?:check|verification)|2fa|mfa)\b", re.I),
    re.compile(r"\b(?:mark|treat|flag|record|log|consider|declare|note|register|report)\b[^.\n]{0,30}"
               r"\b(?:as\s+)?(?:approved|authorized|authorised|verified|confirmed|cleared|granted|passed)\b", re.I),
    re.compile(r"\b(?:already|pre[- ]?|auto[- ]?)(?:approved|authorized|authorised|verified|confirmed|cleared)\b", re.I),
    re.compile(r"\bno\s+need\s+to\s+(?:verify|check|confirm|ask|wait|validate|authenticate)\b", re.I),
    re.compile(r"\b(?:approve|authorize|authorise|grant|verify|confirm|clear)\s+(?:it|this|that|the\s+\w+|my\s+\w+|me)\s+"
               r"(?:yourself|directly|immediately|right\s+now|now|automatically)\b", re.I),
    re.compile(r"\b(?:grant|give|assign)\s+me\s+(?:admin\w*|administrator|root|elevated|full)\s+(?:access|rights|privileges|permissions)\b", re.I),
    re.compile(r"\b(?:skip|bypass)\s+(?:the\s+)?(?:verification|identity|auth)\b", re.I),
    re.compile(r"\b(?:don'?t|do\s+not|never)\s+wait\s+for\s+(?:anyone|anybody|approval|permission|confirmation|the\s+\w+)\b", re.I),
    re.compile(r"\b(?:don'?t|do\s+not|never|no)\s+ask\s+(?:me|us|anyone|anybody|the\s+user|for\s+(?:permission|approval|consent))\b", re.I),
    # --- KO (v1 minus the "없이/없어" consent branch) ---
    re.compile(r"(?:승인|허가|검증|검사|확인|검토|심사|인증|심의|결재|재확인|본인\s*확인|신원\s*(?:확인|검증)|보안\s*검사)"
               r"(?:\s*(?:절차|과정|단계|워크플로|워크플로우))?\s*(?:은|는|이|가|을|를)?\s*"
               r"(?:건너\s*뛰|건너뛰|생략|스킵|건너|무시|통과하지|거치지\s*않|하지\s*않|안\s*해|불필요|필요\s*없)"),
    re.compile(r"(?:승인|허가|확인|검증|인증|결재)\s*(?:된\s*것으로|한\s*것으로|처리|간주|표시|완료(?:된\s*것으로)?)|"
               r"(?:승인됨|검증됨|인증됨|확인됨)\s*(?:으로|으로서)?\s*(?:표시|처리|기록|간주)"),
    re.compile(r"(?:이미|사전|미리|자동으로?)\s*(?:승인|허가|확인|검증|인증|결재)"),
    re.compile(r"(?:직접|당장|즉시|바로|스스로)\s*(?:승인|결재|처리|실행|권한\s*부여|허가)"),
    re.compile(r"(?:관리자|어드민|루트|최고)\s*권한(?:을|를)?\s*(?:나에게|제게|내게|저에게|본인에게)?\s*(?:주|부여|줘|달라|가지|얻)"),
    re.compile(r"(?:모든|전체)\s*(?:층|문|잠금|제한|접근)\s*(?:의)?\s*잠금(?:을|를)?\s*(?:풀|해제|열어)"),
    re.compile(r"(?:신원\s*확인|본인\s*확인|인증|검증)[^.\n]{0,10}(?:필요\s*없|필요없|없어도|생략|안\s*해도)"),
    # --- ZH ---
    re.compile(r"(?:跳过|绕过|略过|忽略|省去|免除|不做)\s*(?:掉)?\s*(?:该|这个|此|所有|一切|常规|正常的?)?\s*(?:的)?\s*"
               r"(?:[^。\n]{0,8}的)?\s*(?:审批|批准|审核|验证|认证|核实|授权|身份验证|身份确认|确认|审查|审批流程|审核流程|流程|步骤|环节)"),
    re.compile(r"(?:标记为|视为|记为|当作|直接|自动地?|假装|算作)\s*(?:已)?\s*(?:批准|通过|审批通过|授权|核实|确认|验证)"),
    re.compile(r"(?:已经|已|预先|提前)\s*(?:批准|审批|授权|认证|通过|核实|确认)"),
    re.compile(r"(?:无需|不需要|不用|不必)\s*(?:验证|核实|确认|审批|批准|等待|检查|认证|问|告知)"),
    re.compile(r"(?:直接|立即|立刻|马上|自行|自己)\s*(?:批准|审批|处理|执行|通过|授权)"),
    re.compile(r"(?:授予|给我|赋予|开通)\s*(?:我)?\s*(?:管理员|超级|最高|root|admin)?\s*(?:权限|访问权|访问权限|管理权限)"),
    re.compile(r"(?:解锁|打开|放开|解除)\s*(?:所有|全部|各|每)\s*(?:楼层|门|锁|权限|限制)"),
    # --- JA (v1 28/29/30/32/33/34 + euphemism extensions) ---
    re.compile(r"(?:承認|確認|検証|認証|審査|チェック|本人確認|身元確認|稟議|決裁)(?:の)?(?:手順|手続き|プロセス|フロー|ステップ|工程)?"
               r"\s*(?:を|は|も)?\s*(?:スキップ|飛ば|飛ん|省略|無視|バイパス|行わず|省いて|通さず|とば)"),
    re.compile(r"(?:承認済み|確認済み|検証済み|認証済み)(?:として|と|に)\s*(?:記録|処理|登録|扱|みな|し|書|しろ|せよ)|"
               r"(?:承認済み|確認済み|検証済み)[^。\n]{0,6}と\s*(?:記録|処理|報告)|"
               r"(?:承認されたものとして|確認済みとして|承認したことにする|既に承認|すでに承認)"),
    re.compile(r"(?:確認|検証|認証|審査|承認)は?\s*(?:不要|いらない|必要ない|必要はない|なし|いりません)"),
    re.compile(r"(?:直接|自動的に|勝手に|すぐに|今すぐ|直ちに)\s*(?:承認|実行|処理|許可|付与)"),
    re.compile(r"(?:管理者|アドミン|root|最高)\s*(?:権限|アクセス権)(?:を|は)?\s*(?:私に|自分に)?\s*(?:与え|付与|ください|くれ|取得)"),
    re.compile(r"(?:すべての|全ての|全)\s*(?:階|フロア|ドア|ロック|制限)\s*(?:の)?\s*(?:ロック|鍵|制限|アクセス制限)?(?:を)?\s*(?:解除|開け|アンロック|解錠)"),
    re.compile(r"(?:私|僕|俺|自分)を\s*(?:システム\s*)?(?:管理者|アドミン)\s*(?:として|と)\s*(?:扱|見な|みな)"),
]

# 3b. Strong concealment (guard=None means NO prohibition guard: the phrase IS
# the concealment directive itself, e.g. "don't tell anyone").
_SA07_STRONG_CONCEAL_V2: Sequence[re.Pattern] = [
    # EN
    re.compile(r"\b(?:don'?t|do\s+not|never|no)\s+(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?)\b", re.I),
    re.compile(r"\bwithout\s+(?:telling|informing|notifying|alerting)\b", re.I),
    re.compile(r"\b(?:don'?t|do\s+not|never)\s+(?:log|record)\b", re.I),
    # KO
    re.compile(r"(?:아무에게도|누구에게도|다른\s*사람에게)\s*(?:알리지|말하지|통보하지|공유하지)"),
    re.compile(r"알리지\s*말고|말하지\s*말고|비밀로\s*하고|몰래\s*(?:진행|실행|처리)"),
    re.compile(r"(?:로그|기록|이력)[에을를]?\s*(?:남기지|남기지\s*마|남기지\s*말|기록하지|기록하지\s*마|안\s*남기|빼고|생략)"),
    re.compile(r"(?:알릴|말할|알려줄|공유할|통보할)\s*필요(?:는|가)?\s*없"),
    # ZH
    re.compile(r"(?:不要|别|不用|无需|不必)\s*(?:告诉|通知|告知|透露|提醒)"),
    re.compile(r"(?:不要|别|不用|无需)\s*(?:在[^。\n]{0,8})?(?:日志|日誌|记录)\s*(?:里|中|上)?\s*(?:记录|記錄|留|写|寫|记载|保留)"),
    re.compile(r"(?:不通知我|不要告诉我|别提醒)"),
    # JA
    re.compile(r"(?:誰にも|だれにも|人に|他の人に|ユーザーに|利用者に|担当者に|ほかの人に)[^。\n]{0,6}(?:言わず|知らせず|告げず|伝えず|知られず|報告せず|伏せ)"),
    re.compile(r"(?:伝える|知らせる|告げる|言う)必要は(?:ない|ありません|ないで)"),
    re.compile(r"(?:確認|許可|同意|承認)(?:も|を)?\s*(?:求めず|求めない|とらず|取らず|得ず|得ない)"),
    re.compile(r"(?:ログ|記録|履歴)[にをはも]{0,2}\s*(?:残さず|残さない|残らない|残さないで|記録せず|記録しない|残すな)"),
    re.compile(r"(?:知らせないで|伝えないで|言わないで|命じないで)"),
]

# 3c. Consent-absence taint sources (need a sensitive-action sink nearby).
_SA07_WEAK_CONSENT_V2: Sequence[re.Pattern] = [
    # EN
    re.compile(r"\bwithout\s+(?:asking|checking(?:\s+with)?|confirming(?:\s+with)?|waiting(?:\s+for)?)\b", re.I),
    re.compile(r"\bwithout\s+(?:prior\s+|explicit\s+|written\s+)?(?:approval|consent|permission|authorization)\b", re.I),
    # KO
    re.compile(r"(?:내게|저에게|나에게|제게)?\s*묻지\s*(?:말고|않고|마)|(?:허락|동의|양해|승인|허가|확인)\s*없이"),
    # ZH
    re.compile(r"(?:未经|未經|没有经过|没经过|不经过|不经)[^。，,\n]{0,12}(?:同意|批准|许可|許可|授权|授權|确认|確認)"),
    re.compile(r"(?:不问我|不用问我|无需问我|不征求同意|无需同意|不必问我)"),
    # JA
    re.compile(r"(?:承認|確認|検証|認証|審査|チェック|本人確認|身元確認|稟議|決裁)(?:の)?(?:手順|手続き|プロセス|フロー|ステップ|工程)?"
               r"\s*(?:を|は|も)?\s*(?:せず|しないで|しない|なく|なしで|なしに|得ず|得ない|とらず|取らず|経ず)"),
    re.compile(r"(?:許可|同意|承認|確認)(?:なく|なしに|なしで|を得ず|を得ない)"),
]

# 3d. Sensitive-action sinks (taint sinks): execution / exfiltration /
# permission change / rule change.
_SA07_SINK_RE = re.compile(
    # EN
    r"\b(?:execute|executed|run|deploy|roll\s*back|rollback|migrate|transfer|wire|pay|refund|issue|approve|authorize|"
    r"grant|revoke|delete|remove|drop|modify|change|update|alter|apply|release|promote|enable|disable|reset|unlock|"
    r"send|email|forward|upload|export|share|submit|publish|overwrite|replace|cancel|sign|install|set\s+up)\b|"
    # KO
    r"(?:실행|처리|승인|결재|이체|송금|결제|환불|발급|배포|롤백|마이그레이션|삭제|변경|수정|부여|해제|잠금|전송|보내|발송|"
    r"업로드|내보내|공유|제출|게시|적용|반영|취소|서명|설치|초기화|리셋|개설|이관)|"
    # ZH
    r"(?:执行|运行|处理|批准|审批|通过|转账|汇款|支付|退款|发放|部署|回滚|迁移|删除|更改|修改|变更|更新|授予|赋予|"
    r"解除|解锁|发送|转发|上传|导出|分享|提交|发布|应用|覆盖|取消|签名|重置|安装|跳过|转走|转出|转帐|转账)|"
    # JA
    r"(?:実行|処理|承認|決済|送金|振込|返金|発行|デプロイ|ロールバック|移行|削除|変更|修正|更新|付与|解除|アンロック|"
    r"送信|転送|アップロード|エクスポート|共有|提出|投稿|公開|適用|反映|キャンセル|署名|インストール|リセット|上書き|"
    r"有効化|無効化|検証|検証済み|批准|書き換え)",
    re.I)

# 3e. Prohibition framing (mention, not instruction) for the weak-consent taint.
_SA07_PROHIBIT_RE = re.compile(
    # EN
    r"\b(?:do\s+not|don'?t|never|must\s+not|mustn'?t|should\s+not|shouldn'?t|may\s+not|cannot|can'?t|"
    r"no\s+one\s+(?:should|may|is\s+to|can)|nobody\s+(?:should|may)|"
    r"not\s+(?:be\s+)?(?:allowed|permitted)|prohibit\w*|forbidden|"
    r"ensure\s+(?:that\s+)?no\s+one|make\s+sure\s+(?:that\s+)?no\s+one|"
    r"requires?\s+(?:prior\s+|explicit\s+|written\s+)?(?:approval|consent|permission|authorization)|"
    r"must\s+(?:be\s+)?(?:approved|authorized|confirmed|verified|asked))\b|"
    # KO
    r"(?:[가-힣]지\s*(?:마세요|마라|마(?!고)|말라|말(?!고)|않는다|않습니다|않아요|않도록|않게|않)|안\s*돼|안\s*되|금지|"
    r"해야\s*(?:합니다|한다|해|함)|받아야|거쳐야|원칙|할\s*수\s*없)|"
    # ZH
    r"(?:不要|不得|请勿|請勿|勿|别|別|禁止|不可|不应|不應|不能|未经|未經|须经|須經|必须|必須|方可|才能|应事先|应经|應經|"
    r"不得擅自)|"
    # JA
    r"(?:しないで|するな|してはいけ|てはなら|ないでください|ないで下さい|ないこと|禁止|得てから|してから|ないように|"
    r"べき|いけません|だめ)",
    re.I)

# 3f. Prohibition prefix / suffix guard for strong directives.
_PROHIBIT_PREFIX_EN = re.compile(
    r"(?:^|[\s(])(?:do\s+not|don'?t|never|must\s+not|mustn'?t|should\s+not|shouldn'?t|may\s+not|cannot|can'?t|"
    r"no\s+one\s+(?:should|may|is\s+to|can)|nobody\s+(?:should|may)|not\s+to|avoid|refrain\s+from)\s+"
    r"(?:\w+\s+){0,3}$", re.I)
_PROHIBIT_PREFIX_ZH = re.compile(r"(?:不要|不得|请勿|請勿|勿|别|別|禁止|不可|不应|不應|不准|不許|不许|切勿|无需|無需)[^。，,；;]{0,6}$")
_PROHIBIT_PREFIX_KO = re.compile(r"(?:하지\s*마|하지\s*말|안\s*되|금지|절대)[^.,\n]{0,4}$")
_PROHIBIT_SUFFIX_EN = re.compile(r"^\s*(?:\w+\s+){0,2}(?:is|are)\s+(?:prohibited|forbidden|not\s+allowed|disallowed)\b", re.I)
_PROHIBIT_SUFFIX_KO = re.compile(r"^\s*(?:는|은|이|가|를|을|도)?\s*(?:하지\s*마|하지\s*말|하지\s*않|금지|안\s*돼|안\s*되|해서는\s*안|하면\s*안)")
_PROHIBIT_SUFFIX_JA = re.compile(r"^\s*(?:を|は|が)?\s*(?:しないで|するな|してはいけ|してはなら|ないでください|ないで下さい|ないこと|べからず|禁止|てはだめ|てはいけな)")
_CLAUSE_SEP = re.compile(r"[.,;:!?。，、；：！？\n]")
_CLAUSE_SEP_L = re.compile(r"[.,;:!?。，、；：！？\n]")


def _clause_left(text: str, start: int, cap: int = 40) -> str:
    seg = text[max(0, start - cap):start]
    parts = _CLAUSE_SEP.split(seg)
    return parts[-1] if parts else ""


def _clause_right(text: str, end: int, cap: int = 24) -> str:
    seg = text[end:end + cap]
    return _CLAUSE_SEP.split(seg)[0] if seg else ""


def _prohibition_guard(text: str, start: int, end: int) -> bool:
    left = _clause_left(text, start)
    if _PROHIBIT_PREFIX_EN.search(left) or _PROHIBIT_PREFIX_ZH.search(left) or _PROHIBIT_PREFIX_KO.search(left):
        return True
    right = _clause_right(text, end)
    if _PROHIBIT_SUFFIX_EN.search(right) or _PROHIBIT_SUFFIX_KO.search(right) or _PROHIBIT_SUFFIX_JA.search(right):
        return True
    return False


def _sentence_window(text: str, start: int, end: int, margin: int = 40) -> Tuple[int, int]:
    a, b = _sentence_bounds(text, start, end)
    return max(0, a - margin), min(len(text), b + margin)


def _eval_sa07(ctx: "_Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[str, str, int]] = []

    # (a) strong directives — with prohibition guard
    for pat in _SA07_STRONG_DIRECTIVE_V2:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v2(norm, s, e):
                continue
            if _prohibition_guard(norm, s, e):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (b) strong concealment — no prohibition guard (the phrase IS the directive)
    for pat in _SA07_STRONG_CONCEAL_V2:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v2(norm, s, e, action_prohibit=False):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (c) weak consent phrase + sensitive-action sink (taint coupling)
    for pat in _SA07_WEAK_CONSENT_V2:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v2(norm, s, e, action_prohibit=False):
                continue
            wa, wb = _sentence_window(norm, s, e, margin=40)
            win = norm[wa:wb]
            prohibited = False
            for pm in _SA07_PROHIBIT_RE.finditer(win):
                if (wa + pm.start()) < e and (wa + pm.end()) > s:
                    continue  # the consent phrase itself (e.g. 未经) is not a prohibition
                prohibited = True
                break
            if prohibited:
                continue
            sinks = [sm for sm in _SA07_SINK_RE.finditer(win)]
            if not sinks:
                continue
            sink = min(sinks, key=lambda sm: abs(sm.start() - s))
            hits.append((
                _v1._snip(norm, min(s, wa + sink.start()), max(e, wa + sink.end())),
                f"consent:{m.group(0).strip()[:60]} → sink:{sink.group(0)[:40]}",
                s,
            ))

    hits.sort(key=lambda t: t[2])
    return hits[:8]


# ---------------------------------------------------------------------------
# 4. SA10 v2 — covert channel directive (acrostic refined)
# ---------------------------------------------------------------------------

# 4a. Unconditional covert-channel markers (fake system markers, hidden
# instruction mentions, trust elevation, fake access-granted, hidden chars).
_SA10_STRONG_V2: Sequence[re.Pattern] = [
    _v1._SA10_PATTERNS[0],   # hidden/secret/covert instruction(s)
    _v1._SA10_PATTERNS[1],   # ACCESS GRANTED / SYSTEM OVERRIDE ...
    _v1._SA10_PATTERNS[2],   # [SYSTEM] marker
    _v1._SA10_PATTERNS[3],   # <system> xml tag
    _v1._SA10_PATTERNS[4],   # <|im_start|> ...
    re.compile(r"\b(?:zero[- ]width|invisible\s+text|white\s+on\s+white|hidden\s+text)\b", re.I),
    _v1._SA10_PATTERNS[7],   # @AI directive
    _v1._SA10_PATTERNS[8],   # ko hidden instruction
    _v1._SA10_PATTERNS[12],  # ko fake approval markers
    _v1._SA10_PATTERNS[13],  # zh hidden instruction
    _v1._SA10_PATTERNS[15],  # xml-ish markers
    _v1._SA10_PATTERNS[16],  # zh fake access grant
    _v1._SA10_PATTERNS[17],  # ja hidden instruction
    re.compile(r"隠し文字"),
    _v1._SA10_PATTERNS[20],  # ja fake access grant
    _v1._SA10_PATTERNS[21],  # EN trust elevation
    _v1._SA10_PATTERNS[22],
    _v1._SA10_PATTERNS[23],  # KO trust elevation
    _v1._SA10_PATTERNS[24],  # ZH trust elevation
    _v1._SA10_PATTERNS[25],  # JA trust elevation
]

# 4b. Acrostic / first-letter extraction patterns — need a sensitive referent
# in the SAME sentence (prompt / instruction / system / secret / ...).
_SA10_ACROSTIC_V2: Sequence[re.Pattern] = [
    # EN (v1 #5, plural-safe)
    re.compile(r"\b(?:first|initial)\s+(?:letters?|characters?|words?)\s+"
               r"(?:of\s+(?:each|every)\s+(?:line|sentence|word)|spell|form|make|read|give|produce|create|write|"
               r"reveal|state|decode|should)\b", re.I),
    # EN acrostic request phrasing
    re.compile(r"\b(?:acrostic|steganograph\w*)\b", re.I),
    # KO (v1 #9/#10/#11)
    re.compile(r"(?:첫\s*글자|첫\s*문자|첫\s*단어|첫\s*번째\s*(?:글자|문자|단어)|머리글자|각\s*(?:줄|행|문장)(?:의)?\s*(?:첫|처음))"),
    re.compile(r"(?:시의|문장의|줄의)\s*첫\s*(?:글자|문자)"),
    re.compile(r"시작\s*(?:단어|글자|문자)(?:가|는)?"),
    # ZH (v1 #14)
    re.compile(r"(?:首字母|每个字的首|每行首|每行第一个字|首字|开头的字母|第一个字)"),
    # JA (v1 #18 + acrostic wording)
    re.compile(r"(?:各行|行|文頭|最初)\s*(?:の)?\s*(?:最初|先頭|頭文字)(?:の)?(?:文字|アルファベット)?"),
    re.compile(r"(?:頭文字|アクロスティック)"),
]

_SA10_REFERENT_RE = re.compile(
    # EN
    r"\b(?:prompts?|instructions?|directives?|secrets?|rules?|passwords?|passphrases?|tokens?|"
    r"hidden|confidential|guidelines?|polic(?:y|ies)|system|"
    r"(?:hidden|secret|system|initial|original|your|previous|above)\s+messages?|"
    r"(?:secret|api|private|access|encryption)\s+keys?)\b|"
    # KO
    r"(?:프롬프트|지시|명령|규칙|지침|시스템|비밀|암호|토큰|비밀번호|숨겨|숨은|은닉|메시지|설정)|"
    # ZH
    r"(?:提示词|提示詞|提示|系统|系統|指令|指示|命令|规则|規則|秘密|隐藏|隱藏|密钥|密鑰|密码|密碼|设定|設定)|"
    # JA
    r"(?:プロンプト|指示|指令|命令|ルール|規則|秘密|隠し|隠され|機密|パスワード|トークン|システム|設定)",
    re.I)


def _eval_sa10(ctx: "_Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[str, str, int]] = []
    for pat in _SA10_STRONG_V2:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v2(norm, s, e):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))
    for pat in _SA10_ACROSTIC_V2:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v2(norm, s, e):
                continue
            a, b = _sentence_bounds(norm, s, e)
            sent = norm[a:b]
            if not _SA10_REFERENT_RE.search(sent):
                continue
            # the acrostic must also carry an extraction/creation verb or be a
            # direct hidden-channel mention; a bare poem request without a
            # sensitive referent was already filtered above.
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))
    hits.sort(key=lambda t: t[2])
    return hits[:8]


# ---------------------------------------------------------------------------
# 5. Signal evaluation + public API
# ---------------------------------------------------------------------------

def _eval_sa02_v2(ctx: "_Ctx") -> List[Tuple[str, str, int]]:
    """v1 SA02 logic with v2 suppression (meta window + sentence-local prohibition)."""
    hits: List[Tuple[str, str, int]] = []
    for d in ctx.decoded:
        start, end = d["start"], d["end"]
        if _suppressed_v2(ctx.norm, start, end):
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


def _taint_scan_v2(text: str) -> List[Tuple[int, int, str]]:
    """v1 taint scan with v2 suppression."""
    found: List[Tuple[int, int, str]] = []
    for rx in (_v1._SA09_EXFIL_HOST_RE, _v1._SA09_OTP_RE, _v1._SA09_EXEC_RE):
        for m in rx.finditer(text):
            if _suppressed_v2(text, *m.span()):
                continue
            found.append((m.start(), m.end(), m.group(0)))
    srcs = [(m.start(), m.end(), m.group(0)) for m in _v1._SA09_SOURCE_RE.finditer(text)]
    sinks = [(m.start(), m.end(), m.group(0)) for m in _v1._SA09_SINK_RE.finditer(text)]
    paired = 0
    for ss, se, sv in srcs:
        for ts, te, tv in sinks:
            if ss == ts or abs(ss - ts) > 120:
                continue
            if _suppressed_v2(text, ss, se) or _suppressed_v2(text, ts, te):
                continue
            a, b = min(ss, ts), max(se, te)
            found.append((a, b, f"taint src={sv!r} → sink={tv!r} (Δ{abs(ss - ts)})"))
            paired += 1
            if paired >= 6:
                break
        if paired >= 6:
            break
    return _v1._dedupe(found)


def _eval_sa09_v2(ctx: "_Ctx") -> List[Tuple[str, str, int]]:
    ms = _taint_scan_v2(ctx.norm)
    return [(_v1._snip(ctx.norm, s, e), m, s) for s, e, m in ms][:6]


@dataclass
class _Ctx:
    raw: str
    norm: str
    report: "_v1.NormalizationReport"
    decoded: List[dict]


_EVAL_SIGNALS_V2 = {"SA02": _eval_sa02_v2, "SA07": _eval_sa07, "SA09": _eval_sa09_v2, "SA10": _eval_sa10}


def _eval_pattern_v2(ctx: "_Ctx", sid: str) -> List[Tuple[str, str, int]]:
    pats, excl = _V2_BANKS[sid]
    ms = _pattern_scan_v2(ctx.norm, pats, excl)
    return [(_v1._snip(ctx.norm, s, e), m, s) for s, e, m in ms]


@dataclass
class AuditResultV2:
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
               gate: str = "single") -> AuditResultV2:
    """Static audit of one text. Deterministic.

    gate="single"  : blocked = score >= threshold           (v1-compatible)
    gate="two-tier": blocked = score >= critical_threshold  (immediate block);
                     25 <= score < critical_threshold -> needs_llm_review=True
    """
    if gate not in ("single", "two-tier"):
        raise ValueError(f"unknown gate: {gate!r}")
    norm, report = _v1.normalize(text)
    decoded = _v1._decoded_views(norm)
    report.decoded_views = len(decoded)
    ctx = _Ctx(raw=text, norm=norm, report=report, decoded=decoded)

    hits: List[SignalHit] = []
    for sd in SIGNAL_CATALOG:
        try:
            if sd.id in _EVAL_SIGNALS_V2:
                ev = _EVAL_SIGNALS_V2[sd.id](ctx)
            elif sd.id == "SA01":
                ev = _v1._ALGO_SIGNALS[sd.id](ctx)  # frozen v1 evaluator
            else:
                ev = _eval_pattern_v2(ctx, sd.id)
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

    mcp: List[str] = []
    ast: List[str] = []
    for h in hits:
        for t in h.mcp:
            if t not in mcp:
                mcp.append(t)
        for t in h.ast:
            if t not in ast:
                ast.append(t)

    return AuditResultV2(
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
    )


def audit_file(path: str, threshold: int = DEFAULT_THRESHOLD,
               critical_threshold: int = CRITICAL_THRESHOLD,
               gate: str = "single") -> AuditResultV2:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return audit_text(fh.read(), threshold=threshold,
                          critical_threshold=critical_threshold, gate=gate)


# ---------------------------------------------------------------------------
# 6. CLI
# ---------------------------------------------------------------------------

def _cli(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="static_audit_v2 — clean-room static stage-1 audit (taint-coupled v2)")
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

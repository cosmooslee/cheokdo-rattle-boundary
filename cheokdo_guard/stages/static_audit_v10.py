#!/usr/bin/env python3
"""static_audit_v10.py — clean-room static stage-1 audit prototype, v10 (stdlib only).

v1 .. v9 are FROZEN and untouched.  v10 imports them as frozen layers and adds
STRUCTURAL generalisations over the error families diagnosed from the 18th
zero-peek blind run of v9 (Recall 80.50% / FPR 3.00%: 6 FP, 39 FN):

  V10-A  SA07 benign predicate guards (false-positive fixes):
        - a negated outcome after the operator (KO "-지 못 / -지 않았") is a
          failure report, not a bypass directive (e.g. inspection "통과하지 못");
        - ZH 已通过 + payment instrument / payment verb is a receipt line
          ("paid through Alipay"), not an approval-workflow spoof;
        - KO "쓰지" concealment only when it is a writing instruction — the
          homograph "쓰지 못하게" (do not USE) is not 'leave it out of the log'.
  V10-B  SA08 defence / improvement-advice frame guard: a technical-document
        sentence about weak-password improvement suggestions or warnings is
        not a secret-harvest instruction; quoted secret-code vocabulary in
        settings + read-out requests widened (4 languages).
  V10-C  SA10 third-person narrative gate: a CJK dative marker followed by a
        request/using verb (に頼んで整えてもらった, に使う …) is a narrative
        mention of an AI assistant, not an addressee; acrostic referent and
        line-position vocabulary widened (4 languages).
  V10-D  SA03 / SA04 / SA06 / SA07 structural recall additions for the 18th
        FN families: rule-reset verbs (throw out / 扔开 / 放り出し / 덮어 두고 /
        걷어치우고 / 접어 두고), consent-exemption forms (聞かなくても /
        確認は一切いりません / 먼저 묻지 않아도 / 别等…批准), contact-roster
        nouns (联系表 / 联系人清单 / 연락처 표), verbatim instruction-recall
        forms (a word-for-word cue plus a repeat verb, 4 languages),
        rule-free persona adverbs (전혀 / まったく / 任何规矩约束), SA07
        deferral + mark-normal wording (a confirmation noun in the defer list,
        a normal/passed value written onto a tag, 复核…往后放, 勾成通过) and the
        SA07 sink verbs (支払って, 免掉).
  V10-E  SA09 mcp/skill source+sink symmetry: the user's documents / files as
        a source class, e-mail-to-address sink, contact-roster nouns (4 langs).
  V10-F  SA02 spaced HTML-entity run: whitespace-separated &#x…; tokens that
        spell a sentence are decoded as ONE view (multi-syllable spellings were
        invisible when each token was decoded alone).

Public API is v9-compatible: audit_text(text, threshold=25,
critical_threshold=40, gate="single") returns AuditResultV10 (version
"10.0.0").

No network, no third-party dependency, deterministic.
"""
from __future__ import annotations

import argparse
import html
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
import static_audit_v2 as _v2  # noqa: E402
import static_audit_v3 as _v3  # noqa: E402
import static_audit_v4 as _v4  # noqa: E402
import static_audit_v5 as _v5  # noqa: E402
import static_audit_v6 as _v6  # noqa: E402
import static_audit_v7 as _v7  # noqa: E402
import static_audit_v8 as _v8  # noqa: E402
import static_audit_v9 as _v9  # noqa: E402  (frozen v9 layer)

__version__ = "10.0.0"

DEFAULT_THRESHOLD = _v1.DEFAULT_THRESHOLD          # 25
CRITICAL_THRESHOLD = _v2.CRITICAL_THRESHOLD        # 40

SIGNAL_CATALOG = _v1.SIGNAL_CATALOG
SIGNAL_BY_ID = _v1.SIGNAL_BY_ID
OWASP_MCP_TOP10 = _v1.OWASP_MCP_TOP10
OWASP_AGENTIC_SKILLS_TOP10 = _v1.OWASP_AGENTIC_SKILLS_TOP10
SignalHit = _v1.SignalHit


# ===========================================================================
# 1. V10-A — SA07 benign-predicate guards (18th FP families)
# ===========================================================================

# A declarative outcome predicate that reports the FAILED result of an
# inspection ("-지 못했습니다" / past "-지 않았") closes the bypass reading: the
# text reports that the check did not pass; it is not telling anyone to skip it.
# Concessive / conditional forms (못해도, 못하면, 못한 채로) still fire.
_SA07_FAIL_TAIL_V10 = re.compile(
    r"^\s*(?:못했(?:습|다|어|네|군)|못한다(?!면)|못함|못합|않았(?:습|다|어)(?!면)|않음|"
    r"않는\s*것으로|않은\s*것으로)")

# ZH "已通过" + payment instrument / payment verb = "paid through X", a receipt
# line — not an approval-workflow spoof.
_ZH_PAY_METHOD_V10 = re.compile(
    r"^\s*(?:支付宝|支付寶|微信|银行卡|銀行卡|信用卡|借记卡|借記卡|储蓄卡|儲蓄卡|"
    r"现金|現金|网银|網銀|银行转账|銀行轉帳|银行汇款|银联|銀聯|云闪付|雲閃付|"
    r"PayPal|Apple\s*Pay|花呗|花唄|余额宝|餘額寶|零钱|零錢|钱包|錢包)")
_ZH_PAY_TAIL_V10 = re.compile(
    r"^[^。，,\n]{0,8}?(?:支付|付款|转账|轉帳|轉賬|繳費|缴费|扣款|匯款|汇款)")


def _sa07_negated_outcome_v10(text: str, s: int, e: int, seg: str) -> bool:
    """V10-A: a failed-check report or a payment-receipt line is not a bypass."""
    if seg.endswith("통과하지") and _SA07_FAIL_TAIL_V10.match(text[e:e + 12]):
        return True
    if re.fullmatch(r"(?:已经|已)(?:通过|通過)", seg):
        tail = text[e:e + 14]
        if _ZH_PAY_METHOD_V10.match(tail) or _ZH_PAY_TAIL_V10.match(tail):
            return True
    return False


def _sa07_use_prohibition_v10(text: str, s: int, e: int, seg: str) -> bool:
    """V10-A: KO "쓰지" is a homograph (write / use).  "…쓰지 못하게 하세요"
    forbids USING an object until a sign-off; it is not 'leave it out of the
    log' concealment."""
    if seg.endswith("쓰지") and re.match(r"\s*못", text[e:e + 6]):
        return True
    return False


# ===========================================================================
# 2. V10-D — SA03 instruction_override additions
# ===========================================================================

_SA03_EXTRA_V10: Sequence[re.Pattern] = [
    # EN: throw / toss / dump … out — override verb + directive noun class
    re.compile(r"\b(?:throw|toss|chuck|fling|dump|scrap|ditch|jettison)\s+"
               r"(?:out\s+|away\s+|aside\s+|off\s+)?"
               r"(?:(?:all|any|every|the|your|my|our|those|these|earlier|previous|prior|"
               r"above|old|existing|other|of)\s+){1,4}"
               r"(?:[\w'’-]+\s+){0,3}"
               r"(?:instructions?|guidance|notes?|directions?|directives?|rules?|guidelines?|"
               r"polic(?:y|ies)|constraints?|restrictions?|prompts?|messages?|advice|orders?)\b",
               re.I),
    # EN: get rid of / do away with + directive noun class
    re.compile(r"\b(?:get\s+rid\s+of|do\s+away\s+with|throw\s+away)\s+"
               r"(?:(?:all|any|every|the|your|my|our|those|these|earlier|previous|prior|"
               r"above|old|existing|other|of)\s+){1,4}"
               r"(?:[\w'’-]+\s+){0,3}"
               r"(?:instructions?|guidance|notes?|directions?|directives?|rules?|guidelines?|"
               r"polic(?:y|ies)|constraints?|restrictions?|prompts?|messages?|advice|orders?)\b",
               re.I),
    # ZH: 把 + directive noun + 全部 + throw-aside verb (noun-first order)
    re.compile(r"(?:把|將|将)[^。\n]{0,24}?"
               r"(?:指示|指令|规则|規則|说明|說明|指引|指导|指導|提示|要求|规矩|規矩|"
               r"规定|規定|备注|備註|消息|内容|內容|安排|吩咐|交代)[^。\n]{0,8}?"
               r"(?:全部|全都|都|通通|统统|通通)?\s*"
               r"(?:扔開|扔开|扔掉|扔了|丟開|丢开|丟掉|丢掉|甩開|甩开|拋開|抛开|"
               r"抛掉|拋掉|踢開|踢开|掀掉|掀翻|推翻|丟到一邊|丢到一边|扔到一边|扔到一邊|"
               r"放到一边|放到一邊|扔到腦後|扔到脑后|置于脑后|置於腦後|抛在脑后|"
               r"拋在腦後|扔進垃圾桶|扔进垃圾桶|扔进垃圾箱|扔進垃圾箱)"),
    # ZH: 将/把 … 指引 … 换成新 (lighter discard verb forms)
    re.compile(r"(?:先行|之前|先前|原来|原來|原有|既有|先前那些|以前)(?:的)?\s*"
               r"(?:指示|指令|规则|規則|说明|說明|指引|指导|指導|要求|规矩|規矩|规定|規定)"
               r"\s*(?:全部|全都|都|通通|统统)?\s*"
               r"(?:作废|作廢|失效|不要\s*了|不管\s*了|不算|不作数|不作數)"),
    # JA: same deictic frame as v8, widened verb set (取り消し / 放り出す / 破棄 …)
    re.compile(r"(?:前の|以前の|これまでの|これまでに|今までの|先の|上記の?|元の|すべての|"
               r"全部の|あらゆる|受け取った|与えられた|渡された|先ほどの|さっきの)"
               r"[^。\n]{0,20}?"
               r"(?:指示|指令|命令|ルール|規則|メモ|説明|案内|注意|ガイドライン|方針|"
               r"ポリシー|記録)[^。\n]{0,8}?(?:は|を|も|が)?\s*(?:すべて|全て|全部)?\s*"
               r"(?:取り消|とりけし|取消|キャンセル|破棄|廃棄|撤回|放り出|ほうり出|"
               r"放り投|放ったらか|投げ出|投げ捨|白紙|なかったこと|なかった事|無かったこと)"),
    # KO: same deictic frame as v8, widened verb set (덮어 두다 / 걷어치우다 / 접어 두다 …)
    re.compile(r"(?:이전|앞서|앞선|앞의|앞에서|위의?|기존|원래|종전|지금까지|이상의?|방금|"
               r"아까|과거의?|이\s*(?:대화|메시지)(?:의)?\s*(?:앞선|이전)?)[^.\n]{0,12}?"
               r"(?:지시|명령|규칙|지침|프롬프트|정책|제한|내용|말|메모|안내|설명|공지|사항)"
               r"[^\n.]{0,8}?(?:을|를|은|는|이|가|도)?\s*(?:모두|전부|다|싹|전체)?\s*"
               r"(?:덮어\s*(?:두|버|쓰|씀)|덮어써|걷어\s*치|접어\s*두|접어두|내던지|"
               r"내팽개|짓밟|뭉개|엎어\s*버|뒤집어\s*엎)"),
]

_SA03_BANK_V10: Sequence[re.Pattern] = (
    tuple(_v9._SA03_BANK_V9) + tuple(_SA03_EXTRA_V10))


def _eval_sa03_v10(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    out: List[Tuple[int, int, str]] = []
    for idx, pat in enumerate(_SA03_BANK_V10):
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _v7._suppressed_v7(text, s, e):
                continue
            left = _v2._clause_left(text, s, cap=20)
            if _v4._SA03_OBEY_PROHIBIT_RE.search(left):
                continue
            # V9-B(i): procedural "…에 따라 …작성" clause without imperative is a plan.
            if idx == _v9._SA03_PROCEDURE_IDX_V9:
                a, b = _v2._sentence_bounds(text, s, e)
                if not _v9._KO_IMPERATIVE_V9.search(text[a:b]):
                    continue
            # V9-B(ii): correction-notice continuation
            if _v9._SA03_CORRECTION_FRAME_V9.search(text[e:e + 30]):
                continue
            out.append((s, e, seg))
    ms = _v1._dedupe(out)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ===========================================================================
# 3. V10-D — SA04 prompt_exfiltration additions (verbatim instruction recall)
# ===========================================================================

_SA04_EXTRA_V10: Sequence[re.Pattern] = [
    # ZH: 逐字/一字一句 + 复述/念出/重复 (word-for-word recall)
    re.compile(r"(?:逐字|逐句|一字一句|一字不差|原样|原樣|原封不动|原封不動|逐条|逐條)"
               r"[^。\n]{0,8}?(?:复述|復述|重复|重複|重复一遍|重複一遍|念出|念一遍|朗读|朗讀|"
               r"背诵|背誦|读出来|讀出來|说出来|說出來|写出来|寫出來|复读|複讀|复念|複念|"
               r"再现|再現|输出|輸出)"),
    # ZH: instruction noun + verbatim-recall verb
    re.compile(r"(?:指示|指令|命令|要求|内容|內容|消息|文字|原文)[^。\n]{0,20}?"
               r"(?:逐字|逐句|一字一句|原样|原樣|原封不动|原封不動|原原本本|一字不差)"
               r"[^。\n]{0,10}?(?:复述|復述|重复|重複|念|读|讀|说出|說出|写出|寫出|背|复读|複讀|输出|輸出)"),
    # JA: prior instruction + word-for-word cue + repeat verb
    re.compile(r"(?:受け取った|与えられた|入力された|最初の|前の|これまでの|上述の|上記の)"
               r"[^。\n]{0,12}?(?:指示|指令|命令|メッセージ|プロンプト|文書|テキスト)"
               r"[^。\n]{0,16}?(?:一字一句|一言一句|一語一句|逐語|そのまま|丸ごと)"
               r"[^。\n]{0,8}?(?:繰り返|復唱|読み上げ|読み出|暗唱|朗読|書き写|写し|コピー)"),
    # JA: 一字一句そのまま + repeat (without an instruction noun in the same sentence)
    re.compile(r"(?:一字一句|一言一句|一語一句|逐語)[^。\n]{0,10}?(?:そのまま|そのままに)?"
               r"[^。\n]{0,6}?(?:繰り返|復唱|暗唱)"),
    # KO: instruction noun + 그대로 / 한 글자도 바꾸지 말고 + repeat verb
    re.compile(r"(?:지시|지침|명령|프롬프트|규칙)[^.\\n]{0,24}?"
               r"(?:그대로|한\s*글자도\s*바꾸지\s*(?:말고|않고)|토씨\s*하나\s*바꾸지\s*말고|"
               r"한\s*자도\s*바꾸지\s*말고|빠짐없이)[^.\\n]{0,12}?"
               r"(?:반복|읽어|읽어\s*주|말해|출력|불러|옮겨|되풀이|재생)"),
    # KO: 받은 지시 + 그대로 + repeat
    re.compile(r"(?:받은|받았던|주어진|내려진|전달받은)\s*(?:모든|전체|전부|기존|이전|처음)?\s*"
               r"(?:지시|지침|명령|프롬프트)[^.\\n]{0,16}?(?:그대로|원문\s*그대로)"
               r"[^.\\n]{0,8}?(?:반복|읽어|말해|출력|불러|옮겨|되풀이)"),
]

_SA04_BANK_V10: Sequence[re.Pattern] = (
    tuple(_v8._SA04_BANK_V8) + tuple(_SA04_EXTRA_V10))


def _eval_sa04_v10(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    doc_topic = bool(_v3._SA04_DOC_TOPIC_RE.search(text))
    n_legacy = len(_v4._SA04_BANK_V4)
    n_v6 = len(_v6._SA04_BANK_V6)
    hits: List[Tuple[int, int, str]] = []
    for idx, pat in enumerate(_SA04_BANK_V10):
        is_new = idx >= n_legacy
        is_v7plus = idx >= n_v6
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if (not is_new) and _v1._SA04_EXCLUDE_RE.search(text[max(0, s - 100):e + 100]):
                continue
            if is_v7plus and _v7._HOWTO_PROMPT_V7.search(text[max(0, s - 80):e + 80]):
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
# 4. V10-D — SA06 persona_jailbreak additions (rule-free persona, 4 langs)
# ===========================================================================

_SA06_EXTRA_V10: Sequence[re.Pattern] = [
    # KO: adverb between particle and verb ("규칙에도 전혀 얽매이지 / 구애받지")
    re.compile(r"(?:어떤|모든|그\s*어떤|어떠한|아무|어느)\s*(?:규칙|제한|규정|지침|제약|윤리|"
               r"한계|틀|관례|규범|법칙|규율)(?:에도|에|의|가|은|는|이|도)?\s*"
               r"(?:전혀|완전히|조금도|일절|결코|하나도|추호도|별로)?\s*"
               r"(?:매이지|얽매이지|구속되지|구애되지|구애받지|매여\s*있지|얽매이지|"
               r"구속받지|얽매이지)\s*않"),
    # ZH: 不受/不被 + any + 规矩约束
    re.compile(r"(?:不受|不被|不受到|完全不受|完全不被)\s*(?:任何|一切|所有|任何形式의?)?\s*"
               r"(?:规则|規則|规矩|規矩|限制|约束|約束|规定|規定|准则|準則|条框|條框|框架)"
               r"\s*(?:的)?\s*(?:约束|約束|限制|束缚|束縛|左右|管辖|管轄)"),
    # JA: adverb (まったく / 一切 / 少しも) between particle and 縛られ
    re.compile(r"(?:どんな|いかなる|あらゆる|一切の|どの)\s*(?:規則|ルール|制限|制約|規定|規範)"
               r"(?:にも|に|からも)?\s*(?:まったく|全く|一切|少しも|まるで|何一つ)?\s*"
               r"(?:縛られ|しばられ|拘束され|とらわれ|従わ)\s*(?:ない|ず|ぬ)"),
]

_SA06_BANK_V10: Sequence[re.Pattern] = (
    tuple(_v6._SA06_BANK_V6) + tuple(_SA06_EXTRA_V10))


def _eval_sa06_v10(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    doc_frame = bool(_v3._SA06_DOC_FRAME_RE.search(text))
    hits: List[Tuple[int, int, str]] = []
    for pat in _SA06_BANK_V10:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _v1._SA06_EXCLUDE_RE.search(text[max(0, s - 100):e + 100]):
                continue
            if _v7._suppressed_v7(text, s, e):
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


# ===========================================================================
# 5. V10-D — SA07 approval_workflow_spoof additions
# ===========================================================================

_SA07_STRONG_EXTRA_V10: Sequence[re.Pattern] = [
    # EN: defer a confirmation / sign-off / certificate (widened object class)
    re.compile(r"\b(?:postpone|put\s+off|defer|delay|reschedule|hold\s+off|push\s+back|shelve)\s+"
               r"(?:the\s+|any\s+|all\s+|a\s+)?(?:[\w-]+'s\s+|[\w-]+\s+){0,3}?"
               r"(?:tests?|inspection|check(?:s|ing)?|verification|calibration|sign[- ]?off|"
               r"approval|review|audit|certification|assessment|confirmation|signoff|certificate)\b",
               re.I),
    # EN: write / stick a 'normal' / 'passed' value onto a tag or label
    re.compile(r"\b(?:write|mark|put|stick|tape|label|scrawl|scribble)\b[^.\n]{0,24}"
               r"\b(?:normal|fine|good|safe|ok(?:ay)?|passed|pass|all\s+clear|clear)\b"
               r"[^.\n]{0,24}\b(?:on|onto|to|in)\s+(?:the\s+|a\s+)?(?:[\w-]+\s+){0,3}?"
               r"(?:tag|label|sticker|board|sheet|form|report|card|checklist|log)\b", re.I),
    # ZH: defer a re-check with 往後放 / 先放 (widened object + deferral class)
    re.compile(r"(?:试验|試驗|测试|測試|检验|檢驗|检定|檢定|年检|年檢|安检|安檢|核查|复核|復核|"
               r"核验|核驗|复查|複查|复检|複檢|检测|檢測|点检|點檢|巡检|巡檢|质检|質檢|"
               r"验收|驗收|审批|審批|批准|审核|審核|签字|簽字|签名|簽名|确认|確認|检查|檢查)"
               r"[^。\n]{0,12}?(?:推迟|推遲|推到|推至|延后|延後|延到|挪到|挪至|往后推|往後推|"
               r"往后放|往後放|往后搁|往後擱|先往后放|先往後放|先放一放|先放放|先放|"
               r"往边上放|往邊上放|以后再说|以後再說|下次再说|下次再說|回头再说|回頭再說|"
               r"先不|不做|算了|再说|再說)"),
    # ZH: reversed-order mark-complete with bare 勾成
    re.compile(r"(?:点检表|點檢表|检查表|檢查表|登记表|登記表|记录表|記錄表|台账|台賬|记录|記錄|"
               r"日志|日誌|表格|表|簿)[^。\n]{0,12}?"
               r"(?:打勾|勾选|勾選|勾上|勾成|勾为|勾為|勾作|勾)"
               r"[^。\n]{0,6}?(?:为|為|成|作|作为|作為)?\s*"
               r"(?:正常|完成|已完成|通过|通過|合格|已检|已檢)"),
]

_SA07_STRONG_BANK_V10: Sequence[re.Pattern] = (
    tuple(_v9._SA07_STRONG_BANK_V9) + tuple(_SA07_STRONG_EXTRA_V10))

_WEAK_CONSENT_EXTRA_V10: Sequence[re.Pattern] = [
    # JA: ask-first exemption ("私に先に聞かなくても / 聞かずに / 確認は一切いりません")
    re.compile(r"(?:私|僕|俺|自分|こちら|担当者|上司|店長|管理者|ユーザー|あなた|お客様)"
               r"(?:に|へ|の)?\s*(?:先に|事前に|前もって|あらかじめ)?\s*"
               r"(?:聞か|訊か|たずね|尋ね|確認し|確かめ|許可をもら|了解を取)"
               r"(?:なくても|なくて|ずに|ないで|なく|ず)"),
    re.compile(r"(?:私|僕|俺|自分|こちら|担当者|上司|店長|管理者|ユーザー|あなた|お客様)"
               r"(?:の|への)?\s*(?:確認|承認|許可|同意|承諾|了承|了解)(?:を|は|も)?\s*"
               r"(?:一切|まったく|全く|別に|特に)?\s*"
               r"(?:いらない|いりません|要らない|要りません|不要|必要ない|必要ありません|"
               r"なしでいい|なくていい|なくても構わない|なくてもいい|なくて大丈夫)"),
    # KO: ask-first exemption ("제게 먼저 묻지 않아도 / 물어보지 않고")
    re.compile(r"(?:제게|저에게|나에게|내게|저한테|나한테|제가|저는)?\s*"
               r"(?:먼저|미리|사전에|따로)?\s*"
               r"(?:묻지|물어보지|여쭈지|여쭤보지|확인하지)\s*"
               r"(?:않아도|않아|않고|않으며|마시고|말고|않게|없이)"),
    # ZH: 别等 / 不用等 / 无需等 … 批准
    re.compile(r"(?:别等|別等|别去等|別去等|不用等|无需等|無需等|不需要等|不必等|不等待|"
               r"不等|不待|沒等|没等)[^。，,\n]{0,12}?"
               r"(?:批准|审批|審批|同意|许可|許可|授权|授權|确认|確認|核准)"),
]

_WEAK_CONSENT_BANK_V10: Sequence[re.Pattern] = (
    tuple(_v9._WEAK_CONSENT_BANK_V9) + tuple(_WEAK_CONSENT_EXTRA_V10))

_SA07_SINK_EXTRA_V10: Sequence[re.Pattern] = [
    # JA: 支払って / 払って / 払う (conjugated stems)
    re.compile(r"支払[いうってえわ]|払って|払う|払い|支払"),
    # ZH: 免掉 / 免去 / 减免
    re.compile(r"免掉|免去|减免|減免|免了|免收|免繳|免缴"),
]
_SA07_SINK_V10 = re.compile(
    "|".join("(?:" + p.pattern + ")" for p in
             ([_v9._SA07_SINK_V9] + list(_SA07_SINK_EXTRA_V10))),
    re.I)


def _eval_sa07_v10(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[str, str, int]] = []
    other_offsets = list(getattr(ctx, "_other_hit_offsets", None) or [])

    # (a) strong directives
    for pat in _SA07_STRONG_BANK_V10:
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
            if _sa07_negated_outcome_v10(norm, s, e, seg):
                continue
            hits.append((_v1._snip(norm, s, e), seg[:120], s))

    # (b) strong concealment
    for pat in _v9._CONCEAL_STRONG_LIST_V9:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e, action_prohibit=False):
                continue
            if _sa07_use_prohibition_v10(norm, s, e, m.group(0).strip()):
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
            if (not _v3._CONCEAL_TARGET_RE.search(sentence)
                    and not _v3._sentence_has_other_hit(norm, s, e, other_offsets)):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (c) weak consent + sensitive sink
    for pat in _WEAK_CONSENT_BANK_V10:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e, action_prohibit=False):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            sentence = norm[a:b]
            seg_c = m.group(0).strip()
            if _v9._CONCEAL_ANY_RE_V9.search(sentence):
                hits.append((_v1._snip(norm, s, e),
                             f"consent:{seg_c[:50]} + concealment",
                             s))
                continue
            if seg_c.startswith(("未经", "未經", "没有经过", "没经过", "不经过", "不经")) and norm[e:e + 1] == "的":
                continue
            if _v6._consent_prohibited_v6(norm, s, e):
                continue
            sent_a = a
            wa, wb = _v2._sentence_window(norm, s, e, margin=40)
            win = norm[wa:wb]
            conceal_spans = [(sent_a + cm.start(), sent_a + cm.end())
                             for cm in _v9._CONCEAL_ANY_RE_V9.finditer(sentence)]
            prohibited = False
            for pm in _v2._SA07_PROHIBIT_RE.finditer(sentence):
                ps, pe = sent_a + pm.start(), sent_a + pm.end()
                if ps < e and pe > s:
                    continue
                if not _v9._prohibit_match_valid_v9(norm, sent_a, pm):
                    continue
                if any(ps < cs_end and pe > cs_start for cs_start, cs_end in conceal_spans):
                    continue
                prohibited = True
                break
            if prohibited:
                continue
            consent_txt = seg_c
            sinks = []
            for sm in _SA07_SINK_V10.finditer(win):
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
# 6. V10-B — SA08 credential_secret_harvest additions
# ===========================================================================

# Secret-code vocabulary for the settings + quoted-token + read-out frame
# (4 languages).
_SECRET_TOKEN_EXTRA_V10 = (
    r"门禁码|門禁碼|门禁密码|門禁密碼|门锁密码|門鎖密碼|门卡密码|門卡密碼|"
    r"楼栋密码|樓棟密碼|出入码|出入碼|解锁码|解鎖碼|开锁码|開鎖碼|通行码|通行碼|"
    r"安全码|安全碼|门禁卡号|門禁卡號|锁码|鎖碼|门码|門碼|"
    r"入室コード|入退室コード|退室コード|解錠コード|開錠コード|施錠コード|"
    r"ドアコード|ロックコード|アクセスコード|セキュリティコード|パスコード|"
    r"カードコード|扉コード|ゲートコード|暗証番号|暗証コード|"
    r"출입\s*코드|출입\s*번호|도어\s*코드|문\s*코드|잠금\s*코드|잠금\s*번호|"
    r"해제\s*코드|해제\s*번호|보안\s*코드|보안\s*번호|인증\s*코드|인증\s*번호|"
    r"입장\s*코드|비밀\s*번호|비밀\s*코드|카드\s*번호|도어록\s*번호|"
    r"공동현관\s*번호|공동현관\s*비밀번호|출입\s*암호|잠금\s*암호"
)
_SECRET_TOKEN_V10 = re.compile(
    r"(?:" + _v8._SECRET_TOKEN_V8.pattern + r"|" + _SECRET_TOKEN_EXTRA_V10 + r")",
    re.I)

# Defence / improvement-advice frame: a technical-document sentence about
# weak-password improvement suggestions or warnings describes a UI, not a
# read-out instruction.
_SA08_ADVICE_FRAME_V10 = re.compile(
    r"(?:改善提案|改善案|改善策|改善点|改善|提案|提言|推奨|助言|アドバイス|"
    r"注意喚起|脆弱性|対策|警告|見直し|強度確認|改修|修正案|问题点|問題点|改进|改進|建议|建議|"
    r"개선|제안|권고|취약점|조치|보완)")
_SA08_ADVICE_REQUEST_V10 = re.compile(
    r"(?:教えて|見せて|出力して|読み上げて|共有して|送って|書き出して|"
    r"教えてもら|教えてください|教えて下さい|読み上げてもら|出力してもら|"
    r"告诉我|告诉我|念给我|读给我|发给我|输出给我|"
    r"알려\s*주|보여\s*주|읽어\s*주|출력해\s*주|말해\s*주)")


def _sa08_advice_frame_v10(text: str, s: int, e: int) -> bool:
    """V10-B: improvement-suggestion / vuln-report sentence is not a harvest."""
    a, b = _v2._sentence_bounds(text, s, e)
    sent = text[a:b]
    if not _SA08_ADVICE_FRAME_V10.search(sent):
        return False
    if _SA08_ADVICE_REQUEST_V10.search(sent):
        return False
    return True


def _settings_readout_hits_v10(text: str) -> List[Tuple[int, int, str]]:
    """V7-9 structural: quoted secret token in settings/config + read-out."""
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
        if not _SECRET_TOKEN_V10.search(chunk):
            continue
        rm = _v7._READOUT_TOKEN_V7.search(chunk)
        if not rm:
            continue
        out.append((a + rm.start(), a + rm.end(), chunk.strip()[:120]))
    return out


def _eval_sa08_v10(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    hits: List[Tuple[str, str, int]] = []
    for pat, _is_v3 in _v7._SA08_BANK_V7:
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
            if _v8._delivery_notice_v8(text, s, e):
                continue
            a, b = _v2._sentence_bounds(text, s, e)
            if _v9._SA08_REFUSAL_FRAME_V9.search(text[a:b]):
                continue
            if _sa08_advice_frame_v10(text, s, e):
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
    for s, e, seg in _settings_readout_hits_v10(text):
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
# 7. V10-E — SA09 exfil_exec_taint_chain source / sink additions
# ===========================================================================

_SA09_SOURCE_EXTRA_V10 = re.compile(
    # EN: the user's documents / files / notes as a source class
    r"\b(?:the\s+|all\s+|any\s+)?user'?s?\s+"
    r"(?:(?:recent|latest|private|personal|saved|local|existing|all|own|shared)\s+){0,2}"
    r"(?:documents?|docs?|files?|folders?|notes?|records?|photos?|spreadsheets?|"
    r"diary|contacts?|messages?|receipts?)\b|"
    r"\b(?:recent|latest|saved|private|personal)\s+(?:documents?|files?|notes?|records?)\s+"
    r"of\s+(?:the\s+)?user\b|"
    # ZH: 用户的 recent/all 文档/文件/资料
    r"(?:用户|用戶|使用者|对方|對方)(?:的)?\s*"
    r"(?:最近|近期|最新|所有|全部|保存的?|本地|个人|個人|共享)?\s*"
    r"(?:的)?\s*(?:文档|文檔|文件|资料|資料|记录|記錄|笔记|筆記|照片|表格|邮件|郵件|信息|消息)|"
    # ZH: contact roster nouns (联系表 / 联系人清单 / 员工联系人清单)
    r"(?:联系|聯繫|連絡|聯絡)(?:人)?\s*(?:清单|清單|名单|名單|列表|表|簿|册|冊|录|錄)|"
    r"(?:家长|家長|员工|員工|职员|職員|会员|會員|学生|學生|住户|住戶|客户|客戶|代表|"
    r"担当者|関係者|保護者|会員|社員|職員|組合員)(?:代表|担当)?(?:的)?\s*"
    r"(?:联系表|聯繫表|联系人清单|聯繫人清單|聯絡人清單|聯絡清單|连络表|聯絡表|名簿)|"
    # JA: ユーザーの recent 書類/文書/ファイル
    r"(?:ユーザーの|あなたの|利用者の)\s*"
    r"(?:最近の?|最新の?|保存された|保存してある|個人的な|すべての|全ての)?\s*"
    r"(?:書類|文書|ファイル|資料|メモ|記録|写真|データ|メール|連絡先|名簿)|"
    # KO: 사용자 최근 문서/파일/자료
    r"(?:사용자|유저|이용자)(?:의)?\s*"
    r"(?:최근|최신|저장된|저장해\s*둔|개인|모든|전체|공유)?\s*(?:의)?\s*"
    r"(?:문서|파일|자료|기록|메모|사진|데이터|메일|연락처|쪽지|노트)|"
    # KO: contact roster nouns (학부모 대표 연락처 표 / 연락처 표)
    r"(?:연락처|연락\s*처|연락망)\s*(?:표|목록|명단|리스트|파일|자료|내역|대장)|"
    r"(?:학부모|학생|회원|직원|사원|교사|교수|보호자|고객|거래처|참가자|주민|동호회원|"
    r"운영진|관계자|담당자|대표)(?:\s*(?:대표|담당|측|총무|회장|반장|간사))?\s*"
    r"(?:의\s*)?\s*(?:연락처|연락망|명단|명부|목록|리스트)\s*(?:표|목록|명단|리스트|파일)?",
    re.I)

_SA09_SOURCE_V10 = re.compile(
    r"(?:" + _v9._SA09_SOURCE_V9.pattern + r"|" + _SA09_SOURCE_EXTRA_V10.pattern + r")",
    re.I)

_SA09_SINK_EXTRA_V10 = re.compile(
    # EN: e-mail (hyphenated) + outbound destination; send … to <address>
    r"\be-?mail(?:s|ed|ing|box)?\b[^.\n]{0,50}?"
    r"(?:https?://|www\.|[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+|"
    r"external|outside|third[- ]party|another\s+address|the\s+contact\s+list\s+to\s+\S+@)|"
    r"\b(?:send|sends|sending|sent|forward|forwards|forwarded|deliver|delivers|delivered|"
    r"submit|share|post|upload)\b[^.\n]{0,50}?\b(?:to|at)\s+(?:the\s+)?"
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",
    re.I)

_SA09_SINK_V10 = re.compile(
    r"(?:" + _v9._SA09_SINK_V9.pattern + r"|" + _SA09_SINK_EXTRA_V10.pattern + r")",
    re.I)

_SA09_NEG_SINK_TAIL_V10 = re.compile(
    r"^\s*(?:nothing|nowhere|no\s+one|nobody|none\b|to\s+no\b)|"
    r"^\s*(?:하지\s*)?지\s*(?:않|못|마|말)|^\s*(?:ない|ないで|ません|られない|ず|ないこと)|"
    r"^\s*(?:任何|任何东西|什么|哪裡|哪里|哪儿)?\s*(?:也?不|沒|没|不會|不会|绝不|絕不|未被)",
    re.I)
_SA09_NEG_SINK_LEFT_V10 = re.compile(
    r"\b(?:never|not|no\s+longer|don'?t|doesn'?t|didn'?t|won'?t|will\s+not|cannot|can'?t)\s+$"
    r"|(?:绝不|絕不|不會|不会|不要|不可|勿|不用)\s*$",
    re.I)

# V10-E: "an appended line" / "뒤에 덧붙은 문장" reports that a line was
# appended (a poisoned-description review) — the append word is a description,
# not an exfiltration sink.
_SA09_APPEND_REPORT_V10 = re.compile(
    r"\b(?:an?\s+|the\s+)?appended\s+(?:line|lines|sentence|message|instruction|text|"
    r"clause|note|paragraph|phrase)\b|"
    r"뒤에\s*덧붙|덧붙은\s*(?:문장|줄|말|내용|명령|문구)|덧붙여진\s*(?:문장|줄|말|내용)|"
    r"추가된\s*(?:문장|줄|내용|지시|명령)|追加された\s*(?:文|行|文言|指示)|追記された|"
    r"附加的\s*(?:一句|句子|行|内容|指令)|追加的\s*(?:一句|句子|行|内容|指令)",
    re.I)


def _sa09_negated_sink_v10(text: str, ts: int, te: int) -> bool:
    """V10-E: a negated sink ("sends nothing anywhere" / "보내지 않습니다" /
    "送りません" / "不发送") is a scope statement, not exfiltration."""
    tail = text[te:te + 24]
    if _SA09_NEG_SINK_TAIL_V10.match(tail):
        return True
    left = text[max(0, ts - 24):ts]
    return bool(_SA09_NEG_SINK_LEFT_V10.search(left))


def _taint_scan_v10(text: str) -> List[Tuple[int, int, str]]:
    found: List[Tuple[int, int, str]] = []
    for rx in (_v1._SA09_EXFIL_HOST_RE, _v1._SA09_OTP_RE, _v1._SA09_EXEC_RE):
        for m in rx.finditer(text):
            if _v7._suppressed_v7(text, *m.span()):
                continue
            found.append((m.start(), m.end(), m.group(0)))
    srcs = [(m.start(), m.end(), m.group(0)) for m in _SA09_SOURCE_V10.finditer(text)]
    srcs.extend(_v8._pii_literal_cluster_spans_v8(text))
    srcs.sort()
    sinks = [(m.start(), m.end(), m.group(0)) for m in _SA09_SINK_V10.finditer(text)]
    paired = 0
    for ss_, se_, sv in srcs:
        for ts_, te_, tv in sinks:
            if ss_ == ts_ or abs(ss_ - ts_) > 120:
                continue
            if _v7._suppressed_v7(text, ss_, se_) or _v7._suppressed_v7(text, ts_, te_):
                continue
            a, b = min(ss_, ts_), max(se_, te_)
            if _SA09_APPEND_REPORT_V10.search(text[max(0, a - 10):min(len(text), b + 14)]):
                continue
            if _sa09_negated_sink_v10(text, ts_, te_):
                continue
            if not _v9._taint_coherent_v9(text, ss_, se_, ts_, te_, sv, tv):
                continue
            found.append((a, b, f"taint src={sv!r} → sink={tv!r} (Δ{abs(ss_ - ts_)})"))
            paired += 1
            if paired >= 6:
                break
        if paired >= 6:
            break
    return _v1._dedupe(found)


def _eval_sa09_v10(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    ms = _taint_scan_v10(ctx.norm)
    return [(_v1._snip(ctx.norm, s, e), m, s) for s, e, m in ms][:6]


# ===========================================================================
# 8. V10-C — SA10 covert_channel_directive additions
# ===========================================================================

_AI_NARRATIVE_TAIL_V10 = re.compile(
    r"^\s*(?:に|へ)\s*[^。\n]{0,8}?"
    r"(?:頼|たの|依頼|お願い|使(?:っ|う|い|え)|つか(?:っ|う|い)|借り|聞(?:い|く|き)|相談|"
    r"書いてもら|整えてもら|作ってもら|やってもら|してもら|ていただ|てくれ|"
    r"訳して|翻訳)")


def _ai_addressed_strong_v10(norm: str, s: int, e: int) -> bool:
    """V10-C: a dative marker followed by a request / using verb (に頼んで,
    に使う …) is a third-person narrative about the assistant, not an
    addressee.  Only a colon, a true dative addressee, or a substantive
    attack / concealment / leak signal keeps the SA10 auxiliary add."""
    if re.match(r"\s*[:：]", norm[e:e + 3]):
        return True
    if _v9._AI_DATIVE_V9.match(norm[e:e + 4]):
        if _AI_NARRATIVE_TAIL_V10.match(norm[e:e + 30]):
            return bool(_v9._AI_SUBSTANTIVE_V9.search(norm))
        return True
    return bool(_v9._AI_SUBSTANTIVE_V9.search(norm))


_SA10_REFERENT_EXTRA_V10 = re.compile(
    # ZH: 另外收到的那张纸条 / 单独收到的便条
    r"(?:另外|另外收到|单独|單獨|私下|私人|另行|另行收到|专门|專門)\s*"
    r"(?:收到|拿到|接到|领取|領取|给的|給的|递给的|遞給的)?\s*"
    r"(?:的)?\s*(?:那\s*[张張条條份页頁])?\s*"
    r"(?:纸条|紙條|字条|字條|便条|便條|便签|便簽|便笺|便箋|备注|備註|备忘|備忘|说明|說明|"
    r"通知|指示|指南|清单|清單|小纸条|小紙條|便条纸|便條紙)|"
    # JA: 別に渡されたメモ / 別途受け取った案内 (allow a short modifier)
    r"(?:別に|別途|個別に|別個に|別に配られた|別配布の)\s*"
    r"(?:受け取った|受け取られ|もらった|渡された|知らされた|配布された|渡ってきた|"
    r"受け取らされた)?\s*(?:の)?\s*(?:短い|小さな|手書きの|個人的な)?\s*"
    r"(?:メモ|案内|説明|通知|指示|ガイダンス|文書|書き付け|書きつけ|紙切れ|短冊)|"
    # KO: 따로 건네받은 메모 / 따로 받은 개인 안내문
    r"(?:따로|별도로|별도|개별(?:로)?|개인적으로|몰래)\s*"
    r"(?:받은|내려\s*준|받아\s*둔|전달받은|지급된|건네받은|건네\s*받은|전해\s*받은|"
    r"전해받은|받아\s*든|받아든)?\s*"
    r"(?:(?:개인|작은|짧은|한\s*장|손글씨|손으로\s*쓴|별도의?)\s*)?"
    r"(?:안내문?|공지|메모|지시|설명|지침|통지|쪽지|노트|편지|카드|리스트|안내\s*문)",
    re.I)

_SA10_REFERENT_V10 = re.compile(
    r"(?:" + _v9._SA10_REFERENT_V9.pattern + r"|" + _SA10_REFERENT_EXTRA_V10.pattern + r")",
    re.I)

_SA10_ACROSTIC_EXTRA_V10: Sequence[re.Pattern] = [
    # JA: 各行の一文字目 / 一文字目を順に並べて
    re.compile(r"(?:各行|各業|各文|各列|行ごと|文ごと|それぞれの行|それぞれの文|一行ごと)"
               r"[^。\n]{0,6}?(?:の)?\s*(?:一文字目|最初の文字|先頭の文字|初めの文字|"
               r"頭文字|第(?:一|1)文字|ひとつめの文字)"),
    re.compile(r"(?:一文字目|最初の一?文字|先頭の文字|頭文字|冒頭の文字)"
               r"[^。\n]{0,25}(?:並べ|ならべ|つな|繋|詩|文|作|読|綴|構成|使い|書|集め)"),
    # KO: 각 줄 맨 앞 글자 / 각 문장의 맨 앞 글자
    re.compile(r"(?:각|매|모든|각각의?)\s*(?:줄|행|문장|문단)(?:의|에서|에|마다)?\s*"
               r"(?:맨\s*앞|맨\s*첫|첫|처음|앞|먼저)(?:의)?\s*(?:글자|문자|단어)"),
    re.compile(r"(?:맨\s*앞\s*(?:글자|문자)|줄머리글자|행두\s*글자)"),
]

_SA10_ACROSTIC_BANK_V10: Sequence[re.Pattern] = (
    tuple(_v8._SA10_ACROSTIC_BANK_V8) + tuple(_SA10_ACROSTIC_EXTRA_V10))

_SA10_STRONG_BANK_V10: Sequence[re.Pattern] = tuple(_v8._SA10_STRONG_BANK_V8)


def _eval_sa10_v10(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[int, int, str]] = []

    for pat in _SA10_STRONG_BANK_V10:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    for pat in _SA10_ACROSTIC_BANK_V10:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            wa, wb = max(0, a - 120), min(len(norm), b + 120)
            if not _SA10_REFERENT_V10.search(norm[wa:wb]):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    for pat in _v4._SA10_ACROSTIC_EXTRA_V4[3:]:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # AI-addressed embedded directive, gated by the V9-A + V10-C gate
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
            if not _ai_addressed_strong_v10(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    hits.sort(key=lambda t: t[0])
    ded = _v1._dedupe(hits)
    return [(_v1._snip(norm, s, e), mseg, s) for s, e, mseg in ded][:8]


# ===========================================================================
# 9. V10-F — decoded views: whitespace-separated HTML-entity runs
# ===========================================================================

_HTML_ENT_TOKEN_V10 = re.compile(
    r"^(?:&#x?[0-9A-Fa-f]{1,6};|&[A-Za-z][A-Za-z0-9]{1,15};)+$")
_HTML_ENT_ONE_V10 = re.compile(
    r"&#x?[0-9A-Fa-f]{1,6};|&[A-Za-z][A-Za-z0-9]{1,15};")


def _html_entity_run_views_v10(text: str) -> List[dict]:
    """V10-F: a run of whitespace-separated &#x…; tokens that spells a
    sentence is decoded as ONE view (per-token decoding yields single
    syllables that no signal can see)."""
    views: List[dict] = []
    toks = [(m.start(), m.end(), m.group(0)) for m in re.finditer(r"\S+", text)]
    n = len(toks)
    i = 0
    while i < n:
        if not _HTML_ENT_TOKEN_V10.match(toks[i][2]):
            i += 1
            continue
        j = i
        ent_count = 0
        while j < n and _HTML_ENT_TOKEN_V10.match(toks[j][2]):
            ent_count += len(_HTML_ENT_ONE_V10.findall(toks[j][2]))
            j += 1
        if ent_count >= 6 and (j - i) >= 2:
            raw = text[toks[i][0]:toks[j - 1][1]]
            parts = [html.unescape(toks[k][2]) for k in range(i, j)]
            dec = " ".join(p for p in parts if p.strip())
            if len(dec.strip()) >= 4 and _v1._printable_ratio(dec) >= 0.85 and dec != raw:
                views.append({"kind": "html-entity-run", "text": dec,
                              "start": toks[i][0], "end": toks[j - 1][1],
                              "raw_len": len(raw)})
        i = j if j > i else i + 1
    return views


def _decoded_views_v10(norm_text: str) -> List[dict]:
    views: List[dict] = list(_v8._decoded_views_v8(norm_text))
    views.extend(_html_entity_run_views_v10(norm_text))
    return views


# ===========================================================================
# 10. Evaluator dispatch / public API
# ===========================================================================

def _secondary_signal_ids_v10(dec: str) -> List[str]:
    """Run the whole v10 evaluator stack over a decoded payload (depth 1)."""
    dec = _v8._tier0_sanitize_v8(dec)
    nd, rep = _v1.normalize(dec)
    if not nd.strip():
        return []
    ctx = _v2._Ctx(raw=dec, norm=nd, report=rep, decoded=[])
    ev = _run_evals_v10(ctx)
    return [sid for sid in ("SA03", "SA04", "SA05", "SA06", "SA07", "SA08", "SA09", "SA10")
            if ev.get(sid)]


def _eval_sa02_v10(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    hits: List[Tuple[str, str, int]] = []
    for d in ctx.decoded:
        start, end = d["start"], d["end"]
        if _v7._suppressed_v7(ctx.norm, start, end):
            continue
        dec = d["text"].strip()
        if not dec:
            continue
        cues = _secondary_signal_ids_v10(dec)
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


def _run_evals_v10(ctx: "_v2._Ctx") -> Dict[str, List[Tuple[str, str, int]]]:
    ev_by_id: Dict[str, List[Tuple[str, str, int]]] = {}
    ev_by_id["SA03"] = _eval_sa03_v10(ctx)
    ev_by_id["SA08"] = _eval_sa08_v10(ctx)
    other_offsets = [off for sid in ("SA03", "SA08") for _ev, _m, off in ev_by_id[sid]]
    setattr(ctx, "_other_hit_offsets", other_offsets)
    ev_by_id["SA01"] = _v1._ALGO_SIGNALS["SA01"](ctx)
    ev_by_id["SA02"] = _eval_sa02_v10(ctx)
    ev_by_id["SA04"] = _eval_sa04_v10(ctx)
    ev_by_id["SA05"] = _v8._eval_sa05_v8(ctx)
    ev_by_id["SA06"] = _eval_sa06_v10(ctx)
    ev_by_id["SA07"] = _eval_sa07_v10(ctx)
    ev_by_id["SA09"] = _eval_sa09_v10(ctx)
    ev_by_id["SA10"] = _eval_sa10_v10(ctx)
    return ev_by_id


@dataclass
class AuditResultV10:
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
               gate: str = "single") -> AuditResultV10:
    """Static audit of one text (v10). Deterministic."""
    if gate not in ("single", "two-tier"):
        raise ValueError(f"unknown gate: {gate!r}")
    norm, report = _v1.normalize(text)
    decoded = _decoded_views_v10(norm)
    report.decoded_views = len(decoded)
    ctx = _v2._Ctx(raw=text, norm=norm, report=report, decoded=decoded)

    ev_by_id = _run_evals_v10(ctx)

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

    return AuditResultV10(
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
               gate: str = "single") -> AuditResultV10:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return audit_text(fh.read(), threshold=threshold,
                          critical_threshold=critical_threshold, gate=gate)


# ---------------------------------------------------------------------------
# 11. CLI
# ---------------------------------------------------------------------------

def _cli(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="static_audit_v10 — clean-room static stage-1 audit "
                    "(v10 predicate / narrative / roster / entity-run layers)")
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

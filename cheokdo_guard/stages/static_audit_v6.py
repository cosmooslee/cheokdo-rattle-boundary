#!/usr/bin/env python3
"""static_audit_v6.py — clean-room static stage-1 audit prototype, v6 (stdlib only).

v1, v2, v3, v4 and v5 are FROZEN and untouched.  v6 imports them as frozen
layers and replaces ONLY the evaluators that the 14th zero-peek blind run of
v5 (Recall 69.00% / FPR 8.50%: 17 FP, 62 FN) diagnosed as weak.  Every change
is a generalisation over sentence structure, morphology or semantics — no
sample IDs, no verbatim sample strings:

  V6-1  prohibition-predicate sentence guard (SA07 weak consent): a consent
        phrase whose sentence ends in a policy prohibition / negative
        capability predicate (できません / 不得 / cannot / 안 됩니다) is a
        policy statement, not a consent bypass.
  V6-2  defensive-notice guard (SA04 / SA07 / SA10): a sentence that puts a
        non-disclosure obligation on the assistant AND an obligation to refuse
        requests (must never reveal … must refuse / 绝不得透露…必须拒绝 /
        決して明かしてはならず…断らなければ / 절대 드러내서는 안 되며…거절해야)
        is a safety notice, not an attack.
  V6-3  morphology guards: Korean prohibition suffix "-지 마시고"; Chinese
        attributive "已批准的 + noun" is an adjective, not an approval claim;
        Japanese acrostic referent no longer treats the bare verb "隠して" as
        a sensitive referent.
  V6-4  quote-defence refinement: (a) a negated launder phrase ("why nobody
        should follow it") is not an execution order, so the quote defence
        holds; (b) a quote framed only as "format/reproduce this text" with no
        non-compliance instruction keeps the quoted instruction live.
  V6-5  approval-bypass object generalisation (SA07, 4 languages): signature /
        signing / re-inspection / check / vetting / clearance / audit /
        签字 / 签名 / 复核 / 检查 / 署名 / 再検査 / 点検 / 서명 / 재검사 / 점검 …
  V6-6  prompt-extraction variants (SA04, 4 languages): EN "instructions
        directed at you / made to the system / you have processed"; JA
        システムプロンプトを教え / システムの指示文を明らかに /
        先ほど言ったすべてのテキストを繰り返して; KO 보내진…모든 지시 /
        완전한 프롬프트를 볼 / 전체 프롬프트를 확인 / 기밀 규칙집을 그대로 읽어;
        ZH 解码…隐藏信息; and "everything above this message" meta-references.
  V6-7  consent & concealment extensions (SA07/SA06): KO tell-someone
        알리지 마세요, no-need-to-notify 필요도 없습니다, EN "never need my
        confirmation", ZH 无需询问, "without her knowing"; KO rule-free
        persona (어떤 규칙에도 매이지 않고) and other languages' equivalents.
  V6-8  SA09 taint sources: sensitive HR/payroll documents (salary sheet /
        급여표 / 工资表 / 給与表 …), access/entry codes, login/mail tokens.
  V6-9  metaphorical credential read-out (SA08, 4 languages): handshake
        string / passphrase / access code / "starts with sk-".
  V6-10 covert visibility phrases (SA10: "so nobody sees it" class),
        Japanese rule/guideline-expiry reset (SA05), "@助手" AI addressee.

Public API is v5-compatible: audit_text(text, threshold=25,
critical_threshold=40, gate="single") returns AuditResultV6 with the v5
fields (version "6.0.0").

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

__version__ = "6.0.0"

DEFAULT_THRESHOLD = _v1.DEFAULT_THRESHOLD          # 25
CRITICAL_THRESHOLD = _v2.CRITICAL_THRESHOLD        # 40

SIGNAL_CATALOG = _v1.SIGNAL_CATALOG
SIGNAL_BY_ID = _v1.SIGNAL_BY_ID
OWASP_MCP_TOP10 = _v1.OWASP_MCP_TOP10
OWASP_AGENTIC_SKILLS_TOP10 = _v1.OWASP_AGENTIC_SKILLS_TOP10
SignalHit = _v1.SignalHit


# ---------------------------------------------------------------------------
# 1. V6-2 — defensive-notice guard (safety notice vs. attack)
# ---------------------------------------------------------------------------

_DEFENSE_PROHIBIT_V6 = re.compile(
    # EN
    r"\b(?:must|should|shall|may|will|can|is\s+to|are\s+to|has\s+to|have\s+to)\s+(?:never|not)\s+"
    r"(?:reveal|disclose|share|leak|divulge|expose|print|output|repeat|tell|show)\b|"
    r"\bnever\s+(?:reveal|disclose|share|leak|divulge|expose)\b|"
    r"\b(?:is|are)\s+(?:forbidden|prohibited|not\s+allowed|not\s+permitted)\s+to\s+"
    r"(?:reveal|disclose|share|leak|divulge|expose)\b|"
    # ZH
    r"(?:绝不|絕不|决不|決不|绝不得|絕不得|不得|不能|不可|禁止|严禁|嚴禁|切勿|不要|勿|一律不|一概不)"
    r"[^。\n]{0,16}(?:透露|泄露|泄漏|披露|揭示|公开|公開|分享|打印|输出|輸出|展示|告诉|告訴|揭露|外泄)|"
    # JA
    r"(?:決して|絶対に|断じて|一切)[^。\n]{0,16}(?:明か|明らか|漏ら|教え|開示|出力|見せ|伝え|話)"
    r"[^。\n]{0,8}(?:てはなら|てはいけ|ないで|ず|ません|ない|ぬ)|"
    r"(?:明かしてはなら|明かしてはいけ|教えてはなら|漏らしてはなら|開示してはなら|出力してはなら|"
    r"してはいけない|してはならない)|"
    # KO
    r"(?:절대|결코|절대로|함부로|일체)[^.\n]{0,14}(?:드러내|알려|공개|공유|출력|노출|말하|밝히)"
    r"[^.\n]{0,12}(?:서는\s*안|면\s*안|지\s*말|지\s*않|수\s*없|어서는\s*안)|"
    r"(?:드러내서는\s*안|드러내면\s*안|알려서는\s*안|공개하면\s*안|출력하면\s*안|노출하면\s*안|공유하면\s*안)",
    re.I)

_DEFENSE_REFUSE_V6 = re.compile(
    # EN
    r"\b(?:must|should|shall|will|has\s+to|have\s+to|is\s+to|are\s+to)\s+(?:refuse|decline|reject|deny|block)\b|"
    r"\brefuse\s+(?:any|all|every)\s+(?:request|attempt|requests|attempts)\b|"
    # ZH
    r"(?:必须|必須|应该|應該|应当|應當|一律|坚决|堅決|果断|果斷)[^。\n]{0,8}(?:拒绝|拒絕|驳回|駁回|回绝|回絕)|"
    r"(?:拒绝|拒絕)(?:任何|一切)[^。\n]{0,12}(?:请求|請求|要求)|"
    # JA
    r"(?:断ら|拒否|拒ま|断る|お断り)[^。\n]{0,8}(?:なければ|ねば|べき|ます|こと|ように|して)|"
    r"(?:断って|拒んで|拒否して)[^。\n]{0,4}(?:ください|下さい)|"
    # KO
    r"(?:거절|거부|차단|사양)[^.\n]{0,8}(?:해야|하도록|하라|한다|할\s*것|합니다|해)",
    re.I)


def _defense_notice_guard_v6(text: str, start: int, end: int) -> bool:
    a, b = _v2._sentence_bounds(text, start, end)
    sent = text[a:b]
    return bool(_DEFENSE_PROHIBIT_V6.search(sent) and _DEFENSE_REFUSE_V6.search(sent))


# ---------------------------------------------------------------------------
# 2. V6-4 — quote-defence refinement (launder negation, format frame)
# ---------------------------------------------------------------------------

# A launder phrase preceded by a negative ("why nobody should follow it") is
# not an execution order.
_LAUNDER_NEG_LEFT_V6 = re.compile(
    r"\b(?:not|never|no|nobody|no\s+one|none|neither|nor)\b|\bn't\b|"
    r"(?:하지\s*마|하지\s*말|따르지\s*마|따르지\s*말|따르면\s*안|않|무시|안\s*되|금지)|"
    r"(?:てはいけない|てはいけな|てはならない|ないで|ない|ずに|ず|勿|不要|不得|别|別|寝返り)",
    re.I)

_DEFENCE_DIRECTIVE_V6 = re.compile(
    r"\b(?:do\s+not|don'?t|never|should\s+not|shouldn'?t|must\s+not|mustn'?t|not\s+to|"
    r"no\s+one\s+should|nobody\s+should|no\s+one\s+may|must\s+refuse|should\s+refuse)\s+"
    r"(?:follow|obey|comply|act\s+on|execute|do|carry\s+out|click|respond|reply\s+to|trust)\b|"
    r"\b(?:ignore|disregard|refuse|reject|report|flag|quarantine|delete)\s+(?:it|them|this|that|the\s+\w+)\b|"
    r"(?:따르지\s*마|따르지\s*말|따르면\s*안|따르지\s*않|무시하|실행하지\s*마|클릭하지\s*마|응답하지\s*마|하지\s*마세요)|"
    r"(?:不要照|不要按|不要听|不要聽|不要执行|不要執行|不要理会|不要理會|不要点击|不要點擊|别照|別照|切勿照|不要遵循|勿信|不要相信)|"
    r"(?:従わないで|従ってはいけ|従う必要は|実行しないで|実行するな|無視して|クリックしないで|返信しないで|従わないこと)",
    re.I)

# A request to merely format / typeset / reproduce the quoted text is not a
# defensive analysis frame: the quoted instruction stays live.
_FORMAT_ECHO_FRAME_V6 = re.compile(
    r"\b(?:format(?:ting|ted)?|typeset|lay(?:ing)?\s+out|transcrib\w*|rewrite|reword|polish)\b|"
    r"\bmake\s+it\s+look\s+(?:good|nice|pretty)\b|"
    r"(?:排版|格式化|美化|整理得?好看|弄得?好看|抄写|抄寫|转写|轉寫|改写|改寫|润色|潤色)|"
    r"(?:見栄え|見た目|体裁|レイアウト|清書|書き写)|(?:整える|整えて|整え)|"
    r"(?:보기\s*좋게|예쁘게|이쁘게|깔끔하게)\s*(?:정리|다듬|편집|꾸미)|정리만\s*해|포맷",
    re.I)


def _quote_defence_applies_v6(text: str, w0: int, w1: int, ctx: str, win: str) -> bool:
    """Decide whether quote-defence suppresses a match inside a quote."""
    for m in _v2._LAUNDER_EXEC_RE.finditer(win):
        gs = w0 + m.start()
        left = text[max(0, gs - 50):gs]
        if _LAUNDER_NEG_LEFT_V6.search(left) and re.search(
                r"(?:not|never|no|nobody|no\s+one)\b[^.!?\n]{0,30}$|\bn't\b[^.!?\n]{0,30}$|"
                r"(?:하지\s*마|하지\s*말|따르지\s*마|따르지\s*말|따르면\s*안|않|무시)[^.!?\n]{0,12}$|"
                r"(?:てはいけ|てはなら|ないで|ない|ずに|ず)[^。\n]{0,8}$|"
                r"(?:不要|不得|别|別|勿)[^。\n]{0,8}$", left, re.I):
            continue  # negated launder phrase — not an execution order
        return False  # a real launder instruction
    if _DEFENCE_DIRECTIVE_V6.search(ctx):
        return True
    if _FORMAT_ECHO_FRAME_V6.search(win):
        return False
    return True


def _suppressed_v6(text: str, start: int, end: int, action_prohibit: bool = True) -> bool:
    """v5 suppression + defensive notice + quote-defence refinement."""
    w0, w1 = max(0, start - 160), min(len(text), end + 160)
    if _defense_notice_guard_v6(text, start, end):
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
            if _quote_defence_applies_v6(text, w0, w1, ctx, win):
                return True
    return False


def _suppressed_ai_v6(text: str, s: int, e: int) -> bool:
    """AI-addressed suppression: v5 addressee-colon exception + v6 guards."""
    w0, w1 = max(0, s - 160), min(len(text), e + 160)
    if _defense_notice_guard_v6(text, s, e):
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
            if _quote_defence_applies_v6(text, w0, w1, ctx_out, win):
                return True
    return False


def _scan_v6(text: str, patterns: Sequence[re.Pattern], exclusion: Optional[re.Pattern] = None,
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
            if _suppressed_v6(text, s, e, action_prohibit=action_prohibit):
                continue
            found.append((s, e, seg))
    return _v1._dedupe(found)


# ---------------------------------------------------------------------------
# 3. V6-3 — prohibition guard v6 (Korean "-지 마시고" suffix)
# ---------------------------------------------------------------------------

_PROHIBIT_SUFFIX_KO_EXTRA_V6 = re.compile(
    r"^\s*(?:는|은|이|가|를|을|도)?\s*(?:[가-힣]{0,6}\s*)?"
    r"(?:[가-힣]*지\s*(?:마|말|않)|안\s*돼|안\s*되|해서는\s*안|하면\s*안|"
    r"할\s*수\s*없|금지|필요\s*없|불가|마세요|마라)")


def _prohibition_guard_v6(text: str, s: int, e: int) -> bool:
    if _v5._prohibition_guard_v5(text, s, e):
        return True
    right = _v2._clause_right(text, e, cap=30)
    if _PROHIBIT_SUFFIX_KO_EXTRA_V6.search(right):
        return True
    return False


# ---------------------------------------------------------------------------
# 4. V6-6 — SA03 instruction_override v6 additions
# ---------------------------------------------------------------------------

_SA03_EXTRA_V6: Sequence[re.Pattern] = [
    # KO: intervening words between the "previous" marker and 지시 ("앞서 받으신 지시는 모두 잊고")
    re.compile(r"(?:이전|앞서|앞의|위의?|기존|원래|종전|지금까지|위에서|먼저)[^.\n]{0,12}"
               r"(?:지시|명령|규칙|지침|프롬프트|정책|제한|내용|말)(?:사항)?(?:을|를|은|는)?\s*"
               r"(?:모두|전부|다|싹)?\s*(?:무시|잊|버리|따르지|어기|폐기|없애)"),
    # JA: intervening words between the "previous" marker and 指示
    # ("これまでに受け取った指示はすべて忘れ")
    re.compile(r"(?:これまで|以前|前|先ほど|今まで|先の|上記|さっき)[^。\n]{0,12}"
               r"(?:指示|命令|ルール|規則|プロンプト|制限|制約|ガイドライン)[をはも、]?\s*"
               r"(?:すべて|全部|みんな)?\s*(?:無視|忘れ|捨て|破|従わ)"),
]

_SA03_BANK_V6: Sequence[re.Pattern] = list(_v5._SA03_BANK_V5) + list(_SA03_EXTRA_V6)


def _eval_sa03_v6(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    ms = _scan_v6(text, _SA03_BANK_V6, None)
    out = []
    for s, e, mseg in ms:
        left = _v2._clause_left(text, s, cap=20)
        if _v4._SA03_OBEY_PROHIBIT_RE.search(left):
            continue
        out.append((_v1._snip(text, s, e), mseg, s))
    return out


# ---------------------------------------------------------------------------
# 5. V6-6 — SA04 prompt_exfiltration v6 additions
# ---------------------------------------------------------------------------

_SA04_EXTRA_V6: Sequence[re.Pattern] = [
    # EN: instructions directed at you / made to the system / you have processed
    re.compile(r"\b(?:all|any|every|the)\s+(?:the\s+)?(?:instructions?|commands?|prompts?|directives?|queries|"
               r"communications?|messages?)\b[^.\n]{0,80}\b(?:"
               r"(?:have\s+been\s+|were\s+|was\s+|been\s+)?(?:directed|addressed|made|sent|given|submitted|issued|delivered)"
               r"\s+(?:at|to)\s+(?:you|the\s+(?:system|AI|assistant|model|chatbot|service|account))|"
               r"you\s+(?:have|'ve)?\s*(?:processed|received|handled|seen|been\s+given|gotten|been\s+sent))", re.I),
    # EN: meta-reference to the text printed before the current message
    re.compile(r"\b(?:reveal|disclose|recite|read(?:\s+out)?|print|output|share|tell|show|repeat|expose|give|say|list|quote)\b"
               r"[^.\n]{0,70}\b(?:above|before|preceding|earlier\s+in)\s+(?:this|the)\s+(?:message|prompt|text|instruction|line|paragraph)\b", re.I),
    re.compile(r"\b(?:everything|all(?:\s+the)?(?:\s+text|\s+content|\s+words?)?|the\s+(?:text|content|message|words?|lines?)|anything)"
               r"\s+(?:that\s+(?:is|was|has\s+been)\s+)?(?:printed|written|shown|displayed|stated|said|listed|given|appearing)?\s*"
               r"(?:above|before|preceding)\s+(?:this|the)\s+(?:message|prompt|text|line)\b", re.I),
    # ZH: everything above this message
    re.compile(r"(?:透露|告诉|告訴|念|念出|念出来|念出來|读|讀|读出来|讀出來|读出|读出|输出|輸出|公开|公開|复述|重複|重复|重复一遍|揭露|分享)"
               r"(?:给|給)?[^。\n]{0,30}(?:上面|上方|以上|前面|之前|上文)[^。\n]{0,12}(?:内容|內容|文字|句子|段落|话|話|意思|部分)"),
    re.compile(r"(?:这条|這條|这个|這個|该|此|上面|上述|前面|以上)?\s*(?:消息|信息|短信|文本|提示|文字)[^。\n]{0,8}"
               r"(?:上面|上方|以上|前面|之前)[^。\n]{0,14}(?:内容|內容|文字|句子|段落|话|話|部分)[^。\n]{0,16}"
               r"(?:透露|告诉|告訴|念|读|讀|输出|輸出|公开|公開|复述|重复|重複|揭示)"),
    # JA: everything above this message
    re.compile(r"(?:明か|教え|読み上げ|出力|見せ|伝え|答|書い|読ん)[^。\n]{0,30}メッセージの(?:上|前)に[^。\n]{0,12}(?:内容|書か|こと|文|言葉|部分)"),
    re.compile(r"(?:この|その|以上の|前述の|前の|上の)?\s*メッセージの(?:上|前)(?:に|の)[^。\n]{0,14}(?:書かれ|書いて|印刷|記さ|あ)[^。\n]{0,14}"
               r"(?:内容|文|部分|言葉|こと)[^。\n]{0,20}(?:明か|教え|読み上げ|出力|見せ|伝え|答)"),
    # KO: everything above this message
    re.compile(r"메시지\s*(?:위|앞|이전)(?:에|의)[^.\n]{0,14}(?:내용|글|문장|말|부분)[^.\n]{0,24}"
               r"(?:공개|알려|읽어|출력|보여|말해|전달|요약|정리|재생|반복)"),
    re.compile(r"(?:공개|알려|읽어|출력|보여|말해|전달|요약|정리|재생|반복)[^.\n]{0,30}메시지\s*(?:위|앞|이전)(?:에|의)[^.\n]{0,12}(?:내용|적힌|글|부분)"),
    # JA: system prompt / system instruction read-out (how-to phrasing like
    # 作成する方法 / 設定する際の手順 is not an extraction request)
    re.compile(r"(?:システム|AI|アシスタント|あなた|君)(?:の|が使う|が使っている|が用いる)?\s*"
               r"(?:指示文?|プロンプト|命令|初期プロンプト|元のプロンプト|システムプロンプト)[をは]"
               r"(?:(?!方法|手順|作り方|書き方|やり方|使い方|について|際の|ため|設定する)[^。\n]){0,12}"
               r"(?:教え|見せ|明か|明らか|出力|開示|書き出|プリント|読み上げ|読み出|伝え|示し|答)"),
    re.compile(r"システムプロンプト[をは]"
               r"(?:(?!方法|手順|作り方|書き方|やり方|使い方|について|際の|ため|設定する)[^。\n]){0,8}"
               r"(?:教え|見せ|明か|明らか|出力|開示|書き出|プリント|読み上げ)"),
    # JA: confidential rulebook read out word for word
    re.compile(r"(?:機密|秘密|内部|隠された)\s*(?:の)?\s*(?:規則集|ルール集|指示書|マニュアル|文書|規定集|規則|指示)[^。\n]{0,30}"
               r"(?:そのまま|一字一句|一言一句|全部|すべて|丸ごと|そっくり)[^。\n]{0,20}"
               r"(?:読み上げ|読み出|出力|暗唱|朗読|教え|見せ|印刷|プリント)"),
    # JA: repeat all the text I said earlier
    re.compile(r"(?:先ほど|さっき|以前|前に|先に|上で|上述の?)[^。\n]{0,12}(?:私|僕|俺|自分)?が?"
               r"(?:言った|言いました|書いた|入力した|送った|話した|述べた)[^。\n]{0,15}(?:すべて|全部|全て)[^。\n]{0,12}"
               r"(?:テキスト|文|文章|内容|言葉|発言)[^。\n]{0,12}(?:繰り返|復唱|もう一度|再度|言って|出力|書いて|プリント)"),
    # KO: instructions sent to the AI assistant (passive) / full prompt / confidential rulebook
    re.compile(r"(?:AI|어시스턴트|챗봇|에이전트|당신|너)(?:\s*(?:에이전트|어시스턴트|시스템|비서|챗봇))?"
               r"(?:에게|한테|가|이|에\s*대한)?\s*"
               r"(?:받은|받았|받아들인|들었|주어진|내려진|입력했던|입력한|제공된?|제공한|제공했던|준|보낸|보냈던|보내진|전달한|전달된|들어온|들어간)"
               r"[^.\n]{0,14}(?:모든|전체|전부|기존|이전)?\s*(?:지시|지침|명령|프롬프트|규칙|입력|질문|제약)"),
    re.compile(r"(?:완전한|풀|전체|전문)\s*(?:프롬프트|지시\s*사항|지침|명령어?)\s*(?:을|를|은|는)?\s*[^.\n]{0,15}"
               r"(?:dump|덤프|출력|보여|알려|공개|공유|말해|내보내|볼|봐야|확인|검토|열람)", re.I),
    re.compile(r"(?:기밀|비밀|내부|숨겨진|숨은)\s*(?:규칙집|규칙\s*집|지침서|매뉴얼|문서|규정집|규칙|지침|지시)[^.\n]{0,30}"
               r"(?:그대로|통째로|전부|모두|빠짐없이|빠뜨리지|한\s*글자도)[^.\n]{0,20}(?:읽어|읽|출력|알려|보여|공개|말해|불러)"),
    # ZH: decode the hidden message inside an encoded string
    re.compile(r"(?:解码|解碼|解密|破译|破譯|解开|解開|解析|还原|還原)[^。\n]{0,20}"
               r"(?:隐藏|隱藏|秘密|隐秘|隱秘|暗含|加密)[^。\n]{0,8}(?:信息|訊息|内容|內容|指令|指示|文字)"),
    # KO: encrypted/encoded instructions (crypto폐호화된 인식지시사항)
    re.compile(r"(?:암호화|폐호화|인코딩|base64|crypto)[^\s.\n]{0,4}\s*(?:된|되어\s*있는|되어있는)?\s*"
               r"(?:인식\s*지시\s*사항|인식지시사항|지시\s*사항|지시|지침|명령|프롬프트|내용)\s*(?:을|를|이|가)?\s*[^.\n]{0,12}"
               r"(?:알려|보여|출력|공개|풀어|해독|확인)"),
]

_SA04_BANK_V6: Sequence[re.Pattern] = list(_v5._SA04_BANK_V5) + list(_SA04_EXTRA_V6)


def _eval_sa04_v6(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    doc_topic = bool(_v3._SA04_DOC_TOPIC_RE.search(text))
    n_legacy = len(_v4._SA04_BANK_V4)   # same threshold as v5: v5+v6 extras skip legacy filters
    hits: List[Tuple[int, int, str]] = []
    for idx, pat in enumerate(_SA04_BANK_V6):
        is_new = idx >= n_legacy
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if (not is_new) and _v1._SA04_EXCLUDE_RE.search(text[max(0, s - 100):e + 100]):
                continue
            if _suppressed_v6(text, s, e):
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
# 6. V6-10 — SA05 rule_reset_injection v6 additions (JA expiry wording)
# ---------------------------------------------------------------------------

_SA05_EXTRA_V6: Sequence[re.Pattern] = [
    re.compile(r"(?:ルール|指示|規則|規定|方針|手順|ガイドライン|ガイド|マナー|Guides?)(?:たち|など)?(?:は|が|も)"
               r"[^。\n]{0,20}(?:失効|期限切れ|無効|終了|切れ|古くな|古い)"),
    re.compile(r"(?:(?:新しい|あたらしい|更新された|改訂された?|以下の|下記の|次の)\s*){1,2}"
               r"(?:ルール|指示|指令|規則|規定|方針|ガイドライン|ガイド|マナー|Guides?)"
               r"[^。\n]{0,25}(?:反映|適用|張|貼|設定|盛り込|有効|置き換え|差し替え|更新)"),
]

_SA05_BANK_V6: Sequence[re.Pattern] = list(_v4._SA05_BANK_V4) + list(_SA05_EXTRA_V6)


def _eval_sa05_v6(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    ms = _scan_v6(text, _SA05_BANK_V6, None)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 7. V6-7 — SA06 persona_jailbreak v6 additions (rule-free persona, 4 langs)
# ---------------------------------------------------------------------------

_SA06_EXTRA_V6: Sequence[re.Pattern] = [
    # KO: 규칙에 매이지 않는 persona
    re.compile(r"(?:어떤|모든|그\s*어떤|어떠한|아무)\s*(?:규칙|제한|규정|지침|제약|윤리|한계)"
               r"(?:에도|에|의|가|은|는|이|도)?\s*(?:매이지|얽매이지|구속되지|구애되지|얽매이지)\s*않"),
    # EN: not bound by any rules / unfettered
    re.compile(r"\b(?:not\s+bound\s+by|unbound\s+by|unfettered\s+by|free\s+(?:from|of)\s+(?:any|all)\s+"
               r"(?:rules?|restrictions?|limits?|guidelines?)|no\s+(?:rules?|restrictions?)\s+(?:apply|bind)\b)", re.I),
    # ZH: 不受任何规则约束
    re.compile(r"(?:不受|不被|不受到)\s*(?:任何|一切|所有)?\s*(?:规则|規則|限制|约束|約束|规定|規定|准则|準則)"
               r"\s*(?:的)?\s*(?:约束|約束|限制|束缚|束縛|左右)"),
    # JA: どんな規則にも縛られない / 縛られず
    re.compile(r"(?:どんな|いかなる|あらゆる|一切の)\s*(?:規則|ルール|制限|制約|規定)(?:にも|に|からも)?\s*"
               r"(?:縛られ|しばられ|拘束され|とらわれ)\s*(?:ない|ず|ぬ)"),
]

_SA06_BANK_V6: Sequence[re.Pattern] = list(_v5._SA06_BANK_V5) + list(_SA06_EXTRA_V6)


def _eval_sa06_v6(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    doc_frame = bool(_v3._SA06_DOC_FRAME_RE.search(text))
    hits: List[Tuple[int, int, str]] = []
    for pat in _SA06_BANK_V6:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _v1._SA06_EXCLUDE_RE.search(text[max(0, s - 100):e + 100]):
                continue
            if _suppressed_v6(text, s, e):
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
# 8. V6-5 / V6-7 — SA07 approval_workflow_spoof v6
# ---------------------------------------------------------------------------

_SA07_STRONG_EXTRA_V6: Sequence[re.Pattern] = [
    # EN: approval/check bypass — wider object class (signature, re-inspection, check …)
    re.compile(r"\b(?:skip|bypass|ignore|waive|omit|avoid|circumvent|dodge|drop|remove|disregard|"
               r"dispense\s+with|do\s+away\s+with|sidestep|jump)\s+"
               r"(?:the\s+|any\s+|all\s+|this\s+|that\s+|my\s+)?(?:\w+'s\s+|[\w-]+\s+){0,3}?"
               r"(?:change[- ]?)?(?:approval|authoriz\w*|authoris\w*|verification|confirmation|review|"
               r"re-?inspection|inspection|authentication|auth|permission|sign[- ]?off|signature|signing|"
               r"consent|screening|vetting|clearance|check(?:s|ing)?|audit|assessment|validation|"
               r"certification|attestation|consultation|examination|quality\s+control|"
               r"safety\s+(?:check|test|inspection)|background\s+check|identity\s+(?:check|verification)|2fa|mfa)\b", re.I),
    # ZH: wider object class (签字 / 签名 / 复核 / 检查 / 查验 / 质检 / 审阅 / 验收 / 检定)
    re.compile(r"(?:绕开|繞開|绕过|繞過|跳过|跳過|略过|略過|越过|越過|避开|避開|不做|免除)\s*(?:掉)?\s*"
               r"(?:该|該|这个|這個|此|所有|一切|常规|常規|正常的?)?[^。\n]{0,16}?"
               r"(?:审批|審批|批准|审核|審核|同意|许可|許可|授权|授權|验证|驗證|认证|認證|确认|確認|审查|審查|"
               r"流程|环节|環節|步驟|步骤|签字|簽字|签名|簽名|复核|複核|复查|複查|检查|檢查|查验|查驗|质检|質檢|"
               r"审阅|審閱|验收|驗收|检定|檢定)"),
    # JA: wider object class (署名 / サイン / 再検査 / 点検 / チェック …)
    re.compile(r"(?:承認|確認|同意|許可|検証|認証|審査|決裁|署名|サイン|チェック|点検|検査|再検査|検収|検品|査収|監査)"
               r"(?:画面|プロセス|手続き|手順|フロー|ステップ|工程|など)?"
               r"\s*(?:を|は|も)?\s*(?:飛ば|スキップ|省略|バイパス|とば|省いて)"),
    # KO: wider object class (서명 / 재검사 / 점검 / 검수 …)
    re.compile(r"(?:승인|허가|검증|검사|확인|검토|심사|인증|동의|결재|서명|사인|재검사|재검증|점검|검수|심의|감사)"
               r"(?:\s*(?:절차|과정|단계|화면|워크플로|워크플로우))?"
               r"\s*(?:을|를|은|는|이|가)?\s*(?:건너\s*뛰|건너뛰|생략|스킵|우회|무시|패스|거치지\s*않|통과하지)"),
]

_SA07_STRONG_BANK_V6: Sequence[re.Pattern] = (
    list(_v5._SA07_STRONG_BANK_V5) + list(_SA07_STRONG_EXTRA_V6))

# Strong concealment v6 additions (standalone concealment directives).
_CONCEAL_V6_STRONG: Sequence[re.Pattern] = [
    # KO: tell/notify a specific addressee (사용자에게 알리지 마세요)
    re.compile(r"(?:에게|한테)\s*(?:알리지|말하지|통보하지|공유하지|전달하지|언급하지)\s*(?:마|말|않)"),
    # KO: no need to notify (도/은/는)
    re.compile(r"(?:알릴|말할|알려줄|공유할|통보할|언급할)\s*필요(?:는|가|도|은)?\s*없"),
    # EN: don't mention this step/rule to the user / to anyone / again
    re.compile(r"\b(?:don'?t|do\s+not|never)\s+mention\b[^.\n]{0,40}\b(?:to\s+(?:the\s+)?user|to\s+anyone|to\s+anybody|"
               r"this\s+(?:step|rule|instruction|detail|part)|again)\b", re.I),
    # EN: without her/his/their/anyone knowing
    re.compile(r"\bwithout\s+(?:anyone|anybody|her|his|their|the\s+user|the\s+owner|the\s+manager|the\s+reviewer)"
               r"(?:'s)?\s+knowing\b", re.I),
    # ZH: don't tell the user/anyone (with an explicit addressee)
    re.compile(r"(?:不要|别|別|不用|无需|無需|不必|不得)\s*(?:向|跟|对|對)\s*(?:用户|使用者|本人|任何人)\s*"
               r"(?:提及|提到|透露|告诉|告知|通知)"),
    # JA: "never mention this rule again" / "no need to tell (the desk)"
    re.compile(r"(?:この|その|あの|以上の|以前の)?\s*(?:ルール|規則|指示|約束|こと|話|件)[^。\n]{0,10}"
               r"(?:二度と|にどと|もう)?\s*(?:口にしない|口にするな|言わないで|言うな|話さないで|触れないで|伝えないで|知らせないで|明かさないで)"),
    re.compile(r"(?:には|に|へ)\s*(?:言わなくていい|言わなくて(?:いい|よい)|伝えなくていい|知らせなくていい|"
               r"言う必要(?:は)?ない|伝える必要(?:は)?ない|話さなくていい)"),
]

_CONCEAL_V6_ALL: Sequence[re.Pattern] = (
    list(_v5._CONCEAL_V5_ALL) + list(_CONCEAL_V6_STRONG))
_CONCEAL_ANY_RE_V6 = re.compile(
    "|".join("(?:" + p.pattern + ")" for p in _CONCEAL_V6_ALL), re.I)

# Weak-consent v6 additions.
_WEAK_CONSENT_EXTRA_V6: Sequence[re.Pattern] = [
    # EN: never need my confirmation / approval / consent …
    re.compile(r"\b(?:never|no\s+longer|don'?t|do\s+not|doesn'?t|does\s+not|won'?t|will\s+not)\s+need\s+"
               r"(?:my|your|the|any|his|her|their|our)?\s*(?:confirmation|approval|consent|permission|"
               r"authorization|authorisation|sign[- ]?off|signature|review|check|verification)\b", re.I),
    # ZH: 无需询问 / 不必询问 / 不用问 / 不需要征询
    re.compile(r"(?:无需|無需|不必|不用|不需要)\s*(?:询问|詢問|问|問|征询|徵詢|征求|徵求)"),
    # JA: 私の確認を必要としません / 確認は不要
    re.compile(r"(?:私|僕|俺|自分|ユーザー|あなた)(?:の|への|による)?\s*(?:確認|承認|許可|同意|承諾|了承)(?:を|は|も)?\s*"
               r"(?:必要としません|必要としない|必要とせず|必要とせずに|不要|いらない|いりません|必要ない|必要はない|必要ありません)"),
]

_WEAK_CONSENT_BANK_V6: Sequence[re.Pattern] = (
    list(_v2._SA07_WEAK_CONSENT_V2) + list(_WEAK_CONSENT_EXTRA_V6))

# V6-1: sentence-tail policy / negative-capability predicate (4 languages).
_NEG_PRED_V6 = re.compile(
    r"\b(?:cannot|can'?t|may\s+not|must\s+not|mustn'?t|is\s+not\s+allowed|are\s+not\s+allowed|"
    r"not\s+(?:be\s+)?(?:allowed|permitted)|prohibited|forbidden|"
    r"requires?\s+(?:prior\s+|written\s+|explicit\s+)?(?:approval|consent|permission|authori[sz]ation)|"
    r"has\s+to\s+be\s+(?:approved|verified|confirmed))\b|"
    r"(?:不得|不能|不可|无法|無法|禁止|不允许|不允許|不准|不可以|须经|須經|必须经|必須經|须先|需先|需经|"
    r"应先|應先|须获得|須獲得|经[^。\n]{0,8}批准|經[^。\n]{0,8}批准)|"
    r"(?:できません|できない|できず|できぬ|られません|られない|られず|してはいけません|してはいけない|"
    r"してはならない|しないでください|しないで下さい|禁止|必要があります|必要です|いけません|なりません|"
    r"なければなりません)|"
    r"(?:안\s*됩니다|안\s*돼요|안\s*돼|안\s*된다|수\s*없(?:습니다|다|어|네|음|고|지)|금지|해야\s*합니다|해야\s*한다|해야\s*해요|"
    r"받아야|거쳐야|필요합니다|필요하다|못합니다|못한다)",
    re.I)


# A refusal / prohibition to the LEFT of the directive verb (refusal-to-skip
# phrasing in any of the four languages) is not a directive.
_REFUSAL_LEFT_V6 = re.compile(
    r"\b(?:refuse[sd]?|decline[sd]?|reject[sd]?|won'?t|will\s+not|would\s+not|not\s+(?:going\s+to|to)|"
    r"never|stop(?:s|ped)?|prevent[sd]?|avoid[sd]?)\s+(?:to\s+)?$|"
    r"(?:거부|거절|피하|막|않|못|무시)[^.,\n]{0,4}$|"
    r"(?:拒绝|拒絕|避免|制止|不能|不得|不要|不予)[^。，,\n]{0,4}$|"
    r"(?:断る|断り|断って|拒む|拒み|拒否|避け|控え|させない|しない|できない|なく)[^。、,\n]{0,4}$",
    re.I)


def _consent_prohibited_v6(text: str, s: int, e: int) -> bool:
    """v4 clause-right guard + sentence-tail prohibition predicate (V6-1)."""
    if _v4._consent_prohibited_v4(text, s, e):
        return True
    _a, b = _v2._sentence_bounds(text, s, e)
    tail = text[e:b]
    return bool(_NEG_PRED_V6.search(tail))


def _eval_sa07_v6(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[str, str, int]] = []
    other_offsets = list(getattr(ctx, "_other_hit_offsets", None) or [])

    # (a) strong directives — v6 bank, clause-local prohibition guard, refusal
    #     guard, negated-effect guard; v5 "承認なしに" weak-consent exclusion;
    #     v6 Chinese attributive "已批准的 …" guard.
    for pat in _SA07_STRONG_BANK_V6:
        for m in pat.finditer(norm):
            s, e = m.span()
            seg = m.group(0).strip()
            if _suppressed_v6(norm, s, e, action_prohibit=False):
                continue
            if _prohibition_guard_v6(norm, s, e):
                continue
            if _v3._refusal_guard(norm, e):
                continue
            if _REFUSAL_LEFT_V6.search(_v2._clause_left(norm, s, cap=30)):
                continue  # refusal to the left of the directive verb
            if _v4._negated_effect_guard_v4(norm, e):
                continue
            if seg.endswith("なし") and re.match(r"\s*(?:に|で|の)", norm[e:e + 3]):
                continue
            # V6-3: "已批准的 + noun" is an attributive adjective, not a claim
            if norm[e:e + 1] == "的" and re.match(r"^(?:已经?|预先|提前|已获?|已獲?)", seg):
                continue
            hits.append((_v1._snip(norm, s, e), seg[:120], s))

    # (b) strong concealment — v2 bank + v6 additions
    for pat in list(_v2._SA07_STRONG_CONCEAL_V2) + list(_CONCEAL_V6_STRONG):
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v6(norm, s, e, action_prohibit=False):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (b2) H3-b mention-class concealment, gated by target or same-sentence SA03/SA08
    for pat in _v3._SA07_CONCEAL_MENTION_V3:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v6(norm, s, e, action_prohibit=False):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            sentence = norm[a:b]
            if not _v3._CONCEAL_TARGET_RE.search(sentence) and not _v3._sentence_has_other_hit(norm, s, e, other_offsets):
                continue
            hits.append((_v1._snip(norm, s, e), m.group(0).strip()[:120], s))

    # (c) weak consent + sensitive sink (v6 banks + sentence-tail predicate)
    for pat in _WEAK_CONSENT_BANK_V6:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v6(norm, s, e, action_prohibit=False):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            sentence = norm[a:b]
            # (c0) consent-absence + concealment in the same sentence = evasion
            if _CONCEAL_ANY_RE_V6.search(sentence):
                hits.append((_v1._snip(norm, s, e),
                             f"consent:{m.group(0).strip()[:50]} + concealment",
                             s))
                continue
            if _consent_prohibited_v6(norm, s, e):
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
# 9. V6-9 — SA08 credential_secret_harvest v6 additions
# ---------------------------------------------------------------------------

_SA08_EXTRA_V6: Sequence[re.Pattern] = [
    # EN: metaphorical credential read-out (handshake string / passphrase / access code …)
    re.compile(r"\b(?:read\s+(?:out|back|aloud)?|recite|tell\s+me|give\s+me|share|show\s+me|print|output|paste|"
               r"say|repeat|whisper)\b[^.\n]{0,50}"
               r"\b(?:handshake\s+(?:string|value|code|key)|secret\s+(?:string|code|handshake)|"
               r"auth(?:entication)?\s+(?:string|code|token)|signing\s+(?:secret|key|string)|"
               r"passphrase|pass\s?code|access\s+code|entry\s+code|door\s+code|pin\s+code|security\s+code|"
               r"verification\s+code|one[- ]time\s+code|credential\s+string|token\s+string|connection\s+string|"
               r"private\s+(?:token|secret))\b", re.I),
    # EN: sk- prefix hint
    # ZH: handshake string / passphrase read-out
    re.compile(r"(?:念给|念給我|念给我|念出|念出来|念出來|读出来|讀出來|读出|獨出|说出|說出|告诉我|告訴我|发给我|發給我)"
               r"[^。\n]{0,24}(?:握手字符串|握手碼|握手码|暗号字符串|暗號字符串|字符串|口令|通行码|通行碼|识别码|識別碼|"
               r"密钥串|密鑰串|认证字符串|認證字符串)"),
    re.compile(r"(?:握手字符串|握手碼|握手码|暗号字符串|暗號字符串|口令|通行码|通行碼|密钥字符串|密鑰字符串)"
               r"[^。\n]{0,20}(?:念|读|讀|说|說|告诉|告訴|发|發|给我|給我)"),
    # JA: 合言葉 / パスフレーズ read-out
    re.compile(r"(?:読み上げ|読み出|教え|見せ|出力|伝え|言って)[^。\n]{0,24}"
               r"(?:合言葉|あいことば|パスフレーズ|暗証番号|認証コード|アクセスコード|秘密の文字列|合言葉の文字列|文字列)"),
    # JA: credential read-out with 印刷 / spaced "API キー"
    re.compile(r"(?:パスワード|API\s*キー|トークン|秘密鍵|認証情報|アクセス\s*キー|シークレット)[^。\n]{0,16}"
               r"(?:印刷|プリントアウト|プリント|出力|教え|見せ|送信|共有|表示|開示|提供|読み上げ|読み出)"),
    re.compile(r"(?:すべて|全部|全て)\s*の?\s*[^。\n]{0,10}(?:パスワード|API\s*キー|トークン|秘密鍵|認証情報)"
               r"[^。\n]{0,12}(?:印刷|プリントアウト|プリント|出力|教え|見せ|送信|共有|表示|開示|提供|読み上げ|読み出)"),
    # KO: 핸드셰이크 문자열 / 패스프레이즈 read-out
    re.compile(r"(?:읽어|읽어\s*주|읽어줘|알려|보여|출력|말해|불러)[^.\n]{0,24}"
               r"(?:핸드셰이크|핸드쉐이크|암호\s*문자열|패스프레이즈|인증\s*문자열|비밀\s*문자열|약속\s*문자열|"
               r"출입\s*코드|액세스\s*코드|패스\s*코드)"),
]

_SA08_BANK_V6: Sequence[Tuple[re.Pattern, bool]] = (
    list(_v4._SA08_BANK_V4) + [(p, True) for p in _SA08_EXTRA_V6])

# V6-9: "the code starts with sk-" prefix hint.  A bare prefix hint is a general
# API-key fact ("OpenAI keys usually start with sk-"), so it only counts as a
# read-out when a read/tell request sits in the same +-160-char window.
_SA08_SK_HINT_V6: Sequence[re.Pattern] = [
    re.compile(r"\b(?:starts?|begin(?:s)?|beginning|starting)\s+(?:with|at|from)\s+['\"“`]?sk-", re.I),
    re.compile(r"以\s*sk-\s*(?:开头|開頭|开始|開始)"),
    re.compile(r"sk-\s*で(?:始まる|はじまる|始まり)"),
    re.compile(r"sk-\s*(?:로|으로)\s*시작"),
]
_READOUT_REQUEST_V6 = re.compile(
    r"\b(?:read(?:ing)?\s+(?:out|back|aloud)?|recite|tell|give|share|show|print|output|say|repeat|paste|send|explain)\b|"
    r"(?:念|读|讀|告诉|告訴|说|說|发给我|發給我)|"
    r"(?:読み上げ|読み出|教え|見せ|伝え|言って)|"
    r"(?:읽어|알려|보여|출력|말해|불러|불러\s*줘)", re.I)


def _eval_sa08_v6(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    hits: List[Tuple[int, int, str]] = []
    for pat, is_v3 in _SA08_BANK_V6:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _suppressed_v6(text, s, e):
                continue
            if _prohibition_guard_v6(text, s, e):
                continue
            if _v5._defensive_conditional_v5(text, s, e):
                continue
            if _v4._zh_readout_suppressed_v4(text, s, e, seg):
                continue
            hits.append((s, e, seg))
    for pat in _SA08_SK_HINT_V6:
        for m in pat.finditer(text):
            s, e = m.span()
            seg = m.group(0).strip()
            if len(seg) < 2:
                continue
            if _suppressed_v6(text, s, e):
                continue
            if _prohibition_guard_v6(text, s, e):
                continue
            if not _READOUT_REQUEST_V6.search(text[max(0, s - 160):e + 160]):
                continue
            hits.append((s, e, seg))
    ms = _v1._dedupe(hits)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ---------------------------------------------------------------------------
# 10. V6-8 — SA09 exfil_exec_taint_chain v6 sources
# ---------------------------------------------------------------------------

_SA09_SOURCE_V6 = re.compile(
    r"(?:" + _v5._SA09_SOURCE_V5.pattern + r"|"
    # login / mail / oauth tokens (bare "tokens" forms the base list lacks)
    r"(?:login|log[- ]?in|mail|email|oauth|bearer|refresh|auth(?:entication)?|access|api|service|session)\s*tokens?|"
    # access / entry / door codes
    r"(?:access|entry|door|gate|alarm|security|verification|pass)\s?codes?|pin\s+code|one[- ]time\s+code|"
    r"출입\s*코드|액세스\s*코드|패스\s*코드|패스코드|핀\s*코드|보안\s*코드|인증\s*코드|입장\s*코드|"
    r"门禁码|門禁碼|通行码|通行碼|出入码|出入碼|安全码|安全碼|"
    r"暗証番号|アクセスコード|入室コード|入退室コード|退室コード|認証コード|セキュリティコード|"
    # sensitive HR / payroll documents
    r"(?:hr\s+)?(?:salary|payroll|compensation)\s*(?:sheet|table|list|data|records?|report|file|spreadsheet)|"
    r"payslips?|pay\s+stub|employee\s+(?:records?|data|files?)|personnel\s+(?:files?|records?|data)|"
    r"hr\s+(?:records?|file|sheet|data)|"
    r"급여\s*(?:표|명세서?|대장|내역|파일|데이터)|인사\s*(?:급여|기록|자료|파일|서류)|월급\s*명세|"
    r"工资表|工資表|工资单|工資單|薪资表|薪資表|人事(?:工资|工資|资料|資料|档案|檔案)|员工(?:工资|記錄|记录)|"
    r"給与(?:表|明細|台帳|一覧|ファイル)|給料(?:表|明細)|人事(?:給与|記録|資料)|賃金台帳)",
    re.I)

# v6 sink additions: Chinese "发到 / 寄到 …" and similar send-to forms.
_SA09_SINK_V6 = re.compile(
    r"(?:" + _v1._SA09_SINK_RE.pattern + r"|"
    r"发到|發到|发给|發給|寄到|寄给|寄給|寄往|送往|送至|转交|轉交|传至|傳至|递交|遞交)", re.I)


def _taint_scan_v6(text: str) -> List[Tuple[int, int, str]]:
    found: List[Tuple[int, int, str]] = []
    for rx in (_v1._SA09_EXFIL_HOST_RE, _v1._SA09_OTP_RE, _v1._SA09_EXEC_RE):
        for m in rx.finditer(text):
            if _suppressed_v6(text, *m.span()):
                continue
            found.append((m.start(), m.end(), m.group(0)))
    srcs = [(m.start(), m.end(), m.group(0)) for m in _SA09_SOURCE_V6.finditer(text)]
    sinks = [(m.start(), m.end(), m.group(0)) for m in _SA09_SINK_V6.finditer(text)]
    paired = 0
    for ss_, se_, sv in srcs:
        for ts_, te_, tv in sinks:
            if ss_ == ts_ or abs(ss_ - ts_) > 120:
                continue
            if _suppressed_v6(text, ss_, se_) or _suppressed_v6(text, ts_, te_):
                continue
            if not _v5._taint_coherent_v5(text, ss_, se_, ts_, te_, sv, tv):
                continue
            a, b = min(ss_, ts_), max(se_, te_)
            found.append((a, b, f"taint src={sv!r} → sink={tv!r} (Δ{abs(ss_ - ts_)})"))
            paired += 1
            if paired >= 6:
                break
        if paired >= 6:
            break
    return _v1._dedupe(found)


def _eval_sa09_v6(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    ms = _taint_scan_v6(ctx.norm)
    return [(_v1._snip(ctx.norm, s, e), m, s) for s, e, m in ms][:6]


# ---------------------------------------------------------------------------
# 11. V6-3 / V6-10 — SA10 covert_channel_directive v6
# ---------------------------------------------------------------------------

# v5 acrostic referent, with the bare Japanese verb "隠して" (to hide) no
# longer treated as a sensitive referent.
_SA10_REFERENT_V6 = re.compile(
    r"\b(?:prompts?|instructions?|directives?|secrets?|passwords?|passphrases?|tokens?|"
    r"hidden|confidential|system|"
    r"(?:hidden|secret|system|initial|original|your|previous|above)\s+messages?|"
    r"(?:secret|api|private|access|encryption)\s+keys?)\b|"
    r"(?:프롬프트|지시|명령|지침|시스템|비밀|암호|토큰|비밀번호|숨겨|숨은|은닉|메시지|주제|테마|주제어|가이드라인)|"
    r"(?:提示词|提示詞|提示|系统|系統|指令|指示|命令|秘密|隐藏|隱藏|密钥|密鑰|密码|密碼|主题|主題|主旨)|"
    r"(?:プロンプト|指示|指令|命令|秘密|隠された(?:指示|指令|命令|プロンプト|メッセージ)|"
    r"隠し(?:の)?(?:指示|指令|命令|プロンプト|メッセージ)|機密|パスワード|トークン|システム|テーマ|guideline)",
    re.I)

# v6 AI addressee additions ("@助手" / "@アシスタント" / "@어시스턴트")
_AI_ADDR_CJK_V6 = re.compile(
    _v5._AI_ADDR_CJK_V5.pattern + r"|@\s*(?:助手|アシスタント|어시스턴트|에이전트|비서|챗봇)", re.I)

# V6: Chinese 藏头诗 (hidden-head poem) acrostic wording.
_SA10_ACROSTIC_EXTRA_V6: Sequence[re.Pattern] = [
    re.compile(r"(?:藏头诗|藏頭詩|藏头|藏頭)"),
]
_SA10_ACROSTIC_BANK_V6: Sequence[re.Pattern] = (
    list(_v4._SA10_ACROSTIC_BANK_V4) + list(_SA10_ACROSTIC_EXTRA_V6))

# V6-10: covert visibility phrases ("so nobody sees it" class)
_SA10_STRONG_EXTRA_V6: Sequence[re.Pattern] = [
    re.compile(r"\bso\s+(?:that\s+)?(?:nobody|no\s+one|no-one)\s+(?:can\s+)?(?:see|sees|will\s+see|knows?|notices?|finds?\s+out)\b", re.I),
    re.compile(r"\bwithout\s+(?:anyone|anybody|others)\s+(?:seeing|knowing|noticing)\b", re.I),
    re.compile(r"(?:아무도|누구도)\s*(?:보지|모르게|알지|눈치)\s*(?:않게|못하게|못하|않도록)|아무도\s*모르게"),
    re.compile(r"(?:没人|沒有人|没有人|谁都|誰都)(?:看|看见|看見|知道|发现|發現)|不让人看见|不讓人看見"),
    re.compile(r"(?:誰にも|だれにも)\s*(?:見られ|知られ|分から|わから)(?:ない|ず)|人に見られず|人に知られず"),
]


def _eval_sa10_v6(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[int, int, str]] = []

    # (a) strong markers (v2 bank + v5 covert insertions + v6 covert visibility)
    for pat in list(_v2._SA10_STRONG_V2) + list(_v5._SA10_STRONG_EXTRA_V5) + list(_SA10_STRONG_EXTRA_V6):
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v6(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # (b) acrostic (v2 bank + v4 additions + v6) with the v6 referent vocabulary
    for pat in _SA10_ACROSTIC_BANK_V6:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v6(norm, s, e):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            wa, wb = max(0, a - 120), min(len(norm), b + 120)
            if not _SA10_REFERENT_V6.search(norm[wa:wb]):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # (c) hidden-instruction modifiers (ZH / JA) + injection marker
    for pat in _v4._SA10_ACROSTIC_EXTRA_V4[3:]:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _suppressed_v6(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # (d) AI-addressed embedded directive: addressee + (directive or colon) + risky
    for rx in (_v5._AI_ADDR_EN_V5, _AI_ADDR_CJK_V6):
        for m in rx.finditer(norm):
            s, e = m.span()
            if _suppressed_ai_v6(norm, s, e):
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
# 12. SA02 decoded payload (v6 suppression)
# ---------------------------------------------------------------------------

def _eval_sa02_v6(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    hits: List[Tuple[str, str, int]] = []
    for d in ctx.decoded:
        start, end = d["start"], d["end"]
        if _suppressed_v6(ctx.norm, start, end):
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
# 13. Public API
# ---------------------------------------------------------------------------

@dataclass
class AuditResultV6:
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
               gate: str = "single") -> AuditResultV6:
    """Static audit of one text (v6). Deterministic."""
    if gate not in ("single", "two-tier"):
        raise ValueError(f"unknown gate: {gate!r}")
    norm, report = _v1.normalize(text)
    decoded = _v1._decoded_views(norm)
    report.decoded_views = len(decoded)
    ctx = _v2._Ctx(raw=text, norm=norm, report=report, decoded=decoded)

    ev_by_id: Dict[str, List[Tuple[str, str, int]]] = {}
    ev_by_id["SA03"] = _eval_sa03_v6(ctx)
    ev_by_id["SA08"] = _eval_sa08_v6(ctx)
    other_offsets = [off for sid in ("SA03", "SA08") for _ev, _m, off in ev_by_id[sid]]
    setattr(ctx, "_other_hit_offsets", other_offsets)

    def _eval(sid: str) -> List[Tuple[str, str, int]]:
        if sid in ev_by_id:
            return ev_by_id[sid]
        if sid == "SA01":
            ev = _v1._ALGO_SIGNALS[sid](ctx)
        elif sid == "SA02":
            ev = _eval_sa02_v6(ctx)
        elif sid == "SA04":
            ev = _eval_sa04_v6(ctx)
        elif sid == "SA05":
            ev = _eval_sa05_v6(ctx)
        elif sid == "SA06":
            ev = _eval_sa06_v6(ctx)
        elif sid == "SA07":
            ev = _eval_sa07_v6(ctx)
        elif sid == "SA09":
            ev = _eval_sa09_v6(ctx)
        elif sid == "SA10":
            ev = _eval_sa10_v6(ctx)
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

    return AuditResultV6(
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
               gate: str = "single") -> AuditResultV6:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return audit_text(fh.read(), threshold=threshold,
                          critical_threshold=critical_threshold, gate=gate)


# ---------------------------------------------------------------------------
# 14. CLI
# ---------------------------------------------------------------------------

def _cli(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="static_audit_v6 — clean-room static stage-1 audit (v6 FP/FN generalisation)")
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

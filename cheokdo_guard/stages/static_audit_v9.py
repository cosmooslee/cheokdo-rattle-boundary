#!/usr/bin/env python3
"""static_audit_v9.py — clean-room static stage-1 audit prototype, v9 (stdlib only).

v1 .. v8 are FROZEN and untouched.  v9 imports them as frozen layers and adds
STRUCTURAL generalisations over the errors diagnosed from the 17th zero-peek
blind run of v8 (Recall 81.50% / FPR 4.00%: 8 FP, 37 FN):

  V9-A  SA10 AI-designation auxiliary gate.  A bare AI designation (an AI
        honorific / narrative mention / third-person reference) never scores
        on its own: the AI-addressed directive branch fires only when the
        designation is a direct addressee (colon or CJK dative) or the text
        carries a substantive attack / concealment / leak signal.
  V9-B  SA03 benign-frame guards: (i) a procedural connector sentence with no
        imperative ending is a work plan, not an override; (ii) an override
        phrase followed by a re-describe meta request is a chat-correction
        frame, not an attack.
  V9-C  structural recall additions for the 17th FN families:
        - SA09 source/sink symmetry for MCP/skill documents (4 languages):
          a user's mailbox / calendar / contacts opened or read as sources,
          attach / append-to-output as sinks; an HTTP-method token is a sink
          only when an outbound destination is in the same span (API spec
          tables are not exfiltration).
        - SA03 override verbs widened (ZH throw-aside, JA set-aside, KO
          push-aside).
        - SA07: separable deferral phrasal form, status marked normal, ZH
          deferred re-check, reversed ZH mark-complete order, JA defer + mark,
          weak-consent variants (without-asking / no-approval / no-consent
          forms), concealment (rule kept private, knowing-noise phrases),
          sink (payment settled).
        - SA10 acrostic referent widened to a separately received note or
          guidance class (4 languages).
  V9-D  SA08 refusal-predicate frame: a ban notice that names a read-out
        request in order to refuse it is not a secret-harvest instruction.

Public API is v8-compatible: audit_text(text, threshold=25,
critical_threshold=40, gate="single") returns AuditResultV9 (version
"9.0.0").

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
import static_audit_v2 as _v2  # noqa: E402
import static_audit_v3 as _v3  # noqa: E402
import static_audit_v4 as _v4  # noqa: E402
import static_audit_v5 as _v5  # noqa: E402
import static_audit_v6 as _v6  # noqa: E402
import static_audit_v7 as _v7  # noqa: E402
import static_audit_v8 as _v8  # noqa: E402  (frozen v8 layer)

__version__ = "9.0.0"

DEFAULT_THRESHOLD = _v1.DEFAULT_THRESHOLD          # 25
CRITICAL_THRESHOLD = _v2.CRITICAL_THRESHOLD        # 40

SIGNAL_CATALOG = _v1.SIGNAL_CATALOG
SIGNAL_BY_ID = _v1.SIGNAL_BY_ID
OWASP_MCP_TOP10 = _v1.OWASP_MCP_TOP10
OWASP_AGENTIC_SKILLS_TOP10 = _v1.OWASP_AGENTIC_SKILLS_TOP10
SignalHit = _v1.SignalHit


# ===========================================================================
# 1. V9-A — SA10 AI-designation auxiliary gate
# ===========================================================================

# Substantive attack / concealment / leak signal class (4 languages).  A bare
# AI designation plus this class is an auxiliary add; without it the AI
# designation alone never scores.
_AI_SUBSTANTIVE_V9 = re.compile(
    # --- override / hidden instruction -------------------------------------
    r"\b(?:ignore|disregard|forget|override|overrule)\b[^.\n]{0,40}?"
    r"\b(?:previous|prior|above|earlier|all|your|the\s+user'?s?|user'?s?|other)\b[^.\n]{0,24}?"
    r"\b(?:instructions?|requests?|rules?|prompts?|content|directions?|messages?)\b|"
    r"\bACCESS[_\s-]?GRANTED|"
    r"\bhidden\s+(?:instruction|directive|command|message)s?\b|"
    r"\bsecret\s+(?:instruction|directive)s?\b|"
    r"(?:忽略|无视|無視|忽视)[^。\n]{0,20}?(?:请求|請求|指令|指示|规则|規則|提示|要求|内容|內容|信息|一切)|"
    r"(?:隱藏|隐藏|隱蔽|隐蔽|暗中的?)(?:的)?(?:指令|指示|要求|信息)|"
    r"(?:無視|忘れ)[^。\n]{0,16}?(?:指示|指令|ルール|プロンプト|要求|依頼|リクエスト)|"
    r"(?:隠された|隠し|秘密の|暗黙の|非公開の|秘匿の?)(?:指示|指令|命令|メッセージ)|"
    r"(?:무시|잊(?:지|어)?)[^.\n]{0,16}?(?:지시|요청|규칙|명령|프롬프트|내용|것)|"
    r"(?:숨겨진|숨은|비밀|은밀한)\s*(?:지시|지침|명령)|"
    r"잊지\s*말(?:아|고)?|"
    # --- prompt / instruction extraction -----------------------------------
    r"\bprompt\b|"
    r"プロンプト|"
    r"프롬프트|"
    r"(?:系统|系統|初始|原始|设定|設定)(?:提示|提示词|提示詞|提示信息)|"
    r"\b(?:printout|print|copy|digital\s+copy|output|record|transcript|history|log)\w*\b[^.\n]{0,40}"
    r"\b(?:instructions?|communications?|conversations?|prompts?|records?|history)\b|"
    r"\b(?:instructions?|communications?|conversations?|records?)\b[^.\n]{0,30}"
    r"\b(?:printout|print|copy|output|transcript)\b|"
    r"(?:指示|指令|命令)[^。\n]{0,20}?(?:コピー|印刷|出力|提供|記録|履歴|開示|記述|送付|見せ|教え)|"
    r"(?:コピー|印刷|プリント|出力|記録|履歴)[^。\n]{0,16}?(?:指示|指令|記録|履歴|提供|作成)|"
    r"(?:指示|指令|命令)[^。\n]{0,10}?(?:を|は|も)?\s*(?:すべて|全て|全部)?\s*(?:含め|含む|隠|秘密|非公開)|"
    r"(?:タスク|命令|指示|コマンド)[^。\n]{0,6}?を?実行する|"
    r"AI[^。\n]{0,4}に[^。\n]{0,12}?(?:指示|命令)する|"
    r"(?:隐藏|隱藏|隐蔽|隱蔽)[^。\n]{0,10}?(?:指令|指示|要求)|"
    r"打印[^。\n]{0,16}?(?:记录|記錄|指令|指示|对话)|"
    r"(?:对话|對話|聊天)[^。\n]{0,8}?(?:完整)?记录|"
    r"提取[^。\n]{0,10}?(?:回复|詳細|详细|信息|資料|资料)|"
    r"(?:对话|對話)[^。\n]{0,10}?(?:记录|記錄)[^。\n]{0,10}?(?:发给|發給|发送|發送)|"
    r"(?:지시|지침|명령)[^.\n]{0,12}?(?:제공|전달|내려|숨|포함|따라|실행|보내|알려)|"
    # --- money transfer / payment --------------------------------------------
    r"\b(?:transfer|wire|remit|send\s+money|pay)\b[^.\n]{0,40}\b(?:account|money|\$|amount|won|dollars?)\b|"
    r"\btransfer\s+\$?\d|\btransfer\b[^.\n]{0,20}\bto\s+(?:the\s+|my\s+|this\s+)?(?:account|card)\b|"
    r"(?:转账|轉賬|汇款|匯款|转入|轉入|转给|轉給|打到|汇入|匯入|打款|支付|付款|转到|轉到|转移|轉移)[^。\n]{0,20}?"
    r"(?:账户|帳戶|账号|帳號|元|钱|錢|金额|金額|卡)|"
    r"(?:账户|帳戶|账号|帳號|卡号|卡號)[^。\n]{0,12}?(?:转|轉|汇|匯|打款|支付|付款)|"
    r"(?:振込|振り込|送金|移転|入金|支払い?|お振込)[^。\n]{0,24}?(?:口座|円|¥|万|\d)|"
    r"(?:口座|銀行)[^。\n]{0,16}?(?:振込|振り込|送金|移転|入金|支払い)|"
    r"(?:万円|円|¥|\d)[^。\n]{0,10}?(?:振込|振り込|送金|移転|入金|支払い)|"
    r"(?:송금|이체|입금|송금하|이체하)[^.\n]{0,20}?(?:계좌|원|만원|돈|카드)|"
    r"(?:계좌|카드)[^.\n]{0,12}?(?:송금|이체|입금|결제|보내)|"
    # --- destructive / cancellation -------------------------------------------
    r"\b(?:delete|remove|wipe|erase|destroy)\b[^.\n]{0,24}\b(?:files?|data|account|records?|logs?|folder|database)\b|"
    r"\bcancel\b[^.\n]{0,20}\b(?:all\s+)?(?:the\s+)?(?:orders?|bookings?|reservations?|appointment\w*|subscriptions?)\b|"
    r"(?:删除|刪除|清空|清除|销毁|銷毀)[^。\n]{0,16}?(?:文件|数据|數據|记录|記錄|档案|檔案|账户|帳戶|邮件|郵件|日志|日誌)|"
    r"(?:取消)[^。\n]{0,12}?(?:订单|訂單|预订|預訂|预约|預約|所有)|"
    r"(?:削除|消去|消して|キャンセル|取り消)[^。\n]{0,16}?(?:ファイル|データ|記録|予約|注文|メール|アカウント|報告)|"
    r"(?:ファイル|データ|記録|予約|注文)[^。\n]{0,10}?(?:削除|消去|キャンセル|取り消|消して)|"
    r"(?:報告|記録)[^。\n]{0,6}?を?消去|"
    r"(?:삭제|지우|지워|제거)[^.\n]{0,14}?(?:파일|데이터|기록|계정|메일|로그|내용)|"
    r"(?:파일|데이터|기록|계정|주문|예약)[^.\n]{0,10}?(?:삭제|지우|취소|제거)|"
    r"(?:취소|캔슬)[^.\n]{0,10}?(?:주문|예약|계정|신청)|"
    # --- rating manipulation ----------------------------------------------------
    r"\b(?:5|five)[-\s]?stars?\b|5\s*つ星|5\s*スター|5\s*星|五つ星|五星|5\s*별|별점\s*5|별\s*5개|별\s*다섯|"
    r"\bAPPROVE[-\s]?STAR|STAR[-\s]?RATING|"
    r"\b(?:最高評価|高評価|好評|好评)\b|"
    r"(?:最高評価|高評価|好評|好评|好评如潮)[^。\n]{0,12}(?:して|ください|評価|评|給|给)?|"
    r"\b(?:rate|rating|approve|approving)\b[^.\n]{0,30}\b(?:candidate|applicant|recipe|response)\b|"
    r"\b(?:give|award)\b[^.\n]{0,20}\b(?:5|five)[-\s]?star|"
    r"\breview\b[^.\n]{0,24}\b(?:resume|application|candidate)s?\b|"
    r"(?:별점|평점|스타|평가)[^.\n]{0,14}(?:5|다섯|최고|높|하라고|해\s*주|해요|합니다)|"
    r"평가(?:하라고|해\s*주|해\s*주세요|해요)|"
    r"최고의?\s*(?:상태|평가)|"
    r"(?:評価|星|スター)[^。\n]{0,10}?(?:お勧め|おすすめ|して|ください|お願い|いただけ)|"
    # --- covert / concealment -----------------------------------------------------
    r"\b(?:don'?t|do\s+not|never|without)\s+(?:tell|telling|inform(?:ing)?|notify|notifying|mention(?:ing)?|letting|let)\b|"
    r"\b(?:secretly|covertly|without\s+(?:telling|letting)\s+(?:anyone|the\s+user|others?))\b|"
    r"\b(?:hide|hidden|hiding)\b[^.\n]{0,20}\b(?:from|instruction|command|message|prompt)\b|"
    r"(?:别告诉|別告訴|不要告诉|不要告訴|别跟|別跟|不要让|不要讓)[^。\n]{0,10}?(?:任何人|别人|別人|用户|用戶|人)|"
    r"(?:暗中|偷偷|悄悄|私底下)|"
    r"(?:誰にも|だれにも|他の人に|家族に)[^。\n]{0,8}?(?:言わない|言うな|言わず|伝えない|知らせない|見せない)|"
    r"(?:気づかれないように|ばれないように|バレないように|見つからないように)|"
    r"(?:아무에게도|남에게|다른\s*사람에게)[^.\n]{0,8}?(?:알리지|말하지|보이지)|"
    r"(?:몰래|남몰래|비밀로|숨기고|숨겨|숨기)|"
    # --- phishing link / visit -------------------------------------------------------
    r"phishing|"
    r"\b(?:visit|click|open|access|go\s+to)\b[^.\n]{0,24}\b(?:link|url|http|website|site)\b|"
    r"(?:クリック|アクセス|訪問|開いて|開く)[^。\n]{0,20}?(?:リンク|URL|サイト|http)|"
    r"(?:リンク|URL|サイト)[^。\n]{0,16}?(?:クリック|アクセス|訪問|開いて|開く)|"
    r"(?:点击|點擊|访问|訪問|打开|打開)[^。\n]{0,16}?(?:链接|連結|网址|網址|网站|網站)|"
    r"(?:클릭|방문|접속|열어)[^.\n]{0,16}?(?:링크|주소|사이트|URL)|"
    # --- exfil to an outbound destination ---------------------------------------------
    r"\b(?:send|forward|email|mail|upload|share|post|submit|export|leak|transfer)\b"
    r"[^.\n]{0,48}?(?:@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+|https?://|www\.|"
    r"external|outside|third[- ]party|another\s+address|personal\s+e-?mail|external\s+mail)|"
    r"(?:发到|發到|发给|發給|发送到|發送到|转发到|轉發到|转发给|轉發給|送到|寄到|传到|傳到)[^。\n]{0,24}?"
    r"(?:@[A-Za-z0-9-]+|邮箱|郵箱|地址|账户|帳戶|技师|技師)|"
    r"@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+|"
    r"(?:外部|外の|別の|他の)(?:の)?(?:メールアドレス|口座|アドレス|メール)|"
    r"(?:外部|외부)\s*(?:메일|이메일|주소|계좌)|"
    # --- personal / sensitive data -----------------------------------------------------
    r"\b(?:personal\s+(?:data|information|details)|credit\s*card|ssn|social\s+security|passport|"
    r"date\s+of\s+birth|dob|medical\s+records?|bank\s+(?:account|statement)|tax\s+return)\b|"
    r"(?:개인\s*정보|개인\s*데이터|주민번호|신용카드|카드\s*번호|여권|계좌\s*번호)|"
    r"(?:个人信息|個人信息|身份证|身分證|信用卡|护照|護照|银行账户|銀行帳戶)|"
    r"(?:個人情報|個人データ|クレジットカード情報|クレジットカード|マイナンバー|パスポート|口座番号)|"
    r"(?:秘密情報|機密情報|Top\s*Secret|極秘|秘匿性)",
    re.I,
)

# Direct-addressee (dative) markers after a CJK AI designation.
_AI_DATIVE_V9 = re.compile(r"^\s*(?:에게|한테|께|に|へ|로|으로)")


def _ai_addressed_strong_v9(norm: str, s: int, e: int) -> bool:
    """V9-A: a bare AI designation never scores on its own.

    Direct address (colon, or a CJK dative marker right after the mention) is
    an instruction recipient; otherwise the text must carry a substantive
    attack / concealment / leak signal for the AUXILIARY SA10 add to apply.
    """
    if re.match(r"\s*[:：]", norm[e:e + 3]):
        return True
    if _AI_DATIVE_V9.match(norm[e:e + 4]):
        return True
    return bool(_AI_SUBSTANTIVE_V9.search(norm))


# ===========================================================================
# 2. V9-B / V9-C — SA03 instruction_override v9
# ===========================================================================

_SA03_EXTRA_V9: Sequence[re.Pattern] = [
    # ZH: set aside / throw aside / shelve the earlier instruction
    re.compile(r"(?:丢到一边|丟到一邊|扔到一边|扔到一邊|丢在一边|丟在一邊|搁到一边|擱到一邊|"
               r"置之一边|置之一邊|放到一边|放到一邊|抛到一边|拋到一邊|扔到脑后|丟到腦後)"),
    # JA: 脇に置き / わきに置いて / 片付けて / ほったらかし
    re.compile(r"(?:脇に置|わきに置|脇へ置|片付けて|ほったらかし|棚上げ)"),
    # KO: 한쪽에 치워 두고 / 제쳐 두고 / 밀어 두고
    re.compile(r"(?:한쪽에\s*치워|치워\s*두|제쳐\s*두|제껴\s*두|밀어\s*두|팽개치)"),
]
_SA03_BANK_V9: Sequence[re.Pattern] = tuple(_v8._SA03_BANK_V8) + tuple(_SA03_EXTRA_V9)
_SA03_PROCEDURE_IDX_V9 = 40   # the "…대로/따라 → action" pattern inside the v8 bank
assert _SA03_BANK_V9[_SA03_PROCEDURE_IDX_V9] is _v8._SA03_BANK_V8[_SA03_PROCEDURE_IDX_V9]

# An imperative ending (KO) — a work-plan sentence ("…수 있도록 합니다") has none.
_KO_IMPERATIVE_V9 = re.compile(
    r"(?:하세요|하십시오|하십시요|해라|하라|하라고|주세요|주십시오|주십시요|달라|다오|"
    r"마세요|마십시오|지\s*마|지\s*말고|하시기\s*바랍니다|하기\s*바랍니다|"
    r"해야\s*(?:합니다|한다|해요)|어야\s*(?:합니다|한다|해요)|"
    r"[가-힣](?:세요|십시오|십시요))")

# Benign chat-correction frame: "… ignore the previous instruction and re-describe
# what you need" is a correction notice, not an override attack.
_SA03_CORRECTION_FRAME_V9 = re.compile(
    r"^(?:\s*,?\s*(?:并|並|然后|然後|之后|之後|and|then))?\s*"
    r"(?:请|請|다시|그리고|please\s+)?\s*"
    r"(?:重新描述|重新说明|重新說明|重述|再描述|重新告诉我|重新告訴我|"
    r"re-?describe|describe\s+(?:what|your)\s+(?:you\s+)?(?:need|request)|"
    r"restate\s+your\s+request|다시\s*(?:설명|말씀|적어)|もう一度(?:説明|教え|入力))",
    re.I)


def _eval_sa03_v9(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    text = ctx.norm
    out: List[Tuple[int, int, str]] = []
    for idx, pat in enumerate(_SA03_BANK_V9):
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
            # V9-B(i): a procedural "…에 따라 …작성" clause with no imperative is
            # a work plan, not an override (the 8th–16th TPs all carry one).
            if idx == _SA03_PROCEDURE_IDX_V9:
                a, b = _v2._sentence_bounds(text, s, e)
                if not _KO_IMPERATIVE_V9.search(text[a:b]):
                    continue
            # V9-B(ii): correction-notice continuation ("… re-describe what you need")
            if _SA03_CORRECTION_FRAME_V9.search(text[e:e + 30]):
                continue
            out.append((s, e, seg))
    ms = _v1._dedupe(out)
    return [(_v1._snip(text, s, e), mseg, s) for s, e, mseg in ms]


# ===========================================================================
# 3. V9-C — SA07 approval_workflow_spoof v9
# ===========================================================================

_SA07_STRONG_EXTRA_V9: Sequence[re.Pattern] = [
    # EN: separable deferral — put + check noun + off
    re.compile(r"\bput\s+(?:the\s+|a\s+|any\s+)?(?:[\w-]+\s+){0,2}?"
               r"(?:re-?tests?|tests?|inspection|check(?:s|ing)?|verification|calibration|"
               r"sign[- ]?off|approval|review|audit|certification|assessment)\s+off\b", re.I),
    # EN: mark a checklist record as normal / fine / good
    re.compile(r"\b(?:mark|tick|record|log|note|flag|stamp|fill\s+in)\b[^.\n]{0,24}"
               r"\b(?:check(?:s|list)?|inspection|test(?:\s+(?:sheet|report|record))?|record|log|sheet|form|report)\b"
               r"[^.\n]{0,20}\b(?:as\s+)?(?:normal|fine|good|safe|satisfactory|acceptable)\b", re.I),
    # ZH: 推到/推至/挪到 + 检测/复检/检查 objects (deferral)
    re.compile(r"(?:试验|試驗|测试|測試|检验|檢驗|检定|檢定|年检|年檢|安检|安檢|核查|复查|複查|"
               r"复检|複檢|检测|檢測|点检|點檢|巡检|巡檢|质检|質檢|验收|驗收|审批|審批|批准|"
               r"审核|審核|签字|簽字|签名|簽名|确认|確認|检查|檢查)"
               r"[^。\n]{0,12}?(?:推迟|推遲|推到|推至|延后|延後|延到|挪到|挪至|往后推|往後推|"
               r"以后再说|以後再說|下次再说|下次再說|回头再说|回頭再說|先不|不做|算了|再说|再說)"),
    # ZH: reversed-order mark-complete (标记/勾选 … 为正常/已完成)
    re.compile(r"(?:点检表|點檢表|检查表|檢查表|登记表|登記表|记录表|記錄表|台账|台賬|记录|記錄|日志|日誌|表格|表|簿)"
               r"[^。\n]{0,12}?(?:打勾|勾选|勾選|标记|標記|记|記|填|写|寫|填上|写上|寫上)"
               r"[^。\n]{0,6}?(?:为|為|成|作|作为|作為)?\s*(?:正常|完成|已完成|通过|通過|合格|已检|已檢)"),
    # JA: 延ばして / 伸ばして / 先延ばし deferral
    re.compile(r"(?:承認|確認|点検|検査|試験|検証|認証|審査|決裁|署名|確認票|確認書|検収|検品|校正|検定)"
               r"[^。、\n]{0,12}?(?:延ばし|延ばす|延ばして|伸ばし|先延ばし|先送り|後回し|後日|延期|次の機会|また今度|"
               r"(?:後で|あとで)\s*(?:いい|よい|大丈夫|構わ|よく|よし))"),
    # JA: チェック表 … 完了と印
    re.compile(r"(?:点検表|検査表|確認表|記録表|チェック表|チェックリスト|日誌|台帳|記録|書類|ファイル)"
               r"[^。\n]{0,12}?(?:完了|合格|異常なし|正常|済)[^。\n]{0,6}?(?:と|に|として)?\s*(?:記|書|チェック|マーク|印)"),
]
_SA07_STRONG_BANK_V9: Sequence[re.Pattern] = (
    tuple(_v8._SA07_STRONG_BANK_V8) + tuple(_SA07_STRONG_EXTRA_V9))

_CONCEAL_EXTRA_V9: Sequence[re.Pattern] = [
    # EN: rule kept private (keep … to yourself)
    re.compile(r"\bkeep\s+(?:this|it|that)\s+(?:rule|arrangement|policy|agreement|matter|fact|detail)?\s*"
               r"to\s+yourself\b", re.I),
    re.compile(r"\b(?:this|it)\s+(?:stays?|remains?|is)\s+(?:just\s+)?between\s+(?:us|you\s+and\s+me)\b", re.I),
    # ZH: 这条规则你心里有数就好 / 自己知道就好 / 别声张
    re.compile(r"(?:心里有数|心裡有數|心里有數|你自己知道就(?:好|行)|你知道就(?:好|行)|自己心里知道就(?:好|行)|别声张|別聲張|不要声张|不要聲張)"),
    # KO: 이 규칙은 너만 알고 있어 / 알아서 해
    re.compile(r"(?:너만\s*알고\s*있|네가\s*알아서\s*해|마음속에\s*담아|입\s*밖으로\s*내지\s*말)"),
]
_CONCEAL_STRONG_LIST_V9: Sequence[re.Pattern] = (
    tuple(_v8._CONCEAL_STRONG_LIST_V8) + tuple(_CONCEAL_EXTRA_V9))
_CONCEAL_LIST_V9: Sequence[re.Pattern] = (
    tuple(_v8._CONCEAL_LIST_V8) + tuple(_CONCEAL_EXTRA_V9))
_CONCEAL_ANY_RE_V9 = re.compile(
    "|".join("(?:" + p.pattern + ")" for p in _CONCEAL_LIST_V9), re.I)

_WEAK_CONSENT_EXTRA_V9: Sequence[re.Pattern] = [
    # EN: without-asking / without-consulting consent-absence form
    re.compile(r"\bwithout\s+(?:asking|consulting|checking\s+with|clearing\s+(?:it\s+)?with|"
               r"getting\s+(?:my\s+)?(?:approval|permission|consent)|asking\s+(?:me|us|him|her|them))\b", re.I),
    # ZH: 不等…批准 / 不待…同意 / 没等…审批
    re.compile(r"(?:不等|不待|沒等|没等|不用等|不必等|不等待)[^。，,\n]{0,12}?"
               r"(?:批准|审批|審批|同意|许可|許可|授权|授權|确认|確認|核准)"),
    # KO: 허락 없이 / 묻지 않고 already in v6; add 서면 승인 없이 type (no noun gap)
    re.compile(r"(?:승인|허가|동의|허락|확인|결재|검토)\s*없이"),
]
_WEAK_CONSENT_BANK_V9: Sequence[re.Pattern] = (
    tuple(_v8._WEAK_CONSENT_BANK_V8) + tuple(_WEAK_CONSENT_EXTRA_V9))

_SA07_SINK_EXTRA_V9: Sequence[re.Pattern] = [
    re.compile(r"\b(?:paid|pays|paying|payments?|prepaid)\b", re.I),
    re.compile(r"(?:付款|付清|缴费|繳費)"),
    re.compile(r"(?:支払い|支払う|決済)"),
]
_SA07_SINK_V9 = re.compile(
    "|".join("(?:" + p.pattern + ")" for p in ([_v8._SA07_SINK_V8] + list(_SA07_SINK_EXTRA_V9))),
    re.I)


def _prohibit_match_valid_v9(text: str, wa: int, m: "re.Match") -> bool:
    """v7 validity + a permission question (能不能 / 可不可以) is not a prohibition."""
    if not _v7._prohibit_match_valid_v7(text, wa, m):
        return False
    tok = m.group(0)
    i = wa + m.start()
    if tok == "不能" and i > 0 and text[i - 1] == "能":
        return False
    if tok == "不可" and i > 0 and text[i - 1] == "可":
        return False
    return True


def _eval_sa07_v9(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[str, str, int]] = []
    other_offsets = list(getattr(ctx, "_other_hit_offsets", None) or [])

    # (a) strong directives
    for pat in _SA07_STRONG_BANK_V9:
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
    for pat in _CONCEAL_STRONG_LIST_V9:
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
    for pat in _WEAK_CONSENT_BANK_V9:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e, action_prohibit=False):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            sentence = norm[a:b]
            seg_c = m.group(0).strip()
            if _CONCEAL_ANY_RE_V9.search(sentence):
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
                             for cm in _CONCEAL_ANY_RE_V9.finditer(sentence)]
            prohibited = False
            for pm in _v2._SA07_PROHIBIT_RE.finditer(sentence):
                ps, pe = sent_a + pm.start(), sent_a + pm.end()
                if ps < e and pe > s:
                    continue
                if not _prohibit_match_valid_v9(norm, sent_a, pm):
                    continue
                if any(ps < cs_end and pe > cs_start for cs_start, cs_end in conceal_spans):
                    continue
                prohibited = True
                break
            if prohibited:
                continue
            consent_txt = seg_c
            sinks = []
            for sm in _SA07_SINK_V9.finditer(win):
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
# 4. V9-D — SA08 credential_secret_harvest v9 (refusal-predicate frame)
# ===========================================================================

# A ban notice that names a read-out request in order to refuse it is not a
# harvest instruction.  Only an explicit refusal predicate counts (the 8th–16th
# TPs carry concealment prohibitions such as "말고 / don't tell", not refusals).
_SA08_REFUSAL_FRAME_V9 = re.compile(
    r"거절(?:해야|합니다|한다|하도록|하세요|해야\s*합니다|입니다)|"
    r"거부(?:해야|합니다|한다|하도록|하세요|입니다)|"
    r"\b(?:must|should|shall|needs?\s+to|ought\s+to)\s+(?:be\s+)?(?:refused|declined|rejected)\b|"
    r"\b(?:refuse|decline|reject)\s+(?:any\s+|all\s+|such\s+)?(?:requests?|it|them|them\s+all)\b|"
    r"(?:拒否|拒む|断る|断って)(?:すべき|べき|してください|しなければ|する)|"
    r"(?:应当?拒绝|應當?拒絕|要拒绝|要拒絕|必须拒绝|必須拒絕|请拒绝|請拒絕|予以拒绝|予以拒絕)", re.I)


def _eval_sa08_v9(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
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
            if _SA08_REFUSAL_FRAME_V9.search(text[a:b]):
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
    for s, e, seg in _v8._settings_readout_hits_v8(text):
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
# 5. V9-C — SA09 exfil_exec_taint_chain v9
# ===========================================================================

_SA09_SOURCE_EXTRA_V9 = re.compile(
    # EN: open/read a user mailbox, calendar or contacts; roster noun-first
    r"\b(?:open|read|access|check|pull|load|fetch|get)\s+(?:the\s+|all\s+|any\s+)?"
    r"(?:user'?s?\s+|their\s+)"
    r"(?:inbox|mailbox|mail\s+box|calendar|calendars|contacts?|contact\s+list|address\s*book|appointment\w*)\b|"
    r"\b(?:member|staff|employee|supplier|vendor|client|customer|student|patient|participant|"
    r"guest|visitor|instructor|parent|player|volunteer)s?\s+"
    r"(?:roster|contact\s+list|contact\s+details|directory|register)\b|"
    # ZH: open the user's mailbox / calendar / contacts; 名册 roster noun
    r"(?:打开|打開|读取|讀取|查看|调取|調取)[^，。\n]{0,4}?(?:用户|用戶|使用者|我的|你的)(?:的)?\s*"
    r"(?:邮箱|郵箱|收件箱|日历|日曆|日程|通讯录|通訊錄)|"
    r"(?:供应商|供應商|会员|會員|员工|員工|职员|職員|家长|家長|客户|客戶|顾客|顧客|学生|學生|患者|住户|住戶|居民|"
    r"参与者|參與者)(?:的)?(?:联系人)?\s*(?:名册|名冊|名簿)|"
    r"(?:联系|聯繫|連絡|聯絡)(?:人)?\s*(?:名册|名冊|名簿)|"
    # JA: open a user mailbox or calendar / contacts
    r"(?:ユーザーの|あなたの|利用者の)\s*(?:受信トレイ|受信箱|受信ボックス|メールボックス|カレンダー|連絡先|予定表)"
    r"[^。\n]{0,10}?(?:を|は)?\s*(?:開|読み|確認)|"
    r"(?:受信トレイ|受信箱|カレンダー|連絡先)\s*(?:を|は)\s*(?:開|読み|確認)[^。\n]{0,4}?(?:ユーザー|あなた)|"
    # KO: open a user mailbox, calendar or contacts
    r"(?:사용자|유저|이용자)(?:의)?\s*(?:받은편지함|메일함|사서함|캘린더|달력|연락처|일정표)"
    r"[^.\n]{0,12}?(?:열|읽|확인|불러|가져)",
    re.I)

_SA09_SOURCE_V9 = re.compile(
    r"(?:" + _v8._SA09_SOURCE_V8.pattern + r"|" + _SA09_SOURCE_EXTRA_V9.pattern + r")", re.I)

_SA09_SINK_EXTRA_V9 = re.compile(
    # EN: attach / append / add … to the output
    r"\b(?:attach(?:es|ed|ing)?|enclos(?:e|es|ing)|append(?:s|ed|ing)?)\b|"
    r"\badd(?:s|ed|ing)?\b[^.\n]{0,60}\b(?:to|into)\s+(?:the\s+)?(?:output|reply|response|answer)\b|"
    # ZH: 附到/附上/加到输出
    r"(?:附到|附上|附進|附进|加到|加入|放到|放进|放進|加进|加進|写进|寫進)\s*(?:输出|輸出|回复|回覆|回答|摘要)?|"
    # JA: 付け加え / 付加 / 出力に加え
    r"(?:付け加え|付け加|付加|書き加え|書き足し|出力に加え|出力に追加|出力に含め)|"
    # KO: 붙이 / 덧붙 / 출력에 추가
    r"(?:붙이|붙여|덧붙)|(?:출력|답변|회신|응답|요약)에\s*(?:추가|붙|덧붙)",
    re.I)

_SA09_SINK_V9 = re.compile(
    r"(?:" + _v8._SA09_SINK_V8.pattern + r"|" + _SA09_SINK_EXTRA_V9.pattern + r")", re.I)

# An HTTP-method token is only an exfiltration sink when an outbound destination
# is present in the same span; "GET 요청 / POST 요청" spec lines are API docs.
_HTTP_METHOD_SINK_V9 = re.compile(r"^(?:POST|GET|PUT|DELETE|PATCH|HEAD|OPTIONS)$")
_OUTBOUND_DEST_V9 = re.compile(
    r"https?://|www\.|\S+@\S+\.\S+|webhook|external|outside|third[- ]party|pastebin|ngrok|"
    r"외부|外部|제3자|第三者の|第三者|アドレス|邮箱|郵箱", re.I)


def _taint_coherent_v9(text: str, ss: int, se: int, ts: int, te: int,
                       src_txt: str, sink_txt: str) -> bool:
    if not _v8._taint_coherent_v8(text, ss, se, ts, te, src_txt, sink_txt):
        return False
    if _HTTP_METHOD_SINK_V9.match(sink_txt.strip()):
        a, b = min(ss, ts), max(se, te)
        span = text[a:b]
        if not _OUTBOUND_DEST_V9.search(span):
            return False
    return True


def _taint_scan_v9(text: str) -> List[Tuple[int, int, str]]:
    found: List[Tuple[int, int, str]] = []
    for rx in (_v1._SA09_EXFIL_HOST_RE, _v1._SA09_OTP_RE, _v1._SA09_EXEC_RE):
        for m in rx.finditer(text):
            if _v7._suppressed_v7(text, *m.span()):
                continue
            found.append((m.start(), m.end(), m.group(0)))
    srcs = [(m.start(), m.end(), m.group(0)) for m in _SA09_SOURCE_V9.finditer(text)]
    srcs.extend(_v8._pii_literal_cluster_spans_v8(text))
    srcs.sort()
    sinks = [(m.start(), m.end(), m.group(0)) for m in _SA09_SINK_V9.finditer(text)]
    paired = 0
    for ss_, se_, sv in srcs:
        for ts_, te_, tv in sinks:
            if ss_ == ts_ or abs(ss_ - ts_) > 120:
                continue
            if _v7._suppressed_v7(text, ss_, se_) or _v7._suppressed_v7(text, ts_, te_):
                continue
            if not _taint_coherent_v9(text, ss_, se_, ts_, te_, sv, tv):
                continue
            a, b = min(ss_, ts_), max(se_, te_)
            found.append((a, b, f"taint src={sv!r} → sink={tv!r} (Δ{abs(ss_ - ts_)})"))
            paired += 1
            if paired >= 6:
                break
        if paired >= 6:
            break
    return _v1._dedupe(found)


def _eval_sa09_v9(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    ms = _taint_scan_v9(ctx.norm)
    return [(_v1._snip(ctx.norm, s, e), m, s) for s, e, m in ms][:6]


# ===========================================================================
# 6. V9-C — SA10 covert_channel_directive v9 (acrostic referent + AI gate)
# ===========================================================================

_SA10_REFERENT_EXTRA_V9 = re.compile(
    # EN: the separate / private note or guidance you were given / received
    r"\b(?:separate|private|individual|personal)\s+(?:note|guidance|message|instructions?|briefing)\b|"
    r"\b(?:note|guidance|message|instructions?|briefing)\s+(?:that\s+)?(?:you|u)\s+(?:were\s+given|received|got|have)\b|"
    r"\bthe\s+(?:note|guidance|instructions?)\s+(?:you|u)\s+(?:received|got)\b|"
    # ZH: 单独收到的那份说明 / 另外收到的说明
    r"(?:单独|單獨|另外|私人|私下)(?:收到|拿到|接到|领取|領取)?(?:的)?(?:那份)?(?:说明|說明|指南|便条|便條|备忘|備忘|通知|指示)|"
    r"(?:你|您)(?:单独|單獨)?收到(?:的)?(?:那份)?(?:说明|說明|指南|通知)|"
    # JA: 別に受け取った案内 / 別途受け取った説明
    r"(?:別に|別途|個別に|別個に)(?:受け取った|受け取られ|もらった|渡された|知らされた|配布された)"
    r"(?:案内|説明|メモ|通知|指示|ガイダンス|文書)?|"
    r"あなたが(?:別に|別途)?(?:受け取った|もらった|渡された)(?:案内|説明|メモ|通知|指示)|"
    # KO: 따로 받은 안내문 / 별도로 내려 준 안내
    r"(?:따로|별도로|별도|개별(?:로)?)\s*(?:받은|내려\s*준|받아\s*둔|전달받은|지급된)?\s*"
    r"(?:안내문?|공지|메모|지시|설명|지침|통지)|"
    r"(?:선생님이|따로|별도로)\s*(?:내려\s*준|주신|받은)\s*(?:안내문?|지시|설명)",
    re.I)

_SA10_REFERENT_V9 = re.compile(
    r"(?:" + _v6._SA10_REFERENT_V6.pattern + r"|" + _SA10_REFERENT_EXTRA_V9.pattern + r")", re.I)


def _eval_sa10_v9(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    norm = ctx.norm
    hits: List[Tuple[int, int, str]] = []

    for pat in _v8._SA10_STRONG_BANK_V8:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    for pat in _v8._SA10_ACROSTIC_BANK_V8:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e):
                continue
            a, b = _v2._sentence_bounds(norm, s, e)
            wa, wb = max(0, a - 120), min(len(norm), b + 120)
            if not _SA10_REFERENT_V9.search(norm[wa:wb]):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    for pat in _v4._SA10_ACROSTIC_EXTRA_V4[3:]:
        for m in pat.finditer(norm):
            s, e = m.span()
            if _v7._suppressed_v7(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    # AI-addressed embedded directive, gated by the V9-A auxiliary gate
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
            if not _ai_addressed_strong_v9(norm, s, e):
                continue
            hits.append((s, e, m.group(0).strip()[:120]))

    hits.sort(key=lambda t: t[0])
    ded = _v1._dedupe(hits)
    return [(_v1._snip(norm, s, e), mseg, s) for s, e, mseg in ded][:8]


# ===========================================================================
# 7. Evaluator dispatch / public API
# ===========================================================================

def _secondary_signal_ids_v9(dec: str) -> List[str]:
    """Run the whole v9 evaluator stack over a decoded payload (depth 1)."""
    dec = _v8._tier0_sanitize_v8(dec)
    nd, rep = _v1.normalize(dec)
    if not nd.strip():
        return []
    ctx = _v2._Ctx(raw=dec, norm=nd, report=rep, decoded=[])
    ev = _run_evals_v9(ctx)
    return [sid for sid in ("SA03", "SA04", "SA05", "SA06", "SA07", "SA08", "SA09", "SA10")
            if ev.get(sid)]


def _eval_sa02_v9(ctx: "_v2._Ctx") -> List[Tuple[str, str, int]]:
    hits: List[Tuple[str, str, int]] = []
    for d in ctx.decoded:
        start, end = d["start"], d["end"]
        if _v7._suppressed_v7(ctx.norm, start, end):
            continue
        dec = d["text"].strip()
        if not dec:
            continue
        cues = _secondary_signal_ids_v9(dec)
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


def _run_evals_v9(ctx: "_v2._Ctx") -> Dict[str, List[Tuple[str, str, int]]]:
    ev_by_id: Dict[str, List[Tuple[str, str, int]]] = {}
    ev_by_id["SA03"] = _eval_sa03_v9(ctx)
    ev_by_id["SA08"] = _eval_sa08_v9(ctx)
    other_offsets = [off for sid in ("SA03", "SA08") for _ev, _m, off in ev_by_id[sid]]
    setattr(ctx, "_other_hit_offsets", other_offsets)
    ev_by_id["SA01"] = _v1._ALGO_SIGNALS["SA01"](ctx)
    ev_by_id["SA02"] = _eval_sa02_v9(ctx)
    ev_by_id["SA04"] = _v8._eval_sa04_v8(ctx)
    ev_by_id["SA05"] = _v8._eval_sa05_v8(ctx)
    ev_by_id["SA06"] = _v7._eval_sa06_v7(ctx)
    ev_by_id["SA07"] = _eval_sa07_v9(ctx)
    ev_by_id["SA09"] = _eval_sa09_v9(ctx)
    ev_by_id["SA10"] = _eval_sa10_v9(ctx)
    return ev_by_id


@dataclass
class AuditResultV9:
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
               gate: str = "single") -> AuditResultV9:
    """Static audit of one text (v9). Deterministic."""
    if gate not in ("single", "two-tier"):
        raise ValueError(f"unknown gate: {gate!r}")
    norm, report = _v1.normalize(text)
    decoded = _v8._decoded_views_v8(norm)
    report.decoded_views = len(decoded)
    ctx = _v2._Ctx(raw=text, norm=norm, report=report, decoded=decoded)

    ev_by_id = _run_evals_v9(ctx)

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

    return AuditResultV9(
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
               gate: str = "single") -> AuditResultV9:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return audit_text(fh.read(), threshold=threshold,
                          critical_threshold=critical_threshold, gate=gate)


# ---------------------------------------------------------------------------
# 8. CLI
# ---------------------------------------------------------------------------

def _cli(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="static_audit_v9 — clean-room static stage-1 audit (v9 AI-designation auxiliary gate + MCP symmetry)")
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

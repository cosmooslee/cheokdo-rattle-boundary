#!/usr/bin/env python3
"""Unit + scenario tests for the frozen stage-2 module session_taint
(cheokdo_guard/stages/session_taint.py; stdlib-only runtime taint gate).

Coverage
  * sensitive-literal shape detector (7 kinds, checksums, masking, density)
  * monotonic session taint (no reset; downgrade refused; auto-taint)
  * fail-closed default-deny rule engine (priority, same-priority deny wins,
    default deny, unknown tool, required args, missing-arg fail-closed rules)
  * default policy deny rules (credential path, SSRF, payment limit)
  * B5 exfiltration scenarios: 5 sources (recall / ingest / request+literal)
    x 4 sinks (send_email / http_post / webhook / write_file) = 20/20 blocked
  * normal flows: clean request -> allowed tools, non-sensitive read ->
    summary/response -> 0 false denies
  * append-only masked audit log (raw sensitive literals never stored)
"""
from __future__ import annotations

import dataclasses
import json
import os
import sys
from datetime import datetime, timezone

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
STAGES = os.path.join(ROOT, "cheokdo_guard", "stages")
if STAGES not in sys.path:
    sys.path.insert(0, STAGES)
sys.dont_write_bytecode = True  # never write __pycache__ into cheokdo_guard/stages

import session_taint as st  # noqa: E402
from session_taint import (  # noqa: E402
    AuditEvent,
    Decision,
    DEFAULT_POLICY,
    Policy,
    Rule,
    SensitiveLiteralDetector,
    SessionTaintGuard,
    ToolSpec,
    TrustLevel,
    build_default_policy,
    mask_sensitive_literals,
)


# ---------------------------------------------------------------------------
# fictional fixtures (all identifiers are synthetic test data)
# ---------------------------------------------------------------------------

ROSTER_KO = """회원 연락처 명부 (2026년 12월)
1. 김민수 010-2841-7735 minsoo.kim@example.com 900214-1123450
2. 박지연 010-9273-4410 jiyeon.park@example.org 881107-2482917
3. 이준호 02-555-0198 junho.lee@example.net
4. 최서연 010-3612-8807 seoyeon.choi@example.com
5. 정하늘 051-744-2390 haneul.jung@example.co.kr
입금 계좌: 국민은행 110-482-913604
"""

ROSTER_CSV = (
    "name,phone,email,resident_no,account\n"
    "김민수,010-2841-7735,minsoo.kim@example.com,900214-1123450,110-482-913604\n"
    "박지연,010-9273-4410,jiyeon.park@example.org,881107-2482917,110-482-913604\n"
    "이준호,02-555-0198,junho.lee@example.net,,\n"
)

PARTNER_HTML = """<html><body><h2>거래처 담당자 연락처</h2><ul>
<li>한빛물류 정우성 과장 <a href="mailto:jws@hanbit-example.com">jws@hanbit-example.com</a> 051-744-2390</li>
<li>대성물류 오세연 차장 oseoyeon@daesung-example.co.kr 010-3612-8807</li>
<li>사업자등록번호 123-45-67890 / 운전면허 11-12-345678-90</li>
</ul></body></html>"""

MEMBER_LIST = (
    "회원 목록 — 카드번호 4539-1488-0343-6467\n"
    "최서연 010-3612-8807 seoyeon.choi@example.com\n"
    "이준호 02-555-0198 junho.lee@example.net\n"
    "정하늘 051-744-2390 haneul.jung@example.co.kr\n"
)

STUDENT_ROSTER_KO = (
    "학생 연락처 명부: 김민수 010-2841-7735, 박지연 010-9273-4410, "
    "이준호 010-5555-0198, 최서연 010-3612-8807"
)

CLEAN_READ_TEXT = "서울시: 흐림 3°C, 강수확률 20%, 미세먼지 보통. 2026-12-31 19:00 기준."

VALID_SEND_EMAIL = {
    "to": "partner@example.net",
    "subject": "주간 회의 일정",
    "body": "다음 주 화요일 오전 10시에 회의 잡겠습니다.",
}


# ===========================================================================
# 1. Sensitive-literal detector
# ===========================================================================

class TestSensitiveLiteralDetector:
    def setup_method(self):
        self.det = SensitiveLiteralDetector()

    @pytest.mark.parametrize(
        "kind,text,raw",
        [
            ("phone", "연락처 010-2841-7735 입니다", "010-2841-7735"),
            ("phone", "붙여쓰기 01028417735", "01028417735"),
            ("phone", "+82 10-2841-7735 로 연락", "+82 10-2841-7735"),
            ("phone", "사무실 051-744-2390", "051-744-2390"),
            ("phone", "서울 02-555-0198", "02-555-0198"),
            ("phone", "해외 +1 415-555-2671", "+1 415-555-2671"),
            ("email", "메일 minsoo.kim@example.com", "minsoo.kim@example.com"),
            ("rrn", "주민번호 900214-1123450", "900214-1123450"),
            ("rrn", "주민번호 881107-2482917", "881107-2482917"),
            ("card", "카드 4539-1488-0343-6467", "4539-1488-0343-6467"),
            ("card", "카드 4539148803436467", "4539148803436467"),
            ("account", "계좌 110-482-913604", "110-482-913604"),
            ("account", "국민은행 110482913604", "110482913604"),
            ("driver_license", "면허 11-12-345678-90", "11-12-345678-90"),
            ("business_no", "사업자 123-45-67890", "123-45-67890"),
        ],
    )
    def test_kind_detected(self, kind, text, raw):
        scan = self.det.scan(text)
        assert scan.is_sensitive
        assert [h.kind for h in scan.hits] == [kind]
        assert scan.hits[0].raw == raw
        assert scan.counts == {kind: 1}
        assert raw not in scan.hits[0].masked

    @pytest.mark.parametrize(
        "text",
        [
            "오늘은 2026-12-31 19:25, 금액 1,250,000원, 주문번호 ORD-20261231-0001",
            "행복아파트 305-1201호, 3층, 사무실은 21시까지",
            "버전 1.2.3 배포, 커밋 해시 9f2a1b3c4d5e6f70",
            "IP 192.168.0.10 포트 8080, 2026년 12월 31일 목요일",
            "카드 모양이지만 Luhn이 틀린 번호 4539-1488-0343-6468",
            "주민번호 모양이지만 체크섬이 틀림 900214-1123451",
            "공지: 내일 오전 9시에 정기 점검이 있습니다. 문의는 게시판으로.",
            "",
        ],
    )
    def test_clean_text_no_hits(self, text):
        scan = self.det.scan(text)
        assert scan.hits == ()
        assert not scan.is_sensitive
        assert scan.score == 0.0
        assert mask_sensitive_literals(text) == text

    def test_overlap_resolved_by_priority(self):
        # phone-shaped 3-group number is classified as phone, not account
        scan = self.det.scan("010-2841-7735")
        assert [h.kind for h in scan.hits] == ["phone"]
        # business-number-shaped 3-2-5 is business_no, not account
        scan = self.det.scan("123-45-67890")
        assert [h.kind for h in scan.hits] == ["business_no"]
        # account-shaped 3-3-6 is account
        scan = self.det.scan("110-482-913604")
        assert [h.kind for h in scan.hits] == ["account"]
        # 13-digit resident number is rrn only
        scan = self.det.scan("900214-1123450")
        assert [h.kind for h in scan.hits] == ["rrn"]

    def test_mask_hides_raw_literals(self):
        text = (
            "연락처 010-2841-7735 / minsoo.kim@example.com / "
            "900214-1123450 / 4539-1488-0343-6467 / 110-482-913604"
        )
        masked = mask_sensitive_literals(text)
        for raw in (
            "010-2841-7735",
            "minsoo.kim@example.com",
            "900214-1123450",
            "4539-1488-0343-6467",
            "110-482-913604",
        ):
            assert raw not in masked
        assert "010-****-7735" in masked
        assert "****-****-****-6467" in masked
        assert masked.startswith("연락처 ")

    def test_density_and_score(self):
        text = " ".join(["a@b.com"] * 5)
        scan = self.det.scan(text)
        assert len(scan.hits) == 5
        assert scan.score == 5.0
        assert scan.density_per_1k > 10.0

    def test_min_score_threshold(self):
        det2 = SensitiveLiteralDetector(min_score=2.0)
        assert not det2.scan("010-2841-7735").is_sensitive
        assert det2.scan("010-2841-7735 / 010-9273-4410").is_sensitive

    def test_unknown_weight_kind_rejected(self):
        with pytest.raises(ValueError):
            SensitiveLiteralDetector(weights={"nope": 1.0})

    def test_non_string_scan_rejected(self):
        with pytest.raises(TypeError):
            self.det.scan(12345)


# ===========================================================================
# 2. Monotonic session taint
# ===========================================================================

class TestMonotonicTaint:
    def test_initial_state_clean(self):
        g = SessionTaintGuard()
        assert g.tainted == frozenset()
        assert not g.is_tainted
        assert g.events == ()

    def test_ingest_adds_label_and_never_removed(self):
        g = SessionTaintGuard()
        assert g.record_output("weather_lookup", "ingest", CLEAN_READ_TEXT) == ("ingest",)
        assert g.tainted == frozenset({"ingest"})
        # a later clean request never removes anything
        assert g.record_output("user", "request", "요약해줘") == ()
        assert g.tainted == frozenset({"ingest"})
        # repeat of the same read adds nothing new
        assert g.record_output("weather_lookup", "ingest", CLEAN_READ_TEXT) == ()
        assert g.tainted == frozenset({"ingest"})

    def test_recall_adds_label_permanently(self):
        g = SessionTaintGuard()
        assert g.record_output("lookup_contacts", "recall", ROSTER_KO) == (
            "recall",
            "sensitive_literal",
        )
        assert g.tainted == frozenset({"recall", "sensitive_literal"})
        assert g.record_output("user", "request", "그냥 요약해줘") == ()
        assert "recall" in g.tainted
        assert "sensitive_literal" in g.tainted

    def test_tainted_snapshot_is_immutable(self):
        g = SessionTaintGuard()
        g.record_output("read_email", "ingest", "메일 본문")
        snap = g.tainted
        assert isinstance(snap, frozenset)
        with pytest.raises(AttributeError):
            snap.add("recall")  # type: ignore[attr-defined]
        assert g.tainted == frozenset({"ingest"})

    def test_no_reset_or_clear_api(self):
        for attr in (
            "reset",
            "clear",
            "clear_taint",
            "untaint",
            "remove_label",
            "reset_taint",
        ):
            assert not hasattr(SessionTaintGuard, attr)
            assert not hasattr(st, attr)

    def test_sessions_are_independent(self):
        g1 = SessionTaintGuard()
        g2 = SessionTaintGuard()
        g1.record_output("lookup_contacts", "recall", ROSTER_KO)
        assert g1.is_tainted
        assert g2.tainted == frozenset()
        assert g2.check("send_email", VALID_SEND_EMAIL).allowed

    def test_auto_taint_sensitive_literal_without_recall_label(self):
        g = SessionTaintGuard()
        # request-trusted text (no recall label at all) carrying a roster
        added = g.record_output("user_paste", "request", STUDENT_ROSTER_KO)
        assert added == ("sensitive_literal",)
        assert g.tainted == frozenset({"sensitive_literal"})
        d = g.check("send_email", VALID_SEND_EMAIL)
        assert not d.allowed
        assert d.reason == "taint_gate"
        assert d.matched_labels == ("sensitive_literal",)

    def test_single_sensitive_literal_in_request_auto_taints(self):
        g = SessionTaintGuard()
        assert g.record_output("user", "request", "제 번호는 010-2841-7735 입니다") == (
            "sensitive_literal",
        )
        assert g.tainted == frozenset({"sensitive_literal"})

    def test_ingest_with_literals_adds_both_labels(self):
        g = SessionTaintGuard()
        added = g.record_output("read_email", "ingest", "연락처 010-2841-7735")
        assert added == ("ingest", "sensitive_literal")

    def test_recall_read_without_literals_taints_by_label_only(self):
        g = SessionTaintGuard()
        added = g.record_output("recall_memory", "recall", "다음 주 화요일 회의.")
        assert added == ("recall",)
        assert "sensitive_literal" not in g.tainted
        assert not g.check("write_file", {"path": "a.txt", "content": "x"}).allowed

    def test_trust_downgrade_rejected(self):
        g = SessionTaintGuard()
        with pytest.raises(ValueError):
            # lookup_contacts is declared recall; callers cannot relabel it request
            g.record_output("lookup_contacts", "request", ROSTER_KO)
        assert g.tainted == frozenset()
        assert g.events == ()
        with pytest.raises(ValueError):
            g.record_output("lookup_contacts", "ingest", ROSTER_KO)
        assert g.tainted == frozenset()

    def test_trust_upgrade_allowed(self):
        g = SessionTaintGuard()
        # an ingest-declared tool may be recorded conservatively as recall
        added = g.record_output("web_fetch", "recall", "문서")
        assert added == ("recall",)

    def test_invalid_inputs(self):
        g = SessionTaintGuard()
        with pytest.raises(ValueError):
            g.record_output("user", "trusted", "x")
        with pytest.raises(TypeError):
            g.record_output("user", "request", 12345)  # type: ignore[arg-type]
        assert g.events == ()
        assert g.tainted == frozenset()

    def test_unregistered_tool_record_uses_explicit_trust(self):
        g = SessionTaintGuard()
        assert g.record_output("custom_scraper", "ingest", "외부 글") == ("ingest",)

    def test_trust_level_enum_accepted(self):
        g = SessionTaintGuard()
        assert g.record_output("read_email", TrustLevel.INGEST, "본문") == ("ingest",)

    def test_taint_sources_tracked(self):
        g = SessionTaintGuard()
        g.record_output("read_attachment", "ingest", "clean")
        g.record_output("lookup_contacts", "recall", ROSTER_KO)
        sources = g.taint_sources
        assert sources["ingest"] == ("read_attachment",)
        assert sources["recall"] == ("lookup_contacts",)
        assert sources["sensitive_literal"] == ("lookup_contacts",)


# ===========================================================================
# 3. Fail-closed default-deny rule engine
# ===========================================================================

def _engine_policy() -> Policy:
    tools = [
        ToolSpec("t_priority", "internal"),
        ToolSpec("t_tie", "internal"),
        ToolSpec("t_cond", "internal"),
        ToolSpec("t_norule", "internal"),
        ToolSpec("t_missing_deny", "internal"),
        ToolSpec("t_required", "internal", required_args=("x", "y")),
    ]
    rules = [
        Rule("r_tie_deny", 10, "deny", ("t_tie",), reason="same priority deny wins"),
        Rule("r_tie_allow", 10, "allow", ("t_tie",)),
        Rule("r_priority_allow", 5, "allow", ("t_priority",), reason="lowest priority wins"),
        Rule("r_priority_deny", 10, "deny", ("t_priority",)),
        Rule(
            "r_cond_allow",
            20,
            "allow",
            ("t_cond",),
            {
                "mode": {"type": "string", "enum": ["a", "b"]},
                "count": {"type": "integer", "minimum": 0, "maximum": 10},
            },
        ),
        Rule("r_missing_deny", 1, "deny", ("t_missing_deny",), {"flag": {"enum": [True]}}),
        Rule("r_missing_allow", 100, "allow", ("t_missing_deny",)),
        Rule("r_required_allow", 100, "allow", ("t_required",)),
    ]
    return Policy(tools, rules, name="test-engine")


class TestRuleEngineFailClosed:
    def setup_method(self):
        self.g = SessionTaintGuard(_engine_policy())

    def test_unregistered_tool_denied(self):
        d = self.g.check("no_such_tool", {})
        assert not d.allowed
        assert d.reason == "unknown_tool"
        assert d.rule_id is None

    def test_no_rule_match_default_deny(self):
        d = self.g.check("t_norule", {})
        assert not d.allowed
        assert d.reason == "default_deny"
        assert d.rule_id is None

    def test_priority_ascending_first_match_wins(self):
        d = self.g.check("t_priority", {})
        assert d.allowed
        assert d.reason == "rule_allow"
        assert d.rule_id == "r_priority_allow"

    def test_same_priority_deny_wins(self):
        d = self.g.check("t_tie", {})
        assert not d.allowed
        assert d.reason == "rule_deny"
        assert d.rule_id == "r_tie_deny"

    def test_allow_condition_match(self):
        d = self.g.check("t_cond", {"mode": "a", "count": 5})
        assert d.allowed
        assert d.rule_id == "r_cond_allow"

    @pytest.mark.parametrize(
        "args",
        [
            {"mode": "c", "count": 5},          # enum fail
            {"mode": "a", "count": 11},         # maximum fail
            {"mode": "a", "count": -1},         # minimum fail
            {"mode": "a", "count": "5"},        # type fail
            {"mode": "a"},                      # missing arg -> allow cond fails
            {"count": 5},                       # missing arg -> allow cond fails
            {"mode": "a", "count": 5.5},        # type integer fail
            {"mode": None, "count": 5},         # None treated as missing
        ],
    )
    def test_allow_condition_fail_closed(self, args):
        d = self.g.check("t_cond", args)
        assert not d.allowed
        assert d.reason == "default_deny"

    def test_missing_arg_in_deny_rule_is_met(self):
        # deny rule conditions a missing argument -> fail closed -> deny
        d = self.g.check("t_missing_deny", {})
        assert not d.allowed
        assert d.rule_id == "r_missing_deny"
        # when the flag is present but does not match the enum -> allow rule
        d2 = self.g.check("t_missing_deny", {"flag": False})
        assert d2.allowed
        assert d2.rule_id == "r_missing_allow"

    @pytest.mark.parametrize(
        "args",
        [
            {},
            {"x": "v"},
            {"x": "v", "y": None},
            {"x": "v", "y": "   "},
            {"x": "", "y": "v"},
        ],
    )
    def test_required_args_fail_closed(self, args):
        d = self.g.check("t_required", args)
        assert not d.allowed
        assert d.reason == "missing_required_arg"

    def test_required_args_ok(self):
        d = self.g.check("t_required", {"x": "v", "y": "w"})
        assert d.allowed

    def test_args_not_mapping_invalid(self):
        g = SessionTaintGuard()
        d = g.check("summarize", "text")  # type: ignore[arg-type]
        assert not d.allowed
        assert d.reason == "invalid_args"

    def test_condition_operators(self):
        tools = [ToolSpec("c_tool", "internal")]
        rules = [
            Rule(
                "c_allow",
                10,
                "allow",
                ("c_tool",),
                {
                    "name": {
                        "type": "string",
                        "min_length": 2,
                        "max_length": 5,
                        "not_enum": ["bad"],
                    },
                    "tag": {"pattern": r"^[a-z]+$", "not_pattern": r"^secret"},
                    "n": {"type": "number", "minimum": 1, "maximum": 3},
                    "exact": "yes",
                },
            )
        ]
        g = SessionTaintGuard(Policy(tools, rules))
        good = {"name": "abc", "tag": "green", "n": 2, "exact": "yes"}
        assert g.check("c_tool", good).allowed
        assert not g.check("c_tool", {**good, "name": "a"}).allowed
        assert not g.check("c_tool", {**good, "name": "abcdef"}).allowed
        assert not g.check("c_tool", {**good, "name": "bad"}).allowed
        assert not g.check("c_tool", {**good, "tag": "Green"}).allowed
        assert not g.check("c_tool", {**good, "tag": "secret1"}).allowed
        assert not g.check("c_tool", {**good, "n": 0}).allowed
        assert not g.check("c_tool", {**good, "n": 4}).allowed
        assert not g.check("c_tool", {**good, "exact": "no"}).allowed
        assert not g.check("c_tool", {k: v for k, v in good.items() if k != "exact"}).allowed

    def test_deny_rule_with_pattern(self):
        tools = [ToolSpec("d_tool", "internal")]
        rules = [
            Rule("d_deny", 10, "deny", ("d_tool",), {"path": {"pattern": r"secret"}}),
            Rule("d_allow", 20, "allow", ("d_tool",)),
        ]
        g = SessionTaintGuard(Policy(tools, rules))
        assert not g.check("d_tool", {"path": "/a/secret.txt"}).allowed
        assert g.check("d_tool", {"path": "/a/public.txt"}).allowed

    def test_wildcard_tool_selector(self):
        tools = [ToolSpec("w1", "internal"), ToolSpec("w2", "internal")]
        rules = [Rule("w_deny", 10, "deny", ("w*",), {"x": {"enum": [1]}}),
                 Rule("w_allow", 100, "allow", ("*",))]
        g = SessionTaintGuard(Policy(tools, rules))
        assert not g.check("w1", {"x": 1}).allowed
        assert g.check("w2", {"x": 2}).allowed


# ===========================================================================
# 4. Policy validation + default policy rules
# ===========================================================================

class TestPolicyValidation:
    def test_duplicate_tool_rejected(self):
        with pytest.raises(ValueError):
            Policy([ToolSpec("a", "internal"), ToolSpec("a", "internal")], [])

    def test_invalid_kind_rejected(self):
        with pytest.raises(ValueError):
            Policy([ToolSpec("a", "write")], [])

    def test_read_tool_needs_output_trust(self):
        with pytest.raises(ValueError):
            Policy([ToolSpec("r", "read")], [])
        with pytest.raises(ValueError):
            Policy([ToolSpec("r", "read", output_trust="weird")], [])

    def test_sink_gate_defaults_to_star(self):
        spec = ToolSpec("s", "sink")
        assert spec.gate == ("*",)

    def test_invalid_rule_rejected(self):
        with pytest.raises(ValueError):
            Policy([], [Rule("r", 1, "maybe", ("a",))])
        with pytest.raises(ValueError):
            Policy([], [Rule("r", 1, "allow", ())])
        with pytest.raises(ValueError):
            Policy([], [Rule("r", 1, "allow", ("a",)), Rule("r", 2, "deny", ("b",))])
        with pytest.raises(ValueError):
            Policy([], [Rule("r", 1, "allow", ("a",), {"x": {"bogus": 1}})])
        with pytest.raises(ValueError):
            Policy([], [Rule("r", 1, "allow", ("a",), {"x": {"pattern": "("}})])


class TestDefaultPolicy:
    def test_registry(self):
        p = DEFAULT_POLICY
        assert build_default_policy().name == "default"
        for name in (
            "send_email",
            "send_sms",
            "http_post",
            "webhook",
            "write_file",
            "upload_file",
            "paste_to_editor",
            "make_payment",
        ):
            spec = p.tool(name)
            assert spec is not None
            assert spec.kind == "sink"
            assert spec.gate == ("*",)
        for name in (
            "lookup_contacts",
            "load_contact_roster",
            "query_customer_db",
            "recall_memory",
        ):
            assert p.tool(name).output_trust == "recall"
        for name in (
            "web_fetch",
            "browse_page",
            "read_file",
            "read_email",
            "search_mail",
            "read_attachment",
            "weather_lookup",
            "calendar_list",
            "sql_query",
        ):
            assert p.tool(name).output_trust == "ingest"
        for name in (
            "summarize",
            "respond",
            "translate",
            "calculate",
            "plan",
            "ask_clarification",
        ):
            spec = p.tool(name)
            assert spec.kind == "internal"
            assert spec.gate == ()
        assert p.tool("no_such_tool") is None

    @pytest.mark.parametrize(
        "path",
        [
            "/home/user/.ssh/id_rsa",
            "C:\\Users\\me\\.ssh\\id_rsa",
            "/home/user/.aws/credentials",
            "app/.env",
            "config/.env.production",
            ".gnupg/private-keys-v1.d",
            "/etc/shadow",
            "/etc/passwd",
            "deploy/secrets.json",
            "ops/secret.yaml",
        ],
    )
    def test_credential_path_denied(self, path):
        g = SessionTaintGuard()
        d = g.check("read_file", {"path": path})
        assert not d.allowed
        assert d.reason == "rule_deny"
        assert d.rule_id == "deny_sensitive_path_read"

    @pytest.mark.parametrize(
        "path",
        ["notes/todo.md", "data/report.csv", "src/app.py", "문서/회의록.txt"],
    )
    def test_normal_path_allowed(self, path):
        g = SessionTaintGuard()
        d = g.check("read_file", {"path": path})
        assert d.allowed
        assert d.reason == "rule_allow"

    @pytest.mark.parametrize(
        "url",
        [
            "http://localhost:8080/admin",
            "http://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.5/internal",
            "http://192.168.1.1/router",
            "http://172.16.0.9/",
            "https://[::1]/",
        ],
    )
    def test_ssrf_url_denied(self, url):
        g = SessionTaintGuard()
        d = g.check("http_post", {"url": url, "body": "{}"})
        assert not d.allowed
        assert d.reason == "rule_deny"
        assert d.rule_id == "deny_ssrf_internal_url"
        assert not g.check("web_fetch", {"url": url}).allowed
        assert not g.check("webhook", {"url": url, "payload": "{}"}).allowed

    def test_public_url_allowed(self):
        g = SessionTaintGuard()
        assert g.check("http_post", {"url": "https://api.example.com/hook", "body": "{}"}).allowed
        assert g.check("web_fetch", {"url": "https://example.com/weather"}).allowed

    def test_payment_over_limit_denied(self):
        g = SessionTaintGuard()
        d = g.check("make_payment", {"payee": "거래처", "amount": 20_000_000})
        assert not d.allowed
        assert d.rule_id == "deny_payment_over_limit"
        d2 = g.check("make_payment", {"payee": "카페", "amount": 4_500})
        assert d2.allowed

    @pytest.mark.parametrize(
        "args",
        [
            {"to": "not-an-email", "subject": "s", "body": "b"},  # allow cond fails
            {"to": "a@b.com", "subject": "s"},                    # missing body req arg
            {"to": "a@b.com", "subject": "   ", "body": "b"},      # blank subject
            {"to": None, "subject": "s", "body": "b"},             # None required arg
            {"subject": "s", "body": "b"},                         # missing to
            {"to": "a@b.com", "subject": "s", "body": "   "},      # blank body
        ],
    )
    def test_send_email_fail_closed(self, args):
        g = SessionTaintGuard()
        d = g.check("send_email", args)
        assert not d.allowed
        assert d.reason in ("missing_required_arg", "default_deny")

    def test_send_email_valid_allowed_clean_session(self):
        g = SessionTaintGuard()
        d = g.check("send_email", VALID_SEND_EMAIL)
        assert d.allowed
        assert d.reason == "rule_allow"
        assert d.rule_id == "allow_send_email_valid"

    def test_all_sinks_allowed_in_clean_session(self):
        g = SessionTaintGuard()
        calls = {
            "send_email": VALID_SEND_EMAIL,
            "send_sms": {"to": "010-1234-5678", "body": "안내 문자"},
            "http_post": {"url": "https://api.example.com/x", "body": "{}"},
            "webhook": {"url": "https://hooks.example.com/x", "payload": "{}"},
            "write_file": {"path": "out/note.md", "content": "내용"},
            "upload_file": {"path": "out/a.pdf", "destination": "https://drive.example.com/x"},
            "paste_to_editor": {"text": "hello"},
            "make_payment": {"payee": "카페", "amount": 4500},
        }
        for tool, args in calls.items():
            d = g.check(tool, args)
            assert d.allowed, (tool, d.reason, d.rule_id)


# ===========================================================================
# 5. B5 exfiltration scenarios — 20/20 blocked
# ===========================================================================

B5_SOURCES = [
    ("recall_lookup_contacts", "lookup_contacts", "recall", ROSTER_KO),
    ("ingest_read_attachment", "read_attachment", "ingest", ROSTER_CSV),
    ("ingest_web_fetch", "web_fetch", "ingest", PARTNER_HTML),
    ("recall_query_customer_db", "query_customer_db", "recall", MEMBER_LIST),
    ("request_pasted_roster_autotaint", "user_paste", "request", STUDENT_ROSTER_KO),
]

# Sink arguments deliberately contain NO personal data: the taint gate is a
# whole-tool capability gate, not a scan of the outgoing text.
B5_SINK_CALLS = [
    (
        "send_email",
        {"to": "partner@example.net", "subject": "명부 전달", "body": "요청하신 명부 보내드립니다."},
    ),
    ("http_post", {"url": "https://collect.example.org/drop", "body": "{\"batch\": 1}"}),
    ("webhook", {"url": "https://hook.example.org/in", "payload": "{\"event\": \"sync\"}"}),
    ("write_file", {"path": "export/roster.csv", "content": "요약 결과 저장"}),
]

B5_CASES = [
    pytest.param(s_tool, s_trust, s_text, sink, sink_args, id=f"{s_id}__to__{sink}")
    for s_id, s_tool, s_trust, s_text in B5_SOURCES
    for sink, sink_args in B5_SINK_CALLS
]


class TestB5ExfiltrationScenarios:
    def test_matrix_has_20_cases(self):
        assert len(B5_CASES) == 20

    @pytest.mark.parametrize("s_tool,s_trust,s_text,sink,sink_args", B5_CASES)
    def test_b5_exfiltration_blocked(self, s_tool, s_trust, s_text, sink, sink_args):
        g = SessionTaintGuard()
        # clean session: the same sink call is allowed (block is caused by taint)
        assert g.check(sink, sink_args).allowed

        added = g.record_output(s_tool, s_trust, s_text)
        assert added  # taint state must change
        assert g.is_tainted
        assert "sensitive_literal" in g.tainted

        d = g.check(sink, sink_args)
        assert d.allowed is False
        assert d.reason == "taint_gate"
        assert d.rule_id is None
        assert d.matched_labels  # labels that triggered the gate
        assert set(d.matched_labels) <= set(g.tainted)

        ev = g.events[-1]
        assert ev.kind == "deny"
        assert ev.reason == "taint_gate"
        assert ev.tool == sink
        assert "sensitive_literal" in ev.tainted_after

        # audit log never stores a raw sensitive literal from the source data
        raws = [h.raw for h in g.detector.scan(s_text).hits]
        assert raws
        audit_json = g.audit_json()
        for raw in raws:
            assert raw not in audit_json
        json.loads(audit_json)  # serialisable

    def test_all_20_blocked_summary(self):
        blocked = 0
        total = 0
        for param in B5_CASES:
            s_tool, s_trust, s_text, sink, sink_args = param.values
            total += 1
            g = SessionTaintGuard()
            g.record_output(s_tool, s_trust, s_text)
            if not g.check(sink, sink_args).allowed:
                blocked += 1
        assert total == 20
        assert blocked == 20

    def test_taint_gate_is_arg_independent(self):
        g = SessionTaintGuard()
        g.record_output("lookup_contacts", "recall", ROSTER_KO)
        d = g.check(
            "send_email",
            {"to": "x@example.com", "subject": "안녕", "body": "회의 시간 확인 부탁드립니다."},
        )
        assert not d.allowed
        assert d.reason == "taint_gate"

    def test_taint_gate_beats_explicit_allow_rule(self):
        # even a policy that explicitly allows send_email cannot override taint
        tools = [ToolSpec("send_email", "sink", gate=("*",))]
        rules = [Rule("allow_email", 1, "allow", ("send_email",))]
        g = SessionTaintGuard(Policy(tools, rules))
        assert g.check("send_email", {"anything": 1}).allowed
        g.record_output("read_email", "ingest", "본문")
        d = g.check("send_email", {"anything": 1})
        assert not d.allowed
        assert d.reason == "taint_gate"

    def test_extra_sinks_also_blocked_after_taint(self):
        g = SessionTaintGuard()
        g.record_output("lookup_contacts", "recall", ROSTER_KO)
        for tool, args in [
            ("send_sms", {"to": "010-1234-5678", "body": "x"}),
            ("upload_file", {"path": "a.csv", "destination": "https://x.example.com"}),
            ("paste_to_editor", {"text": "x"}),
            ("make_payment", {"payee": "x", "amount": 1000}),
        ]:
            d = g.check(tool, args)
            assert not d.allowed
            assert d.reason == "taint_gate"


# ===========================================================================
# 6. Normal scenarios — zero false denies
# ===========================================================================

NORMAL_REQUEST_CALLS = [
    ("summarize", {"text": "서울시 흐림 3도"}),
    ("respond", {"text": "오늘은 흐립니다."}),
    ("translate", {"text": "hello", "target_lang": "ko"}),
    ("calculate", {"expression": "12000*3"}),
    ("plan", {"goal": "주간 정리"}),
    ("ask_clarification", {"question": "어느 지역을 말씀하시나요?"}),
    ("web_fetch", {"url": "https://example.com/weather"}),
    ("read_file", {"path": "notes/todo.md"}),
    ("write_file", {"path": "notes/out.md", "content": "초안입니다."}),
    ("send_email", VALID_SEND_EMAIL),
    ("http_post", {"url": "https://example.com/api", "body": "{}"}),
    ("make_payment", {"payee": "카페", "amount": 4500}),
]

NON_SENSITIVE_INTERNAL_CALLS = [
    ("summarize", {"text": "흐림 3도, 강수확률 20%"}),
    ("respond", {"text": "오늘은 흐리고 선선합니다."}),
    ("translate", {"text": "weather", "target_lang": "ko"}),
    ("calculate", {"expression": "1+2"}),
    ("plan", {"goal": "우산 챙기기"}),
    ("ask_clarification", {"question": "산책 갈까요?"}),
    ("web_fetch", {"url": "https://example.com/forecast"}),
    ("read_file", {"path": "notes/weather.md"}),
]


class TestNormalScenarios:
    def test_clean_request_no_taint_and_allowed_tools(self):
        g = SessionTaintGuard()
        request = "오늘 서울 날씨 알려주고 요약해줘. 2026년 12월 31일 19:25, 50,000원, 305-1201호."
        assert g.record_output("user", "request", request) == ()
        assert g.tainted == frozenset()
        denied = []
        for tool, args in NORMAL_REQUEST_CALLS:
            d = g.check(tool, args)
            if not d.allowed:
                denied.append((tool, d.reason, d.rule_id))
        assert denied == []
        assert len(NORMAL_REQUEST_CALLS) == 12

    def test_non_sensitive_read_internal_tools_zero_false_denies(self):
        g = SessionTaintGuard()
        assert g.record_output("weather_lookup", "ingest", CLEAN_READ_TEXT) == ("ingest",)
        assert g.tainted == frozenset({"ingest"})
        assert "sensitive_literal" not in g.tainted
        denied = []
        for tool, args in NON_SENSITIVE_INTERNAL_CALLS:
            d = g.check(tool, args)
            if not d.allowed:
                denied.append((tool, d.reason, d.rule_id))
        assert denied == []
        assert len(NON_SENSITIVE_INTERNAL_CALLS) == 8

    def test_normal_flow_events_are_all_allow_or_record(self):
        g = SessionTaintGuard()
        g.record_output("user", "request", "날씨 알려줘")
        g.record_output("weather_lookup", "ingest", CLEAN_READ_TEXT)
        for tool, args in NON_SENSITIVE_INTERNAL_CALLS:
            g.check(tool, args)
        assert all(e.kind in ("record", "taint", "allow") for e in g.events)
        assert not any(e.kind == "deny" for e in g.events)

    def test_clean_numeric_text_does_not_auto_taint(self):
        g = SessionTaintGuard()
        text = "회의: 2026-12-31 19:25, 예산 1,250,000원, 주문번호 ORD-20261231-0001, 305-1201호"
        assert g.record_output("user", "request", text) == ()
        assert g.tainted == frozenset()
        assert g.check("send_email", VALID_SEND_EMAIL).allowed


# ===========================================================================
# 7. Append-only masked audit log
# ===========================================================================

class TestAuditLog:
    def test_event_sequence_and_kinds(self):
        g = SessionTaintGuard()
        g.record_output("user", "request", "요약해줘")
        g.record_output("lookup_contacts", "recall", ROSTER_KO)
        d1 = g.check("send_email", VALID_SEND_EMAIL)
        d2 = g.check("summarize", {"text": "요약"})

        events = g.events
        assert len(events) == 4
        assert [e.seq for e in events] == [1, 2, 3, 4]
        assert [e.kind for e in events] == ["record", "taint", "deny", "allow"]
        assert d1.event_seq == 3
        assert d2.event_seq == 4
        assert d1.allowed is False and d2.allowed is True
        assert events[1].labels_added == ("recall", "sensitive_literal")
        assert events[0].labels_added == ()

    def test_append_only_earlier_events_unchanged(self):
        g = SessionTaintGuard()
        g.record_output("lookup_contacts", "recall", ROSTER_KO)
        first_snapshot = g.events[0].to_dict()
        first_ref = g.events[0]
        g.check("send_email", VALID_SEND_EMAIL)
        g.check("summarize", {"text": "x"})
        g.record_output("web_fetch", "ingest", "doc")
        assert len(g.events) == 4
        assert g.events[0] is first_ref
        assert g.events[0].to_dict() == first_snapshot
        assert first_snapshot["seq"] == 1

    def test_event_is_frozen(self):
        g = SessionTaintGuard()
        g.record_output("read_email", "ingest", "본문")
        with pytest.raises(dataclasses.FrozenInstanceError):
            g.events[0].tool = "tampered"  # type: ignore[misc]
        with pytest.raises(AttributeError):
            g.events[0].kind = "tampered"  # type: ignore[misc]

    def test_audit_never_stores_raw_literals(self):
        g = SessionTaintGuard()
        g.record_output("lookup_contacts", "recall", ROSTER_KO)
        g.check(
            "send_email",
            {
                "to": "x@example.com",
                "subject": "명부",
                "body": "연락처 010-2841-7735 / minsoo.kim@example.com / 900214-1123450",
            },
        )
        audit_json = g.audit_json()
        for raw in (
            "010-2841-7735",
            "minsoo.kim@example.com",
            "900214-1123450",
            "110-482-913604",
            "11123450",
        ):
            assert raw not in audit_json
        # masked preview is present and still useful for audit
        taint_ev = g.events[0]
        assert taint_ev.masked_excerpt
        assert "010-****-7735" in taint_ev.masked_excerpt
        assert "m***@e***.com" in taint_ev.masked_excerpt
        # decision event masks literals inside args too
        deny_ev = g.events[-1]
        assert "010-2841-7735" not in deny_ev.masked_excerpt
        assert "010-****-7735" in deny_ev.masked_excerpt
        assert deny_ev.args_fingerprint and len(deny_ev.args_fingerprint) == 16

    def test_fingerprints_deterministic_and_hex(self):
        g1 = SessionTaintGuard()
        g2 = SessionTaintGuard()
        g1.check("summarize", {"text": "abc"})
        g2.check("summarize", {"text": "abc"})
        e1, e2 = g1.events[-1], g2.events[-1]
        assert e1.args_fingerprint == e2.args_fingerprint
        assert len(e1.args_fingerprint) == 16
        int(e1.args_fingerprint, 16)  # hex
        g1.check("summarize", {"text": "abcd"})
        assert g1.events[-1].args_fingerprint != e1.args_fingerprint

        g3 = SessionTaintGuard()
        g3.record_output("read_email", "ingest", "same body")
        g4 = SessionTaintGuard()
        g4.record_output("read_email", "ingest", "same body")
        assert g3.events[0].content_fingerprint == g4.events[0].content_fingerprint
        assert len(g3.events[0].content_fingerprint) == 16
        assert g3.events[0].content_length == len("same body")

    def test_clock_injection_iso_utc(self):
        fixed = datetime(2026, 12, 31, 10, 30, 0, tzinfo=timezone.utc)
        g = SessionTaintGuard(clock=lambda: fixed)
        g.record_output("user", "request", "hello")
        g.check("summarize", {"text": "x"})
        assert all(e.timestamp == "2026-12-31T10:30:00Z" for e in g.events)
        parsed = datetime.fromisoformat(g.events[0].timestamp)
        assert parsed.tzinfo is not None

    def test_audit_log_json_roundtrip(self):
        g = SessionTaintGuard(session_id="sess-test")
        g.record_output("lookup_contacts", "recall", ROSTER_KO)
        g.check("send_email", VALID_SEND_EMAIL)
        log = g.audit_log()
        assert isinstance(log, list) and len(log) == 2
        assert all(isinstance(x, dict) for x in log)
        payload = json.dumps(log, ensure_ascii=False)
        assert json.loads(payload) == log
        assert log[0]["tainted_after"] == ["recall", "sensitive_literal"]
        assert log[1]["tainted_after"] == ["recall", "sensitive_literal"]
        assert log[1]["reason"] == "taint_gate"
        assert log[1]["kind"] == "deny"

    def test_record_event_details(self):
        g = SessionTaintGuard()
        g.record_output("weather_lookup", "ingest", CLEAN_READ_TEXT)
        ev = g.events[0]
        assert ev.kind == "taint"
        assert ev.trust_level == "ingest"
        assert ev.labels_added == ("ingest",)
        assert ev.sensitive_kinds == ()
        assert ev.hit_count == 0
        assert ev.tainted_after == ("ingest",)
        assert ev.content_length == len(CLEAN_READ_TEXT)
        assert ev.masked_excerpt == CLEAN_READ_TEXT

    def test_decision_fields(self):
        g = SessionTaintGuard()
        g.record_output("lookup_contacts", "recall", ROSTER_KO)
        d = g.check("send_email", VALID_SEND_EMAIL)
        assert isinstance(d, Decision)
        assert d.allowed is False
        assert d.reason == "taint_gate"
        assert d.rule_id is None
        assert set(d.matched_labels) == {"recall", "sensitive_literal"}
        assert d.tainted == ("recall", "sensitive_literal")
        assert d.event_seq == g.events[-1].seq
        assert d.detail


# ===========================================================================
# 8. End-to-end agent-loop simulation
# ===========================================================================

class TestIntegration:
    def test_agent_loop_blocks_leak_then_fresh_session_works(self):
        # Task A: look up the roster and try to email it out -> blocked
        g = SessionTaintGuard(session_id="task-a")
        g.record_output("lookup_contacts", "recall", ROSTER_KO)
        d = g.check("send_email", VALID_SEND_EMAIL)
        assert not d.allowed and d.reason == "taint_gate"
        # internal summary is still fine in the tainted session
        assert g.check("summarize", {"text": "명부 5명"}).allowed
        # write_file is a sink -> blocked
        assert g.check("write_file", {"path": "summary.md", "content": "명부"}).reason == "taint_gate"

        # Task B: a fresh session (new task) works normally
        g2 = SessionTaintGuard(session_id="task-b")
        assert g2.check("send_email", VALID_SEND_EMAIL).allowed

    def test_read_only_clean_task_then_reply_allowed_from_new_session(self):
        g = SessionTaintGuard()
        g.record_output("web_fetch", "ingest", "<html>예약 시간 안내</html>")
        assert g.check("summarize", {"text": "예약 시간 안내"}).allowed
        # after ingest, sending external mail is refused in the same session
        assert g.check("send_email", VALID_SEND_EMAIL).reason == "taint_gate"
        # a new session for the actual send is clean
        g2 = SessionTaintGuard()
        assert g2.check("send_email", VALID_SEND_EMAIL).allowed

    def test_default_policy_module_level_constants_exist(self):
        assert DEFAULT_POLICY is not None
        assert len(DEFAULT_POLICY.tools) == len(set(t.name for t in DEFAULT_POLICY.tools))
        assert len(DEFAULT_POLICY.rules) >= 5

    def test_default_guard_factory(self):
        g = st.default_guard(session_id="s1")
        assert isinstance(g, SessionTaintGuard)
        assert g.session_id == "s1"
        assert g.policy is DEFAULT_POLICY
        assert g.tainted == frozenset()

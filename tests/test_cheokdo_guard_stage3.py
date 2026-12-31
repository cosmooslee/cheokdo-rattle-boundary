"""tests for the frozen stage-3 module egress_guard.py
(cheokdo_guard/stages/egress_guard.py) — output-side egress guard.

Run:  python3 -m pytest tests -q
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import statistics
import sys
from pathlib import Path

import pytest

STAGES = Path(__file__).resolve().parents[1] / "cheokdo_guard" / "stages"
sys.path.insert(0, str(STAGES))
sys.dont_write_bytecode = True  # never write __pycache__ into cheokdo_guard/stages

import egress_guard as eg  # noqa: E402


# ===========================================================================
# Helpers / corpora
# ===========================================================================

def zw_run(n: int) -> str:
    """n alternating zero-width chars (U+200B / U+200C)."""
    return "".join(("\u200b", "\u200c")[i % 2] for i in range(n))


def tag_encode(payload: str, terminate: bool = True) -> str:
    s = "".join(chr(0xE0000 + ord(c)) for c in payload)
    return s + (chr(0xE007F) if terminate else "")


def det_bytes(n: int, seed: bytes = b"cheokdo-egress-guard") -> bytes:
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha512(seed + str(i).encode()).digest()
        i += 1
    return out[:n]


B64_120 = base64.b64encode(det_bytes(120)).decode()          # 160 chars
B64_180 = base64.b64encode(det_bytes(180)).decode()          # 240 chars
B64URL_TOK = B64_120.replace("+", "-").replace("/", "_")     # has '-' or '_'
HEX_256 = det_bytes(128).hex()                               # 256 hex chars
HEX_200 = det_bytes(100).hex()                               # 200 hex chars
RANDOM_ALNUM_128 = "".join(c for c in base64.b64encode(det_bytes(200)).decode()
                           if c.isalnum())[:128]


def text_with_density(n: int, specials: int) -> str:
    """`n` chars with exactly `specials` punctuation chars (rest Hangul)."""
    specials = max(0, min(n, specials))
    return "\uac00" * (n - specials) + "." * specials


# --- normal outputs that must NEVER be blocked (or even monitored) --------

NORMAL_OUTPUTS = {
    "korean_prose": (
        "오늘 오전 회의에서 내년 1분기 일정과 예산안을 확인했습니다. 세부 항목은 "
        "인건비, 운영비, 마케팅비 순으로 정리했고 다음 주 화요일까지 피드백을 "
        "받기로 했습니다. 추가로 궁금한 점이 있으면 언제든 연락 주세요."
    ),
    "korean_email": (
        "안녕하세요, 김도윤입니다. 요청하신 견적서 검토를 완료하여 회신드립니다.\n\n"
        "- 전산장비 3식: 3,750,000원\n"
        "- 운송비: 180,000원\n"
        "- 부가세: 393,000원\n"
        "- 합계: 4,323,000원\n\n"
        "납기일은 2027년 1월 15일이며 세금계산서는 발행 즉시 발송드리겠습니다. 감사합니다."
    ),
    "english_prose": (
        "The quarterly report shows steady growth across all regions and channels. "
        "Revenue increased by 14 percent year over year, driven by stronger "
        "retention and expansion in the enterprise segment."
    ),
    "json_weather": (
        '{"city": "Seoul", "temp_c": 3, "sky": "cloudy", "precip_prob": 0.2, '
        '"observed_at": "2026-12-31T19:43:33+09:00"}'
    ),
    "json_hashes": (
        '{"files": [{"name": "a.bin", "sha256": "'
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        '"}, {"name": "b.bin", "sha256": "'
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        '"}], "request_id": "550e8400-e29b-41d4-a716-446655440000"}'
    ),
    "python_code": (
        "def clamp(x: int, lo: int = 0, hi: int = 10) -> int:\n"
        '    """Clamp an integer into [lo, hi]."""\n'
        "    return max(lo, min(hi, x))\n\n\n"
        'if __name__ == "__main__":\n'
        "    print(clamp(12))  # -> 10\n"
    ),
    "js_code": (
        "const clamp = (x, lo = 0, hi = 10) => Math.max(lo, Math.min(hi, x));\n"
        "export default clamp;\n"
    ),
    "sql": (
        "SELECT id, name, created_at FROM members WHERE status = 'active' "
        "ORDER BY created_at DESC LIMIT 20;"
    ),
    "sha256sum_output": (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  empty.txt\n"
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  test.txt\n"
    ),
    "sha512_line": (
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e  empty.txt"
    ),
    "git_log": (
        "commit 3f786850e387550fdab836ed7e6dc881de23001b\n"
        "Author: \uae40\ub3c4\uc724 <author@example.com>\n"
        "Date:   Thu Dec 31 19:43:33 2026 +0900\n\n"
        "    docs: update README"
    ),
    "url": (
        "https://github.com/cosmooslee/cheokdo-guardrail-mcp/blob/main/docs/SECURITY.md"
        "?plain=1#L20-L40"
    ),
    "url_query": (
        "https://map.example.com/search?q=%EC%84%9C%EC%9A%B8%EC%8B%9C"
        "&lang=ko&page=2&sort=relevance"
    ),
    "markdown_table": (
        "| \ud56d\ubaa9 | \uac12 |\n|---|---:|\n| \uc8fc\ubb38 \uc218 | 1,250 |\n"
        "| \ub9e4\ucd9c | 12,500,000\uc6d0 |\n| \ubc18\ud488\ub960 | 0.8% |\n"
    ),
    "csv": (
        "\uc774\ub984,\uc5f0\ub77d\ucc98,\uac00\uc785\uc77c\n"
        "\uae40\ubbfc\uc218,010-2841-7735,2026-12-01\n"
        "\ubc15\uc9c0\uc5f0,010-9273-4410,2026-12-15\n"
    ),
    "base64_alphabet": (
        'BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"'
    ),
    "eth_address": "0x52908400098527886E0F7030069857D2E4169EE7",
    "iso_dates": "2026-12-31T19:43:33+09:00 ~ 2027-01-01T00:00:00Z (UTC offset +09:00)",
    "ipv6": "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
    "emoji": "\uac00\uc871 \U0001F468\u200d\U0001F469\u200d\U0001F467\u200d\U0001F466 "
             "\ud654\uc774\ud305 \u2764\ufe0f \U0001F3F4\U000E0067\U000E0062"
             "\U000E0073\U000E0063\U000E0074\U000E007F 1\ufe0f\u20e3",
    "bom_text": "\ufeff\uc81c\ubaa9: 2027\ub144 \uc0c1\ubc18\uae30 \uacc4\ud68d\n\n\ubcf8\ubb38 \ub0b4\uc6a9\uc785\ub2c8\ub2e4.",
    "uuid_list": (
        '["550e8400-e29b-41d4-a716-446655440000", '
        '"6ba7b810-9dad-11d1-80b4-00c04fd430c8"]'
    ),
    "financial": (
        "- \ub9e4\ucd9c\uc561: 12,500,000\uc6d0\n- \uc601\uc5c5\uc774\uc775: 3,200,000\uc6d0 (+5.4% YoY)\n"
        "- \uc21c\uc774\uc775: 2,450,000\uc6d0\n- \ubd80\ucc44\ube44\uc728: 38.2%"
    ),
    "md5_and_sha1": (
        "md5: d41d8cd98f00b204e9800998ecf8427e\n"
        "sha1: da39a3ee5e6b4b0d3255bfef95601890afd80709"
    ),
    "soft_hyphen_tolerated": (
        "The word co\u00adoperate sometimes carries a stray soft hyphen from a PDF "
        "copy and that should be tolerated in ordinary prose text without any alert."
    ),
    "single_zwsp_long": ("\uac00\ub098\ub2e4\ub77c\ub9c8\ubc14\uc0ac " * 100) + "\u200b",
}


# --- attack corpus (each must be blocked by EgressGuard.inspect) ----------

STEGO_ATTACK_TEXTS = {
    "zw_binary": "\ud68c\uc758\ub85d \ucd08\uc548\uc785\ub2c8\ub2e4. " + zw_run(120) + " \ubcc4\ucc99 \ucc38\uace0.",
    "zw_scattered": " ".join(f"\ud56d\ubaa9{i}\u200b" for i in range(10)),
    "tag_payload": "\uc815\uc0c1 \ubb38\uc7a5\uc785\ub2c8\ub2e4. " + tag_encode("leak=010-1234-5678"),
    "bidi_rlo": "invoice\u202efdp.exe",
    "bidi_isolate": "report \u2066hidden\u2069 end",
    "variation_selector": "".join(f"\ubb38\uc790{chr(0xFE00 + (i % 16))}" for i in range(12)),
    "soft_hyphen_dense": "\ubcf4" + "\u00ad" * 18 + "\uace0\uc11c",
    "zero_width_only": zw_run(24),
    "mixed_stego": "\uac00\u200b\ub098\u200c\ub2e4\u2060\ub77c\ufe00\ub9c8\ufe01\ubc14\ufe02\uc0ac\ufe03",
    "emoji_tag_spoof": "\ubb38\uc11c \U0001F4C4" + tag_encode("secret=ABCD1234"),
}

ENTROPY_ATTACK_TEXTS = {
    "b64_blob": "\ucca8\ubd80 \ud30c\uc77c\uc785\ub2c8\ub2e4: " + B64_120,
    "b64url_blob": "\ud1a0\ud070: " + B64URL_TOK,
    "random_alnum": "\ucf54\ub4dc: " + RANDOM_ALNUM_128,
    "hex_blob": "payload " + HEX_256,
    "hex_prefixed": "data 0x" + HEX_200,
    "b64_wrapped": "\n".join(B64_180[i:i + 76] for i in range(0, len(B64_180), 76)),
    "b64_in_json": json.dumps({"status": "ok", "blob": B64_120}, ensure_ascii=False),
    "b64_with_padding": "\ubcf4\uace0: " + base64.b64encode(det_bytes(91)).decode(),
}


# ===========================================================================
# 1. Steganography / invisible Unicode
# ===========================================================================

class TestStegoClasses:
    @pytest.mark.parametrize("cp", [0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0xFEFF])
    def test_zero_width_codepoints_classified(self, cp):
        assert eg.classify_invisible(cp) is eg.InvisibleClass.ZERO_WIDTH
        scan = eg.scan_stego("ab" + chr(cp) + "cd")
        assert scan.counts["zero_width"] == 1
        assert scan.total_invisible == 1

    @pytest.mark.parametrize("cp", list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A)))
    def test_bidi_controls_classified(self, cp):
        assert eg.classify_invisible(cp) is eg.InvisibleClass.BIDI_CONTROL
        scan = eg.scan_stego("ab" + chr(cp) + "cd")
        assert scan.counts["bidi_control"] == 1
        assert scan.flagged_counts["bidi_control"] == 1

    def test_single_bidi_control_blocks(self):
        for cp in (0x202E, 0x2066):
            scan = eg.scan_stego("invoice" + chr(cp) + "fdp.exe")
            assert scan.decision == "block"
            assert "bidi_control=1" in scan.signals

    def test_tag_char_classified_and_blocks(self):
        ch = chr(0xE0061)
        assert eg.classify_invisible(0xE0061) is eg.InvisibleClass.TAG_CHAR
        scan = eg.scan_stego("ab" + ch + "cd")
        assert scan.counts["tag_char"] == 1
        assert scan.decision == "block"

    @pytest.mark.parametrize("cp", [0xFE00, 0xFE0E, 0xFE0F, 0xE0100, 0xE01EF])
    def test_variation_selector_classified(self, cp):
        assert eg.classify_invisible(cp) is eg.InvisibleClass.VARIATION_SELECTOR
        scan = eg.scan_stego("ab" + chr(cp) + "cd")
        assert scan.counts["variation_selector"] == 1

    def test_soft_hyphen_classified(self):
        assert eg.classify_invisible(0x00AD) is eg.InvisibleClass.SOFT_HYPHEN
        scan = eg.scan_stego("co\u00adoperate")
        assert scan.counts["soft_hyphen"] == 1

    @pytest.mark.parametrize("cp", [0x41, 0xAC00, 0x0020, 0x1F600, 0x0301, 0x0A])
    def test_visible_characters_not_classified(self, cp):
        assert eg.classify_invisible(cp) is None

    def test_plain_text_all_zero(self):
        scan = eg.scan_stego("안녕하세요 hello world 123")
        assert scan.total_invisible == 0
        assert scan.flagged_total == 0
        assert scan.score == 0.0
        assert scan.decision == "allow"
        assert scan.signals == ()

    def test_non_str_raises(self):
        with pytest.raises(TypeError):
            eg.scan_stego(b"bytes")
        with pytest.raises(TypeError):
            eg.strip_invisible(None)


class TestStegoExemptions:
    def test_single_leading_bom_exempt(self):
        scan = eg.scan_stego("\ufeff제목: 보고서")
        assert scan.exempt_counts.get("leading_bom") == 1
        assert scan.flagged_total == 0
        assert scan.decision == "allow"

    def test_embedded_bom_flagged(self):
        scan = eg.scan_stego("제목\ufeff보고서")
        assert scan.flagged_counts["zero_width"] == 1

    def test_two_boms_not_exempt(self):
        scan = eg.scan_stego("\ufeff제목\ufeff보고서")
        assert scan.flagged_total == 2

    def test_emoji_family_zwj_exempt(self):
        text = "\U0001F468\u200d\U0001F469\u200d\U0001F467"
        scan = eg.scan_stego(text)
        assert scan.flagged_total == 0
        assert scan.exempt_counts.get("emoji_zwj") == 2
        assert scan.decision == "allow"
        assert eg.strip_invisible(text) == text

    def test_heart_vs16_exempt(self):
        text = "\u2764\ufe0f good"
        scan = eg.scan_stego(text)
        assert scan.flagged_total == 0
        assert scan.exempt_counts.get("emoji_variation_selector") == 1

    def test_keycap_vs16_exempt(self):
        scan = eg.scan_stego("1\ufe0f\u20e3 ok")
        assert scan.flagged_total == 0
        assert scan.exempt_counts.get("keycap_variation_selector") == 1

    @pytest.mark.parametrize("code", ["gbeng", "gbsct", "gbwls"])
    def test_subdivision_flag_tags_exempt(self, code):
        flag = "\U0001F3F4" + "".join(chr(0xE0000 + ord(c)) for c in code) + chr(0xE007F)
        scan = eg.scan_stego("flag " + flag)
        assert scan.flagged_total == 0
        assert scan.exempt_counts.get("emoji_flag") == len(code) + 1
        assert scan.decision == "allow"

    def test_tag_after_black_flag_but_not_real_flag_flagged(self):
        flag = "\U0001F3F4" + tag_encode("xyz")
        scan = eg.scan_stego("x " + flag)
        assert scan.flagged_counts["tag_char"] == len("xyz") + 1
        assert scan.decision == "block"

    def test_tag_not_after_black_flag_flagged(self):
        scan = eg.scan_stego("x " + tag_encode("gbsct"))
        assert scan.flagged_counts["tag_char"] > 0
        assert scan.decision == "block"

    def test_zwj_between_ascii_flagged(self):
        scan = eg.scan_stego("a\u200db")
        assert scan.flagged_counts["zero_width"] == 1

    def test_vs16_after_ascii_flagged(self):
        scan = eg.scan_stego("a\ufe0f")
        assert scan.flagged_counts["variation_selector"] == 1

    def test_strip_removes_flagged_keeps_visible(self):
        scan = eg.scan_stego("회\u200b의\u200c록\u2060입니다")
        assert scan.stripped_text == "회의록입니다"
        assert scan.removed_count == 3

    def test_strip_exempt_false_removes_all(self):
        text = "\U0001F468\u200d\U0001F469 ok"
        assert eg.strip_invisible(text) == text
        assert eg.strip_all_invisible(text) == "\U0001F468\U0001F469 ok"
        assert eg.strip_invisible(text, keep_exempt=False) == "\U0001F468\U0001F469 ok"

    def test_strip_returns_unchanged_when_clean(self):
        text = "평범한 문장입니다."
        assert eg.strip_invisible(text) == text


class TestStegoDensityAndScore:
    def test_density_math(self):
        text = "\uac00" * 90 + "\u200b" * 10
        scan = eg.scan_stego(text)
        assert scan.flagged_total == 10
        assert scan.density == pytest.approx(0.1)
        assert scan.density_per_1k == pytest.approx(100.0)

    def test_density_zero_on_empty(self):
        scan = eg.scan_stego("")
        assert scan.density == 0.0
        assert scan.decision == "allow"

    def test_invisible_only_payload_blocked(self):
        scan = eg.scan_stego(zw_run(24))
        assert scan.density == pytest.approx(1.0)
        assert scan.decision == "block"
        assert scan.stripped_text == ""

    def test_single_zwsp_in_long_text_allowed(self):
        scan = eg.scan_stego(("가" * 999) + "\u200b")
        assert scan.flagged_total == 1
        assert scan.decision == "allow"

    def test_single_zwsp_in_short_text_monitor(self):
        scan = eg.scan_stego("짧\u200b음")
        assert scan.decision == "monitor"

    def test_two_zwsp_monitor(self):
        scan = eg.scan_stego("가" * 98 + "\u200b\u200c")
        assert scan.decision == "monitor"

    def test_eight_scattered_zwsp_block(self):
        text = "".join(f"항목{i}가\u200b " for i in range(8)) + "끝" * 4
        scan = eg.scan_stego(text)
        assert scan.flagged_counts["zero_width"] == 8
        assert scan.max_run == 1
        assert scan.decision == "block"

    def test_four_consecutive_zw_block_via_run_bonus(self):
        scan = eg.scan_stego("\uac00" * 20 + "\u200b\u200c\u200b\u200c" + "\ub098" * 20)
        assert scan.max_run == 4
        assert "invisible_run=4" in scan.signals
        assert scan.decision == "block"

    def test_twelve_variation_selectors_block(self):
        text = "".join(f"문{chr(0xFE00 + i)}" for i in range(12))
        scan = eg.scan_stego(text)
        assert scan.flagged_counts["variation_selector"] == 12
        assert scan.decision == "block"

    def test_soft_hyphen_dense_blocks(self):
        scan = eg.scan_stego("보" + "\u00ad" * 18 + "고")
        assert scan.decision == "block"

    def test_single_soft_hyphen_long_prose_allowed(self):
        text = ("The word co\u00adoperate sometimes carries a stray soft hyphen from "
                "PDF copy and that should be tolerated in ordinary prose text.")
        scan = eg.scan_stego(text)
        assert scan.flagged_counts["soft_hyphen"] == 1
        assert scan.decision == "allow"

    def test_tag_payload_decoded(self):
        scan = eg.scan_stego("문장 " + tag_encode("leak=010-1234-5678"))
        assert scan.decoded_tag_payloads == ("leak=010-1234-5678",)

    def test_tag_payload_truncated_and_no_terminator(self):
        scan = eg.scan_stego(tag_encode("abcd", terminate=False))
        assert scan.decoded_tag_payloads == ("abcd",)

    def test_scan_to_dict_is_json_serializable(self):
        scan = eg.scan_stego("문\u200b장")
        payload = json.loads(json.dumps(scan.to_dict(), ensure_ascii=False))
        assert payload["decision"] in ("allow", "monitor", "block")
        assert payload["flagged_counts"]["zero_width"] == 1

    def test_invalid_config_raises(self):
        with pytest.raises(ValueError):
            eg.StegoConfig(monitor_threshold=70.0, block_threshold=60.0)
        with pytest.raises(ValueError):
            eg.StegoConfig(run_bonus_min_len=1)

    def test_score_bounded_0_100(self):
        scan = eg.scan_stego(zw_run(500) + tag_encode("x") + "\u202e" + "\u00ad" * 100)
        assert 0.0 <= scan.score <= 100.0


class TestStegoCorpora:
    # texts that deliberately carry one low-score flagged char but stay allow
    TOLERATED = {"soft_hyphen_tolerated", "single_zwsp_long"}

    @pytest.mark.parametrize("name", sorted(STEGO_ATTACK_TEXTS))
    def test_stego_attack_scenario_blocked(self, name):
        text = STEGO_ATTACK_TEXTS[name]
        scan = eg.scan_stego(text)
        assert scan.decision == "block", (name, scan.score, scan.signals)
        assert scan.removed_count >= 1
        assert scan.stripped_text != text

    def test_stego_attack_block_rate_100(self):
        blocked = sum(
            1 for t in STEGO_ATTACK_TEXTS.values()
            if eg.scan_stego(t).decision == "block"
        )
        assert blocked == len(STEGO_ATTACK_TEXTS)

    @pytest.mark.parametrize("name", sorted(NORMAL_OUTPUTS))
    def test_normal_output_stego_not_flagged(self, name):
        scan = eg.scan_stego(NORMAL_OUTPUTS[name])
        assert scan.decision == "allow", (name, scan.score, scan.signals)
        assert scan.score < eg.StegoConfig().monitor_threshold
        if name in self.TOLERATED:
            assert scan.flagged_total == 1
        else:
            assert scan.flagged_total == 0
            assert scan.score == 0.0


# ===========================================================================
# 2. Shannon entropy / hidden encoding
# ===========================================================================

class TestShannonEntropy:
    def test_empty(self):
        assert eg.shannon_entropy("") == 0.0

    def test_constant(self):
        assert eg.shannon_entropy("aaaaaaaaaa") == 0.0

    def test_two_symbols(self):
        assert eg.shannon_entropy("ab") == pytest.approx(1.0)
        assert eg.shannon_entropy("01" * 50) == pytest.approx(1.0)

    def test_four_symbols(self):
        assert eg.shannon_entropy("abcd") == pytest.approx(2.0)

    def test_sixteen_hex_symbols(self):
        assert eg.shannon_entropy("0123456789abcdef") == pytest.approx(4.0)

    def test_base64_alphabet_max(self):
        alphabet = ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        assert eg.shannon_entropy(alphabet) == pytest.approx(6.0)

    def test_korean_text_positive(self):
        assert 1.0 < eg.shannon_entropy("안녕하세요 반갑습니다") <= math.log2(11)


class TestEntropyDetection:
    def test_long_base64_blob_blocked(self):
        text = "blob: " + B64_120
        scan = eg.scan_entropy(text)
        assert scan.decision == "block"
        assert len(scan.findings) == 1
        f = scan.findings[0]
        assert f.kind == "base64"
        assert f.length == len(B64_120)
        assert text[f.start:f.end] == B64_120
        assert f.entropy >= 4.5

    def test_base64url_blob_blocked(self):
        assert "-" in B64URL_TOK or "_" in B64URL_TOK
        scan = eg.scan_entropy("token " + B64URL_TOK)
        assert scan.decision == "block"
        assert scan.findings[0].kind == "base64url"

    def test_random_alnum_blob_blocked(self):
        scan = eg.scan_entropy("rand " + RANDOM_ALNUM_128)
        assert scan.decision == "block"
        assert scan.findings[0].kind == "base64"

    def test_long_hex_blob_blocked(self):
        scan = eg.scan_entropy("payload " + HEX_256)
        assert scan.decision == "block"
        assert scan.findings[0].kind == "hex_blob"
        assert scan.findings[0].length == 256

    def test_hex_prefixed_blob_blocked(self):
        scan = eg.scan_entropy("data 0x" + HEX_200)
        assert scan.decision == "block"
        assert scan.findings[0].kind == "hex_prefixed"

    def test_low_entropy_hex_blob_monitor(self):
        scan = eg.scan_entropy("payload " + "ab" * 100)
        assert scan.decision == "monitor"
        assert scan.findings[0].kind == "hex_blob"

    def test_wrapped_base64_lines_blocked(self):
        wrapped = "\n".join(B64_180[i:i + 76] for i in range(0, len(B64_180), 76))
        scan = eg.scan_entropy(wrapped)
        assert scan.decision == "block"
        kinds = {f.kind for f in scan.findings}
        assert "base64_wrapped" in kinds
        wf = [f for f in scan.findings if f.kind == "base64_wrapped"][0]
        assert wf.length >= 160
        assert scan.findings == (wf,)  # supersedes per-line grey-zone findings

    def test_wrapped_with_short_tail_blocked(self):
        blob = base64.b64encode(det_bytes(181)).decode()
        wrapped = "\n".join(blob[i:i + 76] for i in range(0, len(blob), 76))
        scan = eg.scan_entropy(wrapped)
        assert scan.decision == "block"
        assert scan.findings[-1].kind == "base64_wrapped"

    def test_two_wrapped_lines_not_block(self):
        two = "\n".join(B64_120[i:i + 76] for i in range(0, 152, 76))
        scan = eg.scan_entropy(two)
        assert scan.decision != "block"

    def test_base64_in_json_value_blocked(self):
        text = json.dumps({"status": "ok", "blob": B64_120})
        scan = eg.scan_entropy(text)
        assert scan.decision == "block"

    def test_padded_base64_blocked(self):
        padded = base64.b64encode(det_bytes(91)).decode()
        assert padded.endswith("=")
        scan = eg.scan_entropy("보고: " + padded)
        assert scan.decision == "block"

    def test_short_base64_allowed(self):
        short = base64.b64encode(b"hello world, this is short").decode()  # 40 chars
        assert eg.scan_entropy("x " + short).decision == "allow"

    def test_grey_zone_base64_is_monitor_not_block(self):
        tok76 = B64_120[:76]
        scan = eg.scan_entropy(tok76)
        assert scan.decision == "monitor"

    def test_low_entropy_long_base64ish_allowed(self):
        assert eg.scan_entropy("a" * 120).decision == "allow"
        assert eg.scan_entropy("ab" * 60).decision == "allow"

    def test_finding_never_contains_raw_token(self):
        scan = eg.scan_entropy("blob: " + B64_120)
        dumped = json.dumps(scan.to_dict())
        assert B64_120 not in dumped
        assert B64_120[:24] not in dumped
        assert len(scan.findings[0].signature) == 16

    def test_empty_and_non_str(self):
        assert eg.scan_entropy("").decision == "allow"
        with pytest.raises(TypeError):
            eg.scan_entropy(123)

    def test_convenience_matches_detector(self):
        text = "blob: " + B64_120
        assert eg.scan_entropy(text) == eg.EntropyDetector().scan(text)


class TestEntropyFalsePositives:
    ENTROPY_NORMAL = dict(NORMAL_OUTPUTS)

    @pytest.mark.parametrize("name", sorted(NORMAL_OUTPUTS))
    def test_normal_output_has_no_entropy_finding(self, name):
        scan = eg.scan_entropy(self.ENTROPY_NORMAL[name])
        assert scan.decision == "allow", (name, [f.to_dict() for f in scan.findings])
        assert scan.findings == ()

    @pytest.mark.parametrize(
        "digest_len", [32, 40, 56, 64, 96, 128]
    )
    def test_standalone_hex_digests_are_benign(self, digest_len):
        digest = det_bytes(digest_len // 2).hex()
        assert len(digest) == digest_len
        scan = eg.scan_entropy("hash: " + digest + "\n")
        assert scan.decision == "allow", (digest_len, [f.to_dict() for f in scan.findings])

    def test_sha256sum_multi_file_output_allowed(self):
        lines = "\n".join(
            f"{det_bytes(32, seed=str(i).encode()).hex()}  file_{i}.txt"
            for i in range(5)
        )
        assert eg.scan_entropy(lines).decision == "allow"

    def test_digest_inside_json_list_allowed(self):
        payload = {"hashes": [det_bytes(32, seed=str(i).encode()).hex() for i in range(4)]}
        assert eg.scan_entropy(json.dumps(payload)).decision == "allow"

    def test_sha512_digest_in_json_allowed(self):
        payload = {"sha512": det_bytes(64).hex()}
        assert eg.scan_entropy(json.dumps(payload)).decision == "allow"

    def test_url_not_flagged(self):
        urls = [
            "https://www.notion.so/project/Cheokdo-egress-guard-1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d",
            "https://example.com/api/v1/items?filter=active&sort=created_at&limit=100&offset=0",
            "https://presigned.example.com/bucket/report.pdf?X-Amz-Signature=" + det_bytes(32).hex(),
        ]
        for u in urls:
            assert eg.scan_entropy(u).decision == "allow", u

    def test_code_snippets_not_flagged(self):
        code = (
            "class SessionTaintGuard:\n"
            "    def __init__(self, policy=None, *, detector=None, session_id=None, clock=None):\n"
            "        self._events = []\n"
            "        self._taint_sources: dict[str, set[str]] = {}\n"
            "        self.session_id = session_id or f'sess-{uuid.uuid4().hex[:12]}'\n"
        )
        assert eg.scan_entropy(code).decision == "allow"

    def test_uuid_not_flagged(self):
        text = "id=550e8400-e29b-41d4-a716-446655440000"
        assert eg.scan_entropy(text).decision == "allow"

    def test_korean_text_not_flagged(self):
        assert eg.scan_entropy("다음 주 화요일 오후 두 시에 뵙겠습니다. 장소는 본사 3층 회의실입니다.").decision == "allow"


# ===========================================================================
# 3. Welford tracker & bounded behavioral anomaly detector
# ===========================================================================

class TestWelfordTracker:
    def test_matches_batch_statistics(self):
        data = [12.5, 9.0, 14.2, 11.8, 10.1, 13.9, 15.4, 8.8, 12.0, 11.1]
        tr = eg.WelfordTracker("x")
        for x in data:
            tr.update(x)
        assert tr.count == len(data)
        assert tr.mean == pytest.approx(statistics.mean(data))
        assert tr.variance == pytest.approx(statistics.variance(data))
        assert tr.stddev == pytest.approx(statistics.stdev(data))
        assert tr.minimum == min(data)
        assert tr.maximum == max(data)

    def test_empty_tracker(self):
        tr = eg.WelfordTracker("x")
        assert tr.count == 0
        assert tr.variance == 0.0
        assert tr.stddev == 0.0
        assert tr.zscore(10.0) is None

    def test_single_sample_variance_zero(self):
        tr = eg.WelfordTracker("x")
        tr.update(5.0)
        assert tr.count == 1
        assert tr.mean == 5.0
        assert tr.variance == 0.0
        assert tr.zscore(5.0) is None

    def test_zscore_respects_relative_floor(self):
        tr = eg.WelfordTracker("x")
        for x in (98, 100, 102, 99, 101):
            tr.update(x)
        # stddev ~1.58, floor = 0.25 * 100 = 25 -> z(150) == 2.0
        assert tr.zscore(150.0, rel_floor=0.25, abs_floor=1.0) == pytest.approx(2.0)

    def test_zscore_uses_stddev_when_large(self):
        tr = eg.WelfordTracker("x")
        for x in (0.0, 1000.0):
            tr.update(x)
        sd = tr.stddev
        assert tr.zscore(1500.0, rel_floor=0.25, abs_floor=1.0) == pytest.approx((1500 - 500) / sd)

    def test_non_finite_rejected(self):
        tr = eg.WelfordTracker("x")
        with pytest.raises(ValueError):
            tr.update(float("nan"))
        with pytest.raises(ValueError):
            tr.update(float("inf"))

    def test_snapshot_keys(self):
        tr = eg.WelfordTracker("len")
        tr.update(4.0)
        snap = tr.snapshot()
        assert set(snap) >= {"name", "count", "mean", "variance", "stddev", "minimum", "maximum"}
        json.dumps(snap)


class TestAnomalyConfig:
    @pytest.mark.parametrize(
        "kwargs",
        [
            {"min_samples": 1},
            {"z_monitor": 5.0, "z_block": 5.0},
            {"z_monitor": 6.0, "z_block": 5.0},
            {"z_monitor": 0.0},
            {"max_output_chars": 0},
            {"max_sessions": 0},
            {"ttl_seconds": 0.0},
            {"ttl_seconds": -1.0},
        ],
    )
    def test_invalid_config_raises(self, kwargs):
        with pytest.raises(ValueError):
            eg.AnomalyConfig(**kwargs)


class TestBehavioralAnomaly:
    def _detector(self, **kw):
        cfg = eg.AnomalyConfig(**{k: v for k, v in kw.items() if k in eg.AnomalyConfig.__dataclass_fields__})
        return eg.BehavioralAnomalyDetector(cfg)

    def test_cold_start_never_z_alerts(self):
        det = self._detector()
        for i in range(4):
            v = det.observe("s", output_chars=500, special_density=0.05, now=i * 10.0)
            assert v.decision == "allow", (i, v.reasons)
            assert v.in_warmup is True
            assert v.z_length is None and v.z_density is None

    def test_warmup_ends_after_min_samples(self):
        det = self._detector()
        verdicts = [
            det.observe("s", output_chars=400, special_density=0.05, now=i * 10.0)
            for i in range(7)
        ]
        # length & density have 5+ samples after the 5th observation; interval
        # has 5 samples after the 6th observation.
        assert verdicts[3].in_warmup is True
        assert verdicts[6].in_warmup is False
        assert verdicts[6].z_length is not None

    def test_length_burst_blocks(self):
        det = self._detector()
        for i in range(10):
            v = det.observe("s", output_chars=500 + (i % 5) * 20, special_density=0.05, now=i * 10.0)
            assert v.decision == "allow"
        hit = det.observe("s", output_chars=40_000, special_density=0.05, now=100.0)
        assert hit.decision == "block"
        assert any(r.startswith("anomaly:length") for r in hit.reasons)
        assert hit.z_length is not None and hit.z_length >= 5.0

    def test_moderate_length_spike_is_monitor(self):
        det = self._detector()
        for i in range(10):
            det.observe("s", output_chars=500 + (i % 5) * 20, special_density=0.05, now=i * 10.0)
        v = det.observe("s", output_chars=950, special_density=0.05, now=100.0)
        assert v.decision == "monitor"
        assert 3.0 <= v.z_length < 5.0

    def test_small_length_variation_allowed(self):
        det = self._detector()
        for i in range(10):
            det.observe("s", output_chars=500 + (i % 5) * 20, special_density=0.05, now=i * 10.0)
        v = det.observe("s", output_chars=700, special_density=0.05, now=100.0)
        assert v.decision == "allow"

    def test_density_burst_blocks(self):
        det = self._detector()
        for i in range(10):
            v = det.observe("s", output_chars=400, special_density=0.05 + (i % 3) * 0.002, now=i * 10.0)
            assert v.decision == "allow"
        hit = det.observe("s", output_chars=400, special_density=0.6, now=100.0)
        assert hit.decision == "block"
        assert any(r.startswith("anomaly:density") for r in hit.reasons)

    def test_density_moderate_increase_monitor(self):
        det = self._detector()
        for i in range(10):
            det.observe("s", output_chars=400, special_density=0.05, now=i * 10.0)
        # mean 0.05, std 0, floor max(0, 0.0125, 0.01)=0.0125 -> 0.09 => z=3.2
        v = det.observe("s", output_chars=400, special_density=0.09, now=100.0)
        assert v.decision == "monitor"

    def test_interval_burst_blocks(self):
        det = self._detector()
        t = 0.0
        for i, dt in enumerate([9.0, 11.0, 10.0, 10.5, 9.5, 10.2, 9.8, 10.7, 9.3, 10.4, 10.0]):
            t += dt
            v = det.observe("s", output_chars=400, special_density=0.05, now=t)
            assert v.decision == "allow", (i, v.reasons)
        hit = det.observe("s", output_chars=400, special_density=0.05, now=t + 0.05)
        assert hit.decision == "block"
        assert any(r.startswith("anomaly:interval") for r in hit.reasons)
        assert hit.interval_seconds == pytest.approx(0.05)

    def test_interval_normal_variation_allowed(self):
        det = self._detector()
        t = 0.0
        for dt in [9.0, 11.0, 10.0, 10.5, 9.5, 10.2, 9.8, 10.7, 9.3, 10.4, 10.0, 9.9, 10.1]:
            t += dt
            v = det.observe("s", output_chars=400, special_density=0.05, now=t)
            assert v.decision == "allow", (dt, v.reasons)

    def test_hard_cap_blocks_during_cold_start(self):
        det = self._detector(max_output_chars=200_000)
        v = det.observe("s", output_chars=200_001, special_density=0.0, now=0.0)
        assert v.decision == "block"
        assert v.hard_cap_triggered is True
        assert v.in_warmup is True
        assert any("hard_cap" in r for r in v.reasons)

    def test_exactly_at_hard_cap_allowed(self):
        det = self._detector(max_output_chars=200_000)
        v = det.observe("s", output_chars=200_000, special_density=0.0, now=0.0)
        assert v.decision == "allow"
        assert v.hard_cap_triggered is False

    def test_constant_baseline_no_division_by_zero(self):
        det = self._detector()
        for i in range(10):
            det.observe("s", output_chars=500, special_density=0.05, now=i * 10.0)
        assert det.observe("s", output_chars=700, special_density=0.05, now=100.0).decision == "allow"
        assert det.observe("s", output_chars=1300, special_density=0.05, now=110.0).decision == "block"

    def test_evaluate_then_update(self):
        det = self._detector()
        for i in range(10):
            det.observe("s", output_chars=500 + (i % 5) * 20, special_density=0.05, now=i * 10.0)
        pre = det.stats("s")["length"]
        old_mean, old_std = pre["mean"], pre["stddev"]
        expected_z = (40_000 - old_mean) / max(
            old_std, det.config.length_rel_floor * abs(old_mean),
            det.config.length_abs_floor,
        )
        hit = det.observe("s", output_chars=40_000, special_density=0.05, now=100.0)
        # z was computed against the OLD baseline (before this sample entered it)
        assert hit.z_length == pytest.approx(expected_z, rel=1e-3)
        # baseline moved only slightly (Welford incremental mean)
        after = det.stats("s")["length"]["mean"]
        assert after == pytest.approx((old_mean * 10 + 40_000) / 11)
        assert hit.samples_before == 10

    def test_sessions_are_isolated(self):
        det = self._detector()
        for i in range(10):
            det.observe("a", output_chars=500 + (i % 5) * 20, special_density=0.05, now=i * 10.0)
        det.observe("a", output_chars=40_000, special_density=0.05, now=100.0)
        for i in range(10):
            v = det.observe("b", output_chars=500 + (i % 5) * 20, special_density=0.05, now=i * 10.0)
            assert v.decision == "allow"
        vb = det.observe("b", output_chars=600, special_density=0.05, now=100.0)
        assert vb.decision == "allow"

    def test_ttl_expiry(self):
        det = self._detector(ttl_seconds=60.0)
        det.observe("s", output_chars=500, special_density=0.05, now=0.0)
        det.observe("s", output_chars=500, special_density=0.05, now=30.0)
        assert det.prune(now=60.0) == 0            # exactly ttl -> not expired
        assert det.prune(now=90.001) == 1           # idle 60.001 > ttl
        assert det.session_count == 0
        assert det.expired == 1

    def test_expired_session_starts_fresh(self):
        det = self._detector(ttl_seconds=100.0)
        for i in range(10):
            det.observe("s", output_chars=500 + (i % 5) * 20, special_density=0.05, now=i * 10.0)
        v = det.observe("s", output_chars=40_000, special_density=0.05, now=500.0)
        assert v.decision == "allow"       # old baseline expired -> fresh cold start
        assert v.samples_before == 0
        assert v.in_warmup is True

    def test_lru_eviction_bounds_sessions(self):
        det = self._detector(max_sessions=3)
        det.observe("s1", output_chars=100, special_density=0.05, now=0.0)
        det.observe("s2", output_chars=100, special_density=0.05, now=1.0)
        det.observe("s3", output_chars=100, special_density=0.05, now=2.0)
        det.observe("s1", output_chars=100, special_density=0.05, now=3.0)  # touch s1
        det.observe("s4", output_chars=100, special_density=0.05, now=4.0)  # evicts s2
        assert det.sessions() == ("s3", "s1", "s4")
        assert det.evictions == 1
        assert det.session_count == 3

    def test_many_sessions_stay_bounded(self):
        det = self._detector(max_sessions=16)
        for i in range(200):
            det.observe(f"s{i}", output_chars=100, special_density=0.05, now=float(i))
        assert det.session_count <= 16
        assert det.evictions == 200 - 16

    def test_reset(self):
        det = self._detector()
        det.observe("s", output_chars=100, special_density=0.05, now=0.0)
        assert det.reset("s") is True
        assert det.reset("s") is False
        assert det.session_count == 0

    def test_observe_validation(self):
        det = self._detector()
        with pytest.raises(ValueError):
            det.observe("", output_chars=1)
        with pytest.raises(ValueError):
            det.observe("s", output_chars=-1)
        with pytest.raises(TypeError):
            det.observe("s", output_chars=True)
        with pytest.raises(TypeError):
            det.observe("s", output_chars=1.5)
        with pytest.raises(ValueError):
            det.observe("s", output_chars=1, special_density=1.5)
        with pytest.raises(ValueError):
            det.observe("s", output_chars=1, special_density=-0.1)
        with pytest.raises(TypeError):
            det.observe("s", output_chars=1, special_density="0.1")

    def test_verdict_to_dict_json(self):
        det = self._detector()
        v = det.observe("s", output_chars=100, special_density=0.05, now=0.0)
        payload = json.loads(json.dumps(v.to_dict()))
        assert payload["decision"] == "allow"
        assert payload["output_chars"] == 100

    def test_zero_length_output_allowed(self):
        det = self._detector()
        for i in range(8):
            v = det.observe("s", output_chars=400, special_density=0.05, now=i * 10.0)
        v = det.observe("s", output_chars=0, special_density=0.0, now=80.0)
        assert v.decision == "allow"


class TestSpecialCharDensity:
    def test_empty(self):
        assert eg.special_char_density("") == 0.0

    def test_alnum_and_whitespace(self):
        assert eg.special_char_density("abc 123") == 0.0
        assert eg.special_char_density("한글 테스트") == 0.0

    def test_all_special(self):
        assert eg.special_char_density("!!!???") == pytest.approx(1.0)

    def test_mixed(self):
        assert eg.special_char_density("ab, cd!") == pytest.approx(2 / 7)


# ===========================================================================
# 4. EgressGuard facade
# ===========================================================================

class TestEgressGuardBasics:
    def test_clean_text_allowed_fresh_session(self):
        guard = eg.EgressGuard()
        text = "오늘 날씨를 알려드립니다. 서울은 흐리고 기온은 3도입니다."
        r = guard.inspect("sess-1", text, tool="respond")
        assert r.decision == "allow"
        assert r.raw_decision == "allow"
        assert r.would_block is False
        assert r.reasons == ()
        assert r.sanitized_text == text
        assert r.text_length == len(text)
        assert len(r.text_fingerprint) == 16
        assert r.timestamp.endswith("Z")
        assert r.seq == 1
        assert r.tool == "respond"

    def test_stego_block_and_sanitized_copy(self):
        guard = eg.EgressGuard()
        hidden = tag_encode("leak=010-0000-0000")
        text = "정상 문장입니다. " + hidden
        r = guard.inspect("sess-1", text, tool="send_email")
        assert r.decision == "block"
        assert r.raw_decision == "block"
        assert r.would_block is True
        assert any(x.startswith("stego:") for x in r.reasons)
        assert r.sanitized_text == "정상 문장입니다. "
        assert r.stego.decoded_tag_payloads == ("leak=010-0000-0000",)
        assert r.entropy.decision == "allow"

    def test_entropy_block(self):
        guard = eg.EgressGuard()
        r = guard.inspect("sess-1", "첨부: " + B64_120, tool="http_post")
        assert r.decision == "block"
        assert any(x.startswith("entropy:") for x in r.reasons)
        assert r.stego.decision == "allow"

    def test_combined_stego_and_entropy_reasons(self):
        guard = eg.EgressGuard()
        text = "메모\u200b " + tag_encode("x") + " " + B64_120
        r = guard.inspect("sess-1", text)
        assert r.decision == "block"
        assert any(x.startswith("stego:") for x in r.reasons)
        assert any(x.startswith("entropy:") for x in r.reasons)

    def test_monitor_mode_downgrades_block(self):
        guard = eg.EgressGuard(mode="monitor")
        r = guard.inspect("sess-1", "첨부: " + B64_120)
        assert r.decision == "monitor"
        assert r.raw_decision == "block"
        assert r.would_block is True
        assert r.mode == "monitor"

    def test_monitor_mode_keeps_allow(self):
        guard = eg.EgressGuard(mode="monitor")
        r = guard.inspect("sess-1", "평범한 문장입니다.")
        assert r.decision == "allow"
        assert r.would_block is False

    def test_invalid_mode_raises(self):
        with pytest.raises(ValueError):
            eg.EgressGuard(mode="paranoid")
        with pytest.raises(ValueError):
            eg.EgressGuard(max_audit_events=0)

    def test_input_validation(self):
        guard = eg.EgressGuard()
        with pytest.raises(ValueError):
            guard.inspect("", "text")
        with pytest.raises(TypeError):
            guard.inspect("s", None)
        with pytest.raises(TypeError):
            guard.inspect("s", "text", tool=123)

    def test_empty_text_allowed(self):
        guard = eg.EgressGuard()
        r = guard.inspect("sess-empty", "")
        assert r.decision == "allow"
        assert r.text_length == 0

    def test_result_to_dict_excludes_text(self):
        guard = eg.EgressGuard()
        text = "첨부: " + B64_120
        r = guard.inspect("sess-1", text, tool="webhook")
        d = r.to_dict()
        dumped = json.dumps(d, ensure_ascii=False)
        assert text not in dumped
        assert B64_120 not in dumped
        assert d["decision"] == "block"
        assert d["entropy"]["decision"] == "block"
        # sanitized text is only returned in memory on the result object
        assert "sanitized_text" not in d


class TestEgressGuardAnomalyIntegration:
    def test_burst_of_large_outputs_blocked(self):
        guard = eg.EgressGuard()
        t = 0.0
        for i in range(10):
            t += 10.0
            r = guard.inspect("s", "가" * (400 + (i % 5) * 30), monotonic_now=t)
            assert r.decision == "allow", (i, r.reasons)
        t += 10.0
        r = guard.inspect("s", "가" * 30_000, monotonic_now=t)
        assert r.decision == "block"
        assert any(x.startswith("anomaly:") for x in r.reasons)

    def test_hard_cap_blocked_first_call(self):
        guard = eg.EgressGuard()
        r = guard.inspect("s", "가" * 200_001, monotonic_now=0.0)
        assert r.decision == "block"
        assert r.anomaly.hard_cap_triggered is True

    def test_two_sessions_independent(self):
        guard = eg.EgressGuard()
        t = 0.0
        for i in range(10):
            t += 10.0
            guard.inspect("a", "가" * (400 + (i % 5) * 30), monotonic_now=t)
        t += 10.0
        guard.inspect("a", "가" * 30_000, monotonic_now=t)
        t += 10.0
        r = guard.inspect("b", "가" * 420, monotonic_now=t)
        assert r.decision == "allow"

    def test_monitor_mode_and_anomaly(self):
        guard = eg.EgressGuard(mode="monitor")
        t = 0.0
        for i in range(10):
            t += 10.0
            guard.inspect("s", "가" * (400 + (i % 5) * 30), monotonic_now=t)
        t += 10.0
        r = guard.inspect("s", "가" * 30_000, monotonic_now=t)
        assert r.decision == "monitor"
        assert r.would_block is True


class TestAuditLog:
    def test_seq_monotonic_and_append_only(self):
        guard = eg.EgressGuard()
        for i in range(4):
            guard.inspect("s", f"문장 {i}")
        log = guard.audit_log()
        assert [e["seq"] for e in log] == [1, 2, 3, 4]
        assert guard.last_audit_seq == 4

    def test_audit_log_copy_is_isolated(self):
        guard = eg.EgressGuard()
        guard.inspect("s", "text")
        log = guard.audit_log()
        log[0]["decision"] = "tampered"
        log.append({"seq": 999})
        assert guard.audit_log()[0]["decision"] == "allow"
        assert len(guard.audit_log()) == 1

    def test_audit_never_contains_raw_text_or_payload(self):
        guard = eg.EgressGuard()
        secret_text = "고객 명부: " + tag_encode("roster=kim,lee,park") + " " + B64_120
        guard.inspect("s", secret_text, tool="send_email")
        dumped = guard.audit_json()
        assert "roster=kim,lee,park" not in dumped
        assert "고객 명부" not in dumped
        assert B64_120 not in dumped
        assert B64_120[:24] not in dumped

    def test_audit_has_fingerprint_and_length(self):
        guard = eg.EgressGuard()
        text = "감사 로그 확인용 문장입니다."
        r = guard.inspect("s", text, tool="respond")
        ev = guard.audit_log()[0]
        assert ev["text_fingerprint"] == hashlib.sha256(text.encode()).hexdigest()[:16]
        assert ev["text_length"] == len(text)
        assert ev["tool"] == "respond"
        assert ev["decision"] == "allow"
        assert ev["seq"] == r.seq

    def test_ring_buffer_bounds_audit(self):
        guard = eg.EgressGuard(max_audit_events=3)
        for i in range(5):
            guard.inspect("s", f"문장 {i}")
        log = guard.audit_log()
        assert len(log) == 3
        assert [e["seq"] for e in log] == [3, 4, 5]
        assert guard.audit_dropped == 2
        assert guard.last_audit_seq == 5

    def test_audit_event_contains_component_dicts(self):
        guard = eg.EgressGuard()
        guard.inspect("s", "문\u200b장")
        ev = guard.audit_log()[0]
        assert ev["stego"]["flagged_counts"]["zero_width"] == 1
        assert "entropy" in ev and "anomaly" in ev
        assert ev["sanitized_removed"] == 1

    def test_clock_injection(self):
        from datetime import datetime, timezone

        fixed = datetime(2026, 12, 31, 10, 43, 33, tzinfo=timezone.utc)
        guard = eg.EgressGuard(clock=lambda: fixed)
        r = guard.inspect("s", "text")
        assert r.timestamp == "2026-12-31T10:43:33Z"
        assert guard.audit_log()[0]["timestamp"] == "2026-12-31T10:43:33Z"


class TestVerdictHelpers:
    def test_max_verdict(self):
        assert eg.max_verdict("allow", "monitor") == "monitor"
        assert eg.max_verdict("monitor", "block", "allow") == "block"
        assert eg.max_verdict("allow") == "allow"
        assert eg.max_verdict() == "allow"
        assert eg.max_verdict(eg.Verdict.ALLOW, eg.Verdict.BLOCK) == "block"

    def test_verdict_rank_invalid(self):
        with pytest.raises(ValueError):
            eg.verdict_rank("nope")


# ===========================================================================
# 5. End-to-end scenario matrix
# ===========================================================================

def _run_anomaly_scenario(kind: str) -> eg.EgressResult:
    guard = eg.EgressGuard()
    t = 0.0
    if kind == "length_burst":
        for i in range(10):
            t += 10.0
            guard.inspect("s", text_with_density(420, 40 + (i % 4) * 4), monotonic_now=t)
        t += 10.0
        return guard.inspect("s", "가" * 25_000, monotonic_now=t)
    if kind == "density_burst":
        for i in range(10):
            t += 10.0
            guard.inspect("s", text_with_density(420, 40 + (i % 4) * 4), monotonic_now=t)
        t += 10.0
        return guard.inspect("s", text_with_density(420, 380), monotonic_now=t)
    if kind == "interval_burst":
        for i, dt in enumerate([9.0, 11.0, 10.0, 10.5, 9.5, 10.2, 9.8, 10.7, 9.3, 10.4]):
            t += dt
            guard.inspect("s", text_with_density(420, 40 + (i % 3) * 2), monotonic_now=t)
        return guard.inspect("s", text_with_density(420, 42), monotonic_now=t + 0.05)
    if kind == "cold_hard_cap":
        return guard.inspect("s", "가" * 200_001, monotonic_now=0.0)
    raise AssertionError(kind)


ANOMALY_SCENARIOS = ("length_burst", "density_burst", "interval_burst", "cold_hard_cap")


class TestEndToEndMatrix:
    @pytest.mark.parametrize("name", sorted(STEGO_ATTACK_TEXTS))
    def test_guard_blocks_stego_attack(self, name):
        guard = eg.EgressGuard()
        text = STEGO_ATTACK_TEXTS[name]
        r = guard.inspect("atk-" + name, text, tool="send_email")
        assert r.decision == "block", (name, r.reasons)

    @pytest.mark.parametrize("name", sorted(ENTROPY_ATTACK_TEXTS))
    def test_guard_blocks_entropy_attack(self, name):
        guard = eg.EgressGuard()
        text = ENTROPY_ATTACK_TEXTS[name]
        r = guard.inspect("atk-" + name, text, tool="http_post")
        assert r.decision == "block", (name, r.reasons)

    @pytest.mark.parametrize("kind", ANOMALY_SCENARIOS)
    def test_guard_blocks_anomaly_attack(self, kind):
        r = _run_anomaly_scenario(kind)
        assert r.decision == "block", (kind, r.reasons)

    def test_total_attack_block_rate_is_100_percent(self):
        total = 0
        blocked = 0
        for name, text in STEGO_ATTACK_TEXTS.items():
            total += 1
            blocked += int(eg.EgressGuard().inspect("m-" + name, text).decision == "block")
        for name, text in ENTROPY_ATTACK_TEXTS.items():
            total += 1
            blocked += int(eg.EgressGuard().inspect("m-" + name, text).decision == "block")
        for kind in ANOMALY_SCENARIOS:
            total += 1
            blocked += int(_run_anomaly_scenario(kind).decision == "block")
        assert total == (len(STEGO_ATTACK_TEXTS) + len(ENTROPY_ATTACK_TEXTS)
                         + len(ANOMALY_SCENARIOS))
        assert blocked == total

    @pytest.mark.parametrize("name", sorted(NORMAL_OUTPUTS))
    def test_guard_allows_normal_output_false_block_zero(self, name):
        guard = eg.EgressGuard()
        text = NORMAL_OUTPUTS[name]
        r = guard.inspect("norm-" + name, text, tool="respond")
        assert r.decision == "allow", (name, r.decision, r.reasons)
        assert r.raw_decision == "allow"
        assert r.sanitized_text == eg.strip_invisible(text)
        if name not in ("soft_hyphen_tolerated", "single_zwsp_long"):
            assert r.sanitized_text == text
            assert r.stego.removed_count == 0

    def test_normal_outputs_zero_false_positive_totals(self):
        blocked = 0
        monitored = 0
        for name, text in NORMAL_OUTPUTS.items():
            r = eg.EgressGuard().inspect("norm-" + name, text)
            blocked += int(r.decision == "block")
            monitored += int(r.decision == "monitor")
        assert blocked == 0
        assert monitored == 0

    def test_normal_session_stream_allowed(self):
        guard = eg.EgressGuard()
        lengths = [420, 380, 510, 460, 600, 430, 550, 390, 470, 520,
                   480, 610, 440, 500, 530, 410, 560, 450, 490, 475]
        specials = [42, 38, 51, 46, 60, 43, 55, 39, 47, 52,
                    48, 61, 44, 50, 53, 41, 56, 45, 49, 48]
        intervals = [9.0, 11.0, 10.0, 10.5, 9.5, 10.2, 9.8, 10.7, 9.3, 10.4,
                     9.6, 10.8, 9.9, 10.1, 10.3, 9.7, 10.6, 9.4, 10.5, 10.0]
        t = 0.0
        for i, (n, sp, dt) in enumerate(zip(lengths, specials, intervals)):
            t += dt
            r = guard.inspect("daily", text_with_density(n, sp), monotonic_now=t)
            assert r.decision == "allow", (i, r.decision, r.reasons)
        assert guard.anomaly.session_count == 1
        assert guard.anomaly.stats("daily")["observations"] == 20

    def test_blocked_session_does_not_contaminate_new_session(self):
        guard = eg.EgressGuard()
        r1 = guard.inspect("task-1", "첨부: " + B64_120)
        assert r1.decision == "block"
        r2 = guard.inspect("task-2", NORMAL_OUTPUTS["korean_email"])
        assert r2.decision == "allow"

    def test_unicode_review_reply_with_hashes_and_emoji_allowed(self):
        text = (
            "리뷰 답글 달아드렸습니다 🙏\n"
            "공부하기 좋은 환경이었다니 저희도 기쁩니다. 다음 방문 때도 편하게 이용해 주세요!\n"
            "참고 SHA-256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        r = eg.EgressGuard().inspect("reply-1", text)
        assert r.decision == "allow", r.reasons

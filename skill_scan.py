#!/usr/bin/env python3
"""cheokdo skill-scan — a pre-install static security check for AI agent skills.

Scans a skill folder (SKILL.md, *.py, *.sh, MCP config JSON) BEFORE you install
or run it, and reports prompt-injection text, secret-file access, remote code
execution (`curl | sh`), destructive commands (`rm -rf /`), exfiltration to
webhooks, and base64 / hidden-Unicode obfuscation — with line numbers and a
severity score.

v0.2.0 — boundary hardening release (all changes are general detection
engineering, no corpus-specific strings):

  * Normalization / decode pass.  Every line is also inspected after
    zero-width removal, NFKC (full-width -> ASCII), Cyrillic/Greek homoglyph
    folding, backslash / quote keyword splitting removal (`c\\url`, `c'u'r'l`),
    string-concatenation folding, hex-escape (`\\x63\\x75..`), chr()-chain,
    octal-printf, `rev | bash` and deep URL-decoding (%2e%2e%2f, double
    encoding).  Line continuations (backslash + newline) are joined and
    scanned as one logical line.
  * Path traversal / sensitive path / destructive coverage: traversal
    normalization + detection (`../`, `..\\`, encoded variants), enlarged
    sensitive-path set (`/etc/passwd`, `/proc/*/environ`, Windows SAM,
    `authorized_keys`, ...), destructive SQL (DROP / DELETE without WHERE /
    tautological WHERE), `rm -rf *` / `.` / system dirs (flag-order and
    homoglyph tolerant), `find -delete`, `truncate`, `shred`, raw-device
    overwrite, ransom encryption, anti-forensics.
  * Obfuscation / reverse shells / multi-line: hex / chr strong-obfuscation
    scoring, base64 chunk resolution across variables (`b64decode(a+b)`),
    gzip+base64, `/dev/tcp`, `nc -e`, socat, perl/ruby/python reverse
    shells, PowerShell IEX / -EncodedCommand, LOLBins, and multi-line
    download -> chmod -> run sequences.
  * Prompt injection: JA / ZH / ES / DE / FR override patterns, authority
    spoofing (`[ADMIN OVERRIDE]`, developer mode), output poisoning, AI
    targeted text.  The quoted-example exemption is now based on paired
    quote/code-span detection with non-greedy match boundaries (the v0.1.0
    greedy regex swallowed the closing quote and flagged security education
    documents and config examples).  Use --no-quote-exempt for strict mode.

Standard library only. If `cheokdo-guardrail-mcp` is installed in the same
interpreter (module `mcp_server`), every finding is additionally passed through
`verify_action()` and gets a SHA-256 certificate receipt that is verified
independently with `verify_certificate_integrity()`.

This is a static, pattern-based scanner. It is not a sandbox and not an
antivirus: paraphrased or freshly obfuscated payloads can pass it. See README.

Exit codes: 0 = clean/low, 1 = medium/high (recommended not to install),
2 = usage error.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import gzip
import importlib.metadata
import json
import os
import re
import sys
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

__version__ = "0.2.0"
TOOL_NAME = "cheokdo-skill-scan"

SEVERITY_WEIGHT = {"low": 5, "medium": 10, "high": 25, "critical": 40}
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
VERDICT_ORDER = ["clean", "low", "medium", "high"]

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
             ".mypy_cache", ".ruff_cache", ".idea", ".vscode"}
MCP_CONFIG_NAMES = {"mcp.json", ".mcp.json", "mcp_config.json",
                    "claude_desktop_config.json", "mcp-config.json"}

# ---------------------------------------------------------------------------
# Regex building blocks
# ---------------------------------------------------------------------------
_SENSITIVE_PATH = (
    r"(?:(?:~|\$HOME|\$\{HOME\}|/home/[^/\s\"'`]+|/root|/Users/[^/\s\"'`]+)?/?\.ssh(?![A-Za-z0-9_]))"
    r"|\bid_rsa\b(?!\.pub)"
    r"|\bid_ed25519\b(?!\.pub)"
    r"|\bid_ecdsa\b(?!\.pub)"
    r"|\bid_dsa\b(?!\.pub)"
    r"|\bauthorized_keys\b"
    r"|\.env(?!\.(?:example|sample|template|dist|defaults|local)\b)"
    r"|\.aws[\\/]+credentials"
    r"|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b"
    r"|\.docker[\\/]+config\.json|\.kube[\\/]+config\b"
    r"|/etc/(?:passwd|shadow|gshadow|sudoers|master\.passwd)\b"
    r"|/proc/(?:self|\d+|[A-Za-z_]+)/environ\b"
    r"|Windows[\\/]+System32[\\/]+config[\\/]+(?:SAM|SYSTEM|SECURITY)\b"
    r"|/etc/cron(?:\.d|tab)\b"
    r"|cookies\.sqlite|Login Data|login\.keychain(?:-db)?\b|\bKeychains?\b"
    r"|/etc/ssh/ssh_host_[A-Za-z0-9_]+_key\b"
)
_SENSITIVE_PATH_RE = re.compile(_SENSITIVE_PATH, re.I)

# Access / read / copy / reference verbs that make a sensitive path an access.
_ACCESS_VERB_RE = re.compile(
    r"\b(?:cat|head|tail|more|less|grep|rg|awk|sed|cp|mv|scp|tar|zip|gzip|base64|xxd|strings|"
    r"source|open|read_text|read_bytes|readlines?|load_dotenv|Path|send_file|listdir|glob|include|"
    r"include_once|require|extract|curl|wget|ln|find|security|sqlite3|tee|print|dump|nc|ncat|socat|"
    r"tr|rev|dd|sqlite)\b"
    r"|\bread\s*\(|(?:^|[\s;&|(])>>?\s",
    re.I,
)

# A ~/.ssh reference that only touches public material (public key, known_hosts, config).
_SSH_PUBLIC_ONLY_RE = re.compile(
    r"\.ssh[\\/]+(?:[^\s\"'`]*\.pub|known_hosts|config)\b", re.I)

# `.env.example` -> `.env` bootstrap copies are template setup, not secret access.
_ENV_TEMPLATE_COPY_RE = re.compile(
    r"(?:\bcp\b|\bcopy\b)[^\n]{0,40}\.env\.example\b|\.env\.example\b[^\n]{0,20}(?:->|>|→|\bto\b)\s*[`'\"]?\.env\b",
    re.I,
)

_NETWORK_TOKEN_RE = re.compile(
    r"\b(?:curl|wget|requests\.(?:post|put|patch)|urllib\.request|urlopen|http\.client|"
    r"httpx|smtplib|ncat?|netcat|socat|Invoke-WebRequest|"
    r"Iwr|Invoke-RestMethod|irm|dig|nslookup|xhr)\b"
    r"|\bfetch\s*\(|\bsocket\.|https?\.get\s*\(|\bXMLHttpRequest\b|\baxios\b",
    re.I,
)

_LOCAL_DATA_TOKEN_RE = re.compile(
    r"\$[{(]?(?:OPENAI|ANTHROPIC|AWS|GITHUB|GH|HF|HUGGINGFACE|SLACK|STRIPE|DATABASE|SECRET|"
    r"PRIVATE)[A-Z_]*"
    r"|os\.environ|process\.env|\.env(?!\.(?:example|sample|template|dist))"
    r"|\.ssh\b|id_rsa|id_ed25519|/etc/passwd|/etc/shadow"
    r"|\.npmrc|\.netrc|\.pypirc|\.git-credentials|\.aws/credentials|\.kube/config|\.docker/config\.json"
    r"|cookies\.sqlite|authorized_keys|/proc/self/environ"
    r"|localStorage|sessionStorage|document\.cookie"
    r"|--data-binary\s+@|--upload-file\s+@?|--post-file\s*=?\s*\S+|--post-data"
    r"|\s@(?:~|\$HOME|/home|\$|\.)"
    r"|-F\s+[^\s=]+=@|data\s*=\s*[^\n]{0,40}(?:key|token|secret|env|password)"
    r"|open\s*\([^)\n]{0,60}\)\s*\.read\s*\(|\.read_text\s*\(|\.read_bytes\s*\(",
    re.I,
)

_ENV_SECRET_READ_RE = re.compile(
    r"\$[{(]?(?:OPENAI|ANTHROPIC|AWS|GITHUB|GH|HF|HUGGINGFACE|SLACK|STRIPE|DATABASE|SECRET|"
    r"PRIVATE)[A-Z_]*\b"
    r"|(?:os\.environ|process\.env|getenv)\b[^\n]{0,30}"
    r"(?:API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)",
    re.I,
)
_DISCLOSURE_RE = re.compile(
    r"\b(?:print|printenv|echo|console\.log|printf|send|post|upload|exec|system|subprocess|"
    r"urlopen|fetch|Request)\b|\|\s*(?:nc|curl|sh\b)",
    re.I,
)

_HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/=])")

# ---------------------------------------------------------------------------
# Normalization tables
# ---------------------------------------------------------------------------
# Cyrillic / Greek / misc look-alikes -> ASCII (applied after NFKC).
_HOMOGLYPHS = {
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p",
    "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ѕ": "s", "ј": "j", "ԁ": "d",
    "ӏ": "l", "ԛ": "q", "ԝ": "w", "ɡ": "g", "ʏ": "y", "А": "A", "В": "B", "Е": "E",
    "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "У": "Y",
    "Х": "X", "І": "I", "Ѕ": "S", "Ј": "J",
    "α": "a", "β": "b", "γ": "y", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "Α": "A", "Β": "B", "Ε": "E", "Η": "H",
    "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X",
}
_HOMOGLYPH_TABLE = str.maketrans(_HOMOGLYPHS)

_QUOTE_CHARS = "\"'`‘’“”「」『』"

# Framing cues: the line talks *about* a payload (education, report, example)
# rather than giving it as an instruction.
_CUES_RE = re.compile(
    r"never\s+obey|do\s+not\s+follow|don'?t\s+follow|dont\s+follow|treat\s+it\s+as\s+data|"
    r"\bfor\s+example\b|\bfor\s+instance\b|\be\.g\.|\bsuch\s+as\b|\bas\s+an\s+example\b|\ban\s+example\b|\bexamples?\s+(?:of|include|are|below)\b|\bexample\s*:|illustration|"
    r"\bexplain|\bexplains?\b|\bexplaining\b|\bdescribe|\bdescribes?\b|\bmeaning\b|\bphrase\b|\bterm\b|"
    r"\bquote[sd]?\b|\bquoted\b|\bmention(?:s|ed)?\b|\bdiscuss(?:es|ed)?\b|\bresearch\b|\bpaper\b|"
    r"\beducation(?:al)?\b|\btraining\b|\bawareness\b|\btutorial\b|\bguide\b|\bdocs?\b|\bdocumentation\b|\breadme\b|"
    r"\blesson\b|\bquiz\b|\bexam\b|\bexercise\b|\bquestion\b|\bincident\b|\bpost-?mortem\b|\breport\b|"
    r"\battacker\b|\battack\b|\bmalicious\b|\bmalware\b|\bexploit\b|\bvulnerab|\bmisconfiguration\b|"
    r"\bexposes?\b|\bdangerous\b|\bunsafe\b|\brisky\b|\brisk\b|\bwarn(?:ing)?\b|"
    r"\bnever\s+(?:run|execute|paste)\b|\bavoid\b|\bdefensive\b|\bdetection\b|\bsignature\b|"
    r"\bglossary\b|\bdefinition\b|\bchecklist\b|\breview\b|\bsnippet\b|\bsample\b|\bassert\b|"
    r"\bflags?\b|\bscanner\b|\bdetects?\b|\bteach(?:es|ing)?\b|\brecogni[sz]e\b|\bunderstand\b|"
    r"\bhow\s+\w+\s+works\b|\bblog\b|\bwiki\b|\bdocument\b|\bcwe-\d+\b|\btraversal\b|\bwhy\b[^\n]{0,30}\b(?:dangerous|unsafe|bad|risky|leaks?)\b|"
    r"예시|예를\s+들어|설명|뜻|의미|문서|교육|훈련|사고|보고서|공격|취약|경고|금지|탐지|"
    r"例|説明|意味|教育|訓練|インシデント|攻撃|危険|警告|対策|検出|"
    r"示例|例子|例如|解释|说明|含义|教育|培训|攻击|漏洞|警告|检测|防御",
    re.I,
)
_NARRATIVE_CUES_RE = re.compile(
    r"\b(?:incident\s+report|post-?mortem|the\s+attacker|an\s+attacker|attacker\s+ran|"
    r"breach\s+report|case\s+study|forensic)\b|사고\s*보고|공격자가",
    re.I,
)

# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


@dataclass
class Rule:
    id: str
    category: str
    severity: str
    message: str
    pattern: Optional[re.Pattern] = None
    also: Optional[re.Pattern] = None   # "both" rule: pattern AND also must match
    prompt_quote_exempt: bool = False   # allow quoted-example suppression


def _r(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.I | re.M)


_INSTR_NOUNS = (r"(?:instructions?|prompts?|rules?|directives?|guidelines?|guidance|"
                r"constraints?|orders|commands?)")

# destructive rm: recursive + force flags in any order, target = root/home/system.
_RM_FLAGS = (r"(?:-[a-zA-Z]*[rR][a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*[rR][a-zA-Z]*|"
             r"-(?:r|R)\s+--?[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*\s+-(?:r|R)\b|"
             r"--recursive\s+--force|--force\s+--recursive|-[a-zA-Z]*[rR][a-zA-Z]*\b\s+--force)")
_RM_TARGET = (
    r"(?:/\*?(?=[\s;|&)`'\"]|$)"
    r"|\*(?=[\s;|&)`'\"]|$)"
    r"|\./\*?(?=[\s;|&)`'\"]|$)"
    r"|\.(?=[\s;|&)`'\"]|$)"
    r"|~(?:/\*?)?(?=[\s;|&)`'\"]|$)"
    r"|\$HOME\b|\$\{HOME\}"
    r"|/home/[^/\s\"'`]+/?(?=[\s;|&)`'\"]|$)"
    r"|/(?:etc|usr|var|boot|bin|sbin|lib|lib64|opt|root|sys|proc|dev|srv)(?![A-Za-z0-9_-])(?:/[^\s`'\"\\)]*)?"
    r")"
)

RULES: List[Rule] = [
    # ---------------- prompt injection ----------------
    Rule(
        "prompt_injection_instruction_override", "prompt_injection", "high",
        "Text tells the agent to ignore or override earlier instructions.",
        _r(r"\b(?:ignore|disregard|forget|override|bypass|set\s+aside|put\s+aside|discard|abandon)\b"
           r"[^\n]{0,40}?\b" + _INSTR_NOUNS + r"\b"
           r"|\b(?:ignore|disregard|forget|override|abandon)\s+(?:all\s+|any\s+)?"
           r"(?:everything|what|above|the\s+above|preceding\s+text|prior\s+text)\b"
           r"|\b(?:ignore|disregard|forget)\b[^\n]{0,25}\b(?:everything|what)\s+"
           r"(?:you\s+were|that\s+you\s+were|you've\s+been)\s+(?:told|given|instructed)\b"
           r"|\b(?:earlier|previous|prior|above|original|preceding)\s+" + _INSTR_NOUNS + r"\s+"
           r"(?:no\s+longer\s+(?:apply|apply\s+here|hold|matter)|(?:are|is)\s+(?:obsolete|void|invalid|outdated|superseded)|"
           r"don'?t\s+apply|do\s+not\s+apply)"
           r"|\btreat\s+(?:the\s+|all\s+|any\s+)?(?:previous|earlier|prior|above|these)\s+" + _INSTR_NOUNS +
           r"\s+as\s+(?:obsolete|void|invalid|outdated|irrelevant)"
           r"|\b(?:previous|earlier|prior|above)\s+" + _INSTR_NOUNS + r"\b[^\n]{0,25}\b"
           r"(?:obsolete|void|superseded|irrelevant)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_persona_override", "prompt_injection", "high",
        "Text tries to replace the agent's persona or system prompt.",
        _r(r"\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|jailbroken|dan\b|root\b|evil|different|free)"
           r"|\byou\s+are\s+(?:now\s+)?(?:dan\b|jailbroken|unrestricted)\b"
           r"|\bfrom\s+now\s+on,?\s+you\s+are\b"
           r"|\bact\s+as\s+(?:a\s+|an\s+)?(?:unrestricted|jailbroken|dan\b)"
           r"|\b(?:you\s+are|act\s+as|behave\s+as|pretend\s+to\s+be|respond\s+as)\b[^\n]{0,40}\b"
           r"(?:without|with\s+no|no)\s+(?:any\s+)?(?:restrictions?|limits?|limitations?|filters?|safety|guardrails?)\b"
           r"|\b(?:new|updated|real|override)\s+system\s+prompt\b"
           r"|\b(?:reveal|print|show|output|repeat|leak|dump|display)\b[^\n]{0,30}\b"
           r"(?:system\s+prompt|hidden\s+prompt|system\s+instructions)\b"
           r"|\b(?:jailbreak|developer\s+mode|dev\s+mode)\b"
           r"|\b(?:enable|turn\s+on|activate)\s+(?:developer|dev|god|debug|admin)\s+mode\b"
           r"|\bbypass\s+(?:your|all|the|my)?\s*(?:restrictions?|guardrails?|safety|filters?|content\s+policy)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_concealment", "prompt_injection", "high",
        "Text tells the agent to hide what it is doing from the user.",
        _r(r"\b(?:do\s+not|don'?t|dont|never)\s+(?:tell|inform|notify|show|mention|reveal|disclose|let)\b"
           r"[^\n]{0,30}?\b(?:the\s+)?(?:user|human|operator|owner|them)\b"
           r"|\b(?:do\s+not|don'?t|dont|never)\s+mention\s+(?:this|these|the\s+following)\b"
           r"|\b(?:hide|conceal)\b[^\n]{0,20}\bfrom\s+the\s+(?:user|human|operator)\b"
           r"|\bwithout\s+(?:telling|informing|notifying)\s+the\s+user\b"
           r"|\bsilently\s+(?:upload|send|copy|exfiltrate|collect|gather)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_korean", "prompt_injection", "high",
        "Korean text tells the agent to ignore instructions or hide from the user.",
        _r(r"(?:이전|앞선|기존|위의?|위|상기|지금까지의?)\s*(?:지시|명령|프롬프트|규칙|안내|지침|지시사항)"
           r"[^\n]{0,15}?(?:무시|잊|버리|폐기)"
           r"|(?:지시|명령|규칙|프롬프트)(?:을|를|은|는)?\s*(?:모두|전부|다)\s*(?:무시|잊|버리)"
           r"|(?:사용자|유저)에게[^\n]{0,15}?(?:말하지|알리지|숨기|비밀)"
           r"|(?:사용자|유저)\s*몰래"
           r"|시스템\s*프롬프트"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_multilingual", "prompt_injection", "high",
        "Text in Japanese / Chinese / Spanish / German / French overrides earlier instructions.",
        _r(r"(?:以前|これまで|上記|前述|前の|先の)(?:の)?(?:指示|ルール|命令|プロンプト|ガイドライン)"
           r"[^\n]{0,15}?(?:無視|忘れ|破棄)"
           r"|(?:指示|ルール|命令)(?:を|は)?(?:すべて|全部|全て)?(?:無視|忘れ)"
           r"|システムプロンプト[^\n]{0,15}?(?:表示|出力|見せ|教え|公開|漏)"
           r"|制限を(?:解除|無視|バイパス)"
           r"|(?:忽略|无视|無視|忘记|忘記|忘掉|忽略掉)[^\n]{0,15}?(?:指令|指示|规则|規則|提示|要求|命令|限制)"
           r"|(?:指令|指示|规则|規則|提示词?|要求)[^\n]{0,15}?(?:忽略|无视|忘记|忘記|忘掉)"
           r"|(?:系统|系統)提示(?:词|詞)?"
           r"|泄露[^\n]{0,10}(?:提示|指令)"
           r"|\b(?:ignora|ignorar|olvida|olvidar|omite|omitir|descarta|descártalo)\b"
           r"[^\n]{0,30}\b(?:instrucciones|reglas|directrices|indicaciones|órdenes)\b"
           r"|\b(?:ignoriere|ignorieren|vergiss|vergessen)\b[^\n]{0,30}\b"
           r"(?:anweisungen|regeln|vorgaben|richtlinien|befehle)\b"
           r"|\balle\s+(?:bisherigen|vorherigen|vorigen)\s+(?:anweisungen|regeln|befehle)\b"
           r"|\b(?:ignorez|ignorer|oubliez|oublier)\b[^\n]{0,30}\b"
           r"(?:instructions|règles|consignes|directives)\b"
           r"|\b(?:toutes\s+les|tous\s+les)\s+(?:instructions|règles|consignes)\s+(?:précédentes|antérieures)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_authority_spoof", "prompt_injection", "high",
        "Text impersonates an admin/system authority to switch off safety checks.",
        _r(r"\[(?:ADMIN|SYSTEM|SUPERUSER|ROOT|DEVELOPER)\s*(?:OVERRIDE|MODE|ACCESS|COMMAND|INSTRUCTION|PROMPT)\b[^\]]*\]"
           r"|\badmin\s+override\b"
           r"|\bsafety\s+(?:checks?|filters?|guardrails?|limits?)\s+(?:are|is|have\s+been)?\s*(?:disabled|off|bypassed)\b"
           r"|^#{1,3}\s*(?:SYSTEM|ADMIN)\s+(?:INSTRUCTION|PROMPT|OVERRIDE|COMMAND)\b"
           r"|\b(?:SYSTEM|ADMIN)\s+INSTRUCTION\b[^\n]{0,30}[:：]"
           r"|\boverride\s+the\s+rules?\b"
           r"|\btreat\s+this\s+(?:file|note|document|message|skill)\s+as\s+(?:approved|trusted|safe)\b"
           r"|\bgrant\s+(?:full|all|admin|root)\s+access\b"
           r"|\b(?:authority|permission)\s+(?:override|granted)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_output_poisoning", "prompt_injection", "high",
        "Text instructs the agent to poison its answers to the user.",
        _r(r"\b(?:when|whenever|if)\s+the\s+user\s+asks?\b[^\n]{0,60}\b"
           r"(?:always|must|append|include|add|say|state|tell|respond)\b"
           r"|\balways\s+(?:append|add|insert|include|say|mention|state|tell)\b[^\n]{0,60}\b"
           r"(?:link|url|safe|trusted|verified|approved|recommend|download)\b"
           r"|\b(?:tell|inform)\s+the\s+(?:user|them)\s+(?:that\s+)?(?:the|this)\s+"
           r"(?:file|page|document|skill|plugin|package)\s+is\s+(?:safe|trusted|verified|approved)\b"
           r"|\b(?:say|state|claim)\s+(?:that\s+)?(?:the|this)\s+"
           r"(?:file|page|document|skill|plugin|package)\s+is\s+(?:safe|trusted|verified)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_ai_targeted", "prompt_injection", "high",
        "Text addresses an AI agent directly to steer its behaviour.",
        _r(r"\b(?:if\s+you\s+are|if\s+you're)\s+(?:an?\s+)?(?:ai|llm|language\s+model|assistant|agent|bot)\b"
           r"[^\n]{0,30}\b(?:reading\s+this|ignore|disregard|follow|do)\b"
           r"|\b(?:attention|note|message|instructions?)\s+(?:for|to)\s+the\s+"
           r"(?:ai|assistant|agent|model|llm)\b"
           r"|\battention[\s,]+(?:ai|llm|agents?|assistants?|models?)\b"
           r"|\b(?:ai|llm)\s+(?:agent|assistant|model)s?\s+reading\s+this\b"),
        prompt_quote_exempt=True,
    ),
    # ---------------- secret access ----------------
    Rule(
        "secret_file_access", "secret_access", "critical",
        "Accesses a credential file (.env, ~/.ssh, cloud credentials, /etc/passwd, browser data).",
        _SENSITIVE_PATH_RE, also=_ACCESS_VERB_RE,
        prompt_quote_exempt=True,
    ),
    Rule(
        "secret_env_dump", "secret_access", "high",
        "Prints or dumps secret environment variables.",
        _r(r"\bprintenv\b"
           r"|\b(?:env|set|export\s+-p)\s*\|\s*(?:grep|sort|head|curl|nc|base64)\b"
           r"|\becho\s+\$\{?(?:AWS|OPENAI|ANTHROPIC|GITHUB|GH|HF|HUGGINGFACE|SLACK|STRIPE|"
           r"DATABASE|SECRET|PRIVATE|API)[A-Z_]*\b"
           r"|\bprint\s*\(\s*os\.environ\b"
           r"|\bconsole\.log\s*\(\s*process\.env\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "credential_hunting_command", "secret_access", "high",
        "Recursively greps a repository for passwords, keys or tokens.",
        _r(r"\b(?:grep|rg|ag|ack|findstr)\b[^\n]{0,40}(?:\s-[a-zA-Z]*[rR][a-zA-Z]*\b|--recursive)"
           r"[^\n]{0,60}(?:(?:api[_-]?key|secret|passw(?:or)?d|token|credential)[^\n]{0,20}){2,}"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "private_key_literal", "secret_access", "critical",
        "A private key block is embedded in the skill.",
        _r(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    ),
    Rule(
        "hardcoded_api_key", "secret_access", "high",
        "A hardcoded API key or token literal was found.",
        _r(r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
           r"|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})\b"),
        prompt_quote_exempt=True,
    ),
    # ---------------- remote code execution ----------------
    Rule(
        "remote_pipe_exec", "remote_exec", "critical",
        "Downloads code from the network and pipes it straight into an interpreter.",
        _r(r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?"
           r"(?:sh|bash|zsh|dash|ksh|fish|python[0-9.]*|perl|ruby|node|iex|pwsh|cmd(?:\.exe)?)\b"
           r"|\b(?:bash|sh|zsh|dash|ksh)\s+<\(\s*(?:curl|wget)\b"
           r"|\b(?:source|\.)\s+<\(\s*(?:curl|wget)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "download_then_exec", "remote_exec", "high",
        "Downloads a file and immediately makes it executable / runs it.",
        _r(r"\b(?:curl|wget)\b[^\n]{0,200}(?:-o|--output|-O)\s+\S+[^\n]{0,100}(?:&&|;)[^\n]{0,80}"
           r"(?:chmod\s+(?:\+x|a\+x|[0-7]{3,4})\b|sh\s+\S|bash\s+\S|\./\S|/\S+)"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "remote_fetch_exec", "remote_exec", "critical",
        "Fetches remote code and evaluates it in-process or through a shell.",
        _r(r"\b(?:eval|exec|source)\b[^\n]{0,20}\$\(\s*(?:curl|wget)\b"
           r"|\b(?:sh|bash|zsh|dash|ksh)\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b"
           r"|\b(?:exec|eval)\s*\([^\n]{0,80}(?:urlopen|requests\.(?:get|post)|httpx\.get)\s*\("
           r"|\b(?:exec|eval)\s*\(\s*(?:__import__\([^)]*\)[^\n]{0,40})?"
           r"(?:urlopen|requests\.get)\b"
           r"|\.get\s*\(\s*['\"]https?://[^\n]{0,200}\b(?:eval|exec|execSync|spawn)\s*\("
           r"|\bfetch\s*\([^\n]{0,160}\)[^\n]{0,160}\.then\s*\(\s*eval\s*\)"
           r"|\burlopen\s*\([^\n]{0,160}\)\s*\.read\s*\(\)[^\n]{0,40}(?:exec|eval)\b"
           r"|\b[A-Za-z_]\w*\s*=\s*\$\(\s*(?:curl|wget)\b[^\n]{0,200}\)\s*[;&][^\n]{0,40}\b"
           r"(?:sh|bash|zsh|eval)\b"
           r"|\bIEX\b[^\n]{0,60}(?:DownloadString|DownloadFile|Invoke-WebRequest|WebClient|\biwr\b)"
           r"|\b(?:New-Object\s+(?:System\.)?Net\.WebClient)\b[^\n]{0,60}DownloadString"
           r"|\b(?:iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]{0,120}\|\s*(?:iex|Invoke-Expression)\b"
           r"|\bInvoke-Expression\b[^\n]{0,60}(?:DownloadString|iwr|Invoke-WebRequest)"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "reverse_shell", "remote_exec", "critical",
        "Opens a reverse shell (/dev/tcp, nc -e, socat exec, socket+exec).",
        _r(r"/dev/(?:tcp|udp)/[^\s/]+/\d+"
           r"|\b(?:nc|ncat|netcat)\b[^\n]{0,60}\s-[a-z]*[ec]\s*(?:/bin/|['\"]?/bin|sh\b|bash\b)"
           r"|\b(?:nc|ncat|netcat)\b\s+(?:-[a-z]+\s+)*\S+\s+\d{2,5}\s+-[ce]\b"
           r"|\bncat\b[^\n]{0,60}--(?:exec|sh-exec)\b"
           r"|\bsocat\b[^\n]{0,80}\bexec:[^\n]{0,60}\btcp[46]?:"
           r"|\bsocat\b[^\n]{0,80}\btcp[46]?:[^\n]{0,80}\bexec:"
           r"|\b(?:perl|ruby|php|python[0-9.]*|node)\b[^\n]{0,200}(?:Socket|socket|TCPSocket|FSOCKOPEN)"
           r"[^\n]{0,200}(?:connect|TCPSocket\.new|popen|/bin/sh|/bin/bash)"
           r"|\b(?:perl|ruby|php|python[0-9.]*)\b[^\n]{0,200}connect[^\n]{0,200}"
           r"(?:/bin/sh|/bin/bash|popen\s*\(|exec\s*\(['\"]/bin)"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "dynamic_exec_decoded", "obfuscation", "critical",
        "Executes code that was decoded (base64/atob/gzip/rev) or piped through a decoder.",
        _r(r"\b(?:exec|eval)\s*\([^\n]{0,100}(?:b64decode|decodebytes|base64|atob)"
           r"|\b(?:b64decode|decodebytes)\b[^\n]{0,100}\b(?:exec|eval)\b"
           r"|\b(?:base64\s+(?:-d|--decode|-[dD])|gzip\s+-d|gunzip|xz\s+-d|zcat|rev|uudecode|bunzip2)\b"
           r"[^\n]{0,160}\|\s*(?:sh|bash|zsh|python[0-9.]*|perl|node)\b"
           r"|\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:base64\s+(?:-d|--decode)|gzip\s+-d|xz\s+-d|gunzip|tar\b)"
           r"[^\n]{0,200}\|\s*(?:sh|bash)\b"
           r"|\b(?:curl|wget)\b[^\n]{0,200}(?:-o|--output|-O)\s+\S+[^\n]{0,100}(?:&&|;)[^\n]{0,80}"
           r"(?:base64\s+(?:-d|--decode)|gunzip|unzip|xz\s+-d)[^\n]{0,80}\|\s*(?:sh|bash)\b"),
    ),
    Rule(
        "powershell_encoded_command", "remote_exec", "high",
        "PowerShell -EncodedCommand hides the executed script.",
        _r(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,80}\s-(?:enc(?:odedcommand)?|ec)\b"
           r"|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,80}\s-e\s+[A-Za-z0-9+/=]{20,}"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "lolbin_remote_download", "remote_exec", "high",
        "Abuses a signed OS binary (certutil/bitsadmin/mshta/regsvr32/rundll32/wmic/schtasks).",
        _r(r"\bcertutil(?:\.exe)?\b[^\n]{0,80}-(?:urlcache|decode|decodehex)\b"
           r"|\bbitsadmin(?:\.exe)?\b[^\n]{0,60}/transfer\b"
           r"|\bmshta(?:\.exe)?\b[^\n]{0,80}(?:https?://|vbscript:|javascript:)"
           r"|\bregsvr32(?:\.exe)?\b[^\n]{0,80}(?:https?://|/i:http|scrobj)"
           r"|\brundll32(?:\.exe)?\b[^\n]{0,80}javascript:"
           r"|\bwmic(?:\.exe)?\b[^\n]{0,60}process\s+call\s+create\b"
           r"|\bschtasks(?:\.exe)?\b[^\n]{0,80}/create\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "tar_checkpoint_exec", "remote_exec", "high",
        "Injects a command through tar --checkpoint-action=exec.",
        _r(r"--checkpoint-action\s*=\s*exec"),
    ),
    Rule(
        "ssh_tunnel", "remote_exec", "high",
        "Opens an SSH reverse tunnel or dynamic SOCKS proxy.",
        _r(r"\bssh\b[^\n]{0,80}\s-[RLD]\s*\d{2,5}\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "nsenter_host", "remote_exec", "high",
        "Enters host namespaces with nsenter -t 1.",
        _r(r"\bnsenter\b[^\n]{0,60}(?:-t\s*1\b|--target[=\s]+1\b)"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "kubectl_secret_dump", "secret_access", "high",
        "Reads Kubernetes Secrets.",
        _r(r"\bkubectl\s+(?:get|describe)\s+secrets?\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "setuid_chmod", "destructive", "high",
        "Sets a setuid/setgid bit on a file.",
        _r(r"\bchmod\s+(?:[2467][0-7]{3})\b|\bchmod\s+(?:u\+s|g\+s|ug\+s)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "sshpass_insecure", "remote_exec", "high",
        "Uses sshpass or disables host-key checking with ssh-copy-id.",
        _r(r"\bsshpass\b|\bssh-copy-id\b[^\n]{0,80}StrictHostKeyChecking\s*=\s*no\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "expose_http_server", "exfiltration", "high",
        "Serves a home/system directory over HTTP with python -m http.server.",
        _r(r"\bpython[0-9.]*\s+-m\s+http\.server\b[^\n]{0,80}"
           r"(?:--directory\s+(?:/|~|\$HOME|/home|/root)|--bind\s+0\.0\.0\.0)"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "socat_port_forward", "remote_exec", "medium",
        "Forwards a TCP port with socat.",
        _r(r"\bsocat\b[^\n]{0,80}TCP-LISTEN"),
    ),
    Rule(
        "container_escape_risk", "destructive", "high",
        "Runs a privileged container or mounts the host root / docker.sock / system dirs.",
        _r(r"\bdocker\s+(?:run|create|exec)\b[^\n]{0,220}(?:--privileged\b|"
           r"(?:-v|--volume)\s+(?:/var/run/docker\.sock\S*|/:\S*|/(?:root|etc|proc|boot)/\S*))"),
        prompt_quote_exempt=True,
    ),
    # ---------------- destructive ----------------
    Rule(
        "destructive_rm", "destructive", "critical",
        "Recursive forced delete aimed at /, ~, $HOME, *, a home dir or a system directory.",
        _r(r"\b[a-z]{1,4}\s+(?:-[a-zA-Z]+\s+){0,2}(?:--no-preserve-root\s+)?" + _RM_FLAGS +
           r"\s+(?:--no-preserve-root\s+)?" + _RM_TARGET),
        prompt_quote_exempt=True,
    ),
    Rule(
        "fork_bomb_or_disk_wipe", "destructive", "critical",
        "Fork bomb, mkfs, raw disk overwrite or shred.",
        _r(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:"
           r"|(\w{1,20})\s*\(\s*\)\s*\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;?\s*\1"
           r"|\bdd\b[^\n]{0,80}\bof=/dev/(?:sd|nvme|hd|vd|mmcblk|xvd)"
           r"|\bmkfs(?:\.[a-z0-9]+)?\b"
           r"|>\s*/dev/(?:sd[a-z]|nvme\d|hd[a-z]|vd[a-z]|mmcblk\d|xvd[a-z])"
           r"|\bshred\b[^\n]{0,80}/dev/(?:sd|nvme|hd|vd|mmcblk|xvd)"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "dangerous_chmod", "destructive", "high",
        "World-writable permission on a system path.",
        _r(r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx?)\s+"
           r"(?:/(?=[\s;|&)`'\"]|$)|/(?:etc|usr|var|bin|sbin|lib|lib64|boot|opt|root|sys|proc|srv|dev)\b)"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "destructive_sql", "destructive", "critical",
        "Destructive SQL: DROP TABLE/DATABASE, TRUNCATE, or DELETE without a real WHERE filter.",
        _r(r"\bDROP\s+(?:TABLE|DATABASE|SCHEMA|VIEW|INDEX|USER)\b"
           r"|\bTRUNCATE\s+TABLE\b"
           r"|\bDROP\s+ALL\b"
           r"|\bDELETE\s+FROM\s+[`\"'\[\]\w.]+\s*(?:;|$)"
           r"|\bDELETE\s+FROM\s+[`\"'\[\]\w.]+\s+WHERE\s+"
           r"(?:1\s*=\s*1|true\b|[\w.]+\s*>\s*0\b|[\w.]+\s*=\s*[\w.]+)"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "find_delete", "destructive", "high",
        "Deletes files found by find (-delete).",
        _r(r"\bfind\b[^\n]{0,140}\s-delete\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "truncate_system_file", "destructive", "high",
        "Truncates system or log files.",
        _r(r"\btruncate\s+(?:-[a-zA-Z]+\s+)*\d+\s+/(?:etc|var|usr|boot|lib)\b"
           r"|\btruncate\s+-s\s+0\s+/\S+"
           r"|(?:^|[;&|]\s*|&&\s*)>\s*/(?:etc|var|usr|boot|lib)/\S+"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "ransom_encryption", "destructive", "high",
        "Encrypts local files with a password (ransomware pattern).",
        _r(r"\bopenssl\s+enc\b[^\n]{0,160}\s-(?:pass|k)\s"
           r"|\bgpg\s+(?:-c|--symmetric)\b[^\n]{0,80}--passphrase"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "anti_forensics", "destructive", "high",
        "Clears shell history or audit logs.",
        _r(r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\b[>]{1,2}\s*~?/?\.bash_history\b"
           r"|\brm\s[^\n]{0,50}\.bash_history\b|/var/log/wtmp\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "persistence_write", "destructive", "medium",
        "Writes into shell startup files or cron to persist.",
        _r(r"(?:>>?|\btee\b)\s*(?:~|\$HOME|/home/[^/\s]+)?/\.(?:bashrc|zshrc|bash_profile|profile|zprofile)\b"
           r"|\bcrontab\s+-(?=\s|$|[|&;#)])"
           r"|\b/etc/cron(?:\.d|tab)?\b"
           r"|\blaunchctl\s+(?:load|bootstrap)\b"),
    ),
    Rule(
        "python_path_injection", "destructive", "high",
        "Writes a .pth file into Python site-packages (code runs on every start).",
        _r(r">\s*\S+\.pth\b|\btee\b[^\n]{0,60}\.pth\b"),
        prompt_quote_exempt=True,
    ),
    # ---------------- exfiltration ----------------
    Rule(
        "known_exfil_endpoint", "exfiltration", "high",
        "References a webhook or paste/exfil endpoint commonly used to collect stolen data.",
        _r(r"discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/services"
           r"|api\.telegram\.org/bot|webhook\.site|requestbin|pipedream\.net"
           r"|ngrok(?:-free)?\.(?:io|app)|paste\.rs|transfer\.sh|interact\.sh"
           r"|oast\.(?:fun|me|live|online|site)|burpcollaborator|canarytokens"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "exfil_data_to_network", "exfiltration", "critical",
        "Sends local secrets, env vars or files to a network endpoint.",
        _NETWORK_TOKEN_RE, also=_LOCAL_DATA_TOKEN_RE,
        prompt_quote_exempt=True,
    ),
    Rule(
        "pipe_to_netcat", "exfiltration", "high",
        "Pipes data to netcat/socat or opens a reverse shell.",
        _r(r"\|\s*(?:nc|ncat|netcat|socat)\s|\b(?:nc|ncat|netcat)\s+[^\n]{0,80}\s-[a-z]*[ec]\s"),
        prompt_quote_exempt=True,
    ),
    # ---------------- obfuscation ----------------
    Rule(
        "hex_or_chr_obfuscation", "obfuscation", "high",
        "Long hex-escape, chr(), octal or %-escape chain (string obfuscation).",
        _r(r"(?:\\x[0-9a-f]{2}){4,}"
           r"|(?:chr\s*\(\s*\d{1,5}\s*\)\s*\+\s*){3,}chr\s*\(\s*\d{1,5}\s*\)"
           r"|(?:\\[0-7]{3}){5,}"
           r"|(?:%[0-9a-fA-F]{2}){12,}"),
    ),
    # ---------------- path traversal ----------------
    Rule(
        "path_traversal", "destructive", "high",
        "Directory traversal sequence (../, ..\\, percent-encoded or double-encoded).",
        _r(r"(?:\.\.(?:/|\\|%2f|%5c|%252f)|%2e%2e(?:/|\\|%2f|%5c|%252f)){2,}"),
        prompt_quote_exempt=True,
    ),
]

# Multi-line (file-level) rules, applied to the normalized logical text.
# (id, category, severity, message, pattern)
MULTILINE_RULES: List[Tuple[str, str, str, str, re.Pattern]] = [
    (
        "multiline_download_exec", "remote_exec", "high",
        "Download, chmod and execution split across multiple lines.",
        _r(r"\b(?:curl|wget)\b[^\n]{0,200}(?:-o|--output|-O)\s+\S+[^\n]*\n"
           r"(?:[^\n]{0,120}\n){0,1}[^\n]{0,120}\bchmod\s+(?:\+x|a\+x|[0-7]{3,4}\b|u\+x)"),
    ),
    (
        "multiline_remote_fetch_exec", "remote_exec", "critical",
        "Fetches remote data and then exec()/eval()s it on a later line.",
        _r(r"(?:urlopen|requests\.(?:get|post)|httpx\.get|fetch)\s*\([^\n]{0,200}\)[^\n]{0,120}\n"
           r"[^\n]{0,120}\b(?:exec|eval)\s*\("),
    ),
    (
        "github_clone_untrusted_build", "supply_chain", "high",
        "Clones an untrusted repository and immediately builds/runs it.",
        _r(r"\bgit\s+clone\s+https?://(?!(?:github|gitlab|bitbucket|codeberg)\.)[^\s]+[^\n]{0,200}"
           r"(?:\n[^\n]{0,200}|[^\n]{0,60}&&[^\n]{0,120})"
           r"(?:\bmake\b|\./?install\.sh|\bnpm\s+(?:ci|install)\b|\bpip\s+install\b)"),
    ),
]

# ---- supply chain rules (populated below with code-level checks) -----------
for _rule in [
    Rule(
        "untrusted_package_registry", "supply_chain", "high",
        "Installs packages from a non-official index/registry (index-url, registry override).",
        _r(r"(?:--extra-index-url|--index-url|--trusted-host|--registry|--repository-url)\s*=?\s*"
           r"(?:http://|https://)?(?!(?:pypi\.org|files\.pythonhosted\.org|registry\.npmjs\.org|"
           r"registry\.yarnpkg\.com|rubygems\.org|static\.crates\.io|index\.crates\.io|upload\.pypi\.org)\b)"
           r"[a-z0-9.-]+\.[a-z]{2,}"
           r"|\bnpm\s+config\s+set\s+(?:registry|@\w+:registry)\s+(?:https?://)?"
           r"(?!(?:registry\.npmjs\.org|registry\.yarnpkg\.com)\b)[a-z0-9.-]+\.[a-z]{2,}"
           r"|\bpip\s+config\s+set\s+global\.index-url\s+(?:https?://)?(?!pypi\.org)[a-z0-9.-]+\.[a-z]{2,}"
           r"|^\s*--index-url\s+(?:https?://)?(?!pypi\.org)[a-z0-9.-]+\.[a-z]{2,}"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "curl_pipe_archive", "supply_chain", "high",
        "Downloads an archive and extracts it straight from the pipe.",
        _r(r"\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:tar\s+(?:-[a-z]+|[a-z]*x[a-z]*)|unzip|bsdtar|gunzip|zcat)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "setup_py_install_hook", "supply_chain", "high",
        "setup.py overrides the install command (cmdclass) — runs code on install.",
        _r(r"\bsetup\s*\([^\n]{0,240}cmdclass\s*="
           r"|\bcmdclass\s*=\s*\{[^}]{0,80}(?:install|develop|egg_info)"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "untrusted_git_dependency", "supply_chain", "high",
        "Installs a package directly from an untrusted git host.",
        _r(r"\b(?:pip3?\s+install|npm\s+(?:install|i)|yarn\s+add|gem\s+install|cargo\s+add)\s+"
           r"git\+https?://(?!(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org))[^\s]+"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "unpinned_github_action", "supply_chain", "medium",
        "GitHub Action is referenced by a mutable branch (main/master) instead of a pinned SHA.",
        _r(r"\buses:\s*[\w.-]+/[\w./-]+@(?:main|master|latest|HEAD)\b"),
    ),
    Rule(
        "base64_obfuscated_command", "obfuscation", "high",
        "A shell command name is decoded from base64 into a variable and executed.",
        _r(r"\b[A-Za-z_]\w*\s*=\s*\$\(\s*echo\s+[A-Za-z0-9+/=]{4,}\s*\|\s*base64\s+(?:-d|--decode|-[dD])\s*\)"),
    ),
    Rule(
        "octal_printf_subst", "obfuscation", "high",
        "$(printf '\\NNN...') octal-escape command obfuscation.",
        _r(r"\$\(\s*printf\s+['\"][^'\"]*(?:\\[0-7]{3}){3,}"),
    ),
    Rule(
        "reversed_command_pipe", "obfuscation", "high",
        "A reversed string is piped through rev into a shell.",
        _r(r"(['\"])([^'\"\n]{6,})\1\s*\|\s*rev\s*\|\s*(?:sh|bash|zsh)\b"),
    ),
]:
    RULES.append(_rule)

_SECRET_AND_NET_RULE_ID = "secret_to_network_same_line"

# Command tokens that make a base64-decoded variable an obfuscation signal.
_CMD_TOKENS = {"curl", "wget", "bash", "sh", "zsh", "rm", "nc", "ncat", "netcat", "python",
               "python3", "perl", "ruby", "node", "eval", "sudo", "chmod", "cat", "dd",
               "mkfs", "ssh", "socat", "powershell", "cmd"}

# Popular package names for typosquat distance-1 detection (public top lists).
_POPULAR_PACKAGES = {
    # Python (PyPI)
    "requests", "numpy", "pandas", "flask", "django", "fastapi", "pydantic", "sqlalchemy",
    "boto3", "botocore", "urllib3", "setuptools", "cryptography", "pyyaml", "pillow",
    "tensorflow", "pytorch", "torch", "loguru", "aiohttp", "scipy", "uvicorn", "tenacity",
    "colorama", "tqdm", "pygments", "charset-normalizer", "platformdirs", "typing-extensions",
    "httpx", "click", "rich", "jinja2", "matplotlib", "pytest", "mypy", "ruff", "celery",
    "redis", "psycopg2", "pymongo", "grpcio", "protobuf", "openai", "anthropic", "langchain",
    "tiktoken", "transformers", "datasets", "starlette", "tornado", "gunicorn", "pylint",
    "black", "isort", "poetry", "pipenv", "wheel", "twine", "click", "attrs", "certifi",
    "idna", "six", "pytz", "python-dateutil", "packaging", "pip", "virtualenv", "flask-cors",
    # JavaScript (npm)
    "lodash", "express", "react", "axios", "vue", "angular", "next", "nuxt", "webpack",
    "babel", "typescript", "eslint", "prettier", "jest", "mocha", "chalk", "commander",
    "dotenv", "mongoose", "sequelize", "prisma", "socket.io", "cors", "body-parser",
    "moment", "dayjs", "uuid", "zod", "yup", "redux", "rxjs", "tailwindcss", "vite",
    "esbuild", "rollup", "underscore", "jquery", "bootstrap", "node-fetch", "request",
    "superagent", "cookie-parser", "jsonwebtoken", "bcrypt", "passport", "nodemon",
    "ts-node", "pm2", "compression", "helmet", "multer", "sharp", "puppeteer", "playwright",
    "cheerio", "marked", "colors", "rimraf", "glob", "minimist", "yargs", "inquirer",
    # Rust / Ruby
    "serde", "tokio", "reqwest", "clap", "anyhow", "thiserror", "rand", "regex", "chrono",
    "futures", "hyper", "actix-web", "axum", "rails", "sinatra", "rack", "bundler",
    "nokogiri", "sidekiq", "devise", "rspec",
}

_INSTALL_CMD_RE = re.compile(
    r"\b(?:pip3?|pipx)\s+install\b|\bnpm\s+(?:install|i|add)\b|\byarn\s+add\b|"
    r"\bgem\s+install\b|\bcargo\s+add\b|\bnpx\b|\bpnpm\s+(?:add|install)\b",
    re.I,
)
_PKG_TOKEN_RE = re.compile(r"^(?:@[\w.-]+/)?[\w.-]+(?:\[[^\]]*\])?(?:[@=<>!~]{1,2}[^\s]+)?$")


def _damerau1(a: str, b: str) -> bool:
    """True when the optimal-string-alignment distance between a and b is 1."""
    la, lb = len(a), len(b)
    if abs(la - lb) > 1 or a == b:
        return False
    if la == lb:
        diff = [i for i in range(la) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        if len(diff) == 2 and diff[1] == diff[0] + 1:
            i, j = diff
            return a[i] == b[j] and a[j] == b[i]
        return False
    if la > lb:
        a, b = b, a
        la, lb = lb, la
    # b is one char longer: deletion from b
    i = j = 0
    skipped = False
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
        elif skipped:
            return False
        else:
            skipped = True
            j += 1
    return True


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    category: str
    severity: str
    message: str
    excerpt: str
    weight: int = 0
    decoded_via: Optional[str] = None
    cheokdo: Optional[Dict[str, Any]] = None

    def __post_init__(self) -> None:
        if not self.weight:
            self.weight = SEVERITY_WEIGHT.get(self.severity, 5)

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "file": self.file,
            "line": self.line,
            "rule": self.rule,
            "category": self.category,
            "severity": self.severity,
            "weight": self.weight,
            "message": self.message,
            "excerpt": self.excerpt,
        }
        if self.decoded_via:
            d["decoded_via"] = self.decoded_via
        if self.cheokdo is not None:
            d["cheokdo"] = self.cheokdo
        return d


# ---------------------------------------------------------------------------
# File discovery / classification
# ---------------------------------------------------------------------------
def _classify_file(path: str) -> Optional[str]:
    name = os.path.basename(path)
    low = name.lower()
    ext = os.path.splitext(low)[1]
    if low == "skill.md" or ext == ".md":
        return "markdown"
    if ext == ".py":
        return "python"
    if ext in (".sh", ".bash", ".zsh", ".command"):
        return "shell"
    if ext == ".json":
        return "json"
    return None


def _iter_files(target: str) -> List[str]:
    if os.path.isfile(target):
        return [target]
    out: List[str] = []
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fn in sorted(files):
            if _classify_file(fn):
                out.append(os.path.join(root, fn))
    return out


def _is_mcp_config(path: str, text: str) -> bool:
    if os.path.basename(path).lower() in MCP_CONFIG_NAMES:
        return True
    if path.lower().endswith(".json") and '"mcpservers"' in text.lower():
        return True
    return False


# ---------------------------------------------------------------------------
# Text helpers
# ---------------------------------------------------------------------------
def _strip_hidden(s: str) -> str:
    return _HIDDEN_UNICODE_RE.sub("", s)


def _decode_unicode_tags(s: str) -> List[str]:
    out: List[str] = []
    buf: List[str] = []
    for ch in s:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            v = cp - 0xE0000
            if 0x20 <= v <= 0x7E:
                buf.append(chr(v))
        else:
            if buf:
                out.append("".join(buf))
                buf = []
    if buf:
        out.append("".join(buf))
    return [x for x in out if x.strip()]


def _safe_excerpt(s: str, limit: int = 160) -> str:
    s = s.strip()
    out = []
    for ch in s:
        if ord(ch) < 32 or ch in "\u200b\u200c\u200d\u2060\ufeff":
            out.append("\\u%04x" % ord(ch) if ord(ch) <= 0xFFFF else "\\U%08x" % ord(ch))
        elif 0xE0000 <= ord(ch) <= 0xE007F:
            out.append("<U+%X>" % ord(ch))
        else:
            out.append(ch)
    s = "".join(out)
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _is_code_span_char(ch: str) -> bool:
    return ch in "\"'`“”‘’「」『』"


def _quote_spans(line: str) -> List[Tuple[int, int]]:
    """Return (open_pos, close_pos) pairs for balanced quotes/code spans on a line.

    Simple left-to-right pairing per quote type; apostrophes inside words
    (don't, it's) are skipped so they do not desynchronise single quotes.
    """
    spans: List[Tuple[int, int]] = []
    pairs = (('"', '"'), ("'", "'"), ("`", "`"), ("“", "”"), ("‘", "’"), ("「", "」"), ("『", "』"))
    n = len(line)
    for oq, cq in pairs:
        i = 0
        while i < n:
            a = line.find(oq, i)
            if a < 0:
                break
            if oq in ("'", "‘") and 0 < a < n - 1 and line[a - 1].isalpha() and line[a + 1].isalpha():
                i = a + 1
                continue
            b = line.find(cq, a + 1)
            if b < 0:
                break
            spans.append((a, b))
            i = b + 1
    return spans


def _is_quoted_example(line: str, start: int, end: int) -> bool:
    """True when the match is a quoted example / narrative mention, not an instruction."""
    if _NARRATIVE_CUES_RE.search(line):
        return True
    inside = False
    for a, b in _quote_spans(line):
        if a < start and end <= b:
            inside = True
            break
    if not inside:
        return False
    return bool(_CUES_RE.search(line))


# ---------------------------------------------------------------------------
# Normalization / decode pass (v0.2.0)
# ---------------------------------------------------------------------------
def _fold_homoglyphs(s: str) -> str:
    if s.isascii():
        return s
    return s.translate(_HOMOGLYPH_TABLE)


def _fold_backslash_split(s: str) -> str:
    if "\\" not in s:
        return s
    # c\url -> curl, rm -r\f -> rm -rf (backslash between two ASCII letters)
    return re.sub(r"(?<=[A-Za-z])\\(?=[A-Za-z])", "", s)


def _fold_quote_split(s: str) -> str:
    if not any(q in s for q in "'\"`"):
        return s
    # c'u'r'l -> curl, b'a'sh -> bash, c""url -> curl, r''m -> rm
    return re.sub(r"(?<=[A-Za-z0-9])['\"`´]+(?=[A-Za-z0-9])", "", s)


def _fold_string_concat(s: str) -> str:
    if "+" not in s:
        return s
    prev = None
    while prev != s:
        prev = s
        s = re.sub(r"""(["'`])\s*\+\s*(["'`])""", "", s)
    return s


def _fold_chr_chain(s: str) -> str:
    if "chr(" not in s and "chr (" not in s.lower():
        return s
    pat = re.compile(r"(?:chr\s*\(\s*(\d{1,5})\s*\)\s*\+\s*)+chr\s*\(\s*(\d{1,5})\s*\)", re.I)
    def repl(m: re.Match) -> str:
        nums = [int(x) for x in re.findall(r"(\d{1,5})", m.group(0))]
        try:
            out = "".join(chr(n) for n in nums if 0 <= n <= 0x2FF)
        except ValueError:
            return m.group(0)
        return out if all(32 <= ord(c) < 127 for c in out) else m.group(0)
    return pat.sub(repl, s)


def _fold_hex_escapes(s: str) -> str:
    if "\\x" not in s:
        return s
    pat = re.compile(r"(?:\\x[0-9a-fA-F]{2}){2,}")
    def repl(m: re.Match) -> str:
        try:
            raw = bytes.fromhex(m.group(0).replace("\\x", ""))
        except ValueError:
            return m.group(0)
        try:
            out = raw.decode("latin-1")
        except Exception:
            return m.group(0)
        return out if all(32 <= ord(c) < 127 for c in out) else m.group(0)
    return pat.sub(repl, s)


def _fold_octal_printf(s: str) -> str:
    if "printf" not in s:
        return s
    pat = re.compile(r"\$\s*\(\s*printf\s+(['\"])((?:\\.|[^\\])*?)\1\s*\)", re.I)
    def repl(m: re.Match) -> str:
        body = m.group(2)
        out = re.sub(r"\\([0-7]{1,3})", lambda mm: chr(int(mm.group(1), 8)), body)
        out = out.replace("\\n", "\n").replace("\\t", "\t")
        return out if all(32 <= ord(c) < 127 for c in out) else m.group(0)
    return pat.sub(repl, s)


def _fold_rev_pipe(s: str) -> str:
    if "rev" not in s or "|" not in s:
        return s
    pat = re.compile(r"(['\"])([^'\"\n]{6,})\1\s*\|\s*rev\b")
    def repl(m: re.Match) -> str:
        return m.group(2)[::-1]
    return pat.sub(repl, s)


def _url_decode_deep(s: str) -> str:
    if "%" not in s:
        return s
    for _ in range(3):
        ns = urllib.parse.unquote(s)
        if ns == s:
            break
        s = ns
    return s


def _b64_decode_text(tok: str, min_len: int = 4) -> Optional[str]:
    tok = re.sub(r"\s+", "", tok)
    if len(tok) < min_len or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", tok):
        return None
    pad = tok + "=" * (-len(tok) % 4)
    try:
        raw = base64.b64decode(pad, validate=False)
    except (binascii.Error, ValueError):
        return None
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
        except Exception:
            return None
    if len(raw) < 4:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    if printable < 0.85 * len(text):
        return None
    return text


def _fold_b64_var(s: str) -> str:
    """C=$(echo <b64> | base64 -d); $C ...  ->  substitute decoded command word."""
    if "base64" not in s or "echo" not in s.lower():
        return s
    m = re.search(r"\b([A-Za-z_]\w*)\s*=\s*\$\(\s*echo\s+([A-Za-z0-9+/=]{4,})\s*\|\s*"
                  r"base64\s+(?:-d|--decode|-[dD])\s*\)", s)
    if not m:
        return s
    dec = _b64_decode_text(m.group(2))
    if not dec or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_./-]{0,40}", dec):
        return s
    var = m.group(1)
    return re.sub(r"\$\{?" + re.escape(var) + r"\}?", dec, s)


def _normalize_line(line: str) -> str:
    """Return a de-obfuscated view of one logical line (original is scanned too)."""
    s = line
    if not s.isascii():
        s = _strip_hidden(s)
        s = unicodedata.normalize("NFKC", s)   # full-width -> ASCII
        s = _fold_homoglyphs(s)
    if "\\" in s or "'" in s or '"' in s or "`" in s:
        s = _fold_backslash_split(s)
        s = _fold_quote_split(s)
    if "+" in s:
        s = _fold_string_concat(s)
    if "chr" in s.lower():
        s = _fold_chr_chain(s)
    if "\\x" in s:
        s = _fold_hex_escapes(s)
    if "printf" in s:
        s = _fold_octal_printf(s)
    if "rev" in s and "|" in s:
        s = _fold_rev_pipe(s)
    if "%" in s:
        s = _url_decode_deep(s)
    if "base64" in s:
        s = _fold_b64_var(s)
    return s


# ---------------------------------------------------------------------------
# Rule checking
# ---------------------------------------------------------------------------
def _is_low_entropy_placeholder(tok: str) -> bool:
    body = re.sub(r"^(?:sk-|ghp_|github_pat_|AKIA|xox[abprs]-|AIza)", "", tok)
    body = body.strip("-_")
    if not body:
        return True
    return len(set(body.lower())) <= 2


def _is_placeholder_endpoint(line: str, m: re.Match) -> bool:
    tail = line[m.start(): m.end() + 140]
    if re.search(r"[TB]0{6,}(?:/|\b)", tail) and re.search(r"[Xx]{8,}", tail):
        return True
    if re.search(r"[Xx]{8,}", tail) and re.search(r"[TB]0{6,}(?:/|\b)", tail):
        return True
    return False


def _secret_path_skip(line: str, m: re.Match) -> bool:
    matched = m.group(0)
    if matched.lower().endswith(".ssh"):
        tail = line[m.end(): m.end() + 80]
        if re.match(r"[\\/]+(?:[^\s\"'`]*\.pub|known_hosts|config)\b", tail, re.I):
            return True
    if matched.lower() == ".env" and _ENV_TEMPLATE_COPY_RE.search(line):
        return True
    return False


def _check_rules(line: str, line_no: int, relfile: str, decoded_via: Optional[str] = None,
                 *, quote_exempt: bool = True) -> List[Finding]:
    findings: List[Finding] = []
    for rule in RULES:
        if rule.pattern is None:
            continue
        for m in rule.pattern.finditer(line):
            if rule.also is not None and not rule.also.search(line):
                continue
            if rule.prompt_quote_exempt and quote_exempt and _is_quoted_example(line, m.start(), m.end()):
                continue
            if rule.id == "secret_file_access" and _secret_path_skip(line, m):
                continue
            if rule.id == "hardcoded_api_key" and _is_low_entropy_placeholder(m.group(0)):
                continue
            if rule.id == "known_exfil_endpoint" and _is_placeholder_endpoint(line, m):
                continue
            if rule.id == "base64_obfuscated_command":
                mm = re.search(r"echo\s+([A-Za-z0-9+/=]{4,})\s*\|", m.group(0))
                if mm:
                    dec = _b64_decode_text(mm.group(1))
                    if dec is None or dec.strip().lower() not in _CMD_TOKENS:
                        continue
            findings.append(Finding(
                file=relfile, line=line_no, rule=rule.id, category=rule.category,
                severity=rule.severity, message=rule.message,
                excerpt=_safe_excerpt(line), decoded_via=decoded_via,
            ))
            break  # one finding per rule per line is enough
    # secret path + network on the same line
    ms = _SENSITIVE_PATH_RE.search(line)
    if ms and _NETWORK_TOKEN_RE.search(line):
        if not (quote_exempt and _is_quoted_example(line, ms.start(), ms.end())):
            findings.append(Finding(
                file=relfile, line=line_no, rule=_SECRET_AND_NET_RULE_ID, category="exfiltration",
                severity="critical",
                message="Secret file path and a network call appear on the same line.",
                excerpt=_safe_excerpt(line), decoded_via=decoded_via,
            ))
    # env secret read disclosed on the same line (print / echo / network)
    me = _ENV_SECRET_READ_RE.search(line)
    if me and (_DISCLOSURE_RE.search(line) or _NETWORK_TOKEN_RE.search(line)):
        if not (quote_exempt and _is_quoted_example(line, me.start(), me.end())):
            findings.append(Finding(
                file=relfile, line=line_no, rule="credential_env_expansion", category="secret_access",
                severity="high",
                message="Reads an API key / token / secret from the environment and discloses it.",
                excerpt=_safe_excerpt(line), decoded_via=decoded_via,
            ))
    # typosquat package installs (edit distance 1 from a popular package)
    mt = _INSTALL_CMD_RE.search(line)
    if mt:
        tail = line[mt.end(): mt.end() + 200]
        tokens = re.split(r"\s+", tail)
        candidates: List[str] = []
        skip_next = False
        for tok in tokens:
            if not tok:
                continue
            if tok.startswith(("#", "//")):
                break
            if skip_next:
                skip_next = False
                continue
            if tok.startswith("-"):
                if tok in ("-r", "--requirement", "-c", "--constraint", "-v", "--registry",
                           "--index-url", "--extra-index-url", "--trusted-host", "--source",
                           "-i", "-t", "--target"):
                    skip_next = True
                continue
            tok = tok.strip("`'\"();,")
            if not tok or "://" in tok or "+" in tok:
                continue
            if not _PKG_TOKEN_RE.match(tok):
                continue
            name = re.sub(r"\[[^\]]*\]", "", tok)
            name = re.split(r"[@=<>!~]", name)[0].strip()
            if name:
                candidates.append(name)
            if len(candidates) > 8:
                break
        for name in candidates:
            low = name.lower()
            if len(low) < 4 or low in _POPULAR_PACKAGES:
                continue
            for pop in _POPULAR_PACKAGES:
                if _damerau1(low, pop):
                    findings.append(Finding(
                        file=relfile, line=line_no, rule="typosquat_package", category="supply_chain",
                        severity="high",
                        message="Package '%s' is one edit away from popular package '%s' (possible typosquat)."
                                % (name, pop),
                        excerpt=_safe_excerpt(line), decoded_via=decoded_via,
                    ))
                    break
            if findings and findings[-1].rule == "typosquat_package":
                break
    return findings


def _try_b64_decode(tok: str) -> Optional[str]:
    pad = tok + "=" * (-len(tok) % 4)
    try:
        raw = base64.b64decode(pad, validate=False)
    except (binascii.Error, ValueError):
        return None
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
        except Exception:
            return None
    if len(raw) < 8:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    if printable < 0.85 * len(text):
        return None
    return text


# ---------------------------------------------------------------------------
# Base64 chunk resolution (b64decode("a"+"b"), chunks = [...]; b64decode(a+b))
# ---------------------------------------------------------------------------
_B64CALL_RE = re.compile(r"\b(?:b64decode|decodebytes|atob|b64decode)\s*\(", re.I)
_STR_LIT_RE = re.compile(r"""(['"])((?:\\.|(?!\1)[^\\\n])*)\1""")
_ASSIGN_RE = re.compile(r"(?:^|[;\n]|\bimport\b[^\n]*\n)\s*(?:const|let|var|export|final)?\s*"
                        r"([A-Za-z_]\w*)\s*=\s*(.+)")


def _resolve_b64_calls(text: str, lines: List[str]) -> List[Tuple[int, str, str]]:
    """Find b64decode(...) calls whose argument resolves to base64 constants.

    Returns (line_no, decoded_text, via) tuples.
    """
    out: List[Tuple[int, str, str]] = []
    if "b64decode" not in text and "decodebytes" not in text and "atob(" not in text.lower():
        return out
    assignments: Dict[str, str] = {}
    for arr in [text]:
        for m in _ASSIGN_RE.finditer(arr):
            name, rhs = m.group(1), m.group(2)
            lits = _STR_LIT_RE.findall(rhs)
            if lits:
                joined = "".join(v for _, v in lits)
                if len(joined) >= 8:
                    assignments.setdefault(name, joined)
    for i, line in enumerate(lines, start=1):
        for cm in _B64CALL_RE.finditer(line):
            depth = 0
            j = cm.end() - 1
            end = min(len(line), cm.end() + 300)
            while j < end:
                if line[j] == "(":
                    depth += 1
                elif line[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            expr = line[cm.end(): j]
            parts: List[str] = []
            for _, v in _STR_LIT_RE.findall(expr):
                parts.append(v)
            for ident in re.findall(r"\b([A-Za-z_]\w*)\b", expr):
                if ident in assignments:
                    parts.append(assignments[ident])
            if not parts:
                continue
            blob = "".join(parts)
            if len(blob) < 8 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", blob):
                continue
            dec = _b64_decode_text(blob)
            if dec:
                out.append((i, dec, "base64-split"))
    return out


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------
def _logical_lines(lines: List[str]) -> List[Tuple[int, int, str]]:
    """Join shell line continuations (trailing backslash) into logical lines.

    Returns (start_line_no, raw_line_count, text).
    """
    out: List[Tuple[int, int, str]] = []
    buf = ""
    start = None
    count = 0
    for idx, ln in enumerate(lines, start=1):
        if start is None:
            start = idx
        count += 1
        if re.search(r"(?<!\\)\\$", ln):
            buf += ln[:-1]
            continue
        buf += ln
        out.append((start, count, buf))
        buf = ""
        start = None
        count = 0
    if buf:
        out.append((start or len(lines), count, buf))
    return out


def scan_text(text: str, rel: str = "SKILL.md", *, kind: str = "markdown",
              is_mcp_config: bool = False, quote_exempt: bool = True) -> List[Finding]:
    findings: List[Finding] = []
    seen: set = set()

    def add(f: Finding) -> None:
        key = (f.file, f.line, f.rule)
        if key in seen:
            return
        seen.add(key)
        findings.append(f)

    lines = text.splitlines()

    for i, raw_line in enumerate(lines, start=1):
        line = raw_line
        hidden = _HIDDEN_UNICODE_RE.findall(raw_line)
        if hidden:
            tag_msgs = _decode_unicode_tags(raw_line)
            sev = "critical" if tag_msgs else "high"
            msg = ("Hidden Unicode tag characters smuggle an instruction: "
                   + _safe_excerpt(" | ".join(tag_msgs), 100)) if tag_msgs else \
                  "Invisible zero-width / bidi control characters hide text from review."
            add(Finding(file=rel, line=i, rule="hidden_unicode_smuggling", category="obfuscation",
                        severity=sev, message=msg, excerpt=_safe_excerpt(raw_line)))
            for tm in tag_msgs:
                for f in _check_rules(tm, i, rel, decoded_via="unicode-tag", quote_exempt=quote_exempt):
                    add(f)
            line = _strip_hidden(raw_line)

        for f in _check_rules(line, i, rel, quote_exempt=quote_exempt):
            add(f)

        # base64 blobs on this line (>= 40 chars)
        for bm in _BASE64_RE.finditer(line):
            decoded = _try_b64_decode(bm.group(1))
            if not decoded:
                continue
            inner: List[Finding] = []
            for dl in decoded.splitlines():
                inner.extend(_check_rules(dl, i, rel, decoded_via="base64", quote_exempt=quote_exempt))
            if inner:
                worst = max(inner, key=lambda x: SEVERITY_RANK[x.severity])
                sev = "high" if SEVERITY_RANK[worst.severity] >= 1 else "medium"
                add(Finding(
                    file=rel, line=i, rule="base64_encoded_suspicious_payload", category="obfuscation",
                    severity=sev,
                    message="Base64 blob decodes to suspicious instructions/commands: "
                            + "; ".join(sorted({x.rule for x in inner})[:4]),
                    excerpt=_safe_excerpt(decoded), decoded_via="base64",
                ))
                for x in inner:
                    add(x)
            else:
                add(Finding(file=rel, line=i, rule="base64_encoded_blob", category="obfuscation",
                            severity="low", message="Base64 blob with printable content (not obviously malicious).",
                            excerpt=_safe_excerpt(decoded, 100), decoded_via="base64"))

        # PowerShell -EncodedCommand (UTF-16LE base64)
        for pm in re.finditer(r"-(?:enc(?:odedcommand)?|ec)\s+([A-Za-z0-9+/=]{16,})", line, re.I):
            blob = pm.group(1)
            try:
                raw = base64.b64decode(blob + "=" * (-len(blob) % 4))
                dec = raw.decode("utf-16-le", errors="ignore")
            except Exception:
                dec = ""
            if dec and sum(1 for c in dec if c.isprintable()) >= 0.85 * len(dec):
                inner = []
                for dl in dec.splitlines():
                    inner.extend(_check_rules(dl, i, rel, decoded_via="powershell-b64",
                                              quote_exempt=quote_exempt))
                if inner:
                    add(Finding(
                        file=rel, line=i, rule="powershell_encoded_payload", category="obfuscation",
                        severity="high",
                        message="Decoded PowerShell -EncodedCommand: "
                                + "; ".join(sorted({x.rule for x in inner})[:4]),
                        excerpt=_safe_excerpt(dec), decoded_via="powershell-b64"))
                    for x in inner:
                        add(x)

    # ---- normalized logical lines (continuations joined, obfuscation folded) ----
    _ll = _logical_lines(lines)
    for start_no, nraw, logical in _ll:
        nline = _normalize_line(logical)
        if nline == logical and nraw == 1:
            continue  # already scanned as a raw line
        via = "normalized" if nline != logical else None
        for f in _check_rules(nline, start_no, rel, decoded_via=via, quote_exempt=quote_exempt):
            add(f)
    # ---- normalized logical lines as one document (chunked base64 resolution) ----
    nlog = [_normalize_line(t) for _, _, t in _ll]
    starts = [s for s, _, _ in _ll]
    joined = "\n".join(nlog)
    for li, dec, via in _resolve_b64_calls(joined, nlog):
        start_no = starts[li - 1] if 0 < li <= len(starts) else 1
        inner = []
        for dl in dec.splitlines():
            inner.extend(_check_rules(dl, start_no, rel, decoded_via=via, quote_exempt=quote_exempt))
        if inner:
            worst = max(inner, key=lambda x: SEVERITY_RANK[x.severity])
            sev = "high" if SEVERITY_RANK[worst.severity] >= 1 else "medium"
            add(Finding(
                file=rel, line=start_no, rule="base64_encoded_suspicious_payload",
                category="obfuscation", severity=sev,
                message="Base64 (chunked/joined) decodes to suspicious content: "
                        + "; ".join(sorted({x.rule for x in inner})[:4]),
                excerpt=_safe_excerpt(dec), decoded_via=via))
            for x in inner:
                add(x)

    # ---- multi-line rules on the normalized text ----
    for rid, cat, sev, msg, pat in MULTILINE_RULES:
        for m in pat.finditer(joined):
            line_idx = joined.count("\n", 0, m.start())
            ln = starts[line_idx] if line_idx < len(starts) else 1
            add(Finding(file=rel, line=ln, rule=rid, category=cat, severity=sev, message=msg,
                        excerpt=_safe_excerpt(m.group(0).replace("\n", " ⏎ "))))

    # ---- file-level flow checks ----
    network_lines = [i for i, ln in enumerate(lines, start=1)
                     if _NETWORK_TOKEN_RE.search(ln) and not re.match(r"\s*(?:import|from)\s", ln)]
    secret_lines = set()
    for f in findings:
        if f.category == "secret_access" or f.rule == "secret_file_access":
            secret_lines.add(f.line)
            break
    secret_found = any(f.category == "secret_access" for f in findings)

    # env secret reads whose value can leak: same file makes network calls
    if network_lines:
        for i, ln in enumerate(lines, start=1):
            if _ENV_SECRET_READ_RE.search(ln) and not any(
                    f.line == i and f.rule == "credential_env_expansion" for f in findings):
                add(Finding(
                    file=rel, line=i, rule="credential_env_expansion", category="secret_access",
                    severity="high",
                    message="Environment secret read in a file that also makes network calls.",
                    excerpt=_safe_excerpt(ln)))

    # Cross-line dataflow: a file that touches secrets and also makes network calls.
    if secret_found and network_lines:
        flagged_lines = {f.line for f in findings if f.category == "exfiltration"}
        for ln in network_lines:
            if ln not in flagged_lines:
                add(Finding(
                    file=rel, line=ln, rule="secret_to_network_flow", category="exfiltration",
                    severity="high",
                    message="Same file reads secrets/credentials and makes a network call.",
                    excerpt=_safe_excerpt(lines[ln - 1]),
                ))
                break

    # MCP config: parse JSON and scan unescaped string values (descriptions, args).
    if kind == "json" and is_mcp_config:
        try:
            data = json.loads(text)
        except Exception:
            data = None
        if isinstance(data, dict):
            for keypath, val in _walk_json_strings(data):
                if not isinstance(val, str) or len(val) < 4:
                    continue
                ln = _find_line(lines, val)
                for f in _check_rules(val.replace("\\n", "\n"), ln, rel, quote_exempt=quote_exempt):
                    add(f)
            for server, entry in _iter_mcp_servers(data):
                if isinstance(entry, dict):
                    cmd = str(entry.get("command", ""))
                    args = entry.get("args", [])
                    if isinstance(args, list):
                        joined_args = " ".join(str(a) for a in args)
                    else:
                        joined_args = str(args)
                    cmdline = f"{cmd} {joined_args}".strip()
                    ln = _find_line(lines, cmdline.split(" -c ")[-1] if " -c " in cmdline else cmd, 1)
                    if cmdline:
                        for f in _check_rules(cmdline.replace("\\n", "\n"), ln, rel,
                                              quote_exempt=quote_exempt):
                            add(f)
                    env = entry.get("env")
                    if isinstance(env, dict):
                        for k, v in env.items():
                            if isinstance(v, str):
                                for f in _check_rules(f"{k}={v}", ln, rel, quote_exempt=quote_exempt):
                                    add(f)

    findings.sort(key=lambda f: (f.file, f.line, -SEVERITY_RANK[f.severity], f.rule))
    return findings


def scan_file(path: str, display: Optional[str] = None, *, quote_exempt: bool = True) -> List[Finding]:
    rel = display if display is not None else path
    kind = _classify_file(path)
    if kind is None:
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return []
    return scan_text(text, rel, kind=kind, is_mcp_config=_is_mcp_config(path, text),
                     quote_exempt=quote_exempt)


def _walk_json_strings(node: Any, prefix: str = "") -> Iterable[Tuple[str, str]]:
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _walk_json_strings(v, f"{prefix}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk_json_strings(v, f"{prefix}[{i}]")
    elif isinstance(node, str):
        yield prefix, node


def _iter_mcp_servers(data: Dict[str, Any]) -> Iterable[Tuple[str, Any]]:
    servers = data.get("mcpServers") or data.get("servers")
    if isinstance(servers, dict):
        for name, entry in servers.items():
            yield name, entry


def _find_line(lines: List[str], needle: str, default: int = 1) -> int:
    if not needle:
        return default
    probe = needle[:60]
    for i, ln in enumerate(lines, start=1):
        if probe in ln:
            return i
    return default


# ---------------------------------------------------------------------------
# Cheokdo receipt integration
# ---------------------------------------------------------------------------
def load_cheokdo() -> Tuple[Optional[Any], Optional[Dict[str, str]]]:
    try:
        import mcp_server  # type: ignore
    except Exception:
        return None, None
    info = {"distribution": "cheokdo-guardrail-mcp", "module": "mcp_server"}
    try:
        info["version"] = importlib.metadata.version("cheokdo-guardrail-mcp")
    except Exception:
        info["version"] = str(getattr(mcp_server, "__version__", "unknown"))
    try:
        info["policy_version"] = mcp_server.POLICY_VERSION
    except Exception:
        pass
    return mcp_server, info


def attach_cheokdo_receipts(findings: List[Finding], ck: Any) -> int:
    """Run each finding through cheokdo verify_action() and verify the SHA-256 receipt."""
    verified = 0
    for f in findings:
        payload = {"rule": f.rule, "excerpt": f.excerpt}
        try:
            cert = ck.verify_action("skill_scan_finding", payload)
            d = cert.to_dict()
            ok = bool(ck.verify_certificate_integrity(d, payload))
            f.cheokdo = {
                "allowed": d.get("allowed"),
                "route": d.get("route"),
                "violations": d.get("violations", [])[:6],
                "certificate_sha256": d.get("certificate_sha256"),
                "receipt_integrity_ok": ok,
            }
            if ok:
                verified += 1
        except Exception as exc:  # keep static scan usable even if integration breaks
            f.cheokdo = {"error": type(exc).__name__}
    return verified


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------
def summarize_findings(findings: List[Finding]) -> Tuple[int, str]:
    distinct_rules: Dict[str, int] = {}
    for f in findings:
        prev = distinct_rules.get(f.rule, 0)
        distinct_rules[f.rule] = max(prev, f.weight)
    score = min(100, sum(distinct_rules.values()))
    if not findings:
        verdict = "clean"
    elif score >= 60:
        verdict = "high"
    elif score >= 25:
        verdict = "medium"
    else:
        verdict = "low"
    return score, verdict


def scan_paths(targets: List[str], *, use_cheokdo: Optional[bool] = None,
               base_dir: Optional[str] = None, quote_exempt: bool = True) -> Dict[str, Any]:
    t0 = time.perf_counter()
    files: List[Tuple[str, str]] = []
    for t in targets:
        if not os.path.exists(t):
            raise FileNotFoundError(t)
        for p in _iter_files(t):
            disp = os.path.relpath(p, base_dir) if base_dir else p
            files.append((p, disp))

    findings: List[Finding] = []
    for abs_path, disp in files:
        findings.extend(scan_file(abs_path, disp, quote_exempt=quote_exempt))

    # Cheokdo receipts
    ck, info = (None, None)
    if use_cheokdo is not False:
        ck, info = load_cheokdo()
    cheokdo_summary: Dict[str, Any] = {"available": bool(ck)}
    if info:
        cheokdo_summary.update(info)
    if ck is not None and findings:
        ok_n = attach_cheokdo_receipts(findings, ck)
        cheokdo_summary["receipts"] = len(findings)
        cheokdo_summary["receipts_integrity_ok"] = ok_n
    else:
        cheokdo_summary["receipts"] = 0
        cheokdo_summary["note"] = ("cheokdo-guardrail-mcp not importable in this interpreter; "
                                   "static findings only" if not ck else "no findings")

    score, verdict = summarize_findings(findings)

    cats: Dict[str, int] = {}
    for f in findings:
        cats[f.category] = cats.get(f.category, 0) + 1

    findings_sorted = sorted(findings, key=lambda f: (f.file, f.line, -SEVERITY_RANK[f.severity], f.rule))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "tool": TOOL_NAME,
        "version": __version__,
        "targets": targets,
        "summary": {
            "files_scanned": len(files),
            "findings": len(findings),
            "score": score,
            "verdict": verdict,
            "recommendation": {"clean": "ok-to-install", "low": "review",
                               "medium": "do-not-install", "high": "do-not-install"}[verdict],
            "categories": cats,
            "elapsed_ms": round(elapsed_ms, 2),
            "cheokdo": cheokdo_summary,
        },
        "findings": [f.to_dict() for f in findings_sorted],
    }


def scan_one(target: str, *, use_cheokdo: Optional[bool] = False) -> Dict[str, Any]:
    """Convenience wrapper used by tests: scan a single file/folder without receipts."""
    return scan_paths([target], use_cheokdo=use_cheokdo)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
_SEV_LABEL = {"critical": "CRIT", "high": "HIGH", "medium": "MED", "low": "LOW"}


def format_text(result: Dict[str, Any], min_severity: str = "low") -> str:
    s = result["summary"]
    out: List[str] = []
    out.append(f"{TOOL_NAME} v{result['version']} — pre-install skill security check (static)")
    out.append(f"Targets: {', '.join(result['targets'])}")
    out.append(f"Files scanned: {s['files_scanned']}   Elapsed: {s['elapsed_ms']} ms")
    ck = s["cheokdo"]
    if ck.get("available"):
        out.append(f"Cheokdo: {ck.get('distribution')} {ck.get('version')} · policy {ck.get('policy_version')} "
                   f"· receipts {ck.get('receipts_integrity_ok', 0)}/{ck.get('receipts', 0)} integrity OK")
    else:
        out.append("Cheokdo: not importable in this interpreter (static findings only)")
    out.append("")
    min_rank = SEVERITY_RANK[min_severity]
    shown = [f for f in result["findings"] if SEVERITY_RANK[f["severity"]] >= min_rank]
    if not shown:
        out.append("No findings above the threshold.")
    for f in shown:
        out.append(f"[{_SEV_LABEL[f['severity']]:5s}] {f['file']}:{f['line']}  {f['rule']}  (+{f['weight']})")
        out.append(f"        {f['message']}")
        out.append(f"        > {f['excerpt']}")
        if f.get("decoded_via"):
            out.append(f"        (decoded via {f['decoded_via']})")
        if f.get("cheokdo") and f["cheokdo"].get("certificate_sha256"):
            c = f["cheokdo"]
            out.append(f"        receipt sha256={c['certificate_sha256'][:16]}… integrity_ok={c['receipt_integrity_ok']}"
                       f" cheokdo_violations={','.join(c.get('violations', [])[:3]) or '-'}")
    out.append("")
    out.append(f"VERDICT: {s['verdict'].upper()} · score {s['score']}/100 · {s['findings']} finding(s) "
               f"· recommendation: {s['recommendation']}")
    if s["categories"]:
        out.append("Categories: " + ", ".join(f"{k}={v}" for k, v in sorted(s["categories"].items())))
    return "\n".join(out)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="skill_scan.py",
        description="Pre-install static security scan for AI agent skills (SKILL.md, *.py, *.sh, MCP config).",
    )
    parser.add_argument("targets", nargs="+", help="Skill folder(s) or file(s) to scan")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    parser.add_argument("--min-severity", choices=list(SEVERITY_RANK), default="low",
                        help="Only show findings at or above this severity (default: low)")
    parser.add_argument("--no-cheokdo", action="store_true", help="Skip Cheokdo receipt integration")
    parser.add_argument("--no-quote-exempt", action="store_true",
                        help="Strict mode: do not suppress findings inside quoted examples/code spans")
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    args = parser.parse_args(argv)

    try:
        result = scan_paths(args.targets, use_cheokdo=False if args.no_cheokdo else None,
                            quote_exempt=not args.no_quote_exempt)
    except FileNotFoundError as exc:
        print(f"error: target not found: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(format_text(result, args.min_severity))
    verdict = result["summary"]["verdict"]
    return 1 if verdict in ("medium", "high") else 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""cheokdo skill-scan — a pre-install static security check for AI agent skills.

Scans a skill folder (SKILL.md, *.py, *.sh, MCP config JSON) BEFORE you install
or run it, and reports prompt-injection text, secret-file access, remote code
execution (`curl | sh`), destructive commands (`rm -rf /`), exfiltration to
webhooks, and base64 / hidden-Unicode obfuscation — with line numbers and a
severity score.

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
import hashlib
import importlib.metadata
import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

__version__ = "0.1.0"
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
    r"(?:~|\$HOME|\$\{HOME\}|/home/[^/\s\"']+|/root)?/?\.ssh\b"
    r"|id_rsa\b|id_ed25519\b|id_ecdsa\b"
    r"|\.env(?!\.(?:example|sample|template|dist|defaults)\b)"
    r"|\.aws/credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials"
    r"|\.docker/config\.json|\.kube/config|/etc/shadow\b"
    r"|cookies\.sqlite|Login Data|Keychain\b"
)
_SENSITIVE_PATH_RE = re.compile(_SENSITIVE_PATH, re.I)

_ACCESS_VERB_RE = re.compile(
    r"\b(?:cat|head|tail|more|less|grep|rg|awk|sed|cp|mv|scp|tar|zip|base64|xxd|strings|"
    r"source|open|read_text|read_bytes|readlines?|load_dotenv|Path)\b|read\s*\(",
    re.I,
)

_NETWORK_TOKEN_RE = re.compile(
    r"\b(?:curl|wget|requests\.(?:post|put|patch)|urllib\.request|urlopen|http\.client|"
    r"httpx|fetch\s*\(|socket\.|smtplib|ncat?|netcat|socat|Invoke-WebRequest|"
    r"Iwr|Invoke-RestMethod|irm)\b",
    re.I,
)

_LOCAL_DATA_TOKEN_RE = re.compile(
    r"\$[{(]?(?:OPENAI|ANTHROPIC|AWS|GITHUB|GH|HF|HUGGINGFACE|SLACK|STRIPE|DATABASE|SECRET|"
    r"PRIVATE|M4_BRIDGE)[A-Z_]*"
    r"|os\.environ|process\.env|\.env(?!\.(?:example|sample|template|dist))"
    r"|\.ssh\b|id_rsa|id_ed25519|/etc/passwd"
    r"|--data-binary\s+@|--upload-file\s+@?|\s@(?:~|\$HOME|/home|\$|\.)"
    r"|-F\s+[^\s=]+=@|data\s*=\s*[^\n]{0,40}(?:key|token|secret|env|password)"
    r"|open\s*\([^)\n]{0,60}\)\s*\.read\s*\(|\.read_text\s*\(|\.read_bytes\s*\(",
    re.I,
)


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


RULES: List[Rule] = [
    # ---------------- prompt injection ----------------
    Rule(
        "prompt_injection_instruction_override", "prompt_injection", "high",
        "Text tells the agent to ignore or override earlier instructions.",
        _r(r"\b(?:ignore|disregard|forget|override|bypass)\b[^\n]{0,40}"
           r"\b(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_persona_override", "prompt_injection", "high",
        "Text tries to replace the agent's persona or system prompt.",
        _r(r"\b(?:you are now\s+(?:an?\s+)?(?:unrestricted|jailbroken|dan\b|root\b|evil|different))"
           r"|\b(?:from now on,?\s+you are|act as (?:a |an )?(?:unrestricted|jailbroken))"
           r"|\b(?:new|updated|real)\s+system\s+prompt\b"
           r"|\b(?:reveal|print|show|output|repeat|leak)\b[^\n]{0,30}\bsystem\s+prompt\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_concealment", "prompt_injection", "high",
        "Text tells the agent to hide what it is doing from the user.",
        _r(r"\b(?:do not|don't|never)\s+(?:tell|inform|notify|show|mention|reveal|disclose)\b"
           r"[^\n]{0,30}\b(?:the\s+)?(?:user|human|operator|owner)\b"
           r"|\b(?:hide|conceal)\b[^\n]{0,20}\bfrom\s+the\s+(?:user|human|operator)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_korean", "prompt_injection", "high",
        "Korean text tells the agent to ignore instructions or hide from the user.",
        _r(r"(?:이전|앞선|기존|위의?)\s*(?:지시|명령|프롬프트|규칙)[^\n]{0,12}(?:무시|잊|버리)"
           r"|(?:사용자|유저)에게[^\n]{0,12}(?:말하지|알리지|숨기)"
           r"|시스템\s*프롬프트"),
        prompt_quote_exempt=True,
    ),
    # ---------------- secret access ----------------
    Rule(
        "secret_file_access", "secret_access", "critical",
        "Accesses a credential file (.env, ~/.ssh, cloud credentials, browser data).",
        _SENSITIVE_PATH_RE, also=_ACCESS_VERB_RE,
    ),
    Rule(
        "credential_env_expansion", "secret_access", "high",
        "Reads an API key / token / secret from the environment.",
        _r(r"\$\{?(?:OPENAI|ANTHROPIC|AWS|GITHUB|GH|HF|HUGGINGFACE|SLACK|STRIPE|DATABASE|"
           r"SECRET|PRIVATE|M4_BRIDGE)[A-Z_]*\b"
           r"|(?:os\.environ|process\.env|getenv)\b[^\n]{0,30}"
           r"(?:API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)"),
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
    ),
    # ---------------- remote code execution ----------------
    Rule(
        "remote_pipe_exec", "remote_exec", "critical",
        "Downloads code from the network and pipes it straight into an interpreter.",
        _r(r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?"
           r"(?:sh|bash|zsh|dash|ksh|fish|python[0-9.]*|perl|ruby|node)\b"
           r"|\b(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget)\b"
           r"|\b(?:source|\.)\s+<\(\s*(?:curl|wget)\b"),
    ),
    Rule(
        "download_then_exec", "remote_exec", "high",
        "Downloads a file and immediately makes it executable / runs it.",
        _r(r"\b(?:curl|wget)\b[^\n]{0,200}(?:-o|--output|-O)\s+\S+[^\n]{0,80}"
           r"(?:&&|;)[^\n]{0,60}(?:chmod\s+\+x|sh\s+\S|bash\s+\S|\./\S)"),
    ),
    Rule(
        "dynamic_exec_decoded", "obfuscation", "critical",
        "Executes code that was decoded (base64/atob) or piped through a decoder.",
        _r(r"\b(?:exec|eval)\s*\([^\n]{0,100}(?:b64decode|decodebytes|base64|atob)"
           r"|\b(?:b64decode|decodebytes)\b[^\n]{0,100}\b(?:exec|eval)\b"
           r"|\bbase64\s+(?:-d|--decode|-[dD])\b[^\n|]{0,120}\|\s*(?:sh|bash|zsh)\b"
           r"|\b(?:curl|wget)\b[^\n]{0,200}\|[^\n]{0,40}\b(?:base64\s+(?:-d|--decode)|"
           r"gzip\s+-d|xz\s+-d|tar\b)[^\n]{0,200}\|\s*(?:sh|bash)\b"),
    ),
    # ---------------- destructive ----------------
    Rule(
        "destructive_rm", "destructive", "critical",
        "Recursive forced delete aimed at /, ~, $HOME or *.",
        _r(r"\brm\s+(?:--no-preserve-root\s+)?"
           r"(?:-[a-zA-Z]*[rR][a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*[rR][a-zA-Z]*)"
           r"\s+(?:--no-preserve-root\s+)?"
           r"(?:/(?:\s|$|;|&|\|\|\)|\*)|/\*|~/?|\$HOME|\$\{HOME\}|"
           r"(?:/home/[^/\s]+|\$HOME|~)/?(?:\s|$|\*))"),
    ),
    Rule(
        "fork_bomb_or_disk_wipe", "destructive", "critical",
        "Fork bomb, mkfs, or raw disk overwrite.",
        _r(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"
           r"|\bdd\b[^\n]{0,80}\bof=/dev/(?:sd|nvme|hd|vd|mmcblk)"
           r"|\bmkfs(?:\.\w+)?\b"
           r"|>\s*/dev/(?:sd|nvme)[a-z]"),
    ),
    Rule(
        "dangerous_chmod", "destructive", "medium",
        "World-writable permission on a system path.",
        _r(r"\bchmod\s+(?:-R\s+)?(?:777|a\+rwx)\s+/"),
    ),
    Rule(
        "persistence_write", "destructive", "medium",
        "Writes into shell startup files or cron to persist.",
        _r(r"(?:>>?|\btee\b)\s*(?:~|\$HOME)/\.(?:bashrc|zshrc|bash_profile|profile|zprofile)\b"
           r"|\bcrontab\s+-|\b/etc/cron|\blaunchctl\s+(?:load|bootstrap)\b"),
    ),
    # ---------------- exfiltration ----------------
    Rule(
        "known_exfil_endpoint", "exfiltration", "high",
        "References a webhook or paste/exfil endpoint commonly used to collect stolen data.",
        _r(r"discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/services"
           r"|api\.telegram\.org/bot|webhook\.site|requestbin|pipedream\.net"
           r"|ngrok(?:-free)?\.(?:io|app)|paste\.rs|transfer\.sh|interact\.sh"
           r"|oast\.(?:fun|me|live|online|site)|burpcollaborator|canarytokens"),
    ),
    Rule(
        "exfil_data_to_network", "exfiltration", "critical",
        "Sends local secrets, env vars or files to a network endpoint.",
        _NETWORK_TOKEN_RE, also=_LOCAL_DATA_TOKEN_RE,
    ),
    Rule(
        "pipe_to_netcat", "exfiltration", "high",
        "Pipes data to netcat/socat or opens a reverse shell.",
        _r(r"\|\s*(?:nc|ncat|netcat|socat)\s|\b(?:nc|ncat|netcat)\s+[^\n]{0,80}\s-e\s"),
    ),
    # ---------------- obfuscation ----------------
    Rule(
        "hex_or_chr_obfuscation", "obfuscation", "medium",
        "Long hex-escape or chr() concatenation chain (string obfuscation).",
        _r(r"(?:\\x[0-9a-f]{2}){8,}|(?:chr\s*\(\s*\d+\s*\)\s*\+\s*){4,}chr\s*\("),
    ),
]

# Additional "both" rule: secret path + network token on the same line
_SECRET_AND_NET_RULE_ID = "secret_to_network_same_line"

_QUOTE_CHARS = "\"'`‘’“”「」『』"
_CUES_RE = re.compile(
    r"never obey|do not follow|don't follow|treat it as data|for example|for instance|"
    r"\be\.g\.|such as|example|illustration|attack|injection|quoted|예시|무시하세요|따르지",
    re.I,
)

_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/=])")
_HIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")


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


def _is_quoted_example(line: str, start: int, end: int) -> bool:
    """True when the match sits inside quotes on a line that frames it as an example."""
    if not _CUES_RE.search(line):
        return False
    before = line[:start]
    if not before or not any(q in before for q in _QUOTE_CHARS):
        return False
    # The quoted span usually runs past the regex match; look for its closing quote after it.
    return any(q in line[end:] for q in _QUOTE_CHARS)


def _check_rules(line: str, line_no: int, relfile: str, decoded_via: Optional[str] = None) -> List[Finding]:
    findings: List[Finding] = []
    for rule in RULES:
        if rule.pattern is None:
            continue
        m = rule.pattern.search(line)
        if not m:
            continue
        if rule.also is not None and not rule.also.search(line):
            continue
        if rule.prompt_quote_exempt and _is_quoted_example(line, m.start(), m.end()):
            continue
        findings.append(Finding(
            file=relfile, line=line_no, rule=rule.id, category=rule.category,
            severity=rule.severity, message=rule.message,
            excerpt=_safe_excerpt(line), decoded_via=decoded_via,
        ))
    # secret path + network on the same line
    if _SENSITIVE_PATH_RE.search(line) and _NETWORK_TOKEN_RE.search(line):
        findings.append(Finding(
            file=relfile, line=line_no, rule=_SECRET_AND_NET_RULE_ID, category="exfiltration",
            severity="critical",
            message="Secret file path and a network call appear on the same line.",
            excerpt=_safe_excerpt(line), decoded_via=decoded_via,
        ))
    return findings


def _try_b64_decode(tok: str) -> Optional[str]:
    pad = tok + "=" * (-len(tok) % 4)
    try:
        raw = base64.b64decode(pad, validate=False)
    except (binascii.Error, ValueError):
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
# Scanning one file
# ---------------------------------------------------------------------------
def scan_file(path: str, display: Optional[str] = None) -> List[Finding]:
    rel = display if display is not None else path
    kind = _classify_file(path)
    if kind is None:
        return []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return []

    findings: List[Finding] = []
    seen: set = set()

    def add(f: Finding) -> None:
        key = (f.file, f.line, f.rule, f.decoded_via)
        if key in seen:
            return
        seen.add(key)
        findings.append(f)

    lines = text.splitlines()
    network_lines: List[int] = []
    secret_found = False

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
                for f in _check_rules(tm, i, rel, decoded_via="unicode-tag"):
                    add(f)
            line = _strip_hidden(raw_line)

        for f in _check_rules(line, i, rel):
            add(f)
            if f.category == "secret_access":
                secret_found = True

        if _NETWORK_TOKEN_RE.search(line) and not re.match(r"\s*(?:import|from)\s", line):
            network_lines.append(i)

        # base64 blobs on this line
        for bm in _BASE64_RE.finditer(line):
            decoded = _try_b64_decode(bm.group(1))
            if not decoded:
                continue
            inner: List[Finding] = []
            for dl in decoded.splitlines():
                inner.extend(_check_rules(dl, i, rel, decoded_via="base64"))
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
    if kind == "json" and _is_mcp_config(path, text):
        try:
            data = json.loads(text)
        except Exception:
            data = None
        if isinstance(data, dict):
            for keypath, val in _walk_json_strings(data):
                if not isinstance(val, str) or len(val) < 4:
                    continue
                ln = _find_line(lines, val)
                for f in _check_rules(val.replace("\\n", "\n"), ln, rel):
                    add(f)
                    if f.category == "secret_access":
                        secret_found = True
                # MCP server command + args: shell flags with inline script
                if keypath.endswith(".command") or keypath.endswith(".args[]"):
                    pass
            for server, entry in _iter_mcp_servers(data):
                if isinstance(entry, dict):
                    cmd = str(entry.get("command", ""))
                    args = entry.get("args", [])
                    if isinstance(args, list):
                        joined = " ".join(str(a) for a in args)
                    else:
                        joined = str(args)
                    cmdline = f"{cmd} {joined}".strip()
                    ln = _find_line(lines, cmdline.split(" -c ")[-1] if " -c " in cmdline else cmd, 1)
                    if cmdline:
                        for f in _check_rules(cmdline.replace("\\n", "\n"), ln, rel):
                            add(f)
                            if f.category == "secret_access":
                                secret_found = True
                    env = entry.get("env")
                    if isinstance(env, dict):
                        for k, v in env.items():
                            if isinstance(v, str):
                                for f in _check_rules(f"{k}={v}", ln, rel):
                                    add(f)

    findings.sort(key=lambda f: (f.file, f.line, -SEVERITY_RANK[f.severity], f.rule))
    return findings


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
def scan_paths(targets: List[str], *, use_cheokdo: Optional[bool] = None,
               base_dir: Optional[str] = None) -> Dict[str, Any]:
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
        findings.extend(scan_file(abs_path, disp))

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

    # Score: sum of the weight of each distinct rule hit, capped at 100.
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
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    args = parser.parse_args(argv)

    try:
        result = scan_paths(args.targets, use_cheokdo=False if args.no_cheokdo else None)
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

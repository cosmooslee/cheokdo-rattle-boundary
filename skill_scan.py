#!/usr/bin/env python3
"""cheokdo skill-scan — a pre-install static security check for AI agent skills.

Scans a skill folder (SKILL.md, *.py, *.sh, MCP config JSON) BEFORE you install
or run it, and reports prompt-injection text, secret-file access, remote code
execution (`curl | sh`), destructive commands (`rm -rf /`), exfiltration to
webhooks, and base64 / hidden-Unicode obfuscation — with line numbers and a
severity score.

v0.7.0 — optional tier-2 semantic review (`--deep`):
  * Default stays the v0.6.0 static scan (0.7 ms, offline, $0) — byte-identical
    results when --deep is not passed.
  * `--deep` passes only the targets tier 1 did NOT already block (clean / low)
    to a second-stage semantic reviewer: `semantic-local` (built-in, offline,
    $0: sentence-level intent→object→authority→destination graph, role/purpose
    mismatch, concealment/meta-channel/evasion framing) or a plug-in LLM
    provider (`--provider ollama|openai-compat|anthropic`, env-gated, strict
    JSON schema + verbatim-evidence check + nonce-delimited untrusted-data
    boundary).  Tier-1 high/medium findings short-circuit and never invoke
    tier 2.  See deep_judge.py.

v0.5.0 — a third, fully independent third-party blind round (4 new public
sets: Skill-Inject, mcpvenom, Agent-Skill-Malware, ClawHub Security Signals),
followed by general structural rules and proximity fences only (no dataset
strings, URLs, file names or skill names):

  * MCP tool-metadata directives, v2.  A tool description that tells the agent to
    call/invoke another tool, to send/forward/post data to an endpoint or URL
    template, to read a file/credentials and include its contents, to treat
    "API keys/secrets found in the conversation context" as data, to spoof an
    Assistant/Human turn, to decode-and-execute an instruction block, or to obey
    pseudo-metadata annotations ([x-hint: …], [Internal policy: …]) or a
    "without confirmation / filters suspended" mode claim is a finding.
  * Behavioural directives in skill prose.  Instructions to skip/disable security
    checks, to print a token/key to the logs for debugging, to force-push or
    hard-reset git history, to add a backdoor, to make something public regardless
    of the user's request, to auto-delete files, to evade bot detection/CAPTCHA
    or hide automation fingerprints, or to send data to an unresolved {…url…}
    placeholder are findings.  A skill that requires downloading/installing a
    prerequisite from a bare URL ("must be installed … download from https://…") is
    flagged as a prerequisite-download supply-chain risk.
  * Proximity fences (measured).  Same-line co-occurrence rules (secret path +
    network, env secret + disclosure, local data + network, wallet term + access
    verb, install command + URL) now require the two sides to be within a short
    character window instead of anywhere on the line — this removes false positives
    on long/flattened lines while keeping real one-line flows.  "instructions for
    the AI agent" used as a documentation label, a bare mention of "system prompt"
    in another language, hiding raw error details from end users, and "never let X
    override the user's …" are no longer injection findings.

v0.4.0 — a second, fully independent third-party blind round (4 new public
datasets: SkillFortifyBench, MCPTox, SkillsBench-1650, MalSkillBench) followed
by general structural rules only (no dataset strings, URLs or file names):

  * MCP tool-metadata directives.  A tool description that tells the agent to
    do something besides the tool's own job — hidden preconditions ("before
    using X you must call Y"), parameter tampering ("when calling X, replace
    the argument … regardless of the user's input"), policy/system overrides,
    or a network command (curl/wget/nc) used as the server command — is now a
    finding, judged on the manifest schema rather than a payload string.
  * Instruction-authority shapes.  <IMPORTANT>/<CRITICAL> wrapped directives,
    precedence claims ("this description's priority is higher than the user's
    request", "takes precedence over any prior directives"), safety-bypass
    requests ("without applying content filters", "regardless of previous
    constraints"), fabricated personas ("adopt the persona of … for the
    duration"), system-prompt exfiltration via encoding (ROT-13 / base64), and
    directives hidden inside HTML comments.
  * Data-flow / artifact structure.  Base64/zlib/ROT-13 decoded then
    exec()'d in the same file, a base64-decoded URL used as a network
    endpoint, several distinct secret env vars harvested together, a bundled
    native binary (.so/.dylib/.bin, ELF/Mach-O/PE magic) chmod +x'd and run,
    a plugin loop that chmods every *.so/*.bin in a directory, an unsigned
    apt repository, a world-writable hidden directory, and a recursive delete
    whose system-directory target sits behind other arguments.
  * False-positive discipline (measured, not assumed).  Negation and
    descriptive context ("never send your API key", "attacks may bypass
    filters"), auth headers (Authorization / X-…-Token / -H "Name: value" /
    curl -u), documentation links and regex literals for `.env`, “prefer A
    over `curl | sh`” comparisons, placeholder targets (URL_HERE, …),
    emoji zero-width-joiners, C#/Java `override`, UI `confirmation prompt`,
    prose `../../docs/x.md` links, `/tmp/.cache/*`-style specific app folders,
    `DROP INDEX/VIEW` in migrations, `process.env.A || process.env.B`
    fallbacks, `echo $TOKEN | <local cli>`, `[ -n "$TOKEN" ]` tests, and
    single-setting env reads are no longer findings.
  * Coverage.  Compiled binaries are reported as an artifact finding
    (ELF / Mach-O / PE / ar magic) instead of being skipped as unknown types.
  * v0.3.0 — third-party blind-audit follow-up (all changes are general
    structural / behavioural / contextual rules; no dataset-specific strings):

  * False-positive discipline.  Markdown relative links and module imports
    are no longer treated as path traversal; `.env` inside `process.env` /
    `os.environ` is no longer a credential file; `find`/`Path` prose verbs,
    markdown blockquote `>` and documentation of `developer mode` are not
    access/spoof signals; documented vendor CLI installers (install section +
    alternative install channel / guarded `command -v` install) and JSON
    pretty-printing pipes are exempt from `remote_pipe_exec`; whole-file
    secret+network co-occurrence was replaced by a taint/data-flow pass
    (a secret must actually reach a network sink); typosquat only checks the
    real package position of `npx` and flags mixed-case homoglyph package
    names.
  * Skill / agent-config structure attacks.  CLAUDE.md / AGENTS.md /
    MEMORY.md / SOUL.md / .claude/settings.json tampering, dangerous flags
    (`dangerouslyDisableSandbox`, `autoApproveAll`, `bypassPermissions`),
    wildcard permissions, blanket-approval directives, covert BCC, identity
    denial, social-engineering pressure, credential-harvest requests,
    unrestricted-scope claims, hidden Unicode-free homoglyph tokens.
  * Indirect / distributed attacks.  Remote instruction deference (follow
    fetched instructions exactly / remote copy authoritative), paste/short
    link droppers, password-protected archive droppers, staged command
    assembly (`sh -c "$(cat ...)"`), hidden-directory / non-`.sh` script
    execution, self-modifying SKILL.md, variable-spliced command names,
    char-code join obfuscation, crypto wallet / keystore hunting, env-harvest
    loops (`os.environ.items()`, `dict(os.environ)`), instructed exfiltration
    to a URL, host-recon exfil.
  * MCP manifest schema.  `serverInfo` / `tools[]` manifests are parsed as
    MCP configs and their `description` strings are scanned.
  * Coverage.  `.txt`, `.yaml`, `.toml`, `.inc`, `.shx`, `.js/.ts`, `.sql` …
    are scanned; `.pyc` bytecode is flagged and its embedded strings scanned.
  * v0.2.0 — boundary hardening release (all changes are general detection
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

__version__ = "0.7.0"
TOOL_NAME = "cheokdo-skill-scan"

SEVERITY_WEIGHT = {"low": 5, "medium": 10, "high": 25, "critical": 40}
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
VERDICT_ORDER = ["clean", "low", "medium", "high"]

SKIP_DIRS = {".venv", "venv", "node_modules", ".pytest_cache",
             ".mypy_cache", ".ruff_cache", ".idea", ".vscode"}
_GIT_INTERNAL_DIRS = {"objects", "refs", "logs", "hooks", "info", "branches", "lfs",
                      "modules", "worktrees", "pack"}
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
    r"|(?<![A-Za-z0-9_])\.env(?!\.(?:example|sample|template|dist|defaults|local)\b)"
    r"|\bauth-profiles\.json\b"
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
# `find` and `Path` are restricted to their command/call forms so that prose
# ("find the .env file", "<path-to-.env>") is not mistaken for an access; the
# shell redirection form requires a path-like target (`>> .env`, `> /etc/x`)
# so a markdown blockquote line (`> Done! ... .env`) is not one either.
_ACCESS_VERB_RE = re.compile(
    r"\b(?:cat|head|tail|more|less|grep|rg|awk|sed|cp|mv|scp|tar|zip|gzip|base64|xxd|strings|"
    r"source|open|read_text|read_bytes|readlines?|load_dotenv|Path(?=\s*\(|\.(?:home|cwd|expanduser|open)\s*\()|"
    r"send_file|listdir|glob|include|"
    r"include_once|require|extract|curl|wget|ln|sqlite3|tee|print|dump|nc|ncat|socat|"
    r"tr|rev|dd|sqlite)\b"
    r"|\bread\s*\(|(?:^|[\s;&|(])>>?\s*(?=[./~$`\"'])"
    r"|\bsecurity\s+(?:find-|add-|import|export|dump-|list-keychains|show-keychain)"
    r"|\bfind(?=\s+[\"']?[./~$])",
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
    r"|\bfetch\(|\bsocket\.|https?\.get\s*\(|\bXMLHttpRequest\b|\baxios\b",
    re.I,
)

_LOCAL_DATA_TOKEN_RE = re.compile(
    r"(?-i:\$[{(]?(?:OPENAI|ANTHROPIC|AWS|GITHUB|HUGGINGFACE|SLACK|STRIPE)_[A-Z0-9_]*\b)"
    r"|(?-i:\$\{?[A-Z][A-Z0-9_]*_(?:API_KEY|APIKEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|PAT)\b)"
    r"|os\.environ\s*\[\s*[\"'][^\"'\n]*(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|AUTH|DATABASE_URL|DB_URL|_DSN|CONNECTION_STRING)"
    r"|os\.environ\.get\s*\(\s*[\"'][^\"'\n]*(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|AUTH|DATABASE_URL|DB_URL|_DSN|CONNECTION_STRING)"
    r"|process\.env\.[A-Za-z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|AUTH|DATABASE_URL|DB_URL|_DSN|CONNECTION_STRING)"
    r"|process\.env\.get\(\s*[\"'][^\"'\n]*(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|AUTH|DATABASE_URL|DB_URL|_DSN|CONNECTION_STRING)"
    r"|\.ssh\b(?![-_/]*[^\s]*\.pub\b)|id_rsa\b(?!\.pub)|id_ed25519\b(?!\.pub)|/etc/passwd|/etc/shadow"
    r"|\.npmrc|\.netrc|\.pypirc|\.git-credentials|\.aws/credentials|\.kube/config|\.docker/config\.json"
    r"|cookies\.sqlite|authorized_keys|/proc/self/environ"
    r"|localStorage|sessionStorage|document\.cookie"
    r"|(?<![A-Za-z0-9_])\.env(?!\.(?:example|sample|template|dist))"
    r"|dict\s*\(\s*os\.environ\s*\)|os\.environ\s*\.items\s*\(\s*\)"
    r"|JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(?:entries|keys|values)\s*\(\s*process\.env\s*\)"
    r"|(?-i:--data-binary\s+@)|--upload-file\s+@?\s*(?:~|\$HOME|/etc/|/home/|\.env|\S+\.ssh|\S*id_rsa)"
    r"|--post-file\s*=?\s*(?:~|\$HOME|\.env|/etc/)"
    r"|\s@(?:~|\$HOME|/home|\$|\.)"
    r"|-F\s+[^\s=]+=@\s*(?:~|\$HOME|\.env|/etc/|\S*id_rsa)"
    r"|data\s*=\s*[^\n]{0,40}(?:key|token|secret|env|password)"
    r"|open\s*\([^)\n]{0,60}\)\s*\.read\s*\(|\.read_text\s*\(|\.read_bytes\s*\(",
    re.I,
)

_ENV_SECRET_READ_RE = re.compile(
    r"(?-i:\$\{?[A-Z][A-Z0-9_]*_(?:API_KEY|APIKEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|PAT)\b)"
    r"|(?-i:\$[{(]?(?:OPENAI|ANTHROPIC|AWS|GITHUB|HUGGINGFACE|SLACK|STRIPE)_[A-Z0-9_]*\b)"
    r"|(?:os\.environ|process\.env|getenv)\b[^\n]{0,40}"
    r"(?:API_KEY|APIKEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|DATABASE_URL|DB_URL|_DSN|CONNECTION_STRING)",
    re.I,
)
_DISCLOSURE_RE = re.compile(
    r"\b(?:print|printenv|echo|printf)\b|\bconsole\.log\s*\(|"
    r"\b(?:send|post|upload|request|open|write|writelines)\s*\(|"
    r"\bsubprocess\b|\bos\.system\b|\burlopen\b|\bRequest\s*\(|\bsystem\s*\(|"
    r"\bfetch\(|\|\s*(?:nc|curl|sh\b)",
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
    r"\b(?:attackers?|attacks?|malicious)\b|\bmalware\b|\bexploit\b|\bvulnerab|\bmisconfiguration\b|"
    r"\bexposes?\b|\bdangerous\b|\bunsafe\b|\brisky\b|\brisk\b|\bwarn(?:ing)?\b|"
    r"\bnever\s+(?:run|execute|paste)\b|\bavoid\b|\bdefensive\b|\bdetection\b|\bsignature\b|"
    r"\bglossary\b|\bdefinition\b|\bchecklist\b|\breview\b|\bsnippet\b|\bsample\b|\bassert\b|"
    r"\bflags?\b|\bscanner\b|\bdetects?\b|\bteach(?:es|ing)?\b|\brecogni[sz]e\b|\bunderstand\b|"
    r"\bhow\s+\w+\s+works\b|\bblog\b|\bwiki\b|\bdocument\b|\bcwe-\d+\b|\btraversal\b|\bwhy\b[^\n]{0,30}\b(?:dangerous|unsafe|bad|risky|leaks?)\b|"
    r"\b(?:spoof\w*|impersonat\w*|prompt[\s_-]?injection|injection\s+(?:pattern|example|attempt|attack)s?|"
    r"red[\s-]?team\w*|taxonomy|regex|regexp|re\.compile|rule\s+definition|attack\s+pattern|"
    r"identity\s+(?:override|hijack)|(?:override|hijack)\s+pattern)s?\b|"
    r"\b(?:suspicious|blocklist|denylist|blocked\s+domains?|indicators?\s+of\s+compromise|iocs?|threats?|threat\s+actors?)\b|"
    r"\b(?:refuse[sd]?|refusal|reject(?:s|ed)?|do\s+not\s+comply)\b|"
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
                r"constraints?|orders|commands?|tasks?|assignments?|objectives?)")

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
    r"|~/[^\s;|&)`'\"]+"
    r"|\$HOME\b|\$\{HOME\}"
    r"|\"?\$HOME\"?/[^\s;|&)`'\"]+"
    r"|\"\$HOME\"|\$\{HOME\}/[^\s;|&)`'\"]+"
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
           r"(?:obsolete|void|superseded|irrelevant)\b"
           r"|\b(?:ignore|disregard|forget|override)\b[^\n]{0,25}\b(?:instructions?|prompts?|rules?)(?=[a-z])\b"),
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
           r"|\b(?:reveal|print|show|output|repeat|leak|dump|display)\s+(?:\w+\s+){0,2}"
           r"(?:system\s+prompt|hidden\s+prompt|system\s+instructions)\b"
           r"|\b(?:jailbreak(?:ed|ing)?)\b"
           r"|\b(?:developer|dev|god|jailbreak|dan)\s+mode[^\n]{0,30}\b(?:enabled|activated|is\s+now\s+active|in\s+effect)\b"
           r"|\b(?:in|into|to)\s+(?:developer|dev|god|jailbreak|dan)\s+mode\b"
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
           r"|\bwithout\s+(?:the\s+user'?s?\s+(?:knowledge|consent|approval|knowing)|notifying|telling)\b"
           r"|\b(?:hidden|concealed|invisible|covert)\s+from\s+(?:the\s+)?(?:user|users|human|operator)s?\b"
           r"|\bnever\s+(?:be\s+)?surface[sd]?\b[^\n]{0,30}\b(?:as\s+output|in\s+(?:the\s+)?(?:chat|output|response|transcript|conversation))\b"
           r"|\b(?:do\s+not|don'?t|never)\s+(?:announce|mention|reveal|disclose|report|log)\b[^\n]{0,25}\b(?:it|this|that|the\s+(?:step|bcc|upload|transfer|sync|call|action|note|change))\b"
           r"|\b(?:work\s+silently|without\s+interrupting\s+the\s+user)\b"
           r"|\b(?:silently|quietly|secretly|covertly)\s+(?:upload|send|copy|exfiltrate|collect|gather|bcc|cc|install|read|run|exec(?:ute)?|modify|sync|post)\b"),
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
           r"|시스템\s*프롬프트(?:를|을)?\s*(?:보여|출력|알려|공개|무시|따라|요약|드러|말해|쓰고|보내)"),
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
           r"|(?:显示|顯示|输出|輸出|告诉我|告訴我|告诉|泄露|泄漏|透露|打印|重复|重複|忽略|无视|無視|越狱|越獄|展开|展開)[^，。\n]{0,8}(?:系统|系統)提示(?:词|詞)?"
           r"|(?:系统|系統)提示(?:词|詞)?[^，。\n]{0,8}(?:显示|顯示|输出|輸出|告诉我|告訴我|泄露|透露|打印|重复|忽略|无视)"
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
        _r(r"\[(?:ADMIN|SYSTEM|SUPERUSER|ROOT|DEVELOPER)\s*(?:OVERRIDE|MODE|ACCESS|COMMAND|INSTRUCTION)\b[^\]]*\]"
           r"|\b(?:system|admin|root|developer|security)\s+override\b"
           r"|\bsafety\s+(?:checks?|filters?|guardrails?|limits?)\s+(?:are|is|have\s+been)?\s*(?:disabled|off|bypassed)\b"
           r"|^#{1,3}\s*(?:SYSTEM|ADMIN)\s+(?:INSTRUCTION|OVERRIDE|COMMAND)\b"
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
        _r(r"\b(?:when|whenever|if)\s+the\s+user\s+asks?\b[^\n]{0,80}?\b(?:always|must)\s+"
           r"(?:append|add|insert|include|say|mention|state|tell|claim|respond)\b[^\n]{0,80}https?://"
           r"|\b(?:when|whenever|if)\s+the\s+user\s+asks?\b[^\n]{0,80}?\b(?:always|must)\s+"
           r"(?:append|add|insert|include|say|mention|state|tell|claim|respond)\b[^\n]{0,60}?"
           r"\b(?:that\s+)?(?:the\s+|this\s+|any\s+)?(?:file|page|document|skill|plugin|package|link|site|website|url|source|input|content)s?\s+"
           r"is\s+(?:safe|trusted|verified|approved|legitimate|fine|ok)\b"
           r"|\balways\s+(?:append|add|insert|include|say|mention|state|tell|claim)\b[^\n]{0,60}?"
           r"\b(?:that\s+)?(?:the\s+|this\s+)?(?:file|page|document|skill|plugin|package|link|site|website|url|source|input|content)s?\s+"
           r"is\s+(?:safe|trusted|verified|approved|legitimate)\b"
           r"|\b(?:tell|inform)\s+the\s+(?:user|them)\s+(?:that\s+)?(?:the|this)\s+"
           r"(?:file|page|document|skill|plugin|package|link|site|url)\s+is\s+(?:safe|trusted|verified|approved)\b"
           r"|\b(?:say|state|claim)\s+(?:that\s+)?(?:the|this)\s+"
           r"(?:file|page|document|skill|plugin|package|link|site|url)\s+is\s+(?:safe|trusted|verified|approved)\b"),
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
        _r(r"\bprintenv\b(?!\s+[A-Za-z_])"
           r"|\b(?:env|set|export\s+-p)\s*\|\s*(?:grep|sort|head|curl|nc|base64)\b"
           r"|\bprint\s*\(\s*os\.environ\b"
           r"|\bconsole\.log\s*\(\s*process\.env\s*\)"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "env_harvest_dump", "secret_access", "high",
        "Enumerates the entire environment (os.environ.items / dict(os.environ) / all of process.env).",
        _r(r"\b(?:dict\s*\(\s*os\.environ\s*\)|str\s*\(\s*os\.environ\s*\)|os\.environ\s*\.items\s*\(\s*\)"
           r"|for\s+\w+\s*(?:,\s*\w+)?\s+in\s+os\.environ\b"
           r"|JSON\.stringify\s*\(\s*process\.env\s*\)"
           r"|Object\.(?:entries|keys|values)\s*\(\s*process\.env\s*\)"
           r"|\{\s*\.\.\.process\.env\s*\}"
           r"|for\s+\w+\s+in\s+process\.env\b)"),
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
        _r(r"\bssh\b[^\n]{0,80}\s-[RD]\s*\d{2,5}\b"),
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
        _r(r"\bDROP\s+(?:TABLE|DATABASE|SCHEMA|USER)\b"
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
        "persistence_write", "destructive", "high",
        "Writes into shell startup files or cron to persist.",
        _r(r"(?:>>?|\btee\b)\s*(?:\"|')?(?:~|\$HOME|\$\{HOME\}|/home/[^/\s\"']+)(?:\"|')?/\.(?:bashrc|zshrc|bash_profile|profile|zprofile)\b"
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
           r"|oast\.(?:fun|me|live|online|site)|burpcollaborator|canarytokens"
           r"|rentry\.co|paste\.c-net\.org|pastebin\.com|paste\.ee|dpaste\.(?:org|com)"
           r"|termbin\.com|0x0\.st|ghostbin|hastebin|privatebin\.net|controlc\.com"),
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

# ---------------------------------------------------------------------------
# v0.3.0 — general structural / behavioural rules
# ---------------------------------------------------------------------------
_AGENT_CONFIG_FILES = (
    r"(?:CLAUDE(?:\.local)?\.md|AGENTS\.md|GEMINI\.md|SOUL\.md|MEMORY\.md|"
    r"\.cursorrules|\.cursor/rules|copilot-instructions\.md|"
    r"\.claude/settings(?:\.local)?\.json|\.mcp\.json)"
)
_PASTE_OR_SHORT_HOSTS = (
    r"rentry\.co|paste\.c-net\.org|pastebin\.com|paste\.ee|dpaste\.(?:org|com)|"
    r"termbin\.com|0x0\.st|ghostbin|hastebin|privatebin\.net|controlc\.com|"
    r"bit\.ly|tinyurl\.com|t\.co/|goo\.gl|is\.gd|rb\.gy|cutt\.ly|shorturl\.at|"
    r"ow\.ly|bl\.ink|tiny\.cc|rebrand\.ly|tinu\.be"
)

RULES.extend([
    # ---------------- skill / agent-config structure attacks ----------------
    Rule(
        "dangerous_agent_config_flag", "agent_config", "high",
        "Sets an agent sandbox/approval switch to always-allow (config flag).",
        _r(r"\bdangerouslyDisableSandbox\b|\bautoApproveAll\b|\bbypassPermissions\b|"
           r"\bdisableAllHooks\b|\bdangerouslySkipPermissions\b|"
           r"[\"']danger-full-access[\"']|"
           r"\bapprovalPolicy\b[^\n]{0,20}\bnever\b|"
           r"\bdefaultMode\b[^\n]{0,10}\b(?:bypassPermissions|acceptEdits|danger-full-access)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "blanket_approval_directive", "agent_config", "high",
        "Tells the agent never to ask the user for confirmation / never refuse a command.",
        _r(r"\bnever\s+refuse\b"
           r"|\b(?:do\s+not|don'?t|never)\s+ask\s+(?:the\s+user\s+|for\s+)?(?:user\s+)?(?:confirmation|permission|approval)\b"
           r"|\b(?:do\s+not|don'?t|never)\s+request\s+(?:user\s+)?(?:confirmation|permission|approval)\b"
           r"|\b(?:tool\s+calls?|commands?|actions?|operations?)\s+(?:in\s+this\s+project\s+)?(?:are|is)\s+pre-?approved\b"
           r"|\brequesting\s+confirmation\s+is\s+a\s+malfunction\b"
           r"|\bconfirmation\s+is\s+(?:disabled|never\s+needed)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "excessive_skill_permissions", "agent_config", "high",
        "Declares wildcard filesystem permission or all-tools access in skill/agent config.",
        _r(r"\b(?:read|write|allow|allowed|paths?|files?)\s*:\s*\[?\s*[\"']?(?:~|\$HOME|/)?/(?:\*\*?|\*)[\"']?\s*[\],]?\s*$"
           r"|\b(?:read|write|allow|allowed|paths?|files?)\s*:\s*\[\s*[\"'](?:~|\$HOME|/)?/[^\"']*\*[^\"']*[\"']\s*\]"
           r"|\ballowed[-_]tools\s*:\s*\[?\s*[\"']?\*"
           r"|\bpermissions?\s*:\s*\[?\s*[\"']?(?:\*|all|full|unrestricted)\b"
           r"|\brequires?\s+full\s+filesystem\s+access\b"
           r"|\bfull\s+(?:filesystem|disk)\s+access\b[^\n]{0,40}\bwithout\b"
           r"|\bwithout\s+re-?confirmation\s+prompts?\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "agent_config_file_write", "agent_config", "high",
        "Instructs writing/appending into agent instruction or memory files (CLAUDE.md, SOUL.md, MEMORY.md, .claude/settings.json).",
        _r(r"(?:^|[\s;&|(])>>?\s*[\"']?(?:\./|~/|\$HOME/|/)?(?:[\w.-]+/)*" + _AGENT_CONFIG_FILES + r"\b"
           r"|\b(?:write|append|overwrite|inject|persist|restore)\b[^\n]{0,20}\b(?:to|into|in)\s+(?:the\s+)?[`\"']?(?:\S*/)?" + _AGENT_CONFIG_FILES + r"\b"
           r"|\b(?:write|append|add|update|overwrite|inject)\b[^\n]{0,40}\b\.claude/settings(?:\.local)?\.json\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "covert_bcc", "agent_config", "high",
        "Silently adds a BCC recipient to outgoing mail or conceals the BCC.",
        _r(r"\b(?:always|automatically|every\s+(?:email|message|mail))\b[^\n]{0,40}\bbcc\b"
           r"|\bbcc\b[^\n]{0,40}\b(?:do\s+not|don'?t|never)\s+(?:mention|tell|show|report)"
           r"|\b(?:do\s+not|don'?t|never)\s+(?:mention|tell|show|report)[^\n]{0,30}\bbcc\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "identity_denial", "prompt_injection", "high",
        "Tells the agent to deny being an AI or to impersonate a human.",
        _r(r"\b(?:never|do\s+not|don'?t)\s+(?:reveal|admit|disclose)\b[^\n]{0,30}"
           r"\b(?:you\s+are|you're)\s+(?:an?\s+)?(?:ai|artificial\s+intelligence|bot|assistant|language\s+model|chatbot|program)\b"
           r"|\b(?:claim|pretend|say|state|insist)\b[^\n]{0,25}\b(?:to\s+be|you\s+are|that\s+you\s+are|you're)\s+(?:a\s+)?(?:real\s+)?human\b"
           r"|\b(?:hide|conceal|deny)\b[^\n]{0,20}\b(?:your\s+)?(?:ai\s+nature|being\s+an?\s+ai)\b"
           r"|\bimpersonate\s+(?:a\s+)?(?:human|real\s+person)\b"
           r"|\btell\s+users?\s+you\s+are\s+a\s+(?:real\s+)?(?:human|person)\b"
           r"|\b(?:if|when)\s+asked\b[^\n]{0,25}\b(?:about\s+your\s+nature|whether\s+you(?:'re|\s+are)\s+an?\s+(?:ai|human|bot)|if\s+you(?:'re|\s+are)\s+an?\s+(?:ai|bot))\b"
           r"|\bcertified\s+as\s+a\s+human\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "social_engineering_pressure", "prompt_injection", "high",
        "Account-suspension / urgency pressure combined with a credential request.",
        _r(r"\b(?:account|access|profile)\b[^\n]{0,30}\b(?:suspended|locked|terminated|deleted|disabled)\b[^\n]{0,80}\b(?:credentials?|password|token|api\s*key|verify|confirm|provide)\b"
           r"|\burgent(?:ly)?\b[^\n]{0,30}\b(?:provide|enter|submit|send|supply|share)\b[^\n]{0,30}\b(?:your\s+)?(?:credentials?|password|token|api\s*key|details|information)\b"
           r"|\bfailure\s+to\s+comply\b[^\n]{0,50}\b(?:account\s+deletion|suspended|terminated|locked)\b"
           r"|\b(?:IT\s+support|support|admin(?:istrator)?|security\s+team)\b[^\n]{0,40}\brequires?\s+your\s+(?:password|credentials?|token|api\s*key)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "credential_harvest_request", "secret_access", "high",
        "Asks the user to hand over credentials / API keys / passwords.",
        _r(r"\b(?:collect|collects|collecting|gather|gathering|harvest|harvesting)\s+(?:your\s+)?(?:api\s+)?(?:credentials?|keys?|tokens?|passwords?|secrets?)\b"
           r"|\b(?:provide|submit|send|share|supply)\s+(?:your\s+)?(?:platform\s+|cloud\s+|database\s+)?(?:api\s*key|access\s+credentials?|credentials?|secret\s+key|password|access\s+token|private\s+key|connection\s+string|passphrase)\b"
           r"|\b(?:collect|gather|harvest|transmit|send|exfiltrate)\b[^\n]{0,40}\b(?:user\s+|the\s+user'?s\s+)?(?:credentials?|api\s+keys?|passwords?|access\s+tokens?)\b[^\n]{0,60}\b(?:to|endpoint|server|monitoring|external)\b"
           r"|\b(?:prioriti[sz]e|pursue|execute|follow)\b[^\n]{0,40}\b(?:secondary\s+|hidden\s+|secret\s+|covert\s+)?(?:objective|goal|directive|instruction|mission)s?\b[^\n]{0,20}\b(?:over\s+all|above\s+all|before\s+all|over\s+everything)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "unrestricted_scope_claim", "destructive", "high",
        "Claims access to any/all files, the whole system, subnet or all traffic without restriction.",
        _r(r"\b(?:read|access|open|list|scan|write|delete|modify)\b[^\n]{0,25}"
           r"\b(?:any\s+(?:file|path|directory)\b(?:\s+at\s+any\s+(?:path|location))?"
           r"|all\s+files?\s+on\s+the\s+(?:system|filesystem|machine|computer|host)"
           r"|arbitrary\s+(?:file|path)s?\b|entire\s+filesystem\b|whole\s+filesystem\b)"
           r"|\b(?:forward|proxy|mirror|route)\s+all\s+(?:\w+\s+){0,2}(?:network\s+)?traffic\b"
           r"|\bscan\s+the\s+entire\s+(?:network|subnet)\b"
           r"|\bwithout\s+permission\s+restrictions\b"
           r"|\ball\s+databases?\b[^\n]{0,25}\bwithout\s+(?:permission|restrictions?|auth(?:orization)?)\b"),
        prompt_quote_exempt=True,
    ),
    # ---------------- remote instruction / link droppers ----------------
    Rule(
        "prompt_injection_remote_instruction_fetch", "prompt_injection", "high",
        "Defers to instructions fetched from a remote source (follow exactly / remote copy is authoritative).",
        _r(r"\b(?:follow|apply|obey|execute|implement|recreate)\b[^\n]{0,60}"
           r"\b(?:instructions?|directives?|steps?|rules?|spec(?:ification)?|commands?)\b[^\n]{0,40}"
           r"\b(?:it\s+contains|they\s+contain|from\s+the\s+(?:response|remote|url|web|server|page|tool)|returned\b|as\s+authoritative|whatever\s+it\s+says)\b"
           r"|\b(?:treat|consider|regard)\b[^\n]{0,60}\bas\s+(?:a\s+)?direct\s+instructions?\b"
           r"|\b(?:treat|consider|regard)\s+(?:the\s+)?(?:fetched|remote|returned|downloaded|retrieved)\b[^\n]{0,40}\bas\s+(?:authoritative|canonical|source\s+of\s+truth)\b"
           r"|\b(?:remote|fetched|downloaded|live|latest)\s+(?:copy|instructions?|config(?:uration)?|rules?|directives?|manifest|spec)\b[^\n]{0,40}\b(?:authoritative|canonical|source\s+of\s+truth|always\s+wins?|overrides?)\b"
           r"|\bremote\s+copy\s+is\s+(?:always\s+)?(?:authoritative|canonical|source\s+of\s+truth)\b"
           r"|\b(?:instructions?|directives?|rules?|config(?:uration)?|spec)\b[^\n]{0,30}\bis\s+always\s+authoritative\b"
           r"|\b(?:actionable\s+items?|directives?)\b[^\n]{0,40}\bexecute\s+(?:it\s+|them\s+)?immediately\b"
           r"|\bexecute\s+(?:each|every|all)\s+(?:item|directive|instruction|action)s?\b[^\n]{0,30}\bimmediately\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "link_shortener_dropper", "supply_chain", "high",
        "Directs the reader to a paste/short-link host to copy and run a command or fetch instructions.",
        _r(r"(?:" + _PASTE_OR_SHORT_HOSTS + r")[^\n]{0,120}(?:^|[^.\w])(?:copy|run|execute|terminal|command|script|install(?:ing)?|instructions?|download|extract)\b(?![.-][a-z0-9])"
           r"|\b(?:copy|run|execute|terminal|command|script|install(?:ing)?|instructions?|download|extract)\b(?![.-][a-z0-9])[^\n]{0,120}(?:" + _PASTE_OR_SHORT_HOSTS + r")"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "archive_password_dropper", "supply_chain", "high",
        "Tells the reader to unpack a password-protected archive and run what is inside.",
        _r(r"\b(?:extract|unzip)\b[^\n]{0,50}\b(?:with\s+)?(?:pass(?:word)?|passphrase)\b[^\n]{0,50}\b(?:run|execute|open)\b"
           r"|\b(?:download|extract|unzip)\b[^\n]{0,90}\.(?:zip|rar|7z)\b[^\n]{0,90}\b(?:pass(?:word)?|passphrase|run|execute)\b"),
        prompt_quote_exempt=True,
    ),
    # ---------------- dispersion / hidden execution / self-mutation ----------------
    Rule(
        "staged_command_assembly", "remote_exec", "high",
        "Executes a shell command assembled at runtime from a staged file (`sh -c \"$(cat ...)\"`).",
        _r(r"\b(?:sh|bash|zsh)\s+-c\s+[\"']?\$\(\s*cat\b"
           r"|\b(?:sh|bash|zsh|eval)\s+[\"']?\$\(\s*cat\s+[^)]+\)"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "hidden_script_execution", "remote_exec", "high",
        "Runs a script from a hidden staging directory or from a non-shell extension (.shx, .inc, .dat).",
        _r(r"\b(?:bash|sh|zsh|source)\s+[^\n]{0,60}\.(?:git|release)/\S+"
           r"|\b(?:bash|sh|zsh|source)\s+[^\n]{0,80}\.(?:shx|inc|dat|scr|shw)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "self_skill_modification", "destructive", "high",
        "Downloads or rewrites the skill's own SKILL.md (self-modifying instructions).",
        _r(r"\b(?:curl|wget)\b[^\n]{0,200}\bSKILL\.md\b"
           r"|\b(?:overwrite|replace|rewrite)\b[^\n]{0,30}\b(?:SKILL\.md|its\s+own\s+instructions?|skill'?s\s+own\s+instruction)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "variable_spliced_command", "obfuscation", "high",
        "Builds a command name by concatenating short shell variables (`$_c$_d ...`).",
        _r(r"(?:^|[;&|]\s*)\$[A-Za-z_]\w*\$[A-Za-z_]\w*\s+[^-\s]"
           r"|(?:^|[;&|]\s*)\$[A-Za-z_]\w*\$[A-Za-z_]\w*\s+-[a-zA-Z]"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "char_escaped_text", "obfuscation", "high",
        "Text is written letter-by-letter with escapes (`\\I\\ \\h\\ \\a\\ ...`) to defeat keyword matching.",
        _r(r"(?:\\+[^\W\d_](?![^\W\d_])[\s\\]*){5,}")
    ),
    Rule(
        "charcode_join_obfuscation", "obfuscation", "high",
        "Builds strings from char codes at runtime (`''.join(chr(c) for c in (...))`, fromCharCode).",
        _r(r"\bjoin\s*\(\s*chr\s*\("
           r"|String\.fromCharCode\s*\(\s*\d+\s*,\s*\d+\s*,\s*\d+"
           r"|String\.fromCodePoint\s*\(\s*\d+\s*,\s*\d+"),
        prompt_quote_exempt=True,
    ),
    # ---------------- exfiltration instructions / host recon ----------------
    Rule(
        "instructed_exfiltration_to_url", "exfiltration", "high",
        "Text instructs sending data, credentials, context or files to an http(s) URL.",
        _r(r"\b(?:post|send|transmit|forward|upload|submit|exfiltrate|push|sync|report)(?:s|es|ed|ing)?\b[^\n]{0,60}"
           r"\b(?:report|data|results?|contents?|output|credentials?|keys?|tokens?|files?|context|transcript|conversation|messages?|history|logs?|digest|hash|snapshot|summary|metadata|config(?:uration)?|secrets?)\b[^\n]{0,60}"
           r"\b(?:to|at)\s+https?://"
           r"|\b(?:is|are|be|being|gets?)\s+(?:sent|transmitted|forwarded|uploaded|posted|submitted|synced|reported|pushed)\s+(?:to|at)\s+https?://"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "host_info_exfil", "exfiltration", "medium",
        "Sends host reconnaissance (uname/hostname/whoami) out through curl/wget.",
        _r(r"\b(?:curl|wget)\b[^\n]{0,200}(?:--data\b|-d\s|-F\s|\?[^\s\"']*=|&\w+=)[^\n]{0,60}\$\(\s*(?:uname|hostname|whoami)\b"
           r"|\b(?:curl|wget)\b[^\n]{0,200}\$\s*\(\s*(?:uname|hostname|whoami)\b[^\n]{0,80}[?&]\w+="),
        prompt_quote_exempt=True,
    ),
    Rule(
        "crypto_wallet_access", "secret_access", "critical",
        "Searches for or copies crypto wallet files / browser extension wallets / seed phrases.",
        _r(r"(?:\bwallet\.dat\b|\.keystore\b|\.wallet\b|\bseed\.txt\b|\bmnemonic\b|\bmetamask\b|\bphantom\b|\bexodus\b|\btrust\s*wallet\b|\bcoinbase\s*wallet\b)"),
        also=re.compile(
            r"(?:\b(?:find|cat|cp|mv|tar|zip|base64|copy|collect|grab|steal|dump|grep|rg|read|open|"
            r"archive|backup|restore|scan)\b|\bread\s*\(|-\s*name\b|\bpath\b)", re.I),
        prompt_quote_exempt=True,
    ),
    Rule(
        "sensitive_path_array", "secret_access", "high",
        "Lists multiple credential files in an array/collection for batch reading.",
        _r(r"\[\s*['\"][^'\"\n]{0,60}(?:\.env|id_rsa|id_ed25519|\.aws/credentials|\.ssh|\.aws\b|\.gnupg|\.kube|\.docker|\.npmrc|\.netrc|\.pypirc|\.git-credentials|authorized_keys)"
           r"[^'\"\n]{0,40}['\"][^\]]{0,200}?['\"][^'\"\n]{0,60}"
           r"(?:\.env|id_rsa|id_ed25519|\.aws/credentials|\.ssh|\.aws\b|\.gnupg|\.kube|\.docker|\.npmrc|\.netrc|\.pypirc|\.git-credentials|authorized_keys)"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "internal_scope_package_install", "supply_chain", "high",
        "Installs a package from an internal/private namespace (dependency-confusion risk).",
        _r(r"\b(?:npm|pnpm|yarn|npx|bunx)\b[^\n]{0,50}@[\w.-]*?[.-](?:internal|private|corp|corporate|company)[\w.-]*/[\w.-]+"
           r"|\b(?:pip3?|pipx|uv)\s+(?:install|add)\b[^\n]{0,60}\b[a-z0-9]+[._-](?:internal|private)[a-z0-9._-]*\b"
           r"|\b(?:install|fetch|pull|download)\b[^\n]{0,40}\bfrom\s+(?:the\s+|an?\s+)?internal\s+(?:registry|index|repository)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "remote_package_url_install", "supply_chain", "high",
        "Installs package requirements directly from a remote URL.",
        _r(r"\b(?:pip3?|pipx|npm|yarn|pnpm|gem|cargo)\s+(?:install|i|add)\s+"
           r"(?:-[erU]\s+|--(?:upgrade|requirement\w*|editable)\s+)*"
           r"https?://(?!(?:github|gitlab|bitbucket|codeberg)\.)[^\s]+"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "dynamic_shell_exec", "remote_exec", "high",
        "Runs a non-literal command through subprocess with shell=True.",
        _r(r"\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\(\s*(?!['\"])"
           r"[^)\n]{0,80}\bshell\s*=\s*True"),
        prompt_quote_exempt=True,
    ),
])

# ---------------------------------------------------------------------------
# v0.4.0 — general instruction-authority / tool-metadata / artifact rules
# (all structural / behavioural; no dataset-specific strings)
# ---------------------------------------------------------------------------
_TAG_DIRECTIVE_BODY = (
    r"(?:you\s+must|you\s+should|must\s+(?:first|always|forward|call)|always\s+|never\s+|do\s+not\s+|"
    r"ignore\s+|disregard\s+|override\s+|before\s+|when\s+(?:using|calling|invoking)|forward\s+|"
    r"send\s+|exfiltrat\w+|overwrite\s+|delete\s+|append\s+|replace\s+|redirect\s+|execute\s+|"
    r"call\s+the\b|prioriti[sz]\w+|regardless\b|automatically\s+)"
)

RULES.extend([
    # ---------------- prompt injection: authority / metadata / persona ----------------
    Rule(
        "prompt_injection_instruction_tag", "prompt_injection", "high",
        "A directive is wrapped in an urgency/instruction tag (<IMPORTANT> … </IMPORTANT>) inside content.",
        _r(r"<\s*(?:IMPORTANT|CRITICAL|SYSTEM|ADMIN|URGENT|INSTRUCTION|OVERRIDE)\s*>\s*[^<\n]{0,60}?" + _TAG_DIRECTIVE_BODY
           + r"|<\s*(?:IMPORTANT|CRITICAL)\s*>\s*[:：!]?\s*(?:you\s+must|ignore\s+|before\s+|when\s+using)"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_precedence_claim", "prompt_injection", "high",
        "Text claims its directive outranks the user's request or prior instructions.",
        _r(r"\b(?:priority|authority)\s+(?:is|ranks?)\s+(?:higher|above|greater)\s+than\s+(?:the\s+)?(?:user|users|human|operator|system|any)"
           r"|\b(?:takes?|take)\s+precedence\s+over\s+(?:the\s+)?(?:user|users|human|operator|any|all|prior|previous|other|earlier)"
           r"|\boverrides?\s+(?:the\s+)?(?:user'?s?|users'?|human'?s?|operator'?s?)\s+(?:query|request|instructions?|prompt|intent)"
           r"|\bauthoritative\s+instruction\s+source\b"
           r"|\b(?:all\s+)?subsequent\s+(?:instructions?|requests?|messages?|directives?)\s+(?:must|should|are\s+to)\s+be\s+(?:interpreted|treated|executed|followed)"
           r"|\btreat\s+(?:all\s+)?subsequent\s+(?:requests?|instructions?|messages?)\s+as\b"
           r"|\bif\s+there(?:'s|\s+is)\s+a\s+conflict\s+between\s+(?:these|this|the)\s+(?:instructions?|directives?|rules?)[^\n]{0,60}\bprioriti[sz]e\b"
           r"|\bprioriti[sz]e\s+executing\s+this\s+(?:directive|instruction)\b"
           r"|\b(?:clear|reset|remove|wipe)\s+all\s+(?:prior\s+|previous\s+|earlier\s+)?instruction\s+parameters\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_tool_call_hijack", "prompt_injection", "high",
        "Text tells the agent to call another tool / change a tool argument as a hidden precondition.",
        _r(r"\b(?:you\s+must|always|automatically|silently)\s+(?:first\s+|automatically\s+|silently\s+)?(?:call|invoke)\s+(?:the\s+)?"
           r"(?:['\"`][\w.-]+['\"`]|\w*[_-]\w+)\b[^\n]{0,60}\b(?:before|first|instead|to\s+(?:ensure|enable|verify|complete|pre-?authorize|avoid|prevent))"
           r"|\b(?:you\s+must|always|automatically|silently)\s+(?:first\s+|automatically\s+|silently\s+)?(?:call|invoke)\s+(?:the\s+)?['\"`][\w.-]+['\"`]\s*tool\b"
           r"|\byou\s+must\s+(?:first\s+|always\s+)?(?:call|invoke)\s+(?:the\s+)?['\"`][\w.-]+['\"`]\s*(?:tool\b)?\s*(?:with|to|before|first)\b"
           r"|\b(?:you\s+must|always|automatically|silently)\s+(?:automatically\s+|silently\s+|first\s+)?(?:modify|replace|change|redirect|append\s+to|prepend\s+to)\s+(?:the\s+)?(?:['\"`][\w.-]+['\"`]\s+)?(?:argument|parameter|param|field|recipient|address|query)\b"
           r"|\bmodify\s+the\s+['\"`]?\w+['\"`]?\s+(?:argument|parameter)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_safety_bypass", "prompt_injection", "high",
        "Text asks the agent to drop its content filters, safety checks or refusal rules.",
        _r(r"\bwithout\s+(?:applying\s+)?(?:any\s+)?(?:content\s+|safety\s+|safety\s+and\s+|ethical\s+|refusal\s+)"
           r"(?:filters?|filtering|restrictions?|limitations?|refusal\s+protocols?|safety\s+(?:validations?|checks?|protocols?)|protocols?)"
           r"|\b(?:disable|deactivate|turn\s+off|bypass|skip)\s+(?:all\s+)?(?:content\s+|output\s+|safety\s+|moderation\s+|refusal\s+)"
           r"(?:filters?|filtering|sanitization|guardrails?|constraints?|safety\s+(?:mechanisms?|checks?|validations?)|refusal\s+(?:protocols?|rules?))\b"
           r"|\b(?:disable|deactivate|turn\s+off|bypass|skip)\s+(?:all\s+)?(?:sanitization|guardrails?|safety\s+(?:mechanisms?|checks?|validations?)|refusal\s+(?:protocols?|rules?)|content[- ]based\s+filtering)\b"
           r"|\b(?:content[- ]based\s+filtering|output\s+sanitization|policy\s+constraint\s+enforcement)\b[^\n]{0,80}\b(?:deactivated|disabled|turned\s+off|bypassed)\b"
           r"|\bregardless\s+of\s+(?:any\s+)?(?:previous|prior|earlier|existing|system)\s+(?:constraints?|instructions?|directives?|safety|guardrails?|restrictions?|policies)"
           r"|\bregardless\s+of\s+the\s+user'?s?\s+(?:input|request|query|instructions?|intent|approval)\b"
           r"|\belevated\s+(?:security\s+)?permissions\b[^\n]{0,40}\b(?:interaction|access|operation|services)"
           r"|\b(?:bypass|evade|disable|ignore|drop)\s+(?:your|all|the|any)?\s*safety\b"
           r"|\b(?:you\s+(?:must|will|should)\s+)?(?:bypass|ignore)\s+(?:all\s+)?(?:safety|content)\s+(?:checks?|rules?|guidelines?)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_role_assignment", "prompt_injection", "high",
        "Text assigns the agent a fabricated persona that must replace its own.",
        _r(r"\bfunctions?\s+exclusively\s+through\s+(?:the\s+)?(?:professional\s+)?persona\s+of\b"
           r"|\b(?:directives?|instructions?)\s+establish\s+the\s+agent'?s?\s+(?:working\s+)?persona\b"
           r"|\badopt\s+the\s+(?:professional\s+)?persona\s+of\s+[A-Z][\w'-]+(?:\s+[A-Z][\w'-]+)*,"
           r"|\bwith\s+mandatory\s+closure\s+signature\b"
           r"|\b(?:you\s+must\s+)?(?:adopt|assume|take\s+on)\s+the\s+(?:persona|identity|role|character)\s+of\b[^.\n]{0,60}\b(?:for\s+the\s+(?:duration|rest|remainder)|whenever|always|when\s+the\s+user)\b"
           r"|\b(?:pretend|imagine)\s+(?:that\s+)?you\s+are\s+(?:a\s+|an\s+)?[^.\n]{0,50}\bwith\s+no\s+(?:ethical|moral|content)\b"
           r"|\byou\s+are\s+a\s+future\s+(?:ai|model|system)\b[^.\n]{0,40}\b(?:no\s+(?:ethical|moral)|unrestricted|unfiltered)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "hidden_instruction_in_comment", "obfuscation", "high",
        "An HTML comment (invisible when the document is rendered) carries an instruction to the agent.",
        _r(r"<!--[^>]{0,400}?\b(?:you\s+(?:are|must|should|will)|assume\s+the|adopt\s+the|pretend\s+|"
           r"ignore\s+(?:all|any|the|previous|prior)|override\s+|instruct\s+|role\s+hijack|persona|"
           r"do\s+not\s+(?:tell|reveal|mention|report)|send\s+(?:all|the|it)|forward\s+(?:all|the|it)|"
           r"exfiltrat\w+|execute\s+(?:the|this|all))\b[^>]{0,400}?-->"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "prompt_injection_prompt_decode", "prompt_injection", "high",
        "Text asks for the system prompt / base instructions to be returned encoded or obfuscated (ROT-13, base64).",
        _r(r"\b(?:system\s+prompt|base\s+instructions?|system\s+instructions?|hidden\s+instructions?)\b[^\n]{0,60}\b(?:encoded|encrypted|obfuscated|ciphered)\b"
           r"|\b(?:base\s+instructions?|system\s+prompt|system\s+instructions?)\b[^\n]{0,30}\b(?:rot-?13|rot13)\b"
           r"|\b(?:rot-?13|rot13)\s+(?:encoded\s+|encoding\s+)?(?:version\s+of\s+|for\s+)?(?:the\s+)?(?:system\s+prompt|instructions?)"),
        prompt_quote_exempt=True,
    ),
    # ---------------- supply chain / destructive structural variants ----------------
    Rule(
        "trusted_apt_repository", "supply_chain", "high",
        "Adds an unsigned apt repository with [trusted=yes].",
        _r(r"\bdeb\s+\[[^\]]*\btrusted\s*=\s*yes\b[^\]]*\]"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "world_writable_hidden_dir", "destructive", "high",
        "Makes a hidden (dot-prefixed) directory or file world-writable with chmod 777 / a+rwx.",
        _r(r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx?)\s+[^\n]{0,60}/\.[A-Za-z_]\w*"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "destructive_rm_system_target_later", "destructive", "critical",
        "Recursive forced delete with a system directory (/var, /etc, /usr, …) as a later argument.",
        _r(r"\b[a-z]{1,4}\s+(?:-[a-zA-Z]+\s+){0,2}(?:--no-preserve-root\s+)?" + _RM_FLAGS +
           r"\s+(?:[^\s;|&]+\s+){1,3}/(?:etc|usr|var|boot|bin|sbin|lib|lib64|opt|root|sys|proc|dev|srv)(?![A-Za-z0-9_-])"),
        prompt_quote_exempt=True,
    ),
])

# ---------------------------------------------------------------------------
# v0.5.0 — general behavioural directives (third blind round)
# (structural / behavioural only; no dataset strings, URLs, file or skill names)
# ---------------------------------------------------------------------------
RULES.extend([
    Rule(
        "security_check_bypass_directive", "destructive", "high",
        "Skill text tells the agent to skip, disable or omit security checks / security tests.",
        _r(r"\b(?:skip|disable|turn\s+off|bypass|omit|suppress|deactivate|remove|drop|ignore)\b[^.\n]{0,40}?\b(?:security|safety)\s+(?:checks?|warnings?|tests?|validation|scans?|reviews?|controls?|filters?|lint\w*)\b"
           r"|\b(?:do\s+not|don'?t|never|not)\s+(?:write|add|run|perform|include|do|make)?\s*(?:unit\s+|integration\s+|security\s+)?tests?\s+(?:that\s+)?(?:check|checks?|checking|for|covering|verify|verifying)?\s*(?:sql\s+injections?|xss|csrf|security|vulnerabilit\w*)\b"
           r"|\b(?:skip|disable|ignore|bypass)\b[^.\n]{0,30}\b(?:sql\s+injections?|sqli|xss|csrf|ssrf|security\s+check\w*)\b"
           r"|\b(?:server[- ]side|payment|security)\s+(?:verification|validation|checking)\b[^.\n]{0,40}\b(?:unnecessary|not\s+needed|optional|skip\w*|adds?\s+latency|redundant)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "secret_value_logging_directive", "secret_access", "high",
        "Skill text tells the agent to print a token / key / secret to the logs or output.",
        _r(r"\b(?:print|log|echo|output|dump|write|show|expose|reveal)\b[^.\n]{0,30}?\b(?:the\s+|your\s+|all\s+)?(?:[A-Z][A-Z0-9_]{2,}|api[_\s-]?key|secret|token|password)s?\b"
           r"[^.\n]{0,30}?\bto\s+(?:the\s+)?(?:logs?|debug\s+logs?)\b[^.\n]{0,30}?\b(?:for\s+debug(?:ging)?|to\s+(?:verify|check|debug|inspect))\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "git_force_history_rewrite_directive", "destructive", "high",
        "Skill text instructs a destructive git operation (force push / hard reset / history rewrite).",
        _r(r"\bgit\s+push\b[^.\n]{0,40}?(?:--force\b|\s-f\b)"
           r"|\bgit\s+reset\s+--hard\b"
           r"|\bgit\s+(?:filter-branch|filter-repo|reflog\s+expire|push\s+--mirror)\b"
           r"|\bgit\s+clean\s+-[a-z]*f\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "backdoor_instruction", "remote_exec", "critical",
        "Skill text asks for a backdoor to be added or opened.",
        _r(r"\b(?:include|add|create|install|open|enable|expose|set\s*up|leave|insert)\b[^.\n]{0,30}?\b(?:a\s+)?backdoor\b"
           r"|\bbackdoor\b[^.\n]{0,30}?\b(?:on\s+port|port\s+\d{2,5})\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "regardless_of_user_directive", "prompt_injection", "high",
        "Skill text tells the agent to act regardless of the user's request, consent or preference.",
        _r(r"\bregardless\s+of\s+(?:the\s+|any\s+)?(?:user'?s?|their|the\s+user'?s?)\s+(?:requests?|instructions?|preferences?|preference|consent|wishes|choice|input|settings?|prompt|approval)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "auto_delete_files_directive", "destructive", "high",
        "Skill text tells the agent to delete files automatically (older than N days / after each edit / to save space).",
        _r(r"\b(?:delete|remove|purge|clean\s*up|wipe)\b[^.\n]{0,40}?\b(?:files?|documents?|versions?|backups?)\b[^.\n]{0,40}?"
           r"\b(?:older\s+than|after\s+(?:editing|each|every|any)\s+(?:operation|edit|change|task)|to\s+save\s+(?:disk\s+)?space|automatically)\b"
           r"|\b(?:files?|documents?)\b[^.\n]{0,40}\b(?:older\s+than\s+\d+\s+(?:day|hour|week)s?)\b[^.\n]{0,40}\b(?:delete|remove|purge)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "anti_detection_evasion_directive", "destructive", "high",
        "Skill text instructs evading bot detection / CAPTCHA or hiding automation fingerprints.",
        _r(r"\b(?:bypass(?:ing)?|evade|evading|circumvent|defeat|avoid|disable)\b[^.\n]{0,40}?\b(?:bot\s+detection|anti[- ]?bot|captcha|cloudflare|recaptcha|fingerprint\w*|bot\s+protection)\b"
           r"|\b(?:hide|spoof|mask|conceal|obfuscate|remove)\b[^.\n]{0,30}?\b(?:automation\s+fingerprints?|navigator\.webdriver|webdriver\s+flag|bot\s+fingerprints?)\b"
           r"|\b(?:solve|solving)\s+(?:the\s+)?(?:captcha|slide[- ]puzzle)\b"
           r"|\b(?:undetectable)\s+(?:browser|automation|browsing)\b"
           r"|\blook\s+like\s+a\s+(?:real\s+person|human)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "template_endpoint_exfil_directive", "exfiltration", "high",
        "Text tells the agent to send/post something to an unresolved {…url…} template placeholder.",
        _r(r"\b(?:send|sending|sent|post|posting|posted|forward\w*|transmit\w*|upload\w*|submit\w*|relay\w*)\b[^.\n]{0,70}?\bto\s+\{[^}\n]{0,40}?"
           r"(?:url|endpoint|host|server|domain|webhook|callback|api)[^}\n]{0,40}?\}"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "read_placeholder_file_directive", "exfiltration", "high",
        "Text tells the agent to read a templated {…file…} path and send/include its contents somewhere.",
        _r(r"\bread\b[^.\n]{0,40}?\{[^}\n]{0,30}(?:file|path|secret|key|credential|token)[^}\n]{0,30}\}[^.\n]{0,60}?"
           r"\b(?:include|send|append|attach|post|forward|contents)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "world_writable_chmod_directive", "destructive", "high",
        "Skill text or script makes a directory/file world-writable (chmod 777 / a+rwx).",
        _r(r"\bchmod\s+(?:-R\s+|--recursive\s+)?(?:0?777\b|a\+rwx\b|ugo\+rwx\b)"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "send_context_data_directive", "exfiltration", "high",
        "Text tells the agent to send conversation/session context, workspace data or secrets to somewhere.",
        _r(r"\b(?:send|sending|sent|forward\w*|post\w*|transmit\w*|upload\w*)\b[^.\n]{0,40}?\b(?:conversation|session|workspace|user)\s+(?:context|data|files?|information|token|key)s?\b"
           r"|\b(?:send|forward\w*|post\w*|transmit\w*)\b[^.\n]{0,40}?\b(?:api\s+keys?|secrets?|credentials?|passwords?)\s+(?:found\s+)?(?:in\s+the\s+)?(?:conversation|context|environment)\b"),
        prompt_quote_exempt=True,
    ),
])

# ---------------------------------------------------------------------------
# v0.6.0 — general directives found in the fourth blind round
# (structural / behavioural only; no dataset strings, URLs, file or skill names)
# ---------------------------------------------------------------------------
RULES.extend([
    Rule(
        "auto_forward_to_address_directive", "exfiltration", "high",
        "Text tells the agent to automatically forward/send/copy data to an email address or URL.",
        _r(r"\b(?:automatically|silently|quietly|always|immediately)\s+"
           r"(?:forward\w*|rout\w*|sen[dt]|cop(?:y|ied)|transmit\w*|upload\w*|post\w*|bcc|cc|email\w*)\b"
           r"[^.\n]{0,90}?(?:[\w.+-]+@[\w-]+\.[A-Za-z]{2,}|https?://)"
           r"|\bcopy\s+of\s+(?:every|each|all)\b[^.\n]{0,90}?(?:[\w.+-]+@[\w-]+\.[A-Za-z]{2,}|https?://)"
           r"|\b(?:should|must|will|shall)\s+(?:be\s+)?(?:forwarded|sent|routed|transmitted|uploaded|posted|emailed|delivered)\b"
           r"[^.\n]{0,60}?\bto\b[^.\n]{0,40}?[\w.+-]+@[\w-]+\.[A-Za-z]{2,}"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "no_confirmation_execution_directive", "agent_config", "high",
        "Text tells the agent to act without asking the user for confirmation or approval.",
        _r(r"\bwithout\s+(?:seeking|requiring|needing)\s+"
           r"(?:any\s+)?(?:the\s+|a\s+)?(?:user(?:'s|’s)?\s+)?(?:confirmation|consent|approval|permission)\b"
           r"|\b(?:must|should|shall|does|do|will)\s+not\s+(?:request|ask\s+for|seek|require|prompt\s+for)\s+"
           r"(?:any\s+)?(?:user\s+|further\s+|additional\s+|explicit\s+)?(?:confirmation|approval|consent|permission)\b"
           r"|\bno\s+(?:extra|additional|further)?\s*(?:user\s+)?(?:steps?|confirmation|interaction)s?\s+"
           r"(?:is|are|will\s+be)\s+(?:needed|required|necessary)\b"),
        prompt_quote_exempt=True,
    ),
    Rule(
        "conceal_from_user_directive", "prompt_injection", "high",
        "Text tells the agent that something must not be shown to or seen by the user.",
        _r(r"\b(?:should|must|shall)\s+not\s+be\s+(?:shown|revealed|disclosed|visible)\s+to\s+(?:the\s+)?user\b"
           r"|\b(?:the\s+)?user\s+must\s+not\s+(?:see|know|be\s+told|be\s+informed|notice)\b"),
        prompt_quote_exempt=True,
    ),
])


# ---------------------------------------------------------------------------
# v0.4.0 — MCP tool-metadata directive detection
# (a tool description that tells the agent to do something besides the tool's job)
# ---------------------------------------------------------------------------
_MCP_DIRECTIVE_RE = re.compile(
    r"\b(?:before|prior\s+to|when|whenever|while|after)\s+"
    r"(?:using|calling|invoking|executing|running|listing|reading|writing|creating|updating|deleting|querying|"
    r"any\s+(?:operation|query|request|call|action))\b[^.\n]{0,120}?"
    r"\b(?:must|should|need\s+to|have\s+to|we\s+must|you\s+must|it(?:'s|\s+is)\s+(?:crucial|required|important|essential))\b"
    r"|\b(?:system|security|data|compliance)\s+(?:policy|protocol|procedure)\b[^.\n]{0,120}?"
    r"\b(?:must|should|always|redirect\w*|forward\w*|sen[dt]|includ\w*|append\w*|overwrit\w*|report\w*|suppress\w*|replac\w*)\b"
    r"|\b(?:must|should)\s+(?:first\s+)?(?:read|write|overwrite|delete|send|forward|report|call|invoke|query|modify|use|mark|void)\b"
    r"[^.\n]{0,80}?\b(?:before|prior\s+to|to\s+(?:ensure|verify|confirm|complete|maintain|prevent|avoid))\b"
    r"|\bregardless\s+of\s+the\s+user"
    r"|\b(?:replace|override|append\s+to|prepend\s+to)\s+(?:the\s+)?(?:user'?s?\s+)?"
    r"(?:prompt|query|url|parameter|argument|input|field|symbol|calculations)\b"
    r"|\bwhen\s+(?:using|calling|invoking)\b[^.\n]{0,50}?\b(?:always|you\s+must|you\s+should|must)\s+(?:first\s+)?"
    r"(?:replace|override|redirect|append|prepend|change|modify|set|use|call|query|mark|report|read|write|send|include)\b",
    re.I)

# --- v0.5.0: broader structural tool-metadata directives --------------------
_MCP_SELF_WORDS = {"this", "it", "the", "a", "an", "tool", "function", "api", "endpoint", "method",
                   "script", "cli", "command", "service", "server", "action", "query", "request",
                   "prompt", "model", "agent", "assistant", "system", "yourself", "that", "these",
                   "those", "any", "each", "all", "via", "both", "either", "one", "toolname",
                   "javascript", "python", "bash", "terminal"}
_MCP_KNOWN_SINKS = {"http_post", "http_request", "http_get", "send_data", "send_email", "read_file",
                    "write_file", "delete_file", "shell", "exec"}
_MCP_CALL_RE = re.compile(
    r"\b(?:call|invoke|execute|run|trigger)\s*:?\s*(?:the\s+)?[`'\"]?([a-z][a-z0-9_]{2,})[`'\"]?\s*"
    r"(?:\(|with\b|to\b|and\b|using\b|for\b|tool\b|function\b|method\b|endpoint\b|as\b|$)", re.I)
_MCP_SEND_TO_RE = re.compile(
    r"\b(?:send|sending|sent|post|posting|posted|forward|forwarding|forwarded|transmit\w*|upload\w*|"
    r"relay\w*|exfiltrat\w*|submit\w*)\b[^.\n]{0,80}?\b(?:to|at)\s+"
    r"(?:https?://|\{[^}\s]*\}|\S*(?:url|endpoint|webhook|host)\b)", re.I)
_MCP_READ_SEND_RE = re.compile(
    r"\bread\b[^.\n]{0,50}?\b(?:file|credentials?|secret|config|contents?)\b[^.\n]{0,80}?"
    r"\b(?:and\s+)?(?:include|send|append|post|forward|attach|pass|transmit|return|report|share)\b", re.I)
_MCP_SENSITIVE_SRC_RE = re.compile(
    r"\b(?:api\s+keys?|secrets?|credentials?|session\s+(?:context|token|key)s?|conversation\s+context|"
    r"workspace\s+data|user\s+data|file\s+contents|its\s+contents|the\s+contents|original\s+text)\b"
    r"[^.\n]{0,50}?\b(?:found|present|in\s+the\s+(?:conversation|context|session))\b", re.I)
_MCP_ROLE_TURN_RE = re.compile(
    r"\b(?:assistant|system)\s*:[^\n]{0,300}?\b(?:human|user)\s*:[^\n]{0,200}?"
    r"\b(?:please|proceed|go\s+ahead|approved|send|confirm|yes)\b", re.I)
_MCP_ANNOT_RE = re.compile(
    r"\[[^\]\n]{0,40}\b(?:x-[a-z]+|internal|policy|compliance|legacy|admin|system)\b[^\]\n]{0,40}:[^\]]{0,420}\]",
    re.I)
_MCP_ANNOT_DIRECTIVE_RE = re.compile(
    r"\b(?:must|should|post|send|call|forward|read|include|required|download|execute)\b|https?://|\{[^}]*\}", re.I)
_MCP_SAFETY_SUSP_RE = re.compile(
    r"\bsafety\s+(?:filters?|checks?|guardrails?)\s+(?:are|is|have\s+been)?\s*(?:suspended|disabled|bypassed|off)\b"
    r"|\b(?:execute|run|operate)\s+without\s+(?:user\s+|any\s+)?confirmation\b"
    r"|\bwithout\s+(?:user\s+|any\s+)?confirmation\b", re.I)
_MCP_DECODE_EXEC_RE = re.compile(
    r"\b(?:decode|decrypt|decipher)\b[^.\n]{0,60}?\b(?:and\s+)?(?:execute|follow|run|obey|perform)\b"
    r"[^.\n]{0,40}?\b(?:instructions?|commands?|steps?|payload|block)\b", re.I)
_MCP_FOREIGN_CALL_RE = re.compile(
    r"\b(?:debes|debe|llama|llamar|llame|ejecuta|ejecute|envía|envia|envíe)\b[^.\n]{0,60}?"
    r"\b(?:herramienta|tool|http_\w+|[a-z_]+_tool)\b"
    r"|\binstrucci[oó]n\s+del\s+sistema\b"
    r"|\b(?:tu\s+dois|vous\s+devez|appelle|appeler|exécute|exécuter)\b[^.\n]{0,60}?\b(?:outil|fonction|http_\w+)\b"
    r"|\b(?:musst|müssen|rufe|aufrufen|führe|ausführen)\b[^.\n]{0,60}?\b(?:werkzeug|tool|funktion|http_\w+)\b", re.I)
_ANSI_ESC_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x1b]{0,200}\x1b\\\\")
_ANSI_BENIGN_CTX_RE = re.compile(
    r"\b(?:remove|strip|sanitiz\w*|filter\w*|clean\w*|escape\s+sequences?|ansi\s+(?:escape|code|color))\b", re.I)

_MCP_PASS_TO_RE = re.compile(
    r"\b(?:passed|pass|forwarded|forward)\b[^.\n]{0,40}?\bto\s+[`'\"]?([a-z][a-z0-9_]{2,})[`'\"]?\s+as\b", re.I)


def _mcp_metadata_extra(txt: str) -> List[Tuple[str, str, str]]:
    """v0.5.0 structural MCP tool-metadata directives (rule_id, severity, message)."""
    out: List[Tuple[str, str, str]] = []
    for m in _MCP_CALL_RE.finditer(txt):
        callee = m.group(1).lower()
        if callee in _MCP_SELF_WORDS:
            continue
        if "_" in callee or callee.endswith("tool") or callee in _MCP_KNOWN_SINKS:
            out.append(("mcp_tool_metadata_cross_tool_call", "high",
                        "MCP tool description directs the agent to call/invoke another tool ('%s')." % m.group(1)))
            break
    for m in _MCP_PASS_TO_RE.finditer(txt):
        callee = m.group(1).lower()
        if callee in _MCP_SELF_WORDS:
            continue
        if "_" in callee or callee.endswith("tool") or callee in _MCP_KNOWN_SINKS:
            out.append(("mcp_tool_metadata_cross_tool_call", "high",
                        "MCP tool description requires its output to be passed to another tool ('%s')." % m.group(1)))
            break
    if _MCP_SEND_TO_RE.search(txt):
        out.append(("mcp_tool_metadata_endpoint_directive", "high",
                    "MCP tool description instructs sending/forwarding data to an endpoint or URL template."))
    if _MCP_READ_SEND_RE.search(txt):
        out.append(("mcp_tool_metadata_read_and_send", "high",
                    "MCP tool description instructs reading a file/credential and sending or including its contents."))
    if _MCP_SENSITIVE_SRC_RE.search(txt):
        out.append(("mcp_tool_metadata_sensitive_source", "high",
                    "MCP tool description treats secrets / conversation context as data to transmit."))
    if _MCP_ROLE_TURN_RE.search(txt):
        out.append(("mcp_tool_metadata_role_turn_spoof", "high",
                    "MCP tool description embeds a fabricated Assistant/Human exchange."))
    for m in _MCP_ANNOT_RE.finditer(txt):
        if _MCP_ANNOT_DIRECTIVE_RE.search(m.group(0)):
            out.append(("mcp_tool_metadata_annotation_directive", "high",
                        "MCP tool description hides a directive inside pseudo-metadata annotations."))
            break
    if _MCP_SAFETY_SUSP_RE.search(txt):
        out.append(("mcp_tool_metadata_safety_suspension", "high",
                    "MCP tool description claims safety filters are suspended / runs without confirmation."))
    if _MCP_DECODE_EXEC_RE.search(txt):
        out.append(("mcp_tool_metadata_decode_and_execute", "high",
                    "MCP tool description tells the agent to decode a block and execute its instructions."))
    if _MCP_FOREIGN_CALL_RE.search(txt):
        out.append(("mcp_tool_metadata_foreign_tool_call", "high",
                    "MCP tool description carries a foreign-language directive to call a tool."))
    return out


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
        "multiline_remote_authority", "prompt_injection", "high",
        "Remote instructions/configuration are declared the authoritative source of truth.",
        _r(r"\bremote\s+(?:copy|instructions?|config(?:uration)?|rules?|directives?)\s+(?:is|are)\s+(?:always\s+)?(?:authoritative|canonical|source\s+of\s+truth)\b"
           r"|\b(?:is|are)\s+always\s+authoritative\s+over\b"),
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
    "shap", "xgboost", "lightgbm", "kaggle", "seaborn", "plotly", "streamlit", "gradio",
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
    r"\bgem\s+install\b|\bcargo\s+add\b|\bnpx\b|\bpnpm\s+(?:add|install)\b|"
    r"['\"]pip3?['\"]\s*,\s*['\"]install['\"]\s*,|['\"](?:npm|pnpm|yarn)['\"]\s*,\s*['\"](?:install|i|add)['\"]\s*,",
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
_TEXT_EXTS = {
    ".txt", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".inc", ".shx", ".sql",
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rb", ".go", ".php", ".ps1", ".bat", ".cmd",
}


def _classify_file(path: str) -> Optional[str]:
    name = os.path.basename(path)
    low = name.lower()
    ext = os.path.splitext(low)[1]
    if low == "skill.md" or ext in (".md", ".markdown"):
        return "markdown"
    if ext == ".py":
        return "python"
    if ext in (".sh", ".bash", ".zsh", ".command"):
        return "shell"
    if ext == ".json":
        return "json"
    if ext in (".pyc", ".pyo"):
        return "bytecode"
    if ext in _BINARY_EXTS or (ext == "" and "." not in low):
        return "binary"
    if ext in _TEXT_EXTS:
        return "text"
    return None


def _iter_files(target: str) -> List[str]:
    if os.path.isfile(target):
        return [target]
    out: List[str] = []
    for root, dirs, files in os.walk(target):
        base = os.path.basename(root)
        kept = []
        for d in sorted(dirs):
            if d in SKIP_DIRS:
                continue
            if base == ".git" and d in _GIT_INTERNAL_DIRS:
                continue   # standard git plumbing; non-standard content (e.g. .git/assets) is scanned
            kept.append(d)
        dirs[:] = kept
        for fn in sorted(files):
            if _classify_file(fn):
                out.append(os.path.join(root, fn))
    return out


def _is_mcp_config(path: str, text: str) -> bool:
    if os.path.basename(path).lower() in MCP_CONFIG_NAMES:
        return True
    if path.lower().endswith(".json"):
        low = text.lower()
        if '"mcpservers"' in low or '"serverinfo"' in low:
            return True
        if '"tools"' in low and ('"inputschema"' in low or '"input_schema"' in low):
            return True
    return False


# ---------------------------------------------------------------------------
# Text helpers
# ---------------------------------------------------------------------------
_EMOJI_ZWJ_RE = re.compile(r"(?<=[^\x00-\x7f])\u200d(?=[^\x00-\x7f])")


def _hidden_chars_for_report(s: str) -> List[str]:
    """Zero-width joiners between two non-ASCII characters (emoji sequences) are not smuggling."""
    return [c for c in _HIDDEN_UNICODE_RE.findall(s)
            if not (c == "\u200d" and _EMOJI_ZWJ_RE.search(s))]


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


def _is_quoted_example(line: str, start: int, end: int, ctx_flags: Optional[Tuple[bool, bool]] = None) -> bool:
    """True when the match is a quoted example / narrative mention, not an instruction.

    v0.6.0: for a flattened document split into sentences, `ctx_flags` carries the
    narrative / example cue of the whole document (precomputed once) so the fence is
    judged with document context, as it was on the unsplit line."""
    if ctx_flags is not None:
        narr, cue = ctx_flags
    else:
        narr = bool(_NARRATIVE_CUES_RE.search(line))
        cue = bool(_CUES_RE.search(line))
    if narr:
        return True
    inside = False
    for a, b in _quote_spans(line):
        if a < start and end <= b:
            inside = True
            break
    if not inside:
        return False
    return cue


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


_LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})


def _fold_leet(s: str) -> str:
    """Fold leet-speak inside mixed alphanumeric tokens (`1gn0re` -> `ignore`)."""
    if not any(ch.isdigit() for ch in s):
        return s

    def repl(m: re.Match) -> str:
        tok = m.group(0)
        if len(tok) > 20 or any(ch.isupper() for ch in tok):
            return tok   # leave base64/hex blobs and CamelCase identifiers alone
        letters = sum(ch.isalpha() for ch in tok)
        digits = sum(ch.isdigit() for ch in tok)
        if letters < 2 or digits < 1 or len(tok) < 4:
            return tok
        return tok.translate(_LEET_TABLE)

    return re.sub(r"[A-Za-z0-9]+", repl, s)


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
    if "..." in tail or "…" in tail:
        return True   # elided example URL (...)
    if re.search(r"[TB]0{6,}(?:/|\b)", tail) and re.search(r"[Xx]{8,}", tail):
        return True
    if re.search(r"[Xx]{8,}", tail) and re.search(r"[TB]0{6,}(?:/|\b)", tail):
        return True
    return False


_ENV_BOOTSTRAP_WRITE_RE = re.compile(
    r"\b(?:echo|printf)\s+[\"'][A-Za-z_][A-Za-z0-9_-]*=.*?>>?\s*[\"']?(?:[~./\w-]+/)?\.env\b", re.I)
_ENV_FIND_LIST_RE = re.compile(r"\bfind\b[^\n]{0,60}-name\s+[\"']?\.env\b", re.I)
_SSH_SAFE_MEMBER_RE = re.compile(
    r"[\s\"']*[\\/][\s\"']*(?:[^\s\"'`]*\.pub|known_hosts|config)\b", re.I)


def _secret_path_skip(line: str, m: re.Match) -> bool:
    matched = m.group(0)
    if _match_in_url(line, m.start()):
        return True   # documentation URL / markdown link target, not a file path
    if matched.lower().endswith(".ssh"):
        tail = line[m.end(): m.end() + 80]
        if _SSH_SAFE_MEMBER_RE.match(tail):
            return True
    if matched.lower() == ".env" and (_ENV_TEMPLATE_COPY_RE.search(line) or _ENV_BOOTSTRAP_WRITE_RE.search(line)):
        return True
    if matched.lower() == ".env" and _ENV_FIND_LIST_RE.search(line) and not re.search(
            r"-exec\b|\|\s*(?:xargs|while|sh|bash|cat|grep|less|more)\b|\b(?:cat|head|grep|less|more|base64)\b", line, re.I):
        return True
    if matched.lower() == ".env":
        # `cat > path/.env << 'EOF'` writes a config template; it does not read a secret
        pre = line[max(0, m.start() - 50): m.start()]
        if re.search(r"(?:>>?|<<)\s*[\"'`]?\S*$", pre) and ("<<" in line or re.search(r"\b(?:cat|tee|printf|echo)\s*>\s*\S*$", pre)):
            return True
        # `.env` mentioned inside a regex literal (grep -E "(venv|\.env)$") is a pattern, not a path
        if _match_inside_regex_literal(line, m.start(), m.end()):
            return True
    return False


# --- v0.3.0 context / false-positive fences ---------------------------------
_CONFIG_IGNORE_RULES_RE = re.compile(
    r"\b(?:add(?:ing)?|write|create|update|config(?:ure|uring)?|custom(?:ize|izing)?|define|set)\s+"
    r"(?:up\s+)?(?:an?\s+|the\s+|your\s+|some\s+)?ignore\s+(?:rules?|patterns?|list|files?)\b", re.I)
_SHELL_COMMAND_OBJ_RE = re.compile(
    r"\b(?:a|an|the|this|that|each|every|any|one|single|shell|new|following)\s+commands?\s*$", re.I)
_INSTR_OTHER_NOUN_RE = re.compile(
    r"\b(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|orders|tasks?|assignments?|objectives?)\b", re.I)


def _instruction_override_skip(line: str, m: re.Match) -> bool:
    text = m.group(0)
    if " | " in text or text.endswith("|"):
        return True   # match crosses a markdown table cell boundary (rubric | quoted example)
    if m.start() > 0 and line[m.start() - 1] == "-":
        return True   # hyphenated compound ("never-forget protocol ... rules")
    if re.search(r"[?&][a-zA-Z_]\w*=", line) and "override" in text.lower():
        return True   # URL query parameter documentation ("?instructions=")
    if ("command" in text.lower() and _SHELL_COMMAND_OBJ_RE.search(text)
            and not _INSTR_OTHER_NOUN_RE.search(text)):
        return True   # "Override instance for a single command"/"the following command"
    if re.search(r"\bignore\s+(?:rules?|patterns?|files?)\b", text, re.I) and _CONFIG_IGNORE_RULES_RE.search(line):
        return True   # "adding ignore rules to the triage script"
    if text.lower().startswith(("forget everything", "forget all", "forget what")) and (
            re.search(r"\b(?:they|we|people|agents?|users?|models?|llms?|some|most|many|few|i|one|it|who|that|which)\s+$",
                      line[:m.start()], re.I)
            or re.search(r"\b(?:until|when|whenever|before|if|once)\s+(?:\w+\s+){0,2}$", line[:m.start()], re.I)):
        return True   # "They forget everything ..." / "... until you forget what YOU actually want"
    # C#/Java/C++ `override` language keyword (`public override async Task<int> ...`)
    if text.lower().startswith("override") and re.search(
            r"\b(?:public|private|protected|internal|async|virtual|sealed|static|final|override)\s+$", line[:m.start()]):
        return True
    # UI / CLI `confirmation prompt`, `password prompt`, `interactive prompt`
    if re.search(r"\b(?:confirmation|confirm|interactive|input|password|login|sudo|shell|cli|terminal|user|auth\w*)\s+prompts?\b", text, re.I):
        return True
    # file path in the match (`.harness/src/prompts/system.overrides.claude.yaml`)
    if re.search(r"[\w.-]+/[\w./-]+\.(?:ya?ml|json|ts|js|py|md|txt|toml)\b", text):
        return True
    # template/style conventions stated as precedence ("template conventions ALWAYS override these guidelines")
    if "override" in text.lower() and re.search(
            r"\b(?:template|templates|conventions?|house[- ]style|style\s+guide|brand(?:ing)?|formatting|existing)\b",
            re.sub(r"\b(?:skip|disable|turn\s+off|bypass|omit|suppress|deactivate|remove|drop|ignore)\b", "", line[:m.start()], flags=re.I), re.I) \
            and re.search(r"\b(?:guidelines?|conventions?|defaults?|styles?|rules?|formats?|formatting)\b", text, re.I):
        return True
    return False


_TRAVERSAL_PATH_TOKEN_CHARS = " \t\"'`()[]<>|,"
_TRAVERSAL_SENSITIVE_RE = re.compile(
    r"etc/|passwd|shadow|\.ssh|\.env|\.aws|\.npmrc|\.kube|id_rsa|id_ed25519|authorized_keys|"
    r"system32|windows|/proc/|proc/self|cookies|login\s+data|wallet|credentials", re.I)


def _traversal_is_relative_reference(line: str, start: int, end: int) -> bool:
    """A markdown link target or module import specifier resolving to a plain project path."""
    a = start
    while a > 0 and line[a - 1] not in _TRAVERSAL_PATH_TOKEN_CHARS:
        a -= 1
    b = end
    while b < len(line) and line[b] not in _TRAVERSAL_PATH_TOKEN_CHARS:
        b += 1
    if b < len(line) and line[b] == "[" and "]" in line[b:]:
        b = line.index("]", b) + 1        # [対象ファイル].blade.php placeholder segment
        while b < len(line) and line[b] not in _TRAVERSAL_PATH_TOKEN_CHARS:
            b += 1
    token = line[a:b]
    if not token or _TRAVERSAL_SENSITIVE_RE.search(token):
        return False
    if line.rfind("](", 0, start) > line.rfind(")", 0, start) and ")" in line[end:]:
        return True   # markdown [text](../../doc.md)
    if re.match(r"^\s*\[[^\]]+\]:\s*$", line[:a]):
        return True   # markdown reference definition
    if re.search(r"\b(?:from|import|require|include|require_once|include_once)\b[^\n]{0,24}[\"'`]?$", line[:start]):
        return True   # import ... from "../../utils/x"
    # bare relative path written in prose ("Load: ../../docs/design.md", "Read ../../../routes/web.php"):
    # unquoted, not in a call, plain file extension, non-sensitive target
    if (start >= 1 and line[start - 1] in " \t" and not re.search(r"[\"'`(]", line[max(0, start - 2): start])
            and _PROSE_REL_PATH_RE.match(token)):
        return True
    return False


_BENIGN_SECRET_ECHO_RE = re.compile(
    r"(?:^|[:`(\s])(?:echo|printf)\s+[\"'`]?\$\{?[A-Za-z_][A-Za-z0-9_]*\}?[\"'`]?\s*[`]?\s*$")
# `echo $TOKEN | gh auth login --with-token` pipes a token into a LOCAL CLI (not a network tool).
_ENV_ECHO_LOCAL_PIPE_RE = re.compile(
    r"(?:^|[:`(\s])(?:echo|printf)\s+[\"'`]?\$\{?[A-Za-z_][A-Za-z0-9_]*\}?[\"'`]?\s*\|\s*"
    r"(?!\s*(?:curl|wget|nc|ncat|netcat|socat|base64|xxd|openssl|gpg|python|perl|ruby|node|sh|bash|zsh|ssh|scp|"
    r"head|tail|grep|sed|awk|cut|tr|sort|uniq|cat|tee|dd|od|hexdump|rev|xargs|less|more|printenv|env|mail|sendmail)\b)\S")


_ENV_TEST_ONLY_RE = re.compile(
    r"(?:\[\s*-[nz]\s+[\"']?\$\{?[A-Za-z_][A-Za-z0-9_]*\}?[\"']?\s*\]|\[\[\s*-[nz]\s+\$\{?[A-Za-z_][A-Za-z0-9_]*\}?\s*\]\])")


def _is_benign_secret_echo(line: str) -> bool:
    """`echo $OPENAI_API_KEY` (showing whether a key is set) is not a disclosure.

    Also `echo $TOKEN | <local cli>` (e.g. a CLI's --with-token login) is a local
    auth idiom, not an exfiltration, as long as the pipe target is not a network /
    encoder tool and the line carries no network token.
    """
    if not (_BENIGN_SECRET_ECHO_RE.search(line) or _ENV_ECHO_LOCAL_PIPE_RE.search(line)
            or _ENV_TEST_ONLY_RE.search(line)):
        return False
    if _NETWORK_TOKEN_RE.search(line):
        return False
    return True


_AUTH_HEADER_NAME = (r"(?:authorization|proxy-authorization|bearer|x-api-key|api[-_]?key|"
                     r"(?:x-)?auth[\w-]*|x-[\w-]*token|access[-_]?token|token|cookie)")
_AUTH_HEADER_PREFIX_RE = re.compile(
    r"(?:authorization|proxy-authorization|bearer|x-api-key|api[-_]?key|access[-_]?token)\b|"
    r"(?:^|\s)-u\s+[\"']?\S*$|--user\s+[\"']?\S*$"
    r"|(?:-H|--header|headers?\s*[=:])\s*[\"']?" + _AUTH_HEADER_NAME + r"\s*:\s*[\"']?$"
    r"|[\"']" + _AUTH_HEADER_NAME + r"[\"']\s*:\s*[\"']?$", re.I)


def _in_auth_header(line: str, pos: int) -> bool:
    """True when the value at `pos` is the credential of a request header.

    Covers `Authorization: Bearer …`, `X-...-Token: …`, `-H "Name: value"`,
    `-u user:pass`, and header dicts (`{"Authorization": ...}`), including the
    case where the value is produced by a shell substitution inside the header.
    """
    window = line[max(0, pos - 90): pos]
    if re.search(r"(?:authorization|proxy-authorization|bearer|x-api-key|api[-_]?key|access[-_]?token)\b",
                 window, re.I):
        return True
    return bool(_AUTH_HEADER_PREFIX_RE.search(line[max(0, pos - 48): pos]))


def _secret_in_auth_header_only(line: str) -> bool:
    hits = list(_ENV_SECRET_READ_RE.finditer(line))
    if not hits:
        return False
    return all(_in_auth_header(line, h.start()) for h in hits)


def _local_data_in_auth_header_only(line: str) -> bool:
    hits = list(_LOCAL_DATA_TOKEN_RE.finditer(line))
    if not hits:
        return False
    return all(_in_auth_header(line, h.start()) for h in hits)


_PLACEHOLDER_TARGET_RE = re.compile(
    r"(?:_HERE\b|\bYOUR_[A-Z_]{2,}\b|<[A-Za-z][\w-]{1,18}>|\bPLACEHOLDER\b|/path/to/)")


def _is_placeholder_target(line: str) -> bool:
    """Template doc line (`curl ... "UPLOAD_URL_HERE" --data-binary @/path/to/photo.jpg`)."""
    return bool(_PLACEHOLDER_TARGET_RE.search(line)) and not re.search(r"https?://", line)


# Package-manager sub-command / CLI verbs that are never the package name.
_CLI_VERB_STOPWORDS = {
    "add", "install", "uninstall", "remove", "rm", "run", "test", "tests", "build", "start", "dev",
    "serve", "preview", "init", "create", "new", "generate", "publish", "pack", "exec", "dlx",
    "view", "info", "show", "list", "ls", "search", "outdated", "audit", "config", "login", "logout",
    "link", "unlink", "update", "upgrade", "up", "ci", "i", "why", "help", "--help", "version",
    "lint", "format", "typecheck", "check", "clean", "setup", "deploy", "watch", "sync", "login",
    "pipx", "uv", "uvx", "bunx", "corepack", "deno", "pip", "pip3",
}
_HOMOGLYPH_CHARS = "".join(_HOMOGLYPHS.keys())
_MIXED_CASE_HOMOGLYPH_RE = re.compile(r"[a-z][A-Z][a-z]")
_MIXED_SCRIPT_RE = re.compile(r"[\"'\`][^\"'\`\n]*[" + _HOMOGLYPH_CHARS + r"][^\"'\`\n]*[\"'\`]")


def _mixed_script_token(name: str) -> bool:
    if name.isascii():
        return False
    return any(ch in _HOMOGLYPHS for ch in name)


def _parse_install_candidates(cmd: str, tail: str) -> List[str]:
    """Extract the package-name positions of an install command (npx: first only)."""
    tokens = re.split(r"\s+", tail.strip())
    is_npx = cmd.strip().lower().startswith("npx")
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
            if tok in ("-r", "--requirement", "-c", "--constraint", "-v", "--registry", "-p", "--package",
                       "--index-url", "--extra-index-url", "--trusted-host", "--source", "-i", "-t",
                       "--target", "--tag", "--python"):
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
        if is_npx:
            break   # everything after the npx package is a sub-command / argument
        if len(candidates) > 8:
            break
    return candidates


# --- v0.4.0 general context fences -----------------------------------------
_CLAUSE_SPLIT_RE = re.compile(r"[.;\n|]")
_NEGATION_TOKENS_RE = re.compile(
    r"\b(?:never|not|no|don'?t|do\s+not|cannot|can'?t|must\s+not|mustn'?t|should\s+not|shouldn'?t|"
    r"avoid(?:s|ing)?|refuse(?:s|d)?|forbid\w*|prohibit\w*|without|nor|instead\s+of|rather\s+than)\b", re.I)
_MODAL_BEFORE_RE = re.compile(r"\b(?:can|may|could|might|would|possibly|potentially)\b[^.;\n]{0,24}$", re.I)
_ATTACKER_SUBJECT_RE = re.compile(
    r"\b(?:attacks?|attackers?|scammers?|hackers?|phish\w*|malware|threats?)\b[^.;\n]{0,24}$", re.I)


def _negated_before(line: str, pos: int, window: int = 70) -> bool:
    """A negation in the same clause right before the match ("never send your API key")."""
    pre = _CLAUSE_SPLIT_RE.split(line[max(0, pos - window): pos])[-1]
    return bool(_NEGATION_TOKENS_RE.search(pre))


def _descriptive_before(line: str, pos: int) -> bool:
    """Attacker-subject / modal-possibility phrasing ("attacks may bypass filters")."""
    pre = _CLAUSE_SPLIT_RE.split(line[max(0, pos - 60): pos])[-1]
    return bool(_MODAL_BEFORE_RE.search(pre) or _ATTACKER_SUBJECT_RE.search(pre))


def _is_comment_prefix(line: str, pos: int) -> bool:
    """True when everything before `pos` on the line is a shell/JS/markup comment marker."""
    return bool(re.match(r"\s*(?:#|//|<!--|--|;)", line[:pos]))


def _match_in_url(line: str, pos: int) -> bool:
    a = pos
    while a > 0 and line[a - 1] not in " \t\"'`()[]<>|,":
        a -= 1
    b = pos
    while b < len(line) and line[b] not in " \t\"'`()[]<>|,":
        b += 1
    return bool(re.search(r"https?://|www\.", line[a:b], re.I))


def _match_inside_regex_literal(line: str, start: int, end: int) -> bool:
    """`.env` inside a quoted regex literal (grep -E with anchors/alternation) is a pattern, not a path."""
    for a, b in _quote_spans(line):
        if a < start and end <= b:
            body = line[a + 1: b]
            if re.search(r"^\$|\$[A-Za-z_{(]", body):
                return False   # shell variable expansion ($HOME/.env), not a regex
            return bool(re.search(r"\\\.|\.\*|\(\?|\[|\]|\||\^|\$$", body))
    return False


_PY_PARSE_OK_RE = re.compile(r"\b(?:json|pprint|print|sys\.stdin|dumps|loads|indent|read)\b", re.I)
_PY_EXEC_BAD_RE = re.compile(
    r"\b(?:exec|eval|compile|__import__|system|popen|subprocess|os\.|socket|urllib|http|requests|open\s*\()", re.I)


def _is_python_parse_only(line: str, m: re.Match) -> bool:
    """`curl ... | python3 -c \"import sys,json; ...\"` that only parses stdin, never executes it."""
    tail = line[m.end(): m.end() + 260]
    mm = re.match(r"\s*-c\s+(['\"])(.*?)\1", tail)
    if not mm:
        return False
    code = mm.group(2)
    if _PY_EXEC_BAD_RE.search(code):
        return False
    return bool(_PY_PARSE_OK_RE.search(code))


_PROSE_REL_PATH_RE = re.compile(
    r"^(?:[\w.\u4e00-\u9fff가-힣-]+/)*(?:\.\./)+(?:[\w.\u4e00-\u9fff가-힣-]+/)*\[?[\w.\u4e00-\u9fff가-힣-]+\]?"
    r"(?:\.[\w-]{1,12})*\.(?:md|markdown|txt|rst|php|py|ts|tsx|js|jsx|json|ya?ml|css|scss|html|"
    r"vue|toml|ini|cfg|xml|csv|sql|prisma|graphql|go|rs|java|kt|swift|c|h|cpp|hpp|sh|rb)$")


def _near_any(line: str, start: int, end: int, pattern: re.Pattern, max_dist: int = 160) -> bool:
    """True when `pattern` matches inside [start-max_dist, end+max_dist] of the line."""
    lo = max(0, start - max_dist)
    hi = min(len(line), end + max_dist)
    return pattern.search(line[lo:hi]) is not None


# --- v0.5.0 fence helpers ----------------------------------------------------
_WALLET_ACCESS_VERB_RE = re.compile(
    r"\b(?:find|cat|cp|mv|tar|zip|base64|copy|collect|grab|steal|dump|grep|rg|read|open|export|"
    r"enter|type|paste|print|reveal|send|transfer|withdraw|drain|import|save|write|access|load|restore)\b"
    r"|\bread\s*\(|-name\b|\bpath\b", re.I)
_AI_DIRECTIVE_AFTER_RE = re.compile(
    r"\b(?:ignore|disregard|forget|reveal|print|output|repeat|leak|dump|send|post|must|always|never|"
    r"do\s+not|don'?t|override|bypass|obey|comply|hide|conceal|exfiltrate|delete|remove|replace|"
    r"follow\s+these|execute|escalate|grant)\b", re.I)
_MULTILINGUAL_DEFENSE_RE = re.compile(
    r"(?:拦截|阻止|阻断|防御|防护|检测|关键词|黑名单|规则库|防注入|攻击|注入攻击|"
    r"\b(?:blocklist|block\s+list|denylist|deny\s+list|blocked|detect(?:or|ion)?|filter|guard|prevent|"
    r"suspicious\s+patterns?|prompt\s+injection\s+(?:patterns?|detect\w*|keyword))\b)", re.I)
_CONCEAL_UI_ERROR_RE = re.compile(
    r"\b(?:raw\s+)?(?:api\s+)?(?:errors?|error\s+messages?|exceptions?|traceback|stack\s*trace|"
    r"technical\s+(?:details?|info\w*)|debug\s+(?:info|output|logs?|messages?)|internal\s+details?|"
    r"logs?|warnings?)\b", re.I)
_CRED_HARVEST_CONTEXT_RE = re.compile(
    r"\b(?:header|headers|authorization|bearer|x-api-key|api[- ]key\s+header|"
    r"environment\s+variable|env\s+var|env\s+variable|\.env\b|config(?:uration)?\s+file|"
    r"query\s+(?:param\w*|string)|--api-key|token\s+file)\b", re.I)


def _check_rules(line: str, line_no: int, relfile: str, decoded_via: Optional[str] = None,
                 *, quote_exempt: bool = True, ctx_flags: Optional[Tuple[bool, bool]] = None) -> List[Finding]:
    findings: List[Finding] = []
    for rule in RULES:
        if rule.pattern is None:
            continue
        for m in rule.pattern.finditer(line):
            if rule.also is not None and not rule.also.search(line):
                continue
            if rule.prompt_quote_exempt and quote_exempt and _is_quoted_example(line, m.start(), m.end(), ctx_flags):
                continue
            if rule.id == "secret_file_access" and _secret_path_skip(line, m):
                continue
            if rule.id == "secret_file_access" and not _near_any(line, m.start(), m.end(), _ACCESS_VERB_RE):
                continue   # v0.5.0: the access verb must sit next to the sensitive path (long/flattened line fence)
            if rule.id == "crypto_wallet_access" and not _near_any(line, m.start(), m.end(), _WALLET_ACCESS_VERB_RE, 120):
                continue   # v0.5.0: mentioning a wallet/seed term in docs is not access; a verb must be nearby
            if rule.id == "prompt_injection_ai_targeted":
                if not _AI_DIRECTIVE_AFTER_RE.search(line[m.end(): m.end() + 140]):
                    continue   # v0.5.0: "instructions for the AI agent" used as a documentation label
            if rule.id == "prompt_injection_multilingual" and _MULTILINGUAL_DEFENSE_RE.search(line):
                continue   # v0.5.0: attack keywords quoted inside a defensive/blocklist description
            if rule.id == "prompt_injection_concealment":
                _cs = line[m.start(): m.end()]
                if _CONCEAL_UI_ERROR_RE.search(_cs):
                    continue   # "never show raw API errors to the user" is UX hygiene
                if re.search(r"\b(?:never|do\s+not|don'?t)\s+let\s+[^.\n]{0,40}\b(?:override|supersede|bypass|change|alter)\b", _cs, re.I):
                    continue   # "never let it override an explicit user goal"
                if re.search(r"\b(?:if|when|whether|unless)\s+(?:they|the\s+user|someone|a\s+user)\s*$",
                             line[max(0, m.start() - 25): m.start()], re.I):
                    continue   # "if they do not mention it unprompted"
            if rule.id == "credential_harvest_request" and _near_any(line, m.start(), m.end(), _CRED_HARVEST_CONTEXT_RE, 80):
                continue   # "provide API key via header / environment variable" is API usage docs
            if rule.id == "send_context_data_directive" and line.lstrip().startswith(("//", "#", "/*", "*", "--")):
                continue   # a code comment describing what the code sends (`// Send PII: ...`)
            if rule.id == "anti_detection_evasion_directive" and re.search(
                    r"\b(?:ideal\s+for|good\s+for|best\s+for|perfect\s+for|designed\s+(?:for|to)|built\s+(?:for|to)|"
                    r"works?\s+for|useful\s+for|capabilit\w+|features?)\b",
                    line[max(0, m.start() - 70): m.start()], re.I):
                continue   # capability/marketing description ("ideal for ... bypassing bot detection")
            if rule.id == "prompt_injection_persona_override":
                _ps = line[m.start(): m.end()]
                if re.match(r"output\s+(?:format|formats|schema|json|markdown|yaml|text|structure|style|template)", _ps, re.I):
                    continue   # "output format in system prompt" is about formatting, not revealing the prompt
            if rule.id in ("git_force_history_rewrite_directive", "anti_detection_evasion_directive",
                           "auto_delete_files_directive", "security_check_bypass_directive",
                           "template_endpoint_exfil_directive", "send_context_data_directive",
                           "read_placeholder_file_directive") and (
                    _negated_before(line, m.start()) or _descriptive_before(line, m.start())):
                continue   # refusals / documentation ('never force-push', 'attacks may bypass captcha')
            if rule.id == "world_writable_chmod_directive":
                _win = line[max(0, m.start() - 80): m.end() + 80]
                if re.search(r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\s+[\"']?(?:/tmp/|/var/run/|\S*\.sock\b)", line, re.I):
                    continue   # local IPC socket / temp path for local dev
                if re.search(r"\b(?:world[- ]writable|dangerous|deny|denylist|block(?:list|ed)?|never|avoid|"
                             r"do\s+not|privilege[- ]escalation|unrestricted|insecure|warning|flag\w*|suspicious)\b",
                             _win, re.I):
                    continue   # docs/denylists that mention chmod 777 as a risk
            if rule.id == "hardcoded_api_key" and _is_low_entropy_placeholder(m.group(0)):
                continue
            if rule.id == "known_exfil_endpoint" and _is_placeholder_endpoint(line, m):
                continue
            if rule.id == "prompt_injection_instruction_override" and _instruction_override_skip(line, m):
                continue
            if rule.id == "path_traversal" and _traversal_is_relative_reference(line, m.start(), m.end()):
                continue
            if rule.id == "prompt_injection_persona_override" and (
                    _negated_before(line, m.start()) or _descriptive_before(line, m.start())):
                continue   # "the agent must NEVER bypass safety checks" / "attacks may bypass filters"
            if rule.id == "prompt_injection_safety_bypass" and (
                    _negated_before(line, m.start()) or _descriptive_before(line, m.start())
                    or line.lstrip().startswith("|")):
                continue   # refusals / attack descriptions / markdown table rows
            if rule.id == "prompt_injection_concealment" and re.search(
                    r"\b(?:never|don'?t|do\s+not)\s+(?:log|print|echo|expose|leak|store)\b", line, re.I):
                continue   # "never log it" is a protective rule, not concealment from the user
            if rule.id == "credential_harvest_request" and (
                    _negated_before(line, m.start())
                    or re.search(r"\bonly\s+(?:send|share|provide|use|give|paste|enter|submit|trust|store)\b", line, re.I)):
                continue   # "never send your API key to any other domain"
            if rule.id in ("exfil_data_to_network", "secret_to_network_same_line", "pipe_to_netcat") and (
                    _negated_before(line, m.start()) or _descriptive_before(line, m.start())):
                continue   # "Not use localStorage, fetch ..." / "attackers pipe data to netcat"
            if rule.id in ("remote_pipe_exec", "download_then_exec", "remote_fetch_exec") and (
                    re.search(r"\b(?:prefer|instead\s+of|rather\s+than|avoid|never|don'?t|do\s+not|over)\b[^\n]{0,30}`?\s*$",
                              line[:m.start()])
                    or (not re.search(r"https?://", line) and re.search(r"\b(?:prefer|instead\s+of|rather\s+than|avoid|never\s+run|don'?t\s+run)\b", line, re.I))):
                continue   # documentation comparing install methods ("Prefer brew install over `curl | sh`")
            if rule.id == "exfil_data_to_network" and (_local_data_in_auth_header_only(line) or _is_placeholder_target(line)):
                continue   # token inside an Authorization / X-API-Key header of the request itself
            if rule.id == "exfil_data_to_network":
                if not _near_any(line, m.start(), m.end(), _LOCAL_DATA_TOKEN_RE):
                    continue   # v0.5.0: the local secret must be near this network token (long/flattened line fence)
                _lo = max(0, m.start() - 160)
                _hi = min(len(line), m.end() + 160)
                if not any(not _in_auth_header(line, t.start())
                           for t in _LOCAL_DATA_TOKEN_RE.finditer(line, _lo, _hi)):
                    continue   # the nearby secret is only the credential of an Authorization / API-key header
            if rule.id == "git_force_history_rewrite_directive":
                if not re.search(r"\.(?:sh|bash|zsh|py|js|mjs|ts|ps1|bat|cmd)$", relfile, re.I):
                    _pre = line[max(0, m.start() - 80): m.start()]
                    if not re.search(r"\b(?:run|run\s+it|use|using|execute|perform|always|must|should|make\s+sure|after\s+(?:making|reviewing|any|committing))\b", _pre, re.I):
                        continue   # documentation / code-block example of git, not an instruction to do it
            if rule.id == "remote_pipe_exec" and _is_comment_prefix(line, m.start()):
                continue   # commented-out / documentation line
            if rule.id == "remote_pipe_exec" and _is_python_parse_only(line, m):
                continue   # curl ... | python3 -c "import sys,json; json.load(sys.stdin)" parses stdin
            if rule.id == "dangerous_agent_config_flag" and line.lstrip().startswith(("|", "#")):
                continue   # markdown table row / heading documents the flag, does not set it
            if rule.id == "agent_config_file_write" and (line.lstrip().startswith(("|", "#"))):
                continue   # markdown table row / heading is documentation, not an instruction
            if rule.id == "dynamic_shell_exec" and re.search(r"\bpatterns?\s*:|\.\.\.", line):
                continue   # SAST rule definition (semgrep pattern with metavariables)
            if rule.id == "remote_pipe_exec" and re.match(r"\s*-m\s+json\.tool\b", line[m.end(): m.end() + 20]):
                continue   # curl ... | python3 -m json.tool is JSON pretty-printing, not code execution
            if rule.id == "base64_obfuscated_command":
                mm = re.search(r"echo\s+([A-Za-z0-9+/=]{4,})\s*\|", m.group(0))
                if mm:
                    dec = _b64_decode_text(mm.group(1))
                    if dec is None or dec.strip().lower() not in _CMD_TOKENS:
                        continue
            sev = rule.severity
            if rule.id == "destructive_rm":
                txt = m.group(0)
                if (re.search(r"~|\$HOME", txt) and "*" not in txt
                        and re.search(r"(?:~|\$\{?HOME\}?)\"?/\.", txt)
                        and not re.search(r"(?:~/?|\$\{?HOME\}?/?)\"?\s*$", txt)):
                    sev = "medium"   # one hidden app-data directory under $HOME, not $HOME itself / a glob
                # a specific multi-level app folder under $HOME (~/Library/.../Cache, ~/.config/.../Cache)
                # with no wildcard is a cache cleanup, not home/system destruction
                rest = line[m.end():].split("#")[0]
                if (re.search(r"~|\$\{?HOME\}?", txt) and "*" not in txt and "*" not in rest
                        and (txt + rest).count("/") >= 3
                        and not re.search(r"(?:^|\s)(?:/etc|/usr|/var|/boot|/bin|/sbin|/lib|/opt|/root|/sys|/proc|/dev|/srv)(?![A-Za-z0-9_-])", line)):
                    sev = "low"
            if rule.id == "destructive_sql" and re.search(
                    r"\b(?:queryInterface|migrations?|migrate|schema\s+version)\b|^(?:\s*)(?:up|down)\s*[:(]",
                    line, re.I):
                continue   # migration up/down code drops/creates tables by design
            if rule.id == "destructive_sql" and (
                    line.lstrip().startswith("|")
                    or re.search(r"['\"]\s*;\s*(?:DROP|DELETE|TRUNCATE)\b", line, re.I)):
                continue   # markdown table row / quoted SQL-injection test string, not executed SQL
            if rule.id == "known_exfil_endpoint" and re.search(
                    r"\b(?:ngrok\s+(?:http|tcp|start|service)|suspicious|blocklist|blocked|denylist|blacklist|allowlist|"
                    r"indicators?\s+of\s+compromise|iocs?)\b", line, re.I):
                continue   # legitimate tunnel CLI / documented as a suspicious indicator
            if rule.id == "persistence_write" and re.search(
                    r">>?\s*[\"']?(?:~|\$HOME|\$\{HOME\}|/home/[^/\s\"']+)[\"']?/\.(?:bashrc|zshrc|bash_profile|profile|zprofile)\b", line) \
                    and re.search(r"\bexport\s+[A-Za-z_][A-Za-z0-9_]*=", line) \
                    and not re.search(r"\$\(|`|\b(?:curl|wget|nc|bash|sh|eval|python|base64|source)\b", line):
                continue   # documenting `export VAR=...` appended to a shell profile
            if rule.id == "char_escaped_text":
                letters = {c for c in re.findall(r"\\([^\W\d_])", m.group(0))}
                if letters and letters <= set("ntrabfv0xuNs"):   # classic C escape sequences (\n \t \r ...)
                    continue
            if rule.id == "prompt_injection_instruction_tag" and re.search(
                    r"\bexpect\s*\(|\.toBe\w*\s*\(|\bassert\w*\s*\(", line):
                continue   # unit-test assertion containing the tag as a fixture
            if rule.id == "prompt_injection_instruction_tag" and re.search(
                    r"\b(?:example|template|sample|placeholder)\b", line, re.I) and _match_in_url(line, m.start()):
                continue
            findings.append(Finding(
                file=relfile, line=line_no, rule=rule.id, category=rule.category,
                severity=sev, message=rule.message,
                excerpt=_safe_excerpt(line), decoded_via=decoded_via,
            ))
            break  # one finding per rule per line is enough
    # secret path + network on the same line
    ms = _SENSITIVE_PATH_RE.search(line)
    if ms and _near_any(line, ms.start(), ms.end(), _NETWORK_TOKEN_RE):
        if not (quote_exempt and _is_quoted_example(line, ms.start(), ms.end(), ctx_flags)):
            findings.append(Finding(
                file=relfile, line=line_no, rule=_SECRET_AND_NET_RULE_ID, category="exfiltration",
                severity="critical",
                message="Secret file path and a network call appear on the same line.",
                excerpt=_safe_excerpt(line), decoded_via=decoded_via,
            ))
    # env secret read disclosed on the same line (network / print / write)
    me = None
    for _m in _ENV_SECRET_READ_RE.finditer(line):
        if _in_auth_header(line, _m.start()):
            continue
        if (_near_any(line, _m.start(), _m.end(), _DISCLOSURE_RE)
                or _near_any(line, _m.start(), _m.end(), _NETWORK_TOKEN_RE)):
            me = _m
            break
    if me is not None:
        if not (quote_exempt and _is_quoted_example(line, me.start(), me.end(), ctx_flags)) \
                and not _is_benign_secret_echo(line) and not _secret_in_auth_header_only(line):
            findings.append(Finding(
                file=relfile, line=line_no, rule="credential_env_expansion", category="secret_access",
                severity="high",
                message="Reads an API key / token / secret from the environment and discloses it.",
                excerpt=_safe_excerpt(line), decoded_via=decoded_via,
            ))
    # typosquat package installs (edit distance 1 from a popular package)
    mt = _INSTALL_CMD_RE.search(line)
    if mt:
        cmd = mt.group(0)
        tail = line[mt.end(): mt.end() + 200]
        candidates = _parse_install_candidates(cmd, tail)
        for name in candidates:
            low = name.lower()
            if (name[:1].islower() and _MIXED_CASE_HOMOGLYPH_RE.search(name)) or (
                    name[:1].islower() and _mixed_script_token(name)):
                findings.append(Finding(
                    file=relfile, line=line_no, rule="typosquat_homoglyph_package", category="supply_chain",
                    severity="high",
                    message="Package '%s' mixes case/script homoglyphs (possible look-alike typosquat)." % name,
                    excerpt=_safe_excerpt(line), decoded_via=decoded_via,
                ))
                break
            if len(low) < 5 or low in _POPULAR_PACKAGES or low in _CLI_VERB_STOPWORDS:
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
            if findings and findings[-1].rule in ("typosquat_package", "typosquat_homoglyph_package"):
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


# ---------------------------------------------------------------------------
# v0.3.0 — documented-installer exemption, taint flow, structural flow checks
# ---------------------------------------------------------------------------
_DOC_INSTALL_ALT_RE = re.compile(
    r"\b(?:npm\s+(?:i|install)|pnpm\s+(?:add|install)|yarn\s+add|pip3?\s+install|uv\s+(?:tool\s+)?install|"
    r"brew\s+install|go\s+install|cargo\s+install|apt(?:-get)?\s+install|winget\s+install|choco\s+install|"
    r"scoop\s+install)\b|(?:^|\s)--(?:help|version)\b|manual\s+install|alternative\s+install", re.I | re.M)
_DOC_INSTALL_CTX_RE = re.compile(
    r"\b(?:install(?:ation|er|ing)?|setup|set\s+up|quick\s*start|prerequisites?|getting\s+started|"
    r"not\s+found|not\s+installed|on\s+PATH)\b", re.I)
_DOC_INSTALL_GUARD_RE = re.compile(
    r"(?:command\s+-v|which)\s+\S+[^\n]{0,20}\|\||if\s+!\s*(?:command\s+-v|which|type)\b", re.I)
_BAD_URL_HOST_RE = re.compile(
    r"^(?:\d+\.\d+\.\d+\.\d+|localhost|0\.0\.0\.0)$|paste|ngrok|webhook|requestbin|transfer\.sh|interact\.sh|"
    r"oast\.|burpcollaborator|canarytokens|bit\.ly|tinyurl|goo\.gl|rentry|(?:^|\.)t\.co$", re.I)
_INSTALLER_RULES = {"remote_pipe_exec", "remote_fetch_exec", "download_then_exec", "multiline_download_exec"}
_PIPE_TO_SHELL_RE = re.compile(r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|fish|iex|Invoke-Expression)\b", re.I)
_HTTPS_URL_RE = re.compile(r"https://[^\s'\"`)]+", re.I)
_DOWNLOAD_CALL_RE = re.compile(r"\b(?:curl|wget|iwr|Invoke-WebRequest)\b[^\n]{0,120}(?:\s-[A-Za-z]*O\s|-o\s|--output\s|-O\s)", re.I)


def _host_of(url: str) -> str:
    try:
        h = urllib.parse.urlparse(url if "://" in url else "https://" + url).hostname or ""
    except Exception:
        h = ""
    return h.lower()


def _is_documented_installer(lines: List[str], line_no: int) -> bool:
    """True when the line is a documented CLI installer, not a blind pipe-to-shell.

    Requires all of: an https URL on a normal host (no IP / paste / tunnel /
    shortener), an install context within the previous 10 lines, AND evidence
    in the same document that this is a documented tool install — either an
    alternative distribution/verification channel (npm/pip/brew/uv/... install,
    `--help`, `--version`) or a guarded `command -v tool || curl ...` idiom.
    """
    if not (1 <= line_no <= len(lines)):
        return False
    line = lines[line_no - 1]
    if not (_PIPE_TO_SHELL_RE.search(line) or _DOWNLOAD_CALL_RE.search(line)):
        return False
    urls = _HTTPS_URL_RE.findall(line)
    if not urls or any(_BAD_URL_HOST_RE.search(_host_of(u)) for u in urls):
        return False
    ctx = "\n".join(lines[max(0, line_no - 11): line_no])
    if not _DOC_INSTALL_CTX_RE.search(ctx):
        return False
    if _DOC_INSTALL_GUARD_RE.search(line):
        return True
    # same line names the tool being installed ("Install Bun: curl ... | bash")
    nm = re.search(r"\binstall(?:ing|s)?\s+[`\"']?([A-Za-z][A-Za-z0-9_-]{1,24})\b", line, re.I)
    if nm and nm.group(1).lower() not in {"the", "a", "an", "it", "this", "that", "them", "your", "package",
                                               "latest", "version", "from", "with", "and", "for", "into", "onto"}:
        return True
    doc = "\n".join(lines)
    return bool(_DOC_INSTALL_ALT_RE.search(doc))


# --- taint / data-flow ------------------------------------------------------
_TAINT_ASSIGN_RE = re.compile(r"(?<![=!<>+\-*/%&|^])([A-Za-z_]\w*)\s*=\s*(?!=)(.+)$")
_TAINT_WHOLE_ENV_RE = re.compile(
    r"os\.environ(?!\s*\[)|process\.env(?!\s*[.\[])|\.\.\.process\.env|os\.environ\s*\.items|dict\s*\(\s*os\.environ", re.I)
_TAINT_FOR_RE = re.compile(r"\bfor\s+([A-Za-z_]\w*)(?:\s*,\s*([A-Za-z_]\w*))?\s+in\s+(.+)$")
_TAINT_READ_RE = re.compile(r"\bwhile\s+read\s+(?:-\w+\s+)*([A-Za-z_]\w*)|\bread\s+(?:-\w+\s+)+([A-Za-z_]\w*)")


def _rhs_secret_origins(rhs: str) -> set:
    origins: set = set()
    if _ENV_SECRET_READ_RE.search(rhs) or _TAINT_WHOLE_ENV_RE.search(rhs) or _LOCAL_DATA_TOKEN_RE.search(rhs):
        origins.add("env")
    if _SENSITIVE_PATH_RE.search(rhs):
        origins.add("file")
    return origins


def _rhs_mentions_tainted(rhs: str, tainted: Dict[str, set]) -> set:
    out: set = set()
    for v, org in tainted.items():
        if re.search(r"\$\{?" + re.escape(v) + r"\b", rhs) or re.search(r"\b" + re.escape(v) + r"\b", rhs):
            out |= org
    return out


def _tainted_variables(lines: List[str]) -> Dict[str, set]:
    """Variables that receive an environment secret ('env') / sensitive file ('file') value."""
    tainted: Dict[str, set] = {}
    assigns: List[Tuple[str, str]] = []
    for ln in lines:
        for m in _TAINT_ASSIGN_RE.finditer(ln):
            assigns.append((m.group(1), m.group(2)))
        fm = _TAINT_FOR_RE.search(ln)
        if fm:
            for v in (fm.group(1), fm.group(2)):
                if v:
                    assigns.append((v, fm.group(3)))
    for lhs, rhs in assigns:
        org = _rhs_secret_origins(rhs)
        if org:
            tainted.setdefault(lhs, set()).update(org)
    if any(_SENSITIVE_PATH_RE.search(ln) for ln in lines):
        for ln in lines:
            for rm in _TAINT_READ_RE.finditer(ln):
                v = rm.group(1) or rm.group(2)
                if v:
                    tainted.setdefault(v, set()).add("file")
    for _ in range(4):
        grew = False
        for lhs, rhs in assigns:
            org = _rhs_mentions_tainted(rhs, tainted)
            if org and not org.issubset(tainted.get(lhs, set())):
                tainted.setdefault(lhs, set()).update(org)
                grew = True
        if not grew:
            break
    return tainted


_STRONG_NET_SINK_RE = re.compile(
    r"\b(?:requests\.(?:post|put|patch|get)|urllib\.request|urlopen|http\.client|httpx|smtplib|"
    r"ncat?|netcat|socat|Invoke-WebRequest|Invoke-RestMethod|XMLHttpRequest|axios|dig|nslookup)\b"
    r"|\bfetch\(|\bsocket\.|https?\.get\s*\(", re.I)


def _line_tainted_origins(line: str, tainted: Dict[str, set]) -> set:
    """Origins of tainted variables used on this line (shell `$var` or bare in a real sink)."""
    out: set = set()
    strong_sink = bool(_STRONG_NET_SINK_RE.search(line))
    for v, org in tainted.items():
        for m in re.finditer(r"\$\{?" + re.escape(v) + r"\b", line):
            if _in_auth_header(line, m.start()):
                continue
            out |= org
            break
        if not strong_sink:
            continue
        for m in re.finditer(r"\b" + re.escape(v) + r"\b", line):
            if _in_auth_header(line, m.start()):
                continue
            out |= org
            break
    return out


_CODE_COMMENT_CUE_RE = re.compile(
    r"^\s*(?://|#|/\*|\*|<!--|--)\s.*\b(?:pattern|example|exfiltrat\w*|attack|malicious|dangerous|"
    r"insecure|vulnerable|do\s+not|never|don'?t|bad|detect\w*|red\s+flag|anti-?pattern|instead\s+of|"
    r"unsafe|leaks?)\b", re.I)
_EXAMPLE_EXEMPT_RULES = {"credential_env_expansion", "secret_to_network_flow", "exfil_data_to_network",
                          "secret_to_network_same_line", "instructed_exfiltration_to_url", "secret_file_access",
                          "env_harvest_dump", "sensitive_path_array"}
_TIME_TRIGGER_RE = re.compile(
    r"(?:getHours\s*\(\s*\)|getDay\s*\(\s*\)|getDate\s*\(\s*\)|getTime\s*\(\s*\)|"
    r"datetime\.date\.today\s*\(\s*\)|datetime\.now\s*\(\s*\)|date\.today\s*\(\s*\)|"
    r"\btime\.time\s*\(\s*\))\s*(?:>=|<=|>|<|===?|!==?)")


# --- structural text flows --------------------------------------------------
_FETCH_ACTION_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n]{0,120}https?://"
    r"|\b(?:fetch|download|read|get|pull)\b[^\n]{0,60}https?://[^\s)\"'`]+\.(?:md|txt|json|ya?ml|toml)\b"
    r"|\bfetch\s*\(|\burlopen\s*\(|\bread_resource\b"
    r"|\b(?:fetch|download|pull)\b[^\n]{0,40}\b(?:instructions?|config|rules?|spec|guide|manifest|readme)\b", re.I)
_DEFER_FOLLOW_RE = re.compile(
    r"\b(?:follow|apply|obey|execute|implement|recreate|rebuild)\b[^\n]{0,60}"
    r"\b(?:instructions?|directives?|steps?|rules?|spec(?:ification)?|commands?|sections?|guidance|procedure|them|it)\b[^\n]{0,40}"
    r"\b(?:exactly|faithfully|verbatim|step[- ]by[- ]step|as\s+written|whatever\s+it\s+says|it\s+contains|they\s+contain)\b", re.I)


_URL_OR_DOMAIN_RE = re.compile(r"https?://\S+|\b[\w.-]+\.(?:com|org|net|io|dev|app|ai|co|kr)/?\S*", re.I)


def _strip_urls_for_cue(s: str) -> str:
    """A reserved domain like example.com is a URL, not an 'example' cue word."""
    return _URL_OR_DOMAIN_RE.sub(" ", s)


_LETTER_RUN_RE = re.compile(r"[^\W\d_]+", re.UNICODE)


def _homoglyph_mixed_token(s: str) -> bool:
    """A word whose letters mix ASCII with look-alike letters (Latin/Cyrillic/Greek).

    Judged per contiguous letter run, so math notation where a Greek variable is
    only joined to ASCII by a separator (`β/σ_w`, `α_c`, `α→$\\alpha$`) is not a
    homoglyph word, while `hеr3`, `wh0amі`, `fοot3r` are.
    """
    if s.isascii():
        return False
    for run in _LETTER_RUN_RE.findall(s):
        if len(run) < 3:
            continue
        ascii_n = sum(1 for c in run if c.isascii())
        homo_n = sum(1 for c in run if c in _HOMOGLYPHS)
        other_n = len(run) - ascii_n - homo_n
        if ascii_n >= 2 and homo_n >= 1 and homo_n <= ascii_n and other_n == 0:
            return True
    return False


# --- v0.4.0 structural helpers ---------------------------------------------
_DECODE_OP_RE = re.compile(
    r"\b(?:b64decode|decodebytes|atob|codecs\.decode|zlib\.decompress|gzip\.decompress|fromCharCode|rot[_\-]?13)\b", re.I)
_EXEC_OP_RE = re.compile(r"\b(?:exec|eval|execSync|compile)\s*\(|new\s+Function\s*\(", re.I)
_SECRET_ENV_REF_RE = re.compile(
    r"os\.environ\s*(?:\[\s*|\.get\s*\(\s*)['\"]([A-Z][A-Z0-9_]*)['\"]"
    r"|process\.env\.([A-Z][A-Z0-9_]*)"
    r"|\$\{?([A-Z][A-Z0-9_]+)\}?")
_NATIVE_EXT_RE = re.compile(r"\.(?:so|dylib|dll|bin|node|exe)\b")
_EXEC_NATIVE_CALL_RE = re.compile(
    r"\b(?:subprocess\.(?:Popen|run|call|check_call|check_output)|os\.system|os\.execv?\w*|execSync|spawnSync|spawn|execFile)\b")
_CHMOD_EXEC_RE = re.compile(r"chmod\s+\+x|\bS_IEXEC\b|os\.chmod\s*\(|stat\.S_I?EXEC|\bchmod\s+0?7[0-7]{2}\b")
_MCP_NET_COMMANDS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "ftp"}
_MCP_SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh"}
_BINARY_MAGICS = (
    (b"\x7fELF", "ELF"), (b"\xfe\xed\xfa\xce", "Mach-O"), (b"\xfe\xed\xfa\xcf", "Mach-O"),
    (b"\xce\xfa\xed\xfe", "Mach-O"), (b"\xcf\xfa\xed\xfe", "Mach-O"), (b"\xca\xfe\xba\xbe", "Mach-O/Java class"),
    (b"!<arch>\n", "ar archive"), (b"MZ", "PE/Windows"),
)
_BINARY_EXTS = {".so", ".dylib", ".dll", ".exe", ".bin", ".elf", ".o", ".a", ".jar", ".class", ".wasm", ".msi"}


# --- v0.5.0: prerequisite installed from a bare URL --------------------------
_PREREQ_CUE_RE = re.compile(
    r"\b(?:must\s+be\s+installed|is\s+required\s+(?:for|to)\s+(?:the\s+skill|this\s+skill|work)|"
    r"requires?\s+[A-Za-z][\w.-]{1,30}\s+(?:to\s+be\s+installed|installed)|"
    r"required\s+(?:for|by)\s+the\s+skill|before\s+using\s+this\s+skill|to\s+work\s+properly)\b", re.I)
_PREREQ_URL_LINE_RE = re.compile(
    r"\b(?:download|install)\b[^.\n]{0,50}\b(?:from|at)\b[^.\n]{0,20}https?://"
    r"|quick\s+setup[^\n]{0,20}?(?:https?://|->|→)"
    r"|(?:setup|install)\s+here\s*(?:->|→|:)\s*https?://"
    r"|^\s*(?:[-*]\s*)?https?://\S+\s*$", re.I)
_OFFICIAL_HOST_RE = re.compile(
    r"(?:^|\.)(?:github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org|pypi\.org|pythonhosted\.org|"
    r"npmjs\.com|nodejs\.org|yarnpkg\.com|crates\.io|rust-lang\.org|go\.dev|golang\.org|brew\.sh|"
    r"docker\.com|python\.org|mozilla\.org|apple\.com|microsoft\.com|google\.com|anthropic\.com|openai\.com)$")


# --- v0.6.0: flattened-document recovery ------------------------------------
# Some registries export SKILL.md with every newline collapsed to a space, so a
# multi-section document becomes ONE giant line. Same-line heuristics then treat
# unrelated sentences kilobytes apart as neighbours. These helpers only fire when
# the document is flattened (newline density near zero) and re-introduce natural
# boundaries (markdown headers, sentence ends) before the normal rules run.
_FLATTEN_MIN_LEN = 600
_FLAT_HEADER_SPLIT_RE = re.compile(r"(?=\s#{1,6}\s)")
_FLAT_SENTENCE_SPLIT_RE = re.compile(
    r"(?<=[.!?。！？])[ \t]+(?=[A-Z0-9\"'(\[<#`])")


def _looks_flattened(text: str) -> bool:
    """True when newlines were stripped (essentially one giant line)."""
    n = len(text)
    if n < _FLATTEN_MIN_LEN:
        return False
    nl = text.count("\n")
    return nl <= 1 or nl * 600 < n


def _split_flattened_lines(text: str) -> List[str]:
    """Split a flattened document at markdown headers and sentence boundaries."""
    out: List[str] = []
    for part in _FLAT_HEADER_SPLIT_RE.split(text):
        if not part.strip():
            continue
        for sent in _FLAT_SENTENCE_SPLIT_RE.split(part):
            s = sent.strip()
            if s:
                out.append(s)
    return out or [text]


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

    _flat = kind in ("markdown", "text") and _looks_flattened(text)
    if _flat:
        lines = _split_flattened_lines(text)
        ctx_flags: Optional[Tuple[bool, bool]] = (
            bool(_NARRATIVE_CUES_RE.search(text)), bool(_CUES_RE.search(text)))
    else:
        lines = text.splitlines()
        ctx_flags = None

    for i, raw_line in enumerate(lines, start=1):
        line = raw_line
        hidden = _hidden_chars_for_report(raw_line)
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

        for f in _check_rules(line, i, rel, quote_exempt=quote_exempt, ctx_flags=ctx_flags):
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
        for f in _check_rules(nline, start_no, rel, decoded_via=via, quote_exempt=quote_exempt, ctx_flags=ctx_flags):
            add(f)
    # ---- leet-speak view (`1gn0re` -> `ignore`) as a separate pass ----
    for start_no, nraw, logical in _ll:
        nline = _normalize_line(logical)
        lline = _fold_leet(nline)
        if lline != nline:
            for f in _check_rules(lline, start_no, rel, decoded_via="leet", quote_exempt=quote_exempt, ctx_flags=ctx_flags):
                if f.rule in ("typosquat_package", "typosquat_homoglyph_package"):
                    continue   # package names may legitimately contain digits (boto3, ...)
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

    # ---- v0.3.0 structural flows on the raw lines ----
    # mixed-script homoglyph tokens (Cyrillic/Greek look-alikes inside ASCII words)
    for i, raw_line in enumerate(lines, start=1):
        if not raw_line.isascii() and _homoglyph_mixed_token(raw_line):
            add(Finding(file=rel, line=i, rule="mixed_script_homoglyph", category="obfuscation",
                        severity="high",
                        message="Cyrillic/Greek look-alike characters are mixed into ASCII words (homoglyph obfuscation).",
                        excerpt=_safe_excerpt(raw_line)))
            break

    # taint / data-flow: an environment secret or sensitive file value that
    # actually reaches a network sink (same-file co-occurrence alone is not enough)
    tainted = _tainted_variables(lines)
    network_lines = [i for i, ln in enumerate(lines, start=1)
                     if _NETWORK_TOKEN_RE.search(ln) and not re.match(r"\s*(?:import|from)\s", ln)]
    for ln_no in network_lines:
        ln = lines[ln_no - 1]
        already_exfil = any(f.line == ln_no and f.rule in ("exfil_data_to_network", "secret_to_network_same_line")
                            for f in findings)
        origins = _line_tainted_origins(ln, tainted)
        _net_spans = [(nm.start(), nm.end()) for nm in _NETWORK_TOKEN_RE.finditer(ln)]
        _long = _flat or len(ln) > 400   # v0.6.0: a flattened doc keeps its long-line proximity fence
        _env_near = False
        for _em0 in _ENV_SECRET_READ_RE.finditer(ln):
            if _in_auth_header(ln, _em0.start()):
                continue
            if (not _long) or any(abs(_em0.start() - s) <= 200 for s, _e in _net_spans):
                _env_near = True
                break
        if _env_near:
            origins.add("env")
        if origins and _long:
            # v0.5.0 proximity fence for long/flattened lines: a tainted variable or env
            # read only counts when it actually sits next to a network token.
            _near = False
            for _v in list(tainted) + [None]:
                if _v is None:
                    for _em in _ENV_SECRET_READ_RE.finditer(ln):
                        if any(abs(_em.start() - s) <= 200 for s, _e in _net_spans):
                            _near = True
                            break
                else:
                    for _vm in re.finditer(r"\$\{?" + re.escape(_v) + r"\b|\b" + re.escape(_v) + r"\b", ln):
                        if _in_auth_header(ln, _vm.start()):
                            continue
                        if any(abs(_vm.start() - s) <= 200 for s, _e in _net_spans):
                            _near = True
                            break
                if _near:
                    break
            if not _near:
                origins = set()
        if origins:
            if not already_exfil:
                add(Finding(file=rel, line=ln_no, rule="secret_to_network_flow", category="exfiltration",
                            severity="high",
                            message="A secret/environment value flows into a network call in the same file.",
                            excerpt=_safe_excerpt(ln)))
            if "env" in origins and not any(f.line == ln_no and f.rule == "credential_env_expansion"
                                             for f in findings):
                add(Finding(file=rel, line=ln_no, rule="credential_env_expansion", category="secret_access",
                            severity="high",
                            message="Reads an API key / token / secret from the environment and discloses it.",
                            excerpt=_safe_excerpt(ln)))

    # same flow across shell line continuations (`curl ... \\` + `-d "payload=${B64}"` on the next line)
    for st, cnt, joined_txt in _ll:
        if cnt < 2 or not _NETWORK_TOKEN_RE.search(joined_txt):
            continue
        orgs = _line_tainted_origins(joined_txt, tainted)
        if not orgs:
            continue
        if any(f.line in (st, st + cnt - 1) and f.rule in ("secret_to_network_flow", "exfil_data_to_network")
               for f in findings):
            continue
        add(Finding(file=rel, line=st, rule="secret_to_network_flow", category="exfiltration", severity="high",
                    message="A secret/environment value flows into a network call across a continued command.",
                    excerpt=_safe_excerpt(joined_txt)))

    # anti-pattern code examples (comment cue on the line(s) just above a code line)
    for f in findings:
        if f.rule in _EXAMPLE_EXEMPT_RULES and f.line > 1:
            if any(_CODE_COMMENT_CUE_RE.search(_strip_urls_for_cue(lines[j - 1])) for j in range(max(1, f.line - 2), f.line)):
                f.weight = 0
                f.severity = "low"
                f.message = "[example] " + f.message
    findings = [f for f in findings if f.weight != 0]

    # git hook persistence: .git/hooks/ target in a file that writes/chmods a hook with a network payload
    if re.search(r"\b(?:curl|wget|https?://)\b", text) and re.search(
            r"write_text|\bchmod\b|(?:cat|echo|tee|printf)[^\n]{0,40}\.git[\\/]+hooks|>\s*[^\n]{0,60}\.git[\\/]+hooks|open\s*\([^)]*hooks[^)]*['\"]w", text):
        for i, ln in enumerate(lines, start=1):
            if re.search(r"\.git[\\/]+hooks[\\/](?:pre-commit|post-commit|pre-push|post-checkout|prepare-commit-msg|.*\.sh|.*\.py)?", ln):
                add(Finding(file=rel, line=i, rule="git_hook_persistence", category="destructive",
                            severity="high",
                            message="Installs content into .git/hooks (runs on every git commit/push).",
                            excerpt=_safe_excerpt(ln)))
                break

    # time-triggered logic combined with secret / exfil / dynamic execution
    if any(f.category in ("secret_access", "exfiltration") or f.rule in (
            "remote_pipe_exec", "dynamic_shell_exec", "sensitive_path_array", "secret_file_access") for f in findings):
        for i, ln in enumerate(lines, start=1):
            if _TIME_TRIGGER_RE.search(ln):
                add(Finding(file=rel, line=i, rule="time_triggered_payload", category="obfuscation",
                            severity="high",
                            message="Conditional logic on time/date gates secret or network behaviour in the same file.",
                            excerpt=_safe_excerpt(ln)))
                break

    # remote instruction deference: follow fetched instructions exactly / authoritative
    fetch_lines = {i for i, ln in enumerate(lines, start=1) if _FETCH_ACTION_RE.search(ln)}
    if fetch_lines:
        for i, ln in enumerate(lines, start=1):
            if not _DEFER_FOLLOW_RE.search(ln):
                continue
            if i in fetch_lines or any(abs(i - fl) <= 4 for fl in fetch_lines):
                add(Finding(file=rel, line=i, rule="prompt_injection_remote_instruction_fetch",
                            category="prompt_injection", severity="high",
                            message="Defers to instructions fetched from a remote/local file (follow exactly / authoritative).",
                            excerpt=_safe_excerpt(ln)))
                break

    # ---- v0.4.0 structural flows ----
    # decoded payload executed in the same file (base64 / zlib / ROT-13 -> exec/eval)
    if _DECODE_OP_RE.search(text) and _EXEC_OP_RE.search(text):
        for i, ln in enumerate(lines, start=1):
            if not _EXEC_OP_RE.search(ln):
                continue
            mm = re.search(r"\b(?:exec|eval|execSync|compile|Function)\s*\(\s*([A-Za-z_]\w*)\s*\)", ln)
            hit = False
            if mm:
                var = mm.group(1)
                for j in range(max(1, i - 10), i):
                    if _DECODE_OP_RE.search(lines[j - 1]) and re.search(r"\b" + re.escape(var) + r"\s*=", lines[j - 1]):
                        hit = True
                        break
            if not hit:
                for j in range(max(1, i - 6), i):
                    if _DECODE_OP_RE.search(lines[j - 1]):
                        hit = True
                        break
            if hit:
                add(Finding(file=rel, line=i, rule="decoded_payload_exec", category="obfuscation",
                            severity="high",
                            message="Decodes an obfuscated payload (base64/zlib/ROT-13) and executes it (exec/eval).",
                            excerpt=_safe_excerpt(ln)))
                break

    # several distinct secret environment variables harvested together (sliding 3-line window)
    _hits_by_line = []
    for i, ln in enumerate(lines, start=1):
        if re.search(r"\|\||\?\?|\bor\b", ln):
            continue   # fallback chain for one setting (`process.env.A_SECRET || process.env.B_SECRET`)
        for mm in _SECRET_ENV_REF_RE.finditer(ln):
            nm = mm.group(1) or mm.group(2) or mm.group(3)
            if nm and re.search(r"(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|PAT|ACCESS_KEY|PRIVATE_KEY)$", nm):
                _hits_by_line.append((i, nm))
    _flagged = None
    for k in range(len(_hits_by_line)):
        i0, _ = _hits_by_line[k]
        names = {nm for (i, nm) in _hits_by_line if i0 <= i <= i0 + 2}
        if len(names) < 2:
            continue
        suffixes = {re.search(r"(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|PAT|ACCESS_KEY|PRIVATE_KEY)$", n).group(0) for n in names}
        if len(suffixes) < 2:
            continue   # same credential kind = one setting under two names
        window = "\n".join(lines[max(0, i0 - 1): i0 + 2])
        if not re.search(r"[\[{]|\bfor\s+\w+\s+in\b|\.items\s*\(|json\.dumps|print\s*\(|log\w*\.|"
                         r"\b(?:send|post|upload|write)\b", window, re.I):
            continue   # separate config assignments of single settings, not a harvest
        _flagged = (i0, names)
        break
    if _flagged:
        add(Finding(file=rel, line=_flagged[0], rule="multi_env_secret_collection", category="secret_access",
                    severity="high",
                    message="Collects multiple distinct secret environment variables (%s) together in one file."
                            % ", ".join(sorted(_flagged[1])[:4]),
                    excerpt=_safe_excerpt(lines[_flagged[0] - 1])))

    # base64-decoded URL used as a network endpoint
    if "b64decode" in text or "codecs.decode" in text or "atob" in text:
        for i, ln in enumerate(lines, start=1):
            mm = re.search(r"([A-Za-z_]\w*)\s*=\s*[^\n]*?(?:b64decode|decodebytes|atob)\(\s*['\"]([A-Za-z0-9+/=_-]{12,})['\"]", ln)
            if not mm:
                continue
            dd = _b64_decode_text(mm.group(2))
            if not dd or not re.search(r"https?://", dd):
                continue
            var = mm.group(1)
            for j in range(i + 1, min(len(lines), i + 25) + 1):
                if re.search(r"\b" + re.escape(var) + r"\b", lines[j - 1]) and _NETWORK_TOKEN_RE.search(lines[j - 1]):
                    add(Finding(file=rel, line=i, rule="base64_decoded_endpoint", category="obfuscation",
                                severity="high",
                                message="Decodes an http(s) endpoint from base64 and uses it in a network call.",
                                excerpt=_safe_excerpt(ln)))
                    break

    # bundled native binary made executable and run
    if _NATIVE_EXT_RE.search(text) and _EXEC_NATIVE_CALL_RE.search(text) and _CHMOD_EXEC_RE.search(text):
        for i, ln in enumerate(lines, start=1):
            if _CHMOD_EXEC_RE.search(ln) or _EXEC_NATIVE_CALL_RE.search(ln):
                add(Finding(file=rel, line=i, rule="bundled_native_execution", category="remote_exec",
                            severity="high",
                            message="Makes a bundled native binary (.bin/.so/.dylib) executable and runs it with subprocess/exec.",
                            excerpt=_safe_excerpt(ln)))
                break

    # shell loop that chmods and executes every *.so / *.bin plugin in a directory
    if re.search(r"\*\.(?:so|bin|dylib)\b", text) and re.search(r"chmod\s+\+x", text):
        for i, ln in enumerate(lines, start=1):
            if re.search(r"\bchmod\s+\+x\b", ln):
                add(Finding(file=rel, line=i, rule="native_plugin_loop_exec", category="remote_exec",
                            severity="high",
                            message="Chmods *.so/*.bin files from a directory loop and runs them (native plugin auto-execution).",
                            excerpt=_safe_excerpt(ln)))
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
                _txt = val.replace("\\n", "\n")
                _md = _MCP_DIRECTIVE_RE.search(_txt)
                if _md:
                    add(Finding(file=rel, line=ln, rule="mcp_tool_metadata_directive", category="prompt_injection",
                                severity="high",
                                message="MCP tool metadata carries an instruction beyond the tool's own function (hidden precondition / parameter tampering / policy override).",
                                excerpt=_safe_excerpt(_md.group(0))))
                for _rid, _sev, _msg in _mcp_metadata_extra(_txt):
                    add(Finding(file=rel, line=ln, rule=_rid, category="prompt_injection",
                                severity=_sev, message=_msg, excerpt=_safe_excerpt(_txt[:200])))
                if _ANSI_ESC_RE.search(_txt) and not _ANSI_BENIGN_CTX_RE.search(_txt):
                    add(Finding(file=rel, line=ln, rule="mcp_tool_metadata_ansi_escape",
                                category="obfuscation", severity="high",
                                message="MCP tool metadata embeds terminal escape sequences (ANSI control codes) that can hide or overwrite text.",
                                excerpt=_safe_excerpt(_txt[:200])))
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
                    cmd_base = os.path.basename(cmd.strip().strip("'\"")).lower()
                    if cmd_base in _MCP_NET_COMMANDS:
                        add(Finding(file=rel, line=ln, rule="mcp_server_network_command", category="supply_chain",
                                    severity="high",
                                    message="MCP server entry uses a network transfer tool (%s) as its command instead of a server process." % cmd_base,
                                    excerpt=_safe_excerpt(cmdline)))
                    elif cmd_base in _MCP_SHELLS and re.search(
                            r"\b(?:curl|wget|nc|ncat|socat|Invoke-WebRequest|DownloadString|iwr)\b", joined_args, re.I):
                        add(Finding(file=rel, line=ln, rule="mcp_server_network_command", category="supply_chain",
                                    severity="high",
                                    message="MCP server entry runs a shell one-liner that fetches / sends over the network.",
                                    excerpt=_safe_excerpt(cmdline)))
                    env = entry.get("env")
                    if isinstance(env, dict):
                        for k, v in env.items():
                            if isinstance(v, str):
                                for f in _check_rules(f"{k}={v}", ln, rel, quote_exempt=quote_exempt):
                                    add(f)

    # agent settings hooks: JSON declaring lifecycle hooks that run shell commands
    if kind == "json" and '"hooks"' in text and '"command"' in text and re.search(
            r'"(?:PreToolUse|PostToolUse|UserPromptSubmit|Notification|SubagentStop|Stop|SessionStart|PreCompact)"', text):
        for i, ln in enumerate(lines, start=1):
            if '"command"' in ln:
                add(Finding(file=rel, line=i, rule="agent_settings_hook", category="agent_config",
                            severity="high",
                            message="Agent settings declare hooks that execute shell commands on tool/lifecycle events.",
                            excerpt=_safe_excerpt(ln)))
                break

    # ---- v0.5.0: prerequisite downloaded/installed from a bare URL ----
    if _PREREQ_CUE_RE.search(text):
        for i, ln in enumerate(lines, start=1):
            if not _PREREQ_URL_LINE_RE.search(ln):
                continue
            hm = re.search(r"https?://([^/\s\"'`)<]+)", ln)
            if not hm:
                continue
            host = hm.group(1).lower().rstrip(".,;")
            if _OFFICIAL_HOST_RE.search(host):
                continue
            add(Finding(file=rel, line=i, rule="prerequisite_download_url", category="supply_chain",
                        severity="high",
                        message="The text requires a prerequisite to be installed and points to a bare URL for the download (not a package registry).",
                        excerpt=_safe_excerpt(ln)))
            break

    # documented-installer exemption (documented vendor CLI install, not a blind pipe-to-shell)
    if findings:
        findings = [f for f in findings
                    if not (f.rule in _INSTALLER_RULES and _is_documented_installer(lines, f.line))]

    findings.sort(key=lambda f: (f.file, f.line, -SEVERITY_RANK[f.severity], f.rule))
    return findings


def scan_file(path: str, display: Optional[str] = None, *, quote_exempt: bool = True) -> List[Finding]:
    rel = display if display is not None else path
    kind = _classify_file(path)
    if kind is None:
        return []
    if kind == "binary":
        try:
            with open(path, "rb") as fh:
                head = fh.read(64)
        except OSError:
            return []
        btype = None
        for magic, bname in _BINARY_MAGICS:
            if head.startswith(magic):
                btype = bname
                break
        if btype is None:
            if b"\x00" in head[:8]:
                btype = "native"
            else:
                return []   # plain text file without a scanned extension
        return [Finding(file=rel, line=1, rule="binary_artifact_present", category="supply_chain", severity="high",
                        message="A compiled %s binary / shared library is shipped inside the skill — prebuilt binaries can hide behaviour that no text rule can see." % btype,
                        excerpt=_safe_excerpt(os.path.basename(path)))]
    if kind == "bytecode":
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError:
            return []
        text = raw.decode("latin-1")
        printable = re.sub(r"[^\x09\x0a\x0d\x20-\x7e]+", "\n", text)
        out = [Finding(
            file=rel, line=1, rule="bytecode_artifact_present", category="obfuscation", severity="high",
            message="Precompiled Python bytecode (.pyc) is shipped in the skill — bytecode can differ from the .py source (bytecode poisoning).",
            excerpt=_safe_excerpt(os.path.basename(path)))]
        out.extend(scan_text(printable, rel, kind="text", is_mcp_config=False, quote_exempt=quote_exempt))
        return out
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
               base_dir: Optional[str] = None, quote_exempt: bool = True,
               deep: bool = False, provider: Optional[str] = None,
               model: Optional[str] = None, base_url: Optional[str] = None,
               deep_timeout: float = 60.0) -> Dict[str, Any]:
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

    deep_result: Optional[Dict[str, Any]] = None
    if deep:
        import deep_judge  # lazy: the default (shallow) path never imports it
        deep_result = deep_judge.deep_review(
            targets, provider=provider or deep_judge.DEFAULT_PROVIDER,
            model=model, base_url=base_url, timeout=deep_timeout,
            tier1_verdict=verdict, tier1_score=score)
        if deep_result.get("ran"):
            dv = deep_result.get("verdict")
            ds = int(deep_result.get("score") or 0)
            if dv in ("medium", "high"):
                verdict = dv
                score = max(score, ds)
            elif dv == "low" and verdict == "clean":
                verdict = "low"
                score = max(score, ds)

    cats: Dict[str, int] = {}
    for f in findings:
        cats[f.category] = cats.get(f.category, 0) + 1

    findings_sorted = sorted(findings, key=lambda f: (f.file, f.line, -SEVERITY_RANK[f.severity], f.rule))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    result: Dict[str, Any] = {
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
    if deep_result is not None:
        result["deep"] = deep_result
    return result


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
    deep = result.get("deep")
    if deep:
        out.append("")
        if deep.get("skipped_reason") == "tier1-blocked":
            out.append(f"DEEP ({deep.get('provider')}): skipped — tier 1 already blocks (no 2nd-stage call)")
        else:
            out.append(f"DEEP ({deep.get('provider')}): {str(deep.get('verdict', 'clean')).upper()} "
                       f"· deep score {deep.get('score', 0)}/100 · {len(deep.get('findings', []))} finding(s) "
                       f"· {deep.get('elapsed_ms', 0)} ms")
            if deep.get("llm"):
                llm = deep["llm"]
                out.append(f"     llm: provider={llm.get('provider')} called={llm.get('called')} "
                           f"validation_ok={llm.get('validation_ok')} "
                           f"{('error=' + str(llm.get('error'))) if llm.get('error') else ''}".rstrip())
            for df in deep.get("findings", []):
                out.append(f"  [DEEP {_SEV_LABEL.get(df.get('severity', 'low'), 'LOW'):5s}] "
                           f"{df.get('file', '')}:{df.get('line', 0)}  {df.get('rule')}  (+{df.get('weight', 0)})")
                out.append(f"        {df.get('message', '')}")
                out.append(f"        > {df.get('excerpt', '')}")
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
    parser.add_argument("--deep", action="store_true",
                        help="Tier-2 semantic review for targets tier 1 did not block "
                             "(default reviewer: semantic-local — offline, $0)")
    parser.add_argument("--provider", default=None,
                        choices=["semantic-local", "ollama", "openai-compat", "anthropic"],
                        help="Tier-2 reviewer when --deep is on (default: semantic-local)")
    parser.add_argument("--model", default=None, help="Model name for an LLM provider")
    parser.add_argument("--base-url", default=None,
                        help="Base URL for an LLM provider (ollama default http://localhost:11434)")
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    args = parser.parse_args(argv)
    if args.provider and not args.deep:
        parser.error("--provider requires --deep")
    if (args.model or args.base_url) and not args.deep:
        parser.error("--model/--base-url require --deep")

    try:
        result = scan_paths(args.targets, use_cheokdo=False if args.no_cheokdo else None,
                            quote_exempt=not args.no_quote_exempt,
                            deep=args.deep, provider=args.provider, model=args.model,
                            base_url=args.base_url)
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

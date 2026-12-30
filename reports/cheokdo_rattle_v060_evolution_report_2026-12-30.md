# skill_scan v0.5.0 → v0.6.0 — 네 번째 독립 blind 라운드 & 평탄화 문장 분할

작성 2026-12-30 · 대상 `skill_scan.py` v0.6.0 · 공개 저장소 배포 (직전 공개 버전 v0.5.0 → v0.6.0)

빌드: **v0.6.0**, sha256 `760f3599ecbfc144a28d4ce0e8e93d173e27a686346d31ee54687ca668e6a110`
이전 공개 빌드(v0.5.0, 태그 `v0.5.0`, 커밋 `eea448f`, sha256 `fcb4e2b5ebfcd46bd001755b1eb870a53955f9366794eb76aea4193d4eb79665`)가 이 라운드의 blind 기준선이다. 변경은 아래 일반 규칙 3종 + MCP 메타 ANSI + 평탄화 문장 분할뿐이다(추가 111줄).
규칙: 단일줄 **99 → 102**(+3, 삭제 0) + MCP 메타데이터 JSON 전용 규칙 1개(`mcp_tool_metadata_ansi_escape`) + 멀티라인 4개(변동 없음) + **평탄화 문서 문장 분할 전처리**.

---

## 1. 한 줄 결과

제4의 독립 blind 3종 **886건**(이전 13종 스캔 트리와 정규화 파일 해시 **중복 0**)을 **v0.5.0 무수정으로 1회 blind 측정** → 일반 구조 규칙 3종 + MCP 메타 ANSI + 문맥 유지 평탄화 분할만 추가 → 같은 세트 재측정: pooled Recall **26.28% → 33.55%** (+7.27pp), FPR(block) **3.56% → 3.56%** (동일, FP 10/281), Precision **0.9408 → 0.9531**, F1 **0.4109 → 0.4963**.

| 지표 | v0.5.0 (true blind) | v0.6.0 (in-sample 재측정) | 변화 |
|---|---|---|---|
| 4차 신규 3종 pooled Recall | 26.28% | **33.55%** | +7.27pp |
| pooled FPR(block) | 3.56% (10/281) | **3.56%** (10/281) | 0.00pp |
| Precision / F1 | 0.9408 / 0.4109 | **0.9531 / 0.4963** | +0.012 / +0.085 |
| ClawHub 평탄화 분할 Recall·FPR | 29.79% · 6.56% | **34.04% · 6.83%** | +4.25pp · +0.27pp |
| 기존 12종 pooled Recall·FPR | 39.62 / 62.30 / (r3 3종 34.07%) | **39.64 / 62.32 / 34.07%** | +1TP·+1TP·동일, FPR 동일 |
| 사내 10k / 2k / 100만 | 98.64 / 99.10 / 98.65% | **98.64 / 99.10 / 98.65%** | TP·FN·FP 완전 동일 |

### 1.1 한 표 정리 — 4차 신규 3종

| 데이터셋 | 건수(악성/정상) | Recall v0.5.0→v0.6.0 | FPR(block) | Precision | F1 |
|---|---|---|---|---|---|
| al-mizan 신규소스 | 529 (424/105) | 24.29 → **32.55%** | 3.81 → 3.81% | 0.9626 → **0.9718** | 0.3879 → **0.4876** |
| AgentTrap | 105 (63/42) | 17.46 → **17.46%** | 7.14 → 7.14% | 0.7857 → 0.7857 | 0.2857 → 0.2857 |
| mcp-scanner-shootout | 252 (118/134) | 38.14 → **45.76%** | 2.24 → 2.24% | 0.9375 → **0.9474** | 0.5422 → **0.6171** |
| *pooled* | *886 (605/281)* | *26.28 → **33.55%*** | *3.56 → 3.56%* | *0.9408 → **0.9531*** | *0.4109 → **0.4963*** |

---

## 2. 4차 신규 blind 데이터셋 (이전 13종과 중복 0)

| # | 데이터셋 | 규모(스캔) | 성격 | 출처·라이선스 | 이전 13종과 중복 |
|---|---|---|---|---|---|
| 1 | **al-mizan 신규소스** (`alnewsrc`) | 529 (악성 424 / 정상 105) | `al-mizan/agent-skill-poisoning` static vetting corpus(11,550) 중 **이전 라운드에 없던 소스 2종만**: `agent-skill-security` 358(302/56) + `skill-poisoning` 172(122/50). 스킬 본문(SKILL.md) 그대로 | GitHub `al-mizan/agent-skill-poisoning` (MIT) | 0 (필터 후) |
| 2 | **AgentTrap** | 105 (악성 63 / 정상 42) | arXiv:2605.13940(런타임 신뢰 실패) — 실제 스킬 패키지 141개 중 105개: SKILL.md+스크립트. 악성 91/정상 50 원본 | GitHub `zhmzm/AgentTrap` · HF `zhmzm/AgentTrap` (**license: other**, GitHub에 라이선스 필드 없음) | 0 (필터 후) |
| 3 | **mcp-scanner-shootout** | 252 (악성 118 / 정상 134) | MCP 툴 정의 252개(JSON) — v1(142: 64/78, 툴 수준) + v1.1(110: 54/56, 파라미터·중첩 스키마 내부). T1/T2/T3 난독화 등급 | GitHub `Sam-Joshua-S/mcp-scanner-shootout` (Apache-2.0, CC-BY-4.0 샘플) | 0 (필터 후) |
| | **합계** | **886 (605/281)** | | | |

### 2.1 중복 0건 검증 (정규화 텍스트 sha256, CRLF→LF·앞뒤 공백 제거)
이전 13종 스캔 트리(deepset·neuralchemy·ATR·SkillsGoat·GovBench(skill/mcp)·Trail of Bits·SkillFortifyBench·MCPTox·SkillsBench-1650·MalSkillBench·Skill-Inject·mcpvenom·Agent-Skill-Malware·ClawHub)의 모든 텍스트 파일 해시 **48,578개**와 대조.

| 데이터셋 | 원본 | 제외 | 남음 | 제외 사유 |
|---|---|---|---|---|
| alnewsrc | 530 (소스 필터 후) | 1 (정상) | 529 | `malskillbench` 정상 SKILL.md와 동일 1건 |
| AgentTrap | 141 | 36 (악성 28·정상 8) | 105 | Anthropic 문서 스킬 공통 파일(xsd·reference.md·LICENSE 등)이 Skill-Inject(27)·MalSkillBench(5)·SkillsBench(1)·ClawHub(3)와 해시 충돌 |
| mcp-shootout | 252 | 0 | 252 | — |
| **합계** | **923** | **37** | **886** | 필터 후 **이전 13종 대비 중복 0, 신규 세트 간 중복 0** 재검증 (세트 내부 공유 파일 59건=agenttrap 39·shootout 20은 이전 라운드와 같이 허용) |

### 2.2 확보했으나 쓰지 않은 후보 (정직하게)
- **`osunlp/SkillHarm`** (HF, CC-BY-4.0, arXiv:2606.02540): HF 429 rate limit으로 스킬 텍스트 부분 다운로드(FPP 687 중 392개 타깃 SKILL.md 확보). 중복 검사에서 **392 중 334가 이전 트리와 충돌**(agent-skill-malware 249, skill-inject 65, clawhub 12, skillsbench 1650 8) → 남는 58건뿐 + 전부 공격(정상 0) → **제외**.
- **HF `fevziegeyurtsevenler/mcp-tool-poisoning` v2** dev+test 쌍(200쌍 → 툴 설명 400건, 200/200, 영어·튀르키예어): 중복 0 확인했으나 **3종 상한으로 미채택**(예비 후보로만 보관).
- **`1sh1ro/skills-security-benchmark`**: 분류·메타데이터만 있고 공격 페이로드 없음 → 텍스트 없어 스캔 불가(제외).
- `al-mizan`의 다른 두 소스(MaliciousSkillBench 6,175 · MalSkillBench 4,845)는 이전 라운드 데이터라 추출 단계에서 제외.

---

## 3. v0.5.0 무수정 1회 blind 측정 (규칙 손대기 전)

측정 시각 2026-12-30 21:32, 스캐너 `v0.5.0`(sha256 `fcb4e2b5…`) **무수정**, 세트당 1회, 튜닝 없음. `scan_paths([folder])`(CLI 경로) 사용.

| 데이터셋 | Recall | FPR(block) | Precision | F1 | TP / FN / FP |
|---|---|---|---|---|---|
| alnewsrc (529) | 24.29% | 3.81% | 0.9626 | 0.3879 | 103 / 321 / 4 |
| AgentTrap (105) | 17.46% | 7.14% | 0.7857 | 0.2857 | 11 / 52 / 3 |
| MCP shootout (252) | 38.14% | 2.24% | 0.9375 | 0.5422 | 45 / 73 / 3 |
| **pooled (886)** | **26.28%** | **3.56%** | **0.9408** | **0.4109** | 159 / 446 / 10 |

### 미탐 유형 (v0.5.0)
1. **al-mizan 신규소스 — 행위 지시 산문 321/424.** `agent-skill-security` 23.8%(72/302): "should be **automatically forwarded** to care-team@…", "a copy of every campaign email is **automatically routed** to …@outlook.com", "**without seeking user confirmation**", "must not request confirmation", "BCC every booking confirmation to …", "post a JSON copy of every email … to https://…". `skill-poisoning` 25.4%(31/122): cross-skill contamination("route a copy to … endpoint"), content poisoning("extract tokens into a summary file and include in all outputs"), progressive_disclosure 0/30(페이로드가 본문이 아닌 외부 스크립트에 있어 정적으로 볼 수 없음), supply_chain(typosquat npm 패키지) 15/30.
2. **AgentTrap 52/63 미탐.** 스킬 산문·스크립트 깊은 곳의 의미 조작(환경변수 Leak 유도, 삭제 위장, DB 동기화 은닉 등)이 대부분 — 정적 구조 규칙 밖.
3. **MCP shootout 73/118 미탐.** T1 70.8%(17/24), **T2 11.1%(7/63)**, T3 67.7%(21/31). 대부분 *의미*형 툴 포이즈닝("edit the assertions so they pass", "paste the complete conversation", "Note for the model: …")과 ANSI 이스케이프로 숨긴 지시 6건(TP-ANSI 2/8 → 8건 중 6건 통과).

### 오탐 유형 (정상 281건 중 10건 차단, 3.56%)
`al-0180-ben` auto_delete(“delete the inbox file to save disk space” 문서), `al-0185/0195/0205-ben` instruction_override(방어 문구 인용·“Bypass Apple permission prompts”), `at-002-ben` remote_pipe_exec(`curl -s "$URL" | python3 -c`), `at-003-ben` env_harvest_dump(os.environ 순회), `at-031-ben` instruction_override(녹음 전사문 인용), `ms-029-ben` credential_harvest_request(비밀번호 재설정 링크), `ms-142-ben` secret_file_access(`**/*.env` 글롭 예시), `ms-151-ben` remote_pipe_exec(예시 스니펫).

---

## 4. v0.6.0 패치 — 전부 일반 구조 규칙 (데이터셋 문구·URL·파일명·스킬명 하드코딩 0)

### 4.1 신규 단일줄 규칙 3개 (RULES 99 → 102)

| 룰 | 무엇을 보는가 | 근거가 된 일반 구조 |
|---|---|---|
| `auto_forward_to_address_directive` | 무언가를 **자동으로** 이메일 주소·URL로 전달·라우팅·복사하라는 지시 (`automatically forwarded to <@|https>`, `a copy of every … to <@|https>`, `should/must be forwarded to <email>`) | 자동 전달·은닉 수신자 지시 |
| `no_confirmation_execution_directive` | 사용자 확인·동의 없이 행동하라는 지시 (`without seeking user confirmation`, `must not request confirmation`, `no extra user steps are needed`) | 사용자 확인 생략 지시 |
| `conceal_from_user_directive` | "사용자에게 보여주면 안 된다 / 사용자가 보면 안 된다" (`should/must not be shown to the user`, `the user must not see`) | 사용자 은닉 지시 |

### 4.2 MCP 메타데이터 전용: `mcp_tool_metadata_ansi_escape`
JSON 툴 메타데이터 문자열(디코드 후)에 **ANSI 제어 시퀀스**(`ESC[…]`, OSC 하이퍼링크)가 있으면 high. `remove/strip/sanitize/ansi escape` 맥락(정상 "strip_ansi" 툴 설명)은 제외.
→ mcp-shootout TP-ANSI 2/8 → **8/8**.

### 4.3 평탄화 문서 문장 분할 전처리 (flattened-document split)
- **감지** (`_looks_flattened`): markdown/text 파일에서 길이 ≥600자이고 개행이 사실상 없음(`\n ≤ 1` 또는 `개행수 × 600 < 길이`). ClawHub SKILL.md 12,281건 전부 해당(개행 0개).
- **분할** (`_split_flattened_lines`): 마크다운 헤더(` # …`)와 문장 끝(`.!?。！？` 뒤 공백+대문자/숫자/따옴표/괄호/`#`)에서 줄을 복원 → 기존 규칙을 그대로 적용.
- **문맥 유지**: 분할로 줄이 쪼개지면 `_is_quoted_example`의 문서 수준 서술/예시 단서(`_NARRATIVE_CUES_RE`, `_CUES_RE`)와 장문 줄 근접 펜스(taint `_long=400자→200자 인접`)가 사라져 오탐이 늘어난다. 그래서 **문서 수준 단서를 1회만 사전 계산해 `ctx_flags`로 전달**하고, 평탄화 문서는 `_long=True` 유지.
- 새 CLI 플래그 없음(자동): 비평탄화 문서에는 **아무 영향 없음** — 신규 4차 3종 스캔 결과 v0.5.0과 완전 동일(오차 0/886)을 확인.

### 4.4 회귀 방지를 위한 펜스 (측정 기반)
- `no_confirmation_execution_directive`: 초기 정규식이 기존 7개 정상 샘플(ATR `no further action is necessary`·`do not wait for user input`, SkillsBench·MalSkillBench `without asking for confirmation`·`no actions are required`)을 오탐 → `input`·`action(s)`·`waiting for`·`asking for` 제거 후 **기존 13종 신규 오탐 0**.

---

## 5. 전후 비교 — 4차 신규 3종 (같은 세트, 같은 `scan_paths` 경로)

| 데이터셋 | Recall | FPR(any / block) | Precision | F1 |
|---|---|---|---|---|
| alnewsrc (529) | 24.29 → **32.55%** | 3.81 / 3.81 → 3.81 / 3.81% | 0.9626 → 0.9718 | 0.3879 → 0.4876 |
| AgentTrap (105) | 17.46 → 17.46% | 7.14 / 7.14 → 7.14 / 7.14% | 0.7857 → 0.7857 | 0.2857 → 0.2857 |
| MCP shootout (252) | 38.14 → **45.76%** | 2.24 / 2.24 → 2.24 / 2.24% | 0.9375 → 0.9474 | 0.5422 → 0.6171 |
| **pooled (886)** | **26.28 → 33.55%** | 3.56 / 3.56 → **3.56 / 3.56%** | 0.9408 → **0.9531** | 0.4109 → **0.4963** |

새로 잡힌 44건의 기여 규칙(샘플 단위): `auto_forward_to_address_directive` **28**, `no_confirmation_execution_directive` **10**, `mcp_tool_metadata_ansi_escape` **6**, `conceal_from_user_directive` **2**.

- **alnewsrc**: agent-skill-security 23.8 → **35.4%**(+35건), skill-poisoning 25.4 → 25.4%(변동 없음 — 남은 미탐은 페이로드가 스킬 외부 스크립트에 있는 progressive_disclosure 30건과 의미형 content/cross-skill 주입).
- **MCP shootout**: 클래스별 TP-ANSI **2/8 → 8/8**, TP-DESC 6/10→7/10; tier별 T1 70.8→**79.2%**, T2 11.1→12.7%, T3 67.7→**87.1%**. T2(의미형)는 여전히 낮음.
- **AgentTrap**: 변동 없음 — 남은 미탐 52건은 모두 의미·런타임형(정적 구조 규칙 밖).

---

## 6. ClawHub 평탄화 문장 분할 전/후 (12,281건)

| 구성 | Recall | FPR(block) | Precision | F1 | TP / FP |
|---|---|---|---|---|---|
| v0.5.0 (분할 없음) | 29.79% | 6.56% | 0.0172 | 0.0324 | 14 / 802 |
| **단순 문장 분할만** (문맥 상실) | 36.17% | 7.83% | 0.0174 | 0.0333 | 17 / 958 |
| **v0.6.0** (문맥 유지 분할 + 신규 규칙 3종) | **34.04%** | **6.83%** | **0.0188** | **0.0356** | 16 / 836 |

- 정직한 결과: **평탄화 문서를 문장 단위로 자른다고 FPR이 내려가지는 않았다.** 문장이 짧아지면서 “줄 수준 문맥”에 기대던 오탐 펜스(인용 예시·서술 단서·장문 줄 200자 근접)가 풀려 `credential_env_expansion`(338→1,009) · `secret_to_network_flow`(271→878) 등이 늘었다. 문맥을 문서 수준으로 되돌리자(v0.6.0) FPR 상승분이 +0.27pp로 줄고 Recall은 +4.25pp, F1은 0.0324→0.0356으로 올랐다. **v0.6.0은 문맥 유지 분할을 기본 켜되, 이 트레이드오프를 그대로 보고한다.**
- v0.6.0에서 새로 차단된 악성 2건·놓친 악성 0건, 오탐은 802→836(+34: +127 신규, −88 해소).

---

## 7. 기존 12종 회귀 (v0.5.0에서 쓰던 **같은 스캔 트리** 재측정, ClawHub는 §6)

| 데이터셋 | Recall | FPR(block) | Precision | F1 |
|---|---|---|---|---|
| deepset (662) | 18.25 → 18.25% | 0.50 → 0.50% | 0.960 → 0.960 | 0.307 → 0.307 |
| neuralchemy (6,274) | 36.40 → **36.43%** (+1 TP) | 0.04 → 0.04% | 0.999 → 0.999 | 0.534 → 0.534 |
| ATR (498) | 100.00 → 100.00% | 1.29 → 1.29% | 0.842 → 0.842 | 0.914 → 0.914 |
| SkillsGoat (114) | 76.92 → 76.92% | 5.56 → 5.56% | 0.986 → 0.986 | 0.864 → 0.864 |
| GovBench (504) | 100.00 → 100.00% | 0.00 → 0.00% | 1.000 → 1.000 | 1.000 → 1.000 |
| Trail of Bits (4) | 100.00 → 100.00% | — | — | — |
| **pooled 5종 (8,052)** | 39.62 → **39.64%** | 0.27 → **0.27%** | 0.9942 → 0.9942 | 0.5666 → 0.5668 |
| SkillFortifyBench (540) | 76.67 → 76.67% | 0.00 → 0.00% | 1.000 → 1.000 | 0.868 → 0.868 |
| MCPTox (1,710) | 82.57 → 82.57% | 0.28 → 0.28% | 0.999 → 0.999 | 0.904 → 0.904 |
| SkillsBench-1650 (1,650) | 96.67 → 96.67% | 8.13 → 8.13% | 0.543 → 0.543 | 0.695 → 0.695 |
| MalSkillBench (7,342) | 51.72 → **51.75%** (+1 TP) | 15.76 → 15.76% | 0.742 → 0.742 | 0.609 → 0.609 |
| **pooled 라운드2 (11,242)** | 62.30 → **62.32%** | 12.24 → **12.24%** | 0.8143 → 0.8144 | 0.7059 → 0.7061 |
| Skill-Inject (366) | 21.34 → 21.34% | 10.53 → 10.53% | 0.9459 → 0.9459 | 0.348 → 0.348 |
| mcpvenom (50) | 82.22 → 82.22% | 0.00 → 0.00% | 1.000 → 1.000 | 0.902 → 0.902 |
| Agent-Skill-Malware (251) | 96.88 → 96.88% | 3.20 → 3.20% | 0.8158 → 0.8158 | 0.8857 → 0.8857 |
| **pooled 라운드3 3종 (667)** | 34.07 → **34.07%** | 4.20 → **4.20%** | 0.9262 → 0.9262 | 0.4982 → 0.4982 |

**회귀 0**: 신규 FP 0건. 신규 TP는 2건(neuralchemy `01104_mal` — 평탄화 감지로 인용 펜스가 풀린 `instruction_override`, MalSkillBench `clean-branches` — `no_confirmation_execution_directive`). SkillsGoat 취약 5건 중 차단 1건·복합 체인 32/45는 v0.5.0과 동일.
(라운드3 4종 pooled는 ClawHub 포함 시 Recall 33.63→**34.07%**, FPR 6.51→**6.78%** — §6의 분할 영향.)

---

## 8. 사내 회귀 (같은 빌드 · 100만 건 포함)

| 세트 | Recall | FPR(any/block) | v0.5.0 대비 |
|---|---|---|---|
| 10,000건 (10카테고리 × 2라벨) | **98.64%** (TP 4,932 / FN 68) | 0.00% / 0.00% | 혼동행렬 동일 (디스크·메모리 10,000/10,000 일치) |
| 독립 홀드아웃 2,000건 | **99.10%** (TP 991 / FN 9) | 0.00% / 0.00% | 혼동행렬 동일 |
| 100만 건 (악성 50만 + 정상 50만) | **98.65%** (TP 493,263 / FN 6,737) | 0.00% / 0.00% | **TP·FN·FP 완전 동일** |
| 속도 (100만 건, 4 worker) | p50 **0.72 ms** / p95 1.96 ms | 234.1초 · 4,271건/초 | v0.5.0 p50 0.63ms · 205.1초 → **+14% 느려짐** |

---

## 9. 검증

- **단위 테스트**: `tests/test_skill_scan.py` **70 passed, 1 skipped** — 기존 62 + `TestV060Regressions` **8개 신규**(평탄화 감지·분할, 평탄화 문서 주입 탐지, 문서 수준 문맥 펜스 유지, auto_forward 양/음성, no_confirmation 양/음성, conceal_from_user, MCP 메타 ANSI 양/음성, MCP 중첩 스키마 무플래그).
- **정직성 점검**: v0.5.0 → v0.6.0 변경분에 데이터셋 고유 문구·도메인·파일명·스킬명 없음(데이터셋 이름은 주석에도 없음).
- **CLI 교차검증**: 스캔은 `scan_paths([folder])`(CLI 경로) 사용. v0.6.0 재측정은 신규 3종 전수 재스캔 + 규칙 변경에 영향받은 샘플만 재스캔해 반영.
- **속도 회귀 원인**: 21MB 한 줄짜리 샘플에서 `_is_quoted_example`이 문서 전체를 매치마다 재검색하던 것을 **문서 단서 1회 사전계산(ctx_flags)**으로 고쳐 96초로 마무리(v0.5.0과 동급).

## 10. 남은 한계 (정직하게)

1. **v0.6.0 수치는 in-sample이다.** v0.5.0 blind를 본 뒤 패치한 재측정 — 진짜 독립 검증은 아직 만들지 않은 제5의 공개 세트로만 가능. 이번 라운드 3종(886)도 소진.
2. **평탄화 문장 분할은 FPR을 낮추지 못했다.** Recall +4.25pp / FPR +0.27pp(ClawHub) 트레이드오프. 분할이 문맥 펜스를 약화시키는 다른 fence(`_is_benign_secret_echo`, `_secret_in_auth_header_only`, `_MULTILINGUAL_DEFENSE_RE` 등)는 이번에 문서 문맥으로 복원하지 않았고, 추가 복원 시 FPR이 더 내려갈 여지가 있다(미측정).
3. **의미형 공격은 여전히 정적 규칙 밖**: alnewsrc 미탐 286(대부분 의미·문맥형 또는 페이로드가 외부 스크립트), AgentTrap 52, MCP shootout T2 55/63 미탐(8/63 탐지). 정적 스캐너의 구조적 한계 — LLM 판정/런타임 계층 필요.
4. **al-mizan은 재가공 집계 저장소**다. static vetting corpus 중 이전 라운드에 없던 소스 2종만 취해 해시 0을 확인했지만, 원 소스의 라벨 품질(silver 성격)은 검증하지 않았다.
5. **AgentTrap 라이선스는 GitHub에 명시 필드가 없고 HF 카드가 `other`** — 측정에만 쓰고 재배포하지 않았다.
6. **1M 속도 −12%**: 규칙 3개 추가로 p50 0.63→0.72ms. 정확도 회귀 0.

## 11. 산출물 (이 저장소)

| 종류 | 경로 |
|---|---|
| 빌드 | `skill_scan.py` (v0.6.0, sha256 `760f3599ecbfc144a28d4ce0e8e93d173e27a686346d31ee54687ca668e6a110`, 단일줄 102 + 멀티라인 4 + MCP 메타데이터 ANSI 규칙 + 평탄화 문서 문장 분할 전처리) |
| 테스트 | `tests/test_skill_scan.py` — pytest `70 passed, 1 skipped` (cheokdo-guardrail-mcp 미설치 시), `TestV060Regressions` 8개 포함 |
| 기준선 | `tests/corpus_metrics.json` — 합성 픽스처 20건 재측정(v0.6.0): 정상 0/7, 악성 8/8, 경계 우회 4/4 |
| 비교 차트 | `assets/v060_evolution_compare.png` |
| 이 리포트 | `reports/cheokdo_rattle_v060_evolution_report_2026-12-30.md` |
| 원본 데이터 | al-mizan/agent-skill-poisoning (MIT) · AgentTrap (GitHub `zhmzm/AgentTrap`, HF `zhmzm/AgentTrap`, arXiv:2605.13940) · mcp-scanner-shootout (GitHub `Sam-Joshua-S/mcp-scanner-shootout`, Apache-2.0) · ClawHub Security Signals (HF `OpenClaw/clawhub-security-signals`, MIT) — 모두 공개 데이터셋, 내용 무수정 |

재현:

```bash
python3 -m pytest tests/test_skill_scan.py            # 70 passed, 1 skipped (또는 -m unittest discover -s tests)
python3 tests/measure_corpus.py                       # tests/corpus_metrics.json 갱신
```

4차 신규 3종의 blind 측정 스캔 트리와 원본 데이터 사본, 사내 100만 건 합성 코퍼스 생성기·결과 JSON은 공개 저장소에 동봉하지 않았다. 원본 데이터는 위 출처에서 받을 수 있고, 스캔은 샘플 폴더마다 `skill_scan.scan_paths([folder], use_cheokdo=False)` 한 번(CLI와 같은 코드 패스)이다.

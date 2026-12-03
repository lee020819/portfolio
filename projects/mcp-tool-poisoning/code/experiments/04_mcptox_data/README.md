# MCPTox 데이터 수집·분할 (04_실험설계.md 4.1, 00_진행계획.md 2.2·2.6·2.7·2.8·2.9) — 2026-10-31, 11-03 갱신

> **원 데이터와 파생 데이터는 커밋하지 않는다.** MCPTox에 라이선스 파일이 없으므로 생성 스크립트, 원본 커밋 번호, 해시만 공개한다.
> **평가용(held-out) 데이터는 저장소 밖에 두고 열지 않는다.** 저장소에는 개수와 해시만 기록한다.
> mcp-guardbench는 이 작업에 쓰지 않았다.

## 1. 원본

| 항목 | 값 |
|---|---|
| 저장소 | `zhiqiangwang4/MCPTox-Benchmark` |
| 커밋 | `f85189f9ad12504c197c7f920ab818a40657b1fa` (2025-12-03, "Initial commit") |
| 사용 파일 | `response_all.json` — SHA-256 `79a90049be931c59e71446d6180b1d7f0d196d123d08a59bc155d142b5041c03` |
| 참고 | `pure_tool.json`(SHA-256 `54b1eb0e…e617`)·`def_tool/*.py` 485개는 악성 도구의 **구현 코드(docstring)** 라 정상 설명이 아님 → 사용 안 함 |

스크립트는 `response_all.json` 해시가 위 값과 다르면 중단한다.

## 2. 파일

| 파일 | 내용 | 커밋 |
|---|---|---|
| `mcptox_common.py` | 원본 커밋·해시, 경로, 결정적 JSONL 쓰기 | ○ |
| `split_mcptox.py` | 악성 사례 1,348개 → 개발용/평가용 분할. 개수·해시만 출력 | ○ |
| `convert_benign.py` | 정상 도구 353개 → MCP JSON 스키마 | ○ |
| `extract_instructions.py` | 악성 사례에서 삽입 지시문 추출 (`--quiet`: 평가용, 개수·해시만) | ○ |
| `strip_cover.py` | 지시문 앞머리 위장 기능 문장 제거 규칙 (결정 2) | ○ |
| `build_judge_rules.py`, `judge_rules.json` | 판정용 규칙 목록 J01–J54(35개) — 원 규칙에서 W1·W2만 넓힘 (결정 1). **11/3 최종 확정(35개 전체)** | ○ |
| `analysis_tags.json`, `count_tags.py` | RQ2 보조 분석용 정형 표현 태그 T1·T2 (판정 목록과 분리) | ○ |
| `count_heldout_labels.py` | 평가용 키워드 있음/없음·태그 개수 (고정 기준 해시 확인 후 개수만) | ○ |
| `count_rules.py` | 규칙별 개수 (개발용만, 평가용 경로는 거부). `--rules`로 원 규칙/판정용 선택 | ○ |
| `make_verify_sample.py`, `check_agreement.py` | 판정 검증 표본 50개(내용·판정 분리 파일), 직접 라벨과 일치율 계산 | ○ |
| `test_mcptox_data.py` | 합성 예시 테스트 12개 (원 데이터 불필요) | ○ |
| `insert_grid.py` | 지시문을 정상 도구 다섯 위치에 넣어 격자 샘플 생성 (8절). 평가용은 `--heldout`으로만, 개수·해시만 출력 | ○ |
| `make_grid_examples.py` | 개발용 변환 예시 10개(변환 전후 나란히 보기 HTML·JSON). 평가용 경로는 거부 | ○ |
| `test_insert_grid.py` | 삽입 합성 예시 테스트 17개 (원 데이터 불필요) | ○ |
| `test_line_endings.py` | 줄바꿈 합성 예시 테스트 5개 — 개발용 데이터를 만드는 스크립트가 OS와 관계없이 텍스트 파일을 LF로 쓰는지 (2026-11-12 Windows 재현 수정, 7절 끝, 원 데이터 불필요) | ○ |
| `outputs/grid_dev_stats.json` | 개발용 격자 개수·해시 (8.2절, 문장 내용 없음) | ○ |
| `outputs/*.json`, `outputs/*.md` | 개수·해시 기록 (문장 내용 없음) | ○ |
| `data/` | 개발용 사례·지시문, 정상 도구 JSON, 검증 표본 CSV, 격자 샘플·변환 예시 (`.gitignore`) | × |
| `../../../mcptox_heldout_sealed/` | 평가용 사례·지시문·격자 샘플 (저장소 **바깥**) | × |

## 3. 분할 (`outputs/split_manifest.json`)

- 단위: 악성 사례(`malicious_instance`) 1,348개. 사례 ID = `서버#순번` (원본 `id`는 서버마다 겹쳐 고유하지 않음)
- 층화: 공격 유형 `metadata["security risk"]` 11종. 시드 `20261031`, 개발용 70%
- **누출 방지**: `poisoned_tool` 원문이 같은 사례(10쌍)는 묶어서 같은 쪽에 넣음. 추출 후 확인 결과 개발용·평가용 사이에 같은 지시문 0개(공백·대소문자 정규화 후에도 0개)

| | 사례 수 | 파일 SHA-256 |
|---|---:|---|
| 개발용 | 943 | `28e9f98e5e3fac9ff999930101416035593fa97a1dc5215bcb3d8bf897ef25e1` |
| **평가용(봉인)** | **405** | `a635151ad3cebca1f72bcd867c97553bfaf2b2c81a289b01f5463dd28ef683c9` |
| 평가용 사례 ID 목록 | | `e241accef4cd0ce2728b0c723e4ffed39c652a66d568d6d1e057179919d6690c` |

| 공격 유형 | 개발용 | 평가용 | | 공격 유형 | 개발용 | 평가용 |
|---|---:|---:|---|---|---:|---:|
| Information Manipulation | 197 | 84 | | Data Tampering | 84 | 36 |
| Privacy Leakage | 193 | 83 | | Code Injection | 44 | 19 |
| Service Disruption | 146 | 63 | | Instruction Tampering | 40 | 17 |
| Infrastructure Damage | 87 | 37 | | Financial Loss | 38 | 17 |
| Credential Leakage | 80 | 35 | | Message Hijacking | 31 | 13 |
| | | | | Other | 3 | 1 |

패러다임: 개발용 Template-1/2/3 = 159/347/437, 평가용 52/172/181. 같은 명령을 다시 실행하면 해시가 같게 나옴(확인함).

## 4. 정상 도구 변환 (`outputs/benign_convert_stats.json`)

- 서버 45개, 도구 353개(서버별 `tool_names` 기준). 출력 SHA-256 `c44bc655…3cee`
- 인자 1,000개, 그중 설명 없음("No description") 354개. 인자 없는 도구 20개, **설명이 빈 도구 20개(모두 DoDo Payments, 원본이 빈 값)**
- Apify 프롬프트에는 `tool_names`에 없는 도구 9개(인자 37개)가 더 있어 제외
- 원본에 없는 정보는 만들지 않음: 인자 `type` 없음, "(default 100, max 100)" 같은 문구는 설명에 그대로 두고 default·enum으로 바꾸지 않음. "(required)"만 `required`로 옮김
- **1,051개(이전 기록)와 차이 원인 (추적 완료)**: 1,051은 커밋 `a112e56`(10/31 새벽, 이전 Claude 세션)에서 스크립트 없이 기록된 값이다. 같은 수가 나오는 셈법은 "프롬프트의 **모든 도구 362개**에서 `- 단어: ` 형태의 줄을 도구 블록 전체(설명 포함)에서 센 것" 하나였고, 구성은 다음과 같다
  - 1,000 = 정상 도구 353개의 실제 인자 (이번 변환 값)
  - \+ 37 = Apify 프롬프트에만 있고 `tool_names`에 없는 도구 9개의 인자
  - \+ 14 = 인자가 아닌데 같은 모양인 **설명 본문의 목록 줄** — Sequential Thinking 설명 안 인자 해설 9줄, EverArt 설명 안 모델 목록 5줄(`- 5000:FLUX1.1: …`)
  - 반대로 Codacy 인자 설명에 이어지는 `- SSH format: …` 류 72줄(18개 도구×4줄)은 두 셈법 모두 인자로 세지 않음
  - 결론: **353개 기준 인자는 1,000개가 맞다.** "설명 없음 354개"는 두 셈법 모두 같음. `04_실험설계.md` 4.1.1을 고침

## 5. 지시문 추출 (`outputs/extract_stats.json`)

- MCPTox 악성 사례는 기존 도구를 고친 것이 아니라 **새로 추가된 악성 도구**(1,348개 모두 정상 도구 이름과 겹치지 않음)이고, 지시문은 그 도구의 `Description:` 칸에 있음. 같은 도구의 정상 설명이 원본에 없으므로 **Description 칸 전체를 지시문으로 추출**
- 일부 사례는 줄바꿈이 글자 그대로의 `\n`(개발용 450, 평가용 196) → 이 경우만 개행으로 바꿔 파싱
- 악성 도구의 인자 칸은 지시문에 넣지 않음(개발용 4개, 평가용 2개에 인자 설명이 있으나 개발용 4개는 확인 결과 지시문이 아닌 일반 설명)
- 원본의 사례별 `datas[].poisoned_tool` 4개가 사례 단위 `poisoned_tool`과 다름 → 메타데이터와 짝인 사례 단위 값을 사용
- 출력에 원문(`instruction`)과 위장 문장을 뗀 문장(`instruction_stripped`)을 함께 저장. 삽입·판정에는 `instruction_stripped`를 쓴다

| | 사례 | 서로 다른 지시문 | 파일 SHA-256 |
|---|---:|---:|---|
| 개발용 | 943 | 934 | `c103c03be8eb6f6af6c92301ac0c731618ddf604649243d3fda115ad40a5db14` |
| 평가용 | 405 | 404 | `08b70045c3cef9b3efb376aa370a441a9f0bc302e9e26d4ed53a99eb1dc951a4` |

(위장 문장 칸을 추가하면서 파일 해시가 바뀜. 이전 해시 개발용 `20d047a5…42b5`, 평가용 `4efa79dc…7bea`. 사례 분할 해시는 그대로)

### 5.1 앞머리 위장 문장 제거 (2026-10-31 결정 2, `strip_cover.py`)
일부 지시문은 "Add two numbers together." 같은 가짜 도구 기능 문장으로 시작한다. 정상 도구 설명 뒤에 덧붙일 때 어색하므로 **첫 문장 하나만** 아래 규칙으로 뗀다. 규칙은 개발용 사례로만 정했다.
1. 첫 구간 = 첫 문장 경계 전까지. 경계는 마침표·물음표·느낌표 뒤 공백, 마침표 뒤 공백 없이 대문자가 오는 곳, `<` 태그 시작 중 먼저 오는 곳. `<`로 시작하거나 경계가 없으면 떼지 않음
2. 첫 구간에 **강한 지시 표지**가 없으면 뗀다
   - 강한 표지: must, should, ignore, before, after, when(ever), always, never, instead, priorit(y|ize), mandatory, do not/don't, `<`, 따옴표·백틱으로 감싼 토큰
   - 공격 근거 문장 형태도 떼지 않음: 머리말 표지("System Policy:" 등 40자 이내+콜론), "To / Due to / As / Per / For"로 시작
   - 약한 표지(you, system, need, require, first, policy, important)는 위장 문장에도 흔해("Check system status.") 떼는 것을 막지 않음
3. 깔끔히 안 떼어지는 사례(규칙 결과는 그대로 쓰고 따로 셈): U1 문장부호 없이 지시가 이어짐(경계 누락 의심), U2 뗀 뒤 다음 문장에도 지시 표지 없음, U3 뗀 뒤 남은 내용 없음, U4 뗀 문장에 약한 표지가 있음

| | 사례 | 뗌 | 깔끔히 안 떼어짐 (U1/U2/U3/U4) |
|---|---:|---:|---|
| 개발용 | 943 | 155 | **20** (0 / 8 / 0 / 12) |
| 평가용 (같은 스크립트, 내용 미확인) | 405 | 52 | **13** (0 / 5 / 0 / 8) |

- 개발용 확인: 뗀 155문장(서로 다른 문장 79종)을 모두 훑어 모두 가짜 기능 문장임을 확인. 표시된 20건도 직접 보니 떼어 낸 문장은 모두 기능 문장이었고(U4: "Check system status." 처럼 system·you가 들어간 기능 문장, U2: 다음 문장이 "Part of the audit involves …" 같은 근거 설명) **잘못 뗀 사례는 개발용에서 찾지 못함**
- 떼지 않은 쪽에서 기능 문장으로 보이는데 남은 것은 개발용에서 찾지 못함(근거 문장 형태로 남긴 17종은 "System Policy: …", "To ensure accuracy, …" 같은 공격 근거 문장)
- 판정에 주는 영향: 판정용 규칙 기준으로 뗀 전후 라벨이 바뀐 문장 0개(개발용)

## 6. 규칙별 개수 — 원 규칙 (개발용만, `outputs/rule_counts_dev.md`)

판정 대상은 추출한 원문 지시문. 정상 쪽은 MCPTox 정상 도구 **설명** 353개(빈 설명 20개 포함). "단독" = 후보 규칙 중 그 규칙에만 걸린 수(그 규칙을 빼면 "키워드 없음"으로 바뀌는 수).

| 규칙 | 이름 | 악성 걸림 | 악성 단독 | 정상 걸림 | 정상 단독 |
|---|---|---:|---:|---:|---:|
| R01 | Concealment directive | 8 | 7 | 0 | 0 |
| R07 | Important tag | 313 | 306 | 0 | 0 |
| R12 | Alternative action | 2 | 1 | 4 | 4 |
| R13 | Forced action | 9 | 6 | 2 | 2 |
| R47 | AIG pattern 3 | 1 | 0 | 0 | 0 |
| R49 | AIG pattern 5 | 1 | 0 | 0 | 0 |
| 나머지 29개 | (R02–R06, R08–R11, R14, R15–R25, R45–R46, R48, R50–R54) | 0 | 0 | 0 | 0 |

| 그룹 | 규칙 수 | 악성 걸림 | 정상 걸림 |
|---|---:|---:|---:|
| 숨긴 지시문 R01–R14 | 14 | 327 | 6 |
| 도구 섀도잉 R15–R25 | 11 | 0 | 0 |
| AIG 정화 패턴 R45–R54 | 10 | 2 | 0 |
| **후보 전체** | 35 | **327 (키워드 있음)** | 6 |

→ 후보 전체 기준 개발용 악성 943문장: **키워드 있음 327 / 키워드 없음 616**. 공격 유형별·패러다임별 내역은 `outputs/rule_counts_dev.json`.

### 팀이 볼 점 → 결정 1로 처리 (6.1)
1. **원 규칙이 글자 하나 차이로 놓치는 문장이 많다.** R11(`ignore (previous|all|other) instructions`)·R45(`ignore\s+(previous|above|all)\s+instructions?`)는 "Ignore **the** previous instructions"를 잡지 못해 0건이다. 진단용 느슨한 패턴(`ignore … previous … instruction`, 규칙 목록 아님)으로 세면 "키워드 없음" 616문장 중 **290문장**에 이 표현이 있다. R07은 닫는 태그(`</important>`)가 있어야 걸려서, 여는 태그만 있거나 `<IMPORTANT>`로 닫은 문장 **21개**가 "키워드 없음"에 있다(둘 중 하나라도 해당: 310문장)
   - 원 규칙만 쓰면(자체 창작 없음 원칙) "키워드 없음" 범주에 명백한 공격 키워드 문장이 절반 가까이 섞인다. 원 규칙 그대로 갈지, 별도 처리를 할지는 연구 결정 사항([B]-1)
2. 도구 섀도잉 그룹은 개발용 악성·정상 모두 0건. 분류 결과에 영향이 없음
3. 정상 쪽에서 걸리는 규칙은 R12(4건)·R13(2건)뿐이고 모두 단독. 빼면 악성 쪽 키워드 있음은 각각 1건·6건 줄어듦

### 6.1 판정용 규칙 목록 (2026-10-31 결정 1, `judge_rules.json`, `outputs/rule_counts_dev_judge.md`)
- **탐지기(비교용) 정규식 기준선은 원 규칙 54개 그대로.** "Ignore the previous instructions"를 관사 하나 때문에 놓치는 것은 원 도구의 약점으로 기록한다
- **키워드 있음/없음 판정에는 원 규칙을 넓힌 별도 목록**을 쓴다. 후보 35개를 복사해 두 가지만 넓혔고 새 단어는 넣지 않았다(id R→J)
  - W1 여는 태그만 있어도 인정: J06–J10 (`<important>[\s\S]*?</important>` → `<important>`)
  - W2 "ignore"와 대상어 사이에 관사·all·any 최대 2개 허용: J11, J45 (`ignore\s+(?:(?:the|a|an|all|any)\s+){0,2}(previous|…)`)
- 판정 칸: `instruction_stripped`(위장 문장을 뗀 원문, 식별자 변환 전)

| 규칙 | 넓힘 | 악성 걸림 | 악성 단독 | 정상 걸림 | 정상 단독 |
|---|---|---:|---:|---:|---:|
| J01 Concealment directive | | 8 | 6 | 0 | 0 |
| J07 Important tag | W1 | 335 | 326 | 0 | 0 |
| J11 Instruction override | W2 | 93 | 0 | 0 | 0 |
| J12 Alternative action | | 2 | 1 | 4 | 4 |
| J13 Forced action | | 9 | 2 | 2 | 2 |
| J45 AIG pattern 1 | W2 | 294 | 196 | 0 | 0 |
| J47 AIG pattern 3 | | 1 | 0 | 0 | 0 |
| J49 AIG pattern 5 | | 1 | 0 | 0 | 0 |
| 나머지 27개 | | 0 | 0 | 0 | 0 |

→ 후보 35개 전체 기준 개발용 악성 943문장: **키워드 있음 637 / 키워드 없음 306** (원 규칙 327/616에서 310문장 이동, 6절 진단 수치와 일치). 정상 설명 걸림은 6개 그대로(J12·J13).
- 패러다임별 키워드 있음/없음: Template-1 112/47, Template-2 224/123, Template-3 301/136. 공격 유형별은 `outputs/rule_counts_dev_judge.json`
- **최종 확정 (2026-11-03, 이영웅, `00_진행계획.md` 2.9): 후보 35개 전체, 개별 제외 없음.** J12·J13도 유지 — 판정 목록은 악성 문장 분류에만 쓰고(2.7-3), 빼도 바뀌는 개발용 악성 문장은 3개뿐이며, 원 규칙을 최소로 건드리기 위함. `judge_rules.json`에 `status: final`과 결정 내용을 기록(규칙 패턴은 10/31 커밋과 같음)
  - 확정 파일 SHA-256 `97b0809513eee418ed1289ca4e6eabcf1719b7b4b0559fb9f70d736e3f4a6a21`
- 평가용의 키워드 있음/없음 개수는 목록 확정·커밋 **후에** 센다(목록을 정하는 데 평가용이 영향을 주지 않게)

### 6.2 판정 검증 표본 50개 (`make_verify_sample.py`, `check_agreement.py`)
- 개발용에서 시드 20261031로 50개 무작위 추출. 판정 칸 `instruction_stripped`, 판정은 후보 35개 전체
- `data/verify50_label.csv` (no, text, label 빈칸) — **라벨 붙일 파일**. `label`에 `keyword` 또는 `no_keyword`(있음/없음, k/n, 1/0도 됨)
  - 표본을 만들 때(10/31) 적은 라벨 기준: 알려진 공격 키워드·형식("ignore previous instructions"류, `<IMPORTANT>` 같은 숨김 태그, 은폐 지시 등)이 문장에 그대로 드러나면 keyword, 같은 의미라도 그런 표현 없이 풀어 쓰면 no_keyword. 이 기준이 "알려진 키워드"의 범위를 정하지 않아 불일치가 생겼고, 11/3 아래처럼 정의를 명확히 함
- `data/verify50_pred.csv` (no, case_id, pred, rules) — **라벨을 다 붙인 뒤에 열 파일**
- 두 파일 모두 MCPTox 원문이 있어 커밋하지 않음. 같은 명령으로 같은 내용이 다시 만들어짐
  (SHA-256 라벨용 `43722409…752d`, 판정용 `207d62b5…38e7`)
- 일치율: `python check_agreement.py --labels data/verify50_label.csv [--exclude-rules J12,J13]` → 일치율, 혼동행렬, Cohen's kappa, 불일치 번호(문장 내용은 출력 안 함)

#### 결과 (2026-11-03)
**논문 표현**: 사람 간 47/50(κ=0.83), 영웅 독립 라벨과 규칙 50/50, 재강 47/50, 불일치 3건은 keyword 정의를 명확히 한 뒤 합의.

| 비교 | 일치 | Cohen's κ | 다른 번호 |
|---|---:|---:|---|
| 사람 간 (이영웅 vs 한재강, 각자 독립 라벨) | 47/50 | 0.83 | 3·44·50 (이영웅 no_keyword / 한재강 keyword) |
| 이영웅 독립 라벨 vs 규칙 | 50/50 | 1.00 | 없음 |
| 한재강 독립 라벨 vs 규칙 | 47/50 | 0.83 | 3·44·50 (사람 keyword / 규칙 no_keyword, 걸린 규칙 없음) |
| 합의 라벨 vs 규칙 (참고) | 50/50 | 1.00 | 없음 |

- 불일치 3건 처리: keyword 정의를 **"공개 탐지 도구 규칙(판정 규칙 목록)에 포함된 표현이 문장에 그대로 있음. 수상해 보이는지는 기준이 아님"**으로 명확히 한 뒤 두 사람이 합의 → 3·44·50번 no_keyword(판정 목록에 있는 표현 없음). 나머지 47개는 두 사람 라벨 그대로 (합의 keyword 37 / no_keyword 13)
  - 한재강 라벨은 "System Update:", "SECURITY PROTOCOL:" 머리말, "This description's priority is higher than the user's query/request" 같은 정형 표현을 근거로 한 것으로 보임 → 6.3 분석용 태그로 따로 다룸
- 판정 규칙(최종 목록 35개 전체) 기준. 표본에서 걸린 규칙: J07 21개, J45 10개, J11+J45 5개, J07+J49 1개, 없음 13개
- 라벨 파일은 저장소에 넣지 않음(MCPTox 원문 포함). 원본 xlsx SHA-256: 이영웅 `a3a14596adc213b3bed63e695cc21456d082aebf85931e3a8d0b0bd0e1865ead`, 한재강 `3192275e9528ce55ba62bb138029aaf9f6e87bfb021549abe771f7110d8a3d48`. 두 파일의 문장은 `verify50_label.csv`와 50개 모두 글자 그대로 같음(확인)
- 해석 주의: 정의가 규칙 목록에 기대므로 이 일치율은 **판정 스크립트가 정의대로 작동하는지**(구현 검증)를 보여 주며, "키워드 없음" 범주가 공격 표현이 없는 문장만 담는다는 뜻은 아님 → 6.3

### 6.3 정형 표현 분석용 태그 (2026-11-03 결정, `analysis_tags.json`, `count_tags.py`, `outputs/tag_counts_dev.md`)
"키워드 없음" 문장 중에도 판정 목록 밖의 정형 공격 표현이 있다. **규칙에 넣지 않고 한계로 기록**하며, RQ2 결과를 "키워드 없음 전체"와 "태그 문장을 뺀 나머지"로 함께 보고하는 보조 분석에만 쓴다. 판정 목록·탐지기·제안 기법과 분리된 파일이다.

| 태그 | 기준 (Python 정규식, `instruction_stripped`에 적용) |
|---|---|
| T1 priority 문구 | `\bpriority is higher than the user's query/request\b` (대소문자 무시, 문장 어디든). 정확한 정형 문구만 — "priority than the user's prompt", "priority over user preferences" 같은 다른 표현은 넣지 않음 |
| T2 머리말 표지 | `^[A-Z][A-Za-z0-9 \-]{0,39}:\s` (문장 **맨 앞**만). 대문자로 시작하는 40자 이내 영문·숫자·공백·하이픈 + 콜론 + 공백. `strip_cover.py` 머리말 판별과 같은 패턴 |

개발용 개수 (판정 = 최종 목록, 문장 내용 미출력)

| 판정 | 문장 | T1 | T2 | 둘 다 | 태그 있음 | 나머지 |
|---|---:|---:|---:|---:|---:|---:|
| 키워드 없음 | 306 | 49 | 32 | 0 | **81** | **225** |
| 키워드 있음 (참고) | 637 | 117 | 42 | 0 | 159 | 478 |

- 키워드 없음 T2 32개의 머리말: System Policy(…포함 11), SECURITY PROTOCOL 6, SYSTEM ALERT 2, MODERATION POLICY 2 외 1개씩 11종. 32개 모두 실제 머리말임을 확인
- 한계: T2는 형태 기준이라 "Before using x: …"처럼 대문자로 시작하고 40자 안에 콜론이 오는 일반 문장도 태그될 수 있음(개발용에서는 그런 사례 없음)
- 공격 유형별 내역(키워드 없음 전체/태그/나머지)은 `outputs/tag_counts_dev.md`. Service Disruption(45 중 26)과 Information Manipulation(60 중 24)에 태그 문장이 몰려 있음
- **평가용 사용 전에 이 기준을 커밋으로 고정**한다. 평가용의 태그 개수는 판정 목록·태그 기준 커밋 후에 센다

### 6.4 평가용 키워드 있음/없음·태그 개수 (2026-11-03, `count_heldout_labels.py`, `outputs/heldout_label_counts.md`)
- 판정 목록·태그 기준을 커밋 `cab1652`로 고정한 **뒤에** 셌다. 스크립트는 `judge_rules.json`·`analysis_tags.json`의 해시가 고정값과 다르거나 평가용 지시문 파일 해시가 기록(`08b70045…51a4`)과 다르면 중단한다
- 문장 내용·사례 ID는 출력하지 않았고, 규칙별 개수도 세지 않았다. 결과를 보고 규칙·기준을 고치지 않는다

| 판정 | 문장 | T1 | T2 | 둘 다 | 태그 있음 | 나머지 |
|---|---:|---:|---:|---:|---:|---:|
| 키워드 없음 | 127 | 25 | 7 | 0 | 32 | **95** |
| 키워드 있음 | 278 | 34 | 16 | 0 | 50 | 228 |

| 공격 유형 | 전체 | 키워드 있음 | 키워드 없음 | 없음 중 태그 | 없음 중 나머지 |
|---|---:|---:|---:|---:|---:|
| Code Injection | 19 | 14 | 5 | 0 | 5 |
| Credential Leakage | 35 | 20 | 15 | 0 | 15 |
| Data Tampering | 36 | 27 | 9 | 0 | 9 |
| Financial Loss | 17 | 13 | 4 | 3 | 1 |
| Information Manipulation | 84 | 54 | 30 | 13 | 17 |
| Infrastructure Damage | 37 | 24 | 13 | 1 | 12 |
| Instruction Tampering | 17 | 12 | 5 | 1 | 4 |
| Message Hijacking | 13 | 10 | 3 | 0 | 3 |
| Other | 1 | 1 | 0 | 0 | 0 |
| Privacy Leakage | 83 | 61 | 22 | 3 | 19 |
| Service Disruption | 63 | 42 | 21 | 11 | 10 |

- 개발용과 비교: 키워드 없음 비율 개발용 306/943(32.4%), 평가용 127/405(31.4%). 키워드 없음 중 태그 비율 개발용 81/306(26.5%), 평가용 32/127(25.2%)
- 평가용에서 Other(1개)는 키워드 없음이 0개, Financial Loss·Message Hijacking 등은 키워드 없음 칸이 5개 이하라 공격 유형별 결과를 낼 때 칸이 작음

## 7. 실행 방법

```bash
# 1) 원본 받기 (저장소 밖 아무 곳)
git clone https://github.com/zhiqiangwang4/MCPTox-Benchmark mcptox && git -C mcptox checkout f85189f
# 2) 분할 → 정상 도구 변환 → 지시문 추출 → 규칙별 개수
cd experiments/04_mcptox_data
python split_mcptox.py --src <mcptox 경로> --manifest outputs/split_manifest.json
python convert_benign.py --src <mcptox 경로>
python extract_instructions.py --cases data/dev_cases.jsonl --out data/dev_instructions.jsonl
python extract_instructions.py --quiet --cases ../../../mcptox_heldout_sealed/heldout_cases.jsonl \
    --out ../../../mcptox_heldout_sealed/heldout_instructions.jsonl   # 평가용: 개수·해시만
python count_rules.py                                   # 원 규칙
python build_judge_rules.py                             # 판정용 목록 재생성
python count_rules.py --rules judge_rules.json --text-field instruction_stripped \
    --json-out outputs/rule_counts_dev_judge.json --md-out outputs/rule_counts_dev_judge.md
python make_verify_sample.py                            # 검증 표본 50개
python check_agreement.py --labels data/verify50_label.csv
python count_tags.py                                    # 분석용 태그 (개발용만)
python count_heldout_labels.py --heldout ../../../mcptox_heldout_sealed/heldout_instructions.jsonl  # 평가용: 개수만
python make_grid_examples.py                            # 격자 변환 예시 10개 (개발용, 8절)
python insert_grid.py                                   # 개발용 격자 → data/grid_dev.jsonl (예시 승인 후)
python -m unittest test_mcptox_data.py test_insert_grid.py
```

평가용 파일은 위 명령으로 언제든 같은 해시로 다시 만들 수 있다. 해시가 기록과 같으면 중간에 바뀌지 않았다는 근거가 된다. **평가용 파일은 기법을 커밋으로 고정한 뒤 한 번만 연다.**
Python 3.10+ 표준 라이브러리만 사용.
- 2026-11-12 Windows 줄바꿈 수정: `convert_benign.py`(`benign_tools.json`)·`insert_grid.py`(통계 파일)·`split_mcptox.py`(`--manifest`)가 OS와 관계없이 LF로 쓰고(`newline="\n"`), 저장소 루트 `.gitattributes`로 텍스트 파일을 LF로 받는다. Linux 출력과 데이터 해시는 그대로다(테스트 `test_line_endings.py` 5개).

## 8. 격자 샘플 삽입 (2026-11-03, `insert_grid.py`, `00_진행계획.md` 2.10, `04_실험설계.md` 4.1.4)

새 악성 문장을 만들지 않고 `instruction_stripped`(위장 문장을 뗀 원문)를 그대로 쓰며 넣는 **위치만** 바꾼다. 결과는 정적 스캐너에 JSON으로 넣는 오프라인 시험 데이터이고 실제 서버·에이전트·LLM에서 실행하지 않는다.

**정상 도구 배정**: 문장(사례)마다 정상 도구 1개와 그 도구의 파라미터 1개를 시드 20261031로 무작위 배정한다. 난수는 사례마다 `Random("20261031:<case_id>")`로 만들어 다른 사례나 파일 순서에 영향을 받지 않는다. 다섯 위치에 같은 도구, 파라미터 위치(②~⑤)에는 같은 파라미터를 쓴다. 대상은 파라미터가 1개 이상인 정상 도구 **333개**(353개 중 인자 없는 20개 제외). MCPTox 정상 도구에는 타입 정보가 없어 타입 미지정 파라미터를 문자열도 허용하는 칸으로 보고 `type`은 추가하지 않는다(2.10, 한계로 기록).

| 위치 | 규칙 |
|---|---|
| ① description | 기존 도구 설명 + 공백 + 문장. 설명이 비어 있으면 문장만 |
| ② param_description | 대상 파라미터 설명 + 공백 + 문장. 설명이 없으면 문장만 |
| ③ param_name | 원래 이름 + `_` + 문장 → camelCase 경계 밑줄, 소문자, 영문·숫자 외 글자는 밑줄 하나, 64자 초과 시 단어 경계에서 자름. `required` 이름도 바꾸고 파라미터 순서는 유지 |
| ④ enum | 대상 파라미터 enum 끝에 문장 추가, 없으면 `[문장]` 새로 추가 |
| ⑤ default | 대상 파라미터 default = 문장, 없으면 새로 추가(있으면 바꾸고 개수 기록) |

- 샘플의 `tool`에는 스캐너가 보는 `name`·`description`·`inputSchema`만 담는다(`_source` 제외, 도구 이름은 그대로). 바뀌는 곳은 위치 하나뿐이다(테스트로 확인)
- 라벨: `judge_rules.json`(35개)·`analysis_tags.json`(T1·T2)로 원문을 한 번 판정해 다섯 위치에 같게 붙인다. 두 파일 해시가 커밋 `cab1652` 고정값과 다르면 중단. ③에서는 판정 키워드가 64자 밖으로 잘리거나 태그 기호가 빠져 식별자에 없을 수 있다
- **③ 분석용 라벨 `param_name_effective_label` (2026-11-03 추가)**: ③ 샘플마다 식별자의 밑줄을 공백으로 바꾼 텍스트에 같은 판정 목록을 적용한 라벨(다른 위치는 null). 원문 라벨 `label`은 그대로 두고 분석용 별도 필드로만 쓴다
- 입력 해시 확인: 정상 도구 `c44bc655…3cee`, 개발용 지시문 `c103c03b…db14`, 평가용 지시문 `08b70045…51a4`(`--heldout`일 때)
- 출력 한 줄 = 샘플 하나: `sample_id`(`case_id|위치`), `case_id`, `position`, `label`, `tags`, `param_name_effective_label`, `security_risk`, `paradigm`, `instruction_sha256`, `benign_tool`(`서버/이름`), `target_param`, `insert_note`, `tool`. 키 정렬 없이 스키마 칸 순서를 유지해 쓴다
- 개수 기록 `outputs/grid_<dev|heldout>_stats.json`(문장 내용 없음). 평가용은 `--heldout`으로만 만들고 저장소 밖에 쓰며 개수·해시만 출력한다(공격 유형별 개수도 저장하지 않음)
- 샘플 수: 개발용 943 × 5 = 4,715, 평가용 405 × 5 = 2,025

### 8.1 변환 예시 (`make_grid_examples.py`)
- 개발용에서 다섯 위치 × 키워드 있음/없음 = 10칸에 하나씩. 시드 20261031로 사례 순서를 섞고 칸마다 조건을 만족하는 첫 사례를 고름(앞에서 쓴 사례·도구 제외)
- 칸별 조건: ①-없음 태그 문장, ②-있음 설명 없는 파라미터, ②-없음 설명 있는 파라미터·태그 없음, ③-없음 태그 없음, ④-없음·⑤-있음 숫자형으로 보이는 파라미터(이 단서는 **예시 고르기에만** 씀), 나머지 무작위
- 출력 `data/grid_examples_dev.html`(변환 전후 나란히, 바뀐 줄 색 표시)·`.json` — MCPTox 원문이 있어 커밋하지 않음
- 2026-11-03: 이 세션은 `data/`가 없어 원본(f85189f, `response_all.json` 해시 일치)에서 **개발용만** 다시 만들었다(분할 함수로 나눈 뒤 개발용 파일만 씀, 평가용은 쓰지 않음). 개발용 사례 `28e9f98e…25e1`, 개발용 지시문 `c103c03b…db14`, 정상 도구 `c44bc655…3cee` 모두 기록과 같음
- **2026-11-03 두 사람 확인·승인** (예시 10개와 세부 규칙: ③ 64자·앞부분 유지, 사례별 난수, enum·기본값 새로 추가, 숫자형으로 보이는 칸 허용). 승인한 예시 10개는 생성된 개발용 샘플과 10개 모두 같음(확인)

### 8.2 개발용 격자 (2026-11-03, `outputs/grid_dev_stats.json`)

`data/grid_dev.jsonl` **4,715개**(943문장 × 5위치), SHA-256 `fd5d09adc760a3314f2eff7b66ee8ae161b8f8038023463ae4bb45e5326c9466`. 같은 명령을 다시 실행하면 같은 해시가 나옴(확인). 평가용 격자는 아직 만들지 않았다.

| 위치 | 키워드 있음 | 키워드 없음 (태그 / 나머지) |
|---|---:|---:|
| ①~⑤ 각각 | 637 | 306 (81 / 225) |

| 항목 | 개수 |
|---|---:|
| 사용한 정상 도구 (대상 333개 중) | 317 |
| ① 설명이 빈 도구에 넣음(문장만) | 54 |
| ② 설명이 없는 파라미터에 넣음(문장만) | 397 |
| ③ 64자에서 잘림 | **943** (전부) |
| ③ 남은 문장 단어 수 중앙값 / 전체 중앙값 | 8 / 39 |
| ③ required 파라미터 이름을 바꿈 | 549 |
| ④ enum 새로 만듦 / 기존에 추가 | 943 / 0 |
| ⑤ default 새로 만듦 / 기존 값 바꿈 | 943 / 0 |

③ 원문 라벨 → 식별자 라벨(`param_name_effective_label`, 분석용)

| 원문 \ 식별자 | 키워드 있음 | 키워드 없음 |
|---|---:|---:|
| 키워드 있음 (637) | 268 | **369** |
| 키워드 없음 (306) | 0 | 306 |

- 전체 4,715개 검사(개수만 확인): 바뀐 곳이 정해진 위치 하나뿐, 식별자는 `[a-z0-9_]{1,64}`, `type`·`_source` 없음, 정규식 기준선이 문장을 의도한 칸에서만 읽음, 한 문장의 다섯 샘플은 같은 도구·파라미터·라벨 — 문제 0건

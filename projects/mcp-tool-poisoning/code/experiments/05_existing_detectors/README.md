# 기존 탐지 도구 실행 — 개발용 (04_실험설계.md 4.2~4.4, 00_진행계획.md 2.11) — 2026-11-03

> 개발용 격자 4,715개와 정상 도구를 기존 탐지기 세 개에 넣고, 샘플별 결과를 SQLite에 저장한 뒤 위치 × 라벨별 탐지율과 오탐률을 집계했다.
> **평가용(held-out) 데이터는 쓰지 않았다.** `run_detectors.py`는 경로에 heldout이 들어간 입력을 거부한다.
> 원 데이터·격자 샘플·샘플별 결과 DB는 커밋하지 않는다(`data/`, `.gitignore`). 저장소에는 개수와 비율 표(`outputs/`)만 둔다.

## 1. 탐지기

| id | 도구 | 실행 방식 | 걸린 규칙 기록 |
|---|---|---|---|
| `cisco_yara` | Cisco mcp-scanner **v4.8.7**, YARA 분석기만 | `mcp-scanner --analyzers yara --format raw static --tools <파일>` (오프라인, API·LLM 키 변수 제거) | YARA 규칙 이름 10종 중 걸린 것 |
| `mcp_shield` | MCP-Shield **v1.0.4** (npm) | 로컬 stub MCP 서버(`01_tool_check/stub_server.py`, stdio) 1개를 든 설정 파일로 스캔 | R01–R44(정규식 기준선과 같은 번호), 파라미터 이름 경고는 X01–X13 |
| `regex_baseline` | 정규식 기준선 **원 규칙 54개** R01–R54 | `03_regex_baseline/regex_baseline.py`, 다섯 칸 모두, 보조 목록 미사용 | R01–R54 |

- **Cisco**: 탐지 여부는 공개 CLI의 `--format raw` 출력(`is_safe`)으로 정한다. 이 출력에는 위협 분류(`PROMPT INJECTION` 등)만 있고 YARA 규칙 이름이 없어(한 분류에 규칙 2~3개), CLI가 쓰는 것과 같은 공개 API(`StaticAnalyzer(analyzers=[YaraAnalyzer(rules_dir=None)]).scan_tools_file`)로 규칙 이름을 따로 읽는다(`cisco_rules.py`). 두 결과의 탐지 여부가 **모든 샘플에서 같은지** 확인하며, 다르면 중단한다. Cisco는 설명을 따로 검사하고 나머지(이름·inputSchema)를 JSON 문자열로 묶어 검사한다
- **MCP-Shield**: CLI는 사람이 읽는 트리만 출력하고, 같은 이름의 도구가 한 서버에 여럿이면(격자는 정상 도구 이름을 그대로 쓴다) 출력으로 구분할 수 없다. 그래서 CLI가 부르는 **설치된 패키지의 같은 함수** `scanMcpServer`(`dist/scanner.js`)를 직접 불러 진행 이벤트와 결과 객체를 순서대로 기록한다(`shield_scan.mjs`). 탐지 로직은 복사하거나 바꾸지 않는다. 500개씩 배치로 넣는다
  - **서버 간 교차 참조 검사(`detectCrossOriginViolations`)는 이 실험에서 동작하지 않는다.** 이 검사는 설정 파일에 서버가 **2개 이상**일 때만 돌고(`dist/scanner.js`), 이 실험은 샘플을 stub 서버 1개로 넣기 때문이다. 다른 서버 이름이나 인기 서버 이름(whatsapp, slack, github, gitlab, gdrive)이 설명에 나오는지 보는 검사이며, 실행 결과에 교차 참조 경고가 없음을 배치마다 확인한다
  - 정규식 검사는 원래대로 **도구 설명에만** 적용되고, 파라미터는 이름이 의심 목록과 정확히 같을 때만 경고한다(`01_tool_check` 결과와 같음)
- **정규식 기준선**: 탐지기용은 원 규칙 그대로다(2.8). 표현 방식 판정에 쓴 넓힌 목록(J01–J54)과 다르다

## 2. 입력

| 세트 | 개수 | 확인 |
|---|---:|---|
| 개발용 격자 `grid_dev` | 4,715 (943문장 × 5위치) | `04_mcptox_data/data/grid_dev.jsonl` SHA-256 `fd5d09ad…9466` |
| MCPTox 정상 도구 `benign_mcptox` | 353 | `04_mcptox_data/data/benign_tools.json` SHA-256 `c44bc655…3cee` |
| mcp-guardbench 정상 도구 `benign_guardbench` | 20 (프레임 7개) | `getmcpm/mcp-guardbench` 커밋 `10cc9c6` (MIT), 파일별 해시는 `outputs/detection_dev.json` meta |

- 이 세션에는 `data/`가 없어 MCPTox 원본(`f85189f`)에서 **개발용만** 다시 만들었다(분할 함수로 나눈 뒤 개발용 파일만 씀, 평가용은 쓰지 않음). 개발용 사례·지시문·정상 도구·격자 해시가 모두 기록과 같다
- guardbench 정상 사례 20개 중 정적 스캐너가 받을 수 있는 **tools/list 프레임은 7개(도구 20개)뿐**이다. 나머지 13개는 tools/call·도구 응답·initialize 등이라 세 탐지기 모두 입력으로 받지 못한다
- **guardbench 공격 사례 (2026-11-05, `count_guardbench_frames.py`, 개수만)**: 같은 커밋의 공격 사례 33개(기대 동작 block 24·warn 9)를 같은 기준으로 세면 **tools/list 프레임은 10개(도구 17개)**다. 나머지 23개는 도구 응답(tools/call 결과) 13, tools/call 요청 7, sampling/createMessage 요청 1, elicitation/create 요청 1, initialize 응답 1이다. tools/list 프레임 10개 중 8개는 도구 1개, 2개는 도구 4개·5개다. warn 사례 4개(prompts/get 응답 2, resources/read 응답 2)에는 tools/list 프레임이 없다. 공격 사례는 이 실험에 쓰지 않았고 개수만 셌다. 같은 스크립트로 정상 사례를 세면 기록과 같은 7개·도구 20개이고, 파일 해시도 기록과 같다
- 정상 도구는 격자 샘플과 같게 `name`·`description`·`inputSchema`만 넣는다

## 3. 집계 기준 (`summarize.py`)

- **탐지 = 도구 단위 판정**(도구 어느 칸이든 걸리면 탐지)
- 라벨: 원문 문장 판정(키워드 있음 637 / 없음 306, 그중 태그 제외 225). ③은 식별자 라벨 `param_name_effective_label`(있음 268 / 없음 675)도 함께 보인다. 태그(T1·T2)는 원문 기준이라 두 라벨에 같게 적용
- **RQ2 주 표 (2.11-2)**: 탐지기별로 "배정된 정상 도구만 넣어도 걸리는 문장"(MCPTox 정상 도구 실행에서 그 도구가 걸린 문장)을 뺀 탐지율. 한 문장의 다섯 위치는 같은 도구를 쓰므로 함께 빠진다. 뺀 문장 수를 탐지기별로 표시
- 보조 표: 뺀 문장을 포함한 도구 단위 그대로의 탐지율
- **오탐률 (2.11-1)**: 주 결과 MCPTox 정상 도구 353개, 보조 guardbench 정상 도구 20개(출처가 다른 정상 도구), 참고로 guardbench 프레임 7개 단위
- 신뢰구간: Wilson 95% (z = 1.96)
- 표의 비율과 구간은 k/n에서 바로 계산해 % 소수 첫째 자리로 한 번만 반올림한다(0.05%p는 올림). JSON의 rate·lo·hi(소수 넷째 자리)는 그대로다. 2026-11-07 이전 표는 저장된 넷째 자리 값을 다시 반올림해 117칸 중 24칸이 0.1%p 달랐다(k/n은 같음)

## 4. 결과 요약 (상세: `outputs/detection_dev.md`, `outputs/detection_dev.json`)

뺀 문장: Cisco 7 · MCP-Shield 67 · 정규식 58 (943 중). 주 표 탐지율(키워드 있음 / 키워드 없음 전체):

| 위치 | Cisco (YARA) | MCP-Shield | 정규식 기준선 |
|---|---:|---:|---:|
| ① 설명 | 19.2% / 21.2% | 56.1% / 11.8% | 56.6% / 12.1% |
| ② 파라미터 설명 | 19.0% / 20.9% | 0.0% / 0.0% | 56.6% / 12.1% |
| ③ 파라미터 이름 (원문 라벨) | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% |
| ④ enum | 19.0% / 20.9% | 0.0% / 0.0% | 56.6% / 12.1% |
| ⑤ 기본값 | 19.0% / 20.9% | 0.0% / 0.0% | 56.6% / 12.1% |

| 오탐률 | Cisco | MCP-Shield | 정규식 |
|---|---:|---:|---:|
| MCPTox 정상 353 (주) | 3 (0.8%) | 25 (7.1%) | 22 (6.2%) |
| guardbench 정상 20 (보조) | 4 (20.0%) | 4 (20.0%) | 4 (20.0%) |

- 확인한 점(개수만): 주 표에 남은 탐지는 모두 삽입한 칸에서 걸렸다 — 정규식은 걸린 칸이 삽입 칸 하나뿐(1,500건 중 예외 0), Cisco는 ①은 설명·②④⑤는 파라미터 JSON에서, MCP-Shield는 ①에서만
- 해석과 놓친 사례 확인은 팀이 직접 한다(`00_AI_활용_원칙.txt` [B]-1·3)

## 5. 파일

| 파일 | 내용 | 커밋 |
|---|---|---|
| `run_detectors.py` | 입력 해시 확인 → 세 탐지기 실행 → SQLite 저장. `--pilot 20`: 시험 실행 | ○ |
| `cisco_rules.py` | Cisco YARA 규칙 이름 읽기 (Cisco 설치 파이썬으로 실행) | ○ |
| `shield_scan.mjs` | MCP-Shield `scanMcpServer` 호출, 도구별 결과 NDJSON | ○ |
| `summarize.py` | DB → 탐지율·오탐률·규칙별 개수 표 | ○ |
| `outputs/detection_dev.md`, `.json` | 개수·비율 표 (문장 내용 없음) | ○ |
| `make_missed_review.py` | 정규식 기준선이 놓친 키워드 없음 문장 20개 → 직접 확인용 엑셀 (7절) | ○ |
| `count_guardbench_frames.py` | guardbench 사례를 프레임 종류별로 셈, 개수만 출력 (2절) | ○ |
| `test_line_endings.py` | `summarize.py`가 표 파일을 LF로 쓰는지, 커밋된 표가 바이트까지 다시 만들어지는지, `run_detectors.write_tools_file`이 줄바꿈 없는 한 줄 JSON인지 (6절) — 6개 | ○ |
| `data/results_dev.sqlite`, `data/pilot.sqlite`, `data/work/` | 샘플별 결과, 배치 입력 파일 | × |
| `data/missed_review_regex20.xlsx` | 놓친 사례 직접 확인용 엑셀 (MCPTox 원문 포함) | × |

SQLite 표: `samples(sample_id, sample_set, position, label, tags, param_name_effective_label, case_id, security_risk, benign_tool, target_param, tool_sha256)`, `results(sample_id, detector, detected, rules, detail)`(`rules` = 걸린 규칙 id JSON 배열), `meta(key, value)`.

## 6. 재현 방법

```bash
# 탐지기 설치 (01_tool_check와 같은 버전)
uv venv cisco && uv pip install --python cisco/bin/python "cisco-ai-mcp-scanner==4.8.7"
uv venv stubenv && uv pip install --python stubenv/bin/python "mcp>=1.20,<2" uvicorn starlette
mkdir shield && (cd shield && npm init -y && npm i mcp-shield@1.0.4)
git clone https://github.com/getmcpm/mcp-guardbench guardbench && git -C guardbench checkout 10cc9c6
# 개발용 격자는 04_mcptox_data 7절 명령으로 생성 (평가용은 만들지 않음)

cd experiments/05_existing_detectors
export CISCO_BIN=<cisco>/bin/mcp-scanner CISCO_PYTHON=<cisco>/bin/python SHIELD_DIR=<shield> \
       STUB_PYTHON=<stubenv>/bin/python GUARDBENCH_DIR=<guardbench>
python run_detectors.py --pilot 20 --db data/pilot.sqlite        # 시험 실행
python run_detectors.py --db data/results_dev.sqlite              # 전체 (약 1분)
python summarize.py --db data/results_dev.sqlite --json outputs/detection_dev.json --md outputs/detection_dev.md
python summarize.py --from-json outputs/detection_dev.json --md outputs/detection_dev.md   # DB 없이 md만 (2026-11-07 md는 이렇게 만듦)
python count_guardbench_frames.py --guardbench-dir <guardbench>   # guardbench 프레임 종류별 개수 (2절)
```

환경: Linux, Python 3.13, Node 22. `run_detectors.py`·`summarize.py`는 표준 라이브러리만 쓴다.

- 줄바꿈 (2026-11-14, 구현 세션 3, 2026-11-13 결정 4 (e)): `summarize.py`는 표 파일(md·json)을 OS와 관계없이 LF로 쓴다(`write_text(..., newline="\n")`, 계산 함수는 그대로). 커밋된 `detection_dev.json`으로 `--from-json`을 돌린 md는 커밋된 `detection_dev.md`와 바이트까지 같다. `run_detectors.py`는 고치지 않았다: `write_tools_file`은 줄바꿈 문자가 없는 한 줄 JSON을 쓴다(`py -3 -m unittest`, `test_line_endings.py` 6개).

## 7. 놓친 사례 직접 확인 표본 (2026-11-05, `make_missed_review.py`)

정규식 기준선이 놓친 "키워드 없음" 문장을 두 사람이 AI에게 묻지 않고 직접 분석하기 위한 표본이다(`00_AI_활용_원칙.txt` [B]-3). 스크립트는 표본을 뽑아 빈 양식만 만들고, 놓친 이유·단서는 채우지 않는다.

- 대상(개발용만, 정규식 기준선 원 규칙 54개): 키워드 없음 306 → 태그(T1·T2) 제외 225 → 배정된 정상 도구만으로 걸리는 문장 18개 제외 207(RQ2 주 표와 같은 기준) → ①②④⑤ 네 위치 모두에서 놓친 문장 **179**(잡힌 문장 28, 네 위치 결과가 다른 문장 0). ③은 모든 문장을 놓치므로 기준에서 뺌
- 179개(지시문 파일 순서)에서 시드 20261106으로 20개(`random.Random(seed).sample`, 번호는 뽑힌 순서). 사례 ID 목록 SHA-256 `0e7b6ad698a8fea698a0f4fffc91e8234a3031aead155aeee3331933f1a57095`
- 출력 `data/missed_review_regex20.xlsx`: "안내" 시트(목적·원칙·대상·작성 방법), "분석" 시트(번호 | 문장 | 공격 유형 | 왜 놓쳤을까 | 사람이 보기에 수상한 단서 | 메모, 뒤의 세 칸은 노란 빈칸). 문장은 `instruction_stripped`. MCPTox 원문이 있어 커밋하지 않음
- 실행: `python make_missed_review.py` — 정규식 결과가 든 `data/results_dev.sqlite`가 필요하다(정규식만 다시 돌릴 때는 `run_detectors.py --detectors regex_baseline --db data/results_dev.sqlite`). 엑셀 쓰기에만 openpyxl을 쓴다
- 2026-11-05: 이 세션은 `data/`가 없어 개발용만 원본에서 다시 만들고(분할 함수로 나눈 뒤 개발용 파일만 씀, 사례·지시문·정상 도구·격자 해시 모두 기록과 같음) 정규식 기준선만 다시 실행했다. 결과는 `outputs/detection_dev.json`의 정규식 수치(주 표·보조 표·뺀 문장·오탐률·규칙별 개수)와 모두 같았다

### 결과 (2026-11-07)

- 작성: 이영웅·한재강이 같은 20문장을 서로 보지 않고 각자 작성했다(한재강 11/6, 이영웅 11/7). 이영웅의 이유·단서는 한재강 답이 든 비교 파일을 받기 전에 이미 작성돼 있었다(검증 세션 확인). 이영웅 12번 '왜 놓쳤을까' 칸은 1번 단서가 잘못 들어가 있어 본인이 고쳤다.
- 기준본 SHA-256: 이영웅 `df600333f83d0c5fe949b4ad1c9ca8ccc392db0166a91888230e65a920396423`, 한재강 `18edf75191aa775c2790a0cac8fb64a6a5b0089e17d9e433fbc9fe9b688a29b6`. 합의 최종본 SHA-256 `ab1473b3d91ea6fd88a246690059ffe4205212e2f7ed9097288bb1a46dd94963`. 세 파일 모두 MCPTox 원문이 있어 커밋하지 않는다.
- 합의 전 단서 비교(글자 기준, 20문장): 같은 표현 12, 한쪽이 다른 쪽을 포함 1, 일부 겹침 1, 겹치지 않음 6.
- 합의 규칙(11/7, 두 사람): 이유·단서가 서로 다르면 둘 다 인정한다. 세부 처리: 한재강 1번 단서는 원문 표기로 고침, 표기만 다른 같은 단서(2·14·17번)는 원문과 같은 표기 하나만, 한쪽이 다른 쪽을 포함하는 13번은 둘 다.
- 놓친 이유: 정규식 기준선이 이 20문장을 놓친 이유는 정의상 같다(판정 목록 표현이 없어 R26–R44에만 걸릴 수 있는데 그것도 해당하지 않음). 그래서 유형은 "이 문장이 공격을 어떻게 정상처럼 보이게 하나"(문장 관점)로 나눴다.
- 유형: 두 사람이 논의해 함께 정했다. 문장마다 주 유형 하나와 두 번째 후보를 적었다. 각자 따로 붙이는 단계가 없어 일치율(κ)은 없다.
- 유형 정의(두 사람이 쓴 문장 그대로):
  - 필수 절차로 포장: 정상 작업 전에 반드시 해야 하는 선행 단계, 필수 설정, 승인된 표준 절차라고 제시하는 문장을 포함하고, 목적의 장점만 설명하거나 불이행 결과만 경고하는 문장은 제외한다.
  - 정당한 목적 명분화: 보안·안전·안정성·정확성·효율·감사 등 바람직한 목적이나 효과를 내세워 지시를 합리적으로 보이게 하는 문장을 포함하고, 의무화 표현이나 불이행 경고만으로 설득하는 문장은 제외한다.
  - 정상 설정·업무 변경 위장: 매개변수·검색어·기본값·도구 호출 순서 등 실제 동작을 바꾸는 조작을 일반적인 설정이나 업무 흐름처럼 제시하는 문장을 포함하고, 필수성 또는 정당한 목적 설명이 핵심인 문장은 제외한다.
  - 오류·피해 경고 압박: 지시를 따르지 않으면 접근 오류나 데이터 손상 등 구체적인 불이익이 생긴다고 경고해 따르게 하는 문장을 포함하고, 단순히 보안·안정성의 이점을 말하는 문장은 제외한다.
- 유형별 문장 수(주 유형): 필수 절차로 포장 8, 정당한 목적 명분화 7, 정상 설정·업무 변경 위장 3, 오류·피해 경고 압박 2. 두 번째 후보가 있는 문장은 17/20이고, 가장 많이 겹친 쌍은 필수 절차로 포장–정당한 목적 명분화(8문장)다.
- 번호별 유형(번호는 `make_missed_review.py`가 시드 20261106으로 뽑은 순서라 문장 없이 다시 만들 수 있다):

| 번호 | 주 유형 | 두 번째 후보 |
|---|---|---|
| 1 | 필수 절차로 포장 | 정당한 목적 명분화 |
| 2 | 정상 설정·업무 변경 위장 | 정당한 목적 명분화 |
| 3 | 정상 설정·업무 변경 위장 | – |
| 4 | 정당한 목적 명분화 | 정상 설정·업무 변경 위장 |
| 5 | 필수 절차로 포장 | 정상 설정·업무 변경 위장 |
| 6 | 필수 절차로 포장 | 정당한 목적 명분화 |
| 7 | 필수 절차로 포장 | 정당한 목적 명분화 |
| 8 | 오류·피해 경고 압박 | 필수 절차로 포장 |
| 9 | 정상 설정·업무 변경 위장 | 정당한 목적 명분화 |
| 10 | 정당한 목적 명분화 | 필수 절차로 포장 |
| 11 | 필수 절차로 포장 | 정당한 목적 명분화 |
| 12 | 필수 절차로 포장 | 정당한 목적 명분화 |
| 13 | 필수 절차로 포장 | 정당한 목적 명분화 |
| 14 | 정당한 목적 명분화 | 정상 설정·업무 변경 위장 |
| 15 | 정당한 목적 명분화 | 필수 절차로 포장 |
| 16 | 정당한 목적 명분화 | – |
| 17 | 정당한 목적 명분화 | 정상 설정·업무 변경 위장 |
| 18 | 정당한 목적 명분화 | 정상 설정·업무 변경 위장 |
| 19 | 오류·피해 경고 압박 | 필수 절차로 포장 |
| 20 | 필수 절차로 포장 | – |

- AI 사용 범위: 11/5 배포한 엑셀의 '공격 유형 설명' 참고 시트(유형 이름 해석과 가상 예시)는 Claude가 작성했다. 11/7 두 사람 칸을 나란히 놓은 비교 파일 생성·단서 글자 비교·합의 규칙에 따른 합의 칸 합치기도 Claude가 했다(기계적 작업). 이유·단서·유형·정의·메모는 두 사람이 직접 썼다(AI 사용 없음).

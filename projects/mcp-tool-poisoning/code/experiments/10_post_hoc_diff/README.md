# 10 추가 연구 A — 탐지기 간 오탐률 차이: 서버 단위 구간·도구 단위 McNemar (2026-11-26)

최종 평가와 09 결과 뒤의 사후 분석이며 기법과 표 4·보조 표·09 출력은 바꾸지 않는다. 최종 평가(2026-11-14, 고정 커밋 `da96b3a`)와 09 사후 보조 분석(`00_진행계획.md` 2.19, 2026-11-25 실행·대조)은 이미 끝났다. 09는 탐지기마다 서버 단위 95% 구간을 냈지만 탐지기 사이 **차이**의 구간·검정은 하지 않았다(2.19 결정 3). 이 폴더는 09 결과를 본 뒤 그 결정을 바꿔(`00_진행계획.md` 2.20-1) 독립 정상 도구 세트(460개·368개)의 오탐률 차이를 두 방법으로 잰다. 결과와 상관없이 10쌍을 모두 보고한다(2.20-2).

- **A1 (주) 서버 단위 부트스트랩 차이 구간**: 09와 같은 추출로, 반복마다 두 탐지기의 오탐 합 차이를 도구 합으로 나눈다. 저장소 파일만 쓴다
- **A2 (보조) 도구 단위 짝지은 정확 McNemar**: 결과 DB 두 개에서 같은 도구의 판정을 짝짓는다. 도구끼리 독립을 가정하므로 서버 군집을 반영하지 않는다
- 바꾸지 않는 것: 기법·θ, 표 4·보조 표의 수치, 09 코드·테스트·README·출력

## 1. 근거 결정

- `00_진행계획.md` 2.20 (2.20-1 계획과 원칙: 프로젝트 문서 `claude/추가연구_전체계획_20261125.md`의 0절과 4절 결정 1~7, 이영웅 2026-11-25·26 / 2.20-2 A: 요청문 3절 결정 1~4, 이영웅 2026-11-26 13:10 "추천대로")
- 요청문: 프로젝트 문서 `claude/추가연구_A_오탐차이_요청문_20261126.md`(검증 세션 검토 완료, 기준 커밋 `b31f134`. 저장소에는 넣지 않음)
- 2.19 결정 3과 2.18-1 질문 1의 "오탐률 차이는 검정하지 않음"을 09 결과(2026-11-25 실행·대조)를 본 뒤 바꾼 것이다(2026-11-26). 그래서 이 폴더의 모든 결과는 사후 분석이다

## 2. 파일

| 파일 | 내용 |
|---|---|
| `post_hoc_diff.py` | 입력 확인 → A1·A2 → `outputs/post_hoc_diff_a1.json`·`.md`, `outputs/post_hoc_diff_a2.json`·`.md`. 표준 라이브러리만 쓰고(작업 세션에서 Python 3.11·3.12·3.13으로 테스트), 05 `summarize`, 09 `post_hoc_fp`, 07 `summarize_final`의 함수를 가져다 쓴다 |
| `test_post_hoc_diff.py` | 테스트 68개. 합성 입력(임시 폴더의 합성 저장소와 저장소 밖 합성 결과 DB)만 쓴다 |
| `outputs/post_hoc_diff_a1.json`·`.md`, `outputs/post_hoc_diff_a2.json`·`.md` | 실행 뒤 생긴다. 개수·비율·구간·p값과 보조 표 C의 서버 id만 |

- AI 사용 범위: 요청문은 Claude 작업 세션이 쓰고 Claude 검증 세션이 검토했다. **스크립트·테스트·이 README 초안은 작업 세션(Claude, 새 세션)이 작성**했다(2026-11-26). 결정은 이영웅(요청문 3절은 추천을 채택), 실행과 숫자 확인은 이영웅이 한다
- 고치지 않는 것: FROZEN_FILES(`final_eval.py`의 목록), 07 폴더의 코드, `final_eval.*`, 05 `summarize.py`, 09 폴더(코드·테스트·README·출력)

## 3. 입력 (저장소 상대 경로로 고정)

SHA-256은 기준 커밋 `b31f134`의 값이다(검증 세션 확인). 스크립트에 상수(`EXPECTED_SHA256`)로 두고, 하나라도 다르면 중단한다. 출력 파일마다 그 part가 쓰는 입력만 적는다.

| 파일 | SHA-256 | 쓰는 곳 |
|---|---|---|
| `experiments/07_proposed_method/outputs/final_eval.json` | `2f27e1821f61456c76fa76a34561aa3b63a4f00672cad0f53ff4b04275068877` | A1·A2 |
| `experiments/05_existing_detectors/summarize.py` | `cb39a3a5f80363a9935aa4a0a29ace170b9ac4f4ca801d51001521b7e628e9d1` | 가져다 씀(A1 `pct1`. A2는 07 `summarize_final`이 가져옴) |
| `experiments/09_post_hoc_fp/post_hoc_fp.py` | `927baed8c1d662d7963b66376456462f90a1d1f5a8d022455d6fcc57849e06df` | 가져다 씀(A1: `check_independent`·`bootstrap`·`interval`·`ranks`) |
| `experiments/09_post_hoc_fp/outputs/post_hoc_fp.json` | `b33944e5ae91b5efacbbcb92fa205a001c764efe330b136c0dfe3250f40ec87b` | A1(시드·B를 읽고, 설정·추출 열·탐지기별 구간과 대조) |
| `experiments/07_proposed_method/summarize_final.py` | `fde82456de6d3250043c71f927547fd2cfa859eb1280aee5b3418111cea69f7d` | 가져다 씀(A2: `load_db`·`prepare`·`p_exact`·`holm`·`fmt_p`·`BENIGN_HELDOUT`) |

- part별 입력: A1 = 위 표의 앞 네 개, A2 = `final_eval.json`·`summarize.py`·`summarize_final.py`와 결과 DB 두 개. A1은 결과 DB를, A2는 09 파일을 읽지 않는다
- 저장소 루트는 스크립트 위치에서 정한다. 경로 확인 함수(`repo_path`, 09와 같은 규칙)는 저장소 상대 경로의 조각에 `heldout`·`sealed`가 들어 있거나(대소문자 무시) 저장소 밖이면(절대 경로, `..`로 나가는 경로, 실제 위치가 저장소 밖인 경로) 거부한다. 출력 경로에도 같은 확인을 한다
- 가져오기: 모듈 세 개는 해시를 확인한 바이트를 그대로 실행해 만든다(파일을 다시 읽지 않고 `__pycache__`를 읽거나 쓰지 않음). part마다 그 part의 입력 해시를 모두 확인한 뒤에 가져오므로, 07 `summarize_final`보다 05 `summarize.py`의 해시 확인이 먼저다(`summarize_final`은 가져오는 순간 `import summarize`를 한다). 확인한 05 모듈을 `sys.modules["summarize"]`에 먼저 두고, 가져온 `summarize_final`이 그 모듈을 쓰는지 본다. 09 `post_hoc_fp`는 가져올 때 표준 라이브러리만 가져온다
- **결과 DB** (A2): 이영웅 컴퓨터의 저장소 밖 `final_eval_results\`에만 있다. `--db-existing`·`--db-proposed`로 받고, 경로가 저장소 안이면 거부한다. 파일 이름과 SHA-256이 `final_eval.json` `dbs`(part로 찾음)의 `file`·`sha256`과 같아야 하고(`final_eval_existing.sqlite` `d72f70e1…`, `final_eval_proposed.sqlite` `12611072…`, `final_eval.md` 4·5행과 같음), 07 `load_db`로 읽기 전용으로 연다
- 테스트에서만 07 `final_eval.py`(SHA-256 `7e10bd1db551b56bd4e9e8bd308a9492ee48dd540c06d40d49fe64815915f642`, 테스트가 먼저 확인)의 `db_create`·`db_finish`로 합성 결과 DB를 만든다(08 `test_sample_cases.py`와 같은 방식)

### 3.1 쓰는 키 (작업 세션이 `256caf9`와 결과 기록 변경에서 확인, 검증 세션 재확인)

| 값 | 파일 | 키 |
|---|---|---|
| 탐지기 이름·순서 | `final_eval.json` | `result.detectors` = `cisco_yara`, `mcp_shield`, `regex_baseline`, `proposed_a`, `proposed_b` |
| 독립 세트 오탐 (460·368) | `final_eval.json` | `result.t4_fp.<탐지기>.all`·`.excluding_similar` = `{k, n, …}` |
| 서버별 표 (보조 표 C) | `final_eval.json` | `result.aux_c.servers` = 25개 `{server, mcptox_similar, tools, <탐지기 5개>}`(06 순서) |
| 결과 DB 기록 | `final_eval.json` | `dbs`에서 `part`가 `"existing"`·`"proposed"`인 항목의 `file`·`sha256`. `dbs`는 순서가 아니라 `part`로 찾는다 |
| 09 설정 | `post_hoc_fp.json` | `part`(`"all"`), `settings.seed`(20261124), `settings.b`(10000), `settings.ranks` = `{lower 250, upper 9750}`, `settings.server_order.all`(25)·`.excluding_similar`(21), `script.sha256`(= `post_hoc_fp.py`의 SHA-256), `inputs`(`final_eval.json`·`summarize.py`의 SHA-256) |
| 09 서버 단위 구간 | `post_hoc_fp.json` | `B.sets.<세트>` = `{servers, tools, draws_sha256, detectors.<탐지기>.bootstrap_95.lower·upper = {k, n, pct1}}` |
| 09 (가) = 정규식 기준선 서버 수 | `post_hoc_fp.json` | `A.A1_independent.sets.<세트>.a_equals_regex_servers` = 25/25·21/21 |

- 09 `check_independent(fe, checks)` → `{"servers", "sets", "t4"}`: 09의 독립 세트 확인(멈춤 조건 포함)을 그대로 거친다. `sets`는 세트별 서버 목록(aux_c 순서). `bootstrap(servers, seed, b)` → (탐지기별 (오탐 합, 도구 합) 목록(반복 순서), 추출 열 SHA-256). `interval(pairs)` → ⌈0.025B⌉·⌈0.975B⌉번째 (k, n) 쌍(`Fraction(k, n)`으로 안정 정렬. k가 음수여도 같은 규칙). `ranks(b)`
- 05 `summarize.pct1(x)`는 0~1 값 하나를 받는다. 음수는 다루지 않는다(`pct1(Fraction(-23, 1000))`은 `"-3.7"`)
- 07 `summarize_final`: `load_db(path)`, `prepare([existing, proposed])`, `p_exact(b, c)`, `holm(ps)`, `fmt_p(x)`, `BENIGN_HELDOUT` = `"benign_heldout"`. DB의 `samples`는 샘플마다 `sample_set`·`server_id`·`mcptox_similar`를, `results`는 탐지기마다 `{sample_id: (detected, rules)}`를 준다

## 4. 정의

### 4.1 A1 서버 단위 차이 구간 (주)

- **쌍과 순서** (X − Y, 이 순서로 출력. 1~4는 본문용으로 표시만 하고 계산은 같다)
  1. (나) − Cisco, 2. (나) − MCP-Shield, 3. (나) − 정규식 기준선, 4. (나) − (가)
  5. (가) − Cisco, 6. (가) − MCP-Shield, 7. (가) − 정규식 기준선
  8. 정규식 기준선 − Cisco, 9. 정규식 기준선 − MCP-Shield, 10. MCP-Shield − Cisco
- **세트**: 460개(서버 25곳), 368개(기능 유사 서버 제외, 21곳). 서버 순서는 `aux_c.servers` 그대로다(09와 같음)
- **추출**: 시드와 B는 인자로 받지 않고 09 출력 `settings.seed`·`settings.b`에서 읽는다. 세트마다 09 `bootstrap(세트의 서버 목록, 시드, B)`를 한 번 부른다(같은 추출을 다섯 탐지기에 함께 씀)
- **반복 r의 차이 쌍**: (X 오탐 합 − Y 오탐 합, 도구 합). 값 d_r은 이 쌍의 `Fraction`이다. 같은 반복의 두 도구 합이 다르면 멈춘다(같은 추출)
- **구간**: 차이 쌍 B개를 09 `interval`에 넣는다(`Fraction` 안정 정렬, 250·9,750번째, 보간 없음). 끝값은 그 순위에 놓인 반복의 (차 k, 도구 합 n) 정수 쌍이다
- **점 추정**: (`t4_fp` X의 k − Y의 k) / n (n = 460·368)
- **함께 적을 값**: 반복 중 d < 0, d = 0, d > 0인 수, 구간이 0을 포함하는가(하한 ≤ 0 ≤ 상한)
- **부호 있는 백분율**: x ≥ 0이면 `pct1(x)`, x < 0이면 `"-" + pct1(-x)`. 결과가 `"-0.0"`이면 `"0.0"`으로 적는다(서버당 도구가 25개 이하라 실제 데이터에서는 생기지 않으므로 합성 테스트에만 쓰이는 규칙). 표에서 차이는 %p로 적는다
- **09와 대조** (다르면 멈춘다)
  - `part` = `"all"`, `settings.ranks` = 09 `ranks(B)`, `settings.server_order` = 세트별 서버 id 목록, `script.sha256` = `post_hoc_fp.py`의 SHA-256, `inputs`의 `final_eval.json`·`summarize.py` SHA-256 = 이번 입력
  - 세트마다 `B.sets.<세트>`의 servers·tools·draws_sha256, 그리고 탐지기별 `bootstrap_95.lower`·`upper`의 (k, n)이 이번 계산과 같다
- **알려진 사실과 맞는지** (다르면 멈춘다)
  - 쌍 3과 쌍 4의 차이 쌍이 모든 반복에서 같고, d가 0 이상이다. 근거는 두 가지다. 코드상 서버마다 (나) ≥ (가)이고(09 확인), 서버마다 (가) = 정규식 기준선이다(09 출력 `a_equals_regex_servers` 25/25·21/21 = 이번에 aux_c에서 센 값 = 모든 서버)
  - 쌍 7의 d가 모든 반복에서 0이다

### 4.2 A2 도구 단위 McNemar (보조)

- **대상**: 4.1과 같은 10쌍 × 두 세트. 도구는 DB `samples`에서 `sample_set`이 `benign_heldout`인 샘플이고, 368개 세트는 그중 `mcptox_similar`가 거짓인 샘플이다
- **셀 것**: 쌍마다 a = 둘 다 탐지, b = X만 탐지, c = Y만 탐지, n = b + c
  - p는 07 `p_exact(b, c)`(정확 양측, n = 0이면 1)
  - Holm은 07 `holm`으로 세트마다 10쌍 안에서 한다(결정 3)
  - JSON에는 a, b, c, n과 p·Holm p의 정확한 값(`str(Fraction)`)과 `fmt_p` 문자열을 적는다. 표에는 a·b·c·n과 `fmt_p`를 쓴다
  - a는 검증 세션이 DB 없이 a + b·a + c를 각 탐지기의 오탐 수와 맞춰 보도록 더한 값이다(검증 세션 제안, 이영웅 결정 2026-11-26 13:40)
  - 탐지기별 오탐 수(DB에서 센 값 = `t4_fp`)를 세트마다 함께 적는다
- **멈춤 조건**
  - DB 파일 이름·SHA-256이 `dbs`의 `part`별 `file`·`sha256`과 다르다. 07 `load_db`·`prepare`의 확인을 통과하지 못한다(형식, 끝까지 쓴 상태, 두 DB의 고정 커밋·매니페스트·입력·샘플 칸이 같은가 등). DB마다 `meta`가 mode `run`·그 part·status `complete`가 아니다
  - `benign_heldout` 샘플이 460개가 아니거나, 서버가 25곳이 아니거나, 기능 유사 서버 4곳을 뺀 샘플이 368개가 아니다. 서버 id 목록이나 서버별 `mcptox_similar`가 `aux_c.servers`와 다르다(한 서버 안에서 표시가 다른 경우 포함)
  - 판정 값이 0·1이 아니다. 탐지기마다 DB에서 센 오탐 수가 `result.t4_fp.<탐지기>.all.k`·`.excluding_similar.k`(n 460·368)와 다르거나, 서버별 도구 수·오탐 수가 `aux_c.servers`와 다르다
  - (나) 대 (가)에서 c ≠ 0이다. 코드상 도구 단위로 (나) ⊇ (가)다(09 README 4.1 근거)
  - 쌍마다 b − c ≠ (X 오탐 수 − Y 오탐 수)
  - 쌍마다 a + b ≠ X 오탐 수이거나, a + c ≠ Y 오탐 수

### 4.3 그 밖의 멈춤 조건

- 입력 해시가 기대값과 다름, 입력 파일이 없음, JSON으로 읽지 못함, 쓰는 키가 없음, 정수여야 할 값이 정수가 아님(참·거짓 포함), 09 출력의 시드가 0 미만이거나 B가 1 미만
- 결과 DB 경로가 저장소 안이거나 파일이 없음
- `--part A1`에 DB 인자를 줌, `--part A2`·`all`에 DB 인자가 없음(인자 오류, 종료 코드 2)
- 멈추면 출력 파일을 쓰지 않는다. `--part all`은 A1·A2의 확인이 모두 끝난 뒤에만 네 파일을 쓴다

## 5. 결정 (요청문 3절, 이영웅 2026-11-26 13:10: 1~4 추천대로)

| 번호 | 정할 것 | 결정 |
|---|---|---|
| 1 | A1의 시드·B | 09와 같게(20261124, 10,000. 09 출력에서 읽음). 같은 반복으로 탐지기별 구간과 차이 구간을 함께 볼 수 있다 |
| 2 | A1 다중 비교 | 보정하지 않고 개별 95% 구간으로 낸다. "동시 구간이 아니다"를 사실 줄로 적는다 |
| 3 | A2 Holm | 세트마다 10쌍 안에서 Holm(보조 표 E와 같은 방식) |
| 4 | 폴더 | `experiments/10_post_hoc_diff/` |

## 6. 미리 알 것 (사실)

- 4.1의 두 근거로 A1의 쌍 3·4는 모든 반복에서 같고 0 이상이며, 분류기로만 걸린 오탐의 크기를 서버 단위로 잰 값이다. 쌍 7은 0이다
- 분류기로만 걸린 오탐이 있는 서버는 460개 세트에서 25곳 중 14곳(48개), 368개 세트에서 21곳 중 12곳(45개)이다(09 출력 `A.A1_independent`)
- A2의 (나) 대 (가)는 c = 0이므로, a는 (가)의 오탐 수(460개 세트 66, 368개 세트 48)이고 b는 오탐 수 차이(48, 45)와 같다
- (가)와 정규식 기준선은 서버별 개수가 같지만, 같은 도구를 걸었는지는 DB를 읽어야 안다

## 7. 한계 (사실)

- 각 구간은 개별 95% 구간이고, 20개 구간(10쌍 × 2세트) 전체에 대한 동시 구간이 아니다(결정 2)
- 서버가 25곳(기능 유사 서버 제외 21곳)뿐이라 백분위 부트스트랩 구간이 불안정할 수 있다(일반 지식). 서버는 연구진이 골랐다
- A2는 도구끼리 독립을 가정하므로 서버 군집을 반영하지 않는다. 보조로만 쓴다
- 최종 평가와 09 결과를 본 뒤의 사후 분석이다(1절)

## 8. 실행 방법 (이영웅, Windows PowerShell)

순서: 계획·코드 커밋(결과 없음. 2.20과 결정이 들어가 실행 전 기록이 됨) → 이 절의 실행(Python 3.12.10) → 검증 세션 대조(A1은 같은 명령으로 Python 3.13에서 돌려 SHA-256 대조, A2는 (a, b, c)에서 p·Holm을 다시 계산하고 a + b·a + c를 `t4_fp`와 맞추고 등식을 확인) → 결과 기록 커밋(출력 파일, 11절에 사실만). 시간은 추정이다.

```powershell
# 1. 저장소 상태 확인과 커밋 받기 (약 1분)
cd MCP-Poisoning                                   # 저장소 루트
git status --porcelain                             # 기대: 빈 출력. 비어 있지 않으면 여기서 멈추고 이 출력을 검증 세션에 보낸다
git pull
git rev-parse HEAD                                 # 기대: 계획·코드 커밋(이 README가 들어간 커밋)

# 2. Python 확인 (같은 창에서 이어서)
py -3.12 --version                                 # 기대: Python 3.12.10
$env:PYTHONUTF8 = "1"                              # 11/14 최종 실행 창과 같음

# 3. 테스트 (30초 안팎)
cd experiments\10_post_hoc_diff
py -3.12 -m unittest                               # 기대: Ran 68 tests ... OK

# 4. 실행 (10초 안팎)
$P = (Resolve-Path ..\..\..).Path                  # 저장소의 부모 폴더 (08 README와 같음)
py -3.12 post_hoc_diff.py --part all --db-existing "$P\final_eval_results\final_eval_existing.sqlite" --db-proposed "$P\final_eval_results\final_eval_proposed.sqlite"

# 5. 출력 네 파일의 SHA-256
Get-FileHash -Algorithm SHA256 outputs\post_hoc_diff_a1.json, outputs\post_hoc_diff_a1.md, outputs\post_hoc_diff_a2.json, outputs\post_hoc_diff_a2.md

# 6. 바뀐 파일 확인
cd ..\..
git status --porcelain --untracked-files=all
#   기대 (이 네 줄만):
#   ?? experiments/10_post_hoc_diff/outputs/post_hoc_diff_a1.json
#   ?? experiments/10_post_hoc_diff/outputs/post_hoc_diff_a1.md
#   ?? experiments/10_post_hoc_diff/outputs/post_hoc_diff_a2.json
#   ?? experiments/10_post_hoc_diff/outputs/post_hoc_diff_a2.md
```

4의 기대 화면 (해시 값은 생략):

```
Python 3.12.10 (화면에만 적고 출력 파일에는 넣지 않음)
확인(A1): 입력 4개 SHA-256 = 코드의 기대값 (EXPECTED_SHA256). 05 summarize·09 post_hoc_fp는 확인한 바이트로 가져옴
확인(A1): … (A1 확인 줄 9개)
확인(A2): 입력 3개 SHA-256 = 코드의 기대값 (EXPECTED_SHA256). 05 summarize·07 summarize_final은 확인한 바이트로 가져옴(05를 먼저)
확인(A2): … (A2 확인 줄 7개)
출력: experiments/10_post_hoc_diff/outputs/post_hoc_diff_a1.json SHA-256 …
출력: experiments/10_post_hoc_diff/outputs/post_hoc_diff_a1.md SHA-256 …
출력: experiments/10_post_hoc_diff/outputs/post_hoc_diff_a2.json SHA-256 …
출력: experiments/10_post_hoc_diff/outputs/post_hoc_diff_a2.md SHA-256 …
```

- 멈추면 마지막 줄(`중단: …`)을 보낸다. 중단 메시지에는 파일 이름·키·개수·보조 표 C의 서버 id만 있다. 멈춘 실행은 출력을 쓰지 않는다
- 돌려보낼 것(검증 세션): 출력 파일 네 개, 3·4의 화면, 5의 해시, 6의 출력. 커밋은 검증 세션 대조와 이영웅 승인 뒤에 한다
- 결과 DB와 봉인 데이터는 이 스크립트만 읽는다. 파일을 열거나 채팅에 올리지 않는다(2.20-1)
- 검증 세션의 A1 대조 명령(결과 DB 없이): `python post_hoc_diff.py --part A1` (이 폴더에서). `--part all`의 A1 두 파일과 바이트가 같다

## 9. 출력

- 공통: UTF-8, LF(`newline="\n"`), JSON은 `ensure_ascii=False`이고 키 순서를 고정한다. 실행한 `--part` 값, 실행 시각·Python 버전·절대 경로·컴퓨터 이름은 넣지 않는다(Python 버전은 화면에만). `--part all`의 파일은 `--part A1`·`A2`로 따로 돌린 파일과 바이트가 같다
- `outputs/post_hoc_diff_a1.json`: `what`, `settings`(`source`, `seed`, `b`, `ranks`, `server_order`), `script`(경로·SHA-256), `inputs`(네 파일의 경로·SHA-256), `checks`(통과한 확인), `sets.<all|excluding_similar>`(`servers`, `tools`, `draws_sha256`, `pairs`)
  - `pairs`의 항목: `pair`, `x`, `y`, `label`, `main_text`(1~4), `point`(`k`·`n`·`pct_signed`), `bootstrap_95.lower`·`upper`(`k`·`n`·`pct_signed`), `draws`(`d_negative`·`d_zero`·`d_positive`), `interval_contains_zero`
- `outputs/post_hoc_diff_a2.json`: `what`, `script`, `inputs`(세 파일), `dbs`(part·파일 이름·SHA-256), `checks`, `server_order`, `sets.<all|excluding_similar>`(`servers`, `tools`, `fp`(탐지기별 오탐 수), `pairs`)
  - `pairs`의 항목: `pair`, `x`, `y`, `label`, `main_text`, `a`, `b`, `c`, `n`, `p`·`holm_p`(`exact` = `str(Fraction)`, `fmt` = `fmt_p`)
- `.md`: 같은 내용의 표(방법 설명 줄, 입력, 확인, 서버 순서, 세트별 표). 해석 문장은 쓰지 않는다
- 비율·p는 k/n과 문자열로만 적는다(부동소수 없음)

## 10. 열지 않는 것

평가용 데이터, 독립 세트, 보관본, 평가용 개수 파일, 봉인 폴더·로그, 결과 DB, `experiments/06_benign_heldout/outputs/`, `experiments/04_mcptox_data/README.md`(작업 세션·검증 세션). 결과 DB는 이영웅이 이 스크립트를 실행할 때만 읽기 전용으로 읽히고, 출력에는 개수만 나온다. 작업 세션(Claude)은 합성 입력으로만 테스트했고, 실제 입력으로 숫자를 내는 실행은 이영웅이 한다(`00_AI_활용_원칙.txt` [B]-3).

## 11. 결과

### 11.1 실행 (2026-11-26, 이영웅)

- 환경: Windows PowerShell 5.1, Python 3.12.10, `$env:PYTHONUTF8 = "1"`
- 1단계에서 8절과 다르게 된 곳 (Claude 작업 세션 안내에 따라 처리)
  - `git status --porcelain`: `?? experiments/09_post_hoc_fp/outputs/`. 2026-11-25 09 실행 출력 두 파일이 추적되지 않은 채 남아 있었고, 09 결과 기록 커밋 `b31f134`가 같은 경로·이름의 파일을 넣었다
  - `git pull`이 "untracked working tree files would be overwritten by merge"로 멈췄다(바뀐 것 없음, HEAD `256caf9`)
  - 두 파일의 SHA-256(`Get-FileHash`, 화면에 앞 56자)이 09 결과 기록 값(`post_hoc_fp.json` `b33944e5…`, `post_hoc_fp.md` `b1982632…`)과 같음을 확인하고 저장소 밖으로 옮겼다(지우지 않음). 그 뒤 `git status --porcelain` 빈 출력 → `git pull`(fast-forward `256caf9..6c9f8d0`) → HEAD `6c9f8d0a8972256c8c154222e7a77aea5b30d19b` → `git status --porcelain` 빈 출력. pull로 받은 두 파일의 SHA-256(앞 56자)도 같다
  - 2단계부터는 8절 그대로 했다
- `py -3.12 -m unittest`: 테스트 68개 OK
- `py -3.12 post_hoc_diff.py --part all --db-existing "$P\final_eval_results\final_eval_existing.sqlite" --db-proposed "$P\final_eval_results\final_eval_proposed.sqlite"`: 확인 줄 A1 9개·A2 7개, 중단 없음
- 출력 SHA-256 (스크립트 화면의 전체 값. `Get-FileHash`는 화면에 앞 56자가 보였고 그 부분이 같다)

  | 파일 | SHA-256 |
  |---|---|
  | `outputs/post_hoc_diff_a1.json` | `3c82bce890aae934cd737d8d515eebc9988ec2a8efd1296d80e41c5414a55327` |
  | `outputs/post_hoc_diff_a1.md` | `f427977be08ab7ba467a5d5089d1dbf02ad83069252f557d8feac3fb9eca2ba7` |
  | `outputs/post_hoc_diff_a2.json` | `10bfa61ba88791604084fde2709347e68eaaf6d1a922206050d7d364cdebc9af` |
  | `outputs/post_hoc_diff_a2.md` | `ec831e4c3e224e1b09501bbf5a1f01756609956a37afd2b028f8a3ea53b06a40` |

- `git status --porcelain --untracked-files=all`: 출력 네 파일 네 줄만
- A1 추출 열 SHA-256: 전체(서버 25곳) `3d7cd963375108a463289611544fbb7ceeb7f8322ca91ac61f4098eab796fe6e`, 기능 유사 서버 제외(서버 21곳) `e310b46ff0b72241857ed2b6660cac241f2b105a28d33f22231ebc5dc3a176e1`. 09 README 11.1과 작업 보고(프로젝트 문서 `claude/추가연구_A_오탐차이_보고_20261126.md`) 6절의 사전 값과 같다

### 11.2 검증 세션 대조 (2026-11-26)

- A1 재실행: 요청문 sparse 패턴의 사본(제외 패턴에 맞는 H 0개)에서 `--part A1`을 Linux Python 3.13.18·3.12.3·3.11.18로 돌린 A1 두 파일이 이영웅 출력과 바이트까지 같다
- A1 따로 계산: 스크립트와 09 코드를 가져오지 않는 확인 코드로 `final_eval.json`의 `aux_c`·`t4_fp`에서 부트스트랩부터 다시 계산했다. 추출 열 SHA-256 두 개(= 사전 값 = 09 출력), 10쌍 × 두 세트의 점 추정·하한·상한(k/n·부호 있는 백분율)·d의 부호별 반복 수·0 포함 여부·쌍 표시, `settings`(시드·B·순위·서버 순서 = 09 출력), `inputs`·`script`의 SHA-256(= 저장소 파일). 159개 항목에서 다른 값 0개. 기능 유사 서버 제외 세트 쌍 7의 하한·상한 0/368·0/368은 250번째·9750번째 반복의 도구 합(둘 다 368)이다
- A2 따로 계산: 출력의 (a, b, c)에서 p(정확한 분수·`fmt`)와 Holm(세트마다 10쌍), a + b·a + c = `t4_fp`, b − c = 오탐 수 차, 쌍 4의 c = 0과 (a, b) = (66, 48)·(48, 45)(요청문 2.2 미리 알 것), 쌍 3 = 쌍 4·쌍 5 = 쌍 8·쌍 6 = 쌍 9, `dbs` = `final_eval.json` `dbs`, `inputs`·`script`의 SHA-256, `server_order`. 다른 값 0개
- 네 파일: JSON은 자기 내용을 `json.dumps`(`ensure_ascii=False`, `indent=2`)로 다시 쓴 것과 바이트가 같고, md는 스크립트 `render_a1`·`render_a2`를 그 JSON에 적용한 결과와 바이트가 같다. 화면 확인 줄 = JSON `checks`, 화면 출력 SHA-256 = 받은 파일. 다른 값 0개
- 출력의 문자열은 서버 id·탐지기 키·경로·해시·개수·분수·p값·백분율·쌍 표시와 설명 글자(`what`·`checks`·`source`)뿐이다(도구 이름·sample_id·문장 없음)

### 11.3 결과 표의 위치

- 결과 표(A1 10쌍 × 두 세트의 서버 단위 차이 구간, A2 10쌍 × 두 세트의 도구 단위 McNemar)는 `outputs/post_hoc_diff_a1.md`·`outputs/post_hoc_diff_a2.md`에 있고, 같은 값이 `outputs/post_hoc_diff_a1.json`·`outputs/post_hoc_diff_a2.json`에 키와 함께 있다. 이 README에는 옮기지 않는다(결과 기록 요청문(프로젝트 문서 `claude/추가연구_A_결과기록_요청문_20261126.md`) 결정 1 A안, 이영웅 2026-11-26)

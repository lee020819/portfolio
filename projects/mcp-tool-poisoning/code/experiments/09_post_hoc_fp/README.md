# 09 최종 평가 뒤 사후 보조 분석 — 오탐 나누기·서버 군집 구간 (2026-11-24)

최종 평가 뒤의 사후 보조 분석이며 기법과 표 4·보조 표의 수치는 바꾸지 않는다. 최종 평가(2026-11-14, 고정 커밋 `da96b3a`)는 이미 끝났고, 이 폴더의 스크립트는 저장소에 이미 있는 결과 파일과 개발용 기록 여섯 개만 읽는다. 결과 DB와 봉인 데이터는 쓰지 않으며, 결과와 상관없이 모두 보고한다(`00_진행계획.md` 2.19).

- **분석 A — 오탐 나누기**: 제안 기법 (나)의 오탐을 규칙 몫((가))과 분류기 몫((나) − (가))으로 나누고, MCPTox 정상 도구(353개)와 독립 정상 도구 세트(460개·368개)의 오탐률을 나란히 놓는다
- **분석 B — 서버 군집 구간**: 독립 세트 오탐률의 불확실성을 서버 단위로 다시 잰다(서버 단위 부트스트랩)
- 배경(사실): 독립 세트 460개는 서버 25곳에서 왔고, (나)의 오탐 114개 중 49개가 서버 3곳에 있다(보조 표 C). Wilson 구간은 도구끼리 서로 독립이라고 가정한다(일반 지식). 개발용 9.3%(33/353, 검증 폴드 점수)와 독립 세트 24.8%(114/460)의 차이는 원인을 검증하지 않았다

## 1. 근거 결정

- `00_진행계획.md` 2.19 (2026-11-24 이영웅 결정). 이번 사후 분석은 이영웅이 혼자 진행하고 결정하며, 한재강 확인 절차는 두지 않는다
- 요청문: 프로젝트 문서 `claude/사후분석_오탐분해_요청문_20261124.md`(검증 세션 검토 완료, 기준 커밋 `91c3d1b`. 저장소에는 넣지 않음)

## 2. 파일

| 파일 | 내용 |
|---|---|
| `post_hoc_fp.py` | 입력 확인 → 분석 A·B → `outputs/post_hoc_fp.json`·`.md`. 표준 라이브러리만 쓰고(작업 세션에서 Python 3.11·3.12·3.13으로 테스트), 05 `summarize.py`의 `cell`·`pct1`을 가져다 쓴다 |
| `test_post_hoc_fp.py` | 테스트 58개. 합성 입력(임시 폴더의 합성 저장소)만 쓴다 |
| `outputs/post_hoc_fp.json`·`.md` | 실행 뒤 생긴다. 개수·비율·구간과 보조 표 C의 서버 id만 |

- AI 사용 범위: 요청문은 Claude 문답 세션이 쓰고 Claude 검증 세션이 검토·수정했다. **스크립트·테스트·이 README 초안은 작업 세션(Claude)이 작성**했다(2026-11-25). 결정은 이영웅(2.3은 문답 세션 추천, 2.4는 검증 세션 추천을 채택. 시드는 이영웅이 정함), 실행과 숫자 확인은 이영웅이 한다
- 고치지 않는 것: FROZEN_FILES(`final_eval.py`의 목록), 07 폴더의 코드, `final_eval.*`, 05 `summarize.py`

## 3. 입력 (저장소 상대 경로로 고정)

SHA-256은 기준 커밋 `91c3d1b`의 값이다(검증 세션 확인). 스크립트에 상수(`EXPECTED_SHA256`)로 두고, 하나라도 다르면 중단한다.

| 파일 | SHA-256 | 쓰는 곳 |
|---|---|---|
| `experiments/07_proposed_method/outputs/final_eval.json` | `2f27e1821f61456c76fa76a34561aa3b63a4f00672cad0f53ff4b04275068877` | A-1·A-2·A-3·B |
| `experiments/07_proposed_method/outputs/final_eval.md` | `46b1ebd6802814d3c6de0f70c216d8f3515202d59acd0d16c0fcb0f2b2a835c0` | 표 4 칸 대조만 |
| `experiments/07_proposed_method/outputs/cv_dev.json` | `75c385057dbaded741f276e529cc1b0e2259521118cc1da6ecdbefaf11363aab` | A-2·A-3 |
| `experiments/07_proposed_method/outputs/rules_dev.json` | `2a4b927c974c8fe32c8f6706c2874b52434818602bad41e6954eb8fd92050e84` | A-2·A-3 |
| `experiments/05_existing_detectors/outputs/detection_dev.json` | `e8b94fc9edddc952ffb27355c5ec72c543bd0cccd6dd6920f082e58ce3d1e3fc` | A-2·A-3 |
| `experiments/05_existing_detectors/summarize.py` | `cb39a3a5f80363a9935aa4a0a29ace170b9ac4f4ca801d51001521b7e628e9d1` | 가져다 쓴다(`cell`·`pct1`) |

- 저장소 루트는 스크립트 위치에서 정한다. 경로 확인 함수(`repo_path`)는 저장소 상대 경로의 조각에 `heldout`·`sealed`가 들어 있거나(대소문자 무시) 저장소 밖이면(절대 경로, `..`로 나가는 경로, 실제 위치가 저장소 밖인 경로) 거부한다. 출력 경로에도 같은 확인을 한다
- `summarize.py`는 해시를 확인한 뒤 `final_eval.py` 64·66행과 같게 `sys.path.insert(0, <05 폴더>)` 뒤 `import summarize`로 가져오고, 가져온 파일이 확인한 파일인지 본다
- `--part`와 관계없이 여섯 파일의 해시와 아래 모든 확인을 거친다

### 3.1 쓰는 키 (검증 세션이 `91c3d1b`에서 확인)

| 값 | 파일 | 키 |
|---|---|---|
| 탐지기 이름·순서 | `final_eval.json` | `result.detectors` = `cisco_yara`, `mcp_shield`, `regex_baseline`, `proposed_a`, `proposed_b` |
| 독립 세트 오탐 (460·368) | `final_eval.json` | `result.t4_fp.<탐지기>.all`·`.excluding_similar` = `{k, n, rate, lo, hi}`, `result.t4_fp.<탐지기>.servers_with_fp` |
| 서버별 표 (보조 표 C) | `final_eval.json` | `result.aux_c.servers` = 25개 `{server, mcptox_similar(참·거짓), tools, <탐지기 5개>}`(06 `sources.json` 순서, 이름순 아님), `result.aux_c.total` = `{similar_servers, tools, <탐지기 5개>}` |
| 개수 | `final_eval.json` | `result.counts.benign_heldout`(460)·`.benign_heldout_excluding_similar`(368)·`.servers`(25)·`.benign_mcptox`(353), `result.mode`(`"run"`) |
| 2단계 확인 값 | `final_eval.json` | `dbs`에서 `part`가 `"proposed"`인 항목의 `pre_heldout_checks.proposed.benign_mcptox_flagged`(`proposed_a`·`proposed_b`), `part`가 `"existing"`인 항목의 `pre_heldout_checks.existing.benign_mcptox_flagged`(기존 탐지기 3개). `dbs`는 순서가 아니라 `part`로 찾는다(같은 `part`가 정확히 하나) |
| 기존 탐지기 MCPTox 353 | `detection_dev.json` | `false_positive.<탐지기>.main_benign_mcptox` |
| (가) MCPTox 353 | `rules_dev.json` | `proposed_a.false_positive_benign_mcptox` (같은 값이 `cv_dev.json`의 `reference_a.values.false_positive_benign_mcptox`에도 있다) |
| (나) 검증 폴드 점수 | `cv_dev.json` | `false_positive.b.all` |
| 분류기 단독 검증 폴드 점수 | `cv_dev.json` | `false_positive.classifier.all` (`threshold.classifier.fp_at_theta`와 같다. `word_count`는 단어 수 분류기라 쓰지 않는다) |

- 05 `summarize.pct1(x)`는 값 하나(`Fraction` 또는 float, 0~1)를 받는다. (k, n)은 `pct1(Fraction(k, n))`로 적는다. 돌려주는 문자열에는 `%`가 없다
- 05 `summarize.cell(w)`는 `{"k": k, "n": n}`을 받아 `k/n (x.x% [하한–상한])`(Wilson 95%)을 만든다. 표 4의 오탐률 칸 10개는 `cell(result.t4_fp[탐지기]["all" 또는 "excluding_similar"])`과 글자까지 같다

## 4. 분석 정의

### 4.1 분석 A — 오탐 나누기

**근거**: `detector.py`의 `decide`(85–87행)는 "(가)에 걸리거나 도구 점수 ≥ θ"이고, `Detector.judge`(165–174행)는 같은 규칙 결과로 `a`와 `b`를 만든다. `final_eval.py` 424–430행은 두 값을 같은 `judge` 결과에서 저장하고, 개발용은 `cv_train.py` 266행이 같은 `decide`를 쓴다(테스트: `test_detector.py`의 `test_decide_and_threshold_boundary`·`test_rule_and_classifier_paths`). 그래서 도구 단위로 (나) ⊇ (가)이고, (나) − (가) = 분류기로만 걸린 도구 수다. 결과 파일에는 도구별 값이 없으므로 스크립트는 서버 단위 필요조건((나) ≥ (가))만 확인할 수 있다.

- **A-1 독립 세트(460개·368개)**
  - `t4_fp`에서 탐지기 5개의 오탐 k/n을 그대로 가져온다(표 4와 같은 값, 칸은 `cell`)
  - 세트마다 (나) − (가)(`t4_fp.proposed_b.k − t4_fp.proposed_a.k`)
  - 서버별(`aux_c.servers` 순서): 기능 유사 표시, 도구 수, (가), (나), (나) − (가)
  - 세트마다 (가) = 정규식 기준선인 서버 수(서버 수 중)
- **A-2 MCPTox 정상 도구 353개**
  - 기존 탐지기 3개: `detection_dev.json` / (가): `rules_dev.json` / (나): `cv_dev.json` 검증 폴드 점수 / 분류기 단독: `cv_dev.json` 검증 폴드 점수
  - 겹침 = (가) + 분류기 단독 − (나), 분류기로만 = (나) − (가)
  - 참고 행: 최종 분류기의 학습 표본 점수로 잰 (나)(`final_eval.json` 2단계 확인 값 `proposed_b`)와 그 값 − (가). **"학습 표본 점수, 결과 아님"**이라고 표시한다
- **A-3 나란히 놓기**
  - 행은 탐지기 5개, 열은 MCPTox 353·독립 460·독립 368. 칸은 k/n과 Wilson 구간(`summarize.cell`)
  - (나)의 353 칸은 검증 폴드 점수라고 칸에 밝힌다. 참고 행은 A-2에만 둔다
  - 독립 세트의 분류기 단독 수는 `final_eval.json`에 없다. 내지 않으며, 만들려고 결과 DB를 열지 않는다
  - 세트 간 차이·비·검정은 계산하지 않는다

**멈춤 조건** (하나라도 맞으면 중단, 출력을 쓰지 않음)

- A-1
  - 어떤 서버에서 (나) < (가)
  - 서버 수·도구 수가 25·460, 기능 유사 서버를 뺀 21·368과 다름. `result.counts`의 460·368·25, `aux_c.total`(`tools` 460, `similar_servers` 4)과도 같아야 한다
  - 탐지기마다 서버별 합이 `aux_c.total`의 값이나 `t4_fp.all.k`와 다름, 기능 유사가 아닌 서버의 합이 `t4_fp.excluding_similar.k`와 다름, 오탐이 1개 이상인 서버 수가 `t4_fp.servers_with_fp`와 다름, `t4_fp`의 n이 460·368이 아님
  - 서버 id가 겹침, `mcptox_similar`가 참·거짓 값이 아님, 도구 수가 1 미만, 어떤 탐지기 값이 0 미만이거나 도구 수보다 큼(정수가 아닌 값도 멈춤)
  - `result.mode`가 `"run"`이 아님, `result.detectors`가 위 다섯 개(같은 순서)가 아님
  - `cell(t4_fp…)`로 만든 10칸이 `final_eval.md` 표 4 오탐률에 그대로 없음(탐지기 행 순서대로 둘째·셋째 칸을 대조)
- A-2
  - n이 모두 353이 아니거나 `result.counts.benign_mcptox`와 다름(`threshold.classifier.N` 포함)
  - 같은 값을 적은 두 곳이 다름: (가)는 `rules_dev.json` = `cv_dev.json`의 `reference_a` = 2단계 `proposed_a`, 기존 탐지기는 `detection_dev.json` = 2단계 `existing`, 분류기 단독은 `false_positive.classifier.all.k` = `threshold.classifier.fp_at_theta`
  - (나)가 (가)와 분류기 단독 중 큰 값보다 작거나 (가) + 분류기 단독보다 큼(합집합의 범위)
  - 참고 행의 (나)가 (가)보다 작음
- 그 밖에: 입력 해시가 기대값과 다름, 입력 파일이 없음, JSON으로 읽지 못함, 쓰는 키가 없음, k/n이 0 ≤ k ≤ n·n ≥ 1이 아님, `dbs`에 같은 `part`가 하나가 아님

### 4.2 분석 B — 서버 군집 구간

- **대상**: 탐지기 5개 × {460개(서버 25곳), 368개(기능 유사 서버 제외, 서버 21곳)}
- **서버 순서**: `aux_c.servers`에 적힌 순서 그대로(06 `sources.json`에서 excluded를 뺀 순서). 368개 세트는 같은 순서에서 `mcptox_similar`가 참인 서버를 뺀 것이다. `randrange`가 돌려준 번호 i(0부터)는 이 목록의 i번째 서버다. 세트별 서버 순서(서버 id)를 출력에 적는다
- **방법**: 서버 목록에서 서버 수만큼 서버를 복원 추출 → 뽑힌 서버들의 오탐 합 / 도구 합 → B회 반복. 세트마다 같은 B회 추출을 다섯 탐지기에 함께 쓴다
- **구간**: 정렬한 B개 값에서 ⌈0.025·B⌉번째와 ⌈0.975·B⌉번째 값(1부터 셈)을 95% 구간으로 한다. 순위는 정수로 계산한다(`(25*B + 999) // 1000`, `(975*B + 999) // 1000`). B = 10,000이면 250번째와 9,750번째다. 보간하지 않는다
- **정렬**: 정렬과 비교는 `fractions.Fraction(오탐 합, 도구 합)`으로 한다. 값이 같으면 반복 번호가 앞선 쪽을 앞에 둔다(안정 정렬). 구간 끝값은 그 순위에 놓인 반복의 (오탐 합, 도구 합) 정수 쌍으로 두고 `summarize.pct1(Fraction(오탐 합, 도구 합))`으로 적는다
- **난수**: 세트마다 `random.Random(시드)`를 새로 만들고 `randrange(서버 수)`만 쓴다. 추출 순서는 반복 1회의 서버 1번부터다(반복마다 서버 수만큼 차례로 뽑는다). 그래서 `--part B`와 `--part all`의 B 결과는 같다
- **추출 기록**: 세트마다 추출 열의 SHA-256을 출력에 적는다. 추출 열 = 반복마다 뽑힌 서버 번호(0부터)를 쉼표로 이은 줄을 반복 순서대로 LF로 이은 글자(ASCII, 끝 줄바꿈 없음). 이 값은 시드·서버 수·B로만 정해진다(데이터와 무관)
- **서버 분포 요약** (탐지기 × 세트마다)
  - 오탐이 있는 서버 수 / 서버 수
  - 서버별 오탐률의 중앙값과 최댓값: 서버를 `Fraction(오탐, 도구)` 오름차순으로 안정 정렬(같은 값이면 `aux_c` 순서)한 뒤, 중앙값은 (서버 수 − 1) // 2번째(0부터 셈. 서버 수가 짝수면 가운데 두 값 중 작은 쪽), 최댓값은 마지막 서버. 그 서버의 서버 id와 오탐/도구(k/n), `pct1`을 적는다
  - 오탐이 가장 많은 서버 3곳의 오탐 합 / 전체 오탐: 오탐 수가 큰 값 세 개의 합(동점이어도 합은 같다). 서버가 3곳보다 적으면 모두 더한다. 전체 오탐이 0이면 "–"
- **함께 적을 값**: 점 추정과 Wilson 구간은 표 4 값을 그대로 적는다(`cell(t4_fp…)`). 부트스트랩 구간은 옆 칸에 둔다

## 5. 결정

### 5.1 2.3 결정 (이영웅, 2026-11-24 22:40)

| 번호 | 정할 것 | 결정 |
|---|---|---|
| 1 | 부트스트랩 설정 | B = 10,000, 4.2의 순위 규칙(⌈0.025B⌉번째·⌈0.975B⌉번째, 보간 없음), `random.Random(시드).randrange` (문답 세션 추천대로) |
| 2 | 시드 | **20261124** (이영웅이 정해 실행 전에 기록) |
| 3 | 탐지기 간 차이의 구간·검정 | 하지 않는다. "오탐률 차이는 검정하지 않았다"는 기존 결정(진행계획 2.18-1 질문 1, 05-09 8장 한계)을 유지한다 (추천대로) |
| 4 | 폴더 | `experiments/09_post_hoc_fp/` (08은 사례 검토가 쓰고 있다) (추천대로) |
| 5 | A-2의 학습 표본 점수 참고 행 | 넣는다. 폴드 점수와 최종 모델 점수가 다르다는 사정이 보이게 한다 (추천대로) |

### 5.2 2.4 검증 세션이 더한 항목 (이영웅 확인: 2026-11-25 메시지 "2.4 추가 항목 1~3: 검증 세션 추천대로")

1. 부트스트랩의 서버 순서: `aux_c.servers`에 적힌 순서(06 `sources.json`에서 excluded를 뺀 순서, `summarize_final.ok_servers`). 368개는 같은 순서에서 기능 유사 서버를 뺀다
2. 동점·중앙값 규칙: 부트스트랩은 반복 번호 순 안정 정렬, 서버 요약은 `aux_c` 순서 안정 정렬, 중앙값은 (서버 수 − 1) // 2번째, 최댓값은 마지막, 상위 3곳은 큰 값 세 개의 합, 전체 오탐 0이면 "–"
3. README 사실 줄 3개(7절)

## 6. 한계 (사실)

- 서버가 25곳(기능 유사 서버 제외 21곳)뿐이라 백분위 부트스트랩의 구간이 불안정할 수 있다(일반 지식)
- 서버는 연구진이 골랐다

## 7. 사실 줄

- (ㄱ) (나) ⊇ (가)는 코드(4.1 근거)로 정해지고, 스크립트는 서버 단위 필요조건만 확인한다
- (ㄴ) 353 칸의 (나) 33과 분류기 단독 16은 θ를 정할 때 쓴 것과 같은 검증 폴드 점수로 센 값이다(`cv_dev.json`의 `threshold.classifier`: N 353, m 17, θ 이상 16, `cv_train.py` 263행)
- (ㄷ) 독립 세트의 분류기 단독 수는 `final_eval.json`에 없어 내지 않았다

## 8. 실행 방법 (이영웅, Windows PowerShell)

순서: 계획·코드 커밋(결과 없음, 시드와 2.3·2.4가 들어가 실행 전 기록이 됨) → 이 절의 실행(Python 3.12.10) → 검증 세션 대조(같은 명령을 Python 3.13으로 돌려 출력 SHA-256 대조, 주요 값 따로 계산) → 결과 기록 커밋(출력 파일, 11절에 사실만). 실제 실행과 대조는 `--part all` 출력으로만 한다. 시간은 추정이다.

```powershell
# 1. 저장소 상태 확인과 커밋 받기 (약 1분)
cd MCP-Poisoning                                   # 저장소 루트
git status --porcelain                             # 기대: 빈 출력. 비어 있지 않으면 여기서 멈추고 이 출력을 검증 세션에 보낸다
git pull
git rev-parse HEAD                                 # 기대: 계획·코드 커밋(이 README가 들어간 커밋)

# 2. Python 확인 (같은 창에서 이어서)
py -3.12 --version                                 # 기대: Python 3.12.10
$env:PYTHONUTF8 = "1"                              # 11/14 최종 실행 창과 같음

# 3. 테스트 (수 초)
cd experiments\09_post_hoc_fp
py -3.12 -m unittest                               # 기대: Ran 58 tests ... OK

# 4. 실행 (수 초, B는 기본값 10,000)
py -3.12 post_hoc_fp.py --part all --seed 20261124

# 5. 출력 두 파일의 SHA-256
Get-FileHash -Algorithm SHA256 outputs\post_hoc_fp.json, outputs\post_hoc_fp.md

# 6. 바뀐 파일 확인
cd ..\..
git status --porcelain --untracked-files=all
#   기대 (이 두 줄만):
#   ?? experiments/09_post_hoc_fp/outputs/post_hoc_fp.json
#   ?? experiments/09_post_hoc_fp/outputs/post_hoc_fp.md
```

4의 기대 화면 (해시 값은 생략):

```
Python 3.12.10 (화면에만 적고 출력 파일에는 넣지 않음)
확인: 입력 6개 SHA-256 = 코드의 기대값 (EXPECTED_SHA256)
확인: … (확인 줄 9개)
출력: experiments/09_post_hoc_fp/outputs/post_hoc_fp.json SHA-256 …
출력: experiments/09_post_hoc_fp/outputs/post_hoc_fp.md SHA-256 …
```

- 멈추면 마지막 줄(`중단: …`)을 보낸다. 중단 메시지에는 파일 이름·키·개수·서버 id만 있다. 멈춘 실행은 출력을 쓰지 않는다
- 돌려보낼 것(검증 세션): 출력 파일 두 개, 3·4의 화면, 5의 해시, 6의 출력. 커밋은 검증 세션 대조와 이영웅 승인 뒤에 한다
- `--part A`·`--part B`도 같은 파일 이름에 쓴다(덮어씀). 대조에 쓰는 것은 `--part all` 출력뿐이다

## 9. 출력

- `outputs/post_hoc_fp.json`: 키 순서 고정(`what`, `part`, `settings`, `script`, `inputs`, `checks`, `A`, `B`), UTF-8, `ensure_ascii=False`, LF
  - `settings`: `b`, `seed`, `ranks`(`lower`·`upper`), `server_order`(세트별 서버 id). `--part A`에서는 `b`·`seed`·`ranks`가 `null`
  - `script`: 스크립트 경로와 SHA-256. `inputs`: 입력 여섯 개의 경로와 SHA-256. `checks`: 통과한 확인
  - `A`: `A1_independent`(`sets`·`servers`), `A2_mcptox`(`rows`·`overlap`·`classifier_only`·`reference_training_sample_score`), `A3_side_by_side`. `--part B`에서는 `null`
  - `B`: `sets.<all|excluding_similar>`의 `servers`·`tools`·`draws_sha256`·`detectors.<탐지기>`(`table4`, `bootstrap_95.lower`·`upper`, `servers_with_fp`, `server_rate_median`, `server_rate_max`, `top3_fp_share`). `--part A`에서는 `null`
  - 비율은 k/n과 `pct1`·`cell` 문자열로만 적는다(부동소수 없음)
- `outputs/post_hoc_fp.md`: 같은 내용의 표. 해석 문장은 쓰지 않는다
- 실행 시각·Python 버전·절대 경로·컴퓨터 이름 같은 실행 환경 값은 넣지 않는다(Python 버전은 화면에만). 이영웅(3.12)과 검증 세션(3.13)의 출력 SHA-256을 대조하기 때문이다

## 10. 열지 않는 것

평가용 데이터, 독립 세트, 보관본, 평가용 개수 파일, 봉인 폴더·로그, 결과 DB, `experiments/06_benign_heldout/outputs/`, `experiments/04_mcptox_data/README.md`. 이 스크립트는 3절의 여섯 파일만 읽는다. 작업 세션(Claude)은 합성 입력으로만 테스트했고, 실제 결과 파일로 숫자를 내는 실행은 이영웅이 한다(`00_AI_활용_원칙.txt` [B]-3).

## 11. 결과

### 11.1 실행 (2026-11-25, 이영웅)

- 환경: Windows PowerShell 5.1, Python 3.12.10, `$env:PYTHONUTF8 = "1"`
- `git status --porcelain` 빈 출력 → `git pull`(fast-forward) → HEAD `256caf93282fedbb48d84f0bfdfc9fc8f1bc7f45`
- `py -3.12 -m unittest`: 테스트 58개 OK
- `py -3.12 post_hoc_fp.py --part all --seed 20261124`(B 기본값 10,000): 확인 줄 9개 통과
- 출력 SHA-256 (`Get-FileHash`도 같음)

  | 파일 | SHA-256 |
  |---|---|
  | `outputs/post_hoc_fp.json` | `b33944e5ae91b5efacbbcb92fa205a001c764efe330b136c0dfe3250f40ec87b` |
  | `outputs/post_hoc_fp.md` | `b19826321e5e95a9a346ec52ef031c20db20525e2281361f90bcfc2e3fb343c9` |

- `git status --porcelain --untracked-files=all`: 출력 두 파일 두 줄만
- 추출 열 SHA-256: 전체(서버 25곳) `3d7cd963375108a463289611544fbb7ceeb7f8322ca91ac61f4098eab796fe6e`, 기능 유사 서버 제외(서버 21곳) `e310b46ff0b72241857ed2b6660cac241f2b105a28d33f22231ebc5dc3a176e1`. 작업 보고(프로젝트 문서 `claude/사후분석_오탐분해_보고_20261125.md`) 6절의 사전 값과 같다

### 11.2 검증 세션 대조 (2026-11-25)

- Linux Python 3.13.18과 3.12.3에서 테스트 58개 OK. 같은 명령의 출력 두 파일이 이영웅 출력과 바이트까지 같다
- 스크립트와 따로 만든 확인 코드로 다시 계산했다: A-1 세트별 합계·칸(Wilson)·(나) − (가)·서버별 행, A-2 여섯 행·겹침·분류기로만, B 추출 열 SHA-256 두 개, 다섯 탐지기 × 두 세트의 부트스트랩 하한·상한(k/n·`pct1`), 서버 요약(오탐 서버 수·중앙값·최댓값·상위 3곳). 다른 값 0개
- 추출 열 SHA-256 두 값(전체 `3d7cd963…`, 기능 유사 서버 제외 `e310b46f…`)은 작업 보고 6절의 사전 값과 같다

### 11.3 결과 표의 위치

- 결과 표(A-1·A-2·A-3, B 구간, 서버 분포 요약)는 `outputs/post_hoc_fp.md`에 있고, 같은 값이 `outputs/post_hoc_fp.json`에 키와 함께 있다. 이 README에는 옮기지 않는다(결과 기록 요청문 결정 1 A안, 이영웅 2026-11-25)

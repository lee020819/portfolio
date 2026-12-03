# 11 추가 연구 B — 제안 기법 오탐 원인 집계: 칸 종류·규칙 번호·조각 수·서버·enum·기본값 입력 (2026-11-28)

최종 평가·09·10 결과 뒤의 사후 분석이며 기법과 표 4·보조 표·09·10 출력은 바꾸지 않는다. 최종 평가(2026-11-14, 고정 커밋 `da96b3a`)에서 제안 기법 (나)는 독립 정상 도구 세트 460개 중 114개, 기능 유사 서버를 뺀 368개 중 93개를 탐지했다(오탐). 09(`00_진행계획.md` 2.19)는 이 오탐을 규칙 단계((가)에도 걸림) 66개와 분류기로만 걸린 48개로 나눴고(368개: 48 + 45), 10(2.20-2)은 탐지기 사이 차이를 쟀다. 오탐이 어느 칸에서, 어떤 도구에서 나왔는지는 아직 세지 않았다. 이 폴더는 그 개수를 센다. 원인 후보를 칸·도구 단위로 가르는 개수 집계이고, 인과는 말하지 않는다. 결과와 상관없이 모두 보고한다(2.20-3).

- **B1 (결과 DB만)**: 결과 DB(제안 기법 부분)의 (가)·(나) 판정과 (나) `detail`에서 세트 셋(독립 460·368, MCPTox 정상 도구 353)마다 오탐 나누기, 최고 점수 조각의 칸 종류, 규칙 단계 오탐의 칸 종류·조합·규칙 번호, 분류기 입력 조각 수 구간, 서버별 개수를 센다
- **B2 (결과 DB + 봉인 독립 세트)**: 봉인 독립 세트를 고정 코드 07 `fragments.py`로 다시 나눠, enum·기본값 분류기 입력이 있는 도구와 없는 도구 각각의 분류기 판정 수를 센다(460·368)
- 바꾸지 않는 것: 기법·θ, 표 4·보조 표의 수치, 07·09·10 코드·테스트·README·출력

## 1. 근거 결정

- `00_진행계획.md` 2.20 (2.20-1 계획과 원칙: 프로젝트 문서 `claude/추가연구_전체계획_20261125.md`의 0절과 4절 결정 1~7 / 2.20-3 B: 요청문 6절 결정 1~7, 이영웅 2026-11-28 "추천대로")
- 요청문: 프로젝트 문서 `claude/추가연구_B_오탐원인_요청문_20261128.md`(검증 세션 검토 완료, 기준 커밋 `548edf2`. 저장소에는 넣지 않음)
- 전체 계획 2절 B(셀 것 1~6, 세지 않는 것, 말할 수 있는 것), 4절 결정 3(결과 DB와 봉인 독립 세트를 함께 써서 enum·기본값 입력 유무별 분류기 판정 수까지 센다)·결정 5(결과 DB·봉인 데이터를 읽는 실행은 (ㄱ) 이영웅 실행으로만), 보완점 D5·M3·M6·S3·M2(프로젝트 문서 `claude/보완점_목록_20261124.md`)
- 최종 평가·09·10 결과를 본 뒤 정한 분석이다. 그래서 이 폴더의 모든 결과는 사후 분석이다

## 2. 파일

| 파일 | 내용 |
|---|---|
| `post_hoc_fp_cause.py` | 입력 확인 → B1·B2 → `outputs/post_hoc_fp_cause_b1.json`·`.md`, `outputs/post_hoc_fp_cause_b2.json`·`.md`. 표준 라이브러리만 쓰고(작업 세션에서 Python 3.11·3.12·3.13으로 테스트), 05 `summarize`, 07 `summarize_final`(B1·B2)과 04 `mcptox_common`·03 `regex_baseline`·04 `count_tags`·`insert_grid`·07 `fragments`·05 `run_detectors`·07 `final_eval`(B2)의 함수를 가져다 쓴다 |
| `test_post_hoc_fp_cause.py` | 테스트 92개. 합성 입력(임시 폴더의 합성 저장소, 저장소 밖 합성 결과 DB·합성 봉인 독립 세트)만 쓴다 |
| `outputs/post_hoc_fp_cause_b1.json`·`.md`, `outputs/post_hoc_fp_cause_b2.json`·`.md` | 실행 뒤 생긴다. 개수·비율과 보조 표 C의 서버 id, 칸 종류 다섯·규칙 번호 R01–R54만 |

- AI 사용 범위: 요청문은 Claude 작업 세션이 쓰고 Claude 검증 세션이 검토했다. **스크립트·테스트·이 README 초안은 작업 세션(Claude, 새 세션)이 작성**했다(2026-11-28). 결정은 이영웅(요청문 6절은 추천을 채택), 실행과 숫자 확인은 이영웅이 한다
- 고치지 않는 것: FROZEN_FILES(`final_eval.py`의 목록)와 `frozen_manifest.json`의 `files`, 07 폴더의 코드, `final_eval.*`, 05 `summarize.py`, 09·10 폴더(코드·테스트·README·출력)

## 3. 입력

### 3.1 저장소 파일 (저장소 상대 경로로 고정)

SHA-256은 기준 커밋 `548edf2`의 값이다(작업 세션 확인). 스크립트에 상수(`EXPECTED_SHA256`)로 두고, 하나라도 다르면 중단한다. 출력 파일마다 그 part가 쓰는 입력만 적는다.

| 파일 | SHA-256 | part | 쓰는 곳 |
|---|---|---|---|
| `experiments/07_proposed_method/outputs/final_eval.json` | `2f27e1821f61456c76fa76a34561aa3b63a4f00672cad0f53ff4b04275068877` | B1·B2 | DB 기록, 세트·서버, `t4_fp`·`aux_c`, `proposed_counts` |
| `experiments/07_proposed_method/frozen_manifest.json` | `02b1484f86d00d7c28ca63f4238aaee6b813d694ee9f6c61bd4387d254f8dc3b` | B1·B2 | 매니페스트 해시, 고정 코드 해시(`files`), `inputs.benign_heldout` |
| `experiments/07_proposed_method/outputs/rules_dev.json` | `2a4b927c974c8fe32c8f6706c2874b52434818602bad41e6954eb8fd92050e84` | B1 | 353 규칙 번호별 도구 수 대조 |
| `experiments/07_proposed_method/outputs/fragments_dev_stats.json` | `c6b4cbd4ec69927b8b095db08d54942eeb64d79fec3e6ec07eb5689ae4913318` | B1 | 353 조각 수 대조 |
| `experiments/05_existing_detectors/summarize.py` | `cb39a3a5f80363a9935aa4a0a29ace170b9ac4f4ca801d51001521b7e628e9d1` | B1·B2 | 가져다 씀(`pct1`·`POS_KO`) |
| `experiments/07_proposed_method/summarize_final.py` | `fde82456de6d3250043c71f927547fd2cfa859eb1280aee5b3418111cea69f7d` | B1·B2 | 가져다 씀(`load_db`·`prepare`·`DB_FORMAT`) |
| `experiments/04_mcptox_data/mcptox_common.py` | `1ae58eef2548663e18cf0a09c32a36baee66c5946f5983a8fa48b7c22211a706` | B2 | 가져다 씀(`insert_grid`·`count_tags`가 가져옴) |
| `experiments/03_regex_baseline/regex_baseline.py` | `cf8d6b63b3519a5e9ae3478675c2df725edf33b8a18ee08099eb79a4b158f1df` | B2 | 가져다 씀(`fragments`의 `iter_fields`) |
| `experiments/04_mcptox_data/count_tags.py` | `95a8ba3a8d5c5d1234b925fde6fa343f95e45b9764df0a78f818bf9a7b491a51` | B2 | 가져다 씀(`insert_grid`가 가져옴) |
| `experiments/04_mcptox_data/insert_grid.py` | `be5e8c07d7cff5e9eeada9ac13de90bd680e3fe46c9bc3593f1949909ec9e029` | B2 | 가져다 씀(`fragments`의 식별자 경계) |
| `experiments/07_proposed_method/fragments.py` | `f78d280e32e0bea7321beed0e633f8d97bc30f5a0348d28e82969339e71eed3b` | B2 | 가져다 씀(`fragments_of`·`excluded_counts`·`KINDS`·`VALUE_KINDS`·`EXCLUDE_REASONS`) |
| `experiments/05_existing_detectors/run_detectors.py` | `444037ab19fa875016f581075a10edf0bb5be14396360ab4ff81d79203a0ec79` | B2 | 가져다 씀(`final_eval`이 가져옴: `tool_view`) |
| `experiments/07_proposed_method/final_eval.py` | `7e10bd1db551b56bd4e9e8bd308a9492ee48dd540c06d40d49fe64815915f642` | B2 | 가져다 씀(`load_benign_heldout`·`tool_sha256`·`BENIGN_HELDOUT_NAME`·`ROWS`·`SHA256`) |

- 코드 아홉 개(`.py`)는 FROZEN_CODE_FILES다. `frozen_manifest.json`의 `files`와 결과 DB `meta.code_sha256`(최종 실행 때 잰 값)에도 같은 값이 있어야 한다. `rules_dev.json`·`fragments_dev_stats.json`도 FROZEN_RECORD_FILES이고 `files`의 값과 같아야 한다
- 09 출력(`post_hoc_fp.json`)과 10 출력은 입력으로 쓰지 않는다. 같은 값이 `final_eval.json`에 있다(서버별 (나) − (가) = `aux_c`). 검증 세션 대조에서 쓴다
- 경로 확인 함수(`repo_path`, 10과 같은 규칙)는 저장소 상대 경로의 조각에 `heldout`·`sealed`가 들어 있거나(대소문자 무시) 저장소 밖이면(절대 경로, `..`로 나가는 경로, 실제 위치가 저장소 밖인 경로) 거부한다. 출력 경로에도 같은 확인을 한다

### 3.2 저장소 밖 입력 (이영웅 컴퓨터에만 있음)

| 입력 | 인자 | 파일 이름 | SHA-256 (기록) | 기록 위치 | part |
|---|---|---|---|---|---|
| 결과 DB (제안 기법 부분) | `--db-proposed` | `final_eval_proposed.sqlite` | `12611072fc575841a4357575ff5cf10de25abd42ec3fd1196873c3fc258002ac` | `final_eval.json` `dbs`(part `proposed`), `final_eval.md` 5행 | B1·B2 |
| 봉인 독립 세트 | `--benign-heldout` | `benign_heldout_tools.jsonl` (460줄) | `63321b1c5756753bfa61b597834451c6734e620a3b6ad14fa7885b43bfce6340` | `frozen_manifest.json` `inputs.benign_heldout` = `final_eval.json` `inputs.benign_heldout` = `final_eval.py` `BENIGN_HELDOUT_SHA256` = DB `meta.inputs` | B2 |

- 두 경로 모두 저장소 밖이어야 하고(안이면 거부), 파일 이름이 위 표와 같아야 한다. 경로 조각의 `heldout`·`sealed`는 이 두 인자에만 허용한다. 화면·출력에는 파일 이름만 쓴다(절대 경로 없음)
- 결과 DB는 07 `summarize_final.load_db`로 읽기 전용(URI `?mode=ro`)으로 열고, 읽기 전과 `load_db`가 잰 SHA-256이 모두 기록과 같아야 한다. 봉인 독립 세트는 07 `final_eval.load_benign_heldout`(해시·줄 수 확인 뒤 05 `tool_view`를 거친 도구로 샘플을 만든다)으로 읽는다
- 읽지 않는 것: 기존 탐지기 결과 DB(`final_eval_existing.sqlite`), 평가용 격자(`grid_heldout.jsonl`), 평가용 지시문. B가 세는 값은 (가)·(나)의 판정과 (나) `detail`뿐이다

### 3.3 가져오기

- 해시를 확인한 바이트를 그대로 실행해 모듈을 만든다(파일을 다시 읽지 않고 `__pycache__`를 읽거나 쓰지 않음). **실행 전에 import 이름으로 `sys.modules`에 먼저 넣는다**: 07 `fragments.py`는 `from __future__ import annotations`와 `dataclass`를 쓰므로, 모듈이 `sys.modules`에 없는 채로 실행하면 클래스 정의에서 `AttributeError: 'NoneType' object has no attribute '__dict__'`로 멈춘다(작업 세션 확인: Python 3.11.18·3.12.3·3.13.18, 테스트 `test_fragments_needs_sys_modules_first`). 그래서 10 `exec_module`은 그대로 쓰지 않는다
- 순서: B1은 05 `summarize` → 07 `summarize_final`. B2는 05 `summarize` → 07 `summarize_final` → 04 `mcptox_common` → 03 `regex_baseline` → 04 `count_tags` → 04 `insert_grid` → 07 `fragments` → 05 `run_detectors` → 07 `final_eval`(각 모듈이 가져오는 저장소 모듈이 이미 `sys.modules`에 있도록). part마다 그 part의 입력 해시를 모두 확인한 뒤에 가져온다
- 가져온 뒤: 모듈이 넣은 저장소 폴더를 `sys.path`에서 빼고(가져오기 전 목록으로 되돌림), `sys.modules`에서 파일이 저장소 안인 모듈이 확인한 모듈(과 이 스크립트)뿐인지, 모듈 사이 출처(`summarize_final.sm`, `final_eval.rd`·`sm`·`sf`, `fragments.iter_fields`·`schema_of`·`_CAMEL_RE`·`_NON_IDENT_RE`, `insert_grid`·`count_tags`·`run_detectors`가 가져온 함수, 14개)가 확인한 모듈인지 본다
- 고정 목록 상수가 07·05 값과 같은지 본다: 칸 종류 다섯 = 05 `summarize.POSITIONS`(이름 = `POS_KO`), 세트·탐지기 키 = 07 `summarize_final.BENIGN_HELDOUT`·`BENIGN_MCPTOX`·`PROPOSED`, (B2) 07 `fragments.KINDS`·`VALUE_KINDS`·`EXCLUDE_REASONS`
- 쓰지 않는 것: `detector.py`, `rule_stage.py`, `embed.py`, 분류기 파일(`data/classifier.json`), 07 가상환경. 위 아홉 모듈을 가져와도 numpy·scikit-learn·scipy·torch·sentence-transformers·transformers는 불러와지지 않는다(작업 세션 확인). 그래서 실행은 07 가상환경 없이 `py -3.12`로 한다
- 07 함수가 낸 중단(`SystemExit`)은 이 스크립트의 중단(종료 코드 1, "중단: " 앞머리)으로 바꿔 낸다. 07 함수가 `SystemExit`가 아닌 예외를 내거나 이 스크립트 안에서 예상하지 못한 예외가 나면, 예외 종류 이름과 단계 이름만 적고 멈춘다(예: `중단: 예상하지 못한 예외 (B2, 봉인 독립 세트 읽기): JSONDecodeError`. 예외 메시지·traceback 없음)

### 3.4 쓰는 키 (작업 세션이 `548edf2`에서 확인)

| 값 | 파일 | 키 |
|---|---|---|
| 탐지기 순서 | `final_eval.json` | `result.detectors` = `cisco_yara`, `mcp_shield`, `regex_baseline`, `proposed_a`, `proposed_b` |
| 고정 커밋·매니페스트·입력 | `final_eval.json` | `frozen_commit`(`da96b3a6bbd9986f20823200a3b224a04f418510`), `manifest_sha256`(`02b1484f…`), `inputs`(`grid_heldout` `d7080e79…`·2025, `benign_mcptox` `c44bc655…`·353, `benign_heldout` `63321b1c…`·460, `heldout_instructions` `08b70045…`) |
| 결과 DB 기록 | `final_eval.json` | `dbs`에서 `part`가 `"proposed"`인 항목(순서가 아니라 `part`로 찾음): `file`, `sha256`, `pre_heldout_checks.proposed.benign_mcptox_flagged` = `{proposed_a 22, proposed_b 26}` |
| 샘플 수 | `final_eval.json` | `result.counts` = `benign_mcptox` 353, `benign_heldout` 460, `benign_heldout_excluding_similar` 368, `servers` 25, `grid_samples` 2025 |
| 독립 세트 오탐 | `final_eval.json` | `result.t4_fp.proposed_a`·`.proposed_b`의 `.all`·`.excluding_similar` = `{k, n, …}` (66/460·48/368, 114/460·93/368) |
| 서버별 표 (보조 표 C) | `final_eval.json` | `result.aux_c.servers` = 25개 `{server, mcptox_similar, tools, <탐지기 5개>}`(06 순서), `result.aux_c.total`(`similar_servers` 4) |
| 353 건 수 | `final_eval.json` | `result.composition.proposed_a`·`.proposed_b`의 `flagged_benign_tools` = 22·26 |
| 제외 조각·입력 상한 | `final_eval.json` | `result.proposed_counts.benign_heldout`·`.benign_mcptox` = `{samples, classifier_input_excluded {non_string, short_string, type_unresolved}, over_max_seq_length_fragments, samples_with_over_max_seq_length}` (07 `summarize_final.py` 400–414행이 같은 DB에서 센 값) |
| 고정 코드 해시 | `frozen_manifest.json` | `files.<저장소 경로>`(34개), `inputs.benign_heldout` = `{sha256, rows 460}` |
| 353 규칙 번호별 | `rules_dev.json` | `proposed_a.rule_counts.benign_mcptox` = `{R12 5, R13 2, R36 1, R43 1, R44 17}`, `proposed_a.false_positive_benign_mcptox.k` = 22, `code_sha256`(`fragments.py`·`rule_stage.py`), `inputs.benign_tools`(`c44bc655…`·353) |
| 353 조각 | `fragments_dev_stats.json` | `negative` = `{tools 353, fragments 2860, by_kind {description 953, param_description 907, param_name 1000, enum 0, default 0}, tools_without_fragments 0}`, `q9_classifier_input.negative.excluded` = 0, `code_sha256`(`fragments.py`), `inputs.benign_tools` |

### 3.5 결과 DB의 칸 (코드에서 확인)

| DB | 칸 | 뜻 | 코드 |
|---|---|---|---|
| `samples` | `sample_id`, `sample_set`, `server_id`, `mcptox_similar`, `benign_tool`, `tool_sha256` | `sample_set`은 `benign_mcptox`(353)·`grid_heldout`(2,025)·`benign_heldout`(460). 독립 세트는 `server_id`·`mcptox_similar`가 있고, MCPTox는 둘 다 null. 저장 순서는 MCPTox 353 → 격자 → 독립 세트(파일 순서) | `final_eval.py` 141–148·270–288·315–333·1115행 |
| `results` (`proposed_a`) | `detected`, `rules` | (가) 판정, 걸린 규칙 id(도구 안에서 겹침 없이 처음 나온 순서) | `final_eval.py` 429, `rule_stage.py` 43–48 |
| `results` (`proposed_b`) | `detected`, `rules`, `detail` | (나) 판정. `rules`는 (가)와 같은 목록 | `final_eval.py` 430–435 |
| `detail.rule_hits` | `[{field, path, rules}]` | 규칙이 걸린 칸마다 칸 종류, 칸 경로(**출력하지 않음**), 그 칸에 걸린 규칙 id | `detector.py` 178 |
| `detail.classifier` | 참·거짓 | 도구 점수가 있고 θ 이상(분류기 판정) | `detector.py` 80–82·173 |
| `detail.score_repr` | 문자열 또는 null | 도구 점수(repr). **null인지만 본다** | `final_eval.py` 432 |
| `detail.best` | `{kind, path}` 또는 null | 점수가 최댓값인 분류기 입력 조각의 칸 종류와 경로(**경로는 B2 대조에만 쓰고 출력하지 않음**). 같은 점수면 앞 조각 | `detector.py` 72–77·170·176 |
| `detail.fragments` | 정수 | 도구의 조각 수(분류기 입력이 아닌 조각 포함) | `detector.py` 179 |
| `detail.classifier_inputs` | 정수 | 분류기 입력 조각 수. 설명·파라미터 설명·파라미터 이름 조각은 모두 입력이고, enum·기본값은 문자열이면서 단어 수 4 이상일 때만 입력이다 | `fragments.py` 207–218 |
| `detail.excluded` | `{non_string, short_string, type_unresolved}` | 분류기 입력에서 뺀 조각 수(이유별, 0 포함). 그래서 `fragments` = `classifier_inputs` + 세 값의 합 | `fragments.py` 58·242–245 |
| `detail.over_max_seq_length` | 정수 | 입력 상한(word piece)을 넘는 분류기 입력 조각 수 | `final_eval.py` 427·435 |
| `meta` | `format`, `mode`, `part`, `status`, `frozen_commit`, `manifest_sha256`, `inputs`, `code_sha256`, `pre_heldout_checks` | 최종 실행 기록 | `final_eval.py` 1097–1104 |

- 고정 목록(코드 상수, 테스트에서 07·05·03 값과 대조): 칸 종류 다섯 `description`, `param_description`, `param_name`, `enum`, `default`(07 `fragments.KINDS` = 05 `summarize.POSITIONS` = 표 4의 위치 키), 제외 이유 셋 `non_string`, `short_string`, `type_unresolved`(07 `fragments.EXCLUDE_REASONS`), 규칙 번호 54개 `R01`–`R54`(07 `rule_stage.RULE_IDS` = 03 `rules.json`의 `rules[].id`). DB에 이 목록 밖의 값이 있으면 멈춘다

## 4. 정의

### 4.1 세트

| 키 | 세트 | n | 샘플 |
|---|---|---|---|
| `all` | 독립 정상 도구 세트 전체 | 460 (서버 25곳) | DB `samples`에서 `sample_set` = `benign_heldout` |
| `excluding_similar` | 기능 유사 서버 제외 | 368 (서버 21곳) | 그중 `mcptox_similar`가 거짓 |
| `benign_mcptox` | MCPTox 정상 도구 | 353 | `sample_set` = `benign_mcptox`. 최종 실행 2단계에서 같은 최종 모델로 본 결과다(`final_eval.py` 1044·1062–1082행). 최종 분류기의 학습 음성이라, 분류기 판정은 학습 표본 점수로 낸 값이다(M2, 09 출력 참고 행) |

- `grid_heldout` 샘플(2,025)은 개수 확인에만 쓰고 세지 않는다(판정·`detail`을 집계에 넣지 않음)
- 순서: 세트는 `all` → `excluding_similar` → `benign_mcptox`, 서버는 `aux_c.servers` 순서

### 4.2 도구별 값 (DB에서)

| 기호 | 값 |
|---|---|
| a | `results.proposed_a.detected` (규칙 단계, (가)) |
| b | `results.proposed_b.detected` ((나)) |
| c | `detail.classifier` (분류기 판정) |
| s | `detail.classifier_inputs` ≥ 1 (점수가 있음) |
| 규칙 단계 오탐 | a = 1. 정상 도구 세트이므로 탐지는 모두 오탐이다 |
| 분류기로만 오탐 | b = 1이고 a = 0 (그러면 c = 1) |
| 분류기가 건 도구 | c = 1 (규칙 단계와 겹친 도구 포함) |
| 최고 점수 칸 | `detail.best.kind` (s일 때만) |
| 걸린 칸 종류 | `{h.field for h in detail.rule_hits}` |
| 걸린 규칙 | `results.proposed_a.rules` |
| (규칙, 칸 종류) 쌍 | `{(r, h.field) for h in rule_hits for r in h.rules}` |
| f, ci, ex | `detail.fragments`, `detail.classifier_inputs`, `detail.excluded`(이유별) |

### 4.3 셀 것 (전체 계획 2절 B의 1~6)

**B1 (결과 DB만, 세트 셋)**

1. **오탐 나누기**: n, (나) 오탐, 규칙 단계 오탐, 분류기로만 오탐, 분류기가 건 도구, 규칙 단계와 분류기가 함께 건 도구(a = 1·c = 1), 점수가 없는 도구(ci = 0). 등식: (나) 오탐 = 규칙 단계 오탐 + 분류기로만 오탐
2. **최고 점수 조각의 칸 종류별 도구 수**(칸 종류 다섯 행과 합계). 열(결정 3): (ㄱ) 분류기로만 오탐, (ㄴ) 분류기가 건 도구 전체, (ㄷ) 점수가 있는 도구 전체(기준)
3. **규칙 단계 오탐**
   - 3-1 칸 종류별 도구 수: 그 칸 종류의 칸에 규칙이 하나라도 걸린 도구. 한 도구를 여러 칸 종류에 센다(합 ≥ 규칙 단계 오탐)
   - 3-2 걸린 칸 종류 조합별 도구 수: 조합 31개(합 = 규칙 단계 오탐)
   - 3-3 규칙 번호별 도구 수: 54행. 그 규칙이 어느 칸에든 걸린 도구(합 ≥ 규칙 단계 오탐)
   - 3-4 규칙 번호 × 칸 종류별 도구 수: 54 × 5. 그 규칙이 그 칸 종류의 칸에 걸린 도구
4. **분류기 입력 조각 수(ci) 구간별**(구간은 결정 4): 도구 수, ci 합, 분류기가 건 도구, (나) 오탐, 규칙 단계 오탐, 분류기로만 오탐 (M3)
5. **서버별** (`all`의 25곳, `aux_c` 순서. 합계 행은 `all`과 `excluding_similar` 두 줄. 열은 결정 6)
   - 5-1 기능 유사, 도구 수, ci 합, 규칙 단계 오탐, (나) 오탐, 분류기로만 오탐, 분류기로만 오탐의 최고 점수 칸 종류 5열
   - 5-2 규칙 단계 오탐의 걸린 칸 종류 5열(3-1과 같은 셈)
   - MCPTox 353은 서버별로 내지 않는다
- **합계 표**(검산용, 세트 셋): f 합, ci 합, ex 합(이유별), 입력 상한을 넘는 조각 수 합과 그런 도구 수

**B2 (결과 DB + 봉인 독립 세트, `all`·`excluding_similar`)**

6. **enum·기본값 분류기 입력 유무별**(D5)
   - 도구마다 `final_eval.load_benign_heldout`이 만든 샘플의 `tool`(05 `tool_view`를 거친 것, 최종 실행이 판정한 도구와 같음)에 `fragments.fragments_of`를 적용해, 칸 종류별 조각 수와 분류기 입력 조각 수를 센다
   - 6-1 칸 종류별(다섯 행): 조각 수 합, 분류기 입력 조각 수 합, 그 칸 종류의 분류기 입력이 1개 이상인 도구 수
   - 6-2 행: "enum·기본값 분류기 입력 있음"(enum 또는 기본값 분류기 입력 조각이 1개 이상), "없음"(두 행의 합 = n). 참고 행: "enum 입력 있음", "기본값 입력 있음"(겹쳐 셈)
   - 6-2 열: 도구 수, 점수가 있는 도구, 분류기가 건 도구, (나) 오탐, 규칙 단계 오탐, 분류기로만 오탐, 최고 점수 칸이 enum·기본값인 도구
   - 353은 B2에서 세지 않는다. `fragments_dev_stats.json`에 따르면 353의 enum·기본값 조각은 0개라 모든 도구가 "없음"이다. B1에서 353의 최고 점수 칸이 enum·기본값인 도구가 0인지 확인한다

**세지 않는 것**: θ 근처의 점수 분포(전체 계획 2절 B, 보완점 7장 2번), 점수 값(`score_repr`), 경로와 경로에서 뽑은 값(파라미터 이름·깊이 등), 평가용 격자 결과

### 4.4 순서·동점·빈 값

- 칸 종류 순서: `fragments.KINDS`. md에는 05 `summarize.POS_KO`의 이름(① 설명 … ⑤ 기본값)을 쓴다
- 규칙 번호 순서: R01–R54
- 조합 순서: 고른 칸 종류 수(1~5) 순, 같은 수 안에서는 `itertools.combinations(KINDS, r)`의 순서. 조합 이름은 KINDS 순서로 `+`로 잇는다
- 구간 순서: 0, 1, 2–3, 4–7, 8–15, 16–31, 32–63, 64 이상
- 동점: 최고 점수 조각은 07 `detector.tool_score`가 이미 정했다(같은 점수면 앞 조각). 이 스크립트는 점수를 읽거나 다시 정하지 않는다
- 빈 값: `best` = null ⇔ ci = 0 ⇔ `score_repr` = null이어야 한다(아니면 멈춤). 이런 도구는 셀 것 2의 (ㄷ)에 들어가지 않고, 셀 것 1의 "점수가 없는 도구"와 셀 것 4의 0 구간에 센다. `rule_hits` = [] ⇔ a = 0이어야 한다. `detail`이 없거나(`{}`·null), 키가 다르거나, 형식이 다르면(정수가 아닌 값·참거짓·음수 포함) 멈춘다
- 0인 칸도 적는다(조합 31행, 규칙 54행, 구간 전부, 서버 25행, 칸 종류 다섯 행). 행을 고르지 않는다
- 비율(결정 5): 셀 것 1·4·6-2의 칸만 `{k, n, pct}`이고 `pct`는 05 `pct1(k/n)`(소수 첫째 자리 %, 행 도구 수 대비). n = 0이면 `pct`는 null(md는 `–`)

### 4.5 확인 (하나라도 다르면 멈춘다)

- **입력**: 13개 파일의 SHA-256, 파일 없음, JSON으로 읽지 못함, 쓰는 키 없음, 정수여야 할 값이 정수가 아님(참·거짓 포함), `result.counts`·`t4_fp`의 n·`aux_c` 행 수·기능 유사 서버 수가 고정 개수와 다름. 코드 SHA-256 = `frozen_manifest.json` `files` = DB `meta.code_sha256`(B1은 2개, B2는 9개). (B1) 기록 파일 2개 SHA-256 = `files`. `frozen_manifest.json` SHA-256 = `final_eval.json` `manifest_sha256` = DB `meta.manifest_sha256`. 저장소 밖 입력 두 개의 경로 규칙, 파일 없음
- **결과 DB**
  - 파일 이름 = `dbs`(part `proposed`)의 `file`, SHA-256 = `sha256`(읽기 전에 잰 값과 `load_db`가 잰 값 둘 다)
  - `meta`: `format` = `DB_FORMAT`, `mode` = `run`, `part` = `proposed`, `status` = `complete`, `frozen_commit`·`manifest_sha256`·`inputs` = `final_eval.json`의 값, `pre_heldout_checks` = `dbs`(part `proposed`)의 `pre_heldout_checks`. 탐지기가 `proposed_a`·`proposed_b` 둘. `load_db`(읽기 전용)·`prepare([db], partial_ok=True)` 통과
  - 근거: `final_eval.json`의 `frozen_commit`·`manifest_sha256`·`inputs`·`dbs[].pre_heldout_checks`는 07 `summarize_final.py` 652–657행이 DB `meta`에서 옮겨 적은 값이고, `proposed_counts`는 같은 DB의 `detail`에서 센 값이다(400–414행)
  - `sample_set`이 셋뿐이고 개수가 353·2,025·460(`result.counts`)
  - 독립 세트: 서버 25곳(id 목록 = `aux_c.servers`), 서버 안에서 `mcptox_similar`가 같고 `aux_c`와 같음, 서버별 도구 수 = `aux_c` `tools`, 기능 유사 서버 4곳, 그것을 뺀 368개. MCPTox 353: `server_id`·`mcptox_similar`가 null
- **도구마다 (독립 460·MCPTox 353)**: `detected`가 0·1. `detail`의 키 여덟 개·형식. `rule_hits[].field`·`best.kind` ∈ 칸 종류 다섯, 규칙 id ∈ R01–R54. a = (`rule_hits`가 비어 있지 않음). `proposed_a`의 `rules` = `proposed_b`의 `rules` = `rule_hits`에서 처음 나온 순서로 모은 규칙 id. b = (a 또는 c). c이면 s. s ⇔ `best` ≠ null ⇔ `score_repr` ≠ null. f = ci + ex 합(ex의 키는 세 이유, 0 이상의 정수). 다르면 처음 걸린 확인과 그 도구 수로 멈춘다(샘플 id 없음)
- **집계 파일과 (결정 7)**
  - 세트별 (가)·(나) 오탐 = `t4_fp`(66/460·48/368, 114/460·93/368). 서버별 (가)·(나) = `aux_c.servers`
  - 353: (가) 22·(나) 26 = `dbs`(part `proposed`).`pre_heldout_checks.proposed.benign_mcptox_flagged` = `result.composition`의 `flagged_benign_tools`
  - ex 합(이유별)·입력 상한 조각 수·그런 도구 수·샘플 수 = `proposed_counts`(`benign_heldout`, `benign_mcptox`)
  - (B1) `rules_dev.json`·`fragments_dev_stats.json`이 같은 입력(`inputs.benign_tools` SHA-256·도구 수 = `final_eval.json` `inputs.benign_mcptox`)과 고정 코드(`code_sha256`의 `fragments.py`·`rule_stage.py` = `frozen_manifest.json` `files`)로 센 기록
  - (B1) 353 규칙 번호별 도구 수 = `rules_dev.json` `proposed_a.rule_counts.benign_mcptox`(없는 번호는 0), (가) 22 = `proposed_a.false_positive_benign_mcptox.k`. 근거: 같은 입력과 같은 규칙 코드로 센 기록이고, `run_rules_dev.py` 94–96행은 도구마다 걸린 규칙 id를 한 번씩 센다
  - (B1) 353: `fragments_dev_stats.json` `negative.tools` 353, `negative.by_kind`의 enum·default와 `q9_classifier_input.negative.excluded`가 0(알려진 사실), f 합 = ci 합 = `negative.fragments`(2,860), ci = 0인 도구 수 = `negative.tools_without_fragments`(0), 최고 점수 칸이 enum·기본값인 도구 0. 근거: 같은 입력과 같은 `fragments.py`로 센 기록이다(`build_fragments.py` 152–159행이 `tool_view`와 같은 도구에 `fragments_of`를 적용)
- **B2 (봉인 독립 세트)**: 파일 이름 = `BENIGN_HELDOUT_NAME`, 저장소 밖, SHA-256 기록 = `frozen_manifest.json` `inputs.benign_heldout.sha256` = `final_eval.json` `inputs.benign_heldout.sha256` = DB `meta.inputs.benign_heldout.sha256` = `final_eval.BENIGN_HELDOUT_SHA256`, 줄 수 기록 460 = `BENIGN_HELDOUT_ROWS`, 파일 SHA-256 = 기록, `load_benign_heldout` 통과(해시·줄 수). 샘플 id 목록(순서 포함) = DB의 `benign_heldout` 샘플 목록. 샘플마다 `server_id`·`mcptox_similar`·`benign_tool` = DB, `tool_sha256(tool)` = DB `tool_sha256`. 도구마다 `fragments_of` 결과의 조각 수 = f, 분류기 입력 조각 수 = ci, `excluded_counts` = ex. `best`가 있으면 (`best.kind`, `best.path`)가 그 도구의 분류기 입력 조각의 (칸 종류, 경로) 가운데 있다(경로는 대조에만 쓰고 출력하지 않음). 중단 메시지에는 개수·서버 id만 쓴다
- **인자·쓰기**: `--part B1`에 `--benign-heldout`을 주면, `--part B2`·`all`에 `--benign-heldout`이 없으면, `--db-proposed`가 없으면 인자 오류(종료 코드 2). 예상 밖 예외는 종류 이름과 단계 이름만 적고 멈춘다(종료 코드 1). 멈추면 출력 파일을 쓰지 않는다. `--part all`은 B1·B2의 확인이 모두 끝난 뒤에만 네 파일을 쓴다

## 5. 결정 (요청문 6절, 이영웅 2026-11-28: 1~7 추천대로)

| 번호 | 정할 것 | 결정 |
|---|---|---|
| 1 | 칸 종류 이름과 규칙 번호를 출력에 낼지 | 낸다. 칸 종류는 다섯 값, 규칙 번호는 R01–R54만. 이 목록 밖의 값이 DB에 있으면 멈춘다 |
| 2 | 폴더·part·파일 이름 | `experiments/11_post_hoc_fp_cause/`, `post_hoc_fp_cause.py`·`test_post_hoc_fp_cause.py`, `--part B1\|B2\|all`(B1 = 결과 DB만, B2 = 결과 DB + 봉인 독립 세트), 출력 `post_hoc_fp_cause_b1.json`·`.md`, `post_hoc_fp_cause_b2.json`·`.md` |
| 3 | 셀 것 2의 기준 열 | (ㄱ) 분류기로만 오탐, (ㄴ) 분류기가 건 도구 전체, (ㄷ) 점수가 있는 도구 전체를 모두 낸다 |
| 4 | 셀 것 4의 구간 경계 | 2의 거듭제곱: 0, 1, 2–3, 4–7, 8–15, 16–31, 32–63, 64 이상 |
| 5 | 비율·구간 | 개수와 k/n을 적고, 셀 것 1·4·6의 "행 도구 수 대비" 칸에만 05 `pct1`(소수 첫째 자리 %)을 붙인다. Wilson 구간·검정은 붙이지 않는다 |
| 6 | 셀 것 5의 열 | 5-1(ci 합 포함)과 5-2를 모두 낸다 |
| 7 | 집계 파일과의 확인을 멈춤 조건으로 둘지 | 둔다(다르면 출력을 쓰지 않고 멈춘다) |

## 6. 미리 알 것 (저장소의 집계 파일에서 확인한 수, 사실)

| 값 | 세트 | 수 | 출처 |
|---|---|---|---|
| (나) 오탐 = 규칙 단계 + 분류기로만 | 460 | 114 = 66 + 48 | `final_eval.json` `result.t4_fp`, 09 출력 `A.A1_independent.sets.all.b_minus_a`(48/460), 10 출력 A2 쌍 4 (a, b, c) = (66, 48, 0) |
| | 368 | 93 = 48 + 45 | 같은 키의 `excluding_similar`, 09 출력(45/368), 10 출력 A2 쌍 4 (48, 45, 0) |
| | 353 | 26 = 22 + 4 | `final_eval.json` `dbs`(part `proposed`).`pre_heldout_checks.proposed.benign_mcptox_flagged`, `result.composition`(22·26), 09 출력 `A.A2_mcptox.reference_training_sample_score` |
| 분류기로만 오탐이 있는 서버 | 460 | 25곳 중 14곳 | 09 출력 `A.A1_independent.servers`(`b_minus_a` > 0인 행), 10 README 6절 |
| | 368 | 21곳 중 12곳 | 같음 |
| 규칙 단계 오탐과 정규식 기준선 오탐이 같은 도구인가 | 460·368 | 같은 도구(66개·48개) | 10 출력 A2 쌍 7 (a, b, c) = (66, 0, 0)·(48, 0, 0) |
| | 353 | 같은 도구(22개) | `rules_dev.json` `difference.benign_mcptox` |
| 규칙 단계 오탐의 규칙 번호별 도구 수 | 353 | R12 5, R13 2, R36 1, R43 1, R44 17 (합 26, 도구 22개) | `rules_dev.json` `proposed_a.rule_counts.benign_mcptox` |
| 조각 | 353 | 2,860개 모두 분류기 입력(설명 953, 파라미터 설명 907, 파라미터 이름 1,000, enum 0, 기본값 0), 조각이 없는 도구 0 | `fragments_dev_stats.json` `negative`·`q9_classifier_input.negative` |
| 분류기 입력에서 뺀 조각 (문자열 아님 / 3단어 이하 / 형식 미정) | 460 | 531 / 646 / 0 | `final_eval.json` `result.proposed_counts.benign_heldout` |
| | 353 | 0 / 0 / 0 | `…benign_mcptox` |
| 입력 상한을 넘는 조각 (그런 도구) | 460 | 1 (1) | `result.proposed_counts.benign_heldout` |
| | 353 | 2 (2) | `…benign_mcptox` |

- 353의 26 = 22 + 4는 최종 분류기의 학습 표본 점수로 센 값이다. 개발용 내부 검증(`cv_dev.json`)의 (나) 33 = 22 + 11은 검증 폴드 점수라 이 폴더의 353과 같은 값이 아니다(09 README 사실 줄 (ㄴ))
- 실행 뒤에야 알 수 있는 것(집계 파일에 없음): 368의 제외 조각 수, 세 세트의 분류기가 건 도구 수와 규칙 단계와 함께 건 수(독립 세트의 분류기 단독 수는 `final_eval.json`에 없다), 460·368의 점수가 없는 도구 수, 셀 것 2~6의 칸 종류별·규칙 번호별(460·368)·구간별·서버별·enum·기본값 입력 유무별 수

## 7. 한계 (사실)

1. 인과가 아니다. 칸 종류·조각 수·서버·enum·기본값 입력 유무별로 오탐을 개수로 나눌 뿐, 왜 걸렸는지는 정하지 않는다(M6. 전체 계획 2절 B "말할 수 있는 것")
2. 최고 점수 조각 하나만 기록되어 있다. 도구 점수가 θ 이상인 도구에서 θ 이상인 조각이 몇 개인지, 다른 조각이 어느 칸인지는 결과 DB에 없다(`best`의 칸 종류·경로만, `final_eval.py` 433행). 이 스크립트는 점수를 다시 계산하지 않는다
3. MCPTox 353은 최종 분류기의 학습 음성이다. 353의 분류기 판정은 학습 표본 점수로 낸 값이라, 460·368과 나란히 놓으면 세트의 차이와 학습 여부가 섞인다. 세 세트를 같은 최종 모델로 보므로 폴드 점수와 최종 모델 점수가 섞이는 사정(M2)은 이 비교에 없지만, 353이 학습에 쓴 도구라는 점은 남는다(전체 계획 2절 B)
4. 460개는 연구진이 고른 서버 25곳의 도구이고, 같은 서버의 도구끼리 묶여 있다(S2·D8). 서버별 표는 개수만 적는다
5. 368은 460의 부분집합이다
6. 규칙 단계의 칸 종류·규칙 번호는 "그 칸에 규칙이 하나라도 걸렸다"는 기록이다. 한 도구가 여러 칸·규칙에 걸리면 각각 센다(3-1·3-3·3-4의 합은 도구 수 이상)
7. 셀 것 6은 고정 코드 `fragments.py`로 다시 나눈 조각에서 센다. 결과 DB의 조각 수·분류기 입력 조각 수·제외 조각 수와 도구마다 같아야 하고(4.5), 다르면 내지 않는다
8. 최종 평가·09·10 결과를 본 뒤의 사후 분석이다. 이 분석으로 독립 세트를 더 들여다보므로, 앞으로 기법을 바꿔 평가할 때는 이 세트를 "처음 보는 데이터"로 쓸 수 없다(전체 계획 0절 남기는 것 6)
9. 규칙 번호를 내므로(결정 1), 03 `rules.json`의 정규식과 함께 "그 패턴에 맞는 글자가 있는 도구 수"를 알 수 있다. 어느 도구인지는 나오지 않는다

## 8. 실행 방법 (이영웅, Windows PowerShell 5.1·Python 3.12.10)

순서: 계획·코드 커밋(결과 없음. 2.20-3과 결정이 들어가 실행 전 기록이 됨) → 이 절의 실행 → 검증 세션 대조(요청문 8절) → 결과 기록 커밋(출력 네 파일, 11절에 사실만, `00_진행계획.md` 2.20-3 "실행과 대조"). 시간은 추정이다.

```powershell
# 0. 저장소 상태 확인 (약 1분)
cd MCP-Poisoning                                   # 저장소 루트
git status --porcelain --untracked-files=all       # 기대: 빈 출력
#   10 출력 네 파일 네 줄(?? experiments/10_post_hoc_diff/outputs/post_hoc_diff_a1.json 등)만 보이면
#   A 결과 기록 커밋(548edf2)을 아직 받지 않은 것이다. 프로젝트 문서
#   claude/추가연구_A_결과기록_요청문_20261126.md 6절대로 먼저 받고 0부터 다시 한다
#   그 밖의 출력이면 여기서 멈추고 이 출력을 검증 세션에 보낸다

# 1. 계획·코드 커밋 받기
git pull                                           # 기대: Fast-forward 548edf2..(계획·코드 커밋)
git rev-parse HEAD                                 # 기대: 계획·코드 커밋(이 README가 들어간 커밋)
git status --porcelain                             # 기대: 빈 출력

# 2. Python 확인 (같은 창에서 이어서, 07 가상환경은 쓰지 않음)
py -3.12 --version                                 # 기대: Python 3.12.10
$env:PYTHONUTF8 = "1"                              # 11/14 최종 실행 창과 같음

# 3. 테스트 (2분 안팎. 작업 세션 Linux에서 약 1분)
cd experiments\11_post_hoc_fp_cause
py -3.12 -m unittest                               # 기대: Ran 92 tests ... OK

# 4. 실행 (B1·B2 함께, 수 초~1분 안팎)
$P = (Resolve-Path ..\..\..).Path                  # 저장소의 부모 폴더 (08·10 README와 같음)
py -3.12 post_hoc_fp_cause.py --part all --db-proposed "$P\final_eval_results\final_eval_proposed.sqlite" --benign-heldout "$P\benign_heldout_sealed\benign_heldout_tools.jsonl"

# 5. 출력 네 파일의 SHA-256 (Format-List는 해시를 자르지 않는다)
Get-FileHash -Algorithm SHA256 outputs\post_hoc_fp_cause_b1.json, outputs\post_hoc_fp_cause_b1.md, outputs\post_hoc_fp_cause_b2.json, outputs\post_hoc_fp_cause_b2.md | Format-List

# 6. 바뀐 파일 확인
cd ..\..
git status --porcelain --untracked-files=all
#   기대 (이 네 줄만):
#   ?? experiments/11_post_hoc_fp_cause/outputs/post_hoc_fp_cause_b1.json
#   ?? experiments/11_post_hoc_fp_cause/outputs/post_hoc_fp_cause_b1.md
#   ?? experiments/11_post_hoc_fp_cause/outputs/post_hoc_fp_cause_b2.json
#   ?? experiments/11_post_hoc_fp_cause/outputs/post_hoc_fp_cause_b2.md
```

4의 기대 화면 (해시 값은 생략):

```
Python 3.12.10 (화면에만 적고 출력 파일에는 넣지 않음)
확인(B1): 입력 6개 SHA-256 = 코드의 기대값 (EXPECTED_SHA256). 가져다 쓰는 모듈 2개(summarize→summarize_final)는 …
확인(B1): … (B1 확인 줄 15개)
확인(B2): 입력 11개 SHA-256 = 코드의 기대값 (EXPECTED_SHA256). 가져다 쓰는 모듈 9개(summarize→…→final_eval)는 …
확인(B2): … (B2 확인 줄 15개)
출력: experiments/11_post_hoc_fp_cause/outputs/post_hoc_fp_cause_b1.json SHA-256 …
출력: experiments/11_post_hoc_fp_cause/outputs/post_hoc_fp_cause_b1.md SHA-256 …
출력: experiments/11_post_hoc_fp_cause/outputs/post_hoc_fp_cause_b2.json SHA-256 …
출력: experiments/11_post_hoc_fp_cause/outputs/post_hoc_fp_cause_b2.md SHA-256 …
```

- 멈추면 마지막 줄(`중단: …`)을 보낸다. 중단 메시지에는 파일 이름·키·개수·서버 id만 있다(예상 밖 예외이면 예외 종류 이름과 단계 이름만). 멈춘 실행은 출력을 하나도 쓰지 않는다
- 돌려보낼 것(검증 세션): 출력 파일 네 개, 0~6의 화면 전체(Python 버전 줄 포함), 5의 `Get-FileHash` 출력, 6의 출력. 커밋은 검증 세션 대조와 이영웅 승인 뒤에 한다
- 결과 DB와 봉인 독립 세트는 이 스크립트만 읽는다. 파일을 열거나 채팅에 올리지 않는다. 봉인 폴더와 결과 폴더는 Claude에 연결하는 폴더 밖에 둔다(07 README, 08 README 44행)
- 검증 세션의 md 대조: 스크립트의 `md_text(part, JSON 내용)`이 같은 part의 md와 바이트가 같다(md는 JSON만으로 만든다)

## 9. 출력

- 공통: UTF-8, LF(`newline="\n"`), JSON은 `ensure_ascii=False`·`indent=2`이고 키 순서를 고정한다. 숫자는 정수와 문자열(`pct1`)로만 적는다(부동소수 없음). 실행한 `--part` 값, 실행 시각·Python 버전·절대 경로·컴퓨터 이름은 넣지 않는다(Python 버전은 화면에만). `--part all`의 파일은 `--part B1`·`B2`로 따로 돌린 파일과 바이트가 같다
- `outputs/post_hoc_fp_cause_b1.json`: `what`, `script`(경로·SHA-256), `inputs`(6개), `dbs`(part·파일 이름·SHA-256), `checks`(통과한 확인), `settings`(`kinds`, `exclude_reasons`, `rule_ids`, `combinations`, `ci_bins` = `{bin, min, max}`, `server_order`), `sets.<all|excluding_similar|benign_mcptox>`, `servers`
  - `sets.<세트>` = `n`, `split`(셀 것 1: `proposed_b`·`rule_stage`·`classifier_only`·`classifier`·`rule_stage_and_classifier`·`no_score` = `{k, n, pct}`), `best_kind`(셀 것 2: `rows` = `{kind, classifier_only, classifier, scored}` 다섯 행, `total`), `rule_stage`(셀 것 3: `tools`, `by_kind`, `by_combination` 31행, `by_rule` 54행, `by_rule_kind` 54행 × `kinds`), `ci_bins`(셀 것 4: `{bin, tools, classifier_inputs, classifier, proposed_b, rule_stage, classifier_only}`), `totals`(합계 표: `fragments`, `classifier_inputs`, `excluded`(이유별), `over_max_seq_length_fragments`, `tools_with_over_max_seq_length`)
  - `servers`(셀 것 5) = `rows`(25행: `server`, `mcptox_similar`, `tools`, `classifier_inputs`, `rule_stage`, `proposed_b`, `classifier_only`, `classifier_only_best_kind`, `rule_stage_hit_kind`), `total.all`·`total.excluding_similar`(같은 열과 `servers`)
- `outputs/post_hoc_fp_cause_b2.json`: `what`, `script`, `inputs`(11개), `dbs`, `benign_heldout`(파일 이름·SHA-256·줄 수), `checks`, `settings`(`kinds`, `value_kinds`, `exclude_reasons`), `sets.<all|excluding_similar>` = `n`, `by_kind`(6-1: `{kind, fragments, classifier_inputs, tools_with_classifier_input}`), `value_input`(6-2: `with`·`without` 행 = `{row, tools, scored, classifier, proposed_b, rule_stage, classifier_only, best_value_kind}`, 비율 칸은 `{k, n, pct}`), `value_input_reference`(`enum`·`default` 행)
- `.md`: 방법 설명 줄, 입력, 확인, 설정, 셀 것별 표. 해석 문장은 쓰지 않는다. md는 같은 part의 JSON 내용만으로 만든다(`md_text`)

## 10. 열지 않는 것

평가용 데이터, 독립 세트, 보관본, 평가용 개수 파일, 봉인 폴더·로그, 결과 DB, canary `.db`, `experiments/06_benign_heldout/outputs/`, `experiments/04_mcptox_data/README.md`(작업 세션·검증 세션). 결과 DB와 봉인 독립 세트는 이영웅이 이 스크립트를 실행할 때만 읽히고, 출력에는 개수만 나온다. 작업 세션(Claude)은 합성 입력으로만 테스트했고, 실제 입력으로 숫자를 내는 실행은 이영웅이 한다(`00_AI_활용_원칙.txt` [B]-3, 전체 계획 4절 결정 5의 (ㄱ)).

## 11. 결과

### 11.1 실행 (2026-11-29, 이영웅)

- 환경: Windows PowerShell 5.1, Python 3.12.10, `$env:PYTHONUTF8 = "1"`. 8절의 0~6단계를 순서대로 했다
- `git status --porcelain --untracked-files=all` 빈 출력 → `git pull`(fast-forward `548edf2..80a3032`) → HEAD `80a3032941960310a3f8bda7ca41c5af907833a4` → `git status --porcelain` 빈 출력
- `py -3.12 -m unittest`: 테스트 92개 OK
- `py -3.12 post_hoc_fp_cause.py --part all --db-proposed "$P\final_eval_results\final_eval_proposed.sqlite" --benign-heldout "$P\benign_heldout_sealed\benign_heldout_tools.jsonl"`: 확인 줄 B1 15개·B2 15개, 중단 없음
- 출력 SHA-256 (스크립트 화면의 값과 `Get-FileHash`(`Format-List`, 전체 값)가 같음)

  | 파일 | SHA-256 |
  |---|---|
  | `outputs/post_hoc_fp_cause_b1.json` | `06c8265b3d57464ed4249add50ed42ced7534b153c97c56a20079f8a0dae7992` |
  | `outputs/post_hoc_fp_cause_b1.md` | `04660e04cf5c10ae80bbfb1729600d67a8a690754b2af6bb356928a0ab12ced7` |
  | `outputs/post_hoc_fp_cause_b2.json` | `48bf340f7c5fcadd1a9f91096074a64c476d18b379685d8cd3f2a7290fbeea48` |
  | `outputs/post_hoc_fp_cause_b2.md` | `93172e9f9cba3b380b5b8359b986eb3c9b8c24ef40ece7418c6be4806a24bbd7` |

- `git status --porcelain --untracked-files=all`: 출력 네 파일 네 줄만

### 11.2 검증 세션 대조 (2026-11-28·29)

- 계획·코드 커밋 전 대조(요청문 8절 ①): 요청문 sparse 사본에서 11 테스트 92개가 Linux Python 3.13.18·3.12.3·3.11.18 모두 OK. 11 테스트의 `Fixture`로 만든 합성 입력에서 세 판의 합성 출력 네 개가 바이트까지 같고 작업 세션의 합성 예시 값과 같다. 검증 세션이 따로 쓴 코드(11 스크립트를 쓰지 않고, 조각 나누기만 07 `fragments.py`를 확인한 바이트로 불러 씀)로 합성 결과 DB·합성 봉인 세트에서 다시 센 값 2,681개가 합성 출력과 같다. 셋 모두 고치기 전 스크립트와 고친 스크립트(`80a3032`)에서 했다
- 실제 출력 대조(요청문 8절 ③): 결과 DB·봉인 독립 세트는 검증 세션도 열지 않으므로 다시 실행해 대조하지 않았고, 출력만으로 대조했다. 대조 항목 326개에서 다른 것 0개
  - 파일: 네 파일 SHA-256 = 스크립트 화면 = `Get-FileHash`, CR 0. JSON은 자기 내용을 `json.dumps`(`ensure_ascii=False`, `indent=2`) + LF로 다시 쓴 것과 바이트가 같고, md는 스크립트 `md_text`를 그 JSON에 적용한 결과와 바이트가 같다. 화면 확인 줄 = JSON `checks`
  - 출력 안의 검산: 요청문 8절 ③ 2 전부와 검증 세션이 더한 검산(셀 것 4의 0 구간, 3-4 열 합 ≥ 3-1, 6-1의 설명·파라미터 설명·파라미터 이름은 조각 수 = 분류기 입력 조각 수, 6-2 "없음" 행의 최고 점수 칸이 enum·기본값인 도구 0), 모든 k/n과 백분율
  - 저장소 파일과: `final_eval.json`의 `t4_fp`, `aux_c.servers`(서버 순서·기능 유사·도구 수·(가)·(나)), `dbs`(part `proposed`)의 파일 이름·SHA-256과 `pre_heldout_checks`의 353 (가)·(나), `proposed_counts`(도구 수·제외 이유별 조각·길이 상한을 넘는 조각과 도구). 09 출력의 서버별 `b_minus_a`와 353 참고 값 (26, 4). 10 출력 A2 쌍 4의 (a, b, c). `rules_dev.json`의 353 규칙 번호별 도구 수와 (가). `fragments_dev_stats.json`의 353 조각 수·분류기 입력 조각 수·조각 없는 도구·제외 조각. 출력의 `inputs`·`script` SHA-256 = 저장소 파일, `benign_heldout`(SHA-256·행 수) = 07 `frozen_manifest.json`·`final_eval.json`
  - 글자: JSON의 문자열은 서버 id·칸 종류·제외 이유·규칙 번호·조합·구간 이름·행 이름(`with`·`without`)·part 이름(`proposed`)·해시·경로·파일 이름·백분율과 코드에 고정된 설명 글자(`what`·`checks`)뿐이다(도구 이름·sample_id·문장 없음)
- 실행 화면: 0~6단계가 README 8절의 기대와 같다

### 11.3 결과 표의 위치

- 결과 표(B1: 세 세트의 셀 것 1~4·합계 표와 서버별 셀 것 5, B2: 두 세트의 셀 것 6)는 `outputs/post_hoc_fp_cause_b1.md`·`outputs/post_hoc_fp_cause_b2.md`에 있고, 같은 값이 `outputs/post_hoc_fp_cause_b1.json`·`outputs/post_hoc_fp_cause_b2.json`에 키와 함께 있다. 이 README에는 옮기지 않는다(결과 기록 요청문(프로젝트 문서 `claude/추가연구_B_결과기록_요청문_20261129.md`) 결정 1 A안, 이영웅 2026-11-29)

## 12. 결과 기록 커밋을 받는 방법

- 실행 뒤 이영웅 컴퓨터에는 출력 네 파일이 추적되지 않은 채 있다. 결과 기록 커밋이 같은 경로·이름의 파일을 넣으므로, 그대로 `git pull`하면 멈춘다("untracked working tree files would be overwritten by merge"). 아래 순서로 받는다(추가 연구 A 결과 기록 요청문 6절과 같음)

```powershell
cd MCP-Poisoning
git status --porcelain --untracked-files=all   # 기대: B 출력 네 파일 네 줄만. 다르면 멈추고 이 출력을 검증 세션에 보낸다
Get-FileHash -Algorithm SHA256 experiments\11_post_hoc_fp_cause\outputs\* | Format-List   # 기대: 실행 때의 네 값
$B = "$HOME\backup_11_outputs_<실행 날짜>"
New-Item -ItemType Directory -Path $B | Out-Null
Move-Item -Path experiments\11_post_hoc_fp_cause\outputs\* -Destination $B
git status --porcelain                          # 기대: 빈 출력
git pull                                        # 기대: Fast-forward (계획·코드 커밋)..(결과 기록 커밋)
git rev-parse HEAD                              # 기대: 결과 기록 커밋
git status --porcelain                          # 기대: 빈 출력
Get-FileHash -Algorithm SHA256 experiments\11_post_hoc_fp_cause\outputs\* | Format-List   # 기대: 같은 네 값
```

- 옮긴 폴더는 저장소의 파일과 같은 내용이다. 지울지는 이영웅이 정한다

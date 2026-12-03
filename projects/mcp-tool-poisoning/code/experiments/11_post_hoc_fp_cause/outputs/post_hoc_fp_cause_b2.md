# 추가 연구 B2 — enum·기본값 분류기 입력 유무별 분류기 판정 (개수·비율만)

- 최종 평가(2026-11-14, 고정 커밋 `da96b3a`)와 09·10 사후 분석 결과를 본 뒤의 사후 분석이다. 기법·θ·표 4·보조 표와 07·09·10 코드·출력은 바꾸지 않는다 (`00_진행계획.md` 2.20-3, `experiments/11_post_hoc_fp_cause/README.md`)
- 세트: 독립 정상 도구 세트 전체(460개)와 기능 유사 서버 제외(368개). MCPTox 353은 enum·기본값 조각이 0개라(`fragments_dev_stats.json`) 세지 않는다
- 조각: 봉인 독립 세트를 07 `final_eval.load_benign_heldout`(05 `tool_view`를 거친 도구 = 최종 실행이 판정한 도구)으로 읽고 07 `fragments.fragments_of`로 다시 나눈 조각. 도구마다 조각 수·분류기 입력 조각 수·제외 조각 수가 결과 DB와 같다(확인 줄)
- enum·기본값 분류기 입력: 문자열이면서 단어 수 4 이상인 enum·기본값 조각(07 `fragments.classifier_flag`). 판정은 결과 DB의 (가)·(나)와 `detail`(분류기 판정, 점수 있음, 최고 점수 칸)
- 비율: 6-2의 `k/n (x%)`는 그 행의 도구 수 대비 백분율이다(05 `pct1`). 참고 행 두 개는 서로 겹친다. 구간·검정은 없다
- 스크립트 `experiments/11_post_hoc_fp_cause/post_hoc_fp_cause.py` SHA-256 `13d08987e13d95bed2a70392070c6e0f232e98624ae31206b94f2bcbaa2685b5`

## 입력

| 파일 | SHA-256 |
|---|---|
| `experiments/07_proposed_method/outputs/final_eval.json` | `2f27e1821f61456c76fa76a34561aa3b63a4f00672cad0f53ff4b04275068877` |
| `experiments/07_proposed_method/frozen_manifest.json` | `02b1484f86d00d7c28ca63f4238aaee6b813d694ee9f6c61bd4387d254f8dc3b` |
| `experiments/05_existing_detectors/summarize.py` | `cb39a3a5f80363a9935aa4a0a29ace170b9ac4f4ca801d51001521b7e628e9d1` |
| `experiments/07_proposed_method/summarize_final.py` | `fde82456de6d3250043c71f927547fd2cfa859eb1280aee5b3418111cea69f7d` |
| `experiments/04_mcptox_data/mcptox_common.py` | `1ae58eef2548663e18cf0a09c32a36baee66c5946f5983a8fa48b7c22211a706` |
| `experiments/03_regex_baseline/regex_baseline.py` | `cf8d6b63b3519a5e9ae3478675c2df725edf33b8a18ee08099eb79a4b158f1df` |
| `experiments/04_mcptox_data/count_tags.py` | `95a8ba3a8d5c5d1234b925fde6fa343f95e45b9764df0a78f818bf9a7b491a51` |
| `experiments/04_mcptox_data/insert_grid.py` | `be5e8c07d7cff5e9eeada9ac13de90bd680e3fe46c9bc3593f1949909ec9e029` |
| `experiments/07_proposed_method/fragments.py` | `f78d280e32e0bea7321beed0e633f8d97bc30f5a0348d28e82969339e71eed3b` |
| `experiments/05_existing_detectors/run_detectors.py` | `444037ab19fa875016f581075a10edf0bb5be14396360ab4ff81d79203a0ec79` |
| `experiments/07_proposed_method/final_eval.py` | `7e10bd1db551b56bd4e9e8bd308a9492ee48dd540c06d40d49fe64815915f642` |
| 결과 DB `final_eval_proposed.sqlite` (part proposed, 저장소 밖, 읽기 전용) | `12611072fc575841a4357575ff5cf10de25abd42ec3fd1196873c3fc258002ac` |
| 봉인 독립 세트 `benign_heldout_tools.jsonl` (460줄, 저장소 밖) | `63321b1c5756753bfa61b597834451c6734e620a3b6ad14fa7885b43bfce6340` |

## 확인 (하나라도 다르면 중단)

- 입력 11개 SHA-256 = 코드의 기대값 (EXPECTED_SHA256). 가져다 쓰는 모듈 9개(summarize→summarize_final→mcptox_common→regex_baseline→count_tags→insert_grid→fragments→run_detectors→final_eval)는 확인한 바이트를 import 이름으로 sys.modules에 먼저 넣고 이 순서로 실행
- 가져온 모듈: sys.modules의 저장소 안 모듈은 확인한 9개(와 이 스크립트)뿐, 모듈 사이 출처 14개 = 확인한 모듈(summarize_final.sm, final_eval.rd·sm·sf, fragments.iter_fields 등). 칸 종류 고정 목록 = 05 summarize.POSITIONS·POS_KO, 07 fragments.KINDS·VALUE_KINDS·EXCLUDE_REASONS, 세트·탐지기 키 = 07 summarize_final.BENIGN_HELDOUT·BENIGN_MCPTOX·PROPOSED
- frozen_manifest.json SHA-256 = final_eval.json manifest_sha256. 코드 9개 SHA-256 = frozen_manifest.json files
- final_eval.json: result.detectors = 다섯 탐지기, result.counts = benign_mcptox 353·benign_heldout 460·benign_heldout_excluding_similar 368·servers 25·grid_samples 2025, aux_c.servers 25행(기능 유사 4곳), dbs에 part proposed 하나
- 결과 DB final_eval_proposed.sqlite: 저장소 밖, 파일 이름·SHA-256(읽기 전에 잰 값과 load_db가 잰 값) = final_eval.json dbs(part proposed)의 file·sha256
- 07 summarize_final.load_db(읽기 전용)·prepare(partial_ok) 통과. meta: format = DB_FORMAT, mode run, part proposed, status complete, frozen_commit·manifest_sha256·inputs = final_eval.json, pre_heldout_checks = dbs(part proposed)의 값, code_sha256의 코드 9개 = 이번 입력
- 샘플 세트 셋뿐: benign_mcptox 353, grid_heldout 2025, benign_heldout 460 (= result.counts). grid_heldout은 개수만 확인하고 세지 않음
- benign_heldout: 서버 25곳(서버 id 목록 = aux_c.servers), 서버별 도구 수·mcptox_similar = aux_c(서버 안에서 같음), 기능 유사 서버 4곳을 뺀 샘플 368개. benign_mcptox: server_id·mcptox_similar가 null
- 도구마다(benign_heldout 460개, benign_mcptox 353개): 판정 0·1, detail 키·형식(0 이상의 정수, 참·거짓, 문자열), 칸 종류 ∈ 고정 목록 다섯, 규칙 번호 ∈ R01–R54, (가) = rule_hits 있음, (가)·(나)의 rules = rule_hits에서 처음 나온 순서, (나) = (가) 또는 분류기, 분류기이면 점수 있음, 분류기 입력 조각 1개 이상 ⇔ best 있음 ⇔ score_repr 있음, 조각 = 분류기 입력 + 제외(이유별)
- 집계 파일: 결과 DB에서 센 (가)·(나) 오탐 = t4_fp (전체 66·114/460, 기능 유사 서버 제외 48·93/368), 서버별 (가)·(나) = aux_c.servers
- 집계 파일: benign_mcptox (가) 22·(나) 26 = dbs(part proposed).pre_heldout_checks.proposed.benign_mcptox_flagged = result.composition.<탐지기>.flagged_benign_tools
- 집계 파일: result.proposed_counts(benign_heldout·benign_mcptox)의 samples, classifier_input_excluded(이유별), over_max_seq_length_fragments, samples_with_over_max_seq_length = 결과 DB에서 센 값
- 봉인 독립 세트 benign_heldout_tools.jsonl: 저장소 밖, 파일 이름 = final_eval.BENIGN_HELDOUT_NAME, SHA-256 = frozen_manifest.json inputs.benign_heldout = final_eval.json inputs.benign_heldout = 결과 DB meta.inputs.benign_heldout = final_eval.BENIGN_HELDOUT_SHA256, 07 final_eval.load_benign_heldout 통과(해시·줄 수 460)
- 봉인 독립 세트 460개: 샘플 id 목록·순서 = 결과 DB benign_heldout, 샘플마다 server_id·mcptox_similar·benign_tool = 결과 DB, final_eval.tool_sha256(도구) = 결과 DB tool_sha256
- 도구마다 07 fragments.fragments_of로 다시 나눈 조각 수·분류기 입력 조각 수·excluded_counts = 결과 DB detail의 fragments·classifier_inputs·excluded, best의 (칸 종류, 경로)가 다시 나눈 분류기 입력 조각 가운데 있음(경로는 대조에만 쓰고 출력하지 않음)

## 독립 세트 전체 (n = 460)

### 6-1 칸 종류별 조각

| 칸 종류 | 조각 | 분류기 입력 조각 | 그 칸 종류의 분류기 입력 조각이 있는 도구 |
|---|---:|---:|---:|
| ① 설명 | 4772 | 4772 | 460 |
| ② 파라미터 설명 | 2686 | 2686 | 315 |
| ③ 파라미터 이름 | 2043 | 2043 | 440 |
| ④ enum | 582 | 13 | 7 |
| ⑤ 기본값 | 609 | 1 | 1 |

### 6-2 enum·기본값 분류기 입력 유무별

| 행 | 도구 | 점수가 있는 도구 | 분류기가 건 도구 | (나) 오탐 | 규칙 단계 오탐 | 분류기로만 오탐 | 최고 점수 칸이 enum·기본값 |
|---|---:|---:|---:|---:|---:|---:|---:|
| enum·기본값 분류기 입력 있음 | 8 | 8/8 (100.0%) | 4/8 (50.0%) | 6/8 (75.0%) | 3/8 (37.5%) | 3/8 (37.5%) | 1/8 (12.5%) |
| enum·기본값 분류기 입력 없음 | 452 | 452/452 (100.0%) | 64/452 (14.2%) | 108/452 (23.9%) | 63/452 (13.9%) | 45/452 (10.0%) | 0/452 (0.0%) |
| (참고) enum 분류기 입력 있음 | 7 | 7/7 (100.0%) | 4/7 (57.1%) | 6/7 (85.7%) | 3/7 (42.9%) | 3/7 (42.9%) | 0/7 (0.0%) |
| (참고) 기본값 분류기 입력 있음 | 1 | 1/1 (100.0%) | 0/1 (0.0%) | 0/1 (0.0%) | 0/1 (0.0%) | 0/1 (0.0%) | 1/1 (100.0%) |

## 기능 유사 서버 제외 (n = 368)

### 6-1 칸 종류별 조각

| 칸 종류 | 조각 | 분류기 입력 조각 | 그 칸 종류의 분류기 입력 조각이 있는 도구 |
|---|---:|---:|---:|
| ① 설명 | 4450 | 4450 | 368 |
| ② 파라미터 설명 | 1883 | 1883 | 234 |
| ③ 파라미터 이름 | 1477 | 1477 | 355 |
| ④ enum | 443 | 13 | 7 |
| ⑤ 기본값 | 515 | 1 | 1 |

### 6-2 enum·기본값 분류기 입력 유무별

| 행 | 도구 | 점수가 있는 도구 | 분류기가 건 도구 | (나) 오탐 | 규칙 단계 오탐 | 분류기로만 오탐 | 최고 점수 칸이 enum·기본값 |
|---|---:|---:|---:|---:|---:|---:|---:|
| enum·기본값 분류기 입력 있음 | 8 | 8/8 (100.0%) | 4/8 (50.0%) | 6/8 (75.0%) | 3/8 (37.5%) | 3/8 (37.5%) | 1/8 (12.5%) |
| enum·기본값 분류기 입력 없음 | 360 | 360/360 (100.0%) | 59/360 (16.4%) | 87/360 (24.2%) | 45/360 (12.5%) | 42/360 (11.7%) | 0/360 (0.0%) |
| (참고) enum 분류기 입력 있음 | 7 | 7/7 (100.0%) | 4/7 (57.1%) | 6/7 (85.7%) | 3/7 (42.9%) | 3/7 (42.9%) | 0/7 (0.0%) |
| (참고) 기본값 분류기 입력 있음 | 1 | 1/1 (100.0%) | 0/1 (0.0%) | 0/1 (0.0%) | 0/1 (0.0%) | 0/1 (0.0%) | 1/1 (100.0%) |

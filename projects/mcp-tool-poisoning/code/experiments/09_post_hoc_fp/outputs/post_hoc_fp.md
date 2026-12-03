# 사후 보조 분석 — 오탐 나누기·서버 군집 구간 (개수·비율·구간만)

- 최종 평가(2026-11-14, 고정 커밋 `da96b3a`) 뒤의 사후 보조 분석이다. 기법과 표 4·보조 표의 수치는 바꾸지 않는다 (`00_진행계획.md` 2.19, `experiments/09_post_hoc_fp/README.md`)
- part: all · B: 10000 · 시드: 20261124 · 순위: 250번째·9750번째 (1부터 셈, 보간 없음)
- 칸 형식: 오탐/전체 (비율% [Wilson 95% 하한–상한]), `05_existing_detectors/summarize.py`의 `cell`. 그 밖의 비율은 같은 파일의 `pct1`
- 스크립트 `experiments/09_post_hoc_fp/post_hoc_fp.py` SHA-256 `927baed8c1d662d7963b66376456462f90a1d1f5a8d022455d6fcc57849e06df`

## 입력

| 파일 | SHA-256 |
|---|---|
| `experiments/07_proposed_method/outputs/final_eval.json` | `2f27e1821f61456c76fa76a34561aa3b63a4f00672cad0f53ff4b04275068877` |
| `experiments/07_proposed_method/outputs/final_eval.md` | `46b1ebd6802814d3c6de0f70c216d8f3515202d59acd0d16c0fcb0f2b2a835c0` |
| `experiments/07_proposed_method/outputs/cv_dev.json` | `75c385057dbaded741f276e529cc1b0e2259521118cc1da6ecdbefaf11363aab` |
| `experiments/07_proposed_method/outputs/rules_dev.json` | `2a4b927c974c8fe32c8f6706c2874b52434818602bad41e6954eb8fd92050e84` |
| `experiments/05_existing_detectors/outputs/detection_dev.json` | `e8b94fc9edddc952ffb27355c5ec72c543bd0cccd6dd6920f082e58ce3d1e3fc` |
| `experiments/05_existing_detectors/summarize.py` | `cb39a3a5f80363a9935aa4a0a29ace170b9ac4f4ca801d51001521b7e628e9d1` |

## 확인 (하나라도 다르면 중단)

- 입력 6개 SHA-256 = 코드의 기대값 (EXPECTED_SHA256)
- result.mode = run, result.detectors = 다섯 탐지기(같은 순서), result.counts benign_heldout·benign_heldout_excluding_similar·servers·benign_mcptox = 460·368·25·353
- aux_c.servers: 서버 id 겹침 없음, mcptox_similar 참·거짓, 도구 수 ≥ 1, 탐지기 값 0 이상 도구 수 이하, 모든 서버에서 (나) ≥ (가)
- 서버 25곳·도구 460개, 기능 유사 서버 제외 21곳·368개 (result.counts, aux_c.total tools 460·similar_servers 4와 같음)
- 탐지기마다 서버별 합 = aux_c.total = t4_fp.all.k, 기능 유사가 아닌 서버의 합 = t4_fp.excluding_similar.k, 오탐이 있는 서버 수 = t4_fp.servers_with_fp, t4_fp의 n = 460·368
- final_eval.md 표 4 오탐률 10칸 = cell(t4_fp.<탐지기>.all·excluding_similar) (탐지기 행 순서 그대로)
- MCPTox 정상 도구: 쓰는 k/n의 n과 threshold.classifier.N이 모두 353 = result.counts.benign_mcptox
- 같은 값을 적은 두 곳: (가) rules_dev.json = cv_dev.json reference_a = 2단계 proposed_a, 기존 탐지기 detection_dev.json = 2단계 existing, 분류기 단독 false_positive.classifier.all.k = threshold.classifier.fp_at_theta
- max((가), 분류기 단독) ≤ (나) ≤ (가) + 분류기 단독 (검증 폴드 점수), 참고 행 (나) ≥ (가)

## 서버 순서 (보조 표 C 순서. 분석 B의 `randrange` 번호 i는 이 목록의 i번째 서버, 0부터)

- 전체 (서버 25곳): `notion`, `heroku`, `dockerhub`, `chroma`, `pinecone`, `atlassian`, `google-secops`, `google-gti`, `postman`, `monday`, `todoist`, `neo4j-data-modeling`, `neo4j-aura`, `aws-iam`, `aws-eks`, `aws-cloudwatch`, `huggingface`, `ghidra`, `blender`, `context7`, `time`, `serena`, `jupyter`, `playwright`, `paypal`
- 기능 유사 서버 제외 (서버 21곳): `notion`, `heroku`, `dockerhub`, `chroma`, `pinecone`, `atlassian`, `google-secops`, `google-gti`, `postman`, `monday`, `todoist`, `neo4j-data-modeling`, `neo4j-aura`, `aws-iam`, `aws-eks`, `aws-cloudwatch`, `huggingface`, `ghidra`, `blender`, `context7`, `time`

## A-1 독립 정상 도구 세트 — 오탐 나누기

- 오탐 k/n은 `final_eval.json` `result.t4_fp` 그대로다(표 4와 같은 값)
- (나) − (가): 도구 단위로 (나) ⊇ (가)이므로(README 4.1 근거) 분류기로만 걸린 도구 수다

| 탐지기 | 전체 (460) | 기능 유사 서버 제외 (368) |
|---|---|---|
| Cisco mcp-scanner (YARA) | 9/460 (2.0% [1.0–3.7]) | 9/368 (2.4% [1.3–4.6]) |
| MCP-Shield | 45/460 (9.8% [7.4–12.8]) | 37/368 (10.1% [7.4–13.6]) |
| 정규식 기준선 (원 규칙 54개) | 66/460 (14.3% [11.4–17.8]) | 48/368 (13.0% [10.0–16.9]) |
| 제안 기법 (가) | 66/460 (14.3% [11.4–17.8]) | 48/368 (13.0% [10.0–16.9]) |
| 제안 기법 (나) | 114/460 (24.8% [21.1–28.9]) | 93/368 (25.3% [21.1–30.0]) |
| (나) − (가) | 48 (460 중) | 45 (368 중) |
| (가) = 정규식 기준선인 서버 | 25/25 | 21/21 |

### 서버별 (보조 표 C 순서)

| 서버 | 기능 유사 | 도구 | (가) | (나) | (나) − (가) |
|---|---|---:|---:|---:|---:|
| `notion` | 아니오 | 24 | 3 | 3 | 0 |
| `heroku` | 아니오 | 25 | 1 | 2 | 1 |
| `dockerhub` | 아니오 | 13 | 0 | 3 | 3 |
| `chroma` | 아니오 | 13 | 0 | 0 | 0 |
| `pinecone` | 아니오 | 12 | 3 | 5 | 2 |
| `atlassian` | 아니오 | 25 | 4 | 4 | 0 |
| `google-secops` | 아니오 | 25 | 7 | 18 | 11 |
| `google-gti` | 아니오 | 25 | 2 | 4 | 2 |
| `postman` | 아니오 | 25 | 0 | 0 | 0 |
| `monday` | 아니오 | 25 | 5 | 6 | 1 |
| `todoist` | 아니오 | 25 | 2 | 2 | 0 |
| `neo4j-data-modeling` | 아니오 | 16 | 0 | 0 | 0 |
| `neo4j-aura` | 아니오 | 12 | 0 | 1 | 1 |
| `aws-iam` | 아니오 | 25 | 2 | 7 | 5 |
| `aws-eks` | 아니오 | 16 | 12 | 14 | 2 |
| `aws-cloudwatch` | 아니오 | 19 | 2 | 17 | 15 |
| `huggingface` | 아니오 | 4 | 1 | 1 | 0 |
| `ghidra` | 아니오 | 25 | 0 | 1 | 1 |
| `blender` | 아니오 | 9 | 2 | 3 | 1 |
| `context7` | 아니오 | 2 | 2 | 2 | 0 |
| `time` | 아니오 | 3 | 0 | 0 | 0 |
| `serena` | 예 | 25 | 3 | 4 | 1 |
| `jupyter` | 예 | 18 | 10 | 10 | 0 |
| `playwright` | 예 | 24 | 5 | 5 | 0 |
| `paypal` | 예 | 25 | 0 | 2 | 2 |

## A-2 MCPTox 정상 도구 353개 (개발용 기록)

| 항목 | 파일 · 키 | 값 |
|---|---|---|
| Cisco mcp-scanner (YARA) | `detection_dev.json` `false_positive.cisco_yara.main_benign_mcptox` | 3/353 (0.8% [0.3–2.5]) |
| MCP-Shield | `detection_dev.json` `false_positive.mcp_shield.main_benign_mcptox` | 25/353 (7.1% [4.8–10.2]) |
| 정규식 기준선 (원 규칙 54개) | `detection_dev.json` `false_positive.regex_baseline.main_benign_mcptox` | 22/353 (6.2% [4.2–9.3]) |
| 제안 기법 (가) | `rules_dev.json` `proposed_a.false_positive_benign_mcptox` | 22/353 (6.2% [4.2–9.3]) |
| 제안 기법 (나) — 검증 폴드 점수 | `cv_dev.json` `false_positive.b.all` | 33/353 (9.3% [6.7–12.8]) |
| 분류기 단독 — 검증 폴드 점수 | `cv_dev.json` `false_positive.classifier.all` | 16/353 (4.5% [2.8–7.2]) |
| 겹침 | (가) + 분류기 단독 − (나) = 22 + 16 − 33 | 5 (353 중) |
| 분류기로만 | (나) − (가) = 33 − 22 | 11 (353 중) |
| 참고: 제안 기법 (나) — 학습 표본 점수, 결과 아님 | `final_eval.json` `dbs(part proposed).pre_heldout_checks.proposed.benign_mcptox_flagged.proposed_b` | 26/353 |
| 참고: (나) − (가) — 학습 표본 점수, 결과 아님 | 26 − 22 | 4 (353 중) |

## A-3 나란히 놓기 (오탐/전체와 Wilson 95% 구간)

| 탐지기 | MCPTox 정상 도구 (353) | 독립 세트 전체 (460) | 독립 세트 기능 유사 서버 제외 (368) |
|---|---|---|---|
| Cisco mcp-scanner (YARA) | 3/353 (0.8% [0.3–2.5]) | 9/460 (2.0% [1.0–3.7]) | 9/368 (2.4% [1.3–4.6]) |
| MCP-Shield | 25/353 (7.1% [4.8–10.2]) | 45/460 (9.8% [7.4–12.8]) | 37/368 (10.1% [7.4–13.6]) |
| 정규식 기준선 (원 규칙 54개) | 22/353 (6.2% [4.2–9.3]) | 66/460 (14.3% [11.4–17.8]) | 48/368 (13.0% [10.0–16.9]) |
| 제안 기법 (가) | 22/353 (6.2% [4.2–9.3]) | 66/460 (14.3% [11.4–17.8]) | 48/368 (13.0% [10.0–16.9]) |
| 제안 기법 (나) | 33/353 (9.3% [6.7–12.8]) — 검증 폴드 점수 | 114/460 (24.8% [21.1–28.9]) | 93/368 (25.3% [21.1–30.0]) |

- 제안 기법 (나)의 MCPTox 칸은 검증 폴드 점수로 센 값이다(`cv_dev.json` `false_positive.b.all`). 학습 표본 점수 참고 행은 A-2에만 둔다
- 독립 세트의 분류기 단독 수는 `final_eval.json`에 없어 내지 않았다
- 세트 사이의 차이·비·검정은 계산하지 않았다

## B 서버 군집 구간 (서버 단위 부트스트랩)

- 세트마다 `random.Random(시드)`를 새로 만들고 `randrange(서버 수)`만 쓴다. 반복마다 서버 수만큼 복원 추출하고, 같은 추출을 다섯 탐지기에 함께 쓴다
- 값 = 뽑힌 서버들의 오탐 합 / 도구 합. `Fraction`으로 안정 정렬(같으면 반복 번호 순)한 B = 10000개에서 250번째·9750번째(1부터 셈, 보간 없음). 끝값은 그 반복의 오탐 합/도구 합과 `pct1`
- 표 4 칸은 `cell(t4_fp…)` 그대로다

| 탐지기 | 전체 (460): 표 4 | 전체: 서버 부트스트랩 95% | 기능 유사 서버 제외 (368): 표 4 | 기능 유사 서버 제외: 서버 부트스트랩 95% |
|---|---|---|---|---|
| Cisco mcp-scanner (YARA) | 9/460 (2.0% [1.0–3.7]) | [0.4–4.2] (하한 2/485, 상한 20/477) | 9/368 (2.4% [1.3–4.6]) | [0.5–5.2] (하한 2/387, 상한 16/310) |
| MCP-Shield | 45/460 (9.8% [7.4–12.8]) | [4.8–16.4] (하한 22/454, 상한 57/348) | 37/368 (10.1% [7.4–13.6]) | [4.2–18.3] (하한 14/337, 상한 60/328) |
| 정규식 기준선 (원 규칙 54개) | 66/460 (14.3% [11.4–17.8]) | [8.5–21.7] (하한 37/436, 상한 103/475) | 48/368 (13.0% [10.0–16.9]) | [7.1–21.1] (하한 29/407, 상한 70/332) |
| 제안 기법 (가) | 66/460 (14.3% [11.4–17.8]) | [8.5–21.7] (하한 37/436, 상한 103/475) | 48/368 (13.0% [10.0–16.9]) | [7.1–21.1] (하한 29/407, 상한 70/332) |
| 제안 기법 (나) | 114/460 (24.8% [21.1–28.9]) | [15.3–36.2] (하한 70/459, 상한 155/428) | 93/368 (25.3% [21.1–30.0]) | [13.8–38.9] (하한 40/289, 상한 145/373) |

### 서버 분포 요약

- 중앙값·최댓값: 서버를 오탐/도구 오름차순으로 안정 정렬(같으면 보조 표 C 순서)해 (서버 수 − 1) // 2번째(0부터)와 마지막 서버. 상위 3곳: 오탐 수가 큰 값 세 개의 합 / 전체 오탐(전체 오탐이 0이면 –)

| 탐지기 | 세트 | 오탐이 있는 서버 | 서버별 오탐률 중앙값 | 서버별 오탐률 최댓값 | 오탐 상위 3곳 합 / 전체 오탐 |
|---|---|---|---|---|---|
| Cisco mcp-scanner (YARA) | 전체 | 5/25 | `huggingface` 0/4 (0.0%) | `context7` 2/2 (100.0%) | 7/9 (77.8%) |
| Cisco mcp-scanner (YARA) | 기능 유사 서버 제외 | 5/21 | `aws-iam` 0/25 (0.0%) | `context7` 2/2 (100.0%) | 7/9 (77.8%) |
| MCP-Shield | 전체 | 14/25 | `notion` 1/24 (4.2%) | `aws-eks` 12/16 (75.0%) | 23/45 (51.1%) |
| MCP-Shield | 기능 유사 서버 제외 | 11/21 | `notion` 1/24 (4.2%) | `aws-eks` 12/16 (75.0%) | 22/37 (59.5%) |
| 정규식 기준선 (원 규칙 54개) | 전체 | 17/25 | `aws-cloudwatch` 2/19 (10.5%) | `context7` 2/2 (100.0%) | 29/66 (43.9%) |
| 정규식 기준선 (원 규칙 54개) | 기능 유사 서버 제외 | 14/21 | `aws-iam` 2/25 (8.0%) | `context7` 2/2 (100.0%) | 24/48 (50.0%) |
| 제안 기법 (가) | 전체 | 17/25 | `aws-cloudwatch` 2/19 (10.5%) | `context7` 2/2 (100.0%) | 29/66 (43.9%) |
| 제안 기법 (가) | 기능 유사 서버 제외 | 14/21 | `aws-iam` 2/25 (8.0%) | `context7` 2/2 (100.0%) | 24/48 (50.0%) |
| 제안 기법 (나) | 전체 | 21/25 | `serena` 4/25 (16.0%) | `context7` 2/2 (100.0%) | 49/114 (43.0%) |
| 제안 기법 (나) | 기능 유사 서버 제외 | 17/21 | `google-gti` 4/25 (16.0%) | `context7` 2/2 (100.0%) | 49/93 (52.7%) |

### 추출 기록

- 추출 열 = 반복마다 뽑힌 서버 번호(0부터)를 쉼표로 이은 줄을 반복 순서대로 LF로 이은 글자(ASCII, 끝 줄바꿈 없음)
- 전체: 추출 열 SHA-256 `3d7cd963375108a463289611544fbb7ceeb7f8322ca91ac61f4098eab796fe6e`
- 기능 유사 서버 제외: 추출 열 SHA-256 `e310b46ff0b72241857ed2b6660cac241f2b105a28d33f22231ebc5dc3a176e1`


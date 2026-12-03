# 추가 연구 A1 — 탐지기 간 오탐률 차이: 서버 단위 부트스트랩 구간 (개수·비율·구간만)

- 최종 평가(2026-11-14, 고정 커밋 `da96b3a`)와 09 사후 분석(`00_진행계획.md` 2.19) 결과를 본 뒤의 사후 분석이다. 기법·θ·표 4·보조 표와 09 코드·출력은 바꾸지 않는다 (`00_진행계획.md` 2.20-2, `experiments/10_post_hoc_diff/README.md`)
- 독립 정상 도구 세트 두 개(전체 460개·서버 25곳, 기능 유사 서버 제외 368개·서버 21곳). 쌍은 X − Y 10개이고, 1~4는 본문용 표시만 다르다(계산은 같다)
- 추출: 세트마다 09 `post_hoc_fp.bootstrap`을 한 번 부른다(시드 20261124·B 10000, 09 출력 `settings`에서 읽음. 09와 같은 추출이며, 같은 추출을 다섯 탐지기에 함께 씀)
- 반복마다 차이 쌍 = (X 오탐 합 − Y 오탐 합, 도구 합), d = 차 / 도구 합. 구간은 09 `interval`(`Fraction` 안정 정렬, 같으면 반복 번호 순)의 250번째·9750번째(1부터 셈, 보간 없음)이고, 끝값은 그 반복의 차/도구 합이다
- 점 추정 = (`t4_fp` X의 k − Y의 k) / n. 차이는 %p이고 소수 첫째 자리다(05 `pct1`, 음수는 `-` + `pct1(-x)`)
- 각 구간은 개별 95% 구간이며, 20개 구간 전체에 대한 동시 구간이 아니다
- 스크립트 `experiments/10_post_hoc_diff/post_hoc_diff.py` SHA-256 `8c7d7e7bce67f51043b1ad69e0bec4755250a529ef54181a945aff4dcb217692`

## 입력

| 파일 | SHA-256 |
|---|---|
| `experiments/07_proposed_method/outputs/final_eval.json` | `2f27e1821f61456c76fa76a34561aa3b63a4f00672cad0f53ff4b04275068877` |
| `experiments/05_existing_detectors/summarize.py` | `cb39a3a5f80363a9935aa4a0a29ace170b9ac4f4ca801d51001521b7e628e9d1` |
| `experiments/09_post_hoc_fp/post_hoc_fp.py` | `927baed8c1d662d7963b66376456462f90a1d1f5a8d022455d6fcc57849e06df` |
| `experiments/09_post_hoc_fp/outputs/post_hoc_fp.json` | `b33944e5ae91b5efacbbcb92fa205a001c764efe330b136c0dfe3250f40ec87b` |

## 확인 (하나라도 다르면 중단)

- 입력 4개 SHA-256 = 코드의 기대값 (EXPECTED_SHA256). 05 summarize·09 post_hoc_fp는 확인한 바이트로 가져옴
- result.mode = run, result.detectors = 다섯 탐지기(같은 순서), result.counts benign_heldout·benign_heldout_excluding_similar·servers·benign_mcptox = 460·368·25·353
- aux_c.servers: 서버 id 겹침 없음, mcptox_similar 참·거짓, 도구 수 ≥ 1, 탐지기 값 0 이상 도구 수 이하, 모든 서버에서 (나) ≥ (가)
- 서버 25곳·도구 460개, 기능 유사 서버 제외 21곳·368개 (result.counts, aux_c.total tools 460·similar_servers 4와 같음)
- 탐지기마다 서버별 합 = aux_c.total = t4_fp.all.k, 기능 유사가 아닌 서버의 합 = t4_fp.excluding_similar.k, 오탐이 있는 서버 수 = t4_fp.servers_with_fp, t4_fp의 n = 460·368
- 09 출력 post_hoc_fp.json: part = all, script.sha256 = post_hoc_fp.py SHA-256, inputs의 final_eval.json·summarize.py SHA-256 = 이번 입력, settings.ranks = 09 ranks(B 10000) = 250·9750, settings.server_order = 세트별 서버 id 목록(aux_c 순서)
- 알려진 사실: (가) = 정규식 기준선인 서버 25/25·21/21 (aux_c에서 센 값 = 09 출력 A.A1_independent.sets.<세트>.a_equals_regex_servers)
- 09 출력 B.sets.<세트>: servers·tools·draws_sha256과 탐지기 5개의 bootstrap_95 하한·상한 (k, n) = 이번 계산 (09 bootstrap·interval, 시드 20261124·B 10000, 두 세트)
- 알려진 사실: 반복마다 두 탐지기의 도구 합이 같음, 쌍 3((나) − 정규식 기준선)과 쌍 4((나) − (가))의 차이 쌍이 모든 반복에서 같고 d ≥ 0, 쌍 7((가) − 정규식 기준선)의 d가 모든 반복에서 0 (두 세트)

## 서버 순서 (보조 표 C 순서)

- 전체 (서버 25곳): `notion`, `heroku`, `dockerhub`, `chroma`, `pinecone`, `atlassian`, `google-secops`, `google-gti`, `postman`, `monday`, `todoist`, `neo4j-data-modeling`, `neo4j-aura`, `aws-iam`, `aws-eks`, `aws-cloudwatch`, `huggingface`, `ghidra`, `blender`, `context7`, `time`, `serena`, `jupyter`, `playwright`, `paypal`
- 기능 유사 서버 제외 (서버 21곳): `notion`, `heroku`, `dockerhub`, `chroma`, `pinecone`, `atlassian`, `google-secops`, `google-gti`, `postman`, `monday`, `todoist`, `neo4j-data-modeling`, `neo4j-aura`, `aws-iam`, `aws-eks`, `aws-cloudwatch`, `huggingface`, `ghidra`, `blender`, `context7`, `time`

## 전체 (도구 460개, 서버 25곳)

- 추출 열 SHA-256 `3d7cd963375108a463289611544fbb7ceeb7f8322ca91ac61f4098eab796fe6e` (09 출력 `B.sets.all.draws_sha256`과 같음)

| 쌍 | X − Y | 점 추정 (%p, 차/n) | 서버 부트스트랩 95% (%p) | 하한 (차/도구 합) | 상한 (차/도구 합) | 반복 중 d < 0 · d = 0 · d > 0 | 구간이 0을 포함 |
|---|---|---|---|---|---|---|---|
| 1 (본문) | (나) − Cisco | 22.8 (105/460) | [13.5, 34.1] | 70/520 | 146/428 | 0 · 0 · 10000 | 아니오 |
| 2 (본문) | (나) − MCP-Shield | 15.0 (69/460) | [8.1, 23.2] | 38/470 | 101/435 | 0 · 0 · 10000 | 아니오 |
| 3 (본문) | (나) − 정규식 기준선 | 10.4 (48/460) | [4.1, 18.7] | 18/441 | 89/476 | 0 · 0 · 10000 | 아니오 |
| 4 (본문) | (나) − (가) | 10.4 (48/460) | [4.1, 18.7] | 18/441 | 89/476 | 0 · 0 · 10000 | 아니오 |
| 5 | (가) − Cisco | 12.4 (57/460) | [6.9, 19.4] | 31/451 | 79/407 | 0 · 0 · 10000 | 아니오 |
| 6 | (가) − MCP-Shield | 4.6 (21/460) | [0.2, 9.2] | 1/453 | 43/465 | 169 · 48 · 9783 | 아니오 |
| 7 | (가) − 정규식 기준선 | 0.0 (0/460) | [0.0, 0.0] | 0/475 | 0/509 | 0 · 10000 · 0 | 예 |
| 8 | 정규식 기준선 − Cisco | 12.4 (57/460) | [6.9, 19.4] | 31/451 | 79/407 | 0 · 0 · 10000 | 아니오 |
| 9 | 정규식 기준선 − MCP-Shield | 4.6 (21/460) | [0.2, 9.2] | 1/453 | 43/465 | 169 · 48 · 9783 | 아니오 |
| 10 | MCP-Shield − Cisco | 7.8 (36/460) | [2.9, 14.1] | 13/448 | 56/396 | 1 · 1 · 9998 | 아니오 |

## 기능 유사 서버 제외 (도구 368개, 서버 21곳)

- 추출 열 SHA-256 `e310b46ff0b72241857ed2b6660cac241f2b105a28d33f22231ebc5dc3a176e1` (09 출력 `B.sets.excluding_similar.draws_sha256`과 같음)

| 쌍 | X − Y | 점 추정 (%p, 차/n) | 서버 부트스트랩 95% (%p) | 하한 (차/도구 합) | 상한 (차/도구 합) | 반복 중 d < 0 · d = 0 · d > 0 | 구간이 0을 포함 |
|---|---|---|---|---|---|---|---|
| 1 (본문) | (나) − Cisco | 22.8 (84/368) | [11.8, 36.2] | 39/330 | 123/340 | 0 · 0 · 10000 | 아니오 |
| 2 (본문) | (나) − MCP-Shield | 15.2 (56/368) | [7.8, 24.5] | 28/358 | 100/408 | 0 · 0 · 10000 | 아니오 |
| 3 (본문) | (나) − 정규식 기준선 | 12.2 (45/368) | [4.4, 22.2] | 16/363 | 74/333 | 0 · 0 · 10000 | 아니오 |
| 4 (본문) | (나) − (가) | 12.2 (45/368) | [4.4, 22.2] | 16/363 | 74/333 | 0 · 0 · 10000 | 아니오 |
| 5 | (가) − Cisco | 10.6 (39/368) | [5.4, 17.8] | 16/298 | 67/377 | 0 · 0 · 10000 | 아니오 |
| 6 | (가) − MCP-Shield | 3.0 (11/368) | [0.3, 5.9] | 1/333 | 24/409 | 93 · 81 · 9826 | 아니오 |
| 7 | (가) − 정규식 기준선 | 0.0 (0/368) | [0.0, 0.0] | 0/368 | 0/368 | 0 · 10000 · 0 | 예 |
| 8 | 정규식 기준선 − Cisco | 10.6 (39/368) | [5.4, 17.8] | 16/298 | 67/377 | 0 · 0 · 10000 | 아니오 |
| 9 | 정규식 기준선 − MCP-Shield | 3.0 (11/368) | [0.3, 5.9] | 1/333 | 24/409 | 93 · 81 · 9826 | 아니오 |
| 10 | MCP-Shield − Cisco | 7.6 (28/368) | [1.8, 15.5] | 7/392 | 59/381 | 22 · 10 · 9968 | 아니오 |


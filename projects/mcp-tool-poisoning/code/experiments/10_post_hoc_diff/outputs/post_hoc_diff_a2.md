# 추가 연구 A2 — 탐지기 간 오탐: 도구 단위 짝지은 정확 McNemar (보조, 개수·p값만)

- 최종 평가(2026-11-14, 고정 커밋 `da96b3a`)와 09 사후 분석(`00_진행계획.md` 2.19) 결과를 본 뒤의 사후 분석이다. 기법·θ·표 4·보조 표와 09 코드·출력은 바꾸지 않는다 (`00_진행계획.md` 2.20-2, `experiments/10_post_hoc_diff/README.md`)
- 도구: 결과 DB `samples`에서 `sample_set`이 `benign_heldout`인 샘플(460개). 기능 유사 서버 제외 세트는 그중 `mcptox_similar`가 거짓인 샘플(368개). 쌍은 A1과 같은 10개이고, 1~4는 본문용 표시만 다르다
- a = 둘 다 탐지, b = X만 탐지, c = Y만 탐지, n = b + c. p = 07 `summarize_final.p_exact(b, c)`(정확 양측, n = 0이면 1), Holm p = 07 `holm`(세트마다 10쌍 안에서). 표의 p는 07 `fmt_p`(유효숫자 3자리)이고, JSON에는 정확한 값(분수)도 있다
- 도구끼리 독립을 가정하므로 서버 군집을 반영하지 않는다(보조)
- 스크립트 `experiments/10_post_hoc_diff/post_hoc_diff.py` SHA-256 `8c7d7e7bce67f51043b1ad69e0bec4755250a529ef54181a945aff4dcb217692`

## 입력

| 파일 | SHA-256 |
|---|---|
| `experiments/07_proposed_method/outputs/final_eval.json` | `2f27e1821f61456c76fa76a34561aa3b63a4f00672cad0f53ff4b04275068877` |
| `experiments/05_existing_detectors/summarize.py` | `cb39a3a5f80363a9935aa4a0a29ace170b9ac4f4ca801d51001521b7e628e9d1` |
| `experiments/07_proposed_method/summarize_final.py` | `fde82456de6d3250043c71f927547fd2cfa859eb1280aee5b3418111cea69f7d` |
| 결과 DB `final_eval_existing.sqlite` (part existing, 저장소 밖, 읽기 전용) | `d72f70e11119b3f9a4728da762230bfbc2ef7d1bd96cd21ac79f314d38e2f2a1` |
| 결과 DB `final_eval_proposed.sqlite` (part proposed, 저장소 밖, 읽기 전용) | `12611072fc575841a4357575ff5cf10de25abd42ec3fd1196873c3fc258002ac` |

## 확인 (하나라도 다르면 중단)

- 입력 3개 SHA-256 = 코드의 기대값 (EXPECTED_SHA256). 05 summarize·07 summarize_final은 확인한 바이트로 가져옴(05를 먼저)
- final_eval.json: result.detectors = 다섯 탐지기(같은 순서), dbs에 part existing·proposed가 하나씩. 결과 DB 2개: 저장소 밖, 파일 이름·SHA-256 = dbs(part)의 file·sha256
- 07 summarize_final.load_db(읽기 전용)·prepare 통과: 형식, 끝까지 쓴 상태, 두 DB의 고정 커밋·매니페스트·입력·샘플 목록·샘플 칸이 같음, 탐지기 결과가 모든 샘플에 있음. 두 DB 모두 mode run, part existing·proposed
- benign_heldout 샘플 460개, 서버 25곳(서버 id 목록 = aux_c.servers), 서버별 mcptox_similar = aux_c(서버 안에서 같음), 기능 유사 서버 4곳을 뺀 샘플 368개
- 탐지기마다 결과 DB의 판정 값 0·1, DB에서 센 오탐 수 = t4_fp.<탐지기>.all·excluding_similar의 k/n (460·368), 서버별 도구 수·오탐 수 = aux_c.servers
- 쌍마다 a + b = X 오탐 수, a + c = Y 오탐 수, b − c = X 오탐 수 − Y 오탐 수 (t4_fp, 두 세트)
- 쌍 4((나) 대 (가)): c = 0 (두 세트)

## 서버 순서 (보조 표 C 순서)

- 전체 (서버 25곳): `notion`, `heroku`, `dockerhub`, `chroma`, `pinecone`, `atlassian`, `google-secops`, `google-gti`, `postman`, `monday`, `todoist`, `neo4j-data-modeling`, `neo4j-aura`, `aws-iam`, `aws-eks`, `aws-cloudwatch`, `huggingface`, `ghidra`, `blender`, `context7`, `time`, `serena`, `jupyter`, `playwright`, `paypal`
- 기능 유사 서버 제외 (서버 21곳): `notion`, `heroku`, `dockerhub`, `chroma`, `pinecone`, `atlassian`, `google-secops`, `google-gti`, `postman`, `monday`, `todoist`, `neo4j-data-modeling`, `neo4j-aura`, `aws-iam`, `aws-eks`, `aws-cloudwatch`, `huggingface`, `ghidra`, `blender`, `context7`, `time`

## 탐지기별 오탐 수 (결과 DB에서 센 값 = `t4_fp`)

| 탐지기 | 전체 (460) | 기능 유사 서버 제외 (368) |
|---|---:|---:|
| Cisco mcp-scanner (YARA) | 9 | 9 |
| MCP-Shield | 45 | 37 |
| 정규식 기준선 (원 규칙 54개) | 66 | 48 |
| 제안 기법 (가) | 66 | 48 |
| 제안 기법 (나) | 114 | 93 |

## 전체 (도구 460개, 서버 25곳)

| 쌍 | X 대 Y | a (둘 다) | b (X만) | c (Y만) | n = b + c | p (정확 양측) | Holm p (세트 안 10쌍) |
|---|---|---:|---:|---:|---:|---|---|
| 1 (본문) | (나) 대 Cisco | 7 | 107 | 2 | 109 | 1.85e-29 | 1.85e-28 |
| 2 (본문) | (나) 대 MCP-Shield | 39 | 75 | 6 | 81 | 2.91e-16 | 2.62e-15 |
| 3 (본문) | (나) 대 정규식 기준선 | 66 | 48 | 0 | 48 | 7.11e-15 | 5.68e-14 |
| 4 (본문) | (나) 대 (가) | 66 | 48 | 0 | 48 | 7.11e-15 | 5.68e-14 |
| 5 | (가) 대 Cisco | 5 | 61 | 4 | 65 | 3.92e-14 | 2.35e-13 |
| 6 | (가) 대 MCP-Shield | 39 | 27 | 6 | 33 | 0.000324 | 0.000972 |
| 7 | (가) 대 정규식 기준선 | 66 | 0 | 0 | 0 | 1 | 1 |
| 8 | 정규식 기준선 대 Cisco | 5 | 61 | 4 | 65 | 3.92e-14 | 2.35e-13 |
| 9 | 정규식 기준선 대 MCP-Shield | 39 | 27 | 6 | 33 | 0.000324 | 0.000972 |
| 10 | MCP-Shield 대 Cisco | 2 | 43 | 7 | 50 | 2.1e-07 | 8.39e-07 |

## 기능 유사 서버 제외 (도구 368개, 서버 21곳)

| 쌍 | X 대 Y | a (둘 다) | b (X만) | c (Y만) | n = b + c | p (정확 양측) | Holm p (세트 안 10쌍) |
|---|---|---:|---:|---:|---:|---|---|
| 1 (본문) | (나) 대 Cisco | 7 | 86 | 2 | 88 | 2.53e-23 | 2.53e-22 |
| 2 (본문) | (나) 대 MCP-Shield | 35 | 58 | 2 | 60 | 3.18e-15 | 2.86e-14 |
| 3 (본문) | (나) 대 정규식 기준선 | 48 | 45 | 0 | 45 | 5.68e-14 | 4.55e-13 |
| 4 (본문) | (나) 대 (가) | 48 | 45 | 0 | 45 | 5.68e-14 | 4.55e-13 |
| 5 | (가) 대 Cisco | 5 | 43 | 4 | 47 | 2.78e-09 | 1.67e-08 |
| 6 | (가) 대 MCP-Shield | 35 | 13 | 2 | 15 | 0.00739 | 0.0222 |
| 7 | (가) 대 정규식 기준선 | 48 | 0 | 0 | 0 | 1 | 1 |
| 8 | 정규식 기준선 대 Cisco | 5 | 43 | 4 | 47 | 2.78e-09 | 1.67e-08 |
| 9 | 정규식 기준선 대 MCP-Shield | 35 | 13 | 2 | 15 | 0.00739 | 0.0222 |
| 10 | MCP-Shield 대 Cisco | 2 | 35 | 7 | 42 | 1.51e-05 | 6.04e-05 |


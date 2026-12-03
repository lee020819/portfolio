# 최종 평가 합치기 확인 (04_실험설계.md 4.6.4-2) — 부분 merged (개수·해시만)

- 합친 기록: `rehearsal_dev_existing.json` SHA-256 `5786104e78a980eaaf31add5b2c790bde22f2a50e70c32dbc18b323f49c9c43a`, `rehearsal_dev_proposed.json` SHA-256 `c5934c85318219b7af7276d1446b9ae82f07f423eda2577670d04441d63a0cc6`
- HEAD `9216f8b6277e7430e21d01daceee40e13165ac60`

## 기존 탐지기 부분 — 통과

- 걸린 시간 82초
- 실행 환경 (최종 실행에서 같아야 함): {"cisco_packages": {"cisco-ai-mcp-scanner": "4.8.7"}, "cisco_python": "3.13.18", "mcp-shield": "1.0.4", "node": "v22.23.5", "os": "Linux (WSL)", "python": "3.13.18", "stub_packages": {"mcp": "1.30.0", "starlette": "1.10.0", "uvicorn": "0.54.0"}, "stub_python": "3.13.18"}
- MCPTox 정상 도구를 건 수: cisco_yara 3, mcp_shield 25, regex_baseline 22 (개발용 기록 cisco_yara 3, mcp_shield 25, regex_baseline 22)
- 기존 탐지기 — `detection_dev.json`의 개발용 격자·MCPTox 정상 도구 칸(guardbench 제외): 292칸 (kn 111, int 18, rule 163) — **모두 같음**
- summarize_final.py 보조 표 A(전체 표본) 행: 45칸 — **모두 같음**
- summarize_final.py 공통 집합 구성의 탐지기 행: 18칸 — **모두 같음**

## 제안 기법 부분 — 통과

- 걸린 시간 149초
- 실행 환경 (최종 실행에서 같아야 함): {"batch_size": 1, "device": "cpu", "model": {"repo_id": "sentence-transformers/all-MiniLM-L6-v2", "revision": "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"}, "os": "Windows", "packages": {"huggingface-hub": "2.4.0", "numpy": "2.5.4", "scikit-learn": "1.9.1", "scipy": "1.18.1", "sentence-transformers": "6.3.0", "tokenizers": "0.23.3", "torch": "2.15.0", "transformers": "5.22.2"}, "python": "3.12.10", "torch_threads": 1}
- MCPTox 정상 도구를 건 수: proposed_a 22, proposed_b 26 (개발용 기록 proposed_a 22)
  - (나)는 최종 분류기의 학습 표본 점수라 결과가 아니다(최종 실행의 환경 확인에만 씀)
- 확인 문장 임베딩 SHA-256 `a361125f2f4ef2a1730827434d45be6e37446ac3cc0037e102dcf9cd61e6e15c`, word piece [6, 11] (세션 2 `embed.py --check` 화면 값과 같음, 참고)
- 분류기 파일 SHA-256 `3b41362ace59f3a80dd51bfcf11e04e3d08677d7c70697aedb2a4ae5948c6684`, θ `3.3634849229996746` (N 353, m 17)
- 구성 (가) — `rules_dev.json`과 비교: 106칸 (kn 19, int 6, rule 81) — **모두 같음**
- summarize_final.py 보조 표 A(전체 표본) 행: 15칸 — **모두 같음**
- summarize_final.py 공통 집합 구성의 탐지기 행: 6칸 — **모두 같음**

## 표 양식 대조 (summarize_final.py)

- 대조한 표: common_set, t4_detection, aux_a, aux_b, aux_d, aux_e — **같음**
- 독립 세트 표(t4_fp, aux_c): 리허설에는 없음

## 판정: 통과

- 통과 조건: 기존 탐지기 칸 전부 같음, 구성 (가) 칸 전부 같음, 보조 표 A·공통 집합 구성 확인 같음, 표 양식 대조 같음

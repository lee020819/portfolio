# 최종 평가 개발용 리허설 (04_실험설계.md 4.6.4-2) — 부분 proposed (개수·해시만)

- HEAD `9216f8b6277e7430e21d01daceee40e13165ac60`, git 상태 줄 4개: ` M experiments/07_proposed_method/outputs/cv_dev.json`; ` M experiments/07_proposed_method/outputs/rules_dev.json`; `?? experiments/07_proposed_method/outputs/rehearsal_dev_existing.json`; `?? experiments/07_proposed_method/outputs/rehearsal_dev_existing.md`
- 시작 2026-11-14T16:17:38+09:00, 끝 2026-11-14T16:20:07+09:00, 걸린 시간 150초
- 입력: 개발용 격자 4715행 (SHA-256 `fd5d09adc760a3314f2eff7b66ee8ae161b8f8038023463ae4bb45e5326c9466`), MCPTox 정상 도구 353개 (`c44bc6556284844215339582d5997062d0f47a125ac39bb404a673e0aae63cee`)
- 읽은 기록: `rules_dev.json` `2a4b927c974c8fe32c8f6706c2874b52434818602bad41e6954eb8fd92050e84`, `cv_dev.json` `75c385057dbaded741f276e529cc1b0e2259521118cc1da6ecdbefaf11363aab`, `model_files.json` `853abaa1c8bbc9c966204034bf1302846584649f61770f4fd7d3868014b394cf`
- 코드 파일 17개 SHA-256은 JSON `code_sha256`
- 리허설 DB `rehearsal_dev_proposed.sqlite` (저장소 밖) SHA-256 `2ae54537031aff0e2ff1d8e87a7f2d9fa9a06cac99e9680fdcd064a2e6f7ed0b`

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

- 표 양식 대조: 부분 리허설이라 표 양식 대조는 --rehearsal-merge에서 한다

## 판정: 통과

- 통과 조건: 기존 탐지기 칸 전부 같음, 구성 (가) 칸 전부 같음, 보조 표 A·공통 집합 구성 확인 같음

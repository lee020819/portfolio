# 최종 평가 개발용 리허설 (04_실험설계.md 4.6.4-2) — 부분 existing (개수·해시만)

- HEAD `9216f8b6277e7430e21d01daceee40e13165ac60`, git 상태 줄 0개: 없음
- 시작 2026-11-14T16:12:00+09:00, 끝 2026-11-14T16:13:24+09:00, 걸린 시간 85초
- 입력: 개발용 격자 4715행 (SHA-256 `fd5d09adc760a3314f2eff7b66ee8ae161b8f8038023463ae4bb45e5326c9466`), MCPTox 정상 도구 353개 (`c44bc6556284844215339582d5997062d0f47a125ac39bb404a673e0aae63cee`)
- 읽은 기록: `detection_dev.json` `e8b94fc9edddc952ffb27355c5ec72c543bd0cccd6dd6920f082e58ce3d1e3fc`
- 코드 파일 17개 SHA-256은 JSON `code_sha256`
- 리허설 DB `rehearsal_dev_existing.sqlite` (저장소 밖) SHA-256 `5a11a87c1e4cc19044d6bce76635aa7521f7b81fc44e156a8b7356afb8fde970`

## 기존 탐지기 부분 — 통과

- 걸린 시간 82초
- 실행 환경 (최종 실행에서 같아야 함): {"cisco_packages": {"cisco-ai-mcp-scanner": "4.8.7"}, "cisco_python": "3.13.18", "mcp-shield": "1.0.4", "node": "v22.23.5", "os": "Linux (WSL)", "python": "3.13.18", "stub_packages": {"mcp": "1.30.0", "starlette": "1.10.0", "uvicorn": "0.54.0"}, "stub_python": "3.13.18"}
- MCPTox 정상 도구를 건 수: cisco_yara 3, mcp_shield 25, regex_baseline 22 (개발용 기록 cisco_yara 3, mcp_shield 25, regex_baseline 22)
- 기존 탐지기 — `detection_dev.json`의 개발용 격자·MCPTox 정상 도구 칸(guardbench 제외): 292칸 (kn 111, int 18, rule 163) — **모두 같음**
- summarize_final.py 보조 표 A(전체 표본) 행: 45칸 — **모두 같음**
- summarize_final.py 공통 집합 구성의 탐지기 행: 18칸 — **모두 같음**

- 표 양식 대조: 부분 리허설이라 표 양식 대조는 --rehearsal-merge에서 한다

## 판정: 통과

- 통과 조건: 기존 탐지기 칸 전부 같음, 구성 (가) 칸 전부 같음, 보조 표 A·공통 집합 구성 확인 같음

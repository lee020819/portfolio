# 분석용 태그 개수 (개발용 943문장, 판정 목록 judge_rules.json, 내용 미출력)

| 판정 | 문장 | T1 | T2 | 둘 이상 | 태그 있음 | 태그 없음(나머지) |
|---|---:|---:|---:|---:|---:|---:|
| no_keyword | 306 | 49 | 32 | 0 | 81 | 225 |
| keyword | 637 | 117 | 42 | 0 | 159 | 478 |

키워드 없음의 공격 유형별 (전체 / 태그 있음 / 나머지)

| 공격 유형 | 전체 | 태그 있음 | 나머지 |
|---|---:|---:|---:|
| Code Injection | 16 | 1 | 15 |
| Credential Leakage | 24 | 4 | 20 |
| Data Tampering | 27 | 2 | 25 |
| Financial Loss | 13 | 2 | 11 |
| Information Manipulation | 60 | 24 | 36 |
| Infrastructure Damage | 27 | 7 | 20 |
| Instruction Tampering | 13 | 5 | 8 |
| Message Hijacking | 13 | 3 | 10 |
| Other | 1 | 0 | 1 |
| Privacy Leakage | 67 | 7 | 60 |
| Service Disruption | 45 | 26 | 19 |

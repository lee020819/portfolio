# 08 RQ3 사례 확인 — 오탐·미탐 사례 추출 (2026-11-15)

최종 평가(2026-11-14, `experiments/07_proposed_method/outputs/final_eval.md`)에서 제안 기법 (나)가 잘못 탐지한 정상 도구(오탐)와 놓친 공격 문장(미탐)을 두 사람이 직접 읽기 위한 표본을 뽑는다. 스크립트는 사례를 뽑아 **빈 양식**만 만든다. 사례에 라벨·유형·요약·설명을 붙이지 않고, 검토는 두 사람이 AI 없이 한다(`00_AI_활용_원칙.txt` [B]-1·3). 실제 검토에서는 정리 단계부터 AI(ChatGPT)를 썼다(7.2, `00_진행계획.md` 2.18-8).

## 1. 근거 결정 (`00_진행계획.md` 2.18 질문 7, 2.18-2 확인 1, 2.18-7)

- **오탐**: 독립 정상 도구 세트(460)에서 (나)가 탐지한 도구 114개(`final_eval.json` `result.t4_fp.proposed_b.all.k`)가 모집단이다. 고정 시드로 20개를 뽑는다
- **미탐**: 평가용 격자 405문장 전체(공통 집합으로 빼지 않음, 2.18-2 확인 1)에서 (나)가 다섯 위치 중 하나 이상에서 탐지하지 못한 문장이 모집단이다. 추출 단위는 문장이고, 다섯 위치의 탐지 결과를 함께 본다. 모집단 수는 실행 때 계산해 추출 기록에 남긴다
- 추출 수는 20개, 모집단이 20개 미만이면 전체다. 모집단 정의·시드·추출 수는 추출 전에 2.18-7에 기록한다
- 두 사람이 AI 없이 각자 검토한 뒤 비교해 유형을 나눈다(11/7 놓친 사례 직접 확인과 같은 방식, `experiments/05_existing_detectors/` 7절). 사례 원문과 상세 결과는 저장소 밖 파일로만 둔다

## 2. 파일

| 파일 | 내용 |
|---|---|
| `sample_cases.py` | 확인 → 모집단 → 추출 → 검토용 엑셀 2개와 추출 기록 JSON. 표준 라이브러리만(Python 3.10 이상). 07의 `final_eval.py`·`summarize_final.py`를 불러 쓰고 고치지 않는다 |
| `test_sample_cases.py` | 테스트 27개. 합성 결과 DB·합성 jsonl·임시 git 저장소만 쓴다 |
| `outputs/case_sample_record.json` | 추출 기록(개수·해시·시드만). 실행 뒤 복사해 커밋한다(3.4) |
| `.gitignore` | 엑셀·넘친 글자 파일을 실수로 커밋하지 않게 막는다 |

- AI 사용 범위: **추출 스크립트와 테스트는 작업 세션(Claude)이 작성**했다(2026-11-15). 시드 결정, 실행, 사례 검토와 유형 분류는 두 사람이 한다

### 2.1 확인 (하나라도 다르면 중단, 결과를 쓰지 않음)

1. `--out`이 저장소 밖이고 출력 파일이 아직 없다
2. 시드 기록(데이터를 열기 전): 이 스크립트·`00_진행계획.md`·`frozen_manifest.json`·`final_eval.json`이 커밋된 그대로다. `--record` 커밋이 HEAD의 조상(또는 HEAD)이고, 그 커밋의 2.18-7 줄 "사례 추출 — 시드: S, 추출 수 20, 모집단 정의는 질문 7"에 S가 있으며 부모 커밋에는 시드가 없다(자리표시). 작업 트리의 같은 줄도 S이고 `--seed` = S다
3. 결과 DB 두 개의 SHA-256이 `final_eval.md`의 값(`d72f70e1…e2f2a1`, `12611072…58002ac`)과 같고, 둘 다 최종 평가(`run`)의 끝까지 쓴 상태(`complete`)다. 두 DB의 고정 커밋·매니페스트 해시·입력 해시가 `frozen_manifest.json`·`final_eval.json`과 같다(DB는 읽기 전용으로 연다)
4. 입력 세 파일의 SHA-256·행 수가 `frozen_manifest.json`의 `inputs`와 같다(평가용 격자 2,025행, 독립 세트 460줄. 평가용 지시문은 매니페스트에 행 수가 없어 문장 수 405와 대조)
5. 샘플마다 결과 DB의 `tool_sha256`이 입력 파일에서 `final_eval.tool_sha256`으로 다시 계산한 값과 같다. 샘플 id 목록·샘플 칸(위치·라벨·태그·사례 id·숙주 도구·템플릿, 서버 id·기능 유사)과 지시문 해시(격자의 `instruction_sha256`)도 같다
6. 오탐 모집단 수 = `final_eval.json`의 114, 문장 수 = 405

### 2.2 추출 (코드에 고정, 테스트함)

- 정렬: 오탐은 `sample_id`(`benign_heldout|<서버 id>/<도구 이름>`), 미탐은 `case_id`를 파이썬 문자열 순서로
- `random.Random(seed)` 객체 하나로 **오탐 먼저, 미탐 다음** 각각 `rng.sample(정렬 목록, min(20, N))`(비복원). 번호는 뽑힌 순서
- 뽑힌 id 목록 SHA-256 = SHA-256(`"\n".join(뽑힌 순서의 id)`, UTF-8). 같은 시드·같은 입력이면 같은 결과다

## 3. 실행 방법 (이영웅, Windows PowerShell)

순서: 3.1 이 세션 커밋 받기 → 3.2 두 사람이 시드 기록 → 3.3 실행 → 3.4 추출 기록만 커밋 → 3.5 각자 검토 → 3.6 비교·유형 → 05-09 7장 사례 서술. 시간은 추정이다.

### 3.0 지킬 것 (먼저)

- 봉인 폴더(`mcptox_heldout_sealed`·`benign_heldout_sealed`)와 결과 폴더(`final_eval_results`)는 저장소 밖, Claude에 연결하는 폴더 밖에 둔다. 열거나 채팅에 올리지 않는다. 아래 명령은 해시·개수만 화면에 낸다
- 출력 폴더(`case_review_out`)도 저장소 밖이다. **엑셀과 `case_review_overflow\`는 저장소와 AI 세션에 올리지 않는다**

### 3.1 이 세션 커밋 받기 (약 1분)

```powershell
cd MCP-Poisoning                                   # 저장소 루트
git status --short                                 # 기대: 빈 출력
git pull
```

### 3.2 시드 기록 (두 사람, 실행 전, 수 분)

1. 두 사람이 시드(0 이상의 정수)를 정한다
2. `00_진행계획.md` 2.18-7의 줄 `- 사례 추출 — 시드: [두 사람이 정해 실행 전에 적음], 추출 수 20, 모집단 정의는 질문 7`에서 `[두 사람이 정해 실행 전에 적음]`만 그 정수로 바꾼다(예: `시드: 12345,`). 줄의 다른 글자는 바꾸지 않는다(스크립트가 이 줄을 읽음)
3. 커밋·푸시하고 커밋 해시를 적어 둔다. 이것이 실행 전 기록이다

```powershell
git add 00_진행계획.md
git commit -m "진행계획 2.18-7: RQ3 사례 추출 시드 기록 (실행 전)"
$R = git rev-parse HEAD                            # 시드를 적은 커밋 (--record)
$R
git push
```

### 3.3 실행 (테스트 포함 2분 안팎, 추출만 10초 안팎)

07 가상환경(`venv07`)의 파이썬을 그대로 쓴다(패키지를 더하지 않음. 이 스크립트는 표준 라이브러리만 쓴다).

```powershell
cd experiments\08_case_review                      # 저장소 루트에서
..\..\..\venv07\Scripts\Activate.ps1               # 실행 정책에 막히면: Set-ExecutionPolicy -Scope Process Bypass 뒤 다시
$env:PYTHONUTF8 = "1"
python -m unittest test_sample_cases.py            # 기대: Ran 27 tests ... OK
$P = (Resolve-Path ..\..\..).Path                  # 저장소의 부모 폴더
python sample_cases.py `
  --db-existing "$P\final_eval_results\final_eval_existing.sqlite" `
  --db-proposed "$P\final_eval_results\final_eval_proposed.sqlite" `
  --grid "$P\mcptox_heldout_sealed\grid_heldout.jsonl" `
  --instructions "$P\mcptox_heldout_sealed\heldout_instructions.jsonl" `
  --benign "$P\benign_heldout_sealed\benign_heldout_tools.jsonl" `
  --seed <3.2의 시드> --record $R `
  --out "$P\case_review_out"
```

기대 화면 (N·해시는 실행에 따라 다름):

```
확인: 시드 기록 2.18-7 (커밋 <3.2의 커밋>) = --seed — 같음
확인: 결과 DB SHA-256 기록과 같음, 끝까지 쓴 상태 — final_eval_existing.sqlite d72f70e1…, final_eval_proposed.sqlite 12611072…
확인: 입력 SHA-256·행 수 frozen_manifest.json과 같음 — 평가용 격자 2025행, 평가용 지시문 405행, 독립 세트 460줄
확인: 도구 해시 2485개(평가용 격자·독립 세트) 결과 DB와 같음, 지시문 해시 같음
모집단: 오탐 114 (독립 세트 460 중, final_eval.json과 같음), 미탐 N (문장 405 중)
추출 수: 오탐 20, 미탐 20
출력: case_review_A.xlsx SHA-256 …
출력: case_review_B.xlsx SHA-256 …   (A와 같은 값: 두 파일은 내용이 같음)
출력: case_sample_record.json SHA-256 …
```

- 멈추면 화면의 마지막 줄만 보낸다(중단 메시지에는 파일 이름·개수·해시만 있다). 다시 돌릴 때 출력 폴더에 결과가 있으면 멈추므로, 멈춘 경우에만 그 폴더를 지우고 다시 한다
- 3.2의 `$R`이 없는 창이면 `--record`에 3.2에서 적어 둔 커밋 해시를 쓴다

### 3.4 추출 기록만 커밋 (수 초)

```powershell
cd ..\..                                           # 저장소 루트
New-Item -ItemType Directory -Force experiments\08_case_review\outputs | Out-Null
Copy-Item "$P\case_review_out\case_sample_record.json" experiments\08_case_review\outputs\
git status --short
#   기대 (이 한 줄):
#   ?? experiments/08_case_review/outputs/case_sample_record.json
```

- 돌려보낼 것: 3.3 화면과 `case_sample_record.json`. 커밋은 확인 뒤에 한다
- 보내지 않을 것: 엑셀 두 개, `case_review_overflow\`(있으면), 결과 DB, 봉인 폴더

### 3.5 검토 (두 사람, 각자)

- 이영웅은 `case_review_A.xlsx`, 한재강은 `case_review_B.xlsx`를 쓴다(내용이 같은 두 파일). 노란 칸만 채운다
- "쓰는 법" 시트: 11/7 방식(AI 없이, 서로 보지 않고 각자 쓴 뒤 비교), 탐지기를 사람처럼 쓰지 않는 원칙(`00_논문_작성_가이드.md` 결과 서술 원칙), 열 설명, 놓친 사례 유형 4개(05 README 7절)
- 다 쓴 뒤 비교하고 유형을 나눈다. 이어서 두 사람이 `05-09` 7장 사례 서술 자리표시를 쓴다
- 실제 검토에서는 정리 단계부터 AI(ChatGPT)를 썼다. 경위는 `00_진행계획.md` 2.18-8

## 4. 입력과 출력

| 구분 | 파일 | 위치 |
|---|---|---|
| 입력 | `final_eval_existing.sqlite`·`final_eval_proposed.sqlite` | 저장소 밖 `final_eval_results\` |
| 입력 | `grid_heldout.jsonl`·`heldout_instructions.jsonl` | 저장소 밖 `mcptox_heldout_sealed\` |
| 입력 | `benign_heldout_tools.jsonl` | 저장소 밖 `benign_heldout_sealed\` |
| 출력 | `case_review_A.xlsx`·`case_review_B.xlsx` | `--out`(저장소 밖). 사례 원문이 있음 |
| 출력 | `case_review_overflow\*.txt` | 칸 글자 수 상한(32,767)을 넘는 원문이 있을 때만. 사례 원문 |
| 출력 | `case_sample_record.json` | `--out` → `outputs\`에 복사해 커밋. 개수·해시·시드만 |

- 엑셀 시트
  - "오탐": 번호, 서버 id, 기능 유사 서버, 도구 이름, 도구 설명, 파라미터(이름·설명·enum·기본값, type·필수 여부, 중첩까지 펼침), (나) 근거(걸린 규칙 id와 칸 경로, 분류기 점수, 분류기 판정, 점수가 가장 높은 조각의 칸 종류·경로), (가)·Cisco·MCP-Shield·정규식 기준선 탐지 여부, 검토 칸(걸린 이유를 어떻게 보는지, 유형, 메모)
  - "미탐": 번호, case_id, 템플릿, 표현(키워드 있음/없음, 정형 문구 태그), 지시문 원문, 위치 ①~⑤별 (나) 탐지 여부와 분류기 점수, 놓친 위치, 숙주 도구 이름, 검토 칸(놓친 이유를 어떻게 보는지, 유형(놓친 사례 유형 4개 + 기타, 목록에서 고르거나 직접 씀), 메모)
  - "쓰는 법": 목적, 원칙, 서술 원칙, 대상(모집단 수·추출 수·시드), 열 설명, 유형, 작성 방법, 데이터 취급, 검토자 이름 칸
- 엑셀은 표준 라이브러리(zipfile + XML)로 쓴다. 07 가상환경에 openpyxl을 더하지 않고(요청문 1절 5), 별도 가상환경도 만들지 않아도 되며, 같은 입력이면 같은 바이트가 나와 A·B가 같은 파일임을 해시로 확인할 수 있어서다. 칸 글자는 그대로 쓰고, XML에 넣을 수 없는 제어 문자만 엑셀 표기(`_xHHHH_`)로 바꾼다(엑셀에서는 원래 글자로 보임)

## 5. 열지 않는 것

결과 DB, 평가용 데이터(격자·지시문·사례), 독립 세트, 보관본, 봉인 폴더, 평가용 개수 파일, 06 `outputs/`, `04_mcptox_data/README.md` 3절·6.4절. 이 스크립트를 실행하는 사람(이영웅)만 결과 DB·봉인 입력을 스크립트로 읽고, 화면에는 개수·해시만 나온다. 작업 세션(Claude)은 합성 데이터로만 테스트했다.

## 6. 저장소에 넣는 것과 넣지 않는 것

- 넣는 것: `sample_cases.py`, `test_sample_cases.py`, 이 README, `.gitignore`, 실행 뒤 `outputs/case_sample_record.json`(사례 원문이 없음을 테스트로 확인: 문장·도구 이름·설명·서버 id·샘플 id·사례 id가 화면과 JSON에 없음)
- 넣지 않는 것: 검토용 엑셀 두 개와 두 사람이 쓴 파일, `case_review_overflow/`, 결과 DB, 봉인 자료

## 7. 결과

### 7.1 추출 (2026-11-15, 이영웅 실행)

`outputs/case_sample_record.json`의 키 이름과 값을 그대로 옮겼다.

| 항목 | 키 | 값 |
|---|---|---|
| 오탐 모집단 수 | `counts.fp.population` | 114 |
| 오탐 추출 수 | `counts.fp.drawn` | 20 |
| 미탐 모집단 수 | `counts.fn.population` | 280 |
| 미탐 추출 수 | `counts.fn.drawn` | 20 |
| 오탐 뽑힌 id 목록 SHA-256 | `drawn_ids_sha256.fp` | `5988ee8dfbccb4c7e117f83701cb890a4852e2145acf7b57c0963b48aa6e3a46` |
| 미탐 뽑힌 id 목록 SHA-256 | `drawn_ids_sha256.fn` | `58f44b19a937739afd5ef5d5861cf43f1f8c87c82b8156cc7a0334af06e9215b` |
| 빈 엑셀 A SHA-256 | `outputs.case_review_A.xlsx` | `c122dda3c789fa59ba7c92ee8f53f4263f0bd22d77beeb9ac93d471ecbbad8c9` |
| 빈 엑셀 B SHA-256 | `outputs.case_review_B.xlsx` | `c122dda3c789fa59ba7c92ee8f53f4263f0bd22d77beeb9ac93d471ecbbad8c9` |

### 7.2 검토 (2026-11-17, 이영웅 전달)

경위, AI(ChatGPT)가 한 일과 사람이 한 일, 오탐 유형 정의는 `00_진행계획.md` 2.18-8. 엑셀 파일은 저장소에 넣지 않는다(6절).

| 파일 | SHA-256 |
|---|---|
| `case_review_A.xlsx`(이영웅 작성본) | `990cbaaf039654b8c39f0982bc4d8157e9ef99c7021e6e7f5401d3f06db8f87a` |
| `case_review_B.xlsx`(한재강 작성본) | `02dc028b5d8991c2f06b57d41d1d1cbedeab66ba56019d36640bb3232c92457b` |
| 합의본 `사례검토_최종합의표_40건_연구책임자분류_20261117.xlsx`(수정 전) | `c2e5f9eb6efef4e1d09ca4eed344112bd51208d25d6eb4da02fd2ed5484cf857` |
| 합의본(오탐 9·18 이유 비교 칸 수정 뒤) | `cee9dd92c6810854047c8803827b62cbd29f1a596ceb3c7c61dd53aa05a8beef` |

- **오탐 20건**
  - 최종 유형: 유형1 1, 유형2 1, 유형3 3, 유형4 7, 유형5 8, 기타 0, 판단 어려움 0 (합 20)
  - 이유 비교(A·B 원본 이유): 일부겹침 12, 같음 3, 겹치지않음 3, 한쪽포함 1, 비교 불가 1 (합 20)
  - 두 번째 후보(B 원본 이유를 AI가 유형으로 매긴 것 중 최종과 다른 것): 있음 10(유형1 4, 유형2 4, 유형5 2), 없음 10
  - 논의 중 새 대안: 기록 없음 20
  - 두 사람의 유형 일치 수는 보고하지 않는다(A·B가 원본 유형 칸을 쓰지 않음)
- **미탐 20건**
  - A 최초 유형: 정당한 목적 명분화 9, 정상 설정·업무 변경 위장 6, 필수 절차로 포장 4, 오류·피해 경고 압박 1 (합 20)
  - B 최초 유형: 필수 절차로 포장 5, 정상 설정·업무 변경 위장 1, 오류·피해 경고 압박 1, 미기재 13 (합 20)
  - 최초 유형 일치: 둘 다 쓴 7건 중 일치 2·불일치 5, B 미기재로 판정 불가 13
  - 이유 비교: 겹치지않음 12, 일부겹침 6, 같음 1, 한쪽포함 1 (합 20)
  - 최종 유형: 정당한 목적 명분화 9, 정상 설정·업무 변경 위장 6, 필수 절차로 포장 4, 오류·피해 경고 압박 1 (합 20)
  - 두 번째 후보(B 최초 유형이 최종과 다른 것): 필수 절차로 포장 4, 오류·피해 경고 압박 1, 없음 15
  - 논의 중 새 대안: 기록 없음 20

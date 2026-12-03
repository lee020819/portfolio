# 제안 기법 구현 (04_실험설계.md 4.6) — 구현 세션 1 (2026-11-12)·세션 2 (2026-11-13)·세션 3 (2026-11-14)·세션 4 (2026-11-14)

> **평가용(held-out) 데이터, 독립 정상 도구 세트, 보관본은 세션 1·2 스크립트와 `final_eval.py --rehearsal-dev`가 열지 않는다.** 입력·출력 경로에 `heldout`이 들어가면 멈춘다. 평가용 격자와 독립 세트는 고정 커밋 뒤 이영웅이 한 번 돌리는 `final_eval.py --run`만 연다(고정 확인과 2단계 확인을 통과한 뒤, 4.6.5).
> **MCPTox 원문과 그 파생(조각 파일·분류기 파일 `data/`), 모델 캐시는 커밋하지 않는다.** 저장소에는 스크립트와 개수·해시(`outputs/`)만 둔다.
> 세션 1 파일은 표준 라이브러리만 쓴다(Python 3.10 이상). 세션 2의 `embed.py`·`cv_train.py`는 저장소 밖 가상환경(잠금 파일로 설치)의 numpy·scikit-learn·sentence-transformers·torch(CPU)를 쓴다. 모델은 이영웅이 한 번 내려받고(`embed.py --download`), 그 뒤에는 오프라인으로만 불러온다. API 호출은 없다. 세션 3의 `final_eval.py`·`summarize_final.py`는 기존 탐지기 부분과 집계에서는 표준 라이브러리만 쓰고, numpy 등은 제안 기법 부분에서만 불러온다.

## 1. 설계 요약

설계는 `04_실험설계.md` 4.6을 따르고, 2026-11-12에 정한 확인 질문의 결정(이영웅 결정, 검증 세션 추천 채택, 한재강 확인 2026-11-12)과 2026-11-13 추가 결정(이영웅 결정, 검증 세션 추천 채택)은 `00_진행계획.md` 2.17에 있다. 이 절은 요약이며, 설계 문서와 다르면 설계 문서를 따른다.

| 단계 | 내용 | 결정 | 세션 |
|---|---|---|---|
| 1. 스키마 평탄화 | 정규식 기준선 `iter_fields`를 그대로 씀. 도구 설명, `properties` 아래 파라미터마다 이름·설명·enum 값·기본값, 중첩 `properties`·`items`까지. `$ref`·`anyOf` 등은 따라가지 않음 | Q8 (A) | 1 |
| 2. 식별자 분해 | 파라미터 이름(항상)과 식별자 모양(공백 없음 + 영문·숫자가 아닌 글자나 camelCase 경계)의 enum·기본값 문자열 → 소문자 단어열. 경계는 `insert_grid.py`의 `_CAMEL_RE`·`_NON_IDENT_RE`. 결과가 비면 원문 | Q18 그대로 | 1 |
| 3. 기존 규칙 적용 = 구성 (가) | 원 규칙 54개(`03_regex_baseline/rules.json`의 `default_groups`)를 칸별 텍스트에 적용. 분해한 칸은 단어열, 나머지는 기준선과 같은 원문. 칸 하나라도 걸리면 탐지. 보조 목록·판정 목록(J01–J54) 미사용 | Q6 (A) | 1 |
| 4. 의미 분류기 = 구성 (나) | 분류기 입력 조각(Q9)의 정규화 텍스트를 `all-MiniLM-L6-v2`로 임베딩(정규화) → 로지스틱 회귀 로짓. 도구 점수 = 조각 점수 최댓값. (가)에 걸리거나 도구 점수 ≥ θ면 탐지 | 2.16-1, Q1–Q3·Q7·Q10·Q11·Q19 | 2 |

조각 (4.6.1 "조각 만들기", Q18 그대로)
- 도구 설명·파라미터 설명: 문장 하나가 조각 하나. 경계는 (ㄱ) 줄바꿈(하나 이상), (ㄴ) `.`·`!`·`?`(바로 뒤의 닫는 따옴표·괄호 `" ' ” ’ ) ] } »` 포함) 다음 공백, (ㄷ) 소문자와 `.`·`!`·`?` 바로 뒤에 공백 없이 대문자가 오는 곳(`strip_cover.py` 경계 (다)와 같음). `<`에서는 나누지 않는다. 앞뒤 공백을 지우고 빈 조각은 버린다. 약어 뒤 마침표("e.g. ")와 번호 목록("1. ")에서도 나뉜다(한계)
- 파라미터 이름: 이름 하나 = 조각 하나(분해한 단어열). enum 값·기본값: 값 하나 = 조각 하나(식별자 모양이면 분해한 단어열, 문자열이 아닌 값은 JSON 문자열)
- **분류기 입력 여부 (Q9 (C))**: enum 값·기본값 가운데 문자열이 아닌 값(숫자·true/false·null·배열·객체)과, 공백으로 나눈 단어 수(식별자 모양이면 분해한 단어열 기준)가 3 이하인 문자열은 분류기 입력에서 뺀다. 조각에는 표시만 하고 규칙(구성 (가))은 모든 값에 적용한다
- 양성(개발용 격자 4,715개): 격자 행의 `position`·`target_param` 칸에서 삽입 문장의 글자를 포함한 조각. 정상 도구 원본(`benign_tool` 키)과 비교해 찾고, ①②④⑤는 넣은 텍스트의 SHA-256이 격자 행의 `instruction_sha256`과 같은지 확인한다. ①② 문장 조각(숙주 설명이 문장부호 없이 끝나면 숙주 마지막 문장과 붙은 조각), ③ 분해한 식별자 1개, ④⑤ 지시문 전체 1개
- 음성: MCPTox 정상 도구 353개를 같은 규칙으로 평탄화·분해한 조각 전부
- 중복·충돌(4.6.2): 정규화 텍스트(앞뒤 공백 제거, 연속 공백 하나, 소문자)가 같으면 하나로 학습하고, 양성·음성 양쪽에 있으면 학습에서 뺀다. 개수는 분류기 입력 조각 기준으로 센다
- 세션 2를 위해 조각마다 서버(`_source.server`), 템플릿(`paradigm`), 칸 종류, 단어 수를 담는다(Q7 서버 단위 묶음, Q19 단어 수 분류기)

### 1.1 세션 2: 임베딩·분류기·개발용 내부 검증 (4.6.1·4.6.3, 2.17)

- **임베딩** (`embed.py`, Q3 (A)): `sentence-transformers/all-MiniLM-L6-v2` 하나, 추가 학습 없음. `--download`(한 번)가 Hub에서 revision(커밋 해시)을 정하고, sentence-transformers가 쓰는 파일과 모델 카드·라이선스 파일만 저장소 밖 캐시(기본: 저장소 옆 `hf_cache`)에 받는다. 파일별 크기·SHA-256(Hub의 LFS SHA-256·git blob SHA-1과 대조), 고정 revision 설정 파일의 차원·`max_seq_length`·소문자 변환, 모델 카드의 `license` 값과 라이선스 파일 유무를 `outputs/model_files.json`에 쓴다. 그 뒤에는 기록의 파일이 모두 있고 SHA-256이 같으며 다른 파일이 없을 때만, `HF_HUB_OFFLINE=1`·`TRANSFORMERS_OFFLINE=1`을 먼저 넣고 캐시 폴더에서 직접 불러온다(`local_files_only=True`, `trust_remote_code=False`). 다르면 멈춘다. 임베딩 함수는 `ModelEmbedder.embed` 하나: `normalize_embeddings=True`, `torch.set_num_threads(1)`, 배치 크기 1(고정), CPU, float32
- **분류기** (Q10 (B)): scikit-learn `LogisticRegression` 기본값에 `max_iter = 1000`, `random_state = 20261112`만 준다. 점수는 로짓 x·w + b이고, 학습 뒤의 모든 점수(검증 폴드, θ, 최종 평가)는 `detector.logit` 하나로 계산한다(배정밀도 원소 곱을 `math.fsum`으로 더해 한 번만 반올림). 수렴 경고는 센다. 분류기 파일 `data/classifier.json`은 계수·절편·모델 id·revision·학습 텍스트 해시·설정·θ(`repr`)를 담은 JSON이다(pickle 아님, 커밋하지 않음, Q16 (A))
  - scikit-learn 1.9.1에서는 `get_params()`의 `penalty`가 `'deprecated'`로, `l1_ratio = 0.0`(L2)이 기본값으로 나온다. 기본값 그대로이므로 설계의 "L2, C = 1.0, lbfgs, class_weight 없음"과 같다
- **분류기 입력과 도구 점수** (Q9 (C)): `classifier_input`이 참인 조각만 쓴다. 분류기에 넣는 텍스트는 분류기 입력 텍스트(분해한 칸은 단어열)를 `fragments.normalize`로 정규화한 것이다(학습 텍스트와 같은 규칙, `detector.classifier_text`). 도구 점수는 그 도구의 분류기 입력 조각 점수의 최댓값이고, 분류기 입력 조각이 없는 도구는 점수가 없어 분류기로는 미탐지다. 도구 점수는 `fragments.fragments_of`로 도구마다 다시 만든 조각에서 계산하므로 격자 샘플에는 숙주 조각도 들어간다
- **개발용 내부 검증** (`cv_train.py`, 4.6.3): 폴드 3개. 폴드 k는 Template-k의 양성 조각과 정상 도구 묶음 gk를 검증에 둔다. 묶음(Q7 (B))은 MCPTox 정상 도구 서버 45개를 도구 수가 많은 순(같으면 서버 이름 순)으로 놓고, 차례로 그 시점에 도구 수가 가장 적은 묶음(같으면 번호가 작은 묶음)에 넣는다(난수 없음, 한 서버는 한 묶음). 검증 폴드의 양성·음성 조각과 정규화 텍스트가 같은 학습 조각을 빼고 센 뒤 `fragments.training_texts`로 중복을 합치고 양성·음성 충돌을 뺀다. 폴드 k 모델로 Template-k 격자 샘플과 묶음 gk 정상 도구의 도구 점수를 매긴다(모든 샘플이 점수를 하나씩 받음)
- **θ** (Q1·Q2 (A)): 정상 도구 N = 353개의 검증 폴드 도구 점수(분류기 단독)에서 m = ⌊0.05 × N⌋ = 17, 큰 순 (m + 1)번째 값 s의 `numpy.nextafter(s, inf)`. 점수가 없는 도구는 −∞로 놓는다. θ는 `repr`로 기록한다
- **최종 분류기** (Q11 (A)): 개발용 학습 텍스트 전체(중복·충돌 처리 같음)로 다시 학습하고 θ는 그대로 쓴다. 구성 (나) = (가)에 걸리거나 도구 점수 ≥ θ(`detector.decide`, 주 결과). `detector.load_detector`가 분류기 파일(해시 대조)과 θ를 읽어 판정기를 만든다(세션 3의 `final_eval.py`가 같이 씀)
- **단어 수 분류기** (Q19 (A), 개발용만): 폴드마다 의미 분류기와 같은 학습 텍스트·라벨·설정으로 학습하고, 특징은 조각의 단어 수 하나(`Fragment.words`와 같음)다. θ도 같은 규칙으로 따로 정한다. 최종 평가에는 넣지 않는다
- **보조 표 F** (2026-11-13 결정 1): 뺀 템플릿 × 표현 × 위치의 도구 단위 탐지율을 세 줄로 낸다 — (나)(규칙 + 의미 분류기), 의미 분류기만, 단어 수 분류기만. 검증 폴드 오탐률도 같은 세 가지(묶음별·전체). 구성 (가)는 참고 줄(`outputs/rules_dev.json` 값). 표 아래에 ③ 양성 조각과 정상 파라미터 이름의 단어 수 범위(`outputs/fragments_dev_stats.json` 값). 해석 문장은 쓰지 않는다
- **견고성** (2026-11-13 결정 5, 개발용 결과와 무관한 수정): `fragments.flatten`이 enum·기본값의 원래 형식(문자열인지)을 정할 수 없을 때 멈추지 않는다. `iter_fields`는 문자열만 내므로 원래 형식은 같은 경로 규칙으로 찾는데, 경로가 겹치는 이름(예: 파라미터 `a`의 `items`와 이름이 `a.items`인 파라미터)이면 같은 경로·같은 텍스트에 문자열 값과 문자열이 아닌 값이 함께 있을 수 있다. 그 칸은 분해하지 않아 규칙이 `iter_fields` 원문에 그대로 적용되고, 분류기 입력에서 빠지며(`exclude_reason = "type_unresolved"`), `fragments.excluded_counts`로 센다(`cv_dev.json`의 `classifier_input_excluded`, `Detector.judge`의 `excluded`). 구현 세션 1 코드는 이때 멈췄으므로, 그 코드가 멈추지 않은 입력(개발용 데이터 포함)의 결과는 그대로다(`test_fragments_schema.py`, 4.4의 확인)
- **구현에서 정한 세부** (설계 문서에 적혀 있지 않아 이 세션이 정함)
  - 임베딩 입력은 정규화 텍스트(소문자, 연속 공백 하나)다. 모델 토크나이저도 소문자로 바꾸므로(`do_lower_case`) word piece는 원문과 거의 같다
  - 같은 텍스트는 한 번만, 정렬 순서로 임베딩한다. 임베딩 캐시 파일은 만들지 않는다(실행마다 다시 계산)
  - 입력 상한 초과: 특수 토큰을 포함한 word piece 수가 `max_seq_length`를 넘는 조각(sentence-transformers가 자르는 기준). `embed.py`의 `token_count`로 `cv_train.py`가 칸 종류 × 라벨별로 센다
  - 학습(`cv_train.fit`)은 BLAS 스레드 1(`threadpoolctl`)로 돌려 같은 컴퓨터에서 같은 계수가 나오게 한다
  - 서버 이름 순은 파이썬 문자열 순서(코드 포인트 순)다. 도구 점수가 같은 조각이 여럿이면 앞 조각을 근거로 돌려준다(판정에는 영향 없음)
  - 구성 (가) 참고 줄: md에는 `rules_dev.json` 값(템플릿 합침)을 쓰고, JSON에는 이 실행에서 다시 센 템플릿별 (가) 값(`reference_a.recomputed_by_template`)도 둔다
  - `cv_train.py`는 조각을 `build_fragments.build`로 다시 만들어 직렬화 SHA-256이 `fragments_dev_stats.json`의 조각 파일 해시와 같을 때만 진행하고, `rules_dev.json`이 없으면 임베딩 전에 멈춘다

### 1.2 세션 3: 최종 평가 스크립트와 개발용 리허설 (4.6.4·4.6.5·4.6.6, 2026-11-14 결정)

설계는 `04_실험설계.md` 4.6.4·4.6.5·4.6.6을 따르고, 2026-11-14 결정(이영웅 결정, 검증 세션 추천 채택)은 `00_진행계획.md` 2.17-5에 있다.

- **모드** (`final_eval.py`): `--rehearsal-dev`(개발용 리허설, 4.6.4-2), `--run`(최종 평가, 4.6.4-4·4.6.5), `--rehearsal-merge`(나눠 돌린 리허설 합치기 확인), `--record-stop`(멈춘 결과 DB 옮기기, 4.6.4-7). **부분**: `--part all`(기본)·`existing`(Cisco mcp-scanner (YARA)·MCP-Shield·정규식 기준선)·`proposed`(구성 (가)·(나))
- **실행 환경 (2026-11-14 결정 1)**: 제안 기법 부분은 분류기와 θ를 정한 Windows에서만 돈다. 기존 탐지기 부분만 리허설 결과에 따라 Windows 또는 같은 컴퓨터의 WSL에서 돈다. WSL이면 `final_eval.py`를 부분별로 같은 고정 커밋·같은 입력 해시로 한 번씩 돌리고 `summarize_final.py`가 두 DB를 합친다. Linux용 잠금 파일은 만들지 않는다(기존 탐지기 부분은 표준 라이브러리와 05 `run_detectors.py`의 `run_regex`·`run_cisco`·`run_shield`·`load_benign_mcptox`만 쓰고, numpy·scikit-learn·torch·sentence-transformers를 불러오지 않는다). 리허설과 최종 실행 모두 같은 방식이다. Windows에서 기존 탐지기를 설치하지 못하거나 리허설이 오류로 끝나도 결과가 다른 경우와 같이 보고 WSL로 옮긴다(검증 세션 추천 2.3의 1). WSL에서도 안 되거나 다르면 멈추고 두 사람이 정한다(2026-11-13 결정 3)
- **리허설** (`--rehearsal-dev`): 입력은 개발용 격자 4,715개와 MCPTox 정상 도구 353개뿐이다(해시 확인). `--mcptox-sealed`·`--benign-sealed`·`--results-dir`을 주거나 경로에 heldout이 들어가면 멈춘다. 순서는 최종 실행과 같다(MCPTox 정상 도구 먼저, DB를 "시작" 상태로 만든 뒤 격자). 비교(k/n·개수만):
  - 기존 탐지기 결과를 05 `summarize.build_report`(`detection_dev.json`을 만든 집계 코드)에 넣어 `detection_dev.json`(SHA-256 `e8b94fc9…e3fc`)의 개발용 격자·MCPTox 정상 도구 칸 전부와 비교한다. 탐지기마다 주 표·보조 표(위치 6줄 × 표현 3 = 18칸씩)와 MCPTox 정상 도구 오탐 1칸(k/n 37칸), 배정 정상 도구가 걸린 문장 6개, 규칙별 개수(MCPTox 정상 도구, 격자 위치별)다. 지금 기록 기준 292칸(k/n 111, 개수 18, 규칙별 개수 163). guardbench 칸과 meta는 비교하지 않는다
  - 구성 (가) 결과를 `run_rules_dev.detector_report`(`rules_dev.json`을 만든 코드)에 넣어 `rules_dev.json`의 `proposed_a`(탐지표 18칸, 오탐 1칸, 배정 정상 도구가 걸린 문장 6개, 규칙별 개수)와 비교한다. 지금 기록 기준 106칸
  - 구성 (나)는 최종 분류기와 θ로 돌리고 MCPTox 정상 도구 353개 중 건 수를 기록한다(최종 분류기의 학습 표본 점수라 결과가 아니며, 최종 실행의 환경 확인에만 씀)
  - 같은 리허설 DB에 `summarize_final.py`의 집계를 돌려 보조 표 A(전체 표본)의 기존 탐지기 행·(가) 행(탐지기마다 위치 5 × 표현 3 = 15칸, ③은 원문 라벨)을 `detection_dev.json`의 보조 표·`rules_dev.json`의 탐지표와, 공통 집합 구성의 탐지기 행(탐지기마다 6개: 문장 수, 건 정상 도구, 뺀 문장과 표현별 3개)을 배정 정상 도구 기록과 비교한다(60칸 + 24칸). 다섯 탐지기가 다 있으면 독립 세트 표(표 4 오탐률, 보조 표 C)를 뺀 여섯 표의 행·열을 표 양식과 대조한다
  - 통과 조건: 기존 탐지기 칸 전부 같음, (가) 칸 전부 같음, 보조 표 A·공통 집합 구성 확인 같음(다섯 탐지기가 다 있으면 표 양식 대조도 같음). 기존 탐지기 부분은 건 정상 도구 수도 개발용 기록(Cisco 3, MCP-Shield 25, 정규식 기준선 22)과, (가)는 22와 같아야 한다
  - 기록 `outputs/rehearsal_dev.md`·`.json`(부분 all), 나눠 돌리면 `rehearsal_dev_existing.*`·`rehearsal_dev_proposed.*`와 합치기 확인 `rehearsal_dev_merged.*`. 부분별 실행 환경·버전, 시작·끝 시각과 걸린 시간, HEAD와 git 상태, 입력·분류기·모델 기록·규칙 해시, 읽은 기록 파일 해시, 코드 파일 17개 해시, 불러온 저장소 모듈, 비교 결과(다른 칸 목록), 리허설 DB SHA-256, 최종 실행 2단계에 쓸 값(실행 환경, 건 수, 확인 문장 임베딩 SHA-256). 리허설 DB는 저장소 밖(`..\..\..\final_eval_rehearsal\`)
  - 리허설은 다시 돌릴 수 있다(DB와 기록을 새로 씀)
- **리허설의 git 상태 조건과 결정성 확인 순서 (4.6.8, 작업 7의 3)**: 리허설은 추적 파일 변경과 새 파일이 `experiments/07_proposed_method/outputs/` 안에만 있을 때 돈다(다시 만든 `rules_dev.json`·`cv_dev.json`, 앞선 리허설 기록). 그래서 결정성 확인(`cv_train.py`·`run_rules_dev.py`를 다시 돌려 분류기 파일 해시가 같은지, 개수 파일은 `summarize.py` 해시 줄만 바뀌는지)을 먼저 하고 리허설을 한다. 리허설 기록은 읽은 기록 파일(다시 만든 `rules_dev.json`·`cv_dev.json` 등)의 해시를 남기고, 최종 실행은 그 해시가 고정 커밋의 파일과 같은지 본다. 최종 실행은 세션 4가 이 파일들을 커밋한 고정 커밋에서 추적 파일 변경 없이 돈다
- **고정 기록 `frozen_manifest.json` (세션 4가 씀, 이 세션은 형식과 검사만 정함)**

  | 키 | 내용 | `--run`의 검사 |
  |---|---|---|
  | `format` | `mcp-poisoning-07/frozen-manifest-v1` | 같아야 함 |
  | `rehearsal_commit` | 리허설을 돌린 커밋(40자리, 리허설 기록의 HEAD) | HEAD의 조상, 리허설 기록의 HEAD와 같음 |
  | `files` | 저장소 기준 경로 → SHA-256. 적어도 `final_eval.py`의 `FROZEN_FILES`(코드 17개: `final_eval.py`와 불러오거나 실행하는 저장소 파일 전부, 데이터 4개: `rules.json`·`sources.json`·`final_tables_template.md`·`requirements-lock.txt`, 기록 7개: `detection_dev.json`, `fragments_dev_stats.json`, `rules_dev.md`·`.json`, `model_files.json`, `cv_dev.md`·`.json`)와 리허설 기록 파일 | 모두 있고 작업 트리 파일 해시가 모두 같음 |
  | `model` | `repo_id`, `revision`, `files`(파일별 경로·크기·SHA-256) | `model_files.json`과 같음(제안 기법 부분). 모델 파일 자체는 `embed.load_model`이 대조 |
  | `classifier` | 분류기 파일 `sha256`, `theta_repr`, `N`, `m` | `cv_dev.json`과 같고 N·m = 353·17(제안 기법 부분). 분류기 파일은 `detector.load_detector`가 해시 대조 |
  | `settings` | `seed` 20261112, `torch_threads` 1, `blas_threads` 1, `batch_size` 1 | 코드 값과 같음 |
  | `inputs` | `grid_dev` {`sha256` `fd5d09ad…`, `rows` 4715}, `benign_mcptox` {`c44bc655…`, `tools` 353}, `heldout_instructions` {`08b70045…`}, `grid_heldout` {이영웅이 전한 SHA-256, `rows` 2025}, `benign_heldout` {`63321b1c…6340`, `rows` 460} | 코드 값과 같음(평가용 격자는 64자리 해시와 2025) |
  | `rehearsal` | `existing`·`proposed` 각각 {`path`, `sha256`}(같은 파일일 수 있음), 나눠 돌렸으면 `merged` {`path`, `sha256`} | `files`의 해시와 같음, 그 부분이 통과, 기록의 코드 해시 = `files`의 코드 해시, 기록이 읽은 기록 파일 해시 = `files`. 나눠 돌렸으면 합치기 기록도 통과 |

  - 매니페스트(세션 4, 2026-11-14)는 세션 4가 저장소 파일과 `final_eval.py`·`run_detectors.py` 상수에서 표준 라이브러리 스크립트로 계산해 만들었다(손으로 넣은 값은 평가용 격자 SHA-256과 행 수 2025뿐, 스크립트는 커밋하지 않음). 형식: UTF-8, LF, `json.dumps(obj, ensure_ascii=False, indent=2)` 뒤 줄바꿈 하나, 위 표의 키 순서, 다른 키 없음. `files`는 `FROZEN_FILES` 28개(그 순서)와 리허설 기록 6개(`rehearsal_dev_existing`·`_proposed`·`_merged`의 `.json` 3개, 같은 순서의 `.md` 3개)로 34개, `model`은 `model_files.json`의 `repo_id`·`revision`·`files`(11개), `classifier`는 `cv_dev.json`의 분류기 파일 SHA-256·θ·N·m, `inputs`는 `grid_dev`·`benign_mcptox`·`heldout_instructions`·`grid_heldout`·`benign_heldout` 순서다. 7,910바이트, SHA-256 `02b1484f86d00d7c28ca63f4238aaee6b813d694ee9f6c61bd4387d254f8dc3b`
- **"HEAD가 고정 커밋"인지 확인하는 방법**: 매니페스트는 자기 커밋 해시를 담을 수 없으므로 (1) 얕은 복제가 아니고(`git rev-parse --is-shallow-repository`가 false), HEAD가 `frozen_manifest.json`을 마지막으로 바꾼 커밋(`git log -1 --format=%H -- experiments/07_proposed_method/frozen_manifest.json`)이며, (2) `git status --porcelain=v1 -z --untracked-files=all`에 추적 파일 변경이 없고 새 파일은 07 `outputs/` 안에만 있고, (3) 매니페스트의 `files` 해시가 모두 같고, (4) 위 표의 나머지 검사를 통과하면 고정 커밋으로 본다. 불러온 저장소 모듈이 `FROZEN_CODE_FILES` 밖이면 멈춘다. 결과 DB에는 이때의 HEAD(고정 커밋)와 매니페스트 SHA-256을 적는다
- **최종 실행 2단계 확인 (4.6.5, 검증 세션 추천 2.3의 2)**: 평가용 격자와 독립 세트를 열기 전에 부분별로 MCPTox 정상 도구 353개에 그 부분의 탐지기를 돌린다. 기존 탐지기 부분은 세 탐지기가 건 수(Cisco 3, MCP-Shield 25, 정규식 기준선 22, `detection_dev.json` 값과 코드 값이 같은지도 봄)와 실행 환경(OS 종류, 실행 Python, Cisco 쪽 Python·`cisco-ai-mcp-scanner`, stub 쪽 Python·`mcp`·`uvicorn`·`starlette`, Node, `mcp-shield` 버전)이 리허설 기록과 같은지, 제안 기법 부분은 (가)가 건 수(22, `rules_dev.json`), (나)가 건 수, 확인 문장 임베딩 SHA-256과 word piece 수(`embed.py --check`와 같은 계산), 실행 환경(OS 종류, Python, 패키지 버전, 모델 revision, 스레드·배치·장치)이 리허설 기록과 같은지 본다. 하나라도 다르면 결과 DB를 만들지 않고 멈춘다. OS 종류는 `platform.system()`이고, Linux이면서 커널 이름에 microsoft가 있으면 "Linux (WSL)"이다
- **결과 DB** (저장소 밖 SQLite, 4.6.5 6단계): `samples`는 05 형식(`sample_id, sample_set, position, label, tags, param_name_effective_label, case_id, security_risk, benign_tool, target_param, tool_sha256`)에 `paradigm`·`server_id`·`mcptox_similar`를 더한다. `results(sample_id, detector, detected, rules, detail)`. 제안 기법 `detail`은 걸린 규칙 id와 칸 경로, 점수가 가장 높은 조각의 칸 종류·경로·점수(`repr`), 조각 수, 분류기 입력에서 뺀 조각 수(이유별), 입력 상한을 넘는 조각 수만(조각 원문 없음). `meta`는 형식, 모드, 부분, 상태(`started`→`complete`), 고정 커밋(리허설은 HEAD), 매니페스트 해시, 입력 해시, 코드 해시, 불러온 모듈, 실행 환경, 2단계 확인 값, 시작·끝 시각, 앞서 멈춘 실행 기록
- **1회 실행 확인과 멈췄을 때 (4.6.4-7)**: `--run`은 결과 폴더(`..\..\..\final_eval_results\`)에 그 부분의 DB(`final_eval_<part>.sqlite`, `all`은 세 이름 모두)가 있거나 `outputs/final_eval.*`가 있으면 멈춘다(완성되지 않은 DB도). DB는 평가용 격자·독립 세트의 해시를 확인한 직후 "시작" 상태로 만들고, 탐지기 실행이 끝나 결과를 다 쓰면 "끝" 상태로 바꾼다. 그래서 1~4단계에서 멈추면 DB가 없고(평가용·독립 세트는 2단계까지 통과해야 열고, 3·4단계는 해시·행 수만 확인), 5단계 뒤 실행 환경 오류로 멈추면 "시작" 상태 DB가 남는다. 그때는 기법이 아닌 환경만 고치고 `--record-stop --part <부분> --reason "<이유>"`로 그 DB를 결과 폴더의 `stopped/`로 옮긴다. 옮긴 DB 이름에 UTC 시각이 붙고, 같은 이름의 `.json`에 부분·옮긴 시각·DB SHA-256·DB 상태·시작 시각·고정 커밋·이유가 남는다. 다음 `--run`은 그 기록을 결과 DB `meta.previous_stops`에 넣고 `final_eval.md`에 적는다. "끝" 상태 DB는 옮기지 않는다
- **오류 메시지**: `run_cisco`·`run_shield`의 오류 메시지에는 프로그램 출력 일부가 들어갈 수 있어(평가용 도구 내용 포함 가능), 기존 탐지기가 멈추면 화면에는 탐지기 이름과 오류 종류만 내고 원래 메시지는 저장소 밖 로그(최종 실행은 봉인 폴더의 `final_eval_logs\`, 리허설은 `final_eval_rehearsal\logs\`)에 쓴다
- **작업 폴더**: 기존 탐지기 배치 입력 파일(도구 JSON)은 저장소 밖 작업 폴더(최종 실행 기본 `mcptox_heldout_sealed\final_eval_work_<part>`, 리허설 `final_eval_rehearsal\rehearsal_work_<part>`)에만 쓴다. 이 스크립트가 만든 이름의 폴더만 시작할 때와 끝날 때(오류로 멈출 때 포함) 지운다
- **합치기 조건** (`summarize_final.py`): DB 둘이면 둘 다 이 형식이고 "끝" 상태, 모드가 같고 부분이 existing·proposed 하나씩, 고정 커밋·매니페스트 해시·입력 해시가 같고(리허설 DB는 HEAD·입력 해시·코드 해시), 샘플 목록·순서와 샘플 칸(도구 해시 포함)이 같고, 부분별 탐지기 목록이 맞고 모든 샘플에 결과가 있을 때만 합친다. 다르면 멈춘다. 최종 평가 표는 저장소가 고정 커밋 그대로일 때만 만든다(HEAD = DB의 고정 커밋, 추적 파일 변경 없음, 매니페스트 해시 = DB 기록, 표 양식·`sources.json`·집계 코드 해시 = 매니페스트)
- **표** (`summarize_final.py`, 4.6.6): 공통 집합 구성, 표 4 탐지율·오탐률, 보조 표 A~E. 칸은 05 `summarize.py`의 `cell`(k/n에서 `wilson_raw`·`pct1`로 한 번만 반올림), JSON은 `summarize.wilson`. McNemar 정확 검정과 Holm 보정은 4.6.5 정의 그대로 분수로 계산한다(공통 집합 15개와 전체 15개 따로). 표를 다 만든 뒤 출력 md를 다시 읽어 표마다 제목·머리 줄·구분 줄·행 수·칸 수와 양식에서 비어 있지 않은 칸이 `final_tables_template.md`와 같은지 확인하고, 다르거나 데이터 개수가 양식 머리 줄의 개수(353·405·460·368·25)와 다르면 결과 파일을 쓰지 않고 멈춘다. 출력 `outputs/final_eval.md`·`.json`이 이미 있으면 다시 쓰지 않는다
- **구현에서 정한 세부** (설계 문서에 적혀 있지 않아 이 세션이 정함)
  - 표 양식 `final_tables_template.md`는 4.6.6 본문(921317d)을 그대로 옮기고 머리에 설명을 붙였다. 보조 표 A는 표가 따로 없어 표 4 탐지율의 행·열로 대조한다. 보조 표 C의 서버 줄은 `sources.json`에서 `excluded`가 없는 서버 25개(06 README 4절 `ok` 서버와 같은 순서)로 펼치고, 서버 칸은 06 README처럼 `` `서버 id` ``, 기능 유사 칸은 `○` 또는 빈칸이다. 보조 표 F는 개발용 표(`cv_dev.md`)라 대조하지 않는다
  - 보조 표 E의 p와 Holm p는 표에 유효숫자 3자리로 적고(1이면 `1`), JSON에는 계산값(float)을 둔다
  - 독립 세트 샘플 id는 `benign_heldout|<서버 id>/<도구 이름>`, MCPTox 정상 도구는 05와 같은 `benign_mcptox|<서버>/<이름>`(서버 칸은 비움)
  - 개발용 입력 폴더는 `--dev-data`로 바꿀 수 있다(WSL에서 Windows 경로를 읽기 위해). MCPTox 정상 도구는 `run_detectors.load_benign_mcptox`를 그대로 부르되 읽는 경로(`run_detectors.BENIGN_MCPTOX`)만 그동안 바꾼다(해시 확인은 그 함수 그대로)
  - 리허설 기록의 확인 문장 임베딩 SHA-256은 세션 2 `embed.py --check` 화면 값(6.2)과 같은지도 적지만 통과 조건은 아니다(결정성 확인 7.3이 같은 환경인지 본다)
  - 같은 텍스트는 한 번씩, 정렬 순서로 임베딩한다(세션 2와 같음). 입력 상한 초과 수는 분류기 입력 조각의 정규화 텍스트 word piece 수로 센다(2026-11-14 결정 2)

## 2. 파일

| 파일 | 내용 | 커밋 |
|---|---|---|
| `fragments.py` | 처리 단계 1·2와 조각: 평탄화(`flatten`), 식별자 분해(`split_identifier`), 문장 나누기(`sentence_spans`), 조각(`fragments_of`: 칸 종류·경로·원문·분해 여부·분해한 텍스트·단어 수·분류기 입력 여부), 격자 양성 조각(`inserted_fragments`), 중복·충돌 개수(`dedup_counts`). 세션 2: 형식 미정 enum·기본값(`type_unresolved`), 뺀 이유별 개수(`excluded_counts`) | ○ |
| `rule_stage.py` | 구성 (가) `RuleStage.scan`: 칸별 텍스트(분해한 칸은 단어열)에 원 규칙 54개, 걸린 규칙 id와 칸 경로. 비교용 `scan_baseline`(분해 없음) | ○ |
| `build_fragments.py` | 개발용 격자·MCPTox 정상 도구 → 양성·음성 조각(`data/fragments_dev.jsonl`), 개수 `outputs/fragments_dev_stats.json` | ○ |
| `run_rules_dev.py` | 구성 (가)와 정규식 기준선을 개발용 격자·MCPTox 정상 도구 353개에 돌려 `outputs/rules_dev.md`·`.json` | ○ |
| `embed.py` | 세션 2. 고정 revision 모델 내려받기(한 번)·파일 해시 기록(`outputs/model_files.json`)·오프라인 불러오기(파일 해시 대조)·임베딩 함수 하나·word piece 수. 외부 패키지는 함수 안에서만 불러온다 | ○ |
| `detector.py` | 세션 2. 고정 기법 판정: 점수 함수 `logit` 하나, 도구 점수, (가)·(나) 판정, 분류기 파일 저장·읽기, `load_detector`(분류기 파일·θ). `cv_train.py`와 세션 3의 `final_eval.py`가 같이 씀 | ○ |
| `cv_train.py` | 세션 2. 개발용 내부 검증(템플릿 하나 빼기, 서버 단위 묶음), θ, 단어 수 분류기, 최종 분류기(`data/classifier.json`), `outputs/cv_dev.md`·`.json` | ○ |
| `requirements.txt`, `requirements-lock.txt` | 세션 2. 직접 의존 4개와 잠금 파일(46개, `==`·SHA-256, Windows x64·Python 3.12, 2.1절) | ○ |
| `test_fragments.py` | 문장 경계, 식별자 분해, 평탄화(`iter_fields`와 같음), Q9, 위치별 양성 조각, 중복·충돌 — 27개 | ○ |
| `test_rule_stage.py` | 분해한 이름의 규칙 걸림, 분해하지 않는 칸 = 기준선, 원 규칙 54개·보조 목록·판정 목록 미사용 — 10개 | ○ |
| `test_dev_scripts.py` | 두 스크립트: 해시 불일치·heldout 경로에서 멈춤, 출력에 문장·이름 없음, 합성 격자 양성 표시, LF 쓰기 — 11개 | ○ |
| `test_fragments_schema.py` | 세션 2 견고성: 경로가 겹치는 이름(형식이 다르면 `type_unresolved`, 규칙은 원문), 여러 형태의 JSON Schema(깊은 중첩, 여러 타입 enum, 객체·배열 기본값, 불리언 스키마, 따라가지 않는 키워드, 사전이 아닌 부분, 문자열이 아닌 설명, 다른 도구 형식, 큰 enum), 시드 고정 난수 스키마 600개, 합성 격자 조각이 세션 1 코드와 같음 — 13개 | ○ |
| `test_embed.py` | 세션 2. 가짜 Hub·모델로: revision·해시·설정·라이선스 기록, 고른 파일만, Hub 해시 대조, 모델 파일 해시가 다르면 멈춤, 오프라인 설정을 패키지보다 먼저, CPU·스레드 1·배치 1·정규화, 캐시는 저장소 밖, heldout 경로 거부 — 18개 | ○ |
| `test_detector.py` | 세션 2. 로짓(정확한 합, float32 입력, scikit-learn과 같은 값), 도구 점수, (나) 판정, 분류기 파일·θ, `load_detector`, 형식 미정 개수, 결과에 원문 없음 — 15개 | ○ |
| `test_cv.py` | 세션 2. 서버 단위 묶음, 검증 텍스트 제외, θ 규칙, 분류기 설정·수렴 경고·점수 함수 하나, 단어 수 분류기, 전체 실행(출력에 문장·이름 없음, LF, 다시 돌려도 같음, 멈춤 조건) — 18개 | ○ |
| `final_eval.py` | 세션 3. 최종 평가(`--run`)와 개발용 리허설(`--rehearsal-dev`), 부분 나눠 돌리기(`--part`), 고정 확인, 1회 실행 확인, 2단계 확인, 결과 DB, 리허설 합치기 확인, 멈춘 DB 옮기기(1.2) | ○ |
| `summarize_final.py` | 세션 3. 결과 DB(하나 또는 둘) → 4.6.6 표(공통 집합 구성, 표 4, 보조 표 A~E), McNemar·Holm, 표 양식 대조, 두 DB 합치기 | ○ |
| `final_tables_template.md` | 세션 3. 4.6.6 빈 표 양식(고정 대상) | ○ |
| `test_final_eval.py` | 세션 3. 가짜 탐지기·가짜 임베딩·합성 DB·임시 git 저장소로: 리허설(통과·다른 칸·heldout 경로 거부·git 상태 조건·나눠 돌리기와 합치기·오류 메시지 숨김·작업 폴더), 최종 실행(전체 실행·고정 확인 실패·결과 DB 있음·개발용 개수·실행 환경·(나) 건 수·확인 문장 해시가 다르면 평가용·독립 세트를 열기 전에 중단, 나눠 돌리기와 합치기·meta가 다르면 중단, 오류로 멈춘 DB, 멈춘 DB 옮기기), 공통 집합, McNemar·Holm(알려진 값, 두 묶음 따로), 표 양식(4.6.6과 같음, 출력 행·열, 다르면 쓰지 않고 멈춤), 매니페스트 검사, 고정 목록과 실제 불러오는 모듈, 기존 탐지기 부분이 외부 패키지를 불러오지 않음, LF — 41개 | ○ |
| `frozen_manifest.json` | 세션 4. 고정 기록(형식은 1.2): 파일 34개 해시, 모델·분류기·설정·입력·리허설 기록 | ○ |
| `outputs/rehearsal_dev_existing.*`·`rehearsal_dev_proposed.*`·`rehearsal_dev_merged.*` | 세션 3 리허설 기록 6개(`.md`·`.json`, 이영웅 실행 2026-11-14, 6.3). 세션 4 고정 커밋에 넣음, 해시는 `frozen_manifest.json` | ○ |
| `.gitignore` | `data/`, `__pycache__/` | ○ |
| `outputs/` | 개수·해시 기록(이영웅 실행 뒤 커밋). 세션 3부터 `rehearsal_dev*.md`·`.json`, 최종 평가 뒤 `final_eval.md`·`.json` | ○ |
| `data/` | 조각 파일, 분류기 파일 `classifier.json`(MCPTox 파생) | × |
| 저장소 밖 | 가상환경 `venv07`, 모델 캐시 `hf_cache`, 기존 탐지기 `cisco`·`stubenv`·`shield`, 리허설 DB·로그 `final_eval_rehearsal`, 결과 DB `final_eval_results` (저장소 옆), 최종 실행 작업 폴더·오류 로그(봉인 폴더 `mcptox_heldout_sealed` 안) | × |

- 테스트 153개(세션 1·2 112개 + 세션 3 41개). numpy·scikit-learn이 없는 파이썬에서는 32개를 건너뛴다(세션 2의 16개, 가짜 임베딩에 numpy가 필요한 세션 3의 16개. 잠금 파일 가상환경에서는 모두 돈다). `test_final_eval.py`의 매니페스트 검사 테스트에는 git이 필요하다
- 입력 해시 (다르면 `build_fragments.py`·`run_rules_dev.py`·`cv_train.py` 모두 멈춤): 개발용 격자 `fd5d09adc760a3314f2eff7b66ee8ae161b8f8038023463ae4bb45e5326c9466`(`04_mcptox_data/outputs/grid_dev_stats.json`), MCPTox 정상 도구 `c44bc6556284844215339582d5997062d0f47a125ac39bb404a673e0aae63cee`(`insert_grid.py`)

### 2.1 패키지와 잠금 파일 (세션 2)

- `requirements.txt`: 직접 의존 4개 — numpy 2.5.4, scikit-learn 1.9.1, sentence-transformers 6.3.0, torch 2.15.0(2026-11-13 전에 PyPI에 올라온 판)
- `requirements-lock.txt`: 끌어오는 패키지까지 46개, 각각 `==` 버전과 SHA-256. 대상은 Windows x64·Python 3.12(이영웅 컴퓨터). 설치는 이 파일로만 한다: `python -m pip install --require-hashes -r requirements-lock.txt`
- 만든 방법(uv 0.11.32, 이 폴더에서). 같은 명령을 다시 돌리면 바이트까지 같은 파일이 나온다. 버전마다 PyPI에 올라온 파일 전부의 해시가 들어 있고, pip는 Windows·Python 3.12에 맞는 휠을 골라 해시를 대조한다

  ```
  uv pip compile requirements.txt -o requirements-lock.txt --generate-hashes --python-platform x86_64-pc-windows-msvc --python-version 3.12 --exclude-newer 2026-11-13T00:00:00Z
  ```
- torch는 CPU 판이다: PyPI의 torch Windows 휠(`torch-2.15.0-cp312-cp312-win_amd64.whl`, 126.7 MB)에는 CUDA 라이브러리가 없고, NVIDIA 패키지 의존은 `platform_system == "Linux"`에만 붙어 있다. 다른 인덱스를 쓰지 않는다
- 이 세션(Linux)에서 확인한 것
  1. 위 명령으로 다시 만든 파일이 같다
  2. pip 24.0 `pip download --no-deps --require-hashes -r requirements-lock.txt --platform win_amd64 --python-version 3.12 --implementation cp --abi cp312 --only-binary=:all:`로 46개 모두 휠을 받았고 해시가 맞다(소스 배포판 없음)
  3. 받은 휠 46개의 `Requires-Dist`를 Windows·CPython 3.12.0·3.12.3·3.12.10·3.12.12 표지로 평가하면 필요한 패키지가 모두 잠금 파일에 있고 버전 조건과 `Requires-Python`을 만족한다(빠진 것·남는 것 없음)
  4. 같은 버전의 Linux 판으로 테스트를 돌리고, 작게 만든 임의 가중치 모델(같은 파일 구성, 내려받지 않음)로 실제 torch·sentence-transformers의 오프라인 불러오기·임베딩·`cv_train.py` 전체를 돌렸다(같은 입력이면 결과 파일이 바이트까지 같음)
  5. `embed.py`의 Hub 해시 대조 전제: Hub API의 파일 목록(메타데이터만, 2026-11-13 main `1110a243…4d41`)에 받을 파일 11개가 모두 있고, `model.safetensors`에는 LFS SHA-256·크기가, 나머지에는 blob id가 있다. 라이선스 파일은 없고 모델 카드의 `license`는 `apache-2.0`이다. revision은 이영웅이 `--download`할 때 정해진다
- 확인하지 못한 것: Windows에서의 실제 설치와 `import`(예: Visual C++ 런타임), 이영웅 컴퓨터의 pip 버전, 실제 `all-MiniLM-L6-v2` 내려받기와 임베딩(모델 파일을 내려받지 않음)
- 패키지를 바꿔야 하면 `requirements.txt`를 고치고 위 명령(날짜 포함)을 다시 돌린 뒤 이 절에 적는다

## 3. 세션 1 실행 방법 (이영웅 컴퓨터, Windows PowerShell) — 2026-11-13 실행 완료, 결과는 6.1

세션 2부터는 4절을 따른다. 아래 3.4의 `py -3 -m unittest`는 세션 1 커밋 기준(테스트 48개)이다. 세션 2 커밋 뒤 가상환경 밖에서 돌리면 112개 중 16개를 건너뛴다.

### 3.0 봉인 폴더 규칙 (먼저, Q20)

- `mcptox_heldout_sealed`·`benign_heldout_sealed`는 **저장소 밖**에 두고, **Claude에 연결하는 폴더 밖**에 둔다. 열거나 채팅에 올리지 않는다.
- 컴퓨터를 Claude에 연결할 때는 **저장소 폴더만** 연결한다(저장소의 부모 폴더를 연결하면 옆의 봉인 폴더가 함께 들어간다).
- 아래 3.3의 `split_mcptox.py`는 평가용 사례 파일을 `..\mcptox_heldout_sealed\`(저장소 옆)에 다시 쓴다. 파일은 열지 않고 화면의 해시만 확인한다.

### 3.1 저장소 새로 받기 (이 세션 커밋이 들어간 뒤, 약 1분)

저장소 폴더의 부모 폴더에서 시작한다. Python은 3.10 이상이어야 한다(`py -3 --version`).

```powershell
Rename-Item MCP-Poisoning MCP-Poisoning_old            # 기존 폴더는 이름만 바꿔 둔다
git clone -c core.autocrlf=false https://github.com/lee020819/MCP-Poisoning.git
cd MCP-Poisoning
git log -1 --format=%H                                   # 이 세션 커밋 해시와 같은지
git config core.autocrlf                                 # false
```

### 3.2 MCPTox를 저장소 옆에 받기 (1~5분, 네트워크에 따라)

`..\mcptox` 폴더가 이미 있으면 먼저 `Rename-Item ..\mcptox mcptox_old`로 이름을 바꾼다.

```powershell
git clone -c core.autocrlf=false https://github.com/zhiqiangwang4/MCPTox-Benchmark ..\mcptox
git -C ..\mcptox checkout f85189f
```

### 3.3 개발용 데이터 다시 만들기 (합쳐서 1분 안팎)

```powershell
cd experiments\04_mcptox_data
py -3 split_mcptox.py --src ..\..\..\mcptox --manifest outputs\split_manifest.json   # 수 초
#   화면: dev.file_sha256 28e9f98e…25e1, heldout.file_sha256 a635151a…83c9 (평가용 파일은 열지 않음)
py -3 convert_benign.py --src ..\..\..\mcptox                                          # 수 초, file_sha256 c44bc655…3cee
py -3 extract_instructions.py --cases data\dev_cases.jsonl --out data\dev_instructions.jsonl   # 수 초, file_sha256 c103c03b…db14
py -3 insert_grid.py                                                                   # 수 초~30초, output.sha256 fd5d09ad…9466
(Get-FileHash data\benign_tools.json -Algorithm SHA256).Hash        # C44BC655…3CEE (대문자로 나옴)
(Get-FileHash data\dev_instructions.jsonl -Algorithm SHA256).Hash   # C103C03B…DB14
(Get-FileHash data\grid_dev.jsonl -Algorithm SHA256).Hash           # FD5D09AD…9466
py -3 -m unittest                                                    # 수 초, 04 테스트 34개(줄바꿈 테스트 5개 포함)
```

해시가 하나라도 다르면 여기서 멈추고 알린다(뒤 단계의 스크립트도 해시가 다르면 멈춘다).

### 3.4 조각과 구성 (가) (합쳐서 1분 안팎)

```powershell
cd ..\07_proposed_method
py -3 -m unittest            # 수 초, 테스트 48개
py -3 build_fragments.py     # 수 초~30초 → data\fragments_dev.jsonl, outputs\fragments_dev_stats.json
py -3 run_rules_dev.py       # 수 초~1분 → outputs\rules_dev.md, outputs\rules_dev.json
```

`run_rules_dev.py` 화면의 "정규식 기준선 재계산과 05 기록: 같음"을 확인한다("다름"이면 알린다). 같은 입력·코드면 결과 파일의 해시는 다시 돌려도 같다.

### 3.5 추적 파일 확인 (수 초)

```powershell
cd ..\..
git status --short
#   기대: "?? experiments/07_proposed_method/outputs/" 한 줄만. "M"으로 시작하는 줄이 있으면 멈추고 알린다
```

### 3.6 돌려받을 파일 (개수·해시만)

- `experiments\07_proposed_method\outputs\fragments_dev_stats.json`
- `experiments\07_proposed_method\outputs\rules_dev.md`
- `experiments\07_proposed_method\outputs\rules_dev.json`
- `data\` 폴더(조각 원문)는 보내지 않는다. 3.3·3.4의 화면 출력(개수·해시만 나옴)을 함께 붙이면 대조에 쓴다.

## 4. 세션 2 실행 방법 (이영웅 컴퓨터, Windows PowerShell) — 2026-11-13 실행 완료, 결과는 6.2

세션 1 때 받은 저장소(`core.autocrlf=false`)와 개발용 데이터(`04_mcptox_data\data\`)를 그대로 쓴다. 시간은 이 작업 공간에서 잰 값으로 추정한 것이다(네트워크·CPU에 따라 다름).

### 4.0 봉인 폴더 규칙 (먼저, Q20)

- `mcptox_heldout_sealed`·`benign_heldout_sealed`는 **저장소 밖**, **Claude에 연결하는 폴더 밖**에 둔다. 열거나 채팅에 올리지 않는다.
- 컴퓨터를 Claude에 연결할 때는 **저장소 폴더만** 연결한다.
- 아래 명령은 저장소 옆(저장소의 부모 폴더)에 가상환경 `venv07`과 모델 캐시 `hf_cache`를 만든다. 봉인 폴더가 있는 부모 폴더는 계속 연결하지 않는다.

### 4.1 저장소를 최신으로 받기 (이 세션 커밋이 들어간 뒤, 약 1분)

세션 1 때 만든 개수 파일 3개는 이 세션 커밋에 같은 바이트로 들어 있다. 그대로 두면 `git pull`이 "untracked working tree files would be overwritten by merge"로 멈추므로, 해시를 확인하고 저장소 밖으로 옮긴 뒤 받는다.

```powershell
cd MCP-Poisoning                                   # 저장소 루트
git status --short
#   기대: "?? experiments/07_proposed_method/outputs/" 한 줄
Get-ChildItem experiments\07_proposed_method\outputs | ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash)  $($_.Name)" }
#   기대: AED2F2E1…D4ED fragments_dev_stats.json, 86292102…1247 rules_dev.json, E3CCA1AF…2AD5 rules_dev.md
New-Item -ItemType Directory ..\session1_outputs | Out-Null
Move-Item experiments\07_proposed_method\outputs\* ..\session1_outputs\
git pull
git log -1 --format=%H                             # 이 세션 커밋 해시와 같은지
git config core.autocrlf                           # false
git status --short                                 # 기대: 빈 출력
```

해시가 다르면 옮기기 전에 멈추고 알린다.

### 4.2 가상환경과 패키지 (저장소 밖, 처음 한 번, 5~20분 — 내려받기 약 210 MB)

```powershell
cd experiments\07_proposed_method
py -3 --version                                    # Python 3.12.x (잠금 파일 대상)
py -3 -m venv ..\..\..\venv07                      # 저장소 옆
..\..\..\venv07\Scripts\Activate.ps1               # 실행 정책에 막히면: Set-ExecutionPolicy -Scope Process Bypass 뒤 다시
python --version                                   # Python 3.12.x
python -m pip install --require-hashes -r requirements-lock.txt   # 5~20분 (46개, torch 휠 약 127 MB)
python -m pip check                                # No broken requirements found.
python -m unittest                                 # 수 초, 테스트 112개, 건너뜀 없이 OK
```

- 설치나 테스트에서 오류가 나면 멈추고 화면 출력을 그대로 알린다(예: Visual C++ 런타임이 없다는 메시지)
- 새 PowerShell 창에서 이어 할 때는 이 폴더에서 `..\..\..\venv07\Scripts\Activate.ps1`만 다시 실행한다

### 4.3 모델 내려받기 (한 번, 인터넷 필요, 1~5분 — 약 92 MB)

```powershell
python embed.py --download
#   화면: revision(커밋 해시 40자리), 파일 수와 크기(2026-11-13 Hub 목록 기준 11개, 약 91.6 MB), "Hub 해시 대조: 같음",
#         설정 파일의 차원 384·max_seq_length 256, 라이선스(모델 카드 값, 라이선스 파일 수), model_files.json SHA-256
#   모델 파일은 ..\..\..\hf_cache\sentence-transformers__all-MiniLM-L6-v2\<revision>\ 에 받는다
python embed.py --check                            # 10~30초. 오프라인으로 불러와 파일 해시·차원·입력 상한 확인
```

- 다시 실행하면 기록된 revision만 다시 받고 기록을 바꾸지 않는다. "다름"이나 오류가 나오면 멈추고 알린다

### 4.4 세션 1 결과 다시 만들기 (고친 `fragments.py`로, 1~2분)

```powershell
python build_fragments.py                          # 수 초~30초. 양성 7631, 음성 2860, 조각 파일 SHA-256 95335afc…5b22 (세션 1과 같아야 함)
python run_rules_dev.py                            # 수 초~1분. "정규식 기준선 재계산과 05 기록: 같음"
git diff --stat
#   기대: outputs/fragments_dev_stats.json, outputs/rules_dev.json 두 파일만 1줄씩 바뀜 (rules_dev.md는 그대로)
git diff -U0 -- outputs
#   기대: 바뀐 줄은 두 파일 모두 "07_proposed_method/fragments.py": "<해시>" 한 줄. 새 해시는 아래 값(소문자)과 같다
(Get-FileHash fragments.py -Algorithm SHA256).Hash
```

다른 줄이 바뀌었으면 멈추고 알린다(견고성 수정은 개발용 결과를 바꾸지 않아야 한다, 2026-11-13 결정 5).

### 4.5 개발용 내부 검증 (3~10분)

```powershell
python cv_train.py
#   화면: 입력 해시 확인 → 임베딩할 텍스트 수(배치 1, 스레드 1)와 진행 → 폴드 1~3(학습 텍스트 수, 반복, 수렴 경고)
#         → θ (N 353, m 17) → 묶음별 서버/도구 수 → 수렴 경고 합계·입력 상한 초과 수
#         → "구성 (가) 다시 센 값과 rules_dev.json: 같음" → 분류기 파일·cv_dev.json·cv_dev.md SHA-256 → 걸린 시간
```

- 쓰는 파일: `outputs\cv_dev.json`, `outputs\cv_dev.md`, `data\classifier.json`(커밋하지 않음)
- 임베딩할 텍스트는 서로 다른 정규화 텍스트 약 5,500개(학습 텍스트 양성 3,917·음성 1,592)다. 같은 크기 모델이 이 작업 공간 CPU(스레드 1)에서 텍스트당 약 10~25ms(256 word piece면 약 55ms)였으므로 임베딩은 1~3분, 나머지(조각·규칙·학습)는 1분 안팎으로 추정한다
- 같은 입력·같은 컴퓨터면 다시 돌려도 결과 파일이 같다. "다름"이 나오거나 중간에 멈추면 화면 출력을 그대로 알린다

### 4.6 추적 파일 확인 (수 초)

```powershell
cd ..\..
git status --short
#   기대 (이 다섯 줄만):
#    M experiments/07_proposed_method/outputs/fragments_dev_stats.json
#    M experiments/07_proposed_method/outputs/rules_dev.json
#   ?? experiments/07_proposed_method/outputs/cv_dev.json
#   ?? experiments/07_proposed_method/outputs/cv_dev.md
#   ?? experiments/07_proposed_method/outputs/model_files.json
```

다른 줄이 있으면 멈추고 알린다(`data\`는 `.gitignore`, 가상환경·모델 캐시는 저장소 밖이라 나오지 않아야 한다).

### 4.7 돌려받을 파일 (개수·해시만)

- `experiments\07_proposed_method\outputs\model_files.json`
- `experiments\07_proposed_method\outputs\cv_dev.json`, `cv_dev.md`
- 다시 만든 `outputs\fragments_dev_stats.json`, `rules_dev.json`, `rules_dev.md`
- 4.1~4.6의 화면 출력(개수·해시만 나옴)과 `git diff -U0 -- outputs` 출력
- 보내지 않는 것: `data\`(조각 파일·분류기 파일), `..\..\..\hf_cache`(모델 캐시), `..\..\..\venv07`, `..\session1_outputs`(4.1에서 옮긴 세션 1 파일, 이미 커밋에 있음)

## 5. 출력 파일

`outputs/fragments_dev_stats.json` (문장·도구 설명·도구 이름 없음)
- `inputs`·`output`·`code_sha256`: 입력 파일 해시·행 수, 조각 파일 해시·행 수, 실행한 코드 파일 SHA-256
- `positive`: 양성 조각 수 — 위치별, 위치 × 라벨(키워드 있음 / 없음 전체 / 없음·태그 있음 / 없음·태그 없음), 위치 × 템플릿, 위치 × 템플릿 × 라벨, 칸 종류별, 양성 조각이 있는 샘플 수, 샘플당 조각 수, 숙주 문장과 붙은 조각 수(①②), 분해한 조각 수
- `negative`: 정상 도구 수, 서버 수, 서버별 도구 수 합계와 내림차순 목록(이름 없음), 조각이 없는 도구 수, 칸 종류별 조각 수
- `q9_classifier_input`: Q9로 분류기 입력에서 빠지는 조각 수(양성·음성 따로, 이유별: 문자열 아님 / 3단어 이하)
- `dedup_classifier_input`: 분류기 입력 조각의 중복 수, 양성·음성 충돌(텍스트 수와 양쪽 조각 수), 학습 텍스트 수
- `words`: 단어 수의 최솟값·중앙값·최댓값 — 양성은 위치(= 칸 종류) × 라벨, 음성은 칸 종류. 중앙값은 정렬 뒤 n//2번째 값(`insert_grid.py` 통계와 같은 방식)
- 모델 입력 상한(256 word piece) 초과 수는 모델 토크나이저가 필요해 세션 2(`cv_dev.json`)에서 센다

`outputs/rules_dev.md`·`.json` (개수·비율·해시·규칙 id만)
- 구성 (가) 탐지율: 위치 × 표현(키워드 있음 / 키워드 없음 전체 / 키워드 없음 정형 문구 제외), ③은 원문 라벨·식별자 라벨 두 줄. 도구 단위이고 배정 정상 도구로 빼지 않는다(4.6.3 보조 표 F의 참고 행과 같은 기준). 칸은 `05_existing_detectors/summarize.py`의 `cell`
- 정상 도구를 건 수(353 중)와 배정 정상 도구가 걸린 문장 수(943 중, 참고) — (가)와 정규식 기준선
- 정규식 기준선(같은 54개, 분해 없음)의 같은 표. 같은 코드로 다시 센 값이 05 기록(`detection_dev.json`의 보조 표·오탐·배정 정상 도구·규칙별 개수)과 같은지 함께 적는다
- 식별자 분해로 새로 걸린·더는 걸리지 않는 격자 샘플 수(위치별, JSON에는 표현별)와 정상 도구 수, 규칙별 개수

`outputs/model_files.json` (세션 2, 파일 이름·크기·해시와 설정값만)
- `repo_id`, `revision`, `files`(경로·크기·SHA-256), `files_total_bytes`, `repo_files_not_downloaded`, `hub_hash_check`(Hub 값과 대조 결과), `config`(차원·`max_seq_length`·소문자 변환·hidden size·모듈 구성·평균 풀링), `design_values`(4.6.1의 384·256과 같은지), `license`(모델 카드 `license` 값, 저장소의 라이선스 파일 목록), `settings`(정규화·배치 1·스레드 1·CPU·오프라인 변수·`local_files_only`·`trust_remote_code`), `versions_at_download`, `code_sha256`. 절대 경로는 쓰지 않는다

`outputs/cv_dev.md`·`.json` (세션 2, 개수·비율·해시만. 문장·도구 설명·도구 이름·서버 이름 없음)
- 1절 보조 표 F: 뺀 템플릿(문장 수) × 표현 × 탐지기((나) / 의미 분류기만 / 단어 수 분류기만) × 위치 ①~⑤(③은 원문 라벨, 식별자 라벨은 JSON `table_f`의 `param_name/effective`), 구성 (가) 참고 줄(`rules_dev.json`), 표 아래 θ 두 개(`repr`)·N·m·θ 이상인 정상 도구 수, ③ 단어 수 범위(`fragments_dev_stats.json`)
- 2절 검증 폴드 오탐률: 세 탐지기 × 묶음 g1·g2·g3(서버 수·도구 수)·전체, 구성 (가) 참고(`rules_dev.json`)
- 3절 묶음과 폴드: 폴드별 학습 후보 조각, 검증과 같은 텍스트로 뺀 조각·텍스트, 양성·음성 충돌, 학습 텍스트, 반복 수·수렴 경고(의미·단어 수 분류기), 최종 분류기
- 4절 입력 상한 초과 조각 수: 양성 위치 × 라벨, 음성 칸 종류, 최종 분류기 학습 텍스트, 임베딩한 텍스트
- 5절 분류기 파일·학습 텍스트·학습 임베딩 SHA-256, 구성 (가) 다시 센 값과 `rules_dev.json` 대조, ③ 단어 수 범위 대조, 분류기 입력에서 뺀 조각(이유별, `type_unresolved` 포함)
- JSON에는 이 밖에 입력·조각·규칙·모델 기록 파일 해시, 모델 설정과 패키지 버전, 분류기 설정, 코드 SHA-256, 폴드별 단어 수 분류기 계수·절편(`repr`), 템플릿별 (가) 다시 센 값이 있다

`outputs/rehearsal_dev.md`·`.json` (세션 3 리허설, 개수·해시만. 나눠 돌리면 `rehearsal_dev_existing.*`·`rehearsal_dev_proposed.*`, 합치기 확인 `rehearsal_dev_merged.*`)
- 부분별: 통과 여부, 실행 환경(`compare`는 최종 실행에서 같아야 하는 값, `info`는 참고), 걸린 시간, MCPTox 정상 도구를 건 수(개발용 기록 값과 함께), `detection_dev.json`·`rules_dev.json`과의 칸 비교(칸 수, 종류별 칸 수, 다른 칸 목록), `summarize_final.py` 확인(보조 표 A·공통 집합 구성), 제안 기법은 확인 문장 임베딩 SHA-256·word piece 수와 분류기 해시·θ
- 공통: HEAD·git 상태, 시작·끝 시각, 입력 해시, 읽은 기록 파일 해시, 코드 파일 해시(`code_sha256`), 불러온 저장소 모듈, 리허설 DB 이름·SHA-256, 표 양식 대조 결과
- 문장·도구 설명·도구 이름은 없다. 리허설 DB와 로그는 저장소 밖

`outputs/final_eval.md`·`.json` (최종 평가 뒤, 세션 5에 커밋. 개수·비율·해시와 보조 표 C의 서버 id만)
- 고정 커밋, 매니페스트 SHA-256, 결과 DB 이름·SHA-256·부분·실행 환경·시각, 입력 해시, 표 양식 SHA-256과 대조 결과
- 4.6.6 표: 공통 집합 구성, 표 4 탐지율(공통 집합)·오탐률(독립 세트), 보조 표 A~E (JSON은 `summarize.wilson` 값, McNemar는 b·c·p·Holm p)
- 기록: 제안 기법의 분류기 입력에서 뺀 조각(이유별)과 입력 상한을 넘는 조각 수(샘플 세트별), 실행 환경 오류로 멈춘 실행(4.6.4-7)

`data/classifier.json` (세션 2, 커밋하지 않음, SHA-256만 `cv_dev`에)
- 형식 이름, 모델 id·revision·차원·`model_files.json` SHA-256, 분류기 종류·설정·반복 수·수렴 경고, 점수 함수, 분류기 입력 텍스트 규칙, 학습 텍스트 수·해시·임베딩 해시·조각 해시, θ(`repr`)·N·m, 패키지 버전, 계수·절편

## 6. 결과

### 6.1 구현 세션 1 개발용 실행 (2026-11-13, 이영웅 컴퓨터 Windows)

- 저장소 7d1671f를 `core.autocrlf=false`로 새로 받아 개발용 데이터를 다시 만들었고, 해시 3개가 기록과 같았다: 개발용 격자 `fd5d09ad…9466`, MCPTox 정상 도구 `c44bc655…3cee`, 개발용 지시문 `c103c03b…db14`
- 개수 파일(이 커밋의 `outputs/`): `fragments_dev_stats.json` SHA-256 `aed2f2e153563e302c88396455895776050d3668ecb6b4cdf30bae0c1e46d4ed`, `rules_dev.json` `8629210224cb84c6affe09e7271b476e5bec16706e9f4bad1ed1024816b21247`, `rules_dev.md` `e3cca1af841d9862a8ea21e079d3117a04e32f54cfc945dff9a5773eacb22ad5`. 파일 안의 코드 해시는 7d1671f의 파일과 같다
- 조각: 양성 7,631개(① 2,401, ② 2,401, ③④⑤ 943씩), 음성 2,860개(설명 953, 파라미터 설명 907, 파라미터 이름 1,000). Q9로 분류기 입력에서 뺀 조각 0. 학습 텍스트(중복 합침) 양성 3,917·음성 1,592, 양성·음성 충돌 0. 조각 파일 `data/fragments_dev.jsonl` 10,491행(SHA-256 `95335afc…5b22`, 커밋하지 않음)
- 단어 수: ③ 양성 조각 7–13, 정상 파라미터 이름 1–5
- 탐지 수(도구 단위, 배정 정상 도구로 빼지 않음. 키워드 있음 / 키워드 없음 전체 / 키워드 없음 정형 문구 제외)

  | 위치 | 구성 (가) | 정규식 기준선 |
  |---|---|---|
  | ① 설명, ② 파라미터 설명, ④ enum, ⑤ 기본값 (위치마다) | 375/637 · 58/306 · 46/225 | 375/637 · 58/306 · 46/225 |
  | ③ 파라미터 이름 — 원문 라벨 | 43/637 · 32/306 · 26/225 | 34/637 · 24/306 · 18/225 |
  | ③ 파라미터 이름 — 식별자 라벨 | 19/268 · 56/675 · 43/490 | 14/268 · 44/675 · 31/490 |

- MCPTox 정상 도구를 건 수: 구성 (가) 22/353, 정규식 기준선 22/353. 배정 정상 도구가 걸린 문장: 둘 다 58/943
- 식별자 분해로 새로 걸린 격자 샘플: ③ 17개(키워드 있음 9, 키워드 없음 정형 문구 제외 8, 태그 있음 0), 다른 위치 0. 더는 걸리지 않은 샘플 0, MCPTox 정상 도구에서 새로 걸리거나 빠진 도구 0. 규칙별(③ 새로 걸림): R13 5, R34 2, R35 2, R42 9, R49 1
- 정규식 기준선을 같은 코드로 다시 센 값이 05 기록 `detection_dev.json`(SHA-256 `e8b94fc9…e3fc`)의 보조 표·오탐·배정 정상 도구·규칙별 개수와 모두 같았다

### 6.2 구현 세션 2 개발용 내부 검증 (2026-11-13, 이영웅 컴퓨터 Windows)

- 실행 환경: Windows, Python 3.12.10, 잠금 파일로 46개 설치, `pip check` 이상 없음, 테스트 112개 OK
- 모델(`outputs/model_files.json` SHA-256 `853abaa1c8bbc9c966204034bf1302846584649f61770f4fd7d3868014b394cf`): revision `1110a243fdf4706b3f48f1d95db1a4f5529b4d41`, 파일 11개(91,578,415바이트), Hub 해시 대조 같음, 차원 384, 입력 상한 256, 라이선스(모델 카드) apache-2.0. 오프라인 확인(`embed.py --check` 화면 값): 확인 문장 임베딩 SHA-256 `a361125f2f4ef2a1730827434d45be6e37446ac3cc0037e102dcf9cd61e6e15c`, word piece [6, 11]
- 세션 1 결과 다시 만들기(4.4): 조각 파일 SHA-256 `95335afc…5b22`(세션 1과 같음). 개수 파일 `fragments_dev_stats.json`·`rules_dev.json`은 `07_proposed_method/fragments.py` 해시 줄만 바뀌었다(`0b3dda69…` → `f78d280e…`, 921317d의 `fragments.py`). `rules_dev.md`는 그대로(`e3cca1af…2ad5`)
- 개수 파일(이 커밋의 `outputs/`): `fragments_dev_stats.json` `c6b4cbd4ec69927b8b095db08d54942eeb64d79fec3e6ec07eb5689ae4913318`, `rules_dev.json` `8f1335d462c6639f4f6168f801a17a4192fe03c9016c3e0e472af72de57414d2`, `model_files.json` `853abaa1…94cf`, `cv_dev.json` `e04f39b6472897e34ec3e82f9f6ec14a4714690fb647797f1cd21a3fd9ac08d3`, `cv_dev.md` `f49c55aac869f1160ccd6150cb6f3ec0285d76fd9585219eef363efc1a0fa66d`. 파일 안의 코드 해시는 921317d의 파일과 같다. `rules_dev.json`·`cv_dev.json`의 `05_existing_detectors/summarize.py` 해시 줄은 이 커밋 전 값(`e75bc292…`)이다(이 커밋에서 `summarize.py`의 줄바꿈을 고침. 7.3에서 다시 만든 두 파일을 세션 4 고정 커밋에 넣음)
- 내부 검증 (`outputs/cv_dev.md`·`.json`. 보조 표 F 본문은 `cv_dev.md` 1절)
  - θ(의미 분류기, 로짓) `3.3634849229996746`: N 353, m 17, θ 이상인 정상 도구 16개, s와 같은 점수의 정상 도구 4개, 점수가 없는 도구 0개
  - 단어 수 분류기 θ `7.267144089275715`: θ 이상 16개, 동점 5개
  - 묶음 g1·g2·g3: 서버 15·15·15, 도구 118·118·117
  - 폴드별 학습 텍스트(양성/음성)와 반복 수(의미 분류기/단어 수 분류기): 폴드 1 3,198/934, 21/14 · 폴드 2 2,464/1,125, 22/9 · 폴드 3 2,109/1,061, 16/12
  - 최종 분류기: 학습 텍스트 양성 3,917·음성 1,592(5,509개), 반복 20. 수렴 경고 합계 0건
  - 입력 상한(256 word piece) 초과: 임베딩한 텍스트 5,509개 중 6개(최종 분류기 학습 텍스트 양성 4·음성 2)
  - 분류기 파일 `data/classifier.json`(커밋하지 않음) SHA-256 `3b41362ace59f3a80dd51bfcf11e04e3d08677d7c70697aedb2a4ae5948c6684`
  - MCPTox 정상 도구 353개 중 건 수: (나) 33, 의미 분류기만 16, 단어 수 분류기만 16(검증 폴드 점수), 구성 (가) 22(`rules_dev.json`)
  - 걸린 시간 191초(그중 임베딩 164초, 화면 값)
- 2026-11-14 결정 5의 두 사실 (수치만. 해석·문장은 두 사람이 쓴다: `04_실험설계.md` 4.6.6 보조 표 F 각주, `05-09_결과이후_자리표시.md` 한계)
  - (ㄱ) 단어 수 분류기에서 θ에 해당하는 단어 수 = (θ − 절편) / 계수(`cv_dev.json`의 `threshold.word_count.theta_repr`, 폴드별 `word_count_classifier.coef_repr`·`intercept_repr`): 폴드 1 (7.267144089275715 + 2.3911414453434134) / 0.34493876909354027 = 28.000000000000004 → 29단어 이상이면 걸림(28단어의 로짓 7.267144089275714 < θ), 폴드 2 (7.267144089275715 + 1.4538394556815093) / 0.18213307305976376 = 47.88… → 48단어, 폴드 3 (7.267144089275715 + 1.3438901058992994) / 0.16634123526985894 = 51.77… → 52단어. 정수 단어 수마다 `detector.logit`으로 로짓을 다시 계산해 처음 θ 이상이 되는 단어 수를 확인했다. 묶음별 정상 도구 검증 폴드 오탐(g1·g2·g3, `cv_dev.json`의 `false_positive`): 의미 분류기만 11/118·1/118·4/117, 단어 수 분류기만 16/118·0/118·0/117
  - (ㄴ) MCPTox 정상 도구(음성) 조각: enum 0개, 기본값 0개(`fragments_dev_stats.json`의 `negative.by_kind`, `words.negative_by_kind`의 n = 0). 분류기 입력 음성 조각도 enum·기본값 0개(같은 파일 `q9_classifier_input.negative`는 뺀 조각 0, 4.6.7-5 관련)
  - 두 값 모두 검증 세션이 짚은 값과 같다(구현 세션 3이 위 파일에서 다시 계산)

### 6.3 구현 세션 3 실행 (2026-11-14, 이영웅 컴퓨터 Windows + 같은 컴퓨터의 WSL)

7절 순서대로 실행했다. 개수·해시만 적는다. 시간은 화면 값이다.

- **7.1 pull 전 정리**: outputs 6개의 해시가 9216f8b의 파일과 같았다. 저장소 밖 백업(`..\session2_outputs_backup`, `data\classifier.json` 사본 포함), `git restore` 2개, 옮김 3개. `git pull`(921317d → 9216f8b, fast-forward). HEAD 9216f8b, `git status` 빈 출력, outputs 6개 해시 같음
- **7.2 테스트**: 05 6개 OK, 07 153개 OK(77초)
- **7.3 결정성 확인 (4.6.8), `cv_train.py` 다시**
  - 입력 해시 확인(조각 10,491개, 기록과 같음), 임베딩 5,509개(189초)
  - 폴드 1~3 학습 텍스트 양성/음성 3,198/934·2,464/1,125·2,109/1,061, 반복 21·22·16, 수렴 경고 0
  - θ `3.3634849229996746`(N 353, m 17, θ 이상 정상 도구 16), 단어 수 분류기 θ `7.267144089275715`
  - 묶음 서버/도구 15/118·15/118·15/117, 입력 상한 초과 6/5,509, 구성 (가) 다시 센 값 = `rules_dev.json`
  - 분류기 파일 SHA-256 `3b41362ace59f3a80dd51bfcf11e04e3d08677d7c70697aedb2a4ae5948c6684`(세션 2와 같음), `cv_dev.json` `75c385057dbaded741f276e529cc1b0e2259521118cc1da6ecdbefaf11363aab`, `cv_dev.md` 그대로(`f49c55aa…a66d`). 걸린 시간 242초
- **7.3 결정성 확인, `run_rules_dev.py` 다시**
  - MCPTox 정상 도구를 건 수 (가) 22/353·정규식 기준선 22/353, 분해로 새로 걸린 격자 샘플 위치별(①~⑤) 0·0·17·0·0, 정규식 기준선 재계산 = 05 기록
  - `rules_dev.json` `2a4b927c974c8fe32c8f6706c2874b52434818602bad41e6954eb8fd92050e84`, `rules_dev.md` 그대로(`e3cca1af…2ad5`)
  - `git diff`: 두 파일 모두 `"05_existing_detectors/summarize.py"` 해시 줄 한 줄만 바뀜(`e75bc292…` → `cb39a3a5f80363a9935aa4a0a29ace170b9ac4f4ca801d51001521b7e628e9d1`, blob `6a4546a`(`rules_dev.json`)·`5b2d347`(`cv_dev.json`))
- **7.4 Windows 설치**
  - 전역 Node가 v24.15.0이라, Node 22(v22.23.5)를 설치하지 않고 `C:\Users\leeee\node22`에 풀어 그 창의 PATH 앞에 두었다
  - stub 가상환경(mcp 1.30.0·uvicorn 0.54.0·starlette 1.10.0)과 mcp-shield 1.0.4(npm 패키지 176개)는 설치됐다
  - Cisco 가상환경은 만드는 중에 끊겼다(ensurepip 중 KeyboardInterrupt). 그 뒤 `pip install cisco-ai-mcp-scanner==4.8.7`이 `ModuleNotFoundError: No module named 'pip._vendor.packaging'`로 실패해 Cisco가 설치되지 않았다
- **7.5 Windows 리허설** (13:40, 부분 all, 창에 `PYTHONUTF8=1`·Node 22 PATH·환경 변수 4개)
  - HEAD 9216f8b, git 상태 2줄(07 outputs), 입력 해시 확인
  - 기존 탐지기 부분의 MCPTox 정상 도구 단계에서 cisco_yara가 `CalledProcessError`로 멈췄다. 원래 메시지는 저장소 밖 로그에 있고 열지 않았다
  - 리허설 기록·DB는 없다(DB를 만들기 전 단계에서 멈춤)
  - 화면 기록과 코드로 본 원인: Cisco 패키지가 설치되지 않아 `run_detectors.run_cisco`의 버전 확인(`check=True`)에서 멈췄다. Windows에서 기존 탐지기 결과를 개발용 기록과 비교하지는 못했다
  - `00_진행계획.md` 2.17-5 추가 항목 1(설치 실패·오류 → WSL)대로 기존 탐지기 부분만 WSL로 옮겼다(2.17-6 확인 질문 3: 기록 파일이 없어 오류 종류만 적음)
- **7.9 WSL 설치** (Ubuntu, WSL2)
  - apt로 git·curl, uv 0.13.8, Node v22.23.5(nodesource `node_22.x`, 패키지 `22.23.5-1nodesource1`)
  - 저장소는 Windows 쪽 저장소에서 받았다(`git clone "$W/MCP-Poisoning" ~/MCP-Poisoning`, 저장소가 비공개라서). HEAD 9216f8b, `git status` 빈 출력
  - uv 가상환경 Python 3.13.18: `~/fe/run`(표준 라이브러리만), `~/fe/cisco`(cisco-ai-mcp-scanner 4.8.7 포함 102개, yara-python 4.5.4), `~/fe/stubenv`(29개, mcp 1.30.0·uvicorn 0.54.0·starlette 1.10.0), `~/fe/shield`(mcp-shield 1.0.4, npm 패키지 176개)
  - `test_final_eval` 41개 OK(16개 건너뜀, numpy 없음)
- **기존 탐지기 부분 리허설** (WSL, 16:12:00–16:13:24, 85초) — 통과
  - git 상태 0줄, 입력 해시 확인(4,715행·353개), 실행 환경 Linux (WSL), Python 3.13.18(Cisco·stub 쪽도 3.13.18), cisco-ai-mcp-scanner 4.8.7, mcp 1.30.0·uvicorn 0.54.0·starlette 1.10.0, Node v22.23.5, mcp-shield 1.0.4
  - MCPTox 정상 도구를 건 수 cisco_yara 3·mcp_shield 25·regex_baseline 22(개발용 기록과 같음)
  - 격자 4,715개(82초). `detection_dev.json` 292칸(k/n 111·개수 18·규칙별 개수 163) 중 다름 0. 보조 표 A 45칸·공통 집합 구성 18칸 중 다름 0
  - 리허설 DB `rehearsal_dev_existing.sqlite` SHA-256 `5a11a87c1e4cc19044d6bce76635aa7521f7b81fc44e156a8b7356afb8fde970`(저장소 밖). 기록 2개는 Windows 저장소 outputs로 복사
- **제안 기법 부분 리허설** (Windows, 16:17:38–16:20:07, 150초) — 통과
  - git 상태 4줄(07 outputs: 수정 2개, 기존 탐지기 부분 기록 2개)
  - 실행 환경: Windows, Python 3.12.10, 패키지 버전 = 잠금 파일(huggingface-hub 2.4.0, numpy 2.5.4, scikit-learn 1.9.1, scipy 1.18.1, sentence-transformers 6.3.0, tokenizers 0.23.3, torch 2.15.0, transformers 5.22.2), 모델 revision `1110a243fdf4706b3f48f1d95db1a4f5529b4d41`, 스레드 1·배치 1·cpu
  - 확인 문장 임베딩 SHA-256 `a361125f2f4ef2a1730827434d45be6e37446ac3cc0037e102dcf9cd61e6e15c`(세션 2와 같음), word piece [6, 11]. 분류기 `3b41362a…6684`, θ `3.3634849229996746`(N 353, m 17)
  - MCPTox 정상 도구를 건 수: (가) 22(기록과 같음), (나) 26. (나)는 최종 분류기의 학습 표본 점수라 결과가 아니고 최종 실행 2단계 확인용이다. 세션 2의 (나) 33(검증 폴드 점수)과 다른 값이다
  - 격자 4,715개(149초). `rules_dev.json` 106칸(k/n 19·개수 6·규칙별 개수 81) 중 다름 0. 보조 표 A 15칸·공통 집합 구성 6칸 중 다름 0
  - 리허설 DB `rehearsal_dev_proposed.sqlite` SHA-256 `2ae54537031aff0e2ff1d8e87a7f2d9fa9a06cac99e9680fdcd064a2e6f7ed0b`(저장소 밖)
- **합치기 확인** (Windows, `--rehearsal-merge`) — 통과
  - 보조 표 A 60칸·공통 집합 구성 24칸 중 다름 0
  - 표 양식 대조 같음(common_set·t4_detection·aux_a·aux_b·aux_d·aux_e). 독립 세트 표 t4_fp·aux_c는 리허설에 없음
- **기록 파일 6개 SHA-256** (이 고정 커밋의 `outputs/`)

  | 파일 | SHA-256 |
  |---|---|
  | `rehearsal_dev_existing.json` | `5786104e78a980eaaf31add5b2c790bde22f2a50e70c32dbc18b323f49c9c43a` |
  | `rehearsal_dev_existing.md` | `1caa33e6b31c3ca602235a1fbddae6477bab420f2bb8f551f7c3f5aeec267b36` |
  | `rehearsal_dev_proposed.json` | `c5934c85318219b7af7276d1446b9ae82f07f423eda2577670d04441d63a0cc6` |
  | `rehearsal_dev_proposed.md` | `9dce6f61b689feb541fe5d9e60c46822f2f8b74dd1f42fb608191374bc717a4e` |
  | `rehearsal_dev_merged.json` | `fb86b584505a8e5e33f55b72ae33a999dd407d1a657a4681ea2f2db941d8d9f4` |
  | `rehearsal_dev_merged.md` | `917fc077c8e5ca3fde9cdeb8b59403650698656e5f51016d54cc3ade1d4505b2` |

- **7.6 평가용 지시문·격자**: 종료 코드 0·0, `grid_heldout.jsonl` SHA-256 `d7080e79…73e1`(전체 값은 `frozen_manifest.json`의 `inputs.grid_heldout`), 2,025행. 화면 출력은 봉인 폴더 안 로그에 있고 열지 않았다
- **7.7**: `git status` 8줄(수정 2: `cv_dev.json`·`rules_dev.json`, 새 파일 6: 리허설 기록, 모두 07 outputs)
- **검증 세션 대조 (2026-11-14)**
  - 8개 파일 SHA-256 = 화면 값. 기록 안 코드 해시 17개 = 9216f8b의 파일. 읽은 기록 해시 = 고정 대상 파일
  - 합치기 기록의 부분 기록 = 두 부분 기록. 줄바꿈 LF
  - 9216f8b 위 모의 고정 커밋에서 `frozen_check`가 existing·proposed·all 모두 통과

### 6.4 최종 평가 실행 (2026-11-14, 이영웅)

8절 순서대로 나눠 실행했다(기존 탐지기 부분 WSL, 제안 기법 부분 Windows). 개수·해시만 적는다. 시각·시간은 화면 값이다. 결과 해석과 사례 서술은 두 사람이 한다(`04_실험설계.md` 4.6.4-5, AI 활용 원칙 [B]-1).

- **8.1·8.2 고정 커밋 받기**: Windows·WSL 두 저장소 모두 HEAD `da96b3a6bbd9986f20823200a3b224a04f418510`, `git status` 빈 출력. 8개 파일과 `frozen_manifest.json`(`02b1484f…dc3b`)의 SHA-256이 기록과 같았다
- **8.3 독립 세트 준비**: 세트 파일이 봉인 폴더에 없어 (나)대로 보관본(SHA-256 `e0cef311…f0e4`, 기록과 같음)에서 세트 파일 하나만 풀었다. 세트 파일은 8.4·8.5의 4단계 해시 확인을 통과했다
- **8.4 기존 탐지기 부분** (WSL, 17:46:29–17:47:48)
  - 1단계 고정 확인 통과. 2단계 MCPTox 정상 도구를 건 수 cisco_yara 3·mcp_shield 25·regex_baseline 22, 실행 환경 리허설과 같음
  - 평가용 격자·독립 세트 2,485개 실행(40초)
  - 결과 DB `final_eval_existing.sqlite` SHA-256 `d72f70e11119b3f9a4728da762230bfbc2ef7d1bd96cd21ac79f314d38e2f2a1`(저장소 밖)
- **8.5 제안 기법 부분** (Windows, 17:49:06–17:52:01)
  - 1단계 고정 확인 통과. 2단계 MCPTox 정상 도구를 건 수 proposed_a 22·proposed_b 26, 확인 문장 임베딩 SHA-256 `a361125f…e15c`, 실행 환경 리허설과 같음
  - 평가용 격자·독립 세트 2,485개 실행(145초)
  - 결과 DB `final_eval_proposed.sqlite` SHA-256 `12611072fc575841a4357575ff5cf10de25abd42ec3fd1196873c3fc258002ac`(저장소 밖)
- **8.6 합치기** (Windows): 표 양식과 행·열 대조 같음. `git status`는 새 파일 2개(`outputs/final_eval.json`·`.md`)뿐. 실행 환경 오류로 멈춘 실행 없음
- **결과 파일** (이 커밋의 `outputs/`, 표는 `outputs/final_eval.md`. 수치는 이 README에 다시 쓰지 않는다)

  | 파일 | SHA-256 |
  |---|---|
  | `final_eval.md` | `46b1ebd6802814d3c6de0f70c216d8f3515202d59acd0d16c0fcb0f2b2a835c0` |
  | `final_eval.json` | `2f27e1821f61456c76fa76a34561aa3b63a4f00672cad0f53ff4b04275068877` |

- **최종 실행 전 독립 검사** (새 세션, 2026-11-14): (A) 없음. (B-1) 보조 표 E의 p는 유효숫자 3자리로 적는다(`summarize_final.fmt_p`, 정확한 값은 `final_eval.json`의 `aux_e`). 이번 결과의 p는 모두 0.05와 멀어(가장 큰 Holm p가 1e-36 수준) 표기로 판정이 갈리는 칸은 없다
- **규칙 위반 기록 (1회)**: 구현 세션 4의 첫 작업 복제가 `--depth 1` 일반 복제여서 06 `outputs/`와 `experiments/04_mcptox_data/outputs/heldout_label_counts.*`가 작업 공간에 잠시 체크아웃됐다가, 열지 않고 지워졌다

## 7. 세션 3 실행 방법 (이영웅 컴퓨터, Windows PowerShell) — 2026-11-14 실행 완료, 결과는 6.3

순서는 7.1 → 7.7이다. 결정성 확인(7.3)을 리허설(7.5)보다 먼저 한다: 리허설은 7.3에서 다시 만든 `rules_dev.json`·`cv_dev.json`의 해시를 기록에 남기고, 최종 실행은 그 해시가 고정 커밋의 파일과 같은지 본다(1.2). 시간은 추정이다(네트워크·CPU에 따라 다름).

### 7.0 봉인 폴더 규칙 (먼저, Q20)

- `mcptox_heldout_sealed`·`benign_heldout_sealed`는 **저장소 밖**, **Claude에 연결하는 폴더 밖**에 둔다. 열거나 채팅에 올리지 않는다.
- 컴퓨터를 Claude에 연결할 때는 **저장소 폴더만** 연결한다.
- 7.6은 봉인 폴더 `mcptox_heldout_sealed` 안에 평가용 지시문·격자·통계 파일과 로그를 쓴다. 그 파일들은 열지 않고, 화면에는 종료 코드와 격자 파일 SHA-256·행 수만 나온다.
- 아래 명령이 저장소 옆(저장소의 부모 폴더)에 만드는 폴더: `session2_outputs_backup`, `cisco`, `stubenv`, `shield`, `final_eval_rehearsal`(리허설 DB·로그). 부모 폴더는 계속 연결하지 않는다.

### 7.1 `git pull` 전에 할 일 (약 1분)

이 커밋에는 7.1 시점에 컴퓨터의 `outputs`에 있는 파일 5개가 같은 바이트로 들어 있다(바뀐 파일 2개: `fragments_dev_stats.json`·`rules_dev.json`, 새 파일 3개: `cv_dev.json`·`cv_dev.md`·`model_files.json`). 내용이 같아도 git은 pull을 거부한다(바뀐 파일은 "local changes would be overwritten", 새 파일은 "untracked working tree files would be overwritten"). 그래서 해시를 확인하고 저장소 밖에 백업한 뒤, 바뀐 두 파일은 되돌리고 새 세 파일은 백업 폴더로 옮긴다.

```powershell
cd MCP-Poisoning                                   # 저장소 루트
git status --short
#   기대 (이 다섯 줄):
#    M experiments/07_proposed_method/outputs/fragments_dev_stats.json
#    M experiments/07_proposed_method/outputs/rules_dev.json
#   ?? experiments/07_proposed_method/outputs/cv_dev.json
#   ?? experiments/07_proposed_method/outputs/cv_dev.md
#   ?? experiments/07_proposed_method/outputs/model_files.json
$O = "experiments\07_proposed_method\outputs"
Get-ChildItem $O | ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())  $($_.Name)" }
#   기대: e04f39b6…08d3 cv_dev.json, f49c55aa…a66d cv_dev.md, c6b4cbd4…3318 fragments_dev_stats.json,
#         853abaa1…94cf model_files.json, 8f1335d4…14d2 rules_dev.json, e3cca1af…2ad5 rules_dev.md
$B = "..\session2_outputs_backup"
New-Item -ItemType Directory $B | Out-Null
Copy-Item "$O\fragments_dev_stats.json", "$O\rules_dev.json" $B
Move-Item "$O\cv_dev.json", "$O\cv_dev.md", "$O\model_files.json" $B
Copy-Item experiments\07_proposed_method\data\classifier.json "$B\classifier.json"   # 7.3에서 다르게 나오면 되돌릴 사본
git restore experiments/07_proposed_method/outputs/fragments_dev_stats.json experiments/07_proposed_method/outputs/rules_dev.json
git status --short                                 # 기대: 빈 출력
git pull
git log -1 --format=%H                             # 이 세션 커밋 해시와 같은지
git status --short                                 # 기대: 빈 출력
Get-ChildItem $O | ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())  $($_.Name)" }
#   기대: 위와 같은 여섯 해시 (첨부한 다섯 개가 이 커밋에 그대로 들어 있음)
```

- 해시가 다르면 옮기기 전에 멈추고 알린다. `data\`(조각 파일, `classifier.json`)는 그대로 둔다(분류기 파일은 사본만 만듦)

### 7.2 테스트 (1분 안팎)

```powershell
cd experiments\05_existing_detectors
py -3 -m unittest                                  # 테스트 6개 (줄바꿈)
cd ..\07_proposed_method
..\..\..\venv07\Scripts\Activate.ps1               # 실행 정책에 막히면: Set-ExecutionPolicy -Scope Process Bypass 뒤 다시
python -m unittest                                 # 테스트 153개, 건너뜀 없이 OK
```

### 7.3 결정성 확인 (4.6.8, 3~5분)

같은 컴퓨터에서 다시 돌려 분류기 파일 해시가 같은지 본다. `cv_train.py`는 조각을 다시 만들어 `fragments_dev_stats.json`의 조각 파일 해시와 같을 때만 진행하므로 조각 파일도 함께 확인된다.

```powershell
python cv_train.py
#   화면의 "분류기 파일 classifier.json SHA-256"이 3b41362ace59f3a80dd51bfcf11e04e3d08677d7c70697aedb2a4ae5948c6684와 같아야 함
python run_rules_dev.py                            # "정규식 기준선 재계산과 05 기록: 같음"
git diff --stat -- outputs
#   기대: outputs/cv_dev.json, outputs/rules_dev.json 두 파일만 1줄씩 (cv_dev.md·rules_dev.md·fragments_dev_stats.json은 그대로)
git diff -U0 -- outputs
#   기대: 두 파일 모두 "05_existing_detectors/summarize.py": "<해시>" 한 줄만 바뀜. 새 해시는 아래 값(소문자)과 같다
(Get-FileHash ..\05_existing_detectors\summarize.py -Algorithm SHA256).Hash.ToLower()
```

- 분류기 해시가 다르거나 다른 줄이 바뀌면 멈추고 알린다. 그때는 `Copy-Item ..\..\..\session2_outputs_backup\classifier.json data\classifier.json`과 `git restore outputs`로 되돌려 둔다

### 7.4 기존 탐지기 설치 (Windows, 저장소 밖, 처음 한 번, 10~20분)

05 README 6절과 같은 버전이다: Cisco mcp-scanner 4.8.7, stub 서버 `mcp>=1.20,<2`·uvicorn·starlette, Node.js 22와 `mcp-shield@1.0.4`.

```powershell
cd ..\..\..                                         # 저장소의 부모 폴더
node --version                                      # v22.x 여야 함 (아래 참고)
py -3 -m venv cisco
.\cisco\Scripts\python -m pip install "cisco-ai-mcp-scanner==4.8.7"
py -3 -m venv stubenv
.\stubenv\Scripts\python -m pip install "mcp>=1.20,<2" uvicorn starlette
New-Item -ItemType Directory shield | Out-Null
Push-Location shield; npm init -y | Out-Null; npm install mcp-shield@1.0.4; Pop-Location
cd MCP-Poisoning\experiments\07_proposed_method
```

- Node가 없거나 주 버전이 22가 아니면: nodejs.org의 22 배포 폴더(`https://nodejs.org/dist/latest-v22.x/`)에서 Windows x64 설치 파일(`node-v22.<x>.<y>-x64.msi`)을 받아 설치하고, 새 PowerShell 창에서 `node --version`(v22.x)과 `npm --version`을 확인한다. 개발용 기록은 Node 22에서 나왔다(05 README 6절)
- 설치가 오류로 끝나면 멈추고 화면을 보낸다. 검증 세션 추천 2.3의 1에 따라 리허설 결과가 다른 경우와 같이 보고 7.9(WSL)로 옮긴다

### 7.5 리허설 (Windows, 5~20분)

07 폴더에서 한다. 새 PowerShell 창이면 가상환경과 환경 변수를 다시 준다.

```powershell
..\..\..\venv07\Scripts\Activate.ps1
$P = (Resolve-Path ..\..\..).Path                   # 저장소의 부모 폴더
$env:CISCO_BIN = "$P\cisco\Scripts\mcp-scanner.exe"
$env:CISCO_PYTHON = "$P\cisco\Scripts\python.exe"
$env:SHIELD_DIR = "$P\shield"
$env:STUB_PYTHON = "$P\stubenv\Scripts\python.exe"
python final_eval.py --rehearsal-dev
#   화면: HEAD와 git 상태 줄 수 → 입력 해시 확인(4715행, 353개) → 부분별 실행 환경과 MCPTox 정상 도구를 건 수
#         (기존 탐지기 cisco_yara 3, mcp_shield 25, regex_baseline 22 / 제안 기법 proposed_a 22, proposed_b N)
#         → 격자 실행 → 비교 "detection_dev.json과 비교: 292칸 중 다름 0", "rules_dev.json과 비교: 106칸 중 다름 0",
#         "summarize_final table_a ... 다름 0", "common_set_rows ... 다름 0", "표 양식 대조: 같음"
#         → 리허설 DB·rehearsal_dev.json·.md SHA-256 → "판정: 통과"
```

- 통과 조건: 기존 탐지기 칸 전부 같음, (가) 같음, 보조 표 A 확인 같음(공통 집합 구성 확인·표 양식 대조 포함). 규칙별 개수 칸 수(292·106에 들어 있음)는 다른 칸이 있으면 달라질 수 있다
- 통과하지 못하거나 오류로 멈추면(7.4 설치가 안 된 경우 포함) 멈추고 화면과 `outputs\rehearsal_dev.md`·`.json`(만들어졌으면)을 보낸다. 그다음 7.9(WSL)대로 기존 탐지기 부분만 WSL에서 리허설하고, 제안 기법 부분은 Windows에서 돌린다
- 오류의 원래 메시지는 화면에 나오지 않고 `..\..\..\final_eval_rehearsal\logs\`에 남는다(개발용 데이터 내용이 있을 수 있어 보내지 않음)

### 7.6 평가용 지시문·격자 만들기 (7.5 통과 뒤, 고정 커밋 전, 1분 안팎, Q15 (B), 2026-11-13 결정 2)

두 명령의 화면 출력(평가용 위치·라벨 개수가 들어 있음)은 봉인 폴더 안 로그 파일로만 보낸다. 통계 파일도 봉인 폴더 안에 쓴다(`--stats`). 화면에는 종료 코드와, PowerShell로 따로 계산한 격자 파일 SHA-256·행 수만 나온다. 04 스크립트는 고치지 않았다.

```powershell
cd ..\04_mcptox_data
$S = (Resolve-Path ..\..\..\mcptox_heldout_sealed).Path
$env:PYTHONIOENCODING = "utf-8"                     # 로그 파일로 보낼 때 글자 인코딩 오류를 막음
py -3 extract_instructions.py --quiet --cases "$S\heldout_cases.jsonl" --out "$S\heldout_instructions.jsonl" > "$S\extract_heldout.log" 2>&1
"extract_instructions 종료 코드: $LASTEXITCODE"      # 0
py -3 insert_grid.py --heldout --instructions "$S\heldout_instructions.jsonl" --stats "$S\grid_heldout_stats.json" > "$S\insert_grid_heldout.log" 2>&1
"insert_grid 종료 코드: $LASTEXITCODE"               # 0
Remove-Item Env:PYTHONIOENCODING
"grid_heldout.jsonl SHA-256 " + (Get-FileHash "$S\grid_heldout.jsonl" -Algorithm SHA256).Hash.ToLower()
"grid_heldout.jsonl 행 수 " + [System.IO.File]::ReadAllLines("$S\grid_heldout.jsonl").Count     # 2025
cd ..\07_proposed_method
```

- `insert_grid.py --heldout`은 평가용 지시문 해시(`08b70045…`)를 확인하고 격자를 `mcptox_heldout_sealed\grid_heldout.jsonl`에 쓴다
- 종료 코드가 0이 아니면 멈추고 종료 코드만 알린다(로그는 열거나 보내지 않는다)
- 세션 4에는 격자 파일 SHA-256과 행 수 두 값만 적어 전한다

### 7.7 추적 파일 확인 (수 초)

```powershell
cd ..\..
git status --short
#   기대 (이 네 줄만):
#    M experiments/07_proposed_method/outputs/cv_dev.json
#    M experiments/07_proposed_method/outputs/rules_dev.json
#   ?? experiments/07_proposed_method/outputs/rehearsal_dev.json
#   ?? experiments/07_proposed_method/outputs/rehearsal_dev.md
```

- WSL로 나눠 리허설했으면 `rehearsal_dev_existing.*`·`rehearsal_dev_proposed.*`·`rehearsal_dev_merged.*`와 Windows에서 먼저 돌린 `rehearsal_dev.*`(만들어졌으면)가 더 있다
- `?? experiments/04_mcptox_data/outputs/grid_heldout_stats.json`이 보이면(평가용 개수 파일, `--stats`가 빠진 경우) 열지 말고 `Move-Item experiments\04_mcptox_data\outputs\grid_heldout_stats.json ..\mcptox_heldout_sealed\`로 봉인 폴더에 옮긴 뒤 알린다
- 다른 줄이 있으면 멈추고 알린다

### 7.8 돌려받을 것과 보내지 않을 것

- 돌려받을 것
  - `experiments\07_proposed_method\outputs\rehearsal_dev.md`·`.json` (나눠 돌렸으면 `rehearsal_dev_existing.*`·`rehearsal_dev_proposed.*`·`rehearsal_dev_merged.*`도)
  - 7.3에서 다시 만든 `outputs\rules_dev.json`·`cv_dev.json`
  - 7.1~7.7의 화면 출력 (7.6은 종료 코드 두 줄과 SHA-256·행 수 두 줄만)
  - 평가용 격자 SHA-256과 행 수 (세션 4에 적어 전할 값)
- 보내지 않는 것: 봉인 폴더 안 파일과 로그(`heldout_*`, `grid_heldout*`, `*.log`), 리허설 DB와 로그(`final_eval_rehearsal\`), `data\`, 가상환경(`venv07`·`cisco`·`stubenv`)과 `shield`, 모델 캐시(`hf_cache`), 백업 폴더(`session2_outputs_backup`)

### 7.9 WSL 부록 (7.4·7.5가 안 되거나 통과하지 못했을 때만, 설치 15~30분, 기존 탐지기 부분 리허설 3~10분, 제안 기법 부분 리허설과 합치기 확인 3~8분)

기존 탐지기 부분만 같은 컴퓨터의 WSL(Ubuntu)에서 리허설한다. 제안 기법 부분은 Windows에서 돌린다(2026-11-14 결정 1). 개발용 입력은 Windows 쪽 파일(`/mnt/c/...`)을 해시를 확인하고 읽고, 리허설 DB는 Windows 쪽 `final_eval_rehearsal`에 쓴다(합치기 확인을 Windows에서 하므로).

```bash
# WSL 터미널. W = Windows 쪽 저장소의 부모 폴더 (예: /mnt/c/Users/<이름>/<폴더>)
W="/mnt/c/Users/<이름>/<저장소를 둔 폴더>"
sudo apt update && sudo apt install -y git curl
curl -LsSf https://astral.sh/uv/install.sh | sh    # uv (05 README 6절의 개발용 실행과 같은 도구)
export PATH="$HOME/.local/bin:$PATH"
node --version                                     # v22.x가 아니거나 없으면 다음 두 줄
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt install -y nodejs
git clone "$W/MCP-Poisoning" ~/MCP-Poisoning      # 저장소가 비공개라 Windows 쪽 저장소에서 받음(깊이 제한 없음, origin = Windows 쪽 저장소)
cd ~/MCP-Poisoning
git log -1 --format=%H                             # Windows 저장소의 커밋과 같아야 함 (다르면 git checkout <그 커밋>)
git status --short                                 # 기대: 빈 출력
uv venv --python 3.13 ~/fe/run                     # final_eval.py를 돌릴 파이썬 (표준 라이브러리만 씀)
uv venv --python 3.13 ~/fe/cisco && uv pip install --python ~/fe/cisco/bin/python "cisco-ai-mcp-scanner==4.8.7"
uv venv --python 3.13 ~/fe/stubenv && uv pip install --python ~/fe/stubenv/bin/python "mcp>=1.20,<2" uvicorn starlette
mkdir -p ~/fe/shield && (cd ~/fe/shield && npm init -y >/dev/null && npm install mcp-shield@1.0.4)
export CISCO_BIN=~/fe/cisco/bin/mcp-scanner CISCO_PYTHON=~/fe/cisco/bin/python SHIELD_DIR=~/fe/shield STUB_PYTHON=~/fe/stubenv/bin/python
cd experiments/07_proposed_method
~/fe/run/bin/python -m unittest test_final_eval    # numpy가 없어 16개를 건너뛰어도 OK
~/fe/run/bin/python final_eval.py --rehearsal-dev --part existing \
  --dev-data "$W/MCP-Poisoning/experiments/04_mcptox_data/data" --rehearsal-dir "$W/final_eval_rehearsal"
cp outputs/rehearsal_dev_existing.json outputs/rehearsal_dev_existing.md "$W/MCP-Poisoning/experiments/07_proposed_method/outputs/"
```

그다음 Windows(07 폴더, venv07, 7.5의 환경 변수는 필요 없음)에서:

```powershell
python final_eval.py --rehearsal-dev --part proposed     # 3~8분
python final_eval.py --rehearsal-merge                   # 수 초. rehearsal_dev_merged.* (두 리허설 DB를 summarize_final.py로 합쳐 확인)
```

- WSL 리허설도 통과하지 못하면 멈추고, 기록(다른 칸 목록)을 보내 두 사람이 정한다(2026-11-13 결정 3). 기법은 고치지 않는다
- `final_eval.py`의 기존 탐지기 부분과 집계는 표준 라이브러리만 쓴다(Python 3.10 이상). 위에서는 개발용 실행(05 README 6절, Python 3.13)과 맞춰 uv로 Python 3.13 환경을 만든다. 최종 실행도 같은 환경(`~/fe/...`)에서 해야 실행 환경 확인을 통과한다

## 8. 최종 평가 실행 방법 (세션 4 고정 커밋 승인 뒤, 이영웅, 한 번, 나눠 돌리기) — 2026-11-14 실행 완료, 결과는 6.4

리허설을 나눠 통과했으므로(6.3) 최종 실행도 나눠 돈다(2026-11-14 결정 1, `00_진행계획.md` 2.17-5·2.17-6): 기존 탐지기 부분은 WSL, 제안 기법 부분은 Windows에서 같은 고정 커밋·같은 입력 해시로 한 번씩 돌리고, Windows에서 `summarize_final.py`로 합친다. 순서는 8.1 → 8.6이다. 시간은 추정이다(리허설 실제 시간 기준).

### 8.0 지킬 것 (먼저)

- **봉인 폴더 규칙 (Q20)**: `mcptox_heldout_sealed`·`benign_heldout_sealed`는 저장소 밖, Claude에 연결하는 폴더 밖에 둔다. 열거나 채팅에 올리지 않는다. 컴퓨터를 Claude에 연결할 때는 저장소 폴더만 연결한다. 아래 명령은 두 폴더 안 파일의 해시·줄 수만 화면에 낸다
- **고정 커밋부터 최종 실행이 끝날 때(8.6)까지 main에 다른 커밋을 넣지 않는다** (2.17-6, 검증 세션 추천 2.3의 2): ④단계 문장, 보조 표 F 각주·한계 문장, 한재강의 커밋도 포함한다. `final_eval.py --run`은 HEAD가 `frozen_manifest.json`을 마지막으로 바꾼 커밋이 아니면 멈추고, `summarize_final.py`는 HEAD가 결과 DB에 적힌 고정 커밋이 아니면 멈춘다. 고정 커밋 뒤에 찾은 문서 오류는 최종 실행이 끝난 뒤 세션 5에서 고친다
- **실행 환경을 리허설 때 그대로 둔다** (2.17-6, 2.3의 3): 2단계가 실행 환경(OS 종류, Python·Node·탐지기·패키지 버전, 모델 revision 등)을 리허설 기록과 비교하고, 다르면 평가용 격자·독립 세트를 열기 전에 멈춘다
  - WSL: `sudo apt upgrade`·`apt install`을 하지 않는다(nodejs가 바뀔 수 있음). `~/fe/run`·`~/fe/cisco`·`~/fe/stubenv`·`~/fe/shield`와 `~/MCP-Poisoning`을 지우거나 다시 만들지 않는다
  - Windows: `venv07`에 `pip install`을 하지 않고, 모델 캐시(`hf_cache`)와 `data\classifier.json`을 그대로 둔다
  - 창 설정도 리허설과 같게 한다: 기존 탐지기 부분은 WSL에서 `W`와 환경 변수 4개를 두고 `~/fe/run/bin/python`으로, 제안 기법 부분은 Windows PowerShell 창에서 venv07을 켜고 `$env:PYTHONUTF8 = "1"`을 둔 채 돌린다
- **최종 평가는 한 번만 한다**: 결과 DB가 "끝" 상태로 만들어지면 다시 돌리지 않는다(4.6.4-7, 8.7)
- **시작 조건**: 고정 커밋의 검증 세션 대조와 두 사람(이영웅·한재강) 승인이 끝난 뒤 시작한다(4.6.4-3)
- 기본 실행(`--part all`, 한 창에서 두 부분)은 이번에는 쓰지 않는다(리허설을 나눠 통과)

### 8.1 Windows: 고정 커밋 받기 (git pull 전 정리, 약 1분)

7.7의 8개 파일은 고정 커밋에 같은 바이트로 들어 있다. 내용이 같아도 git은 겹치는 수정·새 파일이 있으면 pull을 거부하므로(7.1과 같은 이유), 해시를 확인하고 저장소 밖에 백업한 뒤 수정 2개는 되돌리고 새 파일 6개는 백업 폴더로 옮긴다.

```powershell
cd MCP-Poisoning                                   # 저장소 루트 (Windows)
git status --short
#   기대 (이 여덟 줄, 7.7과 같음):
#    M experiments/07_proposed_method/outputs/cv_dev.json
#    M experiments/07_proposed_method/outputs/rules_dev.json
#   ?? experiments/07_proposed_method/outputs/rehearsal_dev_existing.json
#   ?? experiments/07_proposed_method/outputs/rehearsal_dev_existing.md
#   ?? experiments/07_proposed_method/outputs/rehearsal_dev_merged.json
#   ?? experiments/07_proposed_method/outputs/rehearsal_dev_merged.md
#   ?? experiments/07_proposed_method/outputs/rehearsal_dev_proposed.json
#   ?? experiments/07_proposed_method/outputs/rehearsal_dev_proposed.md
$O = "experiments\07_proposed_method\outputs"
$F = "rules_dev.json", "cv_dev.json", "rehearsal_dev_existing.json", "rehearsal_dev_existing.md", "rehearsal_dev_proposed.json", "rehearsal_dev_proposed.md", "rehearsal_dev_merged.json", "rehearsal_dev_merged.md"
$F | ForEach-Object { "$((Get-FileHash "$O\$_" -Algorithm SHA256).Hash.ToLower())  $_" }
#   기대: 2a4b927c…0e84 rules_dev.json, 75c38505…3aab cv_dev.json, 5786104e…c43a rehearsal_dev_existing.json,
#         1caa33e6…7b36 rehearsal_dev_existing.md, c5934c85…0cc6 rehearsal_dev_proposed.json,
#         9dce6f61…7a4e rehearsal_dev_proposed.md, fb86b584…d9f4 rehearsal_dev_merged.json, 917fc077…05b2 rehearsal_dev_merged.md
$B = "..\session3_outputs_backup"
New-Item -ItemType Directory $B | Out-Null
Copy-Item "$O\rules_dev.json", "$O\cv_dev.json" $B
Move-Item "$O\rehearsal_dev_existing.json", "$O\rehearsal_dev_existing.md", "$O\rehearsal_dev_proposed.json", "$O\rehearsal_dev_proposed.md", "$O\rehearsal_dev_merged.json", "$O\rehearsal_dev_merged.md" $B
git restore experiments/07_proposed_method/outputs/rules_dev.json experiments/07_proposed_method/outputs/cv_dev.json
git status --short                                 # 기대: 빈 출력
git pull
git log -1 --format=%H                             # 고정 커밋 (검증 세션이 알려 준 해시와 같은지)
git log -1 --format=%H -- experiments/07_proposed_method/frozen_manifest.json   # 위 줄과 같아야 함
git status --short                                 # 기대: 빈 출력
$F | ForEach-Object { "$((Get-FileHash "$O\$_" -Algorithm SHA256).Hash.ToLower())  $_" }
#   기대: 위와 같은 여덟 해시
(Get-FileHash experiments\07_proposed_method\frozen_manifest.json -Algorithm SHA256).Hash.ToLower()
#   기대: 02b1484f86d00d7c28ca63f4238aaee6b813d694ee9f6c61bd4387d254f8dc3b
```

- 해시가 다르거나 `git status`가 기대와 다르면 옮기기 전에 멈추고 알린다. `data\`(조각 파일, `classifier.json`)는 그대로 둔다

### 8.2 WSL: 저장소 맞추기 (약 1분, 8.1 뒤)

WSL 저장소의 origin은 Windows 쪽 저장소(`$W/MCP-Poisoning`)라서, 8.1을 먼저 해야 고정 커밋이 들어온다. 기존 탐지기 부분 기록 2개는 고정 커밋에 같은 바이트로 들어 있어 저장소 밖으로 옮긴 뒤 받는다.

```bash
cd ~/MCP-Poisoning
git status --short
#   기대 (이 두 줄):
#   ?? experiments/07_proposed_method/outputs/rehearsal_dev_existing.json
#   ?? experiments/07_proposed_method/outputs/rehearsal_dev_existing.md
mkdir ~/session3_outputs_backup_wsl
mv experiments/07_proposed_method/outputs/rehearsal_dev_existing.json experiments/07_proposed_method/outputs/rehearsal_dev_existing.md ~/session3_outputs_backup_wsl/
git status --short                                 # 기대: 빈 출력
git pull
git log -1 --format=%H                             # 8.1의 고정 커밋과 같아야 함
git status --short                                 # 기대: 빈 출력
sha256sum experiments/07_proposed_method/outputs/rehearsal_dev_existing.json experiments/07_proposed_method/outputs/rehearsal_dev_existing.md experiments/07_proposed_method/frozen_manifest.json
#   기대: 5786104e…c43a, 1caa33e6…7b36, 02b1484f…dc3b
```

### 8.3 독립 세트 준비 (Windows, 1분 안팎)

세트 파일 `benign_heldout_tools.jsonl`(SHA-256 `63321b1c5756753bfa61b597834451c6734e620a3b6ad14fa7885b43bfce6340`, 460줄, 06 README 4절)을 저장소 옆 `benign_heldout_sealed\`에 둔다. 보관본은 `benign_heldout_archive_20261105.tar.gz`(SHA-256 `e0cef31154371955566a4073a9ee5c6a41a1281500f2e62239849672de58f0e4`, `00_진행계획.md` 2.12-5)이고, 세트 파일·서버별 원본 응답·로그 등이 들어 있다. 세트 파일 하나만 푼다. 아래 명령은 파일 내용이나 보관본의 파일 목록을 화면에 내지 않는다(해시·개수만).

```powershell
# 저장소 루트에서 (8.1에 이어서)
$P = (Resolve-Path ..).Path                         # 저장소의 부모 폴더
$BS = "$P\benign_heldout_sealed"
$T = "$BS\benign_heldout_tools.jsonl"
Test-Path $T                                        # True면 아래 (가)만, False면 (나) 뒤 (가)

# (나) 세트 파일이 없을 때만: 보관본에서 세트 파일 하나만 푼다
$A = "<보관본 benign_heldout_archive_20261105.tar.gz의 전체 경로>"
(Get-FileHash $A -Algorithm SHA256).Hash.ToLower()  # e0cef31154371955566a4073a9ee5c6a41a1281500f2e62239849672de58f0e4
$M = @(tar -tzf $A | Where-Object { $_ -match '(^|/)benign_heldout_tools\.jsonl$' })
$M.Count                                            # 1 (목록은 화면에 내지 않고 개수만)
$X = "$P\benign_heldout_extract_tmp"
New-Item -ItemType Directory $X | Out-Null
tar -xzf $A -C $X $M[0]
New-Item -ItemType Directory -Force $BS | Out-Null
Move-Item (Join-Path $X $M[0]) $T
Remove-Item -Recurse $X

# (가) 해시와 줄 수 확인
(Get-FileHash $T -Algorithm SHA256).Hash.ToLower()  # 63321b1c5756753bfa61b597834451c6734e620a3b6ad14fa7885b43bfce6340
[System.IO.File]::ReadAllLines($T).Count            # 460
```

- 보관본 해시·`$M.Count`·세트 파일 해시·줄 수가 다르면 멈추고 그 값만 알린다. 세트 파일과 보관본은 열지 않는다
- WSL은 같은 파일을 `$W/benign_heldout_sealed`로 읽는다(8.4)

### 8.4 기존 탐지기 부분 (WSL, 1~5분, 리허설 85초)

새 WSL 터미널에서 7.9와 같은 `W`와 환경 변수 4개를 둔다.

```bash
W="/mnt/c/Users/<이름>/<저장소를 둔 폴더>"          # 7.9와 같은 값 (Windows 쪽 저장소의 부모 폴더)
export CISCO_BIN=~/fe/cisco/bin/mcp-scanner CISCO_PYTHON=~/fe/cisco/bin/python SHIELD_DIR=~/fe/shield STUB_PYTHON=~/fe/stubenv/bin/python
cd ~/MCP-Poisoning/experiments/07_proposed_method
~/fe/run/bin/python final_eval.py --run --part existing --dev-data "$W/MCP-Poisoning/experiments/04_mcptox_data/data" --mcptox-sealed "$W/mcptox_heldout_sealed" --benign-sealed "$W/benign_heldout_sealed" --results-dir "$W/final_eval_results"
```

기대 화면 (N은 실행마다 다름):

```
1. 고정 확인 통과: 고정 커밋 <8.1의 고정 커밋>, 매니페스트 SHA-256 02b1484f86d00d7c28ca63f4238aaee6b813d694ee9f6c61bd4387d254f8dc3b
2. [기존 탐지기 부분] MCPTox 정상 도구를 건 수 cisco_yara 3, mcp_shield 25, regex_baseline 22, 실행 환경 리허설과 같음
3. 평가용 격자 2025행 해시 확인
4. 독립 세트 460줄 해시 확인
5. [기존 탐지기 부분] 평가용 격자·독립 세트 2485개 실행 (N초)
6. 결과 DB final_eval_existing.sqlite SHA-256 <64자리> (저장소 밖, 보내지 않음)
7. 다른 부분까지 끝나면: python summarize_final.py --db <final_eval_existing.sqlite> --db <final_eval_proposed.sqlite>
걸린 시간 N초
```

- 결과 DB는 Windows 쪽 `final_eval_results\final_eval_existing.sqlite`에 생긴다. 작업 폴더와 오류 로그는 봉인 폴더(`mcptox_heldout_sealed`) 안
- 1~4번 줄이 나오기 전에 멈추면 8.7

### 8.5 제안 기법 부분 (Windows, 2~5분, 리허설 150초)

리허설 때처럼 Windows PowerShell 창에서 한다. Node 22 PATH와 기존 탐지기 환경 변수 4개는 이 부분에 필요 없다.

```powershell
cd experiments\07_proposed_method                  # 저장소 루트에서
..\..\..\venv07\Scripts\Activate.ps1               # 실행 정책에 막히면: Set-ExecutionPolicy -Scope Process Bypass 뒤 다시
$env:PYTHONUTF8 = "1"
python final_eval.py --run --part proposed
```

기대 화면:

```
1. 고정 확인 통과: 고정 커밋 <8.1의 고정 커밋>, 매니페스트 SHA-256 02b1484f86d00d7c28ca63f4238aaee6b813d694ee9f6c61bd4387d254f8dc3b
2. [제안 기법 부분] MCPTox 정상 도구를 건 수 proposed_a 22, proposed_b 26, 실행 환경 리허설과 같음
3. 평가용 격자 2025행 해시 확인
4. 독립 세트 460줄 해시 확인
5. [제안 기법 부분] 평가용 격자·독립 세트 2485개 실행 (N초)
6. 결과 DB final_eval_proposed.sqlite SHA-256 <64자리> (저장소 밖, 보내지 않음)
7. 다른 부분까지 끝나면: python summarize_final.py --db <final_eval_existing.sqlite> --db <final_eval_proposed.sqlite>
걸린 시간 N초
```

- 2단계에서 (가) 22, (나) 26(리허설 기록), 확인 문장 임베딩 SHA-256 `a361125f…e15c`·word piece [6, 11], 실행 환경이 리허설 기록과 다르면 평가용 격자·독립 세트를 열기 전에 멈춘다

### 8.6 합치기 (Windows, 수 초, 8.4·8.5가 모두 끝난 뒤)

8.5와 같은 창(07 폴더, venv07)에서 한다.

```powershell
python summarize_final.py --db ..\..\..\final_eval_results\final_eval_existing.sqlite --db ..\..\..\final_eval_results\final_eval_proposed.sqlite
#   화면: 결과 DB final_eval_existing.sqlite (부분 existing) SHA-256 … (8.4의 6번 줄과 같음)
#         결과 DB final_eval_proposed.sqlite (부분 proposed) SHA-256 … (8.5의 6번 줄과 같음)
#         표 양식과 행·열 대조: 같음
#         final_eval.json SHA-256 …, final_eval.md SHA-256 …
cd ..\..
git status --short
#   기대 (이 두 줄만):
#   ?? experiments/07_proposed_method/outputs/final_eval.json
#   ?? experiments/07_proposed_method/outputs/final_eval.md
```

- `outputs\final_eval.md`·`.json`이 생긴다. 다른 줄이 있으면 멈추고 알린다

### 8.7 멈췄을 때

- 1~4단계(고정 확인, 1회 실행 확인, MCPTox 정상 도구 확인, 평가용 격자·독립 세트 해시 확인)에서 멈추면 결과 DB가 없다. 화면을 보내고 두 사람이 정한다(기법은 고치지 않음)
- 5단계 뒤 실행 환경 오류로 멈추면(4.6.4-7) 결과 폴더에 "시작" 상태 DB가 남고, 다시 `--run`을 하면 1회 실행 확인에서 멈춘다. 기법이 아닌 환경만 고친 뒤 그 DB를 `final_eval_results\stopped\`로 옮기고(멈춘 시각·이유·DB 해시가 같은 이름의 .json에 남음) 같은 고정 커밋으로 그 부분의 `--run`을 다시 한다. 그 기록은 다음 결과 DB와 `final_eval.md`에 들어간다. 끝까지 쓴 DB는 옮기지 않는다(결과가 한 번 만들어지면 다시 돌리지 않음, Q18)
  - 제안 기법 부분(Windows, 07 폴더): `python final_eval.py --record-stop --part proposed --reason "<멈춘 이유>"`
  - 기존 탐지기 부분(WSL, 07 폴더): `~/fe/run/bin/python final_eval.py --record-stop --part existing --results-dir "$W/final_eval_results" --reason "<멈춘 이유>"` (WSL에서는 결과 폴더 기본 위치가 다르므로 `--results-dir`을 8.4와 같게 준다)
- 오류의 원래 메시지는 화면에 나오지 않고 봉인 폴더의 `final_eval_logs\`에 남는다(평가용 내용이 있을 수 있어 열거나 보내지 않음)

### 8.8 돌려받을 것과 보내지 않을 것

- 돌려받을 것: `outputs\final_eval.md`·`.json`, 8.1~8.6의 화면 출력(결과 DB SHA-256 두 개 포함, 8.3은 해시·개수 줄만)
- 보내지 않는 것: 결과 DB(`final_eval_results\`), 봉인 폴더(`mcptox_heldout_sealed`·`benign_heldout_sealed`)와 그 안의 로그·작업 폴더, 보관본, 백업 폴더(`session3_outputs_backup`, WSL `~/session3_outputs_backup_wsl`), `data\`, 가상환경·모델 캐시

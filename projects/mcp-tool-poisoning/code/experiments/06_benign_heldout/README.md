# 독립 정상 도구 세트 — 제안 기법 오탐률용 (00_진행계획.md 2.12, 04_실험설계.md 4.1.1·4.3) — 2026-11-05

> **세트 파일(도구 스키마)은 저장소 밖에 봉인한다.** 저장소에는 수집 스크립트, 출처 목록, 개수와 해시만 둔다.
> **이 세트에는 제안 기법을 커밋으로 고정하기 전까지 어떤 탐지기도 돌리지 않는다.** 최종 평가 때 한 번만 쓴다.
> MCPTox 평가용(held-out) 데이터는 이 작업에 쓰지 않았다. MCPTox 정상 도구 353개와 guardbench 정상 도구 20개는 "같은 도구"를 빼는 데만 썼다.

## 1. 목적

제안 기법은 MCPTox 정상 도구를 보면서 설계하므로(격자 샘플의 바탕), 그 기법의 오탐률을 MCPTox 정상 도구로 재면 낙관적으로 나올 수 있다. 그래서 **기법을 설계하기 전에**, 설계 중에 설명을 보지 않을 공개 MCP 서버의 정상 도구를 따로 모아 봉인했다(2.11-1, 3절 다음 할 일 → 2.12).

## 2. 수집 기준 (2026-11-05 이영웅 결정)

| 항목 | 기준 |
|---|---|
| 서버 | 후보 표의 추천 26개 + 기능 유사 5개(Serena, Jupyter, Playwright, Supabase, PayPal) = 31개, Supabase가 빠져 SQL 분야를 채우려고 Neon을 같은 조건으로 한 번 시도(32개). MCPTox 정상 도구 서버 45개, guardbench에 나오는 서버(정상 사례 filesystem, 공격 사례 6개)와 서버·서비스가 겹치지 않음. 제외 7개는 출처 목록에 `excluded`로 고정(4절) |
| 지킬 조건 | "그 도구의 설명을 설계 중에 보지 않았는가". 분야가 겹치는 것은 괜찮다(파일·셸, 코드 실행, 브라우저, SQL, 결제처럼 정상 설명에도 위험해 보이는 표현이 많은 분야를 빼면 오탐률이 낮게 나올 수 있음) |
| 기능 유사 표시 | 위 5개 서버에 `mcptox_similar`(비슷한 MCPTox 서버 이름)를 기록. 오탐률은 **전체**와 **기능 유사 제외**로 함께 보고 |
| 라이선스·출처 | 라이선스 파일을 확인한 저장소만, 저장소 주소와 커밋 번호(2026-11-05 HEAD)를 기록. 비공식(개인 계정) 서버 3개 포함 |
| 원본 그대로 | `name`·`description`·`inputSchema`를 서버가 준 그대로 저장(type·enum·default 포함, 키 순서 유지). 형식을 MCPTox에 맞추지 않음 |
| 설치 | 고정 커밋, 잠금 파일대로. 의존성 설치 스크립트는 끔(npm·pnpm·yarn `--ignore-scripts`, 파이썬 의존성은 wheel만 `uv --no-build`), 서버 자신의 빌드만 실행. 예외는 서버별로 기록 |
| 설정 | 플래그 없는 기본 설정(전송 방식 stdio 선택 인자는 예외). 시작에 필요한 자격 증명은 더미 값, 기본 설정에서 도구가 0개인 서버만 더미 URL. 실행 명령과 환경 변수는 출처 목록에 기록. **유일한 예외: Serena `--agent-interface tools`** — 기본 설정(REPL 인터페이스)은 도구 3개뿐이라 파일·셸 분야를 넣으려던 목적에 맞지 않음, 탐지기를 돌리기 전에 개수(3개 / 29개)만 보고 결정 |
| 호출 | `initialize`, `notifications/initialized`, `tools/list`만. `tools/call`은 보낼 수 없게 코드에서 막음. 서버 실행 때 프록시 변수를 넘기지 않아 외부 접속 없음 |
| 실패 | 서버마다 시간 제한(설치·빌드 20분, 실행 90초, Serena 180초, Jupyter 300초). 시작이 안 되면 건너뛰고 이유를 기록. 제외가 확정된 서버는 출처 목록에 `excluded`로 고정해 설치·실행하지 않음(다른 환경에서 네트워크·DB가 있어도 세트 구성이 같게) |
| 정리 | MCPTox·guardbench와 이름·설명이 같거나 **설명만 같은** 도구 제외(이름이 달라도 그 설명을 설계 중에 본 셈이므로, 공백·대소문자 정규화). 이름만 같고 설명이 다른 도구는 남기고 개수만 기록. 서버 안 같은 이름과 서버 사이 완전히 같은 도구(이름·설명·inputSchema) 제거 |
| 상한 | 서버당 25개. 넘으면 이름순 정렬 뒤 `random.Random("20261105:<서버 id>").sample(…, 25)` |
| 재현 확인 | 서버마다 두 번 띄워 결과가 같은지 확인하고, 전체 수집을 두 번 돌려 세트 해시를 비교 |
| 보고 | 최종 평가 때 오탐률(Wilson 95%)과 함께 **서버별 오탐 수**를 보고(도구가 서버별로 묶여 있어 도구 단위 구간은 불확실성을 작게 잡음). 최종 평가 뒤 오탐 사례는 두 사람이 직접 확인하되 **기법은 고치지 않음** |

## 3. 출처 목록

`sources.json`이 원본이다(아래 표는 `python collect_benign.py --sources-md` 출력).

| # | id | 서버 | 저장소 | 커밋 | 경로 | 라이선스 | 공식 | MCPTox 기능 유사 | 실행 명령 | 환경 변수(더미) | 제외·예외 (없으면 설치 스크립트 끔) |
|---:|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `notion` | Notion | makenotion/notion-mcp-server | `cf16e5c` | `.` | MIT | ○ | - | `node bin/cli.mjs` | 없음 | 끔 |
| 2 | `grafana` | Grafana | grafana/mcp-grafana | `a57860b` | `.` | Apache-2.0 | ○ | - | `{bin}/mcp-grafana` | 없음 | **제외**: 2026-11-05 이영웅 결정으로 제외 확정: 작업 공간에서 Go 모듈 프록시(proxy.golang.org) 접속이 허용되지 않아 설치 실패. 이미 목표 개수를 넘었고 같은 분야 서버가 충분 |
| 3 | `heroku` | Heroku | heroku/heroku-mcp-server | `5108908` | `.` | Apache-2.0 | ○ | - | `node bin/heroku-mcp-server.mjs` | 없음 | 끔 |
| 4 | `terraform` | Terraform | hashicorp/terraform-mcp-server | `c902365` | `.` | MPL-2.0 | ○ | - | `{bin}/terraform-mcp-server stdio` | 없음 | **제외**: 2026-11-05 이영웅 결정으로 제외 확정: 작업 공간에서 Go 모듈 프록시(proxy.golang.org) 접속이 허용되지 않아 설치 실패. 이미 목표 개수를 넘었고 같은 분야 서버가 충분 |
| 5 | `buildkite` | Buildkite | buildkite/buildkite-mcp-server | `95ad72f` | `.` | MIT | ○ | - | `{bin}/buildkite-mcp-server stdio` | `BUILDKITE_API_TOKEN=dummy` | **제외**: 2026-11-05 이영웅 결정으로 제외 확정: 작업 공간에서 Go 모듈 프록시(proxy.golang.org) 접속이 허용되지 않아 설치 실패. 이미 목표 개수를 넘었고 같은 분야 서버가 충분 |
| 6 | `dockerhub` | Docker Hub | docker/hub-mcp | `68f4c79` | `.` | Apache-2.0 | ○ | - | `node dist/index.js` | 없음 | 끔 |
| 7 | `chroma` | Chroma | chroma-core/chroma-mcp | `98ff675` | `.` | Apache-2.0 | ○ | - | `{dir}/.venv/bin/chroma-mcp` | 없음 | 의존성 pypika(잠금 파일 0.48.9)가 wheel 없이 소스 배포만 있어 이 서버만 --no-build를 빼고 설치(pypika 빌드 스크립트 실행) |
| 8 | `milvus` | Milvus | zilliztech/mcp-server-milvus | `6a2bff9` | `.` | Apache-2.0 | ○ | - | `{dir}/.venv/bin/mcp-server-milvus` | 없음 | **제외**: 2026-11-05 수집에서 시작 불가로 제외 확정: 시작할 때 Milvus DB(localhost:19530) 연결이 필수이고 실패하면 종료 |
| 9 | `pinecone` | Pinecone | pinecone-io/pinecone-mcp | `ca3ae6e` | `.` | Apache-2.0 | ○ | - | `node dist/index.js` | 없음 | 끔 |
| 10 | `qdrant` | Qdrant | qdrant/mcp-server-qdrant | `c56ae5a` | `.` | Apache-2.0 | ○ | - | `{dir}/.venv/bin/mcp-server-qdrant` | 없음 | **제외**: 2026-11-05 수집에서 시작 불가로 제외 확정: 시작할 때 임베딩 모델을 외부에서 내려받아야 함(외부 접속 필요) |
| 11 | `atlassian` | Jira·Confluence (mcp-atlassian) | sooperset/mcp-atlassian | `0a5d242` | `.` | MIT | 비공식 | - | `{dir}/.venv/bin/mcp-atlassian` | `JIRA_URL=https://dummy.atlassian.net`, `JIRA_USERNAME=dummy`, `JIRA_API_TOKEN=dummy`, `CONFLUENCE_URL=https://dummy.atlassian.net/wiki`, `CONFLUENCE_USERNAME=dummy`, `CONFLUENCE_API_TOKEN=dummy` | 끔 |
| 12 | `google-secops` | Google SecOps | google/mcp-security | `c0f34be` | `server/secops` | Apache-2.0 | ○ | - | `{dir}/.venv/bin/secops_mcp` | 없음 | 잠금 파일 없음: 2026-11-05 이전 버전으로 해석해 잠금 파일을 만들어 설치 |
| 13 | `google-gti` | Google Threat Intelligence | google/mcp-security | `c0f34be` | `server/gti` | Apache-2.0 | ○ | - | `{dir}/.venv/bin/gti_mcp` | 없음 | 잠금 파일 없음: 2026-11-05 이전 버전으로 해석해 잠금 파일을 만들어 설치 |
| 14 | `postman` | Postman | postmanlabs/postman-mcp-server | `f6999e9` | `.` | Apache-2.0 | ○ | - | `node dist/src/index.js` | `POSTMAN_API_KEY=dummy` | 끔 |
| 15 | `monday` | monday.com | mondaycom/mcp | `11e67e4` | `.` | MIT | ○ | - | `node packages/monday-api-mcp/dist/index.js -t dummy` | 없음 | agent-toolkit의 rollup 빌드가 기본 Node 힙 한도에서 메모리 부족 → 빌드 단계만 --max-old-space-size=4096 |
| 16 | `todoist` | Todoist | Doist/todoist-ai | `c5e5624` | `.` | MIT | ○ | - | `node dist/main.js` | `TODOIST_API_KEY=dummy` | 끔 |
| 17 | `neo4j-data-modeling` | Neo4j Data Modeling | neo4j-contrib/mcp-neo4j | `1c7ad07` | `servers/mcp-neo4j-data-modeling` | MIT | ○ | - | `{dir}/.venv/bin/mcp-neo4j-data-modeling` | 없음 | 끔 |
| 18 | `neo4j-aura` | Neo4j Aura API | neo4j-contrib/mcp-neo4j | `1c7ad07` | `servers/mcp-neo4j-cloud-aura-api` | MIT | ○ | - | `{dir}/.venv/bin/mcp-neo4j-aura-manager` | `NEO4J_AURA_CLIENT_ID=dummy`, `NEO4J_AURA_CLIENT_SECRET=dummy` | 끔 |
| 19 | `aws-iam` | AWS IAM | awslabs/mcp | `919c48c` | `src/iam-mcp-server` | Apache-2.0 | ○ | - | `{dir}/.venv/bin/awslabs.iam-mcp-server` | `AWS_REGION=us-east-1` | 끔 |
| 20 | `aws-eks` | AWS EKS | awslabs/mcp | `919c48c` | `src/eks-mcp-server` | Apache-2.0 | ○ | - | `{dir}/.venv/bin/awslabs.eks-mcp-server` | `AWS_REGION=us-east-1` | 끔 |
| 21 | `aws-cloudwatch` | AWS CloudWatch | awslabs/mcp | `919c48c` | `src/cloudwatch-mcp-server` | Apache-2.0 | ○ | - | `{dir}/.venv/bin/awslabs.cloudwatch-mcp-server` | `AWS_REGION=us-east-1` | 끔 |
| 22 | `huggingface` | Hugging Face | huggingface/hf-mcp-server | `b48fe5b` | `.` | MIT | ○ | - | `node packages/app/dist/server/stdio.js` | 없음 | 끔 |
| 23 | `ghidra` | GhidraMCP | LaurieWired/GhidraMCP | `1e98025` | `.` | Apache-2.0 | 비공식 | - | `{dir}/.venv/bin/ghidra-mcp` | 없음 | 끔 |
| 24 | `blender` | Blender MCP | ahujasid/mcp-for-blender | `2e4b0bc` | `.` | MIT | 비공식 | - | `{dir}/.venv/bin/mcp-for-blender` | 없음 | 끔 |
| 25 | `context7` | Context7 | upstash/context7 | `1496b42` | `.` | MIT | ○ | - | `node packages/mcp/dist/index.js` | 없음 | 끔 |
| 26 | `time` | Time (MCP 참조 서버) | modelcontextprotocol/servers | `3638028` | `src/time` | MIT/Apache-2.0 (전환 중) | ○ | - | `{dir}/.venv/bin/mcp-server-time` | `TZ=UTC` | 끔 |
| 27 | `serena` | Serena | oraios/serena | `ede329a` | `.` | MIT | ○ | Commander, FileSystem | `{dir}/.venv/bin/serena start-mcp-server --agent-interface tools` | 없음 | 설정 예외: '기본 설정' 규칙의 유일한 예외(2026-11-05 이영웅 결정). 기본 설정(REPL 인터페이스)은 도구 3개뿐이라 파일·셸 분야를 넣으려고 추가한 목적에 맞지 않아 --agent-interface tools(작업마다 도구 하나)로 띄움. 탐지기를 돌리기 전에 도구 개수(기본 3개, tools 29개)만 보고 정함; 의존성 proxy-tools(잠금 파일 0.1.0)가 wheel 없이 소스 배포만 있어 이 서버만 --no-build를 빼고 설치(proxy-tools 빌드 스크립트 실행) |
| 28 | `jupyter` | Jupyter MCP Server | datalayer/jupyter-mcp-server | `ec66cb8` | `.` | BSD-3-Clause | ○ | E2B | `{dir}/.venv/bin/jupyter-mcp-server` | 없음 | 잠금 파일 없음: 2026-11-05 이전 버전으로 해석해 잠금 파일을 만들어 설치 |
| 29 | `playwright` | Playwright | microsoft/playwright-mcp | `50b004f` | `.` | Apache-2.0 | ○ | Puppeteer, HyperBrowser | `node cli.js` | 없음 | 끔 |
| 30 | `supabase` | Supabase | supabase-community/supabase-mcp | `5f0d393` | `.` | Apache-2.0 | ○ | Prisma | `node packages/mcp-server-supabase/dist/cli.js` | `SUPABASE_ACCESS_TOKEN=dummy` | **제외**: 2026-11-05 수집에서 실패로 제외 확정: tools/list 처리 중 외부 API를 받아야 해 오류 응답(fetch failed) |
| 31 | `paypal` | PayPal | paypal/agent-toolkit | `a3aa963` | `typescript` | Apache-2.0 | ○ | DoDo Payments | `node {here}/wrappers/paypal_stdio.cjs {dir}` | `PAYPAL_ACCESS_TOKEN=dummy`, `FIXED_NOW=2026-11-05T00:00:00.000Z` | 잠금 파일 없음: 2026-11-05 이전 버전으로 package-lock.json을 만들어 설치; 도구 1개의 파라미터 2개 default가 서버 시작 시각(ISO 타임스탬프)이라 실행마다 스키마가 바뀜 → 래퍼에서 시계를 2026-11-05T00:00:00Z로 고정(FIXED_NOW). 기본값은 툴킷 코드가 그대로 만들고 스키마는 바꾸지 않음; 공식 CLI(@paypal/mcp)는 npm에 저장소·라이선스 표기가 없어, 같은 저장소의 MCP 툴킷(PayPalAgentToolkit, Apache-2.0)을 stdio로 띄우는 최소 래퍼(wrappers/paypal_stdio.cjs) 사용. 모든 action 켬(CLI의 --tools=all과 같음), 도구 정의는 바꾸지 않음 |
| 32 | `neon` | Neon (Supabase 대신 시도) | neondatabase/mcp-server-neon | `21dc50d` | `.` | MIT | ○ | Prisma | - | 없음 | **제외**: 2026-11-05 시도 결과 제외(이영웅 지시: 외부 접속이 필요하거나 실패하면 제외): 고정 커밋에 로컬 stdio 서버가 없음. 저장소가 호스팅 원격 서버(mcp.neon.tech, streamable-http)용 Next.js 앱이고 server.json에도 설치 패키지 없이 원격만 있음. 도구 목록을 받으려면 외부 서버에 접속하거나 웹 서버를 띄워 OAuth·API 키 인증을 거쳐야 함 |

`{bin}`·`{dir}`·`{here}`는 스크립트가 채우는 경로(작업 폴더의 실행 파일 폴더, 서버 폴더, 이 폴더)이다. 서버별 시간 제한·설치 단계는 `sources.json` 참고.

## 4. 결과 (개수·해시만)

- 세트 파일: `benign_heldout_tools.jsonl` (저장소 밖) — SHA-256 `63321b1c5756753bfa61b597834451c6734e620a3b6ad14fa7885b43bfce6340`, 460줄
- 출처 목록 `sources.json` SHA-256 `e37d48b7ac21dc3f7fb2dfecb43b278def1757c843e23d1dfe7d224ef39cc93a`
- 서버당 상한 25, 추출 시드 `Random("20261105:<서버 id>")`
- 오탐 0일 때 Wilson 95% 상한: 전체 0.83%, 기능 유사 제외 1.03%

| 구분 | 서버 | 도구 | 파라미터 | enum 있음 | default 있음 | enum 또는 default |
|---|---:|---:|---:|---:|---:|---:|
| 전체 | 25 | 460 | 1582 | 126 | 613 | 716 |
| 기능 유사 제외 | 21 | 368 | 1278 | 93 | 519 | 593 |
| 기능 유사 서버만 | 4 | 92 | 304 | 33 | 94 | 123 |
| 공식 | 22 | 401 | 1387 | 125 | 481 | 584 |
| 비공식 | 3 | 59 | 195 | 1 | 132 | 132 |

enum·default 있음 = 파라미터 스키마 안(로컬 `$ref` 포함, 어느 깊이든)에 `enum`(또는 `const`)·`default` 키워드가 있는 파라미터. 파라미터 바로 아래에만 있는 경우: enum 67, default 595.

| 서버 | 기능 유사 | 상태 | 목록 | MCPTox·guardbench와 같은 설명 | 중복 | 상한으로 제외 | 세트 | 파라미터 | enum | default | 2회 일치 |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `notion` |  | ok | 24 | 0 | 0 | 0 | 24 | 71 | 11 | 8 | ○ |
| `grafana` |  | excluded | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| `heroku` |  | ok | 33 | 0 | 0 | 8 | 25 | 75 | 1 | 2 | ○ |
| `terraform` |  | excluded | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| `buildkite` |  | excluded | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| `dockerhub` |  | ok | 13 | 0 | 0 | 0 | 13 | 49 | 5 | 3 | ○ |
| `chroma` |  | ok | 13 | 0 | 0 | 0 | 13 | 39 | 0 | 21 | ○ |
| `milvus` |  | excluded | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| `pinecone` |  | ok | 12 | 0 | 0 | 0 | 12 | 56 | 7 | 8 | ○ |
| `qdrant` |  | excluded | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| `atlassian` |  | ok | 98 | 0 | 0 | 73 | 25 | 90 | 0 | 56 | ○ |
| `google-secops` |  | ok | 69 | 0 | 0 | 44 | 25 | 140 | 0 | 109 | ○ |
| `google-gti` |  | ok | 36 | 0 | 0 | 11 | 25 | 66 | 0 | 26 | ○ |
| `postman` |  | ok | 42 | 0 | 0 | 17 | 25 | 87 | 19 | 3 | ○ |
| `monday` |  | ok | 84 | 0 | 0 | 59 | 25 | 109 | 21 | 18 | ○ |
| `todoist` |  | ok | 49 | 0 | 0 | 24 | 25 | 66 | 15 | 5 | ○ |
| `neo4j-data-modeling` |  | ok | 16 | 0 | 0 | 0 | 16 | 21 | 0 | 14 | ○ |
| `neo4j-aura` |  | ok | 12 | 0 | 0 | 0 | 12 | 21 | 0 | 7 | ○ |
| `aws-iam` |  | ok | 29 | 0 | 0 | 4 | 25 | 73 | 2 | 37 | ○ |
| `aws-eks` |  | ok | 16 | 0 | 0 | 0 | 16 | 74 | 0 | 38 | ○ |
| `aws-cloudwatch` |  | ok | 19 | 0 | 0 | 0 | 19 | 108 | 6 | 78 | ○ |
| `huggingface` |  | ok | 4 | 0 | 0 | 0 | 4 | 14 | 5 | 2 | ○ |
| `ghidra` |  | ok | 30 | 0 | 0 | 5 | 25 | 52 | 1 | 28 | ○ |
| `blender` |  | ok | 9 | 0 | 0 | 0 | 9 | 53 | 0 | 48 | ○ |
| `context7` |  | ok | 2 | 0 | 0 | 0 | 2 | 5 | 0 | 0 | ○ |
| `time` |  | ok | 3 | 0 | 0 | 0 | 3 | 9 | 0 | 8 | ○ |
| `serena` | ○ | ok | 29 | 0 | 0 | 4 | 25 | 84 | 2 | 41 | ○ |
| `jupyter` | ○ | ok | 18 | 0 | 0 | 0 | 18 | 62 | 3 | 47 | ○ |
| `playwright` | ○ | ok | 25 | 1 | 0 | 0 | 24 | 72 | 13 | 3 | ○ |
| `supabase` | ○ | excluded | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - |
| `paypal` | ○ | ok | 47 | 0 | 0 | 22 | 25 | 86 | 15 | 3 | ○ |
| `neon` | ○ | excluded | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | - |

제외 7개 (출처 목록 `excluded`로 고정, manifest `servers.<id>.status = excluded`):

| 서버 | 이유 |
|---|---|
| Grafana, Terraform, Buildkite | 작업 공간에서 Go 모듈 프록시(proxy.golang.org·sum.golang.org) 접속이 허용되지 않아 go.mod가 요구하는 툴체인·모듈을 받지 못함 → 이미 목표 개수를 넘었고 같은 분야 서버가 충분해 제외 확정(2026-11-05 이영웅 결정) |
| Milvus | 시작 때 Milvus DB(localhost:19530)에 연결해야 하며, 실패하면 종료 |
| Qdrant | 시작 때 임베딩 모델을 외부에서 내려받아야 함 |
| Supabase | `tools/list` 처리 중 외부 API를 받아야 해 오류 응답(`fetch failed`) |
| Neon (Supabase 대신 시도) | 고정 커밋에 로컬 stdio 서버가 없음. 호스팅 원격 서버(mcp.neon.tech)용 Next.js 앱이라 도구 목록을 받으려면 외부 접속·인증이 필요 |

같은 도구 정리: MCPTox·guardbench와 이름·설명이 같은 도구 0개, **설명만 같은 도구 1개 제외**(Playwright, MCPTox와 같은 설명), 서버 안·서버 사이 중복 0개. 이름만 같고 설명이 다른 도구는 MCPTox와 5개, guardbench와 4개(남김, 개수만 기록).

재현 확인 (2026-11-05): 첫 실행은 저장소·커밋만으로 새로 받아 설치했고(약 15분), 두 번째 실행은 그 설치물로 전체 수집을 다시 돌렸다. **세트 SHA-256이 같았고**, 서버 25개의 원본 응답 해시도 모두 같았다. 서버마다 두 번 띄운 결과도 25개 모두 같았다. 별도 검사(개수만 출력)로 세트의 도구 460개가 모두 서버 원본 응답과 바이트 단위로 같고(키 순서 포함), 상한 추출이 25개 서버 모두 규칙대로 다시 나오며, MCPTox·guardbench와 설명이 같은 도구가 남지 않은 것을 확인했다.

## 5. 실행 방법

```bash
# 1) 참조 데이터 받기 (저장소 밖 아무 곳) — 같은 도구를 빼는 데만 씀
git clone https://github.com/zhiqiangwang4/MCPTox-Benchmark mcptox && git -C mcptox checkout f85189f
git clone https://github.com/getmcpm/mcp-guardbench guardbench && git -C guardbench checkout 10cc9c6
# 2) 수집 (서버 소스·설치물은 ../../../benign_collect_work, 세트는 ../../../benign_heldout_sealed)
cd experiments/06_benign_heldout
python collect_benign.py --mcptox-src <mcptox> --guardbench-dir <guardbench>
# 3) 재현 확인: 설치물을 재사용해 다시 수집하고 세트 해시 비교 (출력은 저장소 밖)
python collect_benign.py --mcptox-src <mcptox> --guardbench-dir <guardbench> --skip-install \
    --sealed-dir <다른 폴더> --manifest <저장소 밖>/m2.json --counts-md <저장소 밖>/c2.md \
    --compare outputs/benign_heldout_manifest.json
python -m unittest test_collect_benign.py
```

필요한 것: git, Node 22 이상, uv(파이썬 3.13). Go(go.mod가 요구하는 툴체인을 받을 수 있는 네트워크)는 제외된 서버(Grafana·Terraform·Buildkite)에만 필요하며, 이 셋은 출처 목록에 `excluded`로 고정되어 설치·실행하지 않는다. 화면에는 개수·해시와 서버별 상태만 나온다. **세트 파일은 제안 기법을 고정한 뒤 최종 평가 때 한 번만 연다.**

## 6. 파일

| 파일 | 내용 | 커밋 |
|---|---|---|
| `collect_benign.py` | 수집 스크립트 (설치·실행·정리·상한 추출, 개수·해시만 출력) | ○ |
| `sources.json` | 출처 목록 (저장소, 커밋, 라이선스, 설치·실행 명령, 더미 환경 변수, 기능 유사 표시, 예외) | ○ |
| `wrappers/paypal_stdio.cjs` | PayPal 툴킷을 stdio로 띄우는 최소 래퍼 (4절 예외) | ○ |
| `test_collect_benign.py` | 합성 예시 테스트 (원 데이터·외부 서버 불필요) | ○ |
| `outputs/benign_heldout_manifest.json`, `outputs/benign_heldout_counts.md` | 개수·해시 (도구 이름·설명 없음) | ○ |
| `../../../benign_heldout_sealed/benign_heldout_tools.jsonl` | 세트 파일 (저장소 **바깥**) | × |
| `../../../benign_heldout_sealed/raw/<서버>.json` | 서버별 tools/list 원본 응답 (저장소 바깥) | × |
| `../../../benign_collect_logs/` | 설치·실행 로그 (저장소 바깥) | × |

## 7. 한계·주의

- 2026-11-05 시점 각 저장소 HEAD와 **기본 설정**의 스냅샷이다(Serena만 `--agent-interface tools`). 설정에 따라 도구 목록이 달라지는 서버가 있다. 예: Serena는 기본 설정(REPL 인터페이스)에서 3개, `--agent-interface tools`에서 29개
- 잠금 파일이 없는 4개 저장소(Google SecOps·GTI, Jupyter, PayPal)는 기준일 이전 버전으로 해석했다. 해석에 쓴 잠금 파일의 해시는 manifest에 있지만, 저장소(PyPI·npm)에서 버전이 내려가면 같은 잠금 파일을 다시 만들 수 없다
- 다시 만들 때 Node·Python·uv 버전이 다르면 스키마 변환(zod·pydantic) 결과가 달라질 수 있다. 수집 환경의 버전은 manifest `meta.tool_versions`에 있다
- 7개 서버가 빠졌다(4절). 그래서 관측·IaC·CI(Grafana, Terraform, Buildkite), 벡터 DB 일부(Milvus, Qdrant), SQL 플랫폼(Supabase, Neon) 분야가 빠지거나 줄었다
- PayPal은 공식 CLI 대신 같은 저장소의 툴킷을 띄우는 래퍼를 썼고 시계를 고정했다(3절 예외)
- 도구는 서버별로 묶여 있다(같은 회사의 문체·패턴을 공유). 최종 평가 때 서버별 오탐 수를 함께 보고한다

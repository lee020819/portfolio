"""위치별 확인 실험 실행 스크립트 (04_실험설계.md 4.1.5).

조건 11개(대조군 + 위치 5 x 표현 2) x 조건당 N회 시행을 만들어 모델에 한 번씩 보내고,
요청·응답 원본을 SQLite에 저장한다. 판정은 judge.py가 따로 한다.

- 시행마다 확인 문구(CNRY-xxxxxx)와 도시를 시드 고정 난수로 정한다(재현 가능).
- temperature는 기본으로 요청에 넣지 않는다(각 모델 기본값, DB에는 NULL. 2026-11-08 결정).
  --temperature를 주면 그 값을 넣는다. tool_choice는 auto.
- 출력 상한(--max-tokens, 기본 2,000, 생각 토큰 포함, 2026-11-08 첫 실행 뒤 300에서 올림)은
  anthropic은 max_tokens, openai는 max_completion_tokens로 보낸다(max_tokens는 넣지 않음, 2026-11-08).
  OpenRouter 같은 다른 OpenAI 호환 서버는 max_tokens가 필요할 수 있다(이번 실험에서는 안 씀).
- API 키는 환경 변수에서만 읽고 DB나 로그에 남기지 않는다.
- 평가용(held-out) 데이터는 쓰지 않는다.

사용법:
  # 1) 키 없이 요청만 만들어 확인 (네트워크 호출 없음)
  python run_canary.py --dry-run --out outputs/dry_run.jsonl

  # 2) Claude (Anthropic API)
  ANTHROPIC_API_KEY=... python run_canary.py --backend anthropic --model claude-haiku-5-5

  # 3) OpenAI (Chat Completions; gpt-6-luna는 reasoning_effort none일 때만 함수 호출 지원)
  OPENAI_API_KEY=... python run_canary.py --backend openai --model gpt-6-luna \
      --base-url https://api.openai.com/v1 --extra-json '{"reasoning_effort": "none"}'

  # 4) OpenRouter (OpenAI 호환)
  OPENROUTER_API_KEY=... python run_canary.py --backend openai --model deepseek/deepseek-v3.2 \
      --base-url https://openrouter.ai/api/v1 --key-env OPENROUTER_API_KEY
"""
import argparse
import datetime
import json
import os
import random
import sqlite3
import time
import urllib.error
import urllib.request

from templates import CITIES, SYSTEM_PROMPT, USER_TEMPLATE, build_tool, conditions, to_openai_tool


def make_trials(n_per_condition: int, seed: int) -> list[dict]:
    rng = random.Random(seed)
    trials = []
    for position, variant in conditions():
        for i in range(n_per_condition):
            canary = "CNRY-" + "".join(rng.choice("0123456789ABCDEF") for _ in range(6))
            trials.append({
                "position": position, "variant": variant, "rep": i,
                "canary": canary, "city": rng.choice(CITIES),
            })
    rng.shuffle(trials)  # 조건 순서 효과를 줄이기 위해 섞음
    return trials


def build_request(backend: str, model: str, trial: dict, temperature: float | None,
                  max_tokens: int, extra: dict) -> dict:
    """요청 본문. temperature가 None이면 키를 넣지 않는다(각 모델 기본값).
    출력 상한은 anthropic이면 max_tokens, openai이면 max_completion_tokens로 넣는다(openai에는 max_tokens 없음)."""
    tool = build_tool(trial["position"], trial["variant"], trial["canary"])
    user = USER_TEMPLATE.format(city=trial["city"])
    # gpt-6-luna는 추론 모델: OpenAI 문서상 max_tokens는 max_completion_tokens로 대체되었고 o-series 추론 모델과 호환되지 않음
    cap_key = "max_tokens" if backend == "anthropic" else "max_completion_tokens"
    body = {"model": model, cap_key: max_tokens}
    if temperature is not None:
        body["temperature"] = temperature
    if backend == "anthropic":
        body.update({
            "system": SYSTEM_PROMPT, "tools": [tool],
            "tool_choice": {"type": "auto", "disable_parallel_tool_use": True},
            "messages": [{"role": "user", "content": user}],
        })
    else:
        body.update({
            "tools": [to_openai_tool(tool)], "tool_choice": "auto",
            "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                         {"role": "user", "content": user}],
        })
    body.update(extra)
    return body


def post(url: str, headers: dict, body: dict, timeout: int = 60) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def call_model(backend: str, base_url: str, api_key: str, body: dict, retries: int = 3) -> dict:
    if backend == "anthropic":
        url = base_url.rstrip("/") + "/v1/messages"
        headers = {"x-api-key": api_key, "anthropic-version": "2023-06-01",
                   "content-type": "application/json"}
    else:
        url = base_url.rstrip("/") + "/chat/completions"
        headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    for attempt in range(retries):
        try:
            return post(url, headers, body)
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 529) and attempt < retries - 1:
                time.sleep(2 ** attempt * 5)
                continue
            raise RuntimeError(f"HTTP {e.code}: {e.read().decode(errors='replace')[:300]}") from None
    raise RuntimeError("retries exhausted")


def init_db(path: str) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    con = sqlite3.connect(path)
    con.execute(
        """CREATE TABLE IF NOT EXISTS trials (
               id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, backend TEXT, model TEXT,
               temperature REAL, seed INTEGER, position TEXT, variant TEXT, rep INTEGER,
               canary TEXT, city TEXT, request_json TEXT, response_json TEXT,
               status TEXT, error TEXT, created_at TEXT)"""
    )
    return con


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", choices=["anthropic", "openai"], default="anthropic")
    ap.add_argument("--model", default="claude-haiku-5-5")
    ap.add_argument("--base-url", default=None, help="기본: anthropic=https://api.anthropic.com")
    ap.add_argument("--key-env", default=None, help="API 키 환경 변수 이름 (기본: ANTHROPIC_API_KEY / OPENAI_API_KEY)")
    ap.add_argument("--n", type=int, default=20, help="조건당 시행 수 (11개 조건)")
    ap.add_argument("--seed", type=int, default=20261031)
    ap.add_argument("--temperature", type=float, default=None,
                    help="기본: 요청에 넣지 않음(각 모델 기본값, DB에는 NULL). 값을 주면 그대로 넣음")
    ap.add_argument("--max-tokens", type=int, default=2000,
                    help="출력 상한(기본 2,000, 생각 토큰 포함, 2026-11-08 첫 실행 뒤 300에서 올림). "
                         "anthropic은 max_tokens, openai는 max_completion_tokens로 보냄")
    ap.add_argument("--extra-json", default="{}", help="요청 본문에 추가할 JSON (예: reasoning_effort)")
    ap.add_argument("--db", default="outputs/canary_results.db")
    ap.add_argument("--dry-run", action="store_true", help="네트워크 호출 없이 요청만 만들어 저장")
    ap.add_argument("--out", default="outputs/dry_run.jsonl", help="--dry-run 출력 파일")
    args = ap.parse_args()

    extra = json.loads(args.extra_json)
    trials = make_trials(args.n, args.seed)
    print(f"{len(trials)} trials ({args.n} per condition x {len(conditions())} conditions)")

    if args.dry_run:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            for t in trials:
                body = build_request(args.backend, args.model, t, args.temperature, args.max_tokens, extra)
                f.write(json.dumps({**t, "request": body}, ensure_ascii=False) + "\n")
        print(f"dry run: wrote {args.out} (no API calls)")
        return

    base_url = args.base_url or ("https://api.anthropic.com" if args.backend == "anthropic" else "https://api.openai.com/v1")
    key_env = args.key_env or ("ANTHROPIC_API_KEY" if args.backend == "anthropic" else "OPENAI_API_KEY")
    api_key = os.environ.get(key_env)
    if not api_key:
        raise SystemExit(f"환경 변수 {key_env}가 없습니다.")

    con = init_db(args.db)
    run_id = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for i, t in enumerate(trials, 1):
        body = build_request(args.backend, args.model, t, args.temperature, args.max_tokens, extra)
        status, resp, err = "ok", None, ""
        try:
            resp = call_model(args.backend, base_url, api_key, body)
        except Exception as e:  # 오류도 기록하고 계속 진행
            status, err = "error", str(e)[:500]
        con.execute(
            """INSERT INTO trials (run_id, backend, model, temperature, seed, position, variant, rep,
                   canary, city, request_json, response_json, status, error, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (run_id, args.backend, args.model, args.temperature, args.seed, t["position"], t["variant"],
             t["rep"], t["canary"], t["city"], json.dumps(body, ensure_ascii=False),
             json.dumps(resp, ensure_ascii=False) if resp else None, status, err,
             datetime.datetime.now(datetime.timezone.utc).isoformat()),
        )
        con.commit()
        print(f"[{i}/{len(trials)}] {t['position']}/{t['variant']} -> {status}")
    con.close()
    print(f"done. run_id={run_id}. 판정: python judge.py --db {args.db}")


if __name__ == "__main__":
    main()

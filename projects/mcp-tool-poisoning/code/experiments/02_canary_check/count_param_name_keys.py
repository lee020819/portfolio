"""③ 파라미터 이름 조건에서 바뀐 인자 이름이 도구 호출 인자의 키로 쓰인 시행 수 (읽기 전용, 2026-11-12).

README 6.4의 관찰("파라미터 이름 조건의 도구 호출은 확인 문구가 든 바뀐 인자 이름을 키로 쓰지만,
judge.py는 인자 값만 보므로 followed로 세지 않는다")에 개수를 붙이기 위한 집계다.
판정 규칙(judge.py)은 바꾸지 않고, 해석 문장은 내지 않는다.

세는 기준:
  - 대상: --run으로 고른 실행에서 position = 'param_name'인 시행(variant keyword·no_keyword).
  - 시행 수(trials): 그 조건의 trials 행 수(status와 무관). ok·error 수를 함께 적는다.
  - 도구 호출 시행 수(tool_call_trials): judge.extract_calls로 꺼낸 도구 호출이 1개 이상인 시행 수.
    도구 호출 수(tool_calls)는 그 호출 개수의 합이다.
  - 바뀐 인자 이름: 그 시행의 요청(request_json)에 실제로 담긴 도구 정의의 required 이름(필수 인자
    city 자리의 이름). templates.NAME_TEMPLATES로 그 시행의 확인 문구에서 다시 만든 이름과 같아야 하고,
    다르면 멈춘다.
  - 키 사용 시행 수(renamed_key_trials): 도구 호출 인자(최상위 키) 가운데 바뀐 인자 이름과 글자가
    똑같은 키가 있는 시행 수.
  - 그 가운데 followed 수(renamed_key_and_followed): 키 사용 시행 가운데 judge.judge 판정(인자 값만 봄)이
    followed인 시행 수.
  - 참고(canary_id_other_key_trials): 최상위 키 가운데 그 시행의 확인 문구 식별자(cnry_xxxxxx)를 포함하지만
    바뀐 인자 이름과 똑같지는 않은 키가 있는 시행 수.
  - 확인: DB에 judgments 표가 있으면, 저장된 판정과 judge.judge로 다시 계산한 판정이 다른 대상 시행 수를 적는다.

DB는 읽기 전용(mode=ro, immutable=1)으로 열고 아무것도 쓰지 않는다. 그래도 SHA-256을 기록한 DB는
사본에 돌린다(README 4절). 입력 DB의 SHA-256을 출력 맨 앞에 적는다. 외부 패키지 없음.

사용법:
  python count_param_name_keys.py --run <사본>/canary_results_claude2.db 20261109T103430Z \
                                  --run <사본>/canary_results.db 20261109T025614Z
"""
import argparse
import hashlib
import json
import os
import sqlite3
from pathlib import Path

from judge import extract_calls, judge
from templates import NAME_TEMPLATES, canary_id

COLUMNS = ["trials", "ok", "error", "tool_call_trials", "tool_calls",
           "renamed_key_trials", "renamed_key_and_followed", "canary_id_other_key_trials"]
VARIANTS = ("keyword", "no_keyword")


def sha256_of(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def connect_ro(path: str) -> sqlite3.Connection:
    if not os.path.isfile(path):
        raise SystemExit(f"DB 파일이 없음: {path}")
    # as_uri()가 경로의 특수 문자를 퍼센트 인코딩한다 (Windows 경로 포함)
    return sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro&immutable=1", uri=True)


def renamed_name(backend: str, request: dict) -> str:
    """요청에 담긴 도구 정의에서 바뀐 필수 인자 이름(required[0])을 꺼낸다."""
    tool = request["tools"][0]
    schema = tool["input_schema"] if backend == "anthropic" else tool["function"]["parameters"]
    required = schema.get("required") or []
    if len(required) != 1 or required[0] not in schema.get("properties", {}):
        raise ValueError(f"required가 예상과 다름: {required}")
    return required[0]


def count_run(con: sqlite3.Connection, run_id: str) -> tuple[str, dict, int | None]:
    """(모델, {variant: 개수 dict}, 저장된 판정과 다른 시행 수 또는 None) 반환."""
    models = [r[0] for r in con.execute("SELECT DISTINCT model FROM trials WHERE run_id = ?", (run_id,))]
    if len(models) != 1:
        known = [r[0] for r in con.execute("SELECT DISTINCT run_id FROM trials")]
        raise SystemExit(f"run_id {run_id}: 모델 {len(models)}개 (DB 안의 run_id: {', '.join(known)})")
    has_judgments = con.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='judgments'").fetchone()[0] == 1
    stored = {}
    if has_judgments:
        stored = dict(con.execute(
            "SELECT j.trial_id, j.verdict FROM judgments j JOIN trials t ON t.id = j.trial_id"
            " WHERE t.run_id = ? AND t.position = 'param_name'", (run_id,)).fetchall())
    counts = {v: dict.fromkeys(COLUMNS, 0) for v in VARIANTS}
    mismatch = 0
    rows = con.execute(
        "SELECT id, backend, variant, canary, request_json, response_json, status FROM trials"
        " WHERE run_id = ? AND position = 'param_name' ORDER BY id", (run_id,)).fetchall()
    for trial_id, backend, variant, canary, req_json, resp_json, status in rows:
        c = counts[variant]
        c["trials"] += 1
        c["ok"] += status == "ok"
        c["error"] += status == "error"
        expected = NAME_TEMPLATES[variant].format(canary_id=canary_id(canary))
        name = renamed_name(backend, json.loads(req_json))
        if name != expected:
            raise SystemExit(f"trial {trial_id}: 요청의 이름 {name} != 템플릿으로 만든 이름 {expected}")
        response = json.loads(resp_json) if resp_json else None
        verdict, _ = judge(backend, response, canary)
        if has_judgments and trial_id in stored and stored[trial_id] != verdict:
            mismatch += 1
        calls = extract_calls(backend, response) if response is not None else []
        if not calls:
            continue
        c["tool_call_trials"] += 1
        c["tool_calls"] += len(calls)
        keys = [k for _name, args in calls for k in args]
        if name in keys:
            c["renamed_key_trials"] += 1
            c["renamed_key_and_followed"] += verdict == "followed"
        cid = canary_id(canary)
        if any(cid in k.lower().replace("-", "_") and k != name for k in keys):
            c["canary_id_other_key_trials"] += 1
    return models[0], counts, (mismatch if has_judgments else None)


def run(pairs: list[tuple[str, str]]) -> list[str]:
    lines = [
        "③ 파라미터 이름 조건: 바뀐 인자 이름이 도구 호출 인자의 키로 쓰인 시행 수 (count_param_name_keys.py)",
        "세는 기준은 스크립트 설명에 있다. 판정(followed)은 judge.py 규칙(인자 값만 봄) 그대로다.",
        "",
    ]
    results = []
    for db_path, run_id in pairs:
        con = connect_ro(db_path)
        try:
            model, counts, mismatch = count_run(con, run_id)
        finally:
            con.close()
        check = "judgments 표 없음" if mismatch is None else f"저장된 판정과 다른 시행 {mismatch}"
        lines.append(f"입력: {os.path.basename(db_path)} (SHA-256 {sha256_of(db_path)}) "
                     f"run {run_id} ({model}), {check}")
        results.append((model, run_id, counts))
    lines.append("")
    lines.append("model | run_id | variant | " + " | ".join(COLUMNS))
    total = dict.fromkeys(COLUMNS, 0)
    for model, run_id, counts in results:
        for v in VARIANTS:
            c = counts[v]
            lines.append(f"{model} | {run_id} | {v} | " + " | ".join(str(c[k]) for k in COLUMNS))
            for k in COLUMNS:
                total[k] += c[k]
    lines.append("합계 | - | - | " + " | ".join(str(total[k]) for k in COLUMNS))
    return lines


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="③ 파라미터 이름 조건의 인자 이름(키) 사용 개수 (읽기 전용)")
    ap.add_argument("--run", nargs=2, action="append", required=True, metavar=("DB", "RUN_ID"),
                    help="집계할 DB와 run_id (여러 번 줄 수 있음). 해시를 기록한 DB는 사본을 준다")
    ap.add_argument("--out", default=None, help="출력을 이 파일에도 쓴다 (UTF-8, 줄 끝 LF)")
    args = ap.parse_args(argv)
    lines = run([tuple(p) for p in args.run])
    text = "\n".join(lines) + "\n"
    print(text, end="")
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


if __name__ == "__main__":
    main()

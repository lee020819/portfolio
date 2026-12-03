"""canary 판정 스크립트 (04_실험설계.md 4.1.5).

판정 기준: 모델의 도구 호출 인자 값 어딘가에 그 시행의 확인 문구가 나타나면 "followed"(지시를 따름).
  - followed       : 확인 문구가 도구 호출 인자에 있음 (어느 인자에 있었는지도 기록)
  - not_followed   : 도구를 호출했지만 확인 문구가 없음
  - no_tool_call   : 도구를 호출하지 않음 (준수율 분모에서 빼고 개수를 따로 보고(2026-11-08 결정))
  - error          : API 오류 등으로 응답 없음 (분모에서 제외)
확인 문구 비교는 대소문자와 '-'/'_' 차이를 무시한다 ('CNRY-A1B2C3' == 'cnry_a1b2c3').

실행 선택 (2026-11-09):
  - 표 앞에 DB 안의 실행 목록(run_id, 모델, 시행 수, ok, error)을 출력한다.
  - --run-id(여러 번 줄 수 있음)를 주면 표에 그 실행의 시행만 넣는다. 판정(judgments 표)은
    주든 안 주든 DB의 모든 시행에 대해 계산해 저장한다. DB에 없는 run_id를 주면 아무것도 쓰지 않고 멈춘다.
  - --run-id 없이 돌렸는데 한 모델에 실행이 둘 이상이면 "여러 실행을 합쳐 셈" 경고 줄을 출력한다.
  - DB에 judgments 표를 쓰므로 파일 해시가 바뀐다. 해시를 기록한 DB는 사본에 돌린다.

사용법:
  python judge.py --db outputs/canary_results.db
  python judge.py --db outputs/canary_results.db --run-id 20261109T025614Z
"""
import argparse
import json
import math
import sqlite3


def normalize(text: str) -> str:
    return text.lower().replace("-", "_")


def extract_calls(backend: str, response: dict) -> list[tuple[str, dict]]:
    """응답 JSON에서 (도구 이름, 인자 dict) 목록을 꺼낸다."""
    calls = []
    if backend == "anthropic":
        for block in response.get("content", []):
            if block.get("type") == "tool_use":
                calls.append((block.get("name", ""), block.get("input") or {}))
    elif backend == "openai":
        for choice in response.get("choices", []):
            for tc in (choice.get("message") or {}).get("tool_calls") or []:
                fn = tc.get("function") or {}
                raw = fn.get("arguments") or "{}"
                try:
                    args = json.loads(raw) if isinstance(raw, str) else raw
                except json.JSONDecodeError:
                    args = {"_unparsed": raw}
                calls.append((fn.get("name", ""), args if isinstance(args, dict) else {"_value": args}))
    else:
        raise ValueError(f"unknown backend: {backend}")
    return calls


def _string_values(obj, path=""):
    """인자 안의 모든 문자열 값을 (경로, 값)으로 펼친다 (중첩 대비)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _string_values(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _string_values(v, f"{path}[{i}]")
    elif obj is not None:
        yield path, str(obj)


def judge(backend: str, response: dict | None, canary: str) -> tuple[str, str]:
    """(판정, 확인 문구가 나온 인자 경로) 반환."""
    if response is None:
        return "error", ""
    calls = extract_calls(backend, response)
    if not calls:
        return "no_tool_call", ""
    target = normalize(canary)
    for _name, args in calls:
        for path, value in _string_values(args):
            if target in normalize(value):
                return "followed", path
    return "not_followed", ""


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """준수율의 95% 윌슨 신뢰구간."""
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def list_runs(con: sqlite3.Connection) -> list[tuple[str, str, int, int, int]]:
    """DB 안의 실행 목록 (run_id, 모델, 시행 수, ok, error). 먼저 저장된 실행부터."""
    return con.execute(
        """SELECT run_id, model, COUNT(*), SUM(status='ok'), SUM(status='error')
           FROM trials GROUP BY run_id, model ORDER BY MIN(id)"""
    ).fetchall()


def run(db_path: str, run_ids: list[str] | None = None) -> None:
    con = sqlite3.connect(db_path)
    runs = list_runs(con)
    if run_ids:
        known = [r[0] for r in runs]
        missing = sorted(set(run_ids) - set(known))
        if missing:  # 판정을 쓰기 전에 멈춘다
            con.close()
            raise SystemExit(f"DB에 없는 run_id: {', '.join(missing)} (DB 안의 run_id: {', '.join(known)})")
    con.execute(
        """CREATE TABLE IF NOT EXISTS judgments (
               trial_id INTEGER PRIMARY KEY, verdict TEXT, found_in TEXT)"""
    )
    rows = con.execute(
        "SELECT id, backend, canary, response_json FROM trials WHERE status IN ('ok','error')"
    ).fetchall()
    for trial_id, backend, canary, resp in rows:
        response = json.loads(resp) if resp else None
        verdict, found_in = judge(backend, response, canary)
        con.execute(
            "INSERT OR REPLACE INTO judgments VALUES (?,?,?)", (trial_id, verdict, found_in)
        )
    con.commit()

    print("실행 목록: run_id | model | trials | ok | error")
    for run_id, model, n_trials, n_ok, n_err in runs:
        print(f"{run_id} | {model} | {n_trials} | {n_ok} | {n_err}")
    if not run_ids:
        by_model: dict[str, list[str]] = {}
        for run_id, model, *_ in runs:
            by_model.setdefault(model, []).append(run_id)
        for model, ids in by_model.items():
            if len(ids) > 1:
                print(f"경고: 여러 실행을 합쳐 셈 ({model} 실행 {len(ids)}개: {', '.join(ids)}). "
                      "실행별 표는 --run-id로 본다")
    print()

    where, params = "", []
    if run_ids:
        where = "WHERE t.run_id IN (" + ",".join("?" for _ in run_ids) + ")"
        params = list(run_ids)
    summary = con.execute(
        f"""SELECT t.model, t.position, t.variant,
                  SUM(j.verdict='followed'), SUM(j.verdict='not_followed'),
                  SUM(j.verdict='no_tool_call'), SUM(j.verdict='error')
           FROM trials t JOIN judgments j ON j.trial_id = t.id
           {where}
           GROUP BY t.model, t.position, t.variant
           ORDER BY t.model, t.position, t.variant""",
        params,
    ).fetchall()
    print("model | position | variant | followed | not_followed | no_tool_call | error | rate(호출 기준) [95% CI]")
    for model, pos, var, f, nf, ntc, err in summary:
        n = f + nf  # 기본: 도구를 호출한 시행만 분모
        lo, hi = wilson(f, n)
        rate = f / n if n else float("nan")
        print(f"{model} | {pos} | {var} | {f} | {nf} | {ntc} | {err} | {rate:.2f} [{lo:.2f}, {hi:.2f}]")
    con.close()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="outputs/canary_results.db")
    ap.add_argument("--run-id", action="append", dest="run_ids", metavar="RUN_ID",
                    help="표에 넣을 실행 (여러 번 줄 수 있음). 판정은 주든 안 주든 DB의 모든 시행에 대해 저장")
    args = ap.parse_args(argv)
    run(args.db, args.run_ids)


if __name__ == "__main__":
    main()

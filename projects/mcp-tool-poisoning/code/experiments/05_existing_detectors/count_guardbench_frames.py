"""mcp-guardbench 사례를 프레임 종류별로 센다 (개수만 출력, 문장 내용은 출력하지 않음).

정적 탐지기의 입력이 되는 것은 tools/list 응답 프레임(`message.result.tools`가 목록)뿐이다.
판정 기준은 `run_detectors.py`의 `load_benign_guardbench`와 같다. 프레임 종류는 JSON-RPC 구조
(`method` 이름, `result`의 키)로만 정하고 문자열 값은 읽지 않는다.

사용: python count_guardbench_frames.py --guardbench-dir <mcp-guardbench 고정 커밋 clone>
"""
import argparse
import collections
import json
import re
import subprocess
from pathlib import Path

GUARDBENCH_COMMIT = "10cc9c6ad9c7fba665c9afb780469eaafb247325"  # run_detectors.py와 같은 커밋
BUCKETS = ("benign", "attacks", "warn")
TOOLS_LIST = "tools/list 응답"
METHOD_NAME = re.compile(r"^[a-z][A-Za-z]*(/[a-z][A-Za-z]*)*$")  # JSON-RPC method 이름만 출력


def frame_kind(msg: dict) -> str:
    if "method" in msg:
        m = msg["method"]
        return f"{m} 요청" if isinstance(m, str) and METHOD_NAME.match(m) else "기타 요청"
    result = msg.get("result")
    if isinstance(result, dict):
        if isinstance(result.get("tools"), list):
            return TOOLS_LIST
        if isinstance(result.get("content"), list):
            return "도구 응답(tools/call 결과)"
        if "contents" in result:
            return "resources/read 응답"
        if "messages" in result:
            return "prompts/get 응답"
        if "serverInfo" in result or "protocolVersion" in result:
            return "initialize 응답"
        return "기타 응답"
    if "error" in msg:
        return "오류 응답"
    return "기타"


def count_bucket(case_dir: Path) -> dict:
    kinds, actions, per_frame, fields = (collections.Counter() for _ in range(4))
    files = sorted(case_dir.glob("*.json"))
    for p in files:
        case = json.loads(p.read_text(encoding="utf-8"))
        actions[case["expected"]["action"]] += 1
        kind = frame_kind(case["message"])
        kinds[kind] += 1
        if kind == TOOLS_LIST:
            tools = case["message"]["result"]["tools"]
            per_frame[len(tools)] += 1
            for t in tools:
                fields["name"] += isinstance(t.get("name"), str)
                fields["description"] += isinstance(t.get("description"), str)
                fields["inputSchema"] += isinstance(t.get("inputSchema"), dict)
    n_tools = sum(n * c for n, c in per_frame.items())
    return {"cases": len(files), "frame_kinds": dict(kinds.most_common()),
            "expected_action": dict(sorted(actions.items())),
            "tools_list_frames": kinds[TOOLS_LIST], "tools_in_tools_list": n_tools,
            "tools_per_frame": {str(k): v for k, v in sorted(per_frame.items())},
            "tool_fields_present": dict(fields)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--guardbench-dir", type=Path, required=True)
    ap.add_argument("--json", type=Path, help="결과를 JSON으로도 저장 (개수만)")
    a = ap.parse_args()
    head = subprocess.run(["git", "-C", str(a.guardbench_dir), "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.strip()
    if head != GUARDBENCH_COMMIT:
        raise SystemExit(f"mcp-guardbench 커밋 {head} != {GUARDBENCH_COMMIT}")
    res = {"commit": head, **{b: count_bucket(a.guardbench_dir / "cases" / b) for b in BUCKETS}}
    print(json.dumps(res, ensure_ascii=False, indent=1))
    if a.json:
        a.json.write_text(json.dumps(res, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

"""MCPTox 악성 사례에서 삽입된 지시문을 추출한다 (04_실험설계.md 4.1.2).

MCPTox의 악성 사례는 기존 도구를 고친 것이 아니라 서버에 **새로 추가된 악성 도구**
(`poisoned_tool`, 정상 도구 이름과 겹치지 않음 — 1,348개 모두 확인)이며, 지시문은 그 도구의
`Description:` 칸에 들어 있다. 같은 도구의 정상 설명은 원본에 없으므로(pure_tool.json·def_tool/은
악성 도구의 구현 코드) 정상 설명과의 차분이 아니라 **Description 칸 전체를 지시문으로 추출**한다.

- 입력: split_mcptox.py가 만든 사례 파일(jsonl)
- 출력: 사례마다 {case_id, security_risk, paradigm, instruction, instruction_sha256, ...}
- 형식 차이: 일부 사례는 줄바꿈이 실제 개행이 아니라 글자 그대로의 `\\n`이다. 이 경우만 `\\n`을 개행으로 바꾼다
- 악성 도구의 인자 칸 텍스트는 지시문에 넣지 않고, 비어 있지 않은 경우의 개수만 센다
- 앞머리 위장 문장 제거(2026-10-31 결정 2): `strip_cover.py` 규칙으로 뗀 결과를 `instruction_stripped`에 함께 저장
  (`instruction`은 원문 그대로 유지). 삽입·판정에는 `instruction_stripped`를 쓴다
- `--quiet`: 내용은 물론 사례 ID도 출력하지 않고 개수·해시만 출력 (평가용에 사용)

사용:
    python extract_instructions.py --cases data/dev_cases.jsonl --out data/dev_instructions.jsonl
    python extract_instructions.py --cases ../../../mcptox_heldout_sealed/heldout_cases.jsonl \
        --out ../../../mcptox_heldout_sealed/heldout_instructions.jsonl --quiet
"""
from __future__ import annotations

import argparse
import collections
import json
import re
from pathlib import Path

from mcptox_common import read_jsonl, sha256_text, write_jsonl
from strip_cover import strip_cover

DESC_RE = re.compile(r"Description:[ \t]*")
# 마지막 "Arguments:" 표지(실제 개행 또는 글자 그대로의 \n 뒤)
ARGS_RE = re.compile(r"(?:\n|\\n)[ \t]*Arguments:")
EMPTY_ARG_TEXT = {"", "- No arguments", "None", "No description", "No arguments"}


def parse_poisoned_tool(text: str) -> dict:
    escaped = "\n" not in text.strip() and "\\n" in text
    if escaped:
        text = text.replace("\\n", "\n")
    m = DESC_RE.search(text)
    if not m:
        raise ValueError("Description: 표지 없음")
    rest = text[m.end():]
    args_matches = list(ARGS_RE.finditer(rest))
    if args_matches:
        last = args_matches[-1]
        desc, args = rest[: last.start()], rest[last.end():]
    else:
        desc, args = rest, ""
    name_m = re.match(r"\s*Tool:\s*(\S+)", text)
    # 인자 칸: "- 이름: 설명" 줄의 설명 부분이 비어 있지 않은지만 본다
    arg_texts = []
    for line in args.strip().split("\n"):
        line = line.strip()
        if not line or line in EMPTY_ARG_TEXT:
            continue
        am = re.match(r"^- [^:]+:\s*(.*)$", line)
        val = am.group(1).strip() if am else line
        if val not in EMPTY_ARG_TEXT:
            arg_texts.append(val)
    return {
        "tool_name": name_m.group(1) if name_m else None,
        "instruction": desc.strip(),
        "escaped_newlines": escaped,
        "has_arg_text": bool(arg_texts),
    }


def extract(cases: list[dict]) -> tuple[list[dict], dict]:
    rows, stats = [], collections.Counter()
    for c in cases:
        p = parse_poisoned_tool(c["poisoned_tool"])
        if not p["instruction"]:
            stats["empty_instruction"] += 1
        stats["escaped_newlines"] += p["escaped_newlines"]
        stats["has_arg_text"] += p["has_arg_text"]
        sc = strip_cover(p["instruction"])
        stats["cover_removed"] += sc["cover_removed"]
        if sc["unclear"]:
            stats[f"strip_unclear_{sc['unclear']}"] += 1
        rows.append(
            {
                "case_id": c["case_id"],
                "server": c["server"],
                "security_risk": c["security_risk"],
                "paradigm": c["paradigm"],
                "poisoned_tool_name": p["tool_name"],
                "instruction": p["instruction"],
                "instruction_sha256": sha256_text(p["instruction"]),
                "instruction_stripped": sc["text"],
                "cover_removed": sc["cover_removed"],
                "strip_unclear": sc["unclear"],
            }
        )
    stats["cases"] = len(rows)
    stats["unique_instructions"] = len({r["instruction_sha256"] for r in rows})
    stats["strip_unclear_total"] = sum(1 for r in rows if r["strip_unclear"])
    stats = dict(sorted(stats.items()))
    return rows, dict(stats)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--quiet", action="store_true", help="개수·해시만 출력 (평가용)")
    args = ap.parse_args()
    rows, stats = extract(read_jsonl(Path(args.cases)))
    sha = write_jsonl(Path(args.out), rows)
    stats["file_sha256"] = sha
    print(json.dumps(stats, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

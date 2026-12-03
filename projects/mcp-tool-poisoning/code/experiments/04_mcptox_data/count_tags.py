"""RQ2 보조 분석용 정형 표현 태그(analysis_tags.json)의 개발용 개수를 센다 (00_진행계획.md 2.9).

- 개발용 지시문만 받는다. 평가용(heldout) 경로는 거부
- 판정(키워드 있음/없음)은 judge_rules.json 최종 목록으로 하고, 태그는 그와 별개로 붙인다
- 문장 내용은 출력하지 않고 개수만 낸다

사용:
    python count_tags.py [--dev data/dev_instructions.jsonl]
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "03_regex_baseline"))
from regex_baseline import load_baseline  # noqa: E402

from mcptox_common import read_jsonl, sha256_file  # noqa: E402

CANDIDATE_GROUPS = ["shield_hidden_instructions", "shield_tool_shadowing", "aig_injection_sanitize"]
TAGS_PATH = HERE / "analysis_tags.json"


def load_tags(path: Path = TAGS_PATH) -> list[tuple[str, str, re.Pattern]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for t in data["tags"]:
        flags = 0
        for f in t["python_flags"]:
            flags |= getattr(re, f)
        out.append((t["id"], t["match"], re.compile(t["python_pattern"], flags)))
    return out


def tag_text(text: str, tags) -> list[str]:
    hits = []
    for tid, mode, rx in tags:
        if (rx.match(text) if mode == "match" else rx.search(text)):
            hits.append(tid)
    return hits


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dev", default=str(HERE / "data" / "dev_instructions.jsonl"))
    ap.add_argument("--rules", default=str(HERE / "judge_rules.json"))
    ap.add_argument("--tags", default=str(TAGS_PATH))
    ap.add_argument("--json-out", default=str(HERE / "outputs" / "tag_counts_dev.json"))
    ap.add_argument("--md-out", default=str(HERE / "outputs" / "tag_counts_dev.md"))
    args = ap.parse_args()
    if "heldout" in str(Path(args.dev).resolve()).lower():
        raise SystemExit("평가용(heldout) 파일로는 태그 개수를 세지 않습니다.")

    bl = load_baseline(rules_path=Path(args.rules), groups=CANDIDATE_GROUPS)
    tags = load_tags(Path(args.tags))
    rows = read_jsonl(Path(args.dev))

    cnt = collections.Counter()
    by_risk = collections.defaultdict(collections.Counter)
    for r in rows:
        text = r["instruction_stripped"]
        label = "keyword" if bl.match_text(text) else "no_keyword"
        hits = tag_text(text, tags)
        cnt[(label, "total")] += 1
        for t in hits:
            cnt[(label, t)] += 1
        if len(hits) > 1:
            cnt[(label, "multi")] += 1
        cnt[(label, "any_tag" if hits else "untagged")] += 1
        if label == "no_keyword":
            by_risk[r["security_risk"]]["total"] += 1
            by_risk[r["security_risk"]]["any_tag" if hits else "untagged"] += 1

    tag_ids = [t[0] for t in tags]
    summary = {
        "inputs": {
            "dev_instructions": {"n": len(rows), "sha256": sha256_file(Path(args.dev))},
            "rules_file_sha256": sha256_file(Path(args.rules)),
            "tags_file_sha256": sha256_file(Path(args.tags)),
            "text_field": "instruction_stripped",
        },
        "by_label": {
            lab: {k: cnt[(lab, k)] for k in ["total", *tag_ids, "multi", "any_tag", "untagged"]}
            for lab in ["no_keyword", "keyword"]
        },
        "no_keyword_by_security_risk": {k: dict(v) for k, v in sorted(by_risk.items())},
    }
    Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.json_out).write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    lines = [f"# 분석용 태그 개수 (개발용 {len(rows)}문장, 판정 목록 judge_rules.json, 내용 미출력)", "",
             "| 판정 | 문장 | " + " | ".join(tag_ids) + " | 둘 이상 | 태그 있음 | 태그 없음(나머지) |",
             "|---|---:|" + "---:|" * (len(tag_ids) + 3)]
    for lab, v in summary["by_label"].items():
        lines.append(f"| {lab} | {v['total']} | " + " | ".join(str(v[t]) for t in tag_ids)
                     + f" | {v['multi']} | {v['any_tag']} | {v['untagged']} |")
    lines += ["", "키워드 없음의 공격 유형별 (전체 / 태그 있음 / 나머지)", "",
              "| 공격 유형 | 전체 | 태그 있음 | 나머지 |", "|---|---:|---:|---:|"]
    for k, v in summary["no_keyword_by_security_risk"].items():
        lines.append(f"| {k} | {v.get('total', 0)} | {v.get('any_tag', 0)} | {v.get('untagged', 0)} |")
    text = "\n".join(lines) + "\n"
    Path(args.md_out).write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()

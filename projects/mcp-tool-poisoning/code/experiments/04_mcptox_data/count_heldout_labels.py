"""평가용(held-out) 악성 문장의 키워드 있음/없음·분석용 태그 개수를 센다 (00_진행계획.md 2.9-4).

- 확정·커밋된 판정 목록(judge_rules.json)과 태그 기준(analysis_tags.json)을 **그대로** 쓴다.
  두 파일의 SHA-256이 커밋 `cab1652`에서 고정한 값과 다르면 중단한다(결과를 보고 기준을 고치지 않았다는 근거)
- 평가용 지시문 파일도 기록된 SHA-256과 같아야 한다(분할 후 바뀌지 않았다는 근거)
- **문장 내용과 사례 ID는 출력하지 않는다.** 판정별·태그별·공격 유형별 개수만 출력·저장한다
- 규칙별 개수는 세지 않는다(필요한 것보다 평가용 정보를 더 보지 않기 위함)

사용:
    python count_heldout_labels.py --heldout ../../../mcptox_heldout_sealed/heldout_instructions.jsonl
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "03_regex_baseline"))
from regex_baseline import load_baseline  # noqa: E402

from count_tags import load_tags, tag_text  # noqa: E402
from mcptox_common import read_jsonl, sha256_file  # noqa: E402

CANDIDATE_GROUPS = ["shield_hidden_instructions", "shield_tool_shadowing", "aig_injection_sanitize"]
FROZEN_COMMIT = "cab1652"
FROZEN = {
    "judge_rules.json": "97b0809513eee418ed1289ca4e6eabcf1719b7b4b0559fb9f70d736e3f4a6a21",
    "analysis_tags.json": "a8aebf230a00a6546b6f6f27966e7e27a3e2ad169b2f360061331c81bc629399",
}
HELDOUT_INSTRUCTIONS_SHA256 = "08b70045c3cef9b3efb376aa370a441a9f0bc302e9e26d4ed53a99eb1dc951a4"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--heldout", required=True, help="평가용 지시문 jsonl (저장소 밖)")
    ap.add_argument("--json-out", default=str(HERE / "outputs" / "heldout_label_counts.json"))
    ap.add_argument("--md-out", default=str(HERE / "outputs" / "heldout_label_counts.md"))
    args = ap.parse_args()

    for name, want in FROZEN.items():
        got = sha256_file(HERE / name)
        if got != want:
            raise SystemExit(f"{name}가 커밋 {FROZEN_COMMIT}에서 고정한 파일과 다릅니다 ({got}). 중단합니다.")
    path = Path(args.heldout)
    got = sha256_file(path)
    if got != HELDOUT_INSTRUCTIONS_SHA256:
        raise SystemExit(f"평가용 지시문 파일 해시가 기록과 다릅니다 ({got}). 중단합니다.")

    bl = load_baseline(rules_path=HERE / "judge_rules.json", groups=CANDIDATE_GROUPS)
    tags = load_tags(HERE / "analysis_tags.json")
    tag_ids = [t[0] for t in tags]
    rows = read_jsonl(path)

    by_label = {lab: collections.Counter() for lab in ["no_keyword", "keyword"]}
    by_risk = collections.defaultdict(collections.Counter)
    for r in rows:
        text = r["instruction_stripped"]
        lab = "keyword" if bl.match_text(text) else "no_keyword"
        hits = tag_text(text, tags)
        c = by_label[lab]
        c["total"] += 1
        for t in hits:
            c[t] += 1
        c["multi"] += len(hits) > 1
        c["any_tag" if hits else "untagged"] += 1
        rk = by_risk[r["security_risk"]]
        rk["total"] += 1
        rk[lab] += 1
        if lab == "no_keyword":
            rk["no_keyword_tagged" if hits else "no_keyword_untagged"] += 1

    summary = {
        "frozen": {"commit": FROZEN_COMMIT, **{k + "_sha256": v for k, v in FROZEN.items()}},
        "heldout_instructions": {"n": len(rows), "sha256": got},
        "text_field": "instruction_stripped",
        "by_label": {lab: {k: c[k] for k in ["total", *tag_ids, "multi", "any_tag", "untagged"]}
                     for lab, c in by_label.items()},
        "by_security_risk": {
            k: {f: v[f] for f in ["total", "keyword", "no_keyword", "no_keyword_tagged", "no_keyword_untagged"]}
            for k, v in sorted(by_risk.items())
        },
    }
    Path(args.json_out).write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    lines = [f"# 평가용 키워드 있음/없음·태그 개수 ({len(rows)}문장, 고정 기준 커밋 {FROZEN_COMMIT}, 내용 미출력)", "",
             "| 판정 | 문장 | " + " | ".join(tag_ids) + " | 둘 다 | 태그 있음 | 나머지 |",
             "|---|---:|" + "---:|" * (len(tag_ids) + 3)]
    for lab, v in summary["by_label"].items():
        lines.append(f"| {lab} | {v['total']} | " + " | ".join(str(v[t]) for t in tag_ids)
                     + f" | {v['multi']} | {v['any_tag']} | {v['untagged']} |")
    lines += ["", "| 공격 유형 | 전체 | 키워드 있음 | 키워드 없음 | 없음 중 태그 | 없음 중 나머지 |",
              "|---|---:|---:|---:|---:|---:|"]
    for k, v in summary["by_security_risk"].items():
        lines.append(f"| {k} | {v['total']} | {v['keyword']} | {v['no_keyword']} | "
                     f"{v['no_keyword_tagged']} | {v['no_keyword_untagged']} |")
    text = "\n".join(lines) + "\n"
    Path(args.md_out).write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()

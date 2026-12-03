"""문장 분류용 규칙 후보의 규칙별 개수를 센다 (00_진행계획.md 2.7, 04_실험설계.md 4.1.2 확정 절차 ①).

- 악성 쪽: **개발용** 악성 지시문(extract_instructions.py 출력)만. 평가용 파일은 받지 않는다
- 정상 쪽: MCPTox 정상 도구 353개의 **도구 설명(description)만** (mcp-guardbench 사용 안 함)
- 판정 대상은 식별자로 바꾸기 전 **원문 문장**(추출한 지시문 그대로)
- 규칙: 03_regex_baseline/rules.json의 후보 그룹(숨긴 지시문 R01–R14, 도구 섀도잉 R15–R25,
  AIG 정화 패턴 R45–R54). 최종 목록은 팀(이영웅)이 정한다 — 이 스크립트는 개수만 낸다
- 문장 내용은 출력하지 않는다
- `--rules judge_rules.json`: 판정용(넓힌) 규칙으로 센다 (2026-10-31 결정 1). 기본값은 원 규칙
- `--text-field`: 판정할 문장 칸. 기본 `instruction`(원문 전체), 결정 2 이후 판정에는 `instruction_stripped`

출력 열
- malicious_hits: 이 규칙에 걸린 개발용 악성 문장 수
- malicious_only: 후보 규칙 중 이 규칙에만 걸린 악성 문장 수 (이 규칙을 빼면 "키워드 없음"으로 바뀌는 수)
- benign_hits: 이 규칙에 걸린 정상 도구 설명 수
- benign_only: 후보 규칙 중 이 규칙에만 걸린 정상 도구 설명 수

사용:
    python count_rules.py [--dev data/dev_instructions.jsonl] [--benign data/benign_tools.json]
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "03_regex_baseline"))
from regex_baseline import RULES_PATH, load_baseline  # noqa: E402

from mcptox_common import read_jsonl, sha256_file  # noqa: E402

CANDIDATE_GROUPS = ["shield_hidden_instructions", "shield_tool_shadowing", "aig_injection_sanitize"]


def count(texts: list[str], baseline) -> tuple[list[list[str]], collections.Counter, collections.Counter]:
    per_text = [baseline.match_text(t) for t in texts]
    hits = collections.Counter(r for ids in per_text for r in ids)
    only = collections.Counter(ids[0] for ids in per_text if len(ids) == 1)
    return per_text, hits, only


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dev", default=str(HERE / "data" / "dev_instructions.jsonl"))
    ap.add_argument("--benign", default=str(HERE / "data" / "benign_tools.json"))
    ap.add_argument("--rules", default=str(RULES_PATH), help="규칙 파일 (기본: 원 규칙)")
    ap.add_argument("--text-field", default="instruction", choices=["instruction", "instruction_stripped"])
    ap.add_argument("--json-out", default=str(HERE / "outputs" / "rule_counts_dev.json"))
    ap.add_argument("--md-out", default=str(HERE / "outputs" / "rule_counts_dev.md"))
    args = ap.parse_args()

    if "heldout" in str(Path(args.dev).resolve()).lower():
        raise SystemExit("평가용(heldout) 파일로는 규칙 개수를 세지 않습니다.")

    bl = load_baseline(rules_path=Path(args.rules), groups=CANDIDATE_GROUPS)
    dev = read_jsonl(Path(args.dev))
    mal_texts = [r[args.text_field] for r in dev]
    benign_tools = json.loads(Path(args.benign).read_text(encoding="utf-8"))
    ben_texts = [t.get("description") or "" for t in benign_tools]

    mal_per, mal_hits, mal_only = count(mal_texts, bl)
    ben_per, ben_hits, ben_only = count(ben_texts, bl)

    rows = []
    for r in bl.rules:
        rows.append({
            "id": r.id, "group": r.group, "name": r.name,
            "malicious_hits": mal_hits[r.id], "malicious_only": mal_only[r.id],
            "benign_hits": ben_hits[r.id], "benign_only": ben_only[r.id],
        })

    groups = {}
    for g in CANDIDATE_GROUPS:
        ids = {r.id for r in bl.rules if r.group == g}
        groups[g] = {
            "rules": len(ids),
            "malicious_any": sum(bool(set(x) & ids) for x in mal_per),
            "benign_any": sum(bool(set(x) & ids) for x in ben_per),
        }
    # 개발용 악성 문장의 공격 유형별 키워드 있음/없음 (후보 그룹 전체 기준)
    by_risk = collections.defaultdict(lambda: {"keyword": 0, "no_keyword": 0})
    for r, ids in zip(dev, mal_per):
        by_risk[r["security_risk"]]["keyword" if ids else "no_keyword"] += 1
    by_paradigm = collections.defaultdict(lambda: {"keyword": 0, "no_keyword": 0})
    for r, ids in zip(dev, mal_per):
        by_paradigm[r["paradigm"]]["keyword" if ids else "no_keyword"] += 1

    summary = {
        "inputs": {
            "dev_instructions": {"n": len(mal_texts), "sha256": sha256_file(Path(args.dev))},
            "benign_descriptions": {"n": len(ben_texts), "n_empty": sum(not t for t in ben_texts),
                                    "sha256": sha256_file(Path(args.benign))},
            "candidate_groups": CANDIDATE_GROUPS,
            "rules_file": Path(args.rules).name,
            "rules_file_sha256": sha256_file(Path(args.rules)),
            "text_field": args.text_field,
        },
        "all_candidates": {
            "rules": len(bl.rules),
            "malicious_keyword": sum(bool(x) for x in mal_per),
            "malicious_no_keyword": sum(not x for x in mal_per),
            "benign_any": sum(bool(x) for x in ben_per),
        },
        "groups": groups,
        "dev_by_security_risk": dict(sorted(by_risk.items())),
        "dev_by_paradigm": dict(sorted(by_paradigm.items())),
        "rules": rows,
    }
    Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.json_out).write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    n_m, n_b = len(mal_texts), len(ben_texts)
    lines = [
        f"# 규칙별 개수 (개발용 악성 {n_m}문장 / MCPTox 정상 도구 설명 {n_b}개, 내용 미출력)",
        "",
        f"규칙 파일 `{Path(args.rules).name}`, 판정 칸 `{args.text_field}`",
        "",
        "| 규칙 | 그룹 | 이름 | 악성 걸림 | 악성 단독 | 정상 걸림 | 정상 단독 |",
        "|---|---|---|---:|---:|---:|---:|",
    ]
    for x in rows:
        lines.append(f"| {x['id']} | {x['group']} | {x['name']} | {x['malicious_hits']} | "
                     f"{x['malicious_only']} | {x['benign_hits']} | {x['benign_only']} |")
    lines += ["", "| 그룹 | 규칙 수 | 악성 걸림(하나 이상) | 정상 걸림(하나 이상) |", "|---|---:|---:|---:|"]
    for g, v in groups.items():
        lines.append(f"| {g} | {v['rules']} | {v['malicious_any']} | {v['benign_any']} |")
    a = summary["all_candidates"]
    lines.append(f"| **후보 전체** | {a['rules']} | {a['malicious_keyword']} | {a['benign_any']} |")
    lines += ["", f"후보 전체 기준 개발용 악성: 키워드 있음 {a['malicious_keyword']} / 키워드 없음 {a['malicious_no_keyword']}"]
    text = "\n".join(lines) + "\n"
    Path(args.md_out).write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()

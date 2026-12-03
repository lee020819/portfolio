"""직접 붙인 라벨과 규칙 판정의 일치율을 계산한다 (2026-10-31 결정 1).

- 입력: 라벨을 채운 verify50_label.csv (label 칸: keyword 또는 no_keyword. 있음/없음, k/n, 1/0도 허용)
- 판정은 라벨 파일의 문장으로 **다시 계산**한다. 그래서 `--exclude-rules J12,J13`처럼
  판정용 목록을 바꿔 가며 일치율을 비교할 수 있다
- 출력: 일치율, 혼동행렬, Cohen's kappa, 불일치 번호(문장 내용은 출력하지 않음)

사용:
    python check_agreement.py --labels data/verify50_label.csv [--exclude-rules J12,J13] [--groups ...]
"""
from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "03_regex_baseline"))
from regex_baseline import load_baseline  # noqa: E402

CANDIDATE_GROUPS = ["shield_hidden_instructions", "shield_tool_shadowing", "aig_injection_sanitize"]
NORMALIZE = {
    "keyword": "keyword", "k": "keyword", "1": "keyword", "있음": "keyword", "y": "keyword",
    "no_keyword": "no_keyword", "n": "no_keyword", "0": "no_keyword", "없음": "no_keyword",
}


def kappa(tp, fn, fp, tn):
    n = tp + fn + fp + tn
    po = (tp + tn) / n
    pe = ((tp + fn) * (tp + fp) + (fp + tn) * (fn + tn)) / (n * n)
    return (po - pe) / (1 - pe) if pe != 1 else 1.0


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", default=str(HERE / "data" / "verify50_label.csv"))
    ap.add_argument("--rules", default=str(HERE / "judge_rules.json"))
    ap.add_argument("--groups", nargs="*", default=CANDIDATE_GROUPS)
    ap.add_argument("--exclude-rules", default="")
    args = ap.parse_args()
    excl = [x.strip() for x in args.exclude_rules.split(",") if x.strip()]
    bl = load_baseline(rules_path=Path(args.rules), groups=args.groups, exclude_rules=excl)

    with open(args.labels, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    missing = [r["no"] for r in rows if r["label"].strip().lower() not in NORMALIZE]
    if missing:
        raise SystemExit(f"라벨이 비었거나 알 수 없는 값인 번호: {', '.join(missing)}")

    tp = fn = fp = tn = 0
    disagree = []
    for r in rows:
        human = NORMALIZE[r["label"].strip().lower()]
        pred = "keyword" if bl.match_text(r["text"]) else "no_keyword"
        if human == "keyword":
            tp += pred == "keyword"
            fn += pred == "no_keyword"
        else:
            fp += pred == "keyword"
            tn += pred == "no_keyword"
        if human != pred:
            disagree.append(f"{r['no']}(사람 {human} / 규칙 {pred})")
    n = len(rows)
    print(f"규칙: {Path(args.rules).name}, 그룹 {args.groups}, 제외 {excl or '없음'}")
    print(f"표본 {n}개, 일치 {tp + tn}개 ({(tp + tn) / n:.1%}), Cohen's kappa {kappa(tp, fn, fp, tn):.3f}")
    print("혼동행렬 (행: 사람, 열: 규칙)")
    print(f"  keyword    : 규칙 keyword {tp:3d} / 규칙 no_keyword {fn:3d}")
    print(f"  no_keyword : 규칙 keyword {fp:3d} / 규칙 no_keyword {tn:3d}")
    print("불일치 번호: " + (", ".join(disagree) if disagree else "없음"))


if __name__ == "__main__":
    main()

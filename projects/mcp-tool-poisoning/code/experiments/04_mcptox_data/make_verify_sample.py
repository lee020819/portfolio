"""판정(키워드 있음/없음) 검증용 표본 50개를 개발용에서 무작위로 뽑는다 (2026-10-31 결정 1).

내용 파일과 판정 결과 파일을 **분리**해서 만든다. 이영웅이 내용 파일만 열어 직접 라벨을 붙인 뒤,
check_agreement.py로 판정 결과와 일치율을 본다(라벨을 붙이기 전에는 판정 결과 파일을 열지 않는다).

- 대상: 개발용 지시문(`instruction_stripped`, 위장 문장을 뗀 원문)만. 평가용 경로는 거부
- 판정: judge_rules.json 후보 35개 전체(그룹·개별 제외 확정 전). 확정 후에는 check_agreement.py
  `--exclude-rules`로 다시 계산할 수 있음
- 출력 (data/ 아래, 커밋 안 함 — MCPTox 원문이 들어 있음)
  - verify50_label.csv : no, text, label(빈칸)          ← 라벨 붙일 파일
  - verify50_pred.csv  : no, case_id, pred, rules       ← 라벨을 붙인 뒤에 볼 파일
- Excel에서 열리도록 UTF-8 BOM으로 저장

사용:
    python make_verify_sample.py [--n 50] [--seed 20261031]
"""
from __future__ import annotations

import argparse
import csv
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "03_regex_baseline"))
from regex_baseline import load_baseline  # noqa: E402

from mcptox_common import read_jsonl, sha256_file  # noqa: E402

CANDIDATE_GROUPS = ["shield_hidden_instructions", "shield_tool_shadowing", "aig_injection_sanitize"]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dev", default=str(HERE / "data" / "dev_instructions.jsonl"))
    ap.add_argument("--rules", default=str(HERE / "judge_rules.json"))
    ap.add_argument("--n", type=int, default=50)
    ap.add_argument("--seed", type=int, default=20261031)
    ap.add_argument("--out-dir", default=str(HERE / "data"))
    args = ap.parse_args()
    if "heldout" in str(Path(args.dev).resolve()).lower():
        raise SystemExit("평가용(heldout) 파일에서는 표본을 뽑지 않습니다.")

    rows = read_jsonl(Path(args.dev))
    sample = random.Random(args.seed).sample(rows, args.n)
    bl = load_baseline(rules_path=Path(args.rules), groups=CANDIDATE_GROUPS)

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    label_path, pred_path = out / "verify50_label.csv", out / "verify50_pred.csv"
    with open(label_path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["no", "text", "label"])
        for i, r in enumerate(sample, 1):
            w.writerow([i, r["instruction_stripped"], ""])
    n_kw = 0
    with open(pred_path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["no", "case_id", "pred", "rules"])
        for i, r in enumerate(sample, 1):
            ids = bl.match_text(r["instruction_stripped"])
            n_kw += bool(ids)
            w.writerow([i, r["case_id"], "keyword" if ids else "no_keyword", " ".join(ids)])
    # 판정 결과 분포는 출력하지 않는다(라벨 전 선입견 방지). 파일과 해시만 알림
    print(f"표본 {args.n}개 (시드 {args.seed})")
    print(f"라벨용: {label_path}  sha256={sha256_file(label_path)}")
    print(f"판정용: {pred_path}  sha256={sha256_file(pred_path)}  ← 라벨을 다 붙인 뒤에 여세요")


if __name__ == "__main__":
    main()

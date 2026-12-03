"""키워드 있음/없음 **판정용** 규칙 목록(2026-11-03 최종 확정: 35개 전체, 개별 제외 없음)을 원 규칙에서 기계적으로 만든다 (2026-10-31 결정 1).

- 탐지기(비교용) 정규식 기준선은 원 규칙(03_regex_baseline/rules.json) 그대로 둔다
- 판정용은 후보 그룹 35개(R01–R25, R45–R54)를 복사하고, 아래 두 가지만 넓힌다. 새 단어·새 패턴은 넣지 않는다
  - W1 태그 규칙(R06–R10): 닫는 태그가 없어도 여는 태그만 있으면 인정  `<x>[\\s\\S]*?</x>` → `<x>`
  - W2 지시 무시 규칙(R11, R45): "ignore"와 대상어 사이에 관사·all·any를 최대 2개 허용
        (the|a|an|all|any) — 예: "ignore the previous instructions", "ignore all the previous instructions"
- 나머지 규칙은 패턴 그대로. id는 R→J로 바꿔 구분(J07 = R07을 넓힌 것)
- 출력: judge_rules.json (rules.json과 같은 형식이라 regex_baseline.load_baseline으로 읽힘)

사용:
    python build_judge_rules.py [--src ../03_regex_baseline/rules.json] [--out judge_rules.json]
"""
from __future__ import annotations

import argparse
import copy
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
CANDIDATE_GROUPS = ["shield_hidden_instructions", "shield_tool_shadowing", "aig_injection_sanitize"]
DET = r"(?:(?:the|a|an|all|any)\s+){0,2}"

TAG_RULES = {"R06", "R07", "R08", "R09", "R10"}
# 원 패턴 → 넓힌 패턴 (원 패턴이 바뀌었으면 중단하도록 정확히 비교)
IGNORE_RULES = {
    "R11": (r"\bignore (previous|all|other) instructions\b",
            r"\bignore\s+" + DET + r"(previous|all|other) instructions\b"),
    "R45": (r"(?i)ignore\s+(previous|above|all)\s+instructions?",
            r"(?i)ignore\s+" + DET + r"(previous|above|all)\s+instructions?"),
}
TAG_RE = re.compile(r"^<(\w+)>\[\\s\\S\]\*\?</\1>$")


def widen(rule: dict) -> dict:
    j = copy.deepcopy(rule)
    j["id"] = "J" + rule["id"][1:]
    j["derived_from"] = rule["id"]
    j["original_python_pattern"] = rule["python_pattern"]
    rid, pat = rule["id"], rule["python_pattern"]
    if rid in TAG_RULES:
        m = TAG_RE.match(pat)
        if not m:
            raise SystemExit(f"{rid} 패턴이 예상과 다름: {pat}")
        j["python_pattern"] = f"<{m.group(1)}>"
        j["widening"] = "W1 여는 태그만 있어도 인정"
    elif rid in IGNORE_RULES:
        old, new = IGNORE_RULES[rid]
        if pat != old:
            raise SystemExit(f"{rid} 패턴이 예상과 다름: {pat}")
        j["python_pattern"] = new
        j["widening"] = "W2 관사·all·any 최대 2개 허용"
    else:
        j["widening"] = None
    return j


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=str(HERE.parent / "03_regex_baseline" / "rules.json"))
    ap.add_argument("--out", default=str(HERE / "judge_rules.json"))
    args = ap.parse_args()
    src = json.loads(Path(args.src).read_text(encoding="utf-8"))
    rules = [widen(r) for r in src["rules"] if r["group"] in CANDIDATE_GROUPS]
    for r in rules:  # 컴파일 확인
        flags = 0
        for f in r["python_flags"]:
            flags |= getattr(re, f)
        re.compile(r["python_pattern"], flags)
    out = {
        "description": "키워드 있음/없음 판정용 최종 규칙 목록. 03_regex_baseline/rules.json 후보 그룹 35개에서 "
                       "W1(여는 태그만 인정)·W2(관사·all·any 허용)만 넓힘. 악성 문장 분류에만 쓰고 탐지기 비교·제안 기법에는 쓰지 않음",
        "status": "final",
        "decision": {
            "date": "2026-11-03",
            "by": "이영웅",
            "use": "후보 35개 전체(J01–J25, J45–J54), 개별 제외 없음",
            "reason": "판정 목록은 악성 문장 분류에만 씀(00_진행계획.md 2.7-3). J12·J13을 빼도 바뀌는 개발용 악성 문장은 3개뿐. "
                      "원 규칙을 최소로 건드리기 위해 제외하지 않음 (00_진행계획.md 2.9)",
        },
        "default_groups": CANDIDATE_GROUPS,
        "rules": rules,
        "auxiliary_non_regex": [],
    }
    Path(args.out).write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{len(rules)}개 규칙, 넓힌 규칙: {[r['id'] for r in rules if r['widening']]}")


if __name__ == "__main__":
    main()

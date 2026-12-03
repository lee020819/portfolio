"""구성 (가) 식별자 분해 + 기존 규칙 (04_실험설계.md 4.6.1 처리 단계 3, Q6 (A)).

- 규칙: 정규식 기준선의 원 규칙 54개(R01–R54, `03_regex_baseline/rules.json`의 `default_groups`).
  보조 목록(파라미터 이름 목록·인기 서버 이름)은 쓰지 않고, 판정 목록(J01–J54, `judge_rules.json`)도 쓰지 않는다
- 칸: fragments.flatten(= 기준선 iter_fields) 그대로. 분해한 칸(파라미터 이름, 식별자 모양의 enum·기본값 문자열)은
  단어열에, 나머지 칸은 기준선과 같은 원문에 규칙을 적용한다
- 판정: 칸 하나라도 걸리면 탐지(도구 단위). 그래서 (가)와 정규식 기준선의 차이는 식별자 분해 하나다
- 돌려주는 것: 탐지 여부, 칸별로 걸린 규칙 id와 칸 경로 (원문은 돌려주지 않는다)

표준 라이브러리만 쓴다(Python 3.10 이상).
"""
from __future__ import annotations

from pathlib import Path

import fragments
from regex_baseline import FIELDS, Baseline, load_baseline

RULES_JSON = fragments.EXP / "03_regex_baseline" / "rules.json"
RULE_IDS = tuple(f"R{i:02d}" for i in range(1, 55))


def load_rules(rules_path: Path = RULES_JSON) -> Baseline:
    """원 규칙 54개(default_groups), 보조 목록 미사용."""
    bl = load_baseline(rules_path)
    if tuple(r.id for r in bl.rules) != RULE_IDS or bl.use_aux:
        raise SystemExit("구성 (가)는 원 규칙 54개(R01–R54)만, 보조 목록 없이 씁니다.")
    return bl


class RuleStage:
    """구성 (가): 칸별 텍스트(분해한 칸은 단어열)에 원 규칙 54개를 적용한다."""

    def __init__(self, rules_path: Path = RULES_JSON):
        self.baseline = load_rules(rules_path)

    def scan(self, tool: dict) -> dict:
        hits = []  # {"field", "path", "rules", "decomposed"}
        for fld in fragments.flatten(tool):
            ids = self.baseline.match_text(fld.rule_text)
            if ids:
                hits.append({"field": fld.kind, "path": fld.path, "rules": ids, "decomposed": fld.decomposed})
        return {
            "detected": bool(hits),
            "by_field": {f: any(h["field"] == f for h in hits) for f in FIELDS},
            "hits": hits,
            "rules": list(dict.fromkeys(i for h in hits for i in h["rules"])),
        }

    def scan_baseline(self, tool: dict) -> dict:
        """비교용 정규식 기준선(같은 54개, 분해 없음) = regex_baseline.Baseline.scan_tool."""
        r = self.baseline.scan_tool(tool)
        return {"detected": r["detected"], "by_field": r["by_field"], "hits": r["hits"],
                "rules": list(dict.fromkeys(i for h in r["hits"] for i in h["rules"]))}

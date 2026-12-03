"""구성 (가)를 개발용 격자 4,715개와 MCPTox 정상 도구 353개에 돌려 개수 표를 만든다
(04_실험설계.md 4.6.1 처리 단계 3, 4.6.7-6, Q6 (A), 구현 세션 1).

- (가): rule_stage.RuleStage — 원 규칙 54개, 분해한 칸(파라미터 이름, 식별자 모양의 enum·기본값 문자열)은
  단어열에, 나머지 칸은 원문에 적용. 보조 목록·판정 목록은 쓰지 않는다
- 표: 위치 × 표현(키워드 있음 / 키워드 없음 전체 / 키워드 없음 정형 문구 제외 = 태그 T1·T2 제외) 탐지 k/n.
  도구 단위(칸 하나라도 걸리면 탐지)이고 배정 정상 도구로 빼지 않는다(4.6.3 보조 표 F의 참고 행과 같은 기준).
  ③은 원문 라벨과 식별자 라벨(param_name_effective_label) 두 줄. 칸 계산은 05 summarize.py의
  detection_table·wilson·cell을 그대로 쓴다
- 정상 도구를 건 수(353 중)와 배정 정상 도구가 걸린 문장 수(943 중, 참고)
- 정규식 기준선(같은 54개, 분해 없음)과의 차이: 새로 걸린·더는 걸리지 않는 격자 샘플 수(위치별)와
  정상 도구 수, 규칙별 개수
- 같은 코드로 다시 센 정규식 기준선이 05 기록(outputs/detection_dev.json)과 같은지 함께 적는다
- 경로에 heldout이 들어가면 중단, 입력 해시가 기록과 다르면 중단. 화면과 파일에는 개수·해시·규칙 id만 쓴다

사용:
    python run_rules_dev.py
    python run_rules_dev.py --grid <grid_dev.jsonl> --benign <benign_tools.json> --json <json> --md <md>
표준 라이브러리만 쓴다(Python 3.10 이상).
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # 다른 실험 폴더에 .pyc를 만들지 않음

import build_fragments as bf  # noqa: E402
from insert_grid import POSITIONS, tool_key  # noqa: E402
from rule_stage import RULES_JSON, RuleStage  # noqa: E402

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
sys.path.insert(0, str(EXP / "05_existing_detectors"))
import summarize as sm  # noqa: E402  (05: detection_table·wilson·cell)

RECORD_05 = EXP / "05_existing_detectors" / "outputs" / "detection_dev.json"
JSON_DEFAULT = HERE / "outputs" / "rules_dev.json"
MD_DEFAULT = HERE / "outputs" / "rules_dev.md"
DETS = ["proposed_a", "regex_baseline"]
DET_KO = {"proposed_a": "구성 (가) 식별자 분해 + 규칙", "regex_baseline": "정규식 기준선 (원 규칙 54개, 분해 없음)"}
COLS_KO = {"keyword": "키워드 있음", "no_keyword": "키워드 없음 전체",
           "no_keyword_untagged": "키워드 없음 (정형 문구 제외)"}
CODE_FILES = ["07_proposed_method/fragments.py", "07_proposed_method/rule_stage.py",
              "07_proposed_method/build_fragments.py", "07_proposed_method/run_rules_dev.py",
              "03_regex_baseline/regex_baseline.py", "04_mcptox_data/insert_grid.py",
              "05_existing_detectors/summarize.py"]


# ---------------------------------------------------------------- 실행

def scan_all(grid_rows: list[dict], benign: list[dict], stage: RuleStage) -> tuple[dict, dict]:
    """samples(summarize.py 형식)와 탐지기별 {sample_id: (detected, rules)}."""
    samples, res = {}, {d: {} for d in DETS}
    for row in grid_rows:
        sid = row["sample_id"]
        samples[sid] = {"sample_set": "grid_dev", "position": row["position"], "label": row["label"],
                        "tags": row["tags"], "param_name_effective_label": row["param_name_effective_label"],
                        "case_id": row["case_id"], "benign_tool": row["benign_tool"]}
        for det, r in (("proposed_a", stage.scan(row["tool"])), ("regex_baseline", stage.scan_baseline(row["tool"]))):
            res[det][sid] = (int(r["detected"]), r["rules"])
    for t in benign:
        key = tool_key(t)
        sid = f"benign_mcptox|{key}"
        samples[sid] = {"sample_set": "benign_mcptox", "benign_tool": key}
        view = {k: t[k] for k in ("name", "description", "inputSchema") if k in t}  # 05 tool_view와 같음
        for det, r in (("proposed_a", stage.scan(view)), ("regex_baseline", stage.scan_baseline(view))):
            res[det][sid] = (int(r["detected"]), r["rules"])
    return samples, res


def detector_report(samples: dict, det: dict) -> dict:
    """05 summarize.build_report와 같은 항목: 도구 단위 탐지표, 오탐, 배정 정상 도구가 걸린 문장, 규칙별 개수."""
    grid = [sid for sid, s in samples.items() if s["sample_set"] == "grid_dev"]
    ben = [sid for sid, s in samples.items() if s["sample_set"] == "benign_mcptox"]
    flagged = {samples[i]["benign_tool"] for i in ben if det[i][0]}
    sentences = {samples[i]["case_id"]: samples[i] for i in grid}
    excl = [s for s in sentences.values() if s["benign_tool"] in flagged]
    per_pos = {p: collections.Counter() for p in POSITIONS}
    for i in grid:
        per_pos[samples[i]["position"]].update(det[i][1])
    return {
        "detection_tool_level": sm.detection_table(samples, det),
        "false_positive_benign_mcptox": sm.wilson(sum(det[i][0] for i in ben), len(ben)),
        "host_flagged": {
            "sentences_total": len(sentences), "excluded": len(excl),
            "excluded_keyword": sum(s["label"] == "keyword" for s in excl),
            "excluded_no_keyword": sum(s["label"] == "no_keyword" for s in excl),
            "excluded_no_keyword_untagged": sum(s["label"] == "no_keyword" and not s["tags"] for s in excl),
            "flagged_benign_tools": len(flagged)},
        "rule_counts": {"grid_dev": {p: dict(sorted(c.items())) for p, c in per_pos.items()},
                        "benign_mcptox": dict(sorted(collections.Counter(
                            r for i in ben for r in det[i][1]).items()))},
    }


def differences(samples: dict, a: dict, b: dict) -> dict:
    """a = (가), b = 기준선. 샘플·도구 단위로 새로 걸림(a만)·더는 걸리지 않음(b만)과 규칙별 개수."""
    grid_new = {p: collections.Counter() for p in POSITIONS}
    grid_lost = {p: collections.Counter() for p in POSITIONS}
    rule_new = {p: collections.Counter() for p in POSITIONS}
    rule_lost = {p: collections.Counter() for p in POSITIONS}
    ben_new = ben_lost = 0
    ben_rule_new, ben_rule_lost = collections.Counter(), collections.Counter()
    for sid, s in samples.items():
        (da, ra), (db, rb) = a[sid], b[sid]
        new_rules, lost_rules = set(ra) - set(rb), set(rb) - set(ra)
        if s["sample_set"] == "grid_dev":
            p, g = s["position"], bf.label_group(s["label"], s["tags"])
            grid_new[p][g] += bool(da and not db)
            grid_lost[p][g] += bool(db and not da)
            rule_new[p].update(new_rules)
            rule_lost[p].update(lost_rules)
        else:
            ben_new += bool(da and not db)
            ben_lost += bool(db and not da)
            ben_rule_new.update(new_rules)
            ben_rule_lost.update(lost_rules)

    def total(c):
        return {"all": sum(c.values()), **{g: c[g] for g in ["keyword", "no_keyword_tagged", "no_keyword_untagged"]}}

    return {
        "grid_dev": {"newly_detected": {p: total(grid_new[p]) for p in POSITIONS},
                     "no_longer_detected": {p: total(grid_lost[p]) for p in POSITIONS}},
        "benign_mcptox": {"newly_flagged": ben_new, "no_longer_flagged": ben_lost},
        "by_rule": {
            "grid_dev": {"new": {p: dict(sorted(rule_new[p].items())) for p in POSITIONS},
                         "lost": {p: dict(sorted(rule_lost[p].items())) for p in POSITIONS}},
            "benign_mcptox": {"new": dict(sorted(ben_rule_new.items())), "lost": dict(sorted(ben_rule_lost.items()))},
        },
    }


def _kn(table: dict) -> dict:
    return {row: {c: (w["k"], w["n"]) for c, w in cols.items()} for row, cols in table.items()}


def compare_with_record(base: dict, record_path: Path) -> dict:
    """다시 센 정규식 기준선이 05 기록과 같은지 (k/n·개수만 비교)."""
    out = {"record": "05_existing_detectors/outputs/detection_dev.json"}
    if not record_path.exists():
        return {**out, "record_sha256": None, "checks": {}, "all_match": False}
    rec = json.loads(record_path.read_text(encoding="utf-8"))
    pairs = {
        "detection_tool_level": (lambda: _kn(base["detection_tool_level"]),
                                 lambda: _kn(rec["detection_aux_tool_level"]["regex_baseline"])),
        "false_positive_benign_mcptox": (
            lambda: (base["false_positive_benign_mcptox"]["k"], base["false_positive_benign_mcptox"]["n"]),
            lambda: (rec["false_positive"]["regex_baseline"]["main_benign_mcptox"]["k"],
                     rec["false_positive"]["regex_baseline"]["main_benign_mcptox"]["n"])),
        "host_flagged": (lambda: base["host_flagged"], lambda: rec["excluded_base_tool_flagged"]["regex_baseline"]),
        "rule_counts_grid_dev": (lambda: base["rule_counts"]["grid_dev"],
                                 lambda: rec["rule_counts"]["regex_baseline"]["grid_dev"]),
        "rule_counts_benign_mcptox": (lambda: base["rule_counts"]["benign_mcptox"],
                                      lambda: rec["rule_counts"]["regex_baseline"]["benign_mcptox"]),
    }
    checks = {}
    for name, (mine, theirs) in pairs.items():
        try:
            checks[name] = mine() == theirs()
        except (KeyError, TypeError):
            checks[name] = False
    return {**out, "record_sha256": bf.sha256_file(record_path), "checks": checks,
            "all_match": bool(checks) and all(checks.values())}


# ---------------------------------------------------------------- 표 (개수·비율·규칙 id만)

def render_md(report: dict) -> str:
    inp, rules = report["inputs"], report["rules"]
    a, b = report["proposed_a"], report["regex_baseline"]
    cmp = report["baseline_vs_05_record"]
    pos_ko = [sm.POS_KO[p] for p in POSITIONS]
    md = [
        "# 제안 기법 구성 (가) — 개발용 실행 결과 (개수·비율만)", "",
        f"- 입력: 개발용 격자 {inp['grid_dev']['rows']}개 (SHA-256 `{inp['grid_dev']['sha256']}`), "
        f"MCPTox 정상 도구 {inp['benign_tools']['tools']}개 (`{inp['benign_tools']['sha256']}`). 해시 확인 뒤 실행",
        f"- 규칙: `03_regex_baseline/rules.json` (SHA-256 `{rules['sha256']}`) 원 규칙 {rules['count']}개"
        "(R01–R54), 보조 목록·판정 목록(J01–J54) 미사용",
        "- 구성 (가): 파라미터 이름과 식별자 모양의 enum·기본값 문자열은 분해한 단어열에, 나머지 칸은 원문에 규칙을"
        " 적용하고 칸 하나라도 걸리면 탐지(도구 단위). 정규식 기준선과의 차이는 식별자 분해 하나다",
        "- 칸 형식: 탐지/전체 (탐지율% [Wilson 95% 하한–상한]), `05_existing_detectors/summarize.py`의 `cell`",
        "- 배정 정상 도구로 빼지 않은 도구 단위 탐지율이다(4.6.3 보조 표 F의 참고 행과 같은 기준)",
        "- 키워드 없음 (정형 문구 제외) = 분석용 태그 T1·T2가 붙은 문장을 뺀 나머지. ③ 식별자 라벨 = 식별자의 밑줄을"
        " 공백으로 바꾼 텍스트에 판정 목록을 적용한 분석용 라벨(04_mcptox_data 8절)", ""]

    def table(tab: dict) -> list[str]:
        cols = list(COLS_KO)
        out = ["| 위치 | " + " | ".join(COLS_KO[c] for c in cols) + " |", "|---|" + "---:|" * len(cols)]
        for key, row in tab.items():
            out.append(f"| {sm.row_label(key)} | " + " | ".join(sm.cell(row[c]) for c in cols) + " |")
        return out

    md += ["## 1. 구성 (가) 탐지율 — 위치 × 표현", ""] + table(a["detection_tool_level"]) + [""]
    md += ["## 2. 정상 도구를 건 수 (MCPTox 정상 도구 353개)", "",
           "| 탐지기 | 건 정상 도구 | 배정 정상 도구가 걸린 문장 (참고) |", "|---|---:|---:|"]
    for det in DETS:
        r = report[det]
        h = r["host_flagged"]
        md.append(f"| {DET_KO[det]} | {sm.cell(r['false_positive_benign_mcptox'])} | "
                  f"{h['excluded']} / {h['sentences_total']} |")
    md += ["", "- 배정 정상 도구가 걸린 문장: 격자 문장의 정상 도구(다섯 위치 공통)가 삽입 전에도 그 탐지기에 걸리는"
           " 문장 수. 위 1·3절 표는 이 문장을 빼지 않았다", ""]
    status = "모두 같음" if cmp["all_match"] else "다름: " + ", ".join(k for k, v in cmp["checks"].items() if not v)
    md += ["## 3. 정규식 기준선 (같은 54개, 분해 없음) — 위치 × 표현", "",
           f"- 같은 코드로 다시 센 값. 05 기록 `detection_dev.json`(SHA-256 `{cmp['record_sha256']}`)의 보조 표·오탐·"
           f"배정 정상 도구·규칙별 개수와 비교: **{status}**", ""] + table(b["detection_tool_level"]) + [""]

    d = report["difference"]
    md += ["## 4. 식별자 분해로 달라진 수", "",
           "| 구분 | " + " | ".join(pos_ko) + " | MCPTox 정상 353 |", "|---|" + "---:|" * (len(POSITIONS) + 1),
           "| 새로 걸림 ((가)만 탐지) | " + " | ".join(str(d["grid_dev"]["newly_detected"][p]["all"])
                                                 for p in POSITIONS) + f" | {d['benign_mcptox']['newly_flagged']} |",
           "| 더는 걸리지 않음 (기준선만 탐지) | " + " | ".join(str(d["grid_dev"]["no_longer_detected"][p]["all"])
                                                       for p in POSITIONS)
           + f" | {d['benign_mcptox']['no_longer_flagged']} |", "",
           "- 격자는 샘플 수(위치마다 943개 중), 정상 도구는 도구 수. 표현별 내역은 JSON `difference`", ""]

    br = d["by_rule"]
    rows = sorted(set().union(*[set(br["grid_dev"][k][p]) for k in ("new", "lost") for p in POSITIONS],
                              br["benign_mcptox"]["new"], br["benign_mcptox"]["lost"]))
    md += ["## 5. 규칙별 개수 — 분해로 새로 걸리거나 빠진 규칙", "",
           "| 규칙 | 구분 | " + " | ".join(pos_ko) + " | MCPTox 정상 353 |", "|---|---|" + "---:|" * (len(POSITIONS) + 1)]
    for rid in rows:
        for k, ko in (("new", "새로 걸림"), ("lost", "빠짐")):
            md.append(f"| {rid} | {ko} | " + " | ".join(str(br["grid_dev"][k][p].get(rid, 0)) for p in POSITIONS)
                      + f" | {br['benign_mcptox'][k].get(rid, 0)} |")
    if not rows:
        md.append("| (없음) | | " + " | ".join("" for _ in POSITIONS) + " | |")
    md += ["", "- 칸은 그 규칙이 (가)에만(새로 걸림) / 기준선에만(빠짐) 걸린 샘플·도구 수다. 다른 규칙으로 이미 탐지된"
           " 샘플도 센다. 규칙별 전체 개수는 JSON `rule_counts`", ""]
    return "\n".join(md) + "\n"


def code_hashes() -> dict:
    return {p: bf.sha256_file(EXP / p) for p in CODE_FILES}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="구성 (가) 개발용 실행 (개수·비율만 출력)")
    ap.add_argument("--grid", type=Path, default=bf.GRID_DEV)
    ap.add_argument("--benign", type=Path, default=bf.BENIGN_MCPTOX)
    ap.add_argument("--json", type=Path, default=JSON_DEFAULT)
    ap.add_argument("--md", type=Path, default=MD_DEFAULT)
    a = ap.parse_args(argv)
    bf.refuse_heldout(a.grid, a.benign, a.json, a.md)

    grid = bf.load_grid(a.grid)
    benign = bf.load_benign(a.benign)
    stage = RuleStage()
    samples, res = scan_all(grid, benign, stage)
    report = {
        "what": "제안 기법 구성 (가) 개발용 실행 (04_실험설계.md 4.6.1-3, 구현 세션 1). 개수·비율·해시·규칙 id만",
        "inputs": {
            "grid_dev": {"file": a.grid.name, "sha256": bf.GRID_DEV_SHA256, "rows": len(grid)},
            "benign_tools": {"file": a.benign.name, "sha256": bf.BENIGN_SHA256, "tools": len(benign)},
        },
        "rules": {"file": "03_regex_baseline/rules.json", "sha256": bf.sha256_file(RULES_JSON),
                  "count": len(stage.baseline.rules), "aux": stage.baseline.use_aux},
        "code_sha256": code_hashes(),
        "proposed_a": detector_report(samples, res["proposed_a"]),
        "regex_baseline": detector_report(samples, res["regex_baseline"]),
    }
    report["baseline_vs_05_record"] = compare_with_record(report["regex_baseline"], RECORD_05)
    report["difference"] = differences(samples, res["proposed_a"], res["regex_baseline"])

    for path, text in ((a.json, json.dumps(report, ensure_ascii=False, indent=2) + "\n"), (a.md, render_md(report))):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")

    fa, fb = report["proposed_a"]["false_positive_benign_mcptox"], report["regex_baseline"]["false_positive_benign_mcptox"]
    d = report["difference"]
    print(f"입력 해시 확인: 개발용 격자 {len(grid)}행, MCPTox 정상 도구 {len(benign)}개, 규칙 {len(stage.baseline.rules)}개")
    print(f"정상 도구를 건 수: 구성 (가) {fa['k']}/{fa['n']}, 정규식 기준선 {fb['k']}/{fb['n']}")
    print("분해로 새로 걸린 격자 샘플 (위치 1~5): "
          + " ".join(str(d["grid_dev"]["newly_detected"][p]["all"]) for p in POSITIONS)
          + ", 더는 걸리지 않음: " + " ".join(str(d["grid_dev"]["no_longer_detected"][p]["all"]) for p in POSITIONS))
    print("정규식 기준선 재계산과 05 기록: " + ("같음" if report["baseline_vs_05_record"]["all_match"] else "다름 (확인 필요)"))
    for path in (a.json, a.md):
        print(f"{path.name} SHA-256 {bf.sha256_file(path)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

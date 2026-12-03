"""샘플별 결과 SQLite → 위치 × 라벨별 탐지율·오탐률 표 (개수와 비율만, 문장 내용 없음).

- 탐지율: 개발용 격자(grid_dev)에서 위치 × 라벨. 신뢰구간은 Wilson 95%
  - 라벨: 키워드 있음 / 키워드 없음 전체 / 키워드 없음 중 태그(T1·T2) 제외 나머지
  - ③ param_name은 원문 라벨과 식별자 라벨(param_name_effective_label) 두 기준을 함께 보임.
    태그는 원문 문장 기준(04_mcptox_data analysis_tags.json)이라 두 기준에 같게 적용
  - **주 표 (00_진행계획.md 2.11-2)**: 탐지기별로 "배정된 정상 도구만 넣어도 걸리는 문장"
    (MCPTox 정상 도구 실행에서 그 도구가 걸린 문장)을 뺀 탐지율. 뺀 문장 수를 탐지기별로 함께 보임
  - 보조 표: 도구 단위 그대로의 탐지율 (뺀 문장 포함)
- 오탐률 (2.11-1): **주 결과 MCPTox 정상 도구 353개**, 보조 mcp-guardbench 정상 세트 tools/list 도구 20개
  (출처가 다른 정상 도구, 참고로 프레임 7개 단위도 표시)
- 규칙별 걸린 개수
- 표의 비율과 Wilson 구간은 k/n에서 바로 계산해 % 소수 첫째 자리로 한 번만 반올림한다(0.05%p는 올림).
  JSON에 저장하는 rate·lo·hi(소수 넷째 자리)는 그대로 두고, 표에서 다시 반올림하지 않는다 (2026-11-07 수정)

사용: python summarize.py --db data/results_dev.sqlite --json outputs/detection_dev.json --md outputs/detection_dev.md
      python summarize.py --from-json outputs/detection_dev.json --md outputs/detection_dev.md  # DB 없이 JSON의 k/n으로 md만
"""
from __future__ import annotations

import argparse
import collections
import json
import math
import sqlite3
from fractions import Fraction
from pathlib import Path

Z = 1.959963984540054
POSITIONS = ["description", "param_description", "param_name", "enum", "default"]
POS_KO = {"description": "① 설명", "param_description": "② 파라미터 설명",
          "param_name": "③ 파라미터 이름", "enum": "④ enum", "default": "⑤ 기본값"}
DETECTORS = ["cisco_yara", "mcp_shield", "regex_baseline"]
DET_KO = {"cisco_yara": "Cisco mcp-scanner (YARA)", "mcp_shield": "MCP-Shield",
          "regex_baseline": "정규식 기준선 (원 규칙 54개)"}


def wilson_raw(k: int, n: int) -> tuple[float, float, float]:
    """반올림하지 않은 비율과 Wilson 95% 구간 (n > 0)."""
    p = k / n
    den = 1 + Z * Z / n
    center = (p + Z * Z / (2 * n)) / den
    half = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / den
    return p, max(0.0, center - half), min(1.0, center + half)


def wilson(k: int, n: int) -> dict:
    """JSON 저장용. rate·lo·hi는 소수 넷째 자리로 저장하며, 표 칸(cell)은 이 값을 쓰지 않는다."""
    if n == 0:
        return {"k": 0, "n": 0, "rate": None, "lo": None, "hi": None}
    p, lo, hi = wilson_raw(k, n)
    return {"k": k, "n": n, "rate": round(p, 4), "lo": round(lo, 4), "hi": round(hi, 4)}


def pct1(x: Fraction | float) -> str:
    """0~1 값 → % 소수 첫째 자리 문자열. 정확한 값에서 한 번만 반올림한다(0.05%p는 올림)."""
    t = math.floor(Fraction(x) * 1000 + Fraction(1, 2))  # 0.1%p 단위
    return f"{t // 10}.{t % 10}"


def cell(w: dict) -> str:
    """표 칸. 비율과 Wilson 구간을 저장된 rate·lo·hi가 아니라 k/n에서 바로 계산한다."""
    if not w["n"]:
        return "–"
    k, n = w["k"], w["n"]
    _, lo, hi = wilson_raw(k, n)
    return f"{k}/{n} ({pct1(Fraction(k, n))}% [{pct1(lo)}–{pct1(hi)}])"


def load(db: Path):
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    samples = {r["sample_id"]: dict(r) for r in con.execute("SELECT * FROM samples")}
    res = collections.defaultdict(dict)
    for r in con.execute("SELECT * FROM results"):
        res[r["detector"]][r["sample_id"]] = (r["detected"], json.loads(r["rules"]))
    meta = {r["key"]: json.loads(r["value"]) for r in con.execute("SELECT * FROM meta")}
    con.close()
    for s in samples.values():
        s["tags"] = json.loads(s["tags"]) if s["tags"] else []
    return samples, res, meta


def groups_for(s: dict, basis: str):
    """샘플이 속하는 라벨 칸 이름들."""
    label = s["label"] if basis == "original" else s["param_name_effective_label"]
    if label == "keyword":
        return ["keyword"]
    return ["no_keyword"] + ([] if s["tags"] else ["no_keyword_untagged"])


COLS = ["keyword", "no_keyword", "no_keyword_untagged"]
COLS_KO = {"keyword": "키워드 있음", "no_keyword": "키워드 없음 전체",
           "no_keyword_untagged": "키워드 없음 (태그 제외)"}


def detection_table(samples, det_res, keep=lambda s: True) -> dict:
    """{row_key: {col: wilson}}. row_key = 위치, ③은 param_name/original, param_name/effective."""
    rows = [(p, "original") for p in POSITIONS[:2]] + [("param_name", "original"),
             ("param_name", "effective")] + [(p, "original") for p in POSITIONS[3:]]
    out = {}
    for pos, basis in rows:
        cnt = {c: [0, 0] for c in COLS}
        for sid, s in samples.items():
            if s["sample_set"] != "grid_dev" or s["position"] != pos or not keep(s):
                continue
            d = det_res[sid][0]
            for g in groups_for(s, basis):
                cnt[g][0] += d
                cnt[g][1] += 1
        key = pos if pos != "param_name" else f"param_name/{basis}"
        out[key] = {c: wilson(*cnt[c]) for c in COLS}
    return out


def row_label(key: str) -> str:
    if key == "param_name/original":
        return "③ 파라미터 이름 — 원문 라벨"
    if key == "param_name/effective":
        return "③ 파라미터 이름 — 식별자 라벨"
    return POS_KO[key]


def md_table(tab: dict) -> list[str]:
    lines = ["| 위치 | " + " | ".join(COLS_KO[c] for c in COLS) + " |",
             "|---|" + "---:|" * len(COLS)]
    for key, cols in tab.items():
        lines.append(f"| {row_label(key)} | " + " | ".join(cell(cols[c]) for c in COLS) + " |")
    return lines


def build_report(samples, res, meta) -> dict:
    """DB 내용 → JSON 보고서 (값·키 순서는 2026-11-07 수정 전과 같음)."""
    dets = [d for d in DETECTORS if d in res]
    report = {"meta": meta, "detection_main_base_tool_clean": {}, "detection_aux_tool_level": {},
              "excluded_base_tool_flagged": {}, "false_positive": {}, "rule_counts": {}}

    # 배정된 정상 도구가 삽입 전에도 걸리는 문장 (MCPTox 정상 도구 실행 결과로 판단)
    sentences = {}
    for s in samples.values():
        if s["sample_set"] == "grid_dev":
            sentences[s["case_id"]] = s
    for det in dets:
        flagged_base = {s["benign_tool"] for sid, s in samples.items()
                        if s["sample_set"] == "benign_mcptox" and res[det][sid][0]}
        excl = [s for s in sentences.values() if s["benign_tool"] in flagged_base]
        report["excluded_base_tool_flagged"][det] = {
            "sentences_total": len(sentences), "excluded": len(excl),
            "excluded_keyword": sum(s["label"] == "keyword" for s in excl),
            "excluded_no_keyword": sum(s["label"] == "no_keyword" for s in excl),
            "excluded_no_keyword_untagged": sum(s["label"] == "no_keyword" and not s["tags"] for s in excl),
            "flagged_benign_tools": len(flagged_base)}
        report["detection_main_base_tool_clean"][det] = detection_table(
            samples, res[det], keep=lambda s, fb=flagged_base: s["benign_tool"] not in fb)
        report["detection_aux_tool_level"][det] = detection_table(samples, res[det])

    # 오탐률
    for det in dets:
        fp = {}
        for sset in ("benign_mcptox", "benign_guardbench"):
            ids = [sid for sid, s in samples.items() if s["sample_set"] == sset]
            fp[sset] = wilson(sum(res[det][i][0] for i in ids), len(ids))
            rc = collections.Counter(r for i in ids for r in res[det][i][1])
            report["rule_counts"].setdefault(det, {})[sset] = dict(sorted(rc.items()))
        frames = collections.defaultdict(int)
        for sid, s in samples.items():
            if s["sample_set"] == "benign_guardbench":
                frames[s["case_id"]] |= res[det][sid][0]
        fp["benign_guardbench_frames"] = wilson(sum(frames.values()), len(frames))
        report["false_positive"][det] = {"main_benign_mcptox": fp["benign_mcptox"],
                                         "aux_benign_guardbench": fp["benign_guardbench"],
                                         "ref_benign_guardbench_frames": fp["benign_guardbench_frames"]}

    # 규칙별 개수 (격자: 위치별)
    for det in dets:
        per_pos = {p: collections.Counter() for p in POSITIONS}
        for sid, s in samples.items():
            if s["sample_set"] == "grid_dev":
                per_pos[s["position"]].update(res[det][sid][1])
        report["rule_counts"][det]["grid_dev"] = {p: dict(sorted(c.items())) for p, c in per_pos.items()}
    return report


def render_md(report: dict) -> list[str]:
    """JSON 보고서 → md 줄 목록. 비율 칸은 k/n만으로 만든다(cell)."""
    meta = report["meta"]
    dets = [d for d in DETECTORS if d in report["detection_main_base_tool_clean"]]
    md = ["# 기존 탐지 도구 실행 결과 — 개발용 (개수·비율만)", "",
          f"- 실행 모드: {meta.get('mode')} · 샘플 {meta.get('samples_by_set')}",
          "- 칸 형식: 탐지/전체 (탐지율 [Wilson 95% 신뢰구간])",
          "- 라벨은 원문 문장 기준 판정(04_mcptox_data 판정 목록 35개). ③ 식별자 라벨 = 식별자 밑줄을 공백으로 바꾼"
          " 텍스트에 같은 판정 목록을 적용한 분석용 라벨. 태그(T1·T2)는 원문 기준이라 두 라벨에 같게 적용",
          "- 탐지 = 도구 단위 판정(도구 어느 칸이든 걸리면 탐지)",
          "- **주 표(00_진행계획.md 2.11-2)**: 배정된 정상 도구만 넣어도(삽입 전, MCPTox 정상 도구 실행 결과) 그 탐지기에"
          " 걸리는 문장을 탐지기별로 뺀 탐지율. 한 문장의 다섯 위치는 같은 정상 도구를 쓰므로 다섯 위치에서 같이 빠진다",
          "- 보조 표: 뺀 문장을 포함한 도구 단위 그대로의 탐지율", ""]

    md += ["## RQ2 주 표 — 뺀 문장 수", "",
           "| 탐지기 | 걸린 정상 도구 (353개 중) | 뺀 문장 (943 중) | 키워드 있음 | 키워드 없음 | 없음·태그 제외 | 남은 문장 |",
           "|---|---:|---:|---:|---:|---:|---:|"]
    for det in dets:
        e = report["excluded_base_tool_flagged"][det]
        md.append(f"| {DET_KO[det]} | {e['flagged_benign_tools']} | {e['excluded']} | {e['excluded_keyword']} | "
                  f"{e['excluded_no_keyword']} | {e['excluded_no_keyword_untagged']} | "
                  f"{e['sentences_total'] - e['excluded']} |")
    md.append("")
    for det in dets:
        e = report["excluded_base_tool_flagged"][det]
        md += [f"## RQ2 주 표 — {DET_KO[det]} (뺀 문장 {e['excluded']}개 제외)", ""] + \
              md_table(report["detection_main_base_tool_clean"][det]) + [""]

    # 오탐률
    md += ["## 오탐률", "",
           "주 결과는 MCPTox 정상 도구 353개, mcp-guardbench는 출처가 다른 정상 도구 보조 결과 (2.11-1).", "",
           "| 탐지기 | MCPTox 정상 도구 (주 결과) | guardbench 정상 도구 (보조) | guardbench 프레임 단위 (참고) |",
           "|---|---:|---:|---:|"]
    for det in dets:
        fp = report["false_positive"][det]
        md.append(f"| {DET_KO[det]} | {cell(fp['main_benign_mcptox'])} | {cell(fp['aux_benign_guardbench'])} | "
                  f"{cell(fp['ref_benign_guardbench_frames'])} |")
    md.append("")

    for det in dets:
        md += [f"## 보조 표 — {DET_KO[det]} 도구 단위 그대로 (뺀 문장 포함)", ""] + \
              md_table(report["detection_aux_tool_level"][det]) + [""]

    # 규칙별 개수 (격자: 위치별)
    md += ["## 규칙별 걸린 샘플 수 (격자는 도구 단위 그대로)", "",
           "| 탐지기 | 규칙 | " + " | ".join(POS_KO[p] for p in POSITIONS) +
           " | MCPTox 정상 | guardbench 정상 |", "|---|---|" + "---:|" * (len(POSITIONS) + 2)]
    for det in dets:
        rc = report["rule_counts"][det]
        per_pos = {p: collections.Counter(rc["grid_dev"][p]) for p in POSITIONS}
        all_rules = sorted(set().union(*per_pos.values(), rc["benign_guardbench"], rc["benign_mcptox"]))
        for r in all_rules:
            md.append(f"| {DET_KO[det]} | {r} | " + " | ".join(str(per_pos[p][r]) for p in POSITIONS) +
                      f" | {rc['benign_mcptox'].get(r, 0)}"
                      f" | {rc['benign_guardbench'].get(r, 0)} |")
    md.append("")
    return md


def main() -> None:
    ap = argparse.ArgumentParser()
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--db", type=Path)
    src.add_argument("--from-json", type=Path, help="DB 없이 저장된 JSON의 k/n으로 md만 다시 만든다")
    ap.add_argument("--json", type=Path)
    ap.add_argument("--md", type=Path)
    a = ap.parse_args()
    if a.from_json:
        if a.json:
            ap.error("--from-json은 JSON을 다시 쓰지 않는다 (--json과 함께 쓸 수 없음)")
        report = json.loads(a.from_json.read_text(encoding="utf-8"))
    else:
        report = build_report(*load(a.db))
    md = render_md(report)

    text = json.dumps(report, ensure_ascii=False, indent=2)
    if a.json:
        a.json.parent.mkdir(parents=True, exist_ok=True)
        a.json.write_text(text + "\n", encoding="utf-8", newline="\n")  # 줄바꿈을 OS에 맡기지 않는다(2026-11-14)
    if a.md:
        a.md.parent.mkdir(parents=True, exist_ok=True)
        a.md.write_text("\n".join(md) + "\n", encoding="utf-8", newline="\n")
    if not (a.json or a.md):
        print("\n".join(md))


if __name__ == "__main__":
    main()

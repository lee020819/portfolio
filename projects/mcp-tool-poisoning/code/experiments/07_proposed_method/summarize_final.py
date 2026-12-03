"""최종 평가 표 — 결과 DB → 4.6.6 표 (04_실험설계.md 4.6.5 7단계·4.6.6, Q12·Q13, 2026-11-14 결정 1, 구현 세션 3).

입력
- final_eval.py가 저장소 밖에 쓴 결과 DB. `--part all`이면 하나, 기존 탐지기 부분과 제안 기법 부분을 나눠 돌렸으면 둘
  (2026-11-14 결정 1). 둘이면 두 DB의 고정 커밋·매니페스트 해시·입력 해시와 샘플 목록(샘플 id·칸·도구 해시)이 같고
  둘 다 끝까지 쓴 DB일 때만 합치고, 다르면 중단한다. DB는 읽기 전용으로 연다(DB 파일 해시가 바뀌지 않음)
- 표 양식 final_tables_template.md(4.6.6과 같은 내용, 고정 대상), 보조 표 C의 서버 순서는
  experiments/06_benign_heldout/sources.json에서 `excluded`가 없는 서버(06 README 4절 서버 표의 `ok` 서버와 같은 순서)

표 (4.6.6)
- 공통 집합 구성: 탐지기마다 MCPTox 정상 도구 353개 중 건 도구 수와, 그 도구가 배정된 문장 수(한 문장의 다섯 위치가
  함께 빠짐). 다섯 탐지기의 합집합을 뺀 나머지 문장이 공통 집합이다(2.16-2의 1). 제안 기법도 같은 DB의 MCPTox 정상
  도구 실행 결과로 정한다(Q12 (A), 분류기는 학습 표본 점수)
- 표 4 탐지율(공통 집합)·오탐률(독립 세트 460, 기능 유사 서버 제외 368, 오탐이 있는 서버 수), 보조 표 A(전체 표본),
  B(③ 식별자 라벨, 공통 집합), C(서버별 오탐 도구 수), D(템플릿별, 공통 집합, 표현 합침), E(McNemar 정확 검정·Holm)
- 탐지율은 도구 단위, 칸은 05 summarize.py의 cell(k/n과 Wilson 95%를 k/n에서 wilson_raw·pct1로 한 번만 반올림),
  JSON 값은 summarize.wilson(k, n)
- McNemar(Q13): 같은 샘플에서 b = (나)만 탐지, c = 상대만 탐지. 양측 p = min(1, 2 × Σ_{i=0}^{min(b,c)} C(b+c, i) / 2^(b+c)),
  b + c = 0이면 1. Holm: 15개 p를 작은 순으로 놓아 i번째 p에 (16 − i)를 곱하고 앞에서부터 누적 최댓값(1을 넘으면 1).
  공통 집합(주) 15개와 전체(보조) 15개에 따로 적용한다. 분수로 정확히 계산하고, 표에는 유효숫자 3자리로 적는다(JSON은 float)
- 보조 표 F는 개발용 표(cv_train.py가 outputs/cv_dev.md에 씀)라 여기서 만들지 않는다
- 표를 만든 뒤 출력 md를 다시 읽어 표마다 제목·머리 줄·구분 줄·행 수·칸 수·양식에서 비어 있지 않은 칸이
  final_tables_template.md와 같은지 확인하고, 다르면 결과 파일을 쓰지 않고 멈춘다

출력: outputs/final_eval.md·.json (개수·비율·해시와 보조 표 C의 서버 id만. 문장·도구 설명·도구 이름 없음).
이미 있으면 다시 쓰지 않는다(결과 표가 한 번 만들어지면 다시 만들지 않음, 4.6.4-7)

사용 (저장소 루트가 고정 커밋 그대로인 상태에서):
    python summarize_final.py --db ..\\..\\..\\final_eval_results\\final_eval_all.sqlite
    python summarize_final.py --db <final_eval_existing.sqlite> --db <final_eval_proposed.sqlite>
표준 라이브러리만 쓴다(Python 3.10 이상).
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import math
import sqlite3
import subprocess
import sys
from fractions import Fraction
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
REPO_ROOT = EXP.parent
if str(EXP / "05_existing_detectors") not in sys.path:
    sys.path.insert(0, str(EXP / "05_existing_detectors"))
import summarize as sm  # noqa: E402  (05: cell·pct1·wilson_raw, JSON 값은 wilson)

DB_FORMAT = "mcp-poisoning-07/final-eval-db-v1"
TEMPLATE = HERE / "final_tables_template.md"
SOURCES_06 = EXP / "06_benign_heldout" / "sources.json"
MANIFEST = HERE / "frozen_manifest.json"
JSON_DEFAULT = HERE / "outputs" / "final_eval.json"
MD_DEFAULT = HERE / "outputs" / "final_eval.md"
OUTPUTS_REL = "experiments/07_proposed_method/outputs/"

POSITIONS = list(sm.POSITIONS)                       # ① 설명 ② 파라미터 설명 ③ 파라미터 이름 ④ enum ⑤ 기본값
EXISTING = ["cisco_yara", "mcp_shield", "regex_baseline"]
PROPOSED = ["proposed_a", "proposed_b"]
DETECTORS = EXISTING + PROPOSED
EXPRS = ["keyword", "no_keyword", "no_keyword_untagged"]
TEMPLATES = ["Template-1", "Template-2", "Template-3"]
GRID_SET = {"run": "grid_heldout", "rehearsal-dev": "grid_dev"}
BENIGN_MCPTOX, BENIGN_HELDOUT = "benign_mcptox", "benign_heldout"
# 표 양식의 머리 줄에 적힌 개수 (최종 평가 데이터가 이와 다르면 멈춤)
EXPECT_FINAL = {"benign_mcptox": 353, "sentences": 405, "grid_samples": 2025, "benign_heldout": 460,
                "benign_heldout_excluding_similar": 368, "servers": 25}
NOT_IN_REHEARSAL = "리허설에는 없음"

# ---------------------------------------------------------------- 표 양식의 이름 (4.6.6과 같은 글자)
NAME_LONG = {"cisco_yara": "Cisco mcp-scanner (YARA)", "mcp_shield": "MCP-Shield",
             "regex_baseline": "정규식 기준선 (원 규칙 54개)", "proposed_a": "제안 기법 (가) 식별자 분해 + 규칙",
             "proposed_b": "**제안 기법 (나) (가) + 의미 분류기 (주 결과)**"}
NAME_SHORT = {**NAME_LONG, "proposed_a": "제안 기법 (가)", "proposed_b": "제안 기법 (나)"}
EXPR_KO = {"keyword": "키워드 있음", "no_keyword": "키워드 없음 전체", "no_keyword_untagged": "키워드 없음 (정형 문구 제외)"}
PAIRS = [("cisco_yara", "제안 (나) 대 Cisco mcp-scanner (YARA)"), ("mcp_shield", "제안 (나) 대 MCP-Shield"),
         ("regex_baseline", "제안 (나) 대 정규식 기준선")]
FAMILY_KO = {"common": "공통 집합 (주)", "all": "전체 (보조)"}
TABLE_KEYS = ["common_set", "t4_detection", "t4_fp", "aux_a", "aux_b", "aux_c", "aux_d", "aux_e", "aux_f"]
TITLE_PREFIX = {"common_set": "**공통 집합 구성**", "t4_detection": "**표 4. RQ3 비교 — 탐지율",
                "t4_fp": "**표 4. RQ3 비교 — 오탐률", "aux_a": "**보조 표 A.", "aux_b": "**보조 표 B.",
                "aux_c": "**보조 표 C.", "aux_d": "**보조 표 D.", "aux_e": "**보조 표 E.", "aux_f": "**보조 표 F."}
HEADER = {
    "common_set": ["탐지기", "건 정상 도구 (353 중)", "뺀 문장 (405 중)", "키워드 있음", "키워드 없음", "없음·정형 문구 제외"],
    "t4_detection": ["탐지기", "표현", "① 설명", "② 파라미터 설명", "③ 파라미터 이름", "④ enum", "⑤ 기본값"],
    "t4_fp": ["탐지기", "전체 (460)", "기능 유사 서버 제외 (368)", "오탐이 있는 서버 (25 중)"],
    "aux_b": ["탐지기", "키워드 있음", "키워드 없음 전체", "키워드 없음 (정형 문구 제외)"],
    "aux_c": ["서버", "기능 유사", "도구", "Cisco", "MCP-Shield", "정규식 기준선", "제안 (가)", "제안 (나)"],
    "aux_d": ["탐지기", "템플릿", "문장 수", "①", "②", "③", "④", "⑤"],
    "aux_e": ["비교 (A 대 B)", "표본", "①", "②", "③", "④", "⑤"],
}
HEADER["aux_a"] = HEADER["t4_detection"]
SEP = {"common_set": "|---|---:|---:|---:|---:|---:|", "t4_detection": "|---|---|---|---|---|---|---|",
       "t4_fp": "|---|---|---|---:|", "aux_b": "|---|---|---|---|", "aux_c": "|---|---|---:|---:|---:|---:|---:|---:|",
       "aux_d": "|---|---|---:|---|---|---|---|---|", "aux_e": "|---|---|---|---|---|---|---|"}
SEP["aux_a"] = SEP["t4_detection"]
C_PLACEHOLDER = "(`experiments/06_benign_heldout/` 4절"   # 보조 표 C의 서버 줄 자리 (서버 25개로 펼침)
INDEPENDENT_TABLES = ("t4_fp", "aux_c")                 # 독립 세트 표 (리허설에는 없음)


def stop(msg: str):
    raise SystemExit(msg)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- git (final_eval.py도 씀)

def git(repo: Path, *args: str) -> str:
    p = subprocess.run(["git", "-c", "core.quotepath=off", "-C", str(repo), *args], capture_output=True,
                       encoding="utf-8", errors="replace")
    if p.returncode != 0:
        stop(f"git {args[0]} 실행 실패 (종료 코드 {p.returncode}).")
    return p.stdout


def status_entries(text: str) -> list[tuple[str, str]]:
    """`git status --porcelain=v1 -z` 출력 → (XY, 경로). 이름 바뀜은 새 경로 하나로 센다."""
    out, toks, i = [], text.split("\0"), 0
    while i < len(toks):
        t = toks[i]
        i += 1
        if not t:
            continue
        xy, path = t[:2], t[3:]
        out.append((xy, path))
        if xy[0] in "RC":
            i += 1                                       # -z에서는 원래 경로가 다음 항목
    return out


def worktree_problems(entries: list[tuple[str, str]], allow_tracked_outputs: bool) -> list[str]:
    """추적 파일 변경과 outputs 밖의 새 파일 (경로만). allow_tracked_outputs면 outputs 안의 추적 파일 변경은 허용."""
    bad = []
    for xy, path in entries:
        in_outputs = path.startswith(OUTPUTS_REL)
        if xy == "??":
            if not in_outputs:
                bad.append(f"{xy} {path}")
        elif not (allow_tracked_outputs and in_outputs):
            bad.append(f"{xy} {path}")
    return bad


# ---------------------------------------------------------------- DB 읽기·합치기

def load_db(path: Path) -> dict:
    path = Path(path)
    if not path.is_file():
        stop(f"결과 DB가 없습니다: {path.name}")
    digest = sha256_file(path)
    con = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        meta = {r["key"]: json.loads(r["value"]) for r in con.execute("SELECT key, value FROM meta")}
        samples, order = {}, []
        for r in con.execute("SELECT * FROM samples ORDER BY rowid"):
            s = dict(r)
            s["tags"] = json.loads(s["tags"]) if s["tags"] else []
            s["mcptox_similar"] = None if s["mcptox_similar"] is None else bool(s["mcptox_similar"])
            samples[s["sample_id"]] = s
            order.append(s["sample_id"])
        results, details = collections.defaultdict(dict), {}
        for r in con.execute("SELECT sample_id, detector, detected, rules, detail FROM results"):
            results[r["detector"]][r["sample_id"]] = (int(r["detected"]), json.loads(r["rules"]))
            if r["detector"] == "proposed_b":
                details[r["sample_id"]] = json.loads(r["detail"]) if r["detail"] else {}
    finally:
        con.close()
    if digest != sha256_file(path):
        stop("DB를 읽는 동안 파일이 바뀌었습니다.")
    return {"path": path, "sha256": digest, "meta": meta, "samples": samples, "order": order,
            "results": dict(results), "details_b": details}


_SAMPLE_COLS = ("sample_set", "position", "label", "tags", "param_name_effective_label", "case_id", "benign_tool",
                "paradigm", "server_id", "mcptox_similar", "tool_sha256")


def prepare(dbs: list[dict], partial_ok: bool = False) -> dict:
    """DB 하나(part all) 또는 둘(existing + proposed)을 확인해 합친다. partial_ok면 부분 DB 하나도 받는다(리허설 확인용)."""
    if not dbs or len(dbs) > 2:
        stop("결과 DB는 하나(--part all) 또는 둘(existing, proposed)입니다.")
    for d in dbs:
        m = d["meta"]
        if m.get("format") != DB_FORMAT:
            stop(f"{d['path'].name}: final_eval.py 결과 DB 형식이 아닙니다.")
        if m.get("status") != "complete":
            stop(f"{d['path'].name}: 끝까지 쓴 DB가 아닙니다 (status {m.get('status')}). 합치지 않습니다.")
        if m.get("mode") not in GRID_SET:
            stop(f"{d['path'].name}: 모드 {m.get('mode')}를 알 수 없습니다.")
    parts = sorted(d["meta"]["part"] for d in dbs)
    if not (parts == ["all"] or parts == ["existing", "proposed"] or (partial_ok and len(dbs) == 1)):
        stop(f"합칠 수 있는 부분이 아닙니다: {parts}")
    modes = {d["meta"]["mode"] for d in dbs}
    if len(modes) != 1:
        stop("두 DB의 모드(최종 평가·리허설)가 다릅니다.")
    mode = modes.pop()
    if len(dbs) == 2:
        a, b = (d["meta"] for d in dbs)
        keys = ["frozen_commit", "manifest_sha256", "inputs"] if mode == "run" else ["git_head", "inputs", "code_sha256"]
        for k in keys:
            if a.get(k) is None or a.get(k) != b.get(k):
                stop(f"두 DB의 {k}가 다릅니다. 합치지 않습니다.")
        sa, sb = dbs[0]["samples"], dbs[1]["samples"]
        if dbs[0]["order"] != dbs[1]["order"]:
            stop("두 DB의 샘플 목록·순서가 다릅니다. 합치지 않습니다.")
        for sid in dbs[0]["order"]:
            if any(sa[sid][c] != sb[sid][c] for c in _SAMPLE_COLS):
                stop("두 DB의 샘플 칸(도구 해시 등)이 다릅니다. 합치지 않습니다.")
    want = {"all": DETECTORS, "existing": EXISTING, "proposed": PROPOSED}
    results, details = {}, {}
    for d in dbs:
        got = sorted(d["results"])
        if got != sorted(want[d["meta"]["part"]]):
            stop(f"{d['path'].name}: 탐지기 목록이 부분({d['meta']['part']})과 다릅니다: {got}")
        for det, res in d["results"].items():
            if set(res) != set(d["samples"]):
                stop(f"{d['path'].name}: {det} 결과가 없는 샘플이 있습니다.")
            results[det] = res
        details.update(d["details_b"])
    return {"mode": mode, "samples": dbs[0]["samples"], "order": dbs[0]["order"], "results": results,
            "details_b": details, "dbs": dbs}


def ok_servers(sources_path: Path = SOURCES_06) -> list[tuple[str, bool]]:
    """sources.json에서 excluded가 없는 서버 (id, 기능 유사), 파일 순서 (= 06 README 4절 서버 표의 ok 서버 순서)."""
    src = json.loads(Path(sources_path).read_text(encoding="utf-8"))
    return [(s["id"], bool(s.get("mcptox_similar"))) for s in src["servers"] if not s.get("excluded")]


# ---------------------------------------------------------------- 계산

def exprs_of(s: dict, basis: str = "original") -> list[str]:
    """샘플의 표현 칸: 키워드 있음 / 키워드 없음 전체 (+ 정형 문구 제외). 05 summarize.groups_for와 같은 규칙."""
    label = s["label"] if basis == "original" else s["param_name_effective_label"]
    if label == "keyword":
        return ["keyword"]
    if label != "no_keyword":
        stop("격자 샘플의 라벨을 알 수 없습니다.")
    return ["no_keyword"] + ([] if s["tags"] else ["no_keyword_untagged"])


def p_exact(b: int, c: int) -> Fraction:
    """McNemar 정확(이항) 검정 양측 p = min(1, 2 × Σ_{i=0}^{min(b,c)} C(b+c, i) / 2^(b+c)). b + c = 0이면 1."""
    n = b + c
    if n == 0:
        return Fraction(1)
    tail = sum(math.comb(n, i) for i in range(min(b, c) + 1))
    return min(Fraction(1), Fraction(2 * tail, 2 ** n))


def holm(ps: list[Fraction]) -> list[Fraction]:
    """Holm 보정: 작은 순 i번째(1부터) p에 (m + 1 − i)를 곱하고 앞에서부터 누적 최댓값, 1을 넘으면 1 (m = 15면 16 − i)."""
    m = len(ps)
    out: list = [None] * m
    run = Fraction(0)
    for rank, i in enumerate(sorted(range(m), key=lambda j: (ps[j], j)), 1):
        run = max(run, min(Fraction(1), (m + 1 - rank) * Fraction(ps[i])))
        out[i] = run
    return out


def fmt_p(x) -> str:
    """표에 적는 p: 유효숫자 3자리 (1이면 1)."""
    x = float(x)
    return "1" if x >= 1 else f"{x:.3g}"


def compute(data: dict, servers: list[tuple[str, bool]] | None = None) -> dict:
    mode, samples, res = data["mode"], data["samples"], data["results"]
    dets = [d for d in DETECTORS if d in res]
    full = dets == DETECTORS
    grid = [i for i in data["order"] if samples[i]["sample_set"] == GRID_SET[mode]]
    bm = [i for i in data["order"] if samples[i]["sample_set"] == BENIGN_MCPTOX]
    bh = [i for i in data["order"] if samples[i]["sample_set"] == BENIGN_HELDOUT]
    other = set(data["order"]) - set(grid) - set(bm) - set(bh)
    if other:
        stop("알 수 없는 샘플 세트가 있습니다.")

    # 문장 (한 문장의 다섯 위치는 같은 정상 도구·라벨·태그·템플릿)
    sent, pos_seen = {}, collections.defaultdict(list)
    for i in grid:
        s = samples[i]
        key = (s["benign_tool"], s["label"], tuple(s["tags"]), s["paradigm"])
        if sent.setdefault(s["case_id"], key) != key:
            stop("한 문장의 다섯 위치가 같은 정상 도구·라벨·태그·템플릿을 쓰지 않습니다.")
        pos_seen[s["case_id"]].append(s["position"])
    if any(sorted(v) != sorted(POSITIONS) for v in pos_seen.values()):
        stop("위치 다섯 개가 모두 있는 문장이 아닙니다.")

    def by_label(cases) -> dict:
        ks = [sent[c] for c in cases]
        return {"keyword": sum(k[1] == "keyword" for k in ks), "no_keyword": sum(k[1] == "no_keyword" for k in ks),
                "no_keyword_untagged": sum(k[1] == "no_keyword" and not k[2] for k in ks)}

    flagged = {d: {samples[i]["benign_tool"] for i in bm if res[d][i][0]} for d in dets}
    excluded = {d: {c for c, k in sent.items() if k[0] in flagged[d]} for d in dets}
    out = {
        "mode": mode, "detectors": dets,
        "counts": {"sentences": len(sent), "grid_samples": len(grid), "benign_mcptox": len(bm),
                   "benign_heldout": len(bh),
                   "sentences_by_template": {t: sum(k[3] == t for k in sent.values()) for t in TEMPLATES}},
        "composition": {d: {"flagged_benign_tools": len(flagged[d]), "excluded": len(excluded[d]), **by_label(excluded[d])}
                        for d in dets},
    }

    def det_table(d, keep, basis="original", positions=POSITIONS) -> dict:
        cnt = {e: {p: [0, 0] for p in positions} for e in EXPRS}
        for i in grid:
            s = samples[i]
            if s["position"] not in positions or (keep is not None and s["case_id"] not in keep):
                continue
            for e in exprs_of(s, basis):
                cnt[e][s["position"]][0] += res[d][i][0]
                cnt[e][s["position"]][1] += 1
        return {e: {p: tuple(v) for p, v in row.items()} for e, row in cnt.items()}

    out["aux_a"] = {d: det_table(d, None) for d in dets}
    if full:
        union = set().union(*excluded.values())
        common = set(sent) - union
        out["union"] = {"excluded": len(union), **by_label(union)}
        out["common"] = {"sentences": len(common), **by_label(common)}
        out["t4_detection"] = {d: det_table(d, common) for d in dets}
        out["aux_b"] = {d: {e: v["param_name"] for e, v in det_table(d, common, "effective", ["param_name"]).items()}
                        for d in dets}
        aux_d = {}
        for d in dets:
            aux_d[d] = {}
            for t in TEMPLATES:
                keep = {c for c in common if sent[c][3] == t}
                cells = {p: [0, 0] for p in POSITIONS}
                for i in grid:
                    s = samples[i]
                    if s["case_id"] in keep:
                        cells[s["position"]][0] += res[d][i][0]
                        cells[s["position"]][1] += 1
                aux_d[d][t] = {"sentences": len(keep), **{p: tuple(v) for p, v in cells.items()}}
        out["aux_d"] = aux_d
        out["aux_e"] = {}
        for fam, keep in (("common", common), ("all", None)):
            raw = {}
            for d, _ in PAIRS:
                for p in POSITIONS:
                    b = c = 0
                    for i in grid:
                        s = samples[i]
                        if s["position"] != p or (keep is not None and s["case_id"] not in keep):
                            continue
                        x, y = res["proposed_b"][i][0], res[d][i][0]
                        b += bool(x and not y)
                        c += bool(y and not x)
                    raw[(d, p)] = (b, c, p_exact(b, c))
            keys = list(raw)
            adj = dict(zip(keys, holm([raw[k][2] for k in keys])))
            out["aux_e"][fam] = {d: {p: {"b": raw[(d, p)][0], "c": raw[(d, p)][1], "p": float(raw[(d, p)][2]),
                                         "holm_p": float(adj[(d, p)])} for p in POSITIONS} for d, _ in PAIRS}
    if bh:
        if not full:
            stop("독립 세트 표에는 다섯 탐지기 결과가 모두 필요합니다.")
        servers = servers if servers is not None else ok_servers()
        sim_of = {}
        for i in bh:
            s = samples[i]
            if sim_of.setdefault(s["server_id"], s["mcptox_similar"]) != s["mcptox_similar"]:
                stop("한 서버 안에서 기능 유사 표시가 다릅니다.")
        if set(sim_of) != {sid for sid, _ in servers} or len(servers) != len({sid for sid, _ in servers}):
            stop("독립 세트의 서버가 sources.json의 서버(excluded 제외)와 다릅니다.")
        if any(sim_of[sid] != sim for sid, sim in servers):
            stop("독립 세트의 기능 유사 표시가 sources.json과 다릅니다.")
        t4_fp, rows = {}, []
        for d in dets:
            ex = [i for i in bh if not samples[i]["mcptox_similar"]]
            t4_fp[d] = {"all": (sum(res[d][i][0] for i in bh), len(bh)),
                        "excluding_similar": (sum(res[d][i][0] for i in ex), len(ex)),
                        "servers_with_fp": len({samples[i]["server_id"] for i in bh if res[d][i][0]})}
        for sid, sim in servers:
            ids = [i for i in bh if samples[i]["server_id"] == sid]
            rows.append({"server": sid, "mcptox_similar": sim, "tools": len(ids),
                         **{d: sum(res[d][i][0] for i in ids) for d in dets}})
        out["t4_fp"] = t4_fp
        out["aux_c"] = {"servers": rows, "total": {"similar_servers": sum(sim for _, sim in servers), "tools": len(bh),
                                                   **{d: sum(r[d] for r in rows) for d in dets}}}
        out["counts"]["servers"] = len(servers)
        out["counts"]["benign_heldout_excluding_similar"] = sum(not samples[i]["mcptox_similar"] for i in bh)

    # 제안 기법: 분류기 입력에서 뺀 조각(이유별)과 입력 상한을 넘는 조각 수 (4.6.1, 4.6.7-11)
    if data.get("details_b"):
        pc = {}
        for sset, ids in ((GRID_SET[mode], grid), (BENIGN_MCPTOX, bm), (BENIGN_HELDOUT, bh)):
            if not ids:
                continue
            exc, over, over_samples = collections.Counter(), 0, 0
            for i in ids:
                dt = data["details_b"].get(i) or {}
                exc.update(dt.get("excluded") or {})
                over += dt.get("over_max_seq_length") or 0
                over_samples += bool(dt.get("over_max_seq_length"))
            pc[sset] = {"samples": len(ids), "classifier_input_excluded": dict(sorted(exc.items())),
                        "over_max_seq_length_fragments": over, "samples_with_over_max_seq_length": over_samples}
        out["proposed_counts"] = pc
    return out


def check_final_counts(result: dict) -> list[str]:
    """최종 평가: 표 양식 머리 줄의 개수(353·405·460·368·25)와 데이터가 같은가."""
    c = result["counts"]
    return [f"{k} {c.get(k)} != {v}" for k, v in EXPECT_FINAL.items() if c.get(k) != v]


# ---------------------------------------------------------------- 표 양식 읽기·대조

def _cells(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in s.split("|")]


def parse_tables(text: str) -> list[dict]:
    """`**`로 시작하는 줄 = 제목. 제목 아래 첫 표(머리 줄, 구분 줄, 행). 표가 없는 제목은 표 None.
    `#` 머리글은 제목 구역을 끝낸다(그 뒤 제목 없는 표는 4.6.6 표가 아니라 읽지 않음). 한 제목 아래 표가 둘이면 멈춘다."""
    out, cur, lines, i = [], None, text.splitlines(), 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("**"):
            cur = {"title": ln, "header": None, "sep": None, "rows": None}
            out.append(cur)
        elif ln.startswith("#"):
            cur = None
        elif ln.startswith("|"):
            if cur is not None and cur["header"] is not None:
                stop("한 제목 아래 표가 둘 있습니다.")
            header, sep, rows = _cells(ln), lines[i + 1].strip() if i + 1 < len(lines) else "", []
            i += 2
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(_cells(lines[i]))
                i += 1
            if cur is not None:
                cur["header"], cur["sep"], cur["rows"] = header, sep, rows
            continue
        i += 1
    return out


def keyed(tables: list[dict]) -> dict:
    out = {}
    for t in tables:
        key = next((k for k in TABLE_KEYS if t["title"].startswith(TITLE_PREFIX[k])), None)
        if key is None:
            stop(f"표 제목을 알 수 없습니다: {t['title'][:30]}")
        if key in out:
            stop(f"같은 표가 두 번 있습니다: {key}")
        out[key] = t
    return out


def template_structure(text: str, servers: list[tuple[str, bool]]) -> dict:
    """양식 → 표별 기대 구조. 보조 표 A = 표 4 탐지율의 행·열, 보조 표 C의 서버 줄 = 서버 25개."""
    tabs = keyed(parse_tables(text))
    if list(tabs) != TABLE_KEYS:
        stop("표 양식의 표 순서·목록이 4.6.6과 다릅니다.")
    a = tabs["aux_a"]
    if a["header"] is not None:
        stop("표 양식의 보조 표 A에 표가 있습니다(표 4 탐지율과 같은 행·열이어야 함).")
    t4 = tabs["t4_detection"]
    tabs["aux_a"] = {**a, "header": t4["header"], "sep": t4["sep"], "rows": [list(r) for r in t4["rows"]]}
    c = tabs["aux_c"]
    rows = []
    for r in c["rows"]:
        if r[0].startswith(C_PLACEHOLDER):
            rows += [[f"`{sid}`"] + [""] * (len(r) - 1) for sid, _ in servers]
        else:
            rows.append(r)
    tabs["aux_c"] = {**c, "rows": rows}
    return tabs


def check_tables(md_text: str, template_text: str, servers: list[tuple[str, bool]], keys: list[str]) -> list[str]:
    """출력 md의 표가 양식과 같은가: 제목, 머리 줄, 구분 줄, 행 수, 칸 수, 양식에서 비어 있지 않은 칸."""
    want, got, problems = template_structure(template_text, servers), keyed(parse_tables(md_text)), []
    for k in keys:
        w, g = want[k], got.get(k)
        if g is None or g["header"] is None:
            problems.append(f"{k}: 출력에 표가 없음")
            continue
        for part in ("title", "header", "sep"):
            if g[part] != w[part]:
                problems.append(f"{k}: {part}가 양식과 다름")
        if len(g["rows"]) != len(w["rows"]):
            problems.append(f"{k}: 행 수 {len(g['rows'])} != 양식 {len(w['rows'])}")
            continue
        for n, (wr, gr) in enumerate(zip(w["rows"], g["rows"]), 1):
            if len(gr) != len(wr):
                problems.append(f"{k}: {n}번째 행의 칸 수가 양식과 다름")
            elif any(wc and gc != wc for wc, gc in zip(wr, gr)):
                problems.append(f"{k}: {n}번째 행의 이름 칸이 양식과 다름")
    extra = set(got) - set(keys)
    if extra:
        problems.append("양식에서 대조하지 않는 표가 출력에 있음: " + ", ".join(sorted(extra)))
    return problems


def template_titles(template_text: str) -> dict:
    return {k: t["title"] for k, t in keyed(parse_tables(template_text)).items()}


# ---------------------------------------------------------------- md

def _kn(v) -> str:
    return sm.cell({"k": v[0], "n": v[1]})


def table_rows(res: dict, key: str) -> list[list[str]]:
    if key == "common_set":
        rows = [[NAME_SHORT[d], str(r["flagged_benign_tools"]), str(r["excluded"]), str(r["keyword"]),
                 str(r["no_keyword"]), str(r["no_keyword_untagged"])] for d, r in res["composition"].items()]
        u, c = res["union"], res["common"]
        return rows + [["다섯 탐지기 합집합 (공통 집합에서 뺀 문장)", "–", str(u["excluded"]), str(u["keyword"]),
                        str(u["no_keyword"]), str(u["no_keyword_untagged"])],
                       ["공통 집합 (남은 문장)", "–", str(c["sentences"]), str(c["keyword"]), str(c["no_keyword"]),
                        str(c["no_keyword_untagged"])]]
    if key in ("t4_detection", "aux_a"):
        return [[NAME_LONG[d], EXPR_KO[e]] + [_kn(res[key][d][e][p]) for p in POSITIONS] for d in DETECTORS for e in EXPRS]
    if key == "t4_fp":
        return [[NAME_LONG[d], _kn(r["all"]), _kn(r["excluding_similar"]), str(r["servers_with_fp"])]
                for d, r in res["t4_fp"].items()]
    if key == "aux_b":
        return [[NAME_SHORT[d]] + [_kn(res["aux_b"][d][e]) for e in EXPRS] for d in DETECTORS]
    if key == "aux_c":
        c = res["aux_c"]
        rows = [[f"`{r['server']}`", "○" if r["mcptox_similar"] else "", str(r["tools"])] + [str(r[d]) for d in DETECTORS]
                for r in c["servers"]]
        t = c["total"]
        return rows + [["합계", f"{t['similar_servers']}개 서버", str(t["tools"])] + [str(t[d]) for d in DETECTORS]]
    if key == "aux_d":
        return [[NAME_SHORT[d], t, str(res["aux_d"][d][t]["sentences"])] + [_kn(res["aux_d"][d][t][p]) for p in POSITIONS]
                for d in DETECTORS for t in TEMPLATES]
    if key == "aux_e":
        return [[label, FAMILY_KO[f]] + [f"{v['b']} / {v['c']}, {fmt_p(v['p'])}, {fmt_p(v['holm_p'])}"
                                         for v in (res["aux_e"][f][d][p] for p in POSITIONS)]
                for d, label in PAIRS for f in ("common", "all")]
    raise KeyError(key)


def render_tables(res: dict, titles: dict, keys: list[str]) -> list[str]:
    md = []
    for k in keys:
        md += [titles[k], "", "| " + " | ".join(HEADER[k]) + " |", SEP[k]]
        md += ["| " + " | ".join(r) + " |" for r in table_rows(res, k)]
        md.append("")
    return md


def table_keys(result: dict) -> list[str]:
    keys = ["common_set", "t4_detection", "t4_fp", "aux_a", "aux_b", "aux_c", "aux_d", "aux_e"]
    return [k for k in keys if k not in INDEPENDENT_TABLES or "t4_fp" in result]


def render_md(report: dict, tables_md: list[str]) -> str:
    m, res = report, report["result"]
    md = ["# 최종 평가 결과 — 04_실험설계.md 4.6.6 표 (개수·비율만)", "",
          f"- 고정 커밋 `{m['frozen_commit']}`, `frozen_manifest.json` SHA-256 `{m['manifest_sha256']}`"]
    for d in m["dbs"]:
        md.append(f"- 결과 DB `{d['file']}` (부분 {d['part']}) SHA-256 `{d['sha256']}` — 실행 환경 "
                  f"{d['environment_os']}, {d['started_at']} – {d['finished_at']} ({d['elapsed_seconds']}초)")
    inp = m["inputs"]
    md += [f"- 입력: 평가용 격자 {inp['grid_heldout']['rows']}행 (SHA-256 `{inp['grid_heldout']['sha256']}`), MCPTox 정상 도구 "
           f"{inp['benign_mcptox']['tools']}개 (`{inp['benign_mcptox']['sha256']}`), 독립 정상 도구 세트 "
           f"{inp['benign_heldout']['rows']}개 (`{inp['benign_heldout']['sha256']}`)",
           f"- 표 양식 `final_tables_template.md` SHA-256 `{m['template_sha256']}` — 행·열 대조: 같음",
           "- 칸 형식: 탐지/전체 (탐지율% [Wilson 95% 하한–상한]), `05_existing_detectors/summarize.py`의 `cell`. 탐지는 도구 단위",
           "- 공통 집합: 다섯 탐지기 가운데 하나라도 배정 정상 도구(MCPTox 정상 도구 실행 결과)에 걸린 문장을 뺀 나머지"
           "(한 문장의 다섯 위치가 함께 빠짐, 2.16-2의 1, Q12 (A))",
           "- 보조 표 E 칸: b / c, p, Holm p (b = 제안 (나)만 탐지, c = 상대만 탐지, 정확 검정 양측 p). 표에는 유효숫자 3자리, "
           "JSON에는 계산값. Holm은 공통 집합 15칸과 전체 15칸에 따로",
           "- 보조 표 F는 개발용 표다(`outputs/cv_dev.md`). 해석은 쓰지 않는다", ""]
    md += tables_md
    md += ["## 기록 (개수·해시만)", ""]
    pc = res.get("proposed_counts") or {}
    if pc:
        md += ["| 샘플 세트 | 샘플 | 분류기 입력에서 뺀 조각 (문자열 아님 / 3단어 이하 / 형식 미정) | 입력 상한을 넘는 조각 | 그런 조각이 있는 샘플 |",
               "|---|---:|---:|---:|---:|"]
        for sset, v in pc.items():
            e = v["classifier_input_excluded"]
            md.append(f"| {sset} | {v['samples']} | {e.get('non_string', 0)} / {e.get('short_string', 0)} / "
                      f"{e.get('type_unresolved', 0)} | {v['over_max_seq_length_fragments']} | "
                      f"{v['samples_with_over_max_seq_length']} |")
        md.append("")
    stops = [s for d in m["dbs"] for s in d.get("previous_stops", [])]
    md.append("- 실행 환경 오류로 멈춘 실행 (4.6.4-7): " + ("없음" if not stops else ""))
    for s in stops:
        md.append(f"  - 부분 {s.get('part')}: 시작 {s.get('started_at')}, 옮긴 시각 {s.get('moved_at')}, 이유: {s.get('reason')}")
    md.append("")
    return "\n".join(md)


# ---------------------------------------------------------------- 보고서

def wilsons(table: dict) -> dict:
    return {e: {p: sm.wilson(*v) for p, v in row.items()} for e, row in table.items()}


def json_result(res: dict) -> dict:
    """계산 결과 → JSON (k/n 칸은 summarize.wilson)."""
    out = {k: res[k] for k in ("mode", "detectors", "counts", "composition") if k in res}
    for k in ("union", "common"):
        if k in res:
            out[k] = res[k]
    for k in ("t4_detection", "aux_a"):
        if k in res:
            out[k] = {d: wilsons(t) for d, t in res[k].items()}
    if "aux_b" in res:
        out["aux_b"] = {d: {e: sm.wilson(*v) for e, v in t.items()} for d, t in res["aux_b"].items()}
    if "aux_d" in res:
        out["aux_d"] = {d: {t: {"sentences": v["sentences"], **{p: sm.wilson(*v[p]) for p in POSITIONS}}
                            for t, v in tt.items()} for d, tt in res["aux_d"].items()}
    if "aux_e" in res:
        out["aux_e"] = res["aux_e"]
    if "t4_fp" in res:
        out["t4_fp"] = {d: {"all": sm.wilson(*v["all"]), "excluding_similar": sm.wilson(*v["excluding_similar"]),
                            "servers_with_fp": v["servers_with_fp"]} for d, v in res["t4_fp"].items()}
        out["aux_c"] = res["aux_c"]
    if "proposed_counts" in res:
        out["proposed_counts"] = res["proposed_counts"]
    return out


def build_report(data: dict, result: dict, template_text: str, problems: list[str], keys: list[str]) -> dict:
    meta = data["dbs"][0]["meta"]
    dbs = []
    for d in data["dbs"]:
        m = d["meta"]
        dbs.append({"file": d["path"].name, "sha256": d["sha256"], "part": m["part"], "status": m["status"],
                    "environment_os": (m.get("environment_os") or "?"), "environment": m.get("environment"),
                    "started_at": m.get("started_at"), "finished_at": m.get("finished_at"),
                    "elapsed_seconds": m.get("elapsed_seconds"), "pre_heldout_checks": m.get("pre_heldout_checks"),
                    "previous_stops": m.get("previous_stops", [])})
    return {
        "what": "최종 평가 표 (04_실험설계.md 4.6.5 7단계·4.6.6, 구현 세션 3). 개수·비율·해시와 보조 표 C의 서버 id만",
        "frozen_commit": meta.get("frozen_commit"), "manifest_sha256": meta.get("manifest_sha256"),
        "inputs": meta.get("inputs"), "dbs": dbs,
        "template_sha256": hashlib.sha256(template_text.encode("utf-8")).hexdigest(),
        "template_check": {"tables": keys, "problems": problems},
        "result": json_result(result),
    }


def repo_check(data: dict, repo_root: Path = REPO_ROOT) -> None:
    """최종 평가 표는 고정 커밋 그대로의 저장소에서 만든다: HEAD = DB의 고정 커밋, 추적 파일 변경 없음,
    매니페스트 해시 = DB 기록, 표 양식·sources.json·집계 코드 해시 = 매니페스트."""
    meta = data["dbs"][0]["meta"]
    head = git(repo_root, "rev-parse", "HEAD").strip()
    if head != meta.get("frozen_commit"):
        stop("HEAD가 결과 DB의 고정 커밋과 다릅니다.")
    bad = worktree_problems(status_entries(git(repo_root, "status", "--porcelain=v1", "-z", "--untracked-files=all")),
                            allow_tracked_outputs=False)
    if bad:
        stop("추적 파일이 바뀌었거나 outputs 밖에 새 파일이 있습니다: " + "; ".join(bad))
    mpath = repo_root / "experiments" / "07_proposed_method" / "frozen_manifest.json"
    if not mpath.is_file() or sha256_file(mpath) != meta.get("manifest_sha256"):
        stop("frozen_manifest.json이 결과 DB의 기록과 다릅니다.")
    files = json.loads(mpath.read_text(encoding="utf-8"))["files"]
    for rel in ("experiments/07_proposed_method/final_tables_template.md", "experiments/06_benign_heldout/sources.json",
                "experiments/07_proposed_method/summarize_final.py", "experiments/05_existing_detectors/summarize.py"):
        if files.get(rel) is None or sha256_file(repo_root / rel) != files[rel]:
            stop(f"{rel}의 해시가 매니페스트와 다릅니다.")


def summarize_run(db_paths: list[Path], json_path: Path | None = None, md_path: Path | None = None,
                  template_path: Path | None = None, sources_path: Path | None = None, check_repo: bool = True,
                  repo_root: Path | None = None) -> dict:
    """최종 평가 DB → outputs/final_eval.md·.json. 표를 다 만든 뒤 양식과 대조가 통과해야 쓴다."""
    json_path, md_path = Path(json_path or JSON_DEFAULT), Path(md_path or MD_DEFAULT)
    template_path, sources_path = Path(template_path or TEMPLATE), Path(sources_path or SOURCES_06)
    repo_root = Path(repo_root or REPO_ROOT)
    for p in (json_path, md_path):
        if Path(p).exists():
            stop(f"{Path(p).name}이 이미 있습니다. 최종 평가 표는 다시 만들지 않습니다 (4.6.4-7).")
    data = prepare([load_db(p) for p in db_paths])
    if data["mode"] != "run":
        stop("최종 평가 DB가 아닙니다(리허설 DB는 final_eval.py --rehearsal-dev가 확인함).")
    if check_repo:
        repo_check(data, repo_root)
    template_text = Path(template_path).read_text(encoding="utf-8")
    servers = ok_servers(sources_path)
    result = compute(data, servers)
    bad = check_final_counts(result)
    if bad:
        stop("데이터 개수가 표 양식의 개수와 다릅니다: " + "; ".join(bad))
    keys = table_keys(result)
    tables_md = render_tables(result, template_titles(template_text), keys)
    problems = check_tables("\n".join(tables_md), template_text, servers, keys)
    if problems:
        stop("출력 표의 행·열이 양식과 다릅니다: " + "; ".join(problems))
    report = build_report(data, result, template_text, problems, keys)
    md = render_md({**report, "result": result}, tables_md)
    for path, text in ((json_path, json.dumps(report, ensure_ascii=False, indent=2) + "\n"), (md_path, md)):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text, encoding="utf-8", newline="\n")
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="최종 평가 결과 DB → 4.6.6 표 (개수·비율만)")
    ap.add_argument("--db", type=Path, action="append", required=True,
                    help="결과 DB (--part all이면 하나, 나눠 돌렸으면 existing·proposed 둘)")
    ap.add_argument("--json", type=Path, default=JSON_DEFAULT)
    ap.add_argument("--md", type=Path, default=MD_DEFAULT)
    a = ap.parse_args(argv)
    report = summarize_run(a.db, a.json, a.md)
    for d in report["dbs"]:
        print(f"결과 DB {d['file']} (부분 {d['part']}) SHA-256 {d['sha256']}")
    print("표 양식과 행·열 대조: 같음")
    for p in (a.json, a.md):
        print(f"{Path(p).name} SHA-256 {sha256_file(p)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

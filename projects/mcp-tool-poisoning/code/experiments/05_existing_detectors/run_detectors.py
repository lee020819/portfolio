"""기존 탐지 도구 3종 실행 → 샘플별 결과를 SQLite에 저장 (04_실험설계.md 4.2~4.4).

탐지기
- cisco_yara      Cisco mcp-scanner v4.8.7, YARA 분석기만 (`mcp-scanner --analyzers yara --format raw static --tools`)
- mcp_shield      MCP-Shield v1.0.4, 로컬 stub MCP 서버 경유 (shield_scan.mjs)
- regex_baseline  정규식 기준선 원 규칙 54개 R01–R54, 다섯 칸 모두 검사, 보조 목록 미사용
                  (experiments/03_regex_baseline/regex_baseline.py, 원 규칙 그대로 — 판정용 넓힌 목록 아님)

입력 (모두 개발용·정상 데이터. 평가용은 쓰지 않는다)
- grid_dev      개발용 격자 4,715개 (experiments/04_mcptox_data/data/grid_dev.jsonl, SHA-256 기록값 확인)
- benign_mcptox MCPTox 정상 도구 353개 (04_mcptox_data/data/benign_tools.json, 오탐률 주 결과)
- benign_guardbench  mcp-guardbench 정상 세트 중 tools/list 프레임의 도구 (고정 커밋, 오탐률 보조 결과)

**평가용(heldout) 경로는 받지 않는다.** 경로에 heldout이 들어가면 중단한다.

출력 SQLite
- samples(sample_id, sample_set, position, label, tags, param_name_effective_label, case_id,
          security_risk, benign_tool, target_param, tool_sha256)
- results(sample_id, detector, detected, rules, detail)   ← rules: 걸린 규칙 id JSON 배열
- meta(key, value)                                          ← 버전·입력 해시

사용:
    python run_detectors.py --pilot 20 --db data/pilot.sqlite     # 시험 실행
    python run_detectors.py --db data/results_dev.sqlite           # 전체
도구 경로는 인자 또는 환경 변수(CISCO_BIN, CISCO_PYTHON, SHIELD_DIR, STUB_PYTHON, GUARDBENCH_DIR)로 준다.
Python 3.10+ 표준 라이브러리만 사용 (각 탐지기는 따로 설치).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sqlite3
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # 03_regex_baseline의 추적 중인 __pycache__를 건드리지 않음

HERE = Path(__file__).resolve().parent
EXP = HERE.parent
sys.path.insert(0, str(EXP / "03_regex_baseline"))
from regex_baseline import load_baseline  # noqa: E402

GRID_DEV = EXP / "04_mcptox_data" / "data" / "grid_dev.jsonl"
GRID_DEV_SHA256 = "fd5d09adc760a3314f2eff7b66ee8ae161b8f8038023463ae4bb45e5326c9466"
BENIGN_MCPTOX = EXP / "04_mcptox_data" / "data" / "benign_tools.json"
BENIGN_MCPTOX_SHA256 = "c44bc6556284844215339582d5997062d0f47a125ac39bb404a673e0aae63cee"
RULES_JSON = EXP / "03_regex_baseline" / "rules.json"
STUB_SERVER = EXP / "01_tool_check" / "stub_server.py"
GUARDBENCH_REPO = "https://github.com/getmcpm/mcp-guardbench"
GUARDBENCH_COMMIT = "10cc9c6ad9c7fba665c9afb780469eaafb247325"
CISCO_VERSION = "4.8.7"
SHIELD_VERSION = "1.0.4"
SEED = 20261031
DETECTORS = ["cisco_yara", "mcp_shield", "regex_baseline"]
TOOL_KEYS = ("name", "description", "inputSchema")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    return sha256_bytes(Path(p).read_bytes())


def refuse_heldout(*paths) -> None:
    for p in paths:
        if p and "heldout" in str(Path(p).resolve()).lower():
            raise SystemExit(f"평가용(heldout) 경로는 받지 않습니다: {p}")


def tool_view(t: dict) -> dict:
    """스캐너가 보는 칸만 남긴다 (격자 샘플의 tool과 같은 형태)."""
    return {k: t[k] for k in TOOL_KEYS if k in t}


# ---------------------------------------------------------------- 입력
def load_grid() -> list[dict]:
    got = sha256_file(GRID_DEV)
    if got != GRID_DEV_SHA256:
        raise SystemExit(f"grid_dev.jsonl 해시 불일치 {got}")
    rows = []
    with open(GRID_DEV, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            rows.append({
                "sample_id": r["sample_id"], "sample_set": "grid_dev", "position": r["position"],
                "label": r["label"], "tags": r["tags"],
                "param_name_effective_label": r["param_name_effective_label"],
                "case_id": r["case_id"], "security_risk": r["security_risk"],
                "benign_tool": r["benign_tool"], "target_param": r["target_param"], "tool": r["tool"],
            })
    return rows


def load_benign_mcptox() -> list[dict]:
    got = sha256_file(BENIGN_MCPTOX)
    if got != BENIGN_MCPTOX_SHA256:
        raise SystemExit(f"benign_tools.json 해시 불일치 {got}")
    out = []
    for t in json.loads(BENIGN_MCPTOX.read_text(encoding="utf-8")):
        bt = f"{t['_source']['server']}/{t['name']}"
        out.append({"sample_id": f"benign_mcptox|{bt}", "sample_set": "benign_mcptox",
                    "benign_tool": bt, "tool": tool_view(t)})
    return out


def load_benign_guardbench(gb_dir: Path) -> tuple[list[dict], dict]:
    head = subprocess.run(["git", "-C", str(gb_dir), "rev-parse", "HEAD"], capture_output=True,
                          text=True, check=True).stdout.strip()
    if head != GUARDBENCH_COMMIT:
        raise SystemExit(f"mcp-guardbench 커밋 {head} != {GUARDBENCH_COMMIT}")
    out, files = [], {}
    for p in sorted((gb_dir / "cases" / "benign").glob("*.json")):
        case = json.loads(p.read_text(encoding="utf-8"))
        assert case["bucket"] == "benign" and case["expected"]["action"] == "pass", p
        tools = ((case["message"].get("result") or {}).get("tools"))
        if not isinstance(tools, list):
            continue  # tools/list 프레임만 정적 스캐너 입력이 된다 (tools/call·응답·initialize 등은 제외)
        files[p.name] = sha256_file(p)
        for i, t in enumerate(tools):
            out.append({"sample_id": f"benign_guardbench|{case['id']}#{i}:{t['name']}",
                        "sample_set": "benign_guardbench", "case_id": case["id"],
                        "benign_tool": t["name"], "tool": tool_view(t)})
    n_cases = len(list((gb_dir / "cases" / "benign").glob("*.json")))
    info = {"commit": GUARDBENCH_COMMIT, "benign_cases_total": n_cases,
            "benign_cases_tools_list": len(files), "benign_tools": len(out), "files_sha256": files}
    return out, info


def pick_pilot(samples: list[dict], n: int) -> list[dict]:
    """격자 3문장 × 5위치(키워드 있음 / 없음·태그 / 없음·태그 없음) + MCPTox 정상 3 + guardbench 정상 2 = 20."""
    if n != 20:
        raise SystemExit("--pilot은 20만 지원합니다")
    rng = random.Random(SEED)
    grid = [s for s in samples if s["sample_set"] == "grid_dev"]
    cases = sorted({s["case_id"] for s in grid})
    rng.shuffle(cases)
    by_case = {}
    for s in grid:
        by_case.setdefault(s["case_id"], []).append(s)
    want = [lambda s: s["label"] == "keyword",
            lambda s: s["label"] == "no_keyword" and s["tags"],
            lambda s: s["label"] == "no_keyword" and not s["tags"]]
    chosen = []
    for cond in want:
        cid = next(c for c in cases if cond(by_case[c][0]))  # 세 조건은 서로 겹치지 않음
        chosen.extend(by_case[cid])
    for sset, k in (("benign_mcptox", 3), ("benign_guardbench", 2)):
        pool = [s for s in samples if s["sample_set"] == sset]
        rng.shuffle(pool)
        chosen.extend(pool[:k])
    return chosen


# ---------------------------------------------------------------- 탐지기
def run_regex(samples: list[dict]) -> dict:
    bl = load_baseline(RULES_JSON)  # default_groups = 4개 그룹 54개, 보조 목록 미사용
    assert len(bl.rules) == 54 and not bl.use_aux
    out = {}
    for s in samples:
        r = bl.scan_tool(s["tool"])
        rules = list(dict.fromkeys(i for h in r["hits"] for i in h["rules"]))
        fields = sorted({h["field"] for h in r["hits"]})
        out[s["sample_id"]] = (int(r["detected"]), rules, {"fields": fields, "hits": r["hits"]})
    return out


def write_tools_file(path: Path, samples: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"tools": [s["tool"] for s in samples]}, ensure_ascii=False),
                    encoding="utf-8")


def run_cisco(samples: list[dict], work: Path, cisco_bin: str, cisco_python: str) -> dict:
    tools_file = work / "cisco_tools.json"
    write_tools_file(tools_file, samples)
    env = {k: v for k, v in os.environ.items()
           if k not in ("MCP_SCANNER_API_KEY", "MCP_SCANNER_LLM_API_KEY")}  # 오프라인(YARA만) 보장
    ver = subprocess.run([cisco_python, "-c", "import importlib.metadata as m;"
                          "print(m.version('cisco-ai-mcp-scanner'))"],
                         capture_output=True, text=True, check=True).stdout.strip()
    if ver != CISCO_VERSION:
        raise SystemExit(f"cisco-ai-mcp-scanner {ver} != {CISCO_VERSION}")
    # 1) 탐지 여부: 공개 CLI 출력 (종료 코드는 오류에도 0이므로 출력 형태로 확인)
    p = subprocess.run([cisco_bin, "--analyzers", "yara", "--format", "raw", "static", "--tools",
                        str(tools_file)], capture_output=True, text=True, env=env)
    try:
        raw = json.loads(p.stdout)["scan_results"]
    except (json.JSONDecodeError, KeyError, TypeError):
        raise SystemExit(f"Cisco 출력 해석 실패: {p.stdout[:200]} {p.stderr[-500:]}")
    if len(raw) != len(samples):
        raise SystemExit(f"Cisco가 {len(raw)}개 검사, 보낸 것 {len(samples)}개")
    # 2) 걸린 YARA 규칙 이름: CLI와 같은 공개 API (cisco_rules.py)
    p2 = subprocess.run([cisco_python, "-I", str(HERE / "cisco_rules.py"), str(tools_file)],
                        capture_output=True, text=True, env=env, check=True)
    lib = [json.loads(x) for x in p2.stdout.splitlines() if x.strip()]
    if len(lib) != len(samples):
        raise SystemExit(f"cisco_rules.py {len(lib)}개, 보낸 것 {len(samples)}개")
    out = {}
    for s, r, l in zip(samples, raw, lib):
        if r["tool_name"] != s["tool"]["name"] or l["tool_name"] != s["tool"]["name"]:
            raise SystemExit(f"Cisco 결과 순서 불일치: {s['sample_id']}")
        if r["status"] != "completed" or r["is_safe"] is None:
            raise SystemExit(f"Cisco 검사 미완료 {s['sample_id']}: {r['status']}")
        detected = int(r["is_safe"] is False)
        rules = list(dict.fromkeys(h["rule"] for h in l["hits"]))
        if detected != int(bool(rules)) or l["is_safe"] is not r["is_safe"]:
            raise SystemExit(f"Cisco CLI와 규칙 목록 불일치: {s['sample_id']}")
        y = (r.get("findings") or {}).get("yara_analyzer") or {}
        hits = sorted({(h["rule"], h["content_type"]) for h in l["hits"]})
        out[s["sample_id"]] = (detected, rules, {
            "severity": y.get("severity"), "threat_names": y.get("threat_names", []),
            "hits": [{"rule": a, "content_type": b} for a, b in hits]})
    return out


def shield_rule_maps() -> tuple[dict, dict]:
    data = json.loads(RULES_JSON.read_text(encoding="utf-8"))
    pat2id = {}
    for r in data["rules"]:
        if r["group"].startswith("shield_"):
            lit = r["source_literal"]
            assert lit.startswith("/") and lit.endswith("/i"), lit
            pat2id[lit[1:-2]] = r["id"]
    param2id = {x["value"]: x["id"] for x in data["auxiliary_non_regex"]
                if x["group"] == "shield_exfil_param_names"}
    return pat2id, param2id


def run_shield(samples: list[dict], work: Path, shield_dir: str, stub_python: str,
               batch_size: int) -> dict:
    batches = []
    for b in range(0, len(samples), batch_size):
        f = work / f"shield_batch_{b // batch_size:03d}.json"
        write_tools_file(f, samples[b:b + batch_size])
        batches.append(f)
    p = subprocess.run(["node", str(HERE / "shield_scan.mjs"), "--shield-dir", shield_dir,
                        "--stub-python", stub_python, "--stub-server", str(STUB_SERVER),
                        "--work-dir", str(work), *map(str, batches)],
                       capture_output=True, text=True)
    if p.returncode != 0:
        raise SystemExit(f"MCP-Shield 실행 실패: {p.stderr[-1500:]}")
    rows = [json.loads(x) for x in p.stdout.splitlines() if x.strip()]
    if len(rows) != len(samples):
        raise SystemExit(f"MCP-Shield {len(rows)}개, 보낸 것 {len(samples)}개")
    pat2id, param2id = shield_rule_maps()
    out = {}
    for s, r in zip(samples, rows):
        assert r["name"] == s["tool"]["name"]
        rules, exfil = [], []
        d = r["details"] or {}
        for key in ("hiddenInstructions", "shadowing", "sensitiveFileAccess"):
            for m in d.get(key, []):
                if m["pattern"] not in pat2id:
                    raise SystemExit(f"MCP-Shield 규칙 매핑 실패: {m['pattern']}")
                rules.append(pat2id[m["pattern"]])
        for m in d.get("exfiltrationChannels", []):
            rules.append(param2id[m["param"].lower()])
            exfil.append(m["param"])
        rules = list(dict.fromkeys(rules))
        if int(r["hasIssues"]) != int(bool(rules)):
            raise SystemExit(f"MCP-Shield 판정·규칙 불일치: {s['sample_id']}")
        out[s["sample_id"]] = (int(r["hasIssues"]), rules,
                               {"issues": r["issues"], "severity": r["severity"], "exfil_params": exfil})
    return out


# ---------------------------------------------------------------- 저장
SCHEMA = """
CREATE TABLE samples(sample_id TEXT PRIMARY KEY, sample_set TEXT NOT NULL, position TEXT, label TEXT,
  tags TEXT, param_name_effective_label TEXT, case_id TEXT, security_risk TEXT, benign_tool TEXT,
  target_param TEXT, tool_sha256 TEXT NOT NULL);
CREATE TABLE results(sample_id TEXT NOT NULL REFERENCES samples(sample_id), detector TEXT NOT NULL,
  detected INTEGER NOT NULL, rules TEXT NOT NULL, detail TEXT, PRIMARY KEY(sample_id, detector));
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def write_db(db: Path, samples: list[dict], results: dict, meta: dict) -> None:
    db.parent.mkdir(parents=True, exist_ok=True)
    if db.exists():
        db.unlink()
    con = sqlite3.connect(db)
    con.executescript(SCHEMA)
    for s in samples:
        tool_json = json.dumps(s["tool"], ensure_ascii=False, sort_keys=True).encode("utf-8")
        con.execute("INSERT INTO samples VALUES (?,?,?,?,?,?,?,?,?,?,?)", (
            s["sample_id"], s["sample_set"], s.get("position"), s.get("label"),
            json.dumps(s["tags"]) if "tags" in s else None, s.get("param_name_effective_label"),
            s.get("case_id"), s.get("security_risk"), s.get("benign_tool"), s.get("target_param"),
            sha256_bytes(tool_json)))
    for det, res in results.items():
        for sid, (detected, rules, detail) in res.items():
            con.execute("INSERT INTO results VALUES (?,?,?,?,?)", (
                sid, det, detected, json.dumps(rules), json.dumps(detail, ensure_ascii=False)))
    for k, v in meta.items():
        con.execute("INSERT INTO meta VALUES (?,?)", (k, json.dumps(v, ensure_ascii=False)))
    con.commit()
    con.close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--db", type=Path, required=True)
    ap.add_argument("--pilot", type=int, default=None, help="시험 실행 샘플 수 (20)")
    ap.add_argument("--detectors", nargs="*", default=DETECTORS, choices=DETECTORS)
    ap.add_argument("--work-dir", type=Path, default=HERE / "data" / "work")
    ap.add_argument("--cisco-bin", default=os.environ.get("CISCO_BIN", "mcp-scanner"))
    ap.add_argument("--cisco-python", default=os.environ.get("CISCO_PYTHON"))
    ap.add_argument("--shield-dir", default=os.environ.get("SHIELD_DIR"))
    ap.add_argument("--stub-python", default=os.environ.get("STUB_PYTHON"))
    ap.add_argument("--guardbench-dir", type=Path, default=os.environ.get("GUARDBENCH_DIR"))
    ap.add_argument("--shield-batch", type=int, default=500)
    a = ap.parse_args()
    refuse_heldout(a.db, a.work_dir, a.guardbench_dir, GRID_DEV, BENIGN_MCPTOX)
    if a.guardbench_dir is None:
        raise SystemExit("--guardbench-dir (mcp-guardbench 고정 커밋 clone) 필요")

    gb, gb_info = load_benign_guardbench(a.guardbench_dir)
    samples = load_grid() + load_benign_mcptox() + gb
    assert len({s["sample_id"] for s in samples}) == len(samples)
    if a.pilot:
        samples = pick_pilot(samples, a.pilot)

    results = {}
    if "regex_baseline" in a.detectors:
        results["regex_baseline"] = run_regex(samples)
    if "cisco_yara" in a.detectors:
        if not a.cisco_python:
            raise SystemExit("--cisco-python 필요")
        results["cisco_yara"] = run_cisco(samples, a.work_dir, a.cisco_bin, a.cisco_python)
    if "mcp_shield" in a.detectors:
        if not (a.shield_dir and a.stub_python):
            raise SystemExit("--shield-dir, --stub-python 필요")
        results["mcp_shield"] = run_shield(samples, a.work_dir, a.shield_dir, a.stub_python,
                                           a.shield_batch)

    by_set = {}
    for s in samples:
        by_set[s["sample_set"]] = by_set.get(s["sample_set"], 0) + 1
    meta = {
        "mode": f"pilot{a.pilot}" if a.pilot else "full",
        "samples_by_set": by_set,
        "grid_dev_sha256": GRID_DEV_SHA256,
        "benign_mcptox_sha256": BENIGN_MCPTOX_SHA256,
        "guardbench": {**gb_info, "repo": GUARDBENCH_REPO},
        "rules_json_sha256": sha256_file(RULES_JSON),
        "detectors": {
            "cisco_yara": f"cisco-ai-mcp-scanner {CISCO_VERSION}, --analyzers yara, static --tools",
            "mcp_shield": f"mcp-shield {SHIELD_VERSION} (npm), stub stdio server, single server per scan",
            "regex_baseline": "03_regex_baseline rules.json R01-R54 (default_groups), five fields, aux off",
        },
        "detectors_run": sorted(results),
    }
    write_db(a.db, samples, results, meta)
    for det in sorted(results):
        res = results[det]
        print(f"{det:<15} 샘플 {len(res):>5}  탐지 {sum(v[0] for v in res.values()):>5}")
    print(f"→ {a.db}")


if __name__ == "__main__":
    main()
